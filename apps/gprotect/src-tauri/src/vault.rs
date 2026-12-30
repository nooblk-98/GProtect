//! Saved sign-ins, in the system's own password store: Credential Manager on
//! Windows, the keychain on macOS and the Secret Service keyring on Linux.
use std::{collections::BTreeMap, sync::mpsc, thread};

use anyhow::Context;
use gpapi::credential::{AuthCookieCredential, PasswordCredential};
use keyring::Entry;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const SERVICE: &str = "GProtect";

/// Each kind is an entry of its own, because Windows limits their size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
  Password,
  Certificate,
  Web,
}

impl Kind {
  pub const ALL: [Self; 3] = [Self::Password, Self::Certificate, Self::Web];
}

/// Passwords by the server that accepted them, so that a password can never
/// be sent to another one. A portal and its gateway can have different ones.
pub type Passwords = BTreeMap<String, PasswordCredential>;

/// What a portal gives after a web sign-in, to accept instead of another one
/// until it expires. Not every portal does.
#[derive(Clone, Serialize, Deserialize)]
pub struct WebSession {
  pub portal: String,
  pub cookie: AuthCookieCredential,
}

/// What is in the store for one profile.
#[derive(Clone, Default)]
pub struct Saved {
  pub passwords: Passwords,
  /// Opens the client certificate.
  pub certificate: Option<String>,
  pub web: Option<WebSession>,
}

impl Saved {
  /// Anything that can't be read is left out, and will be asked for.
  pub fn load(profile: u32, kinds: &[Kind]) -> Self {
    fn load<T: DeserializeOwned>(profile: u32, kind: Kind, kinds: &[Kind]) -> Option<T> {
      if !kinds.contains(&kind) {
        return None;
      }
      read(profile, kind).unwrap_or_else(|error| {
        log::warn!("Could not read the saved sign-in ({kind:?}): {error:#}");
        None
      })
    }
    Self {
      passwords: load(profile, Kind::Password, kinds).unwrap_or_default(),
      certificate: load(profile, Kind::Certificate, kinds),
      web: load(profile, Kind::Web, kinds),
    }
  }
}

fn entry(profile: u32, kind: Kind) -> anyhow::Result<Entry> {
  let account = match kind {
    Kind::Password => format!("profile-{profile}"),
    Kind::Certificate => format!("profile-{profile}-certificate"),
    Kind::Web => format!("profile-{profile}-web"),
  };
  Ok(Entry::new(SERVICE, &account)?)
}

fn read<T: DeserializeOwned>(profile: u32, kind: Kind) -> anyhow::Result<Option<T>> {
  match entry(profile, kind)?.get_secret() {
    // The reason could quote the secret, so it is left out.
    Ok(secret) => serde_json::from_slice(&secret)
      .map(Some)
      .ok()
      .context("The entry is damaged"),
    Err(keyring::Error::NoEntry) => Ok(None),
    Err(error) => Err(error.into()),
  }
}

/// `None` removes the entry.
pub fn write(profile: u32, kind: Kind, secret: Option<&[u8]>) -> anyhow::Result<()> {
  let entry = entry(profile, kind)?;
  let Some(secret) = secret else {
    return match entry.delete_credential() {
      Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
      Err(error) => Err(error.into()),
    };
  };
  Ok(entry.set_secret(secret)?)
}

/// Does work with the store in order, on a thread of its own: the system may
/// first ask the user to unlock it.
#[derive(Clone)]
pub struct Worker(mpsc::Sender<Box<dyn FnOnce() + Send>>);

impl Worker {
  pub fn start() -> Self {
    let (sender, jobs) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
    thread::spawn(move || jobs.into_iter().for_each(|job| job()));
    Self(sender)
  }

  pub fn run(&self, job: impl FnOnce() + Send + 'static) {
    let _ = self.0.send(Box::new(job));
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Uses the real store. On Linux, where a build machine has none, run it with
  /// `cargo test -p gprotect -- --ignored`.
  #[test]
  #[cfg_attr(target_os = "linux", ignore)]
  fn the_system_keeps_and_forgets_sign_ins() {
    // Not the id of a profile that somebody could have.
    let profile = u32::MAX - std::process::id() % 1000;
    let passwords = Passwords::from([(
      "vpn.example.com".into(),
      PasswordCredential::new("alice", "pä$$ “word”"),
    )]);
    for value in ["", "replaced"] {
      let certificate = serde_json::to_vec(value).unwrap();
      write(profile, Kind::Certificate, Some(&certificate)).unwrap();
    }
    write(profile, Kind::Password, Some(&serde_json::to_vec(&passwords).unwrap())).unwrap();
    let saved = Saved::load(profile, &Kind::ALL);
    assert_eq!(saved.passwords["vpn.example.com"].password(), "pä$$ “word”");
    assert_eq!(saved.passwords["vpn.example.com"].username(), "alice");
    assert_eq!(saved.certificate.as_deref(), Some("replaced"));
    assert!(saved.web.is_none());
    for kind in Kind::ALL {
      write(profile, kind, None).unwrap();
    }
    let saved = Saved::load(profile, &Kind::ALL);
    assert!(saved.passwords.is_empty() && saved.certificate.is_none());
  }
}
