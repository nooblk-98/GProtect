//! Saved servers and options. Never what signs in: see `vault`.
use std::{collections::BTreeSet, io::Write, path::Path};

use anyhow::Context;
use gpapi::utils::normalize_server;
use serde::{Deserialize, Serialize};

use crate::vault::Kind;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
  #[default]
  Portal,
  Gateway,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayEntry {
  pub name: String,
  pub address: String,
}

/// Where a client certificate is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateFile {
  pub path: String,
  /// Only when the key is in a file of its own.
  pub key: Option<String>,
}

/// A VPN profile: a server and how to connect to it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Server {
  /// Stays the same when the profile is edited. 0 until it is in a `Config`.
  pub id: u32,
  /// What the user calls this profile. Empty shows the address.
  pub name: String,
  pub address: String,
  pub mode: Mode,
  pub username: String,
  /// Gateways the portal offered at the last sign-in.
  pub gateways: Vec<GatewayEntry>,
  /// The gateway address the user picked, or automatic.
  pub gateway: Option<String>,
  /// Send a host information report (HIP) when the gateway asks.
  pub hip: bool,
  /// The user chose to connect although the certificate could not be verified.
  pub trust_certificate: bool,
  /// Sign in with the user's own browser when the server allows it.
  pub browser: bool,
  pub certificate: Option<CertificateFile>,
  /// Don't remember the sign-in.
  pub ask_sign_in: bool,
  /// What the system's password store has for this profile.
  pub saved: BTreeSet<Kind>,
}

impl Server {
  pub fn label(&self) -> &str {
    if self.name.is_empty() {
      &self.address
    } else {
      &self.name
    }
  }
}

/// What the user enters for a profile.
#[derive(Clone, Debug, Deserialize)]
pub struct Details {
  pub name: String,
  pub address: String,
  pub mode: Mode,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
  pub servers: Vec<Server>,
  /// The profile to connect with. Without one, the first is used.
  pub selected: Option<u32>,
  /// Sign in again when the VPN connection is lost.
  pub auto_reconnect: bool,
  /// Connect when the app starts with the computer.
  pub connect_at_start: bool,
  /// The app restarts for an update, and should then show its window.
  pub updating: bool,
}

impl Default for Config {
  fn default() -> Self {
    Self {
      servers: Vec::new(),
      selected: None,
      auto_reconnect: true,
      connect_at_start: false,
      updating: false,
    }
  }
}

impl Config {
  pub fn load(path: &Path) -> Self {
    let mut config = match std::fs::read(path) {
      Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
        log::warn!("Ignoring unreadable settings: {error}");
        Self::default()
      }),
      Err(_) => Self::default(),
    };
    // Up to version 1.1.3, servers had no id and the latest one came first.
    for index in 0..config.servers.len() {
      if config.servers[index].id == 0 {
        config.servers[index].id = config.next_id();
      }
    }
    config
  }

  fn next_id(&self) -> u32 {
    self.servers.iter().map(|server| server.id).max().unwrap_or(0) + 1
  }

  /// Replace the file in one step, so a crash cannot leave half of it.
  pub fn save(&self, path: &Path) -> anyhow::Result<()> {
    let directory = path.parent().context("The settings path has no directory")?;
    std::fs::create_dir_all(directory)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(&serde_json::to_vec_pretty(self)?)?;
    file.persist(path)?;
    Ok(())
  }

  pub fn find(&mut self, id: u32) -> Option<&mut Server> {
    self.servers.iter_mut().find(|server| server.id == id)
  }

  pub fn current(&self) -> Option<&Server> {
    self
      .servers
      .iter()
      .find(|server| Some(server.id) == self.selected)
      .or(self.servers.first())
  }

  /// Change the profile with this id, or add one, and select it.
  pub fn save_profile(&mut self, id: Option<u32>, details: Details) -> anyhow::Result<u32> {
    let address = clean_address(&details.address)?;
    let mut server = match id {
      Some(id) => self.find(id).context("This profile was removed")?.clone(),
      None => Server {
        id: self.next_id(),
        hip: true,
        ..Server::default()
      },
    };
    if server.address != address {
      // These were about the old server. Above all, trust must not carry over.
      server.gateways.clear();
      server.gateway = None;
      server.trust_certificate = false;
      server.saved.clear();
    }
    server.name = details.name.trim().to_string();
    server.address = address;
    server.mode = details.mode;
    let label = server.label().to_lowercase();
    anyhow::ensure!(
      !self
        .servers
        .iter()
        .any(|other| other.id != server.id && other.label().to_lowercase() == label),
      "There is already a profile called “{}”. Choose another name",
      server.label()
    );
    let id = server.id;
    match self.find(id) {
      Some(saved) => *saved = server,
      None => self.servers.push(server),
    }
    self.selected = Some(id);
    Ok(id)
  }

  pub fn remove(&mut self, id: u32) {
    self.servers.retain(|server| server.id != id);
  }
}

/// Turn what was typed or pasted into `host` or `host:port`.
pub fn clean_address(input: &str) -> anyhow::Result<String> {
  let input = input.trim();
  anyhow::ensure!(!input.is_empty(), "Enter the VPN server address");
  anyhow::ensure!(
    !input.starts_with("http://"),
    "The VPN server address must not start with http://"
  );
  let url = normalize_server(input).map_err(|_| anyhow::anyhow!("“{input}” is not a valid server address"))?;
  Ok(url.trim_start_matches("https://").to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn addresses_are_reduced_to_the_host() {
    for (input, expected) in [
      ("222.0.0.1", "222.0.0.1"),
      (" vpn.example.com ", "vpn.example.com"),
      ("https://vpn.example.com/global-protect/login.esp", "vpn.example.com"),
      ("vpn.example.com:8443", "vpn.example.com:8443"),
    ] {
      assert_eq!(clean_address(input).unwrap(), expected);
    }
    for input in ["", "  ", "http://vpn.example.com", "two words"] {
      assert!(clean_address(input).is_err(), "{input:?}");
    }
  }

  fn details(name: &str, address: &str) -> Details {
    Details {
      name: name.into(),
      address: address.into(),
      mode: Mode::Portal,
    }
  }

  #[test]
  fn profiles_are_added_edited_and_removed() {
    let mut config = Config::default();
    assert_eq!(config.current(), None);
    let work = config
      .save_profile(None, details(" Work ", "https://a.example"))
      .unwrap();
    let home = config.save_profile(None, details("", "b.example")).unwrap();
    assert_eq!(config.current().unwrap().label(), "b.example");
    assert_eq!(config.servers[0].label(), "Work");

    // The order and the id stay, and so do the options.
    config.find(work).unwrap().hip = false;
    config.save_profile(Some(work), details("Office", "a.example")).unwrap();
    assert_eq!(
      config.servers.iter().map(Server::label).collect::<Vec<_>>(),
      ["Office", "b.example"]
    );
    assert_eq!(config.current().unwrap().id, work);
    assert!(!config.servers[0].hip);

    config.remove(work);
    assert_eq!(config.current().unwrap().id, home);
    assert!(config.save_profile(Some(work), details("Office", "a.example")).is_err());
    assert_eq!(config.servers.len(), 1);
  }

  #[test]
  fn two_profiles_can_share_a_server_but_not_a_name() {
    let mut config = Config::default();
    let first = config.save_profile(None, details("", "a.example")).unwrap();
    config.save_profile(None, details("Admin", "a.example")).unwrap();
    for (id, name, address) in [
      (None, "admin", "b.example"),
      (None, "", "a.example"),
      (Some(first), "Admin", "a.example"),
    ] {
      assert!(config.save_profile(id, details(name, address)).is_err(), "{name:?}");
    }
    assert_eq!(config.servers.len(), 2);
    assert_eq!(config.servers[0].name, "");
  }

  #[test]
  fn a_new_address_forgets_what_was_about_the_old_server() {
    let mut config = Config::default();
    let id = config.save_profile(None, details("Work", "a.example")).unwrap();
    let server = config.find(id).unwrap();
    server.trust_certificate = true;
    server.gateway = Some("gw".into());
    server.username = "alice".into();
    server.saved.insert(Kind::Password);
    config.save_profile(Some(id), details("Office", "a.example")).unwrap();
    assert!(config.servers[0].trust_certificate && config.servers[0].gateway.is_some());
    assert!(!config.servers[0].saved.is_empty());
    config.save_profile(Some(id), details("Office", "b.example")).unwrap();
    assert!(!config.servers[0].trust_certificate && config.servers[0].gateway.is_none());
    assert!(config.servers[0].saved.is_empty());
    assert_eq!(config.servers[0].username, "alice");
  }

  #[test]
  fn settings_survive_a_restart_and_a_damaged_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("nested/settings.json");
    let mut config = Config::default();
    config.save_profile(None, details("Work", "a")).unwrap();
    config.save(&path).unwrap();
    assert_eq!(Config::load(&path), config);
    // Written by version 1.1.2.
    std::fs::write(
      &path,
      r#"{"servers":[{"address":"a","mode":"gateway","hip":true},{"address":"b","username":"alice"}]}"#,
    )
    .unwrap();
    let mut old = Config::load(&path);
    assert!(old.auto_reconnect && !old.connect_at_start && old.servers[0].hip);
    assert!(!old.servers[0].ask_sign_in && old.servers[0].saved.is_empty());
    assert_eq!(old.servers.iter().map(|server| server.id).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(old.current().unwrap().label(), "a");
    assert_eq!(old.find(2).unwrap().username, "alice");
    std::fs::write(&path, "{").unwrap();
    assert_eq!(Config::load(&path), Config::default());
  }
}
