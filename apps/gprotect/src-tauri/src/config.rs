//! Saved servers and options. Passwords and session cookies are never saved.
use std::{io::Write, path::Path};

use anyhow::Context;
use gpapi::utils::normalize_server;
use serde::{Deserialize, Serialize};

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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Server {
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
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
  /// Most recently used first.
  pub servers: Vec<Server>,
}

impl Config {
  pub fn load(path: &Path) -> Self {
    match std::fs::read(path) {
      Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
        log::warn!("Ignoring unreadable settings: {error}");
        Self::default()
      }),
      Err(_) => Self::default(),
    }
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

  pub fn find(&mut self, address: &str) -> Option<&mut Server> {
    self.servers.iter_mut().find(|server| server.address == address)
  }

  /// Move the server to the front, adding it if it is new.
  pub fn select(&mut self, address: &str, mode: Mode) -> &mut Server {
    let mut server = match self.servers.iter().position(|server| server.address == address) {
      Some(index) => self.servers.remove(index),
      None => Server {
        address: address.to_string(),
        hip: true,
        ..Server::default()
      },
    };
    server.mode = mode;
    self.servers.insert(0, server);
    &mut self.servers[0]
  }

  pub fn remove(&mut self, address: &str) {
    self.servers.retain(|server| server.address != address);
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

  #[test]
  fn selecting_keeps_choices_and_moves_the_server_first() {
    let mut config = Config::default();
    config.select("a", Mode::Portal).gateway = Some("gw".into());
    config.select("b", Mode::Gateway);
    config.select("a", Mode::Portal);
    assert_eq!(
      config.servers.iter().map(|s| s.address.as_str()).collect::<Vec<_>>(),
      ["a", "b"]
    );
    assert_eq!(config.servers[0].gateway.as_deref(), Some("gw"));
    config.remove("a");
    assert_eq!(config.servers.len(), 1);
  }

  #[test]
  fn settings_survive_a_restart_and_a_damaged_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("nested/settings.json");
    let mut config = Config::default();
    config.select("a", Mode::Gateway);
    config.save(&path).unwrap();
    assert_eq!(Config::load(&path), config);
    std::fs::write(&path, "{").unwrap();
    assert_eq!(Config::load(&path), Config::default());
  }
}
