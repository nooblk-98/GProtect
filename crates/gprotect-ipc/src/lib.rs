//! Messages between the GProtect window (ordinary user) and its tunnel helper
//! (administrator). Each message is one JSON line on a loopback TCP connection.
//!
//! The window listens on a random port and writes the port and a one-time token
//! to a private file. The helper reads that file and must present the token
//! before the window sends it the VPN cookie.

use std::{
  fmt,
  fs::OpenOptions,
  io::{self, BufRead, Write},
  path::Path,
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

const MAX_MESSAGE_BYTES: u64 = 256 * 1024;

/// How the helper finds and authenticates to the window.
#[derive(Serialize, Deserialize)]
pub struct Bootstrap {
  pub port: u16,
  pub token: String,
}

impl Bootstrap {
  pub fn new(port: u16) -> Self {
    let token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    Self { port, token }
  }

  /// Create the file readable by the current user only. Fails if it exists.
  pub fn write(&self, path: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(&serde_json::to_vec(self)?)
  }

  pub fn read(path: &Path) -> io::Result<Self> {
    // The parser's own message could quote the file, so it is not passed on.
    serde_json::from_slice(&std::fs::read(path)?)
      .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid session file"))
  }
}

/// Everything the helper needs to open the tunnel. It deliberately carries no
/// paths or commands: the helper runs as administrator and chooses its own.
#[derive(Clone, Serialize, Deserialize)]
pub struct TunnelRequest {
  pub gateway: String,
  pub cookie: String,
  pub host_id: String,
  /// Submit a host information report when the gateway asks for one.
  pub hip: bool,
  /// Help the tunnel come back after sleep or a network change. The window
  /// signs in again if that fails.
  pub persistent: bool,
  pub identity: Option<ClientIdentity>,
}

/// A client certificate, sent as data because the helper opens no files that
/// the window names. Without a key, the certificate is a PKCS#12 archive.
#[derive(Clone, Serialize, Deserialize)]
pub struct ClientIdentity {
  /// Base64, like the key.
  pub certificate: String,
  pub key: Option<String>,
  pub password: Option<String>,
}

impl fmt::Debug for TunnelRequest {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TunnelRequest")
      .field("gateway", &self.gateway)
      .field("cookie", &"<redacted>")
      .field("hip", &self.hip)
      .finish_non_exhaustive()
  }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ToHelper {
  /// Open a tunnel. May be sent again after `Ended`, so that signing in again
  /// does not need the administrator's permission a second time.
  Start(TunnelRequest),
  Disconnect,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelInfo {
  pub interface: Option<String>,
  pub ip: Option<String>,
  pub dns: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum FromHelper {
  Hello {
    token: String,
  },
  Log {
    level: String,
    message: String,
  },
  Configured {
    info: TunnelInfo,
  },
  Connected,
  Reconnecting,
  Statistics {
    received: u64,
    sent: u64,
  },
  Ended {
    error: Option<String>,
    /// The tunnel was up before it ended, so a new session may help.
    lost: bool,
  },
}

pub fn encode<T: Serialize>(message: &T) -> io::Result<Vec<u8>> {
  let mut line = serde_json::to_vec(message)?;
  line.push(b'\n');
  Ok(line)
}

pub fn decode<T: DeserializeOwned>(line: &str) -> io::Result<T> {
  serde_json::from_str(line).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid message"))
}

/// Read one message. `None` means the other side closed the connection.
pub fn receive<T: DeserializeOwned>(reader: &mut impl BufRead) -> io::Result<Option<T>> {
  let mut line = String::new();
  if io::Read::take(&mut *reader, MAX_MESSAGE_BYTES).read_line(&mut line)? == 0 {
    return Ok(None);
  }
  decode(&line).map(Some)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn messages_round_trip_one_per_line() {
    let mut wire = encode(&ToHelper::Start(TunnelRequest {
      gateway: "gw.example.com".into(),
      cookie: "authcookie=a\nb".into(),
      host_id: "id".into(),
      hip: true,
      persistent: true,
      identity: None,
    }))
    .unwrap();
    wire.extend(encode(&ToHelper::Disconnect).unwrap());
    assert_eq!(wire.iter().filter(|&&byte| byte == b'\n').count(), 2);

    let mut reader = wire.as_slice();
    let Some(ToHelper::Start(request)) = receive(&mut reader).unwrap() else {
      panic!("expected a start message");
    };
    assert_eq!(request.cookie, "authcookie=a\nb");
    assert!(matches!(receive(&mut reader).unwrap(), Some(ToHelper::Disconnect)));
    assert!(receive::<ToHelper>(&mut reader).unwrap().is_none());
  }

  #[test]
  fn secrets_stay_out_of_debug_output_and_errors() {
    let request = TunnelRequest {
      gateway: "gw".into(),
      cookie: "SECRET".into(),
      host_id: "id".into(),
      hip: false,
      persistent: false,
      identity: Some(ClientIdentity {
        certificate: "SECRET".into(),
        key: None,
        password: Some("SECRET".into()),
      }),
    };
    assert!(!format!("{request:?}").contains("SECRET"));
    assert!(!decode::<ToHelper>("SECRET").unwrap_err().to_string().contains("SECRET"));
  }

  #[test]
  fn session_file_is_private_and_never_replaces_an_existing_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("session");
    let bootstrap = Bootstrap::new(1234);
    bootstrap.write(&path).unwrap();
    assert!(bootstrap.write(&path).is_err());
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let read = Bootstrap::read(&path).unwrap();
    assert_eq!((read.port, read.token.len()), (1234, 64));
    assert_ne!(Bootstrap::new(1).token, Bootstrap::new(1).token);
  }
}
