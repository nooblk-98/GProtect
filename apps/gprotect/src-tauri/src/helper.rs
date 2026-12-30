//! Starts the tunnel helper through the system's administrator prompt and
//! talks to it over an authenticated loopback connection.
use std::{
  net::Ipv4Addr,
  path::{Path, PathBuf},
};

use anyhow::Context;
use gprotect_ipc::{Bootstrap, FromHelper, ToHelper, decode, encode};
use tokio::{
  io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
  net::{
    TcpListener, TcpStream,
    tcp::{OwnedReadHalf, OwnedWriteHalf},
  },
  time::{Duration, timeout},
};

/// Bundled programs live beside the app (Windows, development builds), in
/// `Contents/Helpers` (macOS) or in `/usr/lib/gprotect` (Linux packages).
pub fn bundled(name: &str) -> anyhow::Result<PathBuf> {
  let executable = std::env::current_exe()?;
  // Follow links such as /usr/bin/gprotect. Not on Windows, where the resolved
  // `\\?\` form of a path cannot be started with administrator rights.
  #[cfg(unix)]
  let executable = executable.canonicalize()?;
  let directory = executable.parent().context("The app has no directory")?;
  let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
  let parent = directory.parent().unwrap_or(directory);
  [
    directory.join(&file),
    parent.join("Helpers").join(&file),
    parent.join("lib/gprotect").join(&file),
  ]
  .into_iter()
  .find(|path| path.is_file())
  .with_context(|| format!("{file} is missing. Reinstall GProtect"))
}

pub struct Helper {
  lines: Lines<BufReader<OwnedReadHalf>>,
  writer: OwnedWriteHalf,
}

/// Removes the session file once the helper has connected or failed to.
struct SessionFile(PathBuf);

impl Drop for SessionFile {
  fn drop(&mut self) {
    let _ = std::fs::remove_file(&self.0);
  }
}

impl Helper {
  /// Dropping the future gives up on the helper: with the listener gone, a
  /// prompt that is answered later starts a program that exits at once.
  pub async fn start(directory: &Path) -> anyhow::Result<Self> {
    let program = bundled("gprotect-tunnel")?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let bootstrap = Bootstrap::new(listener.local_addr()?.port());
    std::fs::create_dir_all(directory)?;
    let session = SessionFile(directory.join(format!("session-{}", &bootstrap.token[..16])));
    bootstrap
      .write(&session.0)
      .context("Could not prepare the VPN helper")?;

    let elevated = elevate::run(program, session.0.clone());
    tokio::pin!(elevated);
    loop {
      tokio::select! {
        accepted = listener.accept() => {
          // Other local programs can reach the port; only the helper has the token.
          if let Some(helper) = Self::verify(accepted?.0, &bootstrap.token).await {
            return Ok(helper);
          }
        }
        result = &mut elevated => {
          result?;
          anyhow::bail!("The VPN helper stopped before it was ready");
        }
      }
    }
  }

  async fn verify(stream: TcpStream, token: &str) -> Option<Self> {
    stream.set_nodelay(true).ok()?;
    let (reader, writer) = stream.into_split();
    let mut helper = Self {
      lines: BufReader::new(reader).lines(),
      writer,
    };
    match timeout(Duration::from_secs(5), helper.receive()).await {
      Ok(Ok(Some(FromHelper::Hello { token: presented }))) if presented == token => Some(helper),
      _ => {
        log::warn!("Ignored an unexpected connection to the helper port");
        None
      }
    }
  }

  pub async fn send(&mut self, message: &ToHelper) -> anyhow::Result<()> {
    self.writer.write_all(&encode(message)?).await?;
    Ok(())
  }

  /// `None` means the helper has exited. Safe to use in `select!`.
  pub async fn receive(&mut self) -> anyhow::Result<Option<FromHelper>> {
    match self.lines.next_line().await? {
      Some(line) => Ok(Some(decode(&line)?)),
      None => Ok(None),
    }
  }
}

/// The program that shows Linux's administrator prompt.
#[cfg(all(unix, not(target_os = "macos")))]
pub fn pkexec() -> String {
  // Lets the end-to-end tests run where no desktop can show a prompt.
  #[cfg(debug_assertions)]
  if let Ok(launcher) = std::env::var("GPROTECT_TEST_ELEVATE") {
    return launcher;
  }
  "pkexec".into()
}

const DENIED: &str = "Administrator permission is needed to connect the VPN";

#[cfg(all(unix, not(target_os = "macos")))]
mod elevate {
  use std::path::PathBuf;

  use anyhow::Context;

  pub async fn run(program: PathBuf, session: PathBuf) -> anyhow::Result<()> {
    let status = tokio::process::Command::new(super::pkexec())
      .arg(program)
      .arg("--session")
      .arg(session)
      .status()
      .await
      .context("pkexec is needed to ask for administrator permission. Install the polkit package")?;
    // pkexec: 126 is a dismissed prompt, 127 is not authorized.
    anyhow::ensure!(!matches!(status.code(), Some(126 | 127)), super::DENIED);
    Ok(())
  }
}

#[cfg(target_os = "macos")]
mod elevate {
  use std::path::PathBuf;

  // The paths are arguments, so nothing in them is interpreted as script.
  const SCRIPT: &str = r#"on run {helperPath, sessionPath}
  do shell script (quoted form of helperPath) & " --session " & (quoted form of sessionPath) with prompt "GProtect needs administrator permission to connect the VPN." with administrator privileges
end run"#;

  pub async fn run(program: PathBuf, session: PathBuf) -> anyhow::Result<()> {
    let output = tokio::process::Command::new("/usr/bin/osascript")
      .arg("-e")
      .arg(SCRIPT)
      .arg(program)
      .arg(session)
      .output()
      .await?;
    if output.status.success() {
      return Ok(());
    }
    let message = String::from_utf8_lossy(&output.stderr);
    log::warn!("The VPN helper did not run: {}", message.trim());
    // -128 is AppleScript's "user cancelled".
    anyhow::ensure!(!message.contains("(-128)"), super::DENIED);
    anyhow::bail!("The VPN helper could not be started")
  }
}

#[cfg(windows)]
mod elevate {
  use std::{
    io, mem,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr,
  };

  use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_CANCELLED},
    System::Threading::{INFINITE, WaitForSingleObject},
    UI::{
      Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
      WindowsAndMessaging::SW_HIDE,
    },
  };

  pub async fn run(program: PathBuf, session: PathBuf) -> anyhow::Result<()> {
    // A thread of its own: the wait lasts as long as the VPN, and must not
    // hold up the runtime when the app quits.
    let (sender, finished) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
      let _ = sender.send(launch(&program, &session));
    });
    match finished.await? {
      Err(error) if error.raw_os_error() == Some(ERROR_CANCELLED as i32) => anyhow::bail!(super::DENIED),
      result => Ok(result?),
    }
  }

  fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain(Some(0)).collect()
  }

  fn launch(program: &Path, session: &Path) -> io::Result<()> {
    let verb = wide("runas");
    let file = wide(program);
    // Windows file names cannot contain quotes.
    let mut parameters = std::ffi::OsString::from("--session \"");
    parameters.push(session);
    parameters.push("\"");
    let parameters = wide(parameters);
    let mut info: SHELLEXECUTEINFOW = unsafe { mem::zeroed() };
    info.cbSize = mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = parameters.as_ptr();
    info.lpDirectory = ptr::null();
    info.nShow = SW_HIDE;
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
      return Err(io::Error::last_os_error());
    }
    if !info.hProcess.is_null() {
      unsafe {
        WaitForSingleObject(info.hProcess, INFINITE);
        CloseHandle(info.hProcess);
      }
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  async fn connect(port: u16, message: &FromHelper) -> TcpStream {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    stream.write_all(&encode(message).unwrap()).await.unwrap();
    stream
  }

  #[tokio::test]
  async fn only_the_token_holder_is_accepted() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    for (token, accepted) in [("wrong", false), ("right", true)] {
      let _client = connect(port, &FromHelper::Hello { token: token.into() }).await;
      let (stream, _) = listener.accept().await.unwrap();
      assert_eq!(Helper::verify(stream, "right").await.is_some(), accepted);
    }
    let _client = connect(port, &FromHelper::Connected).await;
    let (stream, _) = listener.accept().await.unwrap();
    assert!(Helper::verify(stream, "right").await.is_none());
  }
}
