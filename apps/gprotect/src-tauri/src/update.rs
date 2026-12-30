//! Finds newer releases on GitHub and installs them.
use std::{
  fmt::Write as _,
  fs::File,
  io::Write as _,
  path::{Path, PathBuf},
  time::Duration,
};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const LATEST: &str = "https://api.github.com/repos/nooblk-98/GProtect/releases/latest";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum UpdateState {
  #[default]
  Unknown,
  Checking,
  UpToDate,
  CheckFailed,
  Available {
    version: String,
    /// Why the last attempt to install it failed.
    error: Option<String>,
  },
  Downloading {
    version: String,
    percent: u64,
  },
  Installing {
    version: String,
  },
}

#[derive(Deserialize)]
struct Release {
  tag_name: String,
  assets: Vec<Asset>,
}

#[derive(Clone, Debug, Deserialize)]
struct Asset {
  name: String,
  browser_download_url: String,
  size: u64,
  /// GitHub's own checksum of the file, as `sha256:<hex>`.
  digest: Option<String>,
}

/// An installer for this computer, newer than the running app.
#[derive(Clone, Debug)]
pub struct Update {
  pub version: String,
  asset: Asset,
}

pub async fn check() -> anyhow::Result<Option<Update>> {
  let package = package()
    .await
    .context("This copy of GProtect was not installed from a package")?;
  let response = client()?
    .get(latest_url())
    .header("Accept", "application/vnd.github+json")
    .timeout(Duration::from_secs(30))
    .send()
    .await?;
  // GitHub answers 404 while there is no release at all.
  if response.status().as_u16() == 404 {
    return Ok(None);
  }
  let release: Release = response.error_for_status()?.json().await?;
  Ok(select(release, env!("CARGO_PKG_VERSION"), &package))
}

/// `package` is how the file name of the right installer ends.
fn select(release: Release, current: &str, package: &str) -> Option<Update> {
  let version = release.tag_name.strip_prefix('v')?;
  if parse_version(version)? <= parse_version(current)? {
    return None;
  }
  let asset = release.assets.into_iter().find(|asset| asset.name.ends_with(package))?;
  Some(Update {
    version: version.into(),
    asset,
  })
}

fn parse_version(version: &str) -> Option<[u64; 3]> {
  let parts: Vec<u64> = version
    .split('.')
    .map(|part| part.parse().ok())
    .collect::<Option<_>>()?;
  parts.try_into().ok()
}

impl Update {
  /// Saves the installer in `directory` and checks that it arrived intact.
  pub async fn download(&self, directory: &Path, progress: impl FnMut(u64)) -> anyhow::Result<PathBuf> {
    self.download_with(client()?, directory, progress).await
  }

  async fn download_with(
    &self,
    client: reqwest::Client,
    directory: &Path,
    mut progress: impl FnMut(u64),
  ) -> anyhow::Result<PathBuf> {
    let expected = self
      .asset
      .digest
      .as_deref()
      .and_then(|digest| digest.strip_prefix("sha256:"));
    let expected = expected.context("The update has no checksum, so it cannot be verified")?;
    // Only the last part of the name, so it cannot point outside the directory.
    let name = Path::new(&self.asset.name)
      .file_name()
      .context("The update has no file name")?;
    let path = directory.join(name);
    let mut file = File::create(&path)?;
    let mut hash = Sha256::new();
    let mut received = 0;
    let mut shown = 0;
    let mut response = client
      .get(&self.asset.browser_download_url)
      .send()
      .await?
      .error_for_status()?;
    while let Some(chunk) = response.chunk().await? {
      received += chunk.len() as u64;
      anyhow::ensure!(received <= self.asset.size, "The update is larger than expected");
      file.write_all(&chunk)?;
      hash.update(&chunk);
      let percent = received * 100 / self.asset.size;
      if percent != shown {
        shown = percent;
        progress(percent);
      }
    }
    file.sync_all()?;
    let actual = hash.finalize().iter().fold(String::new(), |mut hex, byte| {
      let _ = write!(hex, "{byte:02x}");
      hex
    });
    anyhow::ensure!(
      actual.eq_ignore_ascii_case(expected),
      "The downloaded update is damaged. Please try again"
    );
    Ok(path)
  }
}

fn latest_url() -> String {
  #[cfg(debug_assertions)]
  if let Ok(url) = std::env::var("GPROTECT_TEST_UPDATE_URL") {
    return url;
  }
  LATEST.into()
}

fn client() -> anyhow::Result<reqwest::Client> {
  let secure = latest_url().starts_with("https:");
  Ok(
    gpapi::utils::request::client_builder()
      .user_agent(concat!("GProtect/", env!("CARGO_PKG_VERSION")))
      // The checksum and the file are only as good as the connection to GitHub.
      .https_only(secure)
      .connect_timeout(Duration::from_secs(15))
      .read_timeout(Duration::from_secs(60))
      .build()?,
  )
}

const DENIED: &str = "Administrator permission is needed to install the update";

pub use platform::{install, package};

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
  use std::{
    path::{Path, PathBuf},
    process::Stdio,
  };

  use anyhow::Context;
  use tokio::process::Command;

  /// The package manager that installed the running program knows it by path.
  pub async fn package() -> Option<String> {
    let deb = match std::env::consts::ARCH {
      "x86_64" => "amd64",
      "aarch64" => "arm64",
      _ => return None,
    };
    if owned("dpkg-query", "-S").await {
      Some(format!("_{deb}.deb"))
    } else if owned("rpm", "-qf").await {
      Some(format!(".{}.rpm", std::env::consts::ARCH))
    } else {
      None
    }
  }

  async fn owned(program: &str, query: &str) -> bool {
    let Ok(executable) = std::env::current_exe() else {
      return false;
    };
    let status = Command::new(program)
      .arg(query)
      .arg(executable)
      .stdout(Stdio::null())
      .stderr(Stdio::null())
      .status();
    status.await.is_ok_and(|status| status.success())
  }

  pub async fn install(file: &Path) -> anyhow::Result<()> {
    let find = |names: &[&str]| names.iter().map(PathBuf::from).find(|path| path.is_file());
    let mut command = Command::new(crate::helper::pkexec());
    if file.extension().is_some_and(|extension| extension == "deb") {
      command.arg("/usr/bin/apt-get").args(["install", "-y"]);
    } else if let Some(dnf) = find(&["/usr/bin/dnf"]) {
      command.arg(dnf).args(["install", "-y"]);
    } else {
      command.arg("/usr/bin/rpm").arg("-U");
    }
    let output = command
      .arg(file)
      .stdin(Stdio::null())
      .output()
      .await
      .context("pkexec is needed to ask for administrator permission. Install the polkit package")?;
    // pkexec: 126 is a dismissed prompt, 127 is not authorized.
    anyhow::ensure!(!matches!(output.status.code(), Some(126 | 127)), super::DENIED);
    if !output.status.success() {
      log::error!(
        "The package manager failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
      );
      anyhow::bail!("The update could not be installed. Open the log for details");
    }
    Ok(())
  }
}

#[cfg(target_os = "macos")]
mod platform {
  use std::path::{Path, PathBuf};

  use anyhow::Context;
  use tokio::process::Command;

  // $1 is the installed app and $2 the new one. The old app is only removed
  // once the new one is in its place.
  const REPLACE: &str = r#"set -e
/bin/rm -rf "$1.new" "$1.old"
/usr/bin/ditto "$2" "$1.new"
/bin/mv "$1" "$1.old"
/bin/mv "$1.new" "$1" || { /bin/mv "$1.old" "$1"; exit 1; }
/bin/rm -rf "$1.old""#;

  // The paths are arguments, so nothing in them is interpreted as script.
  const ELEVATED: &str = r#"on run {replaceScript, installedApp, newApp}
  do shell script "/bin/sh -c " & (quoted form of replaceScript) & " replace " & (quoted form of installedApp) & " " & (quoted form of newApp) with prompt "GProtect needs administrator permission to install the update." with administrator privileges
end run"#;

  fn bundle() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?;
    let bundle = executable.ancestors().nth(3)?;
    (bundle.extension()? == "app").then(|| bundle.to_path_buf())
  }

  pub async fn package() -> Option<String> {
    let arch = match std::env::consts::ARCH {
      "aarch64" => "arm64",
      arch => arch,
    };
    bundle().map(|_| format!("_{arch}.dmg"))
  }

  pub async fn install(file: &Path) -> anyhow::Result<()> {
    let installed = bundle().context("GProtect is not running from an app bundle")?;
    // macOS runs a freshly downloaded app from a read-only copy until it is moved.
    anyhow::ensure!(
      !installed.starts_with("/Volumes") && !installed.to_string_lossy().contains("/AppTranslocation/"),
      "Move GProtect to the Applications folder first, then open it again"
    );
    let directory = file.parent().context("The update has no directory")?;
    let volume = directory.join("volume");
    run(
      Command::new("/usr/bin/hdiutil")
        .args(["attach", "-nobrowse", "-readonly", "-mountpoint"])
        .arg(&volume)
        .arg(file),
    )
    .await?;
    let new = directory.join("GProtect.app");
    let copied = run(
      Command::new("/usr/bin/ditto")
        .arg(volume.join("GProtect.app"))
        .arg(&new),
    )
    .await;
    let _ = run(Command::new("/usr/bin/hdiutil").args(["detach", "-force"]).arg(&volume)).await;
    copied?;
    run(
      Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&new),
    )
    .await?;
    replace(&installed, &new).await
  }

  async fn replace(installed: &Path, new: &Path) -> anyhow::Result<()> {
    let parent = installed.parent().context("The app has no directory")?;
    // Creating a file is the only test that covers every kind of permission.
    if tempfile::tempfile_in(parent).is_ok() {
      let mut command = Command::new("/bin/sh");
      command.args(["-c", REPLACE, "replace"]).arg(installed).arg(new);
      if run(&mut command).await.is_ok() {
        return Ok(());
      }
    }
    let mut command = Command::new("/usr/bin/osascript");
    command.args(["-e", ELEVATED, REPLACE]).arg(installed).arg(new);
    run(&mut command).await
  }

  async fn run(command: &mut Command) -> anyhow::Result<()> {
    let output = command.output().await?;
    if output.status.success() {
      return Ok(());
    }
    let message = String::from_utf8_lossy(&output.stderr);
    log::error!("{:?} failed: {}", command.as_std().get_program(), message.trim());
    // -128 is AppleScript's "user cancelled".
    anyhow::ensure!(!message.contains("(-128)"), super::DENIED);
    anyhow::bail!("The update could not be installed. Open the log for details")
  }

  #[cfg(test)]
  mod tests {
    use super::*;

    #[tokio::test]
    async fn the_new_app_takes_the_place_of_the_old_one() {
      let directory = tempfile::tempdir().unwrap();
      let app = |name: &str, content: &str| {
        let app = directory.path().join(name);
        std::fs::create_dir_all(app.join("Contents")).unwrap();
        std::fs::write(app.join("Contents/version"), content).unwrap();
        app
      };
      let installed = app("It's GProtect.app", "old");
      std::fs::write(installed.join("Contents/leftover"), "").unwrap();
      let new = app("new.app", "new");
      replace(&installed, &new).await.unwrap();
      assert_eq!(
        std::fs::read_to_string(installed.join("Contents/version")).unwrap(),
        "new"
      );
      assert!(!installed.join("Contents/leftover").exists());
      assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
    }
  }
}

#[cfg(windows)]
mod platform {
  use std::{io, os::windows::ffi::OsStrExt, path::Path, ptr};

  use windows_sys::Win32::{
    Foundation::ERROR_CANCELLED,
    UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
  };

  pub async fn package() -> Option<String> {
    // The uninstaller is there only when the installer put us here.
    let installed = std::env::current_exe().ok()?.with_file_name("uninstall.exe").is_file();
    let arch = match std::env::consts::ARCH {
      "x86_64" => "x64",
      "aarch64" => "arm64",
      _ => return None,
    };
    installed.then(|| format!("_{arch}-setup.exe"))
  }

  /// Starts the installer, which asks for administrator permission itself. It
  /// shows only its progress, replaces the app and starts it again.
  pub async fn install(file: &Path) -> anyhow::Result<()> {
    let wide = |text: &std::ffi::OsStr| text.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
    let program = wide(file.as_os_str());
    let started = tokio::task::spawn_blocking(move || {
      let verb = wide("open".as_ref());
      let parameters = wide("/P /R /UPDATE".as_ref());
      let code = unsafe {
        ShellExecuteW(
          ptr::null_mut(),
          verb.as_ptr(),
          program.as_ptr(),
          parameters.as_ptr(),
          ptr::null(),
          SW_SHOWNORMAL,
        )
      };
      // Not a real handle: anything above 32 means the program was started.
      if code as isize > 32 {
        Ok(())
      } else {
        Err(io::Error::last_os_error())
      }
    });
    match started.await? {
      Err(error) if error.raw_os_error() == Some(ERROR_CANCELLED as i32) => anyhow::bail!(super::DENIED),
      result => Ok(result?),
    }
  }
}

#[cfg(test)]
mod tests {
  use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
  };

  use super::*;

  fn asset(name: &str) -> Asset {
    Asset {
      name: name.into(),
      browser_download_url: String::new(),
      size: 3,
      digest: None,
    }
  }

  fn selected(tag: &str, current: &str, package: &str) -> Option<String> {
    let names = [
      "GProtect_1.10.0_amd64.deb",
      "GProtect_1.10.0_arm64.deb",
      "GProtect_1.10.0_arm64.dmg",
      "GProtect-1.10.0-1.x86_64.rpm",
      "GProtect_1.10.0_arm64-setup.exe",
      "GProtect_1.10.0_x64-setup.exe",
      "SHA256SUMS",
    ];
    let release = Release {
      tag_name: tag.into(),
      assets: names.map(asset).into(),
    };
    select(release, current, package).map(|update| update.asset.name)
  }

  #[test]
  fn offers_only_newer_releases_for_this_computer() {
    assert_eq!(
      selected("v1.10.0", "1.9.9", "_arm64.dmg").as_deref(),
      Some("GProtect_1.10.0_arm64.dmg")
    );
    assert_eq!(
      selected("v1.10.0", "1.9.9", ".x86_64.rpm").as_deref(),
      Some("GProtect-1.10.0-1.x86_64.rpm")
    );
    assert_eq!(
      selected("v1.10.0", "1.9.9", "_x64-setup.exe").as_deref(),
      Some("GProtect_1.10.0_x64-setup.exe")
    );
    for (tag, current, package) in [
      ("v1.10.0", "1.10.0", "_amd64.deb"),
      ("v1.10.0", "2.0.0", "_amd64.deb"),
      ("v1.10.0", "1.9.9", ".aarch64.rpm"),
      ("nightly", "1.9.9", "_amd64.deb"),
    ] {
      assert_eq!(selected(tag, current, package), None, "{tag} {current} {package}");
    }
  }

  async fn download(size: u64, digest: Option<&str>) -> anyhow::Result<PathBuf> {
    let server = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/file", server.local_addr()?);
    tokio::spawn(async move {
      let (mut stream, _) = server.accept().await.unwrap();
      let _ = stream.read(&mut [0; 4096]).await;
      let _ = stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
        .await;
    });
    let update = Update {
      version: "1.10.0".into(),
      asset: Asset {
        browser_download_url: url,
        size,
        digest: digest.map(Into::into),
        ..asset("../GProtect.deb")
      },
    };
    let directory = tempfile::tempdir()?;
    let client = gpapi::utils::request::client_builder().no_proxy().build()?;
    let path = update.download_with(client, directory.path(), |_| {}).await?;
    anyhow::ensure!(path == directory.path().join("GProtect.deb") && std::fs::read(&path)? == b"abc");
    Ok(path)
  }

  #[tokio::test]
  async fn a_file_that_does_not_match_its_checksum_is_refused() {
    const ABC: &str = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    download(3, Some(ABC)).await.unwrap();
    assert!(download(2, Some(ABC)).await.is_err());
    assert!(download(3, Some(&ABC.replace("ba78", "0000"))).await.is_err());
    assert!(download(3, None).await.is_err());
  }
}
