//! GProtect's tunnel helper. It is the only part that runs as administrator:
//! it opens the tunnel for a session the window has already signed in to, and
//! closes it when told to or when the window goes away.
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::{
  io::{BufReader, Write},
  net::{Ipv4Addr, TcpStream},
  path::PathBuf,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
  },
  thread,
  time::Duration,
};

use anyhow::Context;
use gpapi::os_profile::{OsProfile, desktop::runtime_client_os};
use gprotect_ipc::{Bootstrap, FromHelper, ToHelper, TunnelInfo, TunnelRequest, encode, receive};
use openconnect::{HipSource, Vpn, VpnBuilder, tunnel::Event};

const STATISTICS_INTERVAL: Duration = Duration::from_secs(2);
/// Matches the retry window of the command-line client.
const RECONNECT_TIMEOUT_SECS: u32 = 300;

#[derive(Clone)]
struct Window(Arc<Mutex<TcpStream>>);

impl Window {
  fn send(&self, message: &FromHelper) {
    // A failed write means the window is gone; the reader thread sees that too.
    if let Ok(line) = encode(message) {
      let _ = self.0.lock().unwrap().write_all(&line);
    }
  }
}

impl log::Log for Window {
  fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
    metadata.level() <= log::Level::Info
  }

  fn log(&self, record: &log::Record<'_>) {
    if self.enabled(record.metadata()) {
      self.send(&FromHelper::Log {
        level: record.level().to_string(),
        message: record.args().to_string(),
      });
    }
  }

  fn flush(&self) {}
}

fn main() {
  if let Err(error) = run() {
    eprintln!("gprotect-tunnel: {error:#}");
    std::process::exit(1);
  }
}

fn run() -> anyhow::Result<()> {
  let mut arguments = std::env::args_os().skip(1);
  let session = match (arguments.next(), arguments.next(), arguments.next()) {
    (Some(flag), Some(path), None) if flag == "--session" => PathBuf::from(path),
    _ => anyhow::bail!("This program is started by GProtect and is not meant to be run directly"),
  };
  let bootstrap = Bootstrap::read(&session).context("Could not read the session file")?;
  let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, bootstrap.port)).context("GProtect is not running")?;
  stream.set_nodelay(true)?;
  let mut reader = BufReader::new(stream.try_clone()?);
  let window = Window(Arc::new(Mutex::new(stream)));
  window.send(&FromHelper::Hello { token: bootstrap.token });
  let request = match receive::<ToHelper>(&mut reader)? {
    Some(ToHelper::Start(request)) => request,
    // The window cancelled before the administrator prompt was answered.
    Some(ToHelper::Disconnect) | None => return Ok(()),
  };

  log::set_boxed_logger(Box::new(window.clone())).expect("no other logger is installed");
  log::set_max_level(log::LevelFilter::Info);

  let error = open_tunnel(&window, reader, request)
    .err()
    .map(|error| format!("{error:#}"));
  window.send(&FromHelper::Ended { error });
  Ok(())
}

fn open_tunnel(window: &Window, mut reader: BufReader<TcpStream>, request: TunnelRequest) -> anyhow::Result<()> {
  let profile = gpapi::os_profile::desktop::collect_profile(
    OsProfile::builder(runtime_client_os()),
    Some(request.host_id.as_str()),
  );
  let hip = if request.hip {
    hip_generator(profile.clone())
  } else {
    HipSource::Disabled
  };
  let vpn = network_builder(Vpn::builder(&request.gateway, &request.cookie))?
    .user_agent(Some(profile.user_agent().to_string()))
    .os(Some(profile.client_os().to_openconnect_os().to_string()))
    .os_version(Some(profile.os_version().to_string()))
    .client_version(Some(profile.client_version().to_string()))
    .host_id(Some(profile.host_identity().host_id().to_string()))
    .hip_source(hip)
    .reconnect_timeout(RECONNECT_TIMEOUT_SECS)
    .build()?;
  let vpn = Arc::new(vpn);
  let requested = Arc::new(AtomicBool::new(false));

  let disconnect = {
    let (vpn, requested) = (vpn.clone(), requested.clone());
    move || {
      requested.store(true, Ordering::SeqCst);
      vpn.disconnect();
    }
  };
  ctrlc::set_handler(disconnect.clone())?;
  thread::spawn(move || {
    // Anything other than another start, including a lost window, ends the tunnel.
    while let Ok(Some(ToHelper::Start(_))) = receive::<ToHelper>(&mut reader) {}
    disconnect();
  });

  let events = window.clone();
  vpn.set_tunnel_observer(move |event| {
    let message = match event {
      Event::Configuration(Some(configuration)) => FromHelper::Configured {
        info: TunnelInfo {
          interface: configuration.interface,
          ip: configuration.ipv4.or(configuration.ipv6),
          dns: configuration.dns.items,
        },
      },
      Event::Reconnecting => FromHelper::Reconnecting,
      Event::Reconnected => FromHelper::Connected,
      Event::Statistics(statistics) => FromHelper::Statistics {
        received: statistics.received_bytes,
        sent: statistics.sent_bytes,
      },
      _ => return,
    };
    events.send(&message);
  });

  let (stop_statistics, stopped) = mpsc::channel::<()>();
  let statistics = {
    let vpn = vpn.clone();
    thread::spawn(move || {
      while stopped.recv_timeout(STATISTICS_INTERVAL) == Err(mpsc::RecvTimeoutError::Timeout) {
        let _ = vpn.request_statistics();
      }
    })
  };

  let established = Arc::new(AtomicBool::new(false));
  let (connected, window) = (established.clone(), window.clone());
  let status = vpn.connect(move |_| {
    connected.store(true, Ordering::SeqCst);
    window.send(&FromHelper::Connected);
  });
  drop(stop_statistics);
  let _ = statistics.join();
  vpn.clear_tunnel_observer();

  outcome(
    status,
    requested.load(Ordering::SeqCst),
    established.load(Ordering::SeqCst),
  )
}

fn outcome(status: i32, requested: bool, established: bool) -> anyhow::Result<()> {
  if status == 0 || requested {
    return Ok(());
  }
  if established {
    anyhow::bail!("The VPN connection was lost");
  }
  anyhow::bail!("The gateway did not open the VPN tunnel (code {status})")
}

fn hip_generator(profile: OsProfile) -> HipSource {
  HipSource::Generator(Arc::new(move |request, control| {
    let input = gphip::ReportInput {
      profile: profile.clone(),
      context: gphip::ReportContext::Connected {
        cookie: request.cookie.clone(),
        client_ip: request.client_ip.clone(),
        client_ipv6: request.client_ipv6.clone(),
        md5: request.md5.clone(),
      },
    };
    gphip::generate_report_with_control(&input, &|| control.check())
      .map_err(|error| error.downcast::<std::io::Error>().unwrap_or_else(std::io::Error::other))
  }))
}

/// The bundled script sits beside this program, in a directory only
/// administrators can change. The environment is never consulted.
#[cfg(all(unix, not(target_os = "macos")))]
fn network_builder(builder: VpnBuilder) -> anyhow::Result<VpnBuilder> {
  let script = std::env::current_exe()?.canonicalize()?.with_file_name("vpnc-script");
  #[cfg(debug_assertions)]
  let script = if script.is_file() {
    script
  } else {
    PathBuf::from(concat!(
      env!("CARGO_MANIFEST_DIR"),
      "/../../../packaging/files/usr/libexec/gpclient/vpnc-script"
    ))
    .canonicalize()?
  };
  Ok(
    builder.script_path(
      script
        .to_str()
        .context("The installation path is not valid UTF-8")?
        .to_string(),
    ),
  )
}

#[cfg(target_os = "macos")]
fn network_builder(builder: VpnBuilder) -> anyhow::Result<VpnBuilder> {
  Ok(builder.network_configuration_handler(|configuration| {
    gpvpnc::macos::configure_network(&configuration.reason, &configuration.environment)
  }))
}

#[cfg(windows)]
fn network_builder(builder: VpnBuilder) -> anyhow::Result<VpnBuilder> {
  // Separate from GP Connect's own recovery journal, so both can be installed.
  const RECOVERY_KEY: &str = r"SOFTWARE\GProtect\NetworkRecovery";
  gpvpnc::windows::recover(RECOVERY_KEY).context("Could not clean up after an earlier connection")?;
  let network = Mutex::new(gpvpnc::windows::NetworkConfigurator::new(RECOVERY_KEY)?);
  Ok(builder.network_configuration_handler(move |configuration| {
    network
      .lock()
      .map_err(|_| std::io::Error::other("Windows network state is unavailable"))?
      .configure(&configuration.reason, &configuration.environment)
  }))
}

#[cfg(test)]
mod tests {
  use super::outcome;

  #[test]
  fn only_an_unrequested_exit_is_an_error() {
    assert!(outcome(0, false, true).is_ok());
    assert!(outcome(-4, true, true).is_ok());
    assert!(outcome(-1, false, true).unwrap_err().to_string().contains("lost"));
    assert!(
      outcome(1, false, false)
        .unwrap_err()
        .to_string()
        .contains("did not open")
    );
  }
}
