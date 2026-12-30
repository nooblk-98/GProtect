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
  time::{Duration, SystemTime},
};

use anyhow::Context;
use gpapi::{
  os_profile::{OsProfile, desktop::runtime_client_os},
  utils::{
    base64,
    request::{ClientIdentity, ClientIdentityFiles},
  },
};
use gprotect_ipc::{Bootstrap, FromHelper, ToHelper, TunnelInfo, TunnelRequest, encode, receive};
use openconnect::{HipSource, Vpn, VpnBuilder, tunnel::Event};

const STATISTICS_INTERVAL: Duration = Duration::from_secs(2);
/// Matches the retry window of the command-line client.
const RECONNECT_TIMEOUT_SECS: u32 = 300;
/// OpenConnect waits ever longer between attempts. A persistent tunnel starts
/// over this often, so it is back soon after the network is.
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
/// After this long the gateway has probably ended the session.
const GIVE_UP_AFTER: Duration = Duration::from_secs(RECONNECT_TIMEOUT_SECS as u64);
/// What OpenConnect logs when the gateway no longer accepts the session. It
/// keeps trying after this answer, but that never helps.
const REFUSED: &str = "Unexpected 512 result from server";
/// Statistics that come this late mean the computer was asleep.
const SLEEP_THRESHOLD: Duration = Duration::from_secs(15);

#[derive(Clone)]
struct Window {
  stream: Arc<Mutex<TcpStream>>,
  refused: Arc<AtomicBool>,
}

impl Window {
  fn send(&self, message: &FromHelper) {
    // A failed write means the window is gone; the reader thread sees that too.
    if let Ok(line) = encode(message) {
      let _ = self.stream.lock().unwrap().write_all(&line);
    }
  }
}

impl log::Log for Window {
  fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
    metadata.level() <= log::Level::Info
  }

  fn log(&self, record: &log::Record<'_>) {
    if self.enabled(record.metadata()) {
      let message = record.args().to_string();
      if message.starts_with(REFUSED) {
        self.refused.store(true, Ordering::SeqCst);
      }
      self.send(&FromHelper::Log {
        level: record.level().to_string(),
        message,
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
  let window = Window {
    stream: Arc::new(Mutex::new(stream)),
    refused: Arc::default(),
  };
  window.send(&FromHelper::Hello { token: bootstrap.token });
  log::set_boxed_logger(Box::new(window.clone())).expect("no other logger is installed");
  log::set_max_level(log::LevelFilter::Info);

  let current = Arc::new(Current::default());
  ctrlc::set_handler({
    let current = current.clone();
    move || current.close()
  })?;
  let (requests, starts) = mpsc::channel();
  thread::spawn({
    let current = current.clone();
    move || {
      // Anything other than another start, including a lost window, ends the tunnel.
      while let Ok(Some(ToHelper::Start(request))) = receive::<ToHelper>(&mut reader) {
        let _ = requests.send(request);
      }
      current.close();
    }
  });

  // Ends when the reader above does.
  for request in starts {
    if current.is_closed() {
      break;
    }
    let ended = match prepare(request) {
      Ok(tunnel) => open_tunnel(&window, &current, tunnel),
      Err(error) => FromHelper::Ended {
        error: Some(format!("{error:#}")),
        lost: false,
      },
    };
    window.send(&ended);
  }
  Ok(())
}

/// The tunnel that is open now, if any, and whether the helper should stop.
#[derive(Default)]
struct Current {
  closed: AtomicBool,
  vpn: Mutex<Option<Arc<Vpn>>>,
}

impl Current {
  fn close(&self) {
    let vpn = self.vpn.lock().unwrap();
    self.closed.store(true, Ordering::SeqCst);
    if let Some(vpn) = &*vpn {
      vpn.disconnect();
    }
  }

  fn is_closed(&self) -> bool {
    self.closed.load(Ordering::SeqCst)
  }

  fn set(&self, vpn: Option<Arc<Vpn>>) {
    let mut current = self.vpn.lock().unwrap();
    if let Some(vpn) = &vpn
      && self.is_closed()
    {
      // Told to stop before the tunnel opened. Connecting now ends at once.
      vpn.disconnect();
    }
    *current = vpn;
  }
}

struct Tunnel {
  vpn: Arc<Vpn>,
  persistent: bool,
  /// Deleted when the tunnel has ended.
  _identity: Option<ClientIdentityFiles>,
}

fn prepare(request: TunnelRequest) -> anyhow::Result<Tunnel> {
  let profile = gpapi::os_profile::desktop::collect_profile(
    OsProfile::builder(runtime_client_os()),
    Some(request.host_id.as_str()),
  );
  let hip = if request.hip {
    hip_generator(profile.clone())
  } else {
    HipSource::Disabled
  };
  // OpenConnect reads the certificate from files, which only administrators can open.
  let identity = request.identity.map(load_identity).transpose()?;
  let files = identity
    .as_ref()
    .map(|identity| identity.write_files(None))
    .transpose()?;
  let vpn = network_builder(Vpn::builder(&request.gateway, &request.cookie))?
    .certificate(files.as_ref().map(|files| files.certificate().to_string()))
    .sslkey(files.as_ref().and_then(|files| files.key()).map(str::to_string))
    .key_password(
      identity
        .as_ref()
        .and_then(|identity| identity.key_password())
        .map(str::to_string),
    )
    .user_agent(Some(profile.user_agent().to_string()))
    .os(Some(profile.client_os().to_openconnect_os().to_string()))
    .os_version(Some(profile.os_version().to_string()))
    .client_version(Some(profile.client_version().to_string()))
    .host_id(Some(profile.host_identity().host_id().to_string()))
    .hip_source(hip)
    .reconnect_timeout(RECONNECT_TIMEOUT_SECS)
    .build()?;
  Ok(Tunnel {
    vpn: Arc::new(vpn),
    persistent: request.persistent,
    _identity: files,
  })
}

/// Runs the tunnel to its end and says how it ended.
fn open_tunnel(window: &Window, current: &Current, tunnel: Tunnel) -> FromHelper {
  let vpn = tunnel.vpn.clone();
  current.set(Some(vpn.clone()));
  let established = Arc::new(AtomicBool::new(false));
  let reconnecting = Arc::new(AtomicBool::new(false));

  let (events, dropped) = (window.clone(), reconnecting.clone());
  vpn.set_tunnel_observer(move |event| {
    let message = match event {
      Event::Configuration(Some(configuration)) => FromHelper::Configured {
        info: TunnelInfo {
          interface: configuration.interface,
          ip: configuration.ipv4.or(configuration.ipv6),
          dns: configuration.dns.items,
        },
      },
      Event::Reconnecting => {
        events.refused.store(false, Ordering::SeqCst);
        dropped.store(true, Ordering::SeqCst);
        FromHelper::Reconnecting
      }
      Event::Reconnected => {
        dropped.store(false, Ordering::SeqCst);
        FromHelper::Connected
      }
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
    let (vpn, established, persistent) = (vpn.clone(), established.clone(), tunnel.persistent);
    let refused = window.refused.clone();
    thread::spawn(move || {
      let mut watch = Watch::new(SystemTime::now());
      while stopped.recv_timeout(STATISTICS_INTERVAL) == Err(mpsc::RecvTimeoutError::Timeout) {
        let _ = vpn.request_statistics();
        if !persistent || !established.load(Ordering::SeqCst) {
          continue;
        }
        let reconnecting = reconnecting.load(Ordering::SeqCst);
        match watch.tick(SystemTime::now(), reconnecting, refused.load(Ordering::SeqCst)) {
          Action::Wait => {}
          Action::Retry => {
            log::info!("Connecting to the gateway again");
            vpn.reconnect();
          }
          Action::GiveUp => {
            log::info!("The session with the gateway has ended");
            vpn.disconnect();
            break;
          }
        }
      }
    })
  };

  let (connected, window) = (established.clone(), window.clone());
  let status = vpn.connect(move |_| {
    connected.store(true, Ordering::SeqCst);
    window.send(&FromHelper::Connected);
  });
  drop(stop_statistics);
  let _ = statistics.join();
  vpn.clear_tunnel_observer();
  current.set(None);

  outcome(status, current.is_closed(), established.load(Ordering::SeqCst))
}

fn outcome(status: i32, requested: bool, established: bool) -> FromHelper {
  let failed = status != 0 && !requested;
  FromHelper::Ended {
    error: failed.then(|| {
      if established {
        "The VPN connection was lost".into()
      } else {
        format!("The gateway did not open the VPN tunnel (code {status})")
      }
    }),
    lost: failed && established,
  }
}

/// Helps a persistent tunnel along when its connection drops.
struct Watch {
  /// The latest tick.
  seen: SystemTime,
  /// The latest attempt this asked for.
  tried: SystemTime,
  /// The latest moment that the tunnel worked, or the computer woke up.
  worked: SystemTime,
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
  Wait,
  Retry,
  /// End the tunnel, so that the window signs in again.
  GiveUp,
}

impl Watch {
  fn new(now: SystemTime) -> Self {
    Self {
      seen: now,
      tried: now,
      worked: now,
    }
  }

  fn tick(&mut self, now: SystemTime, reconnecting: bool, refused: bool) -> Action {
    // A clock that was set back counts as no time at all.
    let since = |earlier| now.duration_since(earlier).unwrap_or_default();
    let slept = since(self.seen) >= SLEEP_THRESHOLD;
    self.seen = now;
    if slept || !reconnecting {
      self.worked = now;
    }
    let action = if slept {
      Action::Retry
    } else if reconnecting && (refused || since(self.worked) >= GIVE_UP_AFTER) {
      Action::GiveUp
    } else if reconnecting && since(self.tried) >= RETRY_INTERVAL {
      Action::Retry
    } else {
      Action::Wait
    };
    if action != Action::Wait || !reconnecting {
      self.tried = now;
    }
    action
  }
}

fn load_identity(identity: gprotect_ipc::ClientIdentity) -> anyhow::Result<ClientIdentity> {
  let key = identity.key.map(|key| base64::decode_to_vec(&key)).transpose()?;
  ClientIdentity::from_data(
    base64::decode_to_vec(&identity.certificate)?.into(),
    key.map(Into::into),
    identity.password.as_deref(),
  )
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
  use std::time::{Duration, SystemTime};

  use gprotect_ipc::FromHelper;

  use super::{Action, Watch, outcome};

  #[test]
  fn only_an_unrequested_exit_is_an_error() {
    let ended = |status, requested, established| match outcome(status, requested, established) {
      FromHelper::Ended { error, lost } => (error.unwrap_or_default(), lost),
      other => panic!("unexpected message: {other:?}"),
    };
    assert_eq!(ended(0, false, true), (String::new(), false));
    assert_eq!(ended(-4, true, true), (String::new(), false));
    assert_eq!(ended(-1, false, true), ("The VPN connection was lost".into(), true));
    let (error, lost) = ended(1, false, false);
    assert!(error.contains("did not open") && !lost);
  }

  #[test]
  fn tries_after_sleep_and_regularly_without_a_network_for_five_minutes() {
    let start = SystemTime::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    let mut watch = Watch::new(start);
    assert_eq!(watch.tick(at(2), false, false), Action::Wait);
    // Asleep for an hour.
    assert_eq!(watch.tick(at(3602), false, false), Action::Retry);
    let actions: Vec<_> = (3604..=3902)
      .step_by(2)
      .map(|now| (now, watch.tick(at(now), true, false)))
      .filter(|(_, action)| *action != Action::Wait)
      .collect();
    assert_eq!(actions.len(), 10);
    assert_eq!(actions[..2], [(3632, Action::Retry), (3662, Action::Retry)]);
    assert_eq!(actions[9], (3902, Action::GiveUp));
    // The clock was set back.
    assert_eq!(watch.tick(at(10), false, false), Action::Wait);
  }

  #[test]
  fn a_refused_session_is_given_up_at_once() {
    let now = SystemTime::now();
    let mut watch = Watch::new(now);
    assert_eq!(watch.tick(now, false, true), Action::Wait);
    assert_eq!(watch.tick(now, true, true), Action::GiveUp);
  }
}
