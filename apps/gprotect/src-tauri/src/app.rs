//! The app's state, and the one task that drives a connection.
use std::{
  path::PathBuf,
  sync::{Arc, Mutex, MutexGuard},
  time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::Context;
use gpapi::{
  auth::AuthenticationCancelled,
  error::{PortalError, ServerTlsErrorKind},
  utils::base64,
};
use gprotect_ipc::{ClientIdentity, FromHelper, ToHelper, TunnelInfo, TunnelRequest};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tauri_plugin_autostart::ManagerExt;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::{
  config::{Config, GatewayEntry, Server},
  helper::Helper,
  sign_in::{Memory, Prompt, SignIn, SignedIn, Update, is_cancelled, is_rejection},
  update::{self, UpdateState},
};

/// Time for the helper to log out and restore the network settings.
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Pauses between attempts to sign in again. The last one repeats.
const RETRY_DELAYS: [u64; 5] = [2, 5, 10, 20, 30];

/// Attempts that fail although the server can be reached.
const MAX_FAILURES: usize = 3;

/// A tunnel that ends sooner than this counts as a failed attempt.
const STABLE_AFTER: Duration = Duration::from_secs(60);

const UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
  #[default]
  Disconnected,
  Connecting,
  Connected,
  Reconnecting,
  Disconnecting,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
  pub message: String,
  /// The server's certificate could not be verified; the user may accept it.
  pub untrusted: bool,
  /// The server wants a client certificate and none was chosen.
  pub needs_certificate: bool,
}

/// How a tunnel ended.
enum End {
  /// The user disconnected.
  Closed,
  /// It was open, so a new session may help.
  Lost(String),
  Failed(String),
}

/// Everything the window shows. The window renders it and keeps no state of
/// its own, so reopening it can never show something stale.
#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
  pub status: Status,
  pub step: String,
  pub prompt: Option<Prompt>,
  pub error: Option<Failure>,
  pub gateway: Option<GatewayEntry>,
  pub tunnel: TunnelInfo,
  /// Unix time in seconds.
  pub connected_at: Option<u64>,
  pub received: u64,
  pub sent: u64,
  pub servers: Vec<Server>,
  /// The id of the profile to connect with.
  pub selected: Option<u32>,
  pub auto_reconnect: bool,
  pub connect_at_start: bool,
  /// Whether the app starts with the computer.
  pub autostart: bool,
  pub version: &'static str,
  pub update: UpdateState,
}

#[derive(Default)]
struct Inner {
  config: Config,
  view: View,
  answer: Option<oneshot::Sender<Vec<String>>>,
  cancel: Option<CancellationToken>,
  update: Option<update::Update>,
}

#[derive(Clone)]
pub struct App {
  inner: Arc<Mutex<Inner>>,
  handle: AppHandle,
  config_path: PathBuf,
  runtime_directory: PathBuf,
  status: watch::Sender<Status>,
}

impl App {
  pub fn new(handle: AppHandle, config_path: PathBuf, runtime_directory: PathBuf) -> Self {
    let config = Config::load(&config_path);
    let mut view = View {
      autostart: handle.autolaunch().is_enabled().unwrap_or_else(|error| {
        log::warn!("Could not read the startup setting: {error}");
        false
      }),
      version: env!("CARGO_PKG_VERSION"),
      ..View::default()
    };
    view.show_config(&config);
    Self {
      inner: Arc::new(Mutex::new(Inner {
        config,
        view,
        ..Inner::default()
      })),
      handle,
      config_path,
      runtime_directory,
      status: watch::channel(Status::Disconnected).0,
    }
  }

  pub fn view(&self) -> View {
    self.inner.lock().unwrap().view.clone()
  }

  pub fn status(&self) -> watch::Receiver<Status> {
    self.status.subscribe()
  }

  fn update(&self, change: impl FnOnce(&mut View)) {
    let view = {
      let mut inner = self.inner.lock().unwrap();
      change(&mut inner.view);
      inner.view.clone()
    };
    self.publish(view);
  }

  fn publish(&self, view: View) {
    self.status.send_if_modified(|status| {
      let changed = *status != view.status;
      *status = view.status;
      changed
    });
    let _ = self.handle.emit("view", view);
  }

  pub fn configure(&self, change: impl FnOnce(&mut Config)) {
    let inner = self.inner.lock().unwrap();
    self.apply(inner, change);
  }

  /// Changes profiles, which must stay as they are while one is in use.
  pub fn configure_profiles<T>(&self, change: impl FnOnce(&mut Config) -> anyhow::Result<T>) -> anyhow::Result<T> {
    let mut inner = self.inner.lock().unwrap();
    anyhow::ensure!(inner.view.status == Status::Disconnected, "Disconnect the VPN first");
    // It may be about another profile, or about what is being corrected.
    inner.view.error = None;
    self.apply(inner, change)
  }

  fn apply<T>(&self, mut inner: MutexGuard<Inner>, change: impl FnOnce(&mut Config) -> T) -> T {
    let (result, view) = {
      let result = change(&mut inner.config);
      if let Err(error) = inner.config.save(&self.config_path) {
        log::warn!("Could not save the settings: {error:#}");
      }
      let Inner { config, view, .. } = &mut *inner;
      view.show_config(config);
      (result, view.clone())
    };
    drop(inner);
    self.publish(view);
    result
  }

  pub fn set_autostart(&self, enabled: bool) -> anyhow::Result<()> {
    let manager = self.handle.autolaunch();
    let result = if enabled { manager.enable() } else { manager.disable() };
    let autostart = manager.is_enabled().unwrap_or(false);
    self.update(|view| view.autostart = autostart);
    result.context("Could not change what starts with the computer")
  }

  /// Runs once, when the app starts. `background` means that the computer
  /// started it. Returns whether the window should be shown.
  pub fn started(&self, background: bool) -> bool {
    let config = self.inner.lock().unwrap().config.clone();
    if config.updating {
      self.configure(|config| config.updating = false);
      return true;
    }
    if background
      && config.connect_at_start
      && let Some(server) = config.current()
    {
      // The network may not be up yet.
      self.start(server.id, true);
    }
    !background
  }

  pub fn connect(&self, id: u32) {
    self.start(id, false);
  }

  /// `patient` waits for the network instead of failing without it.
  fn start(&self, id: u32, patient: bool) {
    let cancel = CancellationToken::new();
    let server = {
      let mut inner = self.inner.lock().unwrap();
      let Some(server) = inner.config.find(id).cloned() else {
        return;
      };
      // Installing an update replaces the programs a connection needs.
      let installing = matches!(inner.view.update, UpdateState::Installing { .. });
      if inner.view.status != Status::Disconnected || installing {
        return;
      }
      // Claimed under the lock, so two clicks cannot start two connections.
      inner.view.status = Status::Connecting;
      inner.view.error = None;
      inner.cancel = Some(cancel.clone());
      server
    };
    self.configure(|config| config.selected = Some(id));

    let app = self.clone();
    tauri::async_runtime::spawn(async move {
      let (address, has_certificate) = (server.address.clone(), server.certificate.is_some());
      let result = app.session(server, cancel, patient).await;
      app.inner.lock().unwrap().answer = None;
      app.update(|view| {
        view.reset(Status::Disconnected);
        view.error = match result {
          Err(error) if !is_cancelled(&error) => {
            log::error!("Connection to {address} failed: {error:#}");
            Some(failure(&error, has_certificate))
          }
          _ => None,
        };
      });
      if app.view().error.is_some() {
        crate::show_window(&app.handle);
      }
    });
  }

  pub fn disconnect(&self) {
    let cancel = self.inner.lock().unwrap().cancel.clone();
    if let Some(cancel) = cancel {
      cancel.cancel();
    }
  }

  /// `None` cancels the sign-in.
  pub fn answer(&self, values: Option<Vec<String>>) {
    let answer = self.inner.lock().unwrap().answer.take();
    self.update(|view| view.prompt = None);
    if let (Some(answer), Some(values)) = (answer, values) {
      let _ = answer.send(values);
    }
  }

  /// Looks for a newer release now and then, for as long as the app runs.
  pub async fn watch_for_updates(self) {
    loop {
      self.check_for_updates().await;
      tokio::time::sleep(UPDATE_CHECK_INTERVAL).await;
    }
  }

  pub async fn check_for_updates(&self) {
    {
      let mut inner = self.inner.lock().unwrap();
      if matches!(
        inner.view.update,
        UpdateState::Checking | UpdateState::Downloading { .. } | UpdateState::Installing { .. }
      ) {
        return;
      }
      inner.view.update = UpdateState::Checking;
    }
    self.update(|_| {});
    let state = match update::check().await {
      Ok(Some(update)) => {
        let version = update.version.clone();
        log::info!("GProtect {version} is available");
        self.inner.lock().unwrap().update = Some(update);
        UpdateState::Available { version, error: None }
      }
      Ok(None) => UpdateState::UpToDate,
      Err(error) => {
        log::warn!("Could not check for updates: {error:#}");
        UpdateState::CheckFailed
      }
    };
    self.update(|view| view.update = state);
  }

  /// Downloads and installs the available update, then restarts the app.
  pub async fn install_update(&self) {
    let update = {
      let mut inner = self.inner.lock().unwrap();
      let UpdateState::Available { version, .. } = &inner.view.update else {
        return;
      };
      let version = version.clone();
      inner.view.update = UpdateState::Downloading { version, percent: 0 };
      inner.update.clone()
    };
    self.update(|_| {});
    let Some(update) = update else { return };
    if let Err(error) = self.run_update(&update).await {
      log::error!("The update failed: {error:#}");
      self.update(|view| {
        view.update = UpdateState::Available {
          version: update.version,
          error: Some(error.to_string()),
        }
      });
    }
  }

  async fn run_update(&self, update: &update::Update) -> anyhow::Result<()> {
    let directory = tempfile::Builder::new().prefix("gprotect-update-").tempdir()?;
    let file = update
      .download(directory.path(), |percent| {
        self.update(|view| {
          view.update = UpdateState::Downloading {
            version: update.version.clone(),
            percent,
          }
        })
      })
      .await?;
    self.update(|view| {
      view.update = UpdateState::Installing {
        version: update.version.clone(),
      }
    });
    // From here on no new connection can start, so this wait is final.
    self.disconnect();
    let mut status = self.status();
    tokio::time::timeout(
      DISCONNECT_TIMEOUT + Duration::from_secs(5),
      status.wait_for(|status| *status == Status::Disconnected),
    )
    .await
    .context("The VPN is taking too long to disconnect")??;
    update::install(&file).await?;
    log::info!("Installed GProtect {}", update.version);
    if cfg!(windows) {
      // The installer is still running from there, and starts the app again.
      let _ = directory.keep();
      self.handle.exit(0);
    } else {
      drop(directory);
      // The app gets the same arguments again, also those for starting hidden.
      self.configure(|config| config.updating = true);
      self.handle.request_restart();
    }
    Ok(())
  }

  /// Signs in and keeps the tunnel open until the user disconnects.
  async fn session(&self, server: Server, cancel: CancellationToken, patient: bool) -> anyhow::Result<()> {
    let mut memory = Memory::default();
    let mut helper = None;
    let mut retrying = patient;
    let mut failures = 0;
    let mut attempt = 0;
    loop {
      let error = match self.attempt(&server, &mut memory, &mut helper, &cancel).await {
        Ok((End::Closed, _)) => return Ok(()),
        Ok((End::Lost(message), lasted)) => {
          if !self.inner.lock().unwrap().config.auto_reconnect {
            anyhow::bail!(message);
          }
          retrying = true;
          if lasted >= STABLE_AFTER {
            (failures, attempt) = (0, 0);
          }
          self.update(|view| view.reset(Status::Reconnecting));
          failures += 1;
          anyhow::anyhow!(message)
        }
        Ok((End::Failed(message), _)) => {
          failures += 1;
          anyhow::anyhow!(message)
        }
        Err(error) if is_cancelled(&error) => return Err(error),
        Err(error) => {
          if !is_offline(&error) {
            // Repeating this would ask the user for the same things again.
            failures = if memory.asked { MAX_FAILURES } else { failures + 1 };
          }
          error
        }
      };
      if !retrying || failures >= MAX_FAILURES {
        return Err(error);
      }
      let delay = RETRY_DELAYS[attempt.min(RETRY_DELAYS.len() - 1)];
      attempt += 1;
      log::info!("Trying again in {delay} seconds: {error:#}");
      if is_offline(&error) {
        self.update(|view| view.step = "Waiting for the network".into());
      }
      tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(AuthenticationCancelled.into()),
        _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
      }
    }
  }

  /// One sign-in and its tunnel. Returns how the tunnel ended and how long it was open.
  async fn attempt(
    &self,
    server: &Server,
    memory: &mut Memory,
    helper: &mut Option<Helper>,
    cancel: &CancellationToken,
  ) -> anyhow::Result<(End, Duration)> {
    let signed_in = self.sign_in(server.clone(), memory, cancel).await?;
    let persistent = self.inner.lock().unwrap().config.auto_reconnect;
    if !persistent {
      *memory = Memory::default();
    }
    let gateway = signed_in.gateway;
    self.update(|view| view.gateway = Some(gateway.clone()));
    let request = ToHelper::Start(TunnelRequest {
      gateway: gateway.address,
      cookie: signed_in.cookie,
      host_id: signed_in.host_id,
      hip: server.hip,
      persistent,
      identity: signed_in.identity.map(|identity| ClientIdentity {
        certificate: base64::encode(identity.certificate_data()),
        key: identity.key_data().map(base64::encode),
        password: identity.key_password().map(str::to_string),
      }),
    });
    if let Err(error) = self.request_tunnel(helper, &request, cancel).await {
      signed_in.sessions.logout().await;
      return Err(error);
    }
    // OpenConnect now owns the gateway session and logs it out.
    signed_in.sessions.relinquish();
    self.update(|view| view.step = format!("Opening the tunnel to {}", gateway.name));
    let helper = helper.as_mut().context("The VPN helper is not running")?;
    self.tunnel(helper, cancel).await
  }

  async fn sign_in(&self, server: Server, memory: &mut Memory, cancel: &CancellationToken) -> anyhow::Result<SignedIn> {
    let id = server.id;
    let (updates, mut received) = mpsc::unbounded_channel();
    let sign_in = SignIn::new(server, memory, updates, cancel.clone()).run();
    tokio::pin!(sign_in);
    let signed_in = loop {
      tokio::select! {
        biased;
        Some(update) = received.recv() => self.sign_in_update(id, update),
        result = &mut sign_in => break result?,
      }
    };
    while let Ok(update) = received.try_recv() {
      self.sign_in_update(id, update);
    }
    Ok(signed_in)
  }

  /// Uses the helper that is already running, so that reconnecting does not
  /// need the administrator's permission again.
  async fn request_tunnel(
    &self,
    helper: &mut Option<Helper>,
    request: &ToHelper,
    cancel: &CancellationToken,
  ) -> anyhow::Result<()> {
    if let Some(running) = helper {
      match running.send(request).await {
        Ok(()) => return Ok(()),
        Err(error) => log::warn!("The VPN helper is gone and has to start again: {error:#}"),
      }
    }
    self.update(|view| view.step = "Waiting for administrator permission".into());
    let mut started = tokio::select! {
      biased;
      _ = cancel.cancelled() => return Err(AuthenticationCancelled.into()),
      result = Helper::start(&self.runtime_directory) => result?,
    };
    started.send(request).await?;
    *helper = Some(started);
    Ok(())
  }

  fn sign_in_update(&self, id: u32, update: Update) {
    match update {
      Update::Step(step) => self.update(|view| view.step = step),
      Update::Prompt(prompt, answer) => {
        self.inner.lock().unwrap().answer = Some(answer);
        self.update(|view| view.prompt = Some(prompt));
        // It may be hidden while the VPN reconnects.
        crate::show_window(&self.handle);
      }
      Update::Username(username) => self.configure(|config| {
        if let Some(server) = config.find(id) {
          server.username = username;
        }
      }),
      Update::Gateways(gateways) => self.configure(|config| {
        if let Some(server) = config.find(id) {
          server.gateways = gateways;
        }
      }),
    }
  }

  async fn tunnel(&self, helper: &mut Helper, cancel: &CancellationToken) -> anyhow::Result<(End, Duration)> {
    let mut opened = None;
    let lasted = |opened: Option<Instant>| opened.map(|opened| opened.elapsed()).unwrap_or_default();
    loop {
      let message = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
          self.update(|view| view.status = Status::Disconnecting);
          let _ = helper.send(&ToHelper::Disconnect).await;
          let closed = tokio::time::timeout(DISCONNECT_TIMEOUT, async {
            while let Ok(Some(message)) = helper.receive().await {
              if let FromHelper::Log { level, message } = message {
                log::info!("[tunnel {level}] {message}");
              }
            }
          });
          anyhow::ensure!(closed.await.is_ok(), "The VPN is taking too long to disconnect");
          return Ok((End::Closed, lasted(opened)));
        }
        message = helper.receive() => message?,
      };
      match message {
        None => anyhow::bail!("The VPN helper stopped unexpectedly"),
        Some(FromHelper::Ended { error, lost }) => {
          let end = match error {
            None => End::Closed,
            Some(error) if lost => End::Lost(error),
            Some(error) => End::Failed(error),
          };
          return Ok((end, lasted(opened)));
        }
        Some(FromHelper::Log { level, message }) => log::info!("[tunnel {level}] {message}"),
        Some(FromHelper::Configured { info }) => self.update(|view| view.tunnel = info),
        Some(FromHelper::Connected) => {
          opened.get_or_insert_with(Instant::now);
          self.update(|view| {
            view.status = Status::Connected;
            view.step.clear();
            view.connected_at.get_or_insert_with(unix_time);
          });
        }
        Some(FromHelper::Reconnecting) => self.update(|view| view.status = Status::Reconnecting),
        Some(FromHelper::Statistics { received, sent }) => self.update(|view| {
          view.received = received;
          view.sent = sent;
        }),
        Some(FromHelper::Hello { .. }) => {}
      }
    }
  }
}

impl View {
  fn show_config(&mut self, config: &Config) {
    self.servers = config.servers.clone();
    self.selected = config.current().map(|server| server.id);
    self.auto_reconnect = config.auto_reconnect;
    self.connect_at_start = config.connect_at_start;
  }

  /// Forget the connection, but not the settings.
  fn reset(&mut self, status: Status) {
    *self = View {
      status,
      servers: std::mem::take(&mut self.servers),
      selected: self.selected,
      auto_reconnect: self.auto_reconnect,
      connect_at_start: self.connect_at_start,
      autostart: self.autostart,
      version: self.version,
      update: std::mem::take(&mut self.update),
      ..View::default()
    };
  }
}

/// Whether trying again later may help, because the server was not reached.
/// That includes a certificate that can't be verified: many Wi-Fi networks
/// answer for every server until the user has signed in to them.
fn is_offline(error: &anyhow::Error) -> bool {
  !is_cancelled(error)
    && !is_rejection(error)
    && ServerTlsErrorKind::from_error(error) != Some(ServerTlsErrorKind::ClientCertificateRequired)
}

fn unix_time() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .unwrap_or_default()
    .as_secs()
}

fn failure(error: &anyhow::Error, has_certificate: bool) -> Failure {
  let kind = ServerTlsErrorKind::from_error(error);
  // With a certificate chosen, the error itself says that it was not accepted.
  let needs_certificate = kind == Some(ServerTlsErrorKind::ClientCertificateRequired) && !has_certificate;
  let message = if needs_certificate {
    "This server needs a client certificate".into()
  } else if matches!(error.downcast_ref(), Some(PortalError::NetworkError(_))) {
    "Could not reach the server. Check the address and your internet connection".into()
  } else {
    error.to_string()
  };
  Failure {
    message,
    untrusted: kind == Some(ServerTlsErrorKind::Certificate),
    needs_certificate,
  }
}
