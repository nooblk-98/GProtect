//! The app's state, and the one task that drives a connection.
use std::{
  path::PathBuf,
  sync::{Arc, Mutex},
  time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Context;
use gpapi::error::{PortalError, ServerTlsErrorKind};
use gprotect_ipc::{FromHelper, ToHelper, TunnelInfo, TunnelRequest};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::{
  config::{Config, GatewayEntry, Mode, Server},
  helper::Helper,
  sign_in::{Prompt, SignIn, Update, is_cancelled},
  update::{self, UpdateState},
};

/// Time for the helper to log out and restore the network settings.
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(20);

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
    let view = View {
      servers: config.servers.clone(),
      version: env!("CARGO_PKG_VERSION"),
      ..View::default()
    };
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
    let view = {
      let mut inner = self.inner.lock().unwrap();
      change(&mut inner.config);
      if let Err(error) = inner.config.save(&self.config_path) {
        log::warn!("Could not save the settings: {error:#}");
      }
      inner.view.servers = inner.config.servers.clone();
      inner.view.clone()
    };
    self.publish(view);
  }

  pub fn connect(&self, address: &str, mode: Mode) {
    let cancel = CancellationToken::new();
    {
      let mut inner = self.inner.lock().unwrap();
      // Installing an update replaces the programs a connection needs.
      let installing = matches!(inner.view.update, UpdateState::Installing { .. });
      if inner.view.status != Status::Disconnected || installing {
        return;
      }
      // Claimed under the lock, so two clicks cannot start two connections.
      inner.view.status = Status::Connecting;
      inner.view.error = None;
      inner.cancel = Some(cancel.clone());
    }
    let mut server = Server::default();
    self.configure(|config| server = config.select(address, mode).clone());

    let app = self.clone();
    tauri::async_runtime::spawn(async move {
      let address = server.address.clone();
      let result = app.session(server, cancel).await;
      app.inner.lock().unwrap().answer = None;
      app.update(|view| {
        *view = View {
          servers: std::mem::take(&mut view.servers),
          version: view.version,
          update: std::mem::take(&mut view.update),
          error: match result {
            Err(error) if !is_cancelled(&error) => {
              log::error!("Connection to {address} failed: {error:#}");
              Some(failure(&error))
            }
            _ => None,
          },
          ..View::default()
        };
      });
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
      self.handle.request_restart();
    }
    Ok(())
  }

  async fn session(&self, server: Server, cancel: CancellationToken) -> anyhow::Result<()> {
    let hip = server.hip;
    let address = server.address.clone();
    let (updates, mut received) = mpsc::unbounded_channel();
    let sign_in = SignIn::new(server, updates, cancel.clone()).run();
    tokio::pin!(sign_in);
    let signed_in = loop {
      tokio::select! {
        biased;
        Some(update) = received.recv() => self.sign_in_update(&address, update),
        result = &mut sign_in => break result?,
      }
    };
    while let Ok(update) = received.try_recv() {
      self.sign_in_update(&address, update);
    }

    self.update(|view| {
      view.step = "Waiting for administrator permission".into();
      view.gateway = Some(signed_in.gateway.clone());
    });
    let started = tokio::select! {
      biased;
      _ = cancel.cancelled() => Err(gpapi::auth::AuthenticationCancelled.into()),
      result = Helper::start(&self.runtime_directory) => result,
    };
    let request = ToHelper::Start(TunnelRequest {
      gateway: signed_in.gateway.address.clone(),
      cookie: signed_in.cookie,
      host_id: signed_in.host_id,
      hip,
    });
    let started = match started {
      Ok(mut helper) => helper.send(&request).await.map(|()| helper),
      Err(error) => Err(error),
    };
    let helper = match started {
      Ok(helper) => {
        // OpenConnect now owns the gateway session and logs it out.
        signed_in.sessions.relinquish();
        helper
      }
      Err(error) => {
        signed_in.sessions.logout().await;
        return Err(error);
      }
    };
    self.update(|view| view.step = format!("Opening the tunnel to {}", signed_in.gateway.name));
    self.tunnel(helper, cancel).await
  }

  fn sign_in_update(&self, address: &str, update: Update) {
    match update {
      Update::Step(step) => self.update(|view| view.step = step),
      Update::Prompt(prompt, answer) => {
        self.inner.lock().unwrap().answer = Some(answer);
        self.update(|view| view.prompt = Some(prompt));
      }
      Update::Username(username) => self.configure(|config| {
        if let Some(server) = config.find(address) {
          server.username = username;
        }
      }),
      Update::Gateways(gateways) => self.configure(|config| {
        if let Some(server) = config.find(address) {
          server.gateways = gateways;
        }
      }),
    }
  }

  async fn tunnel(&self, mut helper: Helper, cancel: CancellationToken) -> anyhow::Result<()> {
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
          return Ok(());
        }
        message = helper.receive() => message?,
      };
      match message {
        None => anyhow::bail!("The VPN helper stopped unexpectedly"),
        Some(FromHelper::Ended { error: None }) => return Ok(()),
        Some(FromHelper::Ended { error: Some(error) }) => anyhow::bail!(error),
        Some(FromHelper::Log { level, message }) => log::info!("[tunnel {level}] {message}"),
        Some(FromHelper::Configured { info }) => self.update(|view| view.tunnel = info),
        Some(FromHelper::Connected) => self.update(|view| {
          view.status = Status::Connected;
          view.step.clear();
          view.connected_at.get_or_insert_with(unix_time);
        }),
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

fn unix_time() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .unwrap_or_default()
    .as_secs()
}

fn failure(error: &anyhow::Error) -> Failure {
  let kind = ServerTlsErrorKind::from_error(error);
  let message = match kind {
    Some(ServerTlsErrorKind::ClientCertificateRequired) => {
      "This server needs a client certificate, which GProtect does not support yet".into()
    }
    _ if matches!(error.downcast_ref(), Some(PortalError::NetworkError(_))) => {
      "Could not reach the server. Check the address and your internet connection".into()
    }
    _ => error.to_string(),
  };
  Failure {
    message,
    untrusted: kind == Some(ServerTlsErrorKind::Certificate),
  }
}
