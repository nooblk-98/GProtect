#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod config;
mod helper;
mod sign_in;
mod update;

use std::{fs::OpenOptions, io::Write, path::PathBuf, time::Duration};

use anyhow::Context;
use app::{App, Status, View};
use config::{Mode, clean_address};
use tauri::{
  AppHandle, Manager, RunEvent, State, WindowEvent,
  menu::{Menu, MenuItem},
  tray::TrayIconBuilder,
};
use tauri_plugin_opener::OpenerExt;

const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");
const MAIN_WINDOW: &str = "main";

struct LogFile(PathBuf);

#[tauri::command]
fn view(app: State<App>) -> View {
  app.view()
}

#[tauri::command]
fn connect(app: State<App>, address: String, mode: Mode) -> Result<(), String> {
  let address = clean_address(&address).map_err(|error| error.to_string())?;
  app.connect(&address, mode);
  Ok(())
}

#[tauri::command]
fn disconnect(app: State<App>) {
  app.disconnect();
}

#[tauri::command]
fn answer(app: State<App>, values: Option<Vec<String>>) {
  app.answer(values);
}

#[tauri::command]
fn set_gateway(app: State<App>, address: String, gateway: Option<String>) {
  app.configure(|config| {
    if let Some(server) = config.find(&address) {
      server.gateway = gateway;
    }
  });
}

#[tauri::command]
fn set_options(app: State<App>, address: String, hip: bool, trust_certificate: bool) {
  app.configure(|config| {
    if let Some(server) = config.find(&address) {
      server.hip = hip;
      server.trust_certificate = trust_certificate;
    }
  });
}

#[tauri::command]
fn remove_server(app: State<App>, address: String) {
  app.configure(|config| config.remove(&address));
}

#[tauri::command]
fn open_log(handle: AppHandle, log: State<LogFile>) -> Result<(), String> {
  handle
    .opener()
    .open_path(log.0.to_string_lossy(), None::<&str>)
    .map_err(|error| error.to_string())
}

#[tauri::command]
fn open_repository(handle: AppHandle) -> Result<(), String> {
  handle
    .opener()
    .open_url(REPOSITORY, None::<&str>)
    .map_err(|error| error.to_string())
}

#[tauri::command]
async fn check_for_updates(app: State<'_, App>) -> Result<(), ()> {
  app.check_for_updates().await;
  Ok(())
}

#[tauri::command]
async fn install_update(app: State<'_, App>) -> Result<(), ()> {
  app.install_update().await;
  Ok(())
}

#[tauri::command]
fn quit(handle: AppHandle) {
  handle.exit(0);
}

fn show_window(handle: &AppHandle) {
  if let Some(window) = handle.get_webview_window(MAIN_WINDOW) {
    let _ = window.show();
    let _ = window.unminimize();
    let _ = window.set_focus();
  }
}

/// One log per run, so it stays small and holds the connection being asked about.
fn start_log(path: &PathBuf) -> anyhow::Result<()> {
  std::fs::create_dir_all(path.parent().context("The log path has no directory")?)?;
  let mut options = OpenOptions::new();
  options.create(true).write(true).truncate(true);
  #[cfg(unix)]
  std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
  let mut builder = env_logger::Builder::new();
  builder.filter_level(log::LevelFilter::Info);
  if cfg!(not(debug_assertions)) {
    builder.target(env_logger::Target::Pipe(Box::new(options.open(path)?)));
  } else {
    let file = std::sync::Mutex::new(options.open(path)?);
    builder.format(move |stderr, record| {
      writeln!(file.lock().unwrap(), "{} {}", record.level(), record.args())?;
      writeln!(stderr, "{} {}", record.level(), record.args())
    });
  }
  builder.try_init()?;
  Ok(())
}

/// Without a tray there would be no way back to a hidden window, so the
/// window then minimizes instead.
struct HasTray(bool);

fn build_tray(handle: &AppHandle) -> tauri::Result<()> {
  let open = MenuItem::with_id(handle, "open", "Open GProtect", true, None::<&str>)?;
  let toggle = MenuItem::with_id(handle, "toggle", "Connect", true, None::<&str>)?;
  let quit = MenuItem::with_id(handle, "quit", "Quit", true, None::<&str>)?;
  let menu = Menu::with_items(handle, &[&open, &toggle, &quit])?;
  let mut tray = TrayIconBuilder::new()
    .menu(&menu)
    .tooltip("GProtect: not connected")
    .on_menu_event(|handle, event| match event.id().as_ref() {
      "open" => show_window(handle),
      "toggle" => {
        let app = handle.state::<App>();
        let view = app.view();
        match (view.status, view.servers.first()) {
          (Status::Disconnected, Some(server)) => {
            app.connect(&server.address, server.mode);
            show_window(handle);
          }
          (Status::Disconnected, None) => show_window(handle),
          _ => app.disconnect(),
        }
      }
      "quit" => handle.exit(0),
      _ => {}
    });
  if let Some(icon) = handle.default_window_icon() {
    tray = tray.icon(icon.clone());
  }
  let tray = tray.build(handle)?;

  let mut status = handle.state::<App>().status();
  tauri::async_runtime::spawn(async move {
    while status.changed().await.is_ok() {
      let (action, tooltip) = match *status.borrow_and_update() {
        Status::Disconnected => ("Connect", "not connected"),
        Status::Connecting => ("Cancel", "connecting"),
        Status::Connected => ("Disconnect", "connected"),
        Status::Reconnecting => ("Disconnect", "reconnecting"),
        Status::Disconnecting => ("Disconnect", "disconnecting"),
      };
      let _ = toggle.set_text(action);
      let _ = tray.set_tooltip(Some(format!("GProtect: {tooltip}")));
    }
  });
  Ok(())
}

fn main() -> anyhow::Result<()> {
  if let Ok(gpauth) = helper::bundled("gpauth") {
    // Safe: no other thread exists yet. The sign-in library reads this to find
    // our copy of the sign-in window instead of a system-wide one.
    unsafe { std::env::set_var("GP_AUTH_BINARY", gpauth) };
  }

  tauri::Builder::default()
    .plugin(tauri_plugin_single_instance::init(|handle, _, _| show_window(handle)))
    .plugin(tauri_plugin_opener::init())
    .invoke_handler(tauri::generate_handler![
      view,
      connect,
      disconnect,
      answer,
      set_gateway,
      set_options,
      remove_server,
      open_log,
      open_repository,
      check_for_updates,
      install_update,
      quit
    ])
    .setup(|tauri| {
      let handle = tauri.handle().clone();
      let paths = handle.path();
      let log = paths.app_log_dir()?.join("gprotect.log");
      if let Err(error) = start_log(&log) {
        eprintln!("Could not start the log: {error:#}");
      }
      handle.manage(LogFile(log));
      handle.manage(App::new(
        handle.clone(),
        paths.app_config_dir()?.join("settings.json"),
        paths.app_local_data_dir()?.join("run"),
      ));
      let tray = build_tray(&handle);
      if let Err(error) = &tray {
        log::warn!("The tray icon is not available: {error}");
      }
      handle.manage(HasTray(tray.is_ok()));
      tauri::async_runtime::spawn(handle.state::<App>().inner().clone().watch_for_updates());
      Ok(())
    })
    .on_window_event(|window, event| {
      let WindowEvent::CloseRequested { api, .. } = event else {
        return;
      };
      let handle = window.app_handle();
      if handle.state::<App>().view().status == Status::Disconnected {
        return;
      }
      // Closing the window must not silently drop the VPN.
      api.prevent_close();
      let _ = if handle.state::<HasTray>().0 {
        window.hide()
      } else {
        window.minimize()
      };
    })
    .build(tauri::generate_context!())
    .context("Could not start GProtect")?
    .run(|handle, event| match event {
      RunEvent::ExitRequested { api, .. } => {
        let app = handle.state::<App>().inner().clone();
        let mut status = app.status();
        if *status.borrow() == Status::Disconnected {
          return;
        }
        // Let the helper log out and restore the network before leaving.
        api.prevent_exit();
        app.disconnect();
        let handle = handle.clone();
        tauri::async_runtime::spawn(async move {
          let _ = tokio::time::timeout(
            Duration::from_secs(25),
            status.wait_for(|status| *status == Status::Disconnected),
          )
          .await;
          std::process::exit(match handle.state::<App>().view().status {
            Status::Disconnected => 0,
            _ => 1,
          });
        });
      }
      #[cfg(target_os = "macos")]
      RunEvent::Reopen { .. } => show_window(handle),
      _ => {}
    });
  Ok(())
}
