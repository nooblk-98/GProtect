//! Sign-in: portal, gateway choice and gateway login. Runs as the ordinary
//! user and ends with a gateway cookie for the tunnel helper.
use std::path::Path;

use gpapi::{
  auth::AuthenticationCancelled,
  credential::{AuthCookieCredential, Credential, PasswordCredential},
  error::{PortalError, ServerTlsErrorKind},
  gateway::{Gateway, GatewayLogin, GatewayLoginClient, GatewayLoginContext, GatewaySelection},
  gp_params::GpParams,
  os_profile::{OsProfile, desktop::runtime_client_os},
  portal::{PortalConfig, Prelogin, PreloginOptions, SamlPrelogin, StandardPrelogin, discovery::discover, prelogin},
  process::auth_launcher::SamlAuthLauncher,
  session::{SessionMode, desktop::GatewaySessions},
  utils::request::{ClientIdentity, RequestIdentityError},
};
use serde::Serialize;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::{
  config::{CertificateFile, GatewayEntry, Mode, Server},
  vault::{Kind, Passwords, Saved, WebSession},
};

/// Password attempts before giving up, so a mistake cannot lock the account.
const MAX_ATTEMPTS: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Prompt {
  #[serde(rename_all = "camelCase")]
  Password {
    message: String,
    username_label: String,
    password_label: String,
    username: String,
    error: Option<String>,
  },
  Code {
    message: String,
  },
  /// The password of the client certificate.
  Certificate {
    message: String,
    error: Option<String>,
  },
}

/// What sign-in tells the window. A dropped answer sender means "cancel".
pub enum Update {
  Step(String),
  Prompt(Prompt, oneshot::Sender<Vec<String>>),
  Username(String),
  Gateways(Vec<GatewayEntry>),
  /// Something to save for the next time, or `None` to forget it.
  Keep(Kind, Option<Vec<u8>>),
}

pub struct SignedIn {
  pub gateway: GatewayEntry,
  pub cookie: String,
  pub host_id: String,
  pub identity: Option<ClientIdentity>,
  /// Logs the gateway session out unless the tunnel takes it over.
  pub sessions: GatewaySessions,
}

/// What the server accepted, so that a lost connection can sign in again by
/// itself. Kept for as long as the VPN is on. It starts with what was saved.
#[derive(Default)]
pub struct Memory {
  /// What the system's password store has, or is about to have.
  saved: Saved,
  passwords: Passwords,
  portal_cookie: Option<AuthCookieCredential>,
  identity: Option<ClientIdentity>,
  /// The latest sign-in needed the user, so repeating it would ask them again.
  pub asked: bool,
}

impl Memory {
  pub fn new(saved: Saved) -> Self {
    Self {
      passwords: saved.passwords.clone(),
      saved,
      ..Self::default()
    }
  }
}

pub struct SignIn<'a> {
  memory: &'a mut Memory,
  server: Server,
  profile: OsProfile,
  updates: mpsc::UnboundedSender<Update>,
  cancel: CancellationToken,
  sessions: GatewaySessions,
  /// The latest login got as far as asking for a code.
  code_asked: bool,
}

/// The login was fine, but there is nothing to connect to.
#[derive(Debug)]
struct InternalNetwork;

impl std::fmt::Display for InternalNetwork {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter.write_str("You are on the internal network, where this gateway does not use a VPN tunnel")
  }
}

impl std::error::Error for InternalNetwork {}

/// The gateway refused the login, as opposed to being unreachable.
pub fn is_rejection(error: &anyhow::Error) -> bool {
  !is_cancelled(error)
    && ServerTlsErrorKind::from_error(error).is_none()
    && !matches!(error.downcast_ref(), Some(PortalError::NetworkError(_)))
}

/// Whether signing in differently may help.
fn refused_login(error: &anyhow::Error) -> bool {
  is_rejection(error) && !error.is::<InternalNetwork>()
}

/// Servers often send only a code such as "auth-failed", so say what it means.
fn rejection_text(error: &anyhow::Error) -> String {
  let text = error.to_string();
  let reason = text.rsplit("error: ").next().unwrap_or(&text);
  format!("The server did not accept that sign-in ({reason}). Please try again.")
}

pub fn is_cancelled(error: &anyhow::Error) -> bool {
  error.downcast_ref::<AuthenticationCancelled>().is_some()
}

/// Reads the certificate file. `None` when it needs a password, or another one.
fn open_certificate(file: &CertificateFile, password: Option<&str>) -> anyhow::Result<Option<ClientIdentity>> {
  /// The administrator's helper accepts messages of up to 256 KB.
  const MAX_BYTES: usize = 128 * 1024;
  match ClientIdentity::load(&file.path, file.key.as_deref(), password) {
    Ok(identity) => {
      let size = identity.certificate_data().len() + identity.key_data().map_or(0, <[u8]>::len);
      anyhow::ensure!(size <= MAX_BYTES, "The client certificate file is too large");
      Ok(Some(identity))
    }
    Err(error) => match error.downcast_ref() {
      Some(
        RequestIdentityError::NoPassphrase(_)
        | RequestIdentityError::DecryptError(_)
        | RequestIdentityError::InvalidPkcs12(_),
      ) => Ok(None),
      _ => Err(error),
    },
  }
}

/// Checks a certificate the user picked. False when its key is in another file.
pub fn check_certificate(file: &CertificateFile) -> anyhow::Result<bool> {
  match open_certificate(file, None) {
    Err(error) if matches!(error.downcast_ref(), Some(RequestIdentityError::NoKey)) && file.key.is_none() => Ok(false),
    result => result.map(|_| true),
  }
}

impl<'a> SignIn<'a> {
  pub fn new(
    server: Server,
    memory: &'a mut Memory,
    updates: mpsc::UnboundedSender<Update>,
    cancel: CancellationToken,
  ) -> Self {
    memory.asked = false;
    Self {
      memory,
      server,
      profile: gpapi::os_profile::desktop::collect_profile(OsProfile::builder(runtime_client_os()), None),
      updates,
      cancel,
      sessions: GatewaySessions::default(),
      code_asked: false,
    }
  }

  pub async fn run(mut self) -> anyhow::Result<SignedIn> {
    match self.sign_in().await {
      Ok((gateway, cookie)) => Ok(SignedIn {
        gateway,
        cookie,
        host_id: self.profile.host_identity().host_id().to_string(),
        identity: self.memory.identity.clone(),
        sessions: self.sessions,
      }),
      Err(error) => {
        self.sessions.logout().await;
        // Library calls report a cancelled request in different ways.
        Err(if self.cancel.is_cancelled() {
          AuthenticationCancelled.into()
        } else {
          error
        })
      }
    }
  }

  async fn sign_in(&mut self) -> anyhow::Result<(GatewayEntry, String)> {
    self.unlock_certificate().await?;
    match self.server.mode {
      Mode::Portal => self.portal().await,
      Mode::Gateway => {
        let address = self.server.address.clone();
        self.direct_gateway(&address).await
      }
    }
  }

  async fn unlock_certificate(&mut self) -> anyhow::Result<()> {
    let Some(file) = self.server.certificate.clone() else {
      return Ok(());
    };
    if self.memory.identity.is_some() {
      return Ok(());
    }
    let name = Path::new(&file.path).file_name().unwrap_or_default().to_string_lossy();
    let mut identity = open_certificate(&file, None)?;
    if identity.is_none()
      && let Some(password) = self.memory.saved.certificate.take()
    {
      identity = open_certificate(&file, Some(&password))?;
      if identity.is_none() {
        self.keep(Kind::Certificate, None::<()>);
      }
    }
    let mut error = None;
    // A wrong password is only checked here, so it cannot lock anything.
    while identity.is_none() {
      let message = format!("Enter the password for {name}");
      let answers = self.ask(Prompt::Certificate { message, error }).await?;
      let [password] = answers.as_slice() else {
        return Err(AuthenticationCancelled.into());
      };
      identity = open_certificate(&file, Some(password))?;
      if identity.is_some() {
        self.keep(Kind::Certificate, Some(password));
      }
      error = Some("That password doesn’t open the certificate. Please try again.".to_string());
    }
    self.memory.identity = identity;
    Ok(())
  }

  fn keep(&self, kind: Kind, value: Option<impl Serialize>) {
    let value = value.map(|value| serde_json::to_vec(&value).expect("sign-ins are plain text"));
    let _ = self.updates.send(Update::Keep(kind, value));
  }

  /// The server accepted the password for `key`.
  fn accepted(&mut self, key: &str) {
    let Some(password) = self.memory.passwords.get(key) else {
      return;
    };
    let same =
      |saved: &PasswordCredential| saved.username() == password.username() && saved.password() == password.password();
    if !self.memory.saved.passwords.get(key).is_some_and(same) {
      self.memory.saved.passwords.insert(key.to_string(), password.clone());
      self.keep(Kind::Password, Some(&self.memory.saved.passwords));
    }
  }

  /// The server refused the password for `key`. It is never tried again, not
  /// even the next time, because repeating it could lock the account.
  fn refused(&mut self, key: &str) {
    self.memory.passwords.remove(key);
    // After a code, it was more likely the code that was wrong. Trying the
    // password again then takes another code, so it can't repeat by itself.
    if !self.code_asked && self.memory.saved.passwords.remove(key).is_some() {
      let left = &self.memory.saved.passwords;
      self.keep(Kind::Password, (!left.is_empty()).then_some(left));
    }
  }

  fn step(&self, text: impl Into<String>) {
    let _ = self.updates.send(Update::Step(text.into()));
  }

  fn params(&self, gateway: bool) -> GpParams {
    GpParams::builder(self.profile.clone())
      .ignore_tls_errors(self.server.trust_certificate)
      .client_identity(self.memory.identity.clone())
      .is_gateway(gateway)
      .build()
  }

  async fn prelogin(&self, server: &str, gateway: bool) -> anyhow::Result<Prelogin> {
    let params = self.params(gateway);
    let options = PreloginOptions::default()
      .external_browser_requested(self.server.browser)
      .gateway_external_browser_allowed(self.server.browser);
    tokio::select! {
      biased;
      _ = self.cancel.cancelled() => Err(AuthenticationCancelled.into()),
      result = prelogin(server, &params, options) => result,
    }
  }

  async fn ask(&mut self, prompt: Prompt) -> anyhow::Result<Vec<String>> {
    self.memory.asked = true;
    let (answer, answered) = oneshot::channel();
    self
      .updates
      .send(Update::Prompt(prompt, answer))
      .map_err(|_| AuthenticationCancelled)?;
    tokio::select! {
      biased;
      _ = self.cancel.cancelled() => Err(AuthenticationCancelled.into()),
      answer = answered => answer.map_err(|_| AuthenticationCancelled.into()),
    }
  }

  /// The password `address` accepted before, or else a new one from the user.
  async fn password(
    &mut self,
    address: &str,
    form: &StandardPrelogin,
    error: Option<String>,
  ) -> anyhow::Result<Credential> {
    if let Some(password) = self.memory.passwords.get(address) {
      return Ok(password.clone().into());
    }
    let password = self.ask_password(form, error).await?;
    self.memory.passwords.insert(address.to_string(), password.clone());
    Ok(password.into())
  }

  async fn ask_password(
    &mut self,
    form: &StandardPrelogin,
    error: Option<String>,
  ) -> anyhow::Result<PasswordCredential> {
    let answers = self
      .ask(Prompt::Password {
        message: form.auth_message().to_string(),
        username_label: form.label_username().to_string(),
        password_label: form.label_password().to_string(),
        username: self.server.username.clone(),
        error,
      })
      .await?;
    let [username, password] = answers.as_slice() else {
      return Err(AuthenticationCancelled.into());
    };
    self.server.username = username.clone();
    let _ = self.updates.send(Update::Username(username.clone()));
    Ok(PasswordCredential::new(username, password))
  }

  async fn web_sign_in(&mut self, server: &str, form: &SamlPrelogin, gateway: bool) -> anyhow::Result<Credential> {
    self.memory.asked = true;
    let browser = self.server.browser && form.support_default_browser();
    self.step(if browser {
      "Finish signing in in your browser"
    } else if self.server.browser {
      log::info!("{server} does not allow signing in with another browser");
      "This server doesn’t allow your own browser. Finish signing in in the sign-in window"
    } else {
      "Finish signing in in the sign-in window"
    });
    SamlAuthLauncher::new(server)
      .gateway(gateway)
      .saml_request(form.saml_request())
      .default_browser(browser)
      .os_profile(&self.profile)
      .ignore_tls_errors(self.server.trust_certificate)
      .window_title("GProtect sign-in")
      .cancellation(&self.cancel)
      .launch()
      .await
  }

  async fn portal(&mut self) -> anyhow::Result<(GatewayEntry, String)> {
    let address = self.server.address.clone();
    self.step("Contacting the portal");
    let form = match self.prelogin(&address, false).await {
      Err(error) if matches!(error.downcast_ref(), Some(PortalError::PreloginError(_))) => {
        log::info!("{address} did not answer as a portal ({error}); trying it as a gateway");
        return self.direct_gateway(&address).await;
      }
      result => result?,
    };
    let (credential, mut config) = self.portal_config(&address, &form).await?;
    config.sort_gateways(form.region());

    let gateways: Vec<Gateway> = config.gateways().into_iter().cloned().collect();
    let _ = self
      .updates
      .send(Update::Gateways(gateways.iter().map(entry).collect()));
    anyhow::ensure!(!gateways.is_empty(), "The portal did not offer any gateways");
    let (candidates, selection) = match &self.server.gateway {
      Some(choice) => match gateways.iter().find(|gateway| gateway.server() == choice) {
        Some(gateway) => (vec![gateway.clone()], GatewaySelection::Manual),
        None => anyhow::bail!("The portal no longer offers the gateway you picked. Choose another one"),
      },
      None => (gateways, GatewaySelection::Auto),
    };

    let mut last_error = None;
    for gateway in &candidates {
      match self.portal_gateway(gateway, selection, &credential, &config).await {
        Ok(cookie) => return Ok((entry(gateway), cookie)),
        Err(error) if is_cancelled(&error) || self.cancel.is_cancelled() => return Err(error),
        Err(error) => {
          log::warn!("Gateway {} failed: {error:#}", gateway.server());
          // A rejected login would be rejected everywhere; asking again for
          // every gateway would only confuse, or lock the account.
          if is_rejection(&error) {
            return Err(error);
          }
          last_error = Some(error);
        }
      }
    }
    Err(last_error.expect("at least one gateway was tried"))
  }

  async fn portal_config(&mut self, address: &str, form: &Prelogin) -> anyhow::Result<(Credential, PortalConfig)> {
    let params = self.params(false);
    if let Some(web) = self.memory.saved.web.take()
      && web.portal == address
      && matches!(form, Prelogin::Saml(_))
    {
      self.memory.portal_cookie.get_or_insert(web.cookie);
    }
    // The portal's own cookie saves the user from signing in again.
    if let Some(cookie) = self.memory.portal_cookie.clone() {
      self.step("Signing in");
      let credential = Credential::from(&cookie);
      match discover(address, &credential, &params, &self.cancel).await {
        Err(error) if is_rejection(&error) && !self.cancel.is_cancelled() => {
          log::info!("The portal asked for a new sign-in: {error}");
          self.memory.portal_cookie = None;
          if matches!(form, Prelogin::Saml(_)) {
            self.keep(Kind::Web, None::<()>);
          }
        }
        result => return Ok((credential, result?)),
      }
    }
    let form = match form {
      Prelogin::Saml(saml) => {
        let credential = self.web_sign_in(address, saml, false).await?;
        self.step("Signing in");
        let config = discover(address, &credential, &params, &self.cancel).await?;
        return Ok((credential, config));
      }
      Prelogin::Standard(form) => form,
    };
    let mut rejected = None;
    for attempt in 1.. {
      let credential = self.password(address, form, rejected.take()).await?;
      self.step("Signing in");
      match discover(address, &credential, &params, &self.cancel).await {
        Ok(config) => {
          self.accepted(address);
          return Ok((credential, config));
        }
        Err(error) if is_rejection(&error) && self.cancel.is_cancelled() => return Err(error),
        Err(error) if is_rejection(&error) => {
          self.refused(address);
          if attempt >= MAX_ATTEMPTS {
            return Err(error);
          }
          rejected = Some(rejection_text(&error));
        }
        Err(error) => return Err(error),
      }
    }
    unreachable!("the loop returns on the last attempt")
  }

  async fn portal_gateway(
    &mut self,
    gateway: &Gateway,
    selection: GatewaySelection,
    portal_credential: &Credential,
    config: &PortalConfig,
  ) -> anyhow::Result<String> {
    self.step(format!("Signing in to {}", gateway.name()));
    let context = GatewayLoginContext::new(gateway, selection).with_connect_method(config.connect_method());
    let form = self.prelogin(gateway.server(), true).await?;

    // Single sign-on: the portal's cookie, then the password it just accepted.
    let cookie = config.auth_cookie();
    let mut reusable = Vec::new();
    if cookie.can_authenticate_gateway() {
      self.memory.portal_cookie = Some(cookie.clone());
      if portal_credential.password().is_none() {
        let portal = self.server.address.clone();
        let cookie = cookie.clone();
        self.keep(Kind::Web, Some(WebSession { portal, cookie }));
      }
      reusable.push(Credential::from(&match portal_credential.password() {
        Some(password) => cookie.clone().with_password(password),
        None => cookie.clone(),
      }));
    } else if portal_credential.password().is_some()
      && matches!(form, Prelogin::Standard(_))
      // Otherwise it was refused here before.
      && !self.memory.passwords.contains_key(&gateway_key(gateway))
    {
      reusable.push(portal_credential.clone());
    }
    for credential in reusable {
      match self.login(gateway, &credential, Some(&context)).await {
        Err(error) if refused_login(&error) && !self.cancel.is_cancelled() => {
          log::info!("The gateway asked for a separate sign-in: {error}");
        }
        result => return result,
      }
    }
    self.gateway_form(gateway, &form, Some(&context)).await
  }

  async fn direct_gateway(&mut self, address: &str) -> anyhow::Result<(GatewayEntry, String)> {
    self.step("Contacting the gateway");
    let form = self.prelogin(address, true).await?;
    let gateway = Gateway::new(address.to_string(), address.to_string());
    let cookie = self.gateway_form(&gateway, &form, None).await?;
    Ok((entry(&gateway), cookie))
  }

  async fn gateway_form(
    &mut self,
    gateway: &Gateway,
    form: &Prelogin,
    context: Option<&GatewayLoginContext>,
  ) -> anyhow::Result<String> {
    let form = match form {
      Prelogin::Saml(saml) => {
        let credential = self.web_sign_in(gateway.server(), saml, true).await?;
        self.step("Signing in");
        return self.login(gateway, &credential, context).await;
      }
      Prelogin::Standard(form) => form,
    };
    let key = gateway_key(gateway);
    let mut rejected = None;
    for attempt in 1.. {
      let credential = self.password(&key, form, rejected.take()).await?;
      self.step("Signing in");
      match self.login(gateway, &credential, context).await {
        Err(error) if refused_login(&error) && !self.cancel.is_cancelled() => {
          self.refused(&key);
          if attempt >= MAX_ATTEMPTS {
            return Err(error);
          }
          rejected = Some(rejection_text(&error));
        }
        Err(error) => return Err(error),
        Ok(cookie) => {
          self.accepted(&key);
          return Ok(cookie);
        }
      }
    }
    unreachable!("the loop returns on the last attempt")
  }

  async fn login(
    &mut self,
    gateway: &Gateway,
    credential: &Credential,
    context: Option<&GatewayLoginContext>,
  ) -> anyhow::Result<String> {
    self.code_asked = false;
    let mut client = GatewayLoginClient::new(gateway.server(), self.params(true))?;
    loop {
      match client.login(credential, context, &self.cancel).await? {
        GatewayLogin::Mfa(message, input) => {
          self.code_asked = true;
          let answers = self.ask(Prompt::Code { message }).await?;
          let [code] = answers.as_slice() else {
            return Err(AuthenticationCancelled.into());
          };
          client.respond_mfa(&input, code);
          self.step("Checking the code");
        }
        GatewayLogin::Authenticated(authentication) => {
          self
            .sessions
            .register_login(gateway.clone(), authentication.clone(), &client);
          anyhow::ensure!(authentication.mode() == SessionMode::Tunnel, InternalNetwork);
          return Ok(authentication.cookie().to_string());
        }
      }
    }
  }
}

/// The portal is often at the same address, with a password of its own.
fn gateway_key(gateway: &Gateway) -> String {
  format!("gateway {}", gateway.server())
}

fn entry(gateway: &Gateway) -> GatewayEntry {
  GatewayEntry {
    name: gateway.name().to_string(),
    address: gateway.server().to_string(),
  }
}

/// Complete sign-ins against `tests/mock_server.py`.
#[cfg(all(test, unix))]
mod tests {
  use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
  };

  use super::*;

  struct Mock(Child, String);

  impl Mock {
    fn start(options: &[&str]) -> Self {
      let mut child = Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/mock_server.py"))
        .args(options)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
      let mut line = String::new();
      let mut output = BufReader::new(child.stdout.take().unwrap());
      output.read_line(&mut line).unwrap();
      std::thread::spawn(move || output.lines().for_each(drop));
      Self(child, line.trim().rsplit(' ').next().unwrap().to_string())
    }

    fn server(&self) -> Server {
      Server {
        address: self.1.clone(),
        trust_certificate: true,
        ..Server::default()
      }
    }
  }

  impl Drop for Mock {
    fn drop(&mut self) {
      let _ = self.0.kill();
      let _ = self.0.wait();
    }
  }

  /// Answer prompts in order; running out cancels. Returns the prompts seen.
  async fn sign_in(server: Server, answers: &[&[&str]]) -> (anyhow::Result<SignedIn>, Vec<Prompt>) {
    sign_in_again(server, &mut Memory::default(), answers).await
  }

  async fn sign_in_again(
    server: Server,
    memory: &mut Memory,
    answers: &[&[&str]],
  ) -> (anyhow::Result<SignedIn>, Vec<Prompt>) {
    let (updates, mut received) = mpsc::unbounded_channel();
    let answering = async {
      let mut answers = answers.iter();
      let mut prompts = Vec::new();
      while let Some(update) = received.recv().await {
        if let Update::Prompt(prompt, answer) = update {
          prompts.push(prompt);
          if let Some(values) = answers.next() {
            let _ = answer.send(values.iter().map(|value| value.to_string()).collect());
          }
        }
      }
      prompts
    };
    tokio::join!(
      SignIn::new(server, memory, updates, CancellationToken::new()).run(),
      answering
    )
  }

  #[tokio::test]
  async fn portal_password_is_asked_once_and_reused_for_the_gateway() {
    for options in [&[][..], &["--sso"]] {
      let mock = Mock::start(options);
      let (result, prompts) = sign_in(mock.server(), &[&["alice", "secret"]]).await;
      let signed_in = result.unwrap();
      assert_eq!(signed_in.gateway.name, "Colombo");
      assert!(signed_in.cookie.contains("mock-auth"));
      assert_eq!(prompts.len(), 1);
      signed_in.sessions.logout().await;
    }
  }

  #[tokio::test]
  async fn wrong_password_is_asked_again_with_the_reason() {
    let mock = Mock::start(&[]);
    let (result, prompts) = sign_in(mock.server(), &[&["alice", "wrong"], &["alice", "secret"]]).await;
    result.unwrap().sessions.logout().await;
    let [_, Prompt::Password { error, username, .. }] = prompts.as_slice() else {
      panic!("expected two password prompts: {prompts:?}");
    };
    assert_eq!(
      error.as_deref(),
      Some("The server did not accept that sign-in (auth-failed). Please try again.")
    );
    assert_eq!(username, "alice");
  }

  #[tokio::test]
  async fn repeated_wrong_passwords_stop() {
    let mock = Mock::start(&[]);
    let (result, prompts) = sign_in(mock.server(), &[&["alice", "wrong"][..]; 5]).await;
    assert!(!is_cancelled(&result.err().unwrap()));
    assert_eq!(prompts.len(), MAX_ATTEMPTS);
  }

  #[tokio::test]
  async fn gateway_code_is_asked_after_the_password() {
    let mock = Mock::start(&["--mfa"]);
    let (result, prompts) = sign_in(mock.server(), &[&["alice", "secret"], &["123456"]]).await;
    result.unwrap().sessions.logout().await;
    assert!(matches!(&prompts[1], Prompt::Code { message } if message.contains("code from your app")));
  }

  #[tokio::test]
  async fn gateway_address_works_even_when_entered_as_a_portal() {
    let mock = Mock::start(&["--gateway-only"]);
    for mode in [Mode::Portal, Mode::Gateway] {
      let server = Server { mode, ..mock.server() };
      let (result, _) = sign_in(server, &[&["alice", "secret"]]).await;
      result.unwrap().sessions.logout().await;
    }
  }

  #[tokio::test]
  async fn untrusted_certificates_are_refused_before_any_prompt() {
    let mock = Mock::start(&[]);
    let server = Server {
      trust_certificate: false,
      ..mock.server()
    };
    let (result, prompts) = sign_in(server, &[]).await;
    let kind = ServerTlsErrorKind::from_error(&result.err().unwrap());
    assert_eq!(kind, Some(ServerTlsErrorKind::Certificate));
    assert!(prompts.is_empty());
  }

  #[tokio::test]
  async fn signing_in_again_asks_nothing_until_the_password_changes() {
    for options in [&[][..], &["--sso"], &["--gateway-only"]] {
      let mock = Mock::start(options);
      let mut memory = Memory::default();
      let (first, prompts) = sign_in_again(mock.server(), &mut memory, &[&["alice", "secret"]]).await;
      assert!(first.is_ok() && memory.asked && prompts.len() == 1);
      let (second, prompts) = sign_in_again(mock.server(), &mut memory, &[]).await;
      assert!(!memory.asked && prompts.is_empty());
      assert_ne!(first.unwrap().cookie, second.unwrap().cookie);
    }
    let mock = Mock::start(&[]);
    let mut memory = Memory::default();
    let old = PasswordCredential::new("alice", "old");
    memory.passwords.insert(mock.1.clone(), old);
    let (result, prompts) = sign_in_again(mock.server(), &mut memory, &[&["alice", "secret"]]).await;
    result.unwrap();
    assert!(matches!(prompts.as_slice(), [Prompt::Password { error: Some(_), .. }]));
    assert_eq!(memory.passwords[&mock.1].password(), "secret");
  }

  /// Like `sign_in_again`, but as after a restart: only with what was saved.
  /// Also returns what is saved afterwards.
  async fn sign_in_saved(server: Server, saved: Saved, answers: &[&[&str]]) -> (bool, usize, Saved) {
    let mut now = saved.clone();
    let mut memory = Memory::new(saved);
    let (updates, mut received) = mpsc::unbounded_channel();
    let answering = async {
      let mut answers = answers.iter();
      let mut prompts = 0;
      while let Some(update) = received.recv().await {
        match update {
          Update::Prompt(_, answer) => {
            prompts += 1;
            if let Some(values) = answers.next() {
              let _ = answer.send(values.iter().map(|value| value.to_string()).collect());
            }
          }
          Update::Keep(kind, value) => {
            let value = value.unwrap_or_else(|| b"null".to_vec());
            match kind {
              Kind::Password => {
                now.passwords = serde_json::from_slice::<Option<_>>(&value).unwrap().unwrap_or_default()
              }
              Kind::Certificate => now.certificate = serde_json::from_slice(&value).unwrap(),
              Kind::Web => now.web = serde_json::from_slice(&value).unwrap(),
            }
          }
          _ => {}
        }
      }
      prompts
    };
    let (result, prompts) = tokio::join!(
      SignIn::new(server, &mut memory, updates, CancellationToken::new()).run(),
      answering
    );
    (result.is_ok(), prompts, now)
  }

  fn saved_password(key: &str, password: &str) -> Saved {
    Saved {
      passwords: Passwords::from([(key.to_string(), PasswordCredential::new("alice", password))]),
      ..Saved::default()
    }
  }

  #[tokio::test]
  async fn an_accepted_password_is_saved_and_not_asked_again() {
    for options in [&[][..], &["--sso"], &["--gateway-only"]] {
      let mock = Mock::start(options);
      let answers: &[&[&str]] = &[&["alice", "wrong"], &["alice", "secret"]];
      let (_, prompts, saved) = sign_in_saved(mock.server(), Saved::default(), &answers[..1]).await;
      assert!(prompts == 2 && saved.passwords.is_empty());
      let (ok, _, saved) = sign_in_saved(mock.server(), Saved::default(), answers).await;
      assert!(ok);
      assert_eq!(saved.passwords.values().next().unwrap().password(), "secret");
      let (ok, prompts, saved) = sign_in_saved(mock.server(), saved, &[]).await;
      assert!(ok && prompts == 0 && saved.passwords.len() == 1);
    }
  }

  #[tokio::test]
  async fn a_refused_password_is_forgotten_even_when_the_user_gives_up() {
    let mock = Mock::start(&[]);
    let old = saved_password(&mock.1, "old");
    let (ok, prompts, saved) = sign_in_saved(mock.server(), old.clone(), &[]).await;
    assert!(!ok && prompts == 1 && saved.passwords.is_empty());
    let (ok, prompts, saved) = sign_in_saved(mock.server(), old, &[&["alice", "secret"]]).await;
    assert!(ok && prompts == 1);
    assert_eq!(saved.passwords[&mock.1].password(), "secret");
  }

  #[tokio::test]
  async fn a_password_is_only_used_for_its_own_server() {
    let mock = Mock::start(&[]);
    let (ok, prompts, saved) = sign_in_saved(mock.server(), saved_password("other.example", "secret"), &[]).await;
    assert!(!ok && prompts == 1 && saved.passwords.len() == 1);
  }

  #[tokio::test]
  async fn a_password_stays_when_the_server_is_away_or_the_code_was_wrong() {
    let address = {
      let mock = Mock::start(&[]);
      mock.1.clone()
    };
    let server = Server {
      address: address.clone(),
      trust_certificate: true,
      ..Server::default()
    };
    let (ok, prompts, saved) = sign_in_saved(server, saved_password(&address, "secret"), &[]).await;
    assert!(!ok && prompts == 0 && saved.passwords.len() == 1);

    let mock = Mock::start(&["--mfa"]);
    let server = Server {
      mode: Mode::Gateway,
      ..mock.server()
    };
    let saved = saved_password(&format!("gateway {}", mock.1), "secret");
    let (ok, prompts, saved) = sign_in_saved(server.clone(), saved, &[&["000000"]]).await;
    assert!(!ok && prompts == 2 && saved.passwords.len() == 1);
    let (ok, prompts, _) = sign_in_saved(server, saved, &[&["123456"]]).await;
    assert!(ok && prompts == 1);
  }

  #[tokio::test]
  async fn a_saved_web_sign_in_lasts_until_the_portal_refuses_it() {
    let mock = Mock::start(&["--saml"]);
    let session = |cookie| Saved {
      web: Some(WebSession {
        portal: mock.1.clone(),
        cookie: AuthCookieCredential::new("alice", cookie, "empty"),
      }),
      ..Saved::default()
    };
    let (ok, prompts, saved) = sign_in_saved(mock.server(), session("mock-cookie"), &[]).await;
    assert!(ok && prompts == 0 && saved.web.is_some());
    // The sign-in window can't open here, so this fails after forgetting it.
    let (ok, _, saved) = sign_in_saved(mock.server(), session("expired"), &[]).await;
    assert!(!ok && saved.web.is_none());
  }

  #[tokio::test]
  async fn a_certificate_password_is_saved() {
    let authority = identity("root.pem", None).path;
    let mock = Mock::start(&["--client-ca", &authority]);
    let server = Server {
      certificate: Some(identity("modern.p12", None)),
      ..mock.server()
    };
    let login: &[&str] = &["alice", "secret"];
    let (ok, _, saved) = sign_in_saved(server.clone(), Saved::default(), &[&["fixture-password"], login]).await;
    assert!(ok && saved.certificate.as_deref() == Some("fixture-password"));
    let (ok, prompts, saved) = sign_in_saved(server.clone(), saved, &[]).await;
    assert!(ok && prompts == 0);
    let changed = Saved {
      certificate: Some("old".into()),
      ..saved
    };
    let (ok, prompts, saved) = sign_in_saved(server, changed, &[]).await;
    assert!(!ok && prompts == 1 && saved.certificate.is_none());
  }

  fn identity(certificate: &str, key: Option<&str>) -> CertificateFile {
    let path = |name| {
      format!(
        "{}/../../../crates/gpapi/tests/files/client-identity/{name}",
        env!("CARGO_MANIFEST_DIR")
      )
    };
    CertificateFile {
      path: path(certificate),
      key: key.map(path),
    }
  }

  #[tokio::test]
  async fn client_certificates_are_unlocked_once_and_accepted() {
    let authority = identity("root.pem", None).path;
    let mock = Mock::start(&["--client-ca", &authority]);
    let login: &[&str] = &["alice", "secret"];
    let password: &[&str] = &["fixture-password"];
    for (certificate, answers) in [
      (identity("rsa-cert.pem", Some("rsa-pkcs8.pem")), vec![login]),
      (
        identity("rsa-cert.pem", Some("rsa-pbes2-sha256.pem")),
        vec![password, login],
      ),
      (identity("modern.p12", None), vec![&["wrong"], password, login]),
    ] {
      let server = Server {
        certificate: Some(certificate),
        ..mock.server()
      };
      let mut memory = Memory::default();
      let (result, prompts) = sign_in_again(server.clone(), &mut memory, &answers).await;
      assert!(result.unwrap().identity.is_some());
      assert_eq!(prompts.len(), answers.len());
      let (result, prompts) = sign_in_again(server, &mut memory, &[]).await;
      assert!(result.is_ok() && prompts.is_empty());
    }
    let (result, _) = sign_in(mock.server(), &[]).await;
    let kind = ServerTlsErrorKind::from_error(&result.err().unwrap());
    assert_eq!(kind, Some(ServerTlsErrorKind::ClientCertificateRequired));
  }

  #[test]
  fn picked_certificates_are_checked() {
    assert!(!check_certificate(&identity("rsa-cert.pem", None)).unwrap());
    assert!(check_certificate(&identity("rsa-cert.pem", Some("rsa-pkcs8.pem"))).unwrap());
    // Needs a password, which is asked for when connecting.
    assert!(check_certificate(&identity("modern.p12", None)).unwrap());
    assert!(check_certificate(&identity("rsa-cert.pem", Some("ec-pkcs8.pem"))).is_err());
    assert!(check_certificate(&identity("README.md", None)).is_err());
  }

  #[tokio::test]
  async fn dismissed_prompt_cancels() {
    let mock = Mock::start(&[]);
    let (result, _) = sign_in(mock.server(), &[]).await;
    assert!(is_cancelled(&result.err().unwrap()));
  }
}
