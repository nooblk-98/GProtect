//! Sign-in: portal, gateway choice and gateway login. Runs as the ordinary
//! user and ends with a gateway cookie for the tunnel helper.
use std::{collections::HashMap, path::Path};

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

use crate::config::{CertificateFile, GatewayEntry, Mode, Server};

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
/// itself. Kept in memory for as long as the VPN is on, and never saved.
#[derive(Default)]
pub struct Memory {
  /// By server address. A portal and its gateway can have different passwords.
  passwords: HashMap<String, PasswordCredential>,
  portal_cookie: Option<AuthCookieCredential>,
  identity: Option<ClientIdentity>,
  /// The latest sign-in needed the user, so repeating it would ask them again.
  pub asked: bool,
}

pub struct SignIn<'a> {
  memory: &'a mut Memory,
  server: Server,
  profile: OsProfile,
  updates: mpsc::UnboundedSender<Update>,
  cancel: CancellationToken,
  sessions: GatewaySessions,
}

/// The gateway refused the login, as opposed to being unreachable.
pub fn is_rejection(error: &anyhow::Error) -> bool {
  !is_cancelled(error)
    && ServerTlsErrorKind::from_error(error).is_none()
    && !matches!(error.downcast_ref(), Some(PortalError::NetworkError(_)))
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
    let mut error = None;
    // A wrong password is only checked here, so it cannot lock anything.
    while identity.is_none() {
      let message = format!("Enter the password for {name}");
      let answers = self.ask(Prompt::Certificate { message, error }).await?;
      let [password] = answers.as_slice() else {
        return Err(AuthenticationCancelled.into());
      };
      identity = open_certificate(&file, Some(password))?;
      error = Some("That password doesn’t open the certificate. Please try again.".to_string());
    }
    self.memory.identity = identity;
    Ok(())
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
  /// It is remembered until the server refuses it.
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
    // The portal's own cookie saves the user from signing in again.
    if let Some(cookie) = self.memory.portal_cookie.clone() {
      self.step("Signing in");
      let credential = Credential::from(&cookie);
      match discover(address, &credential, &params, &self.cancel).await {
        Err(error) if is_rejection(&error) && !self.cancel.is_cancelled() => {
          log::info!("The portal asked for a new sign-in: {error}");
          self.memory.portal_cookie = None;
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
        Ok(config) => return Ok((credential, config)),
        Err(error) if is_rejection(&error) => {
          self.memory.passwords.remove(address);
          if attempt >= MAX_ATTEMPTS || self.cancel.is_cancelled() {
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
      reusable.push(Credential::from(&match portal_credential.password() {
        Some(password) => cookie.clone().with_password(password),
        None => cookie.clone(),
      }));
    } else if portal_credential.password().is_some() && matches!(form, Prelogin::Standard(_)) {
      reusable.push(portal_credential.clone());
    }
    for credential in reusable {
      match self.login(gateway, &credential, Some(&context)).await {
        Err(error) if is_rejection(&error) && !self.cancel.is_cancelled() => {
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
    // The portal is often at the same address, with a password of its own.
    let key = format!("gateway {}", gateway.server());
    let mut rejected = None;
    for attempt in 1.. {
      let credential = self.password(&key, form, rejected.take()).await?;
      self.step("Signing in");
      match self.login(gateway, &credential, context).await {
        Err(error) if is_rejection(&error) => {
          self.memory.passwords.remove(&key);
          if attempt >= MAX_ATTEMPTS || self.cancel.is_cancelled() {
            return Err(error);
          }
          rejected = Some(rejection_text(&error));
        }
        result => return result,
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
    let mut client = GatewayLoginClient::new(gateway.server(), self.params(true))?;
    loop {
      match client.login(credential, context, &self.cancel).await? {
        GatewayLogin::Mfa(message, input) => {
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
          anyhow::ensure!(
            authentication.mode() == SessionMode::Tunnel,
            "You are on the internal network, where this gateway does not use a VPN tunnel"
          );
          return Ok(authentication.cookie().to_string());
        }
      }
    }
  }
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
