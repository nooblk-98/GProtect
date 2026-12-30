import { bytes, duration } from "./format.js";
import { Traffic } from "./traffic.js";

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);

const STATUS = {
  disconnected: "Not connected",
  connecting: "Connecting…",
  connected: "Connected",
  reconnecting: "Reconnecting…",
  disconnecting: "Disconnecting…",
};

// What the footer button says; it stays out of the way while an update is shown.
const CHECK = {
  unknown: "Check for updates",
  checking: "Checking…",
  upToDate: "Up to date",
  checkFailed: "Couldn’t check. Try again",
};

let view = { status: "disconnected", servers: [], update: { state: "unknown" } };
let shownPrompt = "null";
let localError = "";
let traffic = new Traffic();

const address = () => $("address").value.trim();
const profile = () => view.servers.find((server) => server.id === view.selected);
const label = (server) => server.name || server.address;

async function call(command, args) {
  let result;
  try {
    localError = "";
    result = await invoke(command, args);
  } catch (error) {
    localError = String(error);
  }
  render();
  return result;
}

// --- Rendering ---------------------------------------------------------------

function render() {
  const { status } = view;
  const idle = status === "disconnected";
  document.body.dataset.status = status;
  $("status").textContent = STATUS[status];
  const server = profile();
  $("detail").textContent = view.step;
  $("detail").hidden = idle || !view.step;
  // Signing in again takes the place of the graph.
  $("graph").toggleAttribute("hidden", Boolean(view.step));
  $("server-form").hidden = Boolean(server);
  $("facts").hidden = !view.connectedAt;

  const action = $("action");
  action.textContent = idle ? "Connect" : status === "connecting" ? "Cancel" : "Disconnect";
  const installing = view.update.state === "installing";
  action.disabled = status === "disconnecting" || (idle && ((!server && !address()) || installing));
  action.classList.toggle("primary", idle);

  const problem = view.error?.untrusted ? "" : view.error?.message;
  $("error").textContent = localError || problem || view.warning || "";
  $("error").classList.toggle("warning", !localError && !problem);
  $("error").title = $("error").textContent;
  $("choose").hidden = !view.error?.needsCertificate || Boolean(localError);
  renderServer();
  renderSettings();
  renderFacts();
  renderTraffic();
  renderPrompt();
  renderUpdate();
}

function renderUpdate() {
  const { state, version, percent, error } = view.update;
  $("version").textContent = view.version ? `Version ${view.version}` : "";
  $("check").hidden = !(state in CHECK);
  $("check").textContent = CHECK[state] ?? "";
  $("check").disabled = state === "checking";

  $("update").hidden = state in CHECK;
  if (state in CHECK) return;
  $("update-title").textContent = {
    available: error ? "The update didn’t finish" : `GProtect ${version} is available`,
    downloading: `Downloading GProtect ${version}`,
    installing: `Installing GProtect ${version}`,
  }[state];
  $("update-detail").textContent = {
    available: error || (view.status === "disconnected" ? "The app restarts by itself." : "Your VPN will disconnect."),
    downloading: `${percent}%`,
    installing: "The app restarts when it’s done.",
  }[state];
  $("update-detail").title = $("update-detail").textContent;
  $("install").hidden = state !== "available";
  $("install").textContent = error ? "Try again" : "Update";
  $("update-progress").hidden = state === "available";
  if (state === "downloading") $("update-progress").value = percent;
  else $("update-progress").removeAttribute("value");
}

function renderServer() {
  const server = profile();
  const idle = view.status === "disconnected";
  $("profile-picker").hidden = !server;
  $("profile").disabled = !idle;
  if (!idle) toggleMenu($("profile"), $("profile-menu"), false);

  const choices = server?.mode === "portal" ? server.gateways : [];
  $("server").hidden = !server || Boolean(view.connectedAt);
  $("server-row").hidden = !idle;
  $("server-address").disabled = !idle;
  $("gateway-field").hidden = choices.length === 0;
  const options = [new Option("Best gateway", ""), ...choices.map(({ name, address }) => new Option(name, address))];
  $("gateway").replaceChildren(...options);
  // A pick the portal no longer offers falls back to automatic.
  const picked = choices.some((choice) => choice.address === server?.gateway);
  $("gateway").value = picked ? server.gateway : "";

  $("server-options").hidden = !server;
  if (server) {
    $("profile-name").textContent = label(server);
    $("options-title").textContent = label(server);
    $("server-mode").textContent = server.mode === "portal" ? "Portal" : "Gateway";
    $("server-address").textContent = server.address;
    $("remember").checked = !server.askSignIn;
    $("forget").hidden = server.saved.length === 0;
    $("hip").checked = server.hip;
    $("trust").checked = server.trustCertificate;
    $("browser").checked = server.browser;
    const file = server.certificate?.path.split(/[\\/]/).pop();
    $("certificate").textContent = file ? `Certificate: ${file}` : "Choose client certificate…";
    $("certificate-remove").hidden = !file;
  }
}

function renderSettings() {
  $("reconnect").checked = view.autoReconnect;
  $("autostart").checked = view.autostart;
  $("connect-at-start").checked = view.connectAtStart;
  $("connect-at-start").disabled = !view.autostart;
}

function renderFacts() {
  if (!view.connectedAt) return;
  $("duration").textContent = duration(Date.now() / 1000 - view.connectedAt);
  $("gateway-name").textContent = $("gateway-name").title = view.gateway?.name ?? "–";
  $("ip").textContent = view.tunnel.ip ?? "–";
  $("received").textContent = bytes(view.received);
  $("sent").textContent = bytes(view.sent);
}

function renderTraffic() {
  if (!view.connectedAt || document.hidden) return;
  const { down, up } = view.status === "connected" ? traffic.latest : { down: 0, up: 0 };
  $("speed-down").textContent = `${bytes(Math.round(down))}/s`;
  $("speed-up").textContent = `${bytes(Math.round(up))}/s`;
  // Room for the thickness of the lines.
  const line = traffic.line("down", 312, 36);
  $("graph-down").setAttribute("d", line);
  $("graph-up").setAttribute("d", traffic.line("up", 312, 36));
  const start = line.slice(1, line.indexOf(" "));
  $("graph-area").setAttribute("d", line && `${line}V40H${start}Z`);
}

function field(labelText, attributes) {
  const label = document.createElement("label");
  const input = Object.assign(document.createElement("input"), { required: true, ...attributes });
  label.append(labelText, input);
  return label;
}

// Rebuilt only when the prompt changes, so an update never clears typing.
function renderPrompt() {
  const { prompt } = view;
  const key = JSON.stringify(prompt ?? null);
  if (key === shownPrompt) return;
  shownPrompt = key;
  const dialog = $("sign-in");
  if (!prompt) {
    dialog.close();
    $("sign-in-fields").replaceChildren();
    return;
  }
  $("sign-in-title").textContent = {
    password: "Sign in",
    code: "Verification",
    certificate: "Client certificate",
  }[prompt.kind];
  $("sign-in-message").textContent = prompt.message;
  $("sign-in-error").textContent = prompt.error ?? "";
  $("sign-in-fields").replaceChildren(
    ...{
      password: () => [
        field(prompt.usernameLabel, { value: prompt.username, autocapitalize: "off", spellcheck: false }),
        field(prompt.passwordLabel, { type: "password" }),
      ],
      code: () => [field("Code", { autocomplete: "one-time-code" })],
      certificate: () => [field("Password", { type: "password" })],
    }[prompt.kind](),
  );
  if (!dialog.open) dialog.showModal();
  const inputs = [...dialog.querySelectorAll("input")];
  (inputs.find((input) => !input.value) ?? inputs[0]).focus();
}

// --- Menus -------------------------------------------------------------------

function toggleMenu(button, menu, open = menu.hidden) {
  menu.hidden = !open;
  button.setAttribute("aria-expanded", String(open));
}

function closeMenus() {
  toggleMenu($("more"), $("more-menu"), false);
  toggleMenu($("profile"), $("profile-menu"), false);
}

$("more").addEventListener("click", () => toggleMenu($("more"), $("more-menu")));
$("profile").addEventListener("click", () => {
  $("profile-list").replaceChildren(
    ...view.servers.map((server) => {
      const item = Object.assign(document.createElement("button"), { className: "menu-item profile-item" });
      if (server.id === view.selected) item.setAttribute("aria-current", "true");
      item.append(label(server));
      if (server.name) {
        item.append(Object.assign(document.createElement("small"), { textContent: server.address }));
      }
      item.addEventListener("click", () => {
        closeMenus();
        call("select_profile", { id: server.id });
      });
      return item;
    }),
  );
  toggleMenu($("profile"), $("profile-menu"));
  $("profile-list").querySelector("[aria-current]")?.scrollIntoView({ block: "nearest" });
});
document.addEventListener("pointerdown", ({ target }) => {
  if (!target.closest(".popover, #more, #profile")) closeMenus();
});
document.addEventListener("keydown", ({ key }) => {
  if (key === "Escape") closeMenus();
});

// --- Actions -----------------------------------------------------------------

async function connect() {
  const details = { name: "", address: address(), mode: $("mode").value };
  const id = profile()?.id ?? (await call("save_profile", { id: null, details }));
  if (id) await call("connect", { id });
}

$("action").addEventListener("click", () => (view.status === "disconnected" ? connect() : call("disconnect")));
$("server-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (view.status === "disconnected" && address()) connect();
});
$("address").addEventListener("input", () => {
  localError = "";
  view.error = null;
  render();
});
$("gateway").addEventListener("change", ({ target }) =>
  call("set_gateway", { id: view.selected, gateway: target.value || null }),
);

const saveOptions = () =>
  call("set_options", {
    id: view.selected,
    hip: $("hip").checked,
    trustCertificate: $("trust").checked,
    browser: $("browser").checked,
  });
for (const id of ["hip", "trust", "browser"]) $(id).addEventListener("change", saveOptions);

$("remember").addEventListener("change", ({ target }) =>
  call("set_remember", { id: view.selected, remember: target.checked }),
);
$("forget").addEventListener("click", () => {
  closeMenus();
  call("forget_sign_in", { id: view.selected });
});

const saveSettings = () =>
  call("set_settings", { autoReconnect: $("reconnect").checked, connectAtStart: $("connect-at-start").checked });
$("reconnect").addEventListener("change", saveSettings);
$("connect-at-start").addEventListener("change", saveSettings);
$("autostart").addEventListener("change", ({ target }) => call("set_autostart", { enabled: target.checked }));

const chooseCertificate = () => {
  closeMenus();
  return call("choose_certificate", { id: view.selected });
};
$("certificate").addEventListener("click", chooseCertificate);
$("certificate-remove").addEventListener("click", () => call("remove_certificate", { id: view.selected }));
$("choose").addEventListener("click", async () => {
  await chooseCertificate();
  if (profile()?.certificate) connect();
});
$("log").addEventListener("click", () => {
  closeMenus();
  call("open_log");
});
$("quit").addEventListener("click", () => call("quit"));
$("repository").addEventListener("click", () => call("open_repository"));
$("check").addEventListener("click", () => call("check_for_updates"));
$("install").addEventListener("click", () => call("install_update"));

$("sign-in").addEventListener("submit", (event) => {
  event.preventDefault();
  const inputs = [...$("sign-in-fields").querySelectorAll("input")];
  call("answer", { values: inputs.map((input) => input.value) });
});
$("sign-in-cancel").addEventListener("click", () => call("answer", { values: null }));
$("sign-in").addEventListener("cancel", (event) => {
  event.preventDefault();
  call("answer", { values: null });
});

// The profile being edited, or null for a new one.
let edited = null;

function editProfile(server) {
  closeMenus();
  edited = server?.id ?? null;
  $("profile-title").textContent = server ? "Edit profile" : "Add a profile";
  $("edit-address").value = server?.address ?? "";
  $("edit-name").value = server?.name ?? "";
  $("edit-mode").value = server?.mode ?? "portal";
  $("profile-remove").hidden = !server;
  $("profile-error").textContent = "";
  $("profile-editor").showModal();
}

async function finishEditing(command, args) {
  try {
    await invoke(command, args);
    localError = "";
    $("profile-editor").close();
  } catch (error) {
    $("profile-error").textContent = String(error);
  }
}

$("profile-add").addEventListener("click", () => editProfile());
$("profile-edit").addEventListener("click", () => editProfile(profile()));
$("server-address").addEventListener("click", () => editProfile(profile()));
$("profile-cancel").addEventListener("click", () => $("profile-editor").close());
$("profile-remove").addEventListener("click", () => finishEditing("remove_profile", { id: edited }));
$("profile-editor").addEventListener("submit", (event) => {
  event.preventDefault();
  const details = { name: $("edit-name").value, address: $("edit-address").value, mode: $("edit-mode").value };
  finishEditing("save_profile", { id: edited, details });
});

$("untrusted-cancel").addEventListener("click", () => $("untrusted").close());
$("untrusted-accept").addEventListener("click", async () => {
  $("untrusted").close();
  const { id, hip, browser } = profile();
  await call("set_options", { id, hip, browser, trustCertificate: true });
  await call("connect", { id });
});

// --- Start -------------------------------------------------------------------

await listen("view", ({ payload }) => {
  // A connection can also start from the tray.
  if (view.status === "disconnected" && payload.status !== "disconnected") localError = "";
  const failed = view.status !== "disconnected" && payload.status === "disconnected";
  view = payload;
  if (!view.connectedAt) traffic = new Traffic();
  else if (view.status === "connected") traffic.add(Date.now(), view.received, view.sent);
  render();
  if (failed && view.error?.untrusted) {
    $("untrusted-server").textContent = profile().address;
    $("untrusted").showModal();
  }
});
view = await invoke("view");
render();
setInterval(renderFacts, 1000);
document.addEventListener("visibilitychange", render);
