import { bytes, duration } from "./format.js";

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

const address = () => $("address").value.trim();
const currentServer = () => view.servers.find((server) => server.address === address());

async function call(command, args) {
  try {
    localError = "";
    await invoke(command, args);
  } catch (error) {
    localError = String(error);
  }
  render();
}

// --- Rendering ---------------------------------------------------------------

function render() {
  const { status } = view;
  const idle = status === "disconnected";
  const online = status === "connected" || status === "reconnecting";
  document.body.dataset.status = status;
  $("status").textContent = STATUS[status];
  $("detail").textContent = online ? (view.gateway?.name ?? "") : status === "connecting" ? view.step : "";
  $("server-form").hidden = online;
  $("facts").hidden = !online;
  for (const id of ["address", "mode", "saved"]) $(id).disabled = !idle;
  $("saved").hidden = view.servers.length === 0;

  const action = $("action");
  action.textContent = idle ? "Connect" : status === "connecting" ? "Cancel" : "Disconnect";
  const installing = view.update.state === "installing";
  action.disabled = status === "disconnecting" || (idle && (!address() || installing));
  action.classList.toggle("primary", idle);

  $("error").textContent = localError || (view.error?.untrusted ? "" : (view.error?.message ?? ""));
  $("error").title = $("error").textContent;
  renderServer();
  renderFacts();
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
  const server = currentServer();
  const choices = $("mode").value === "portal" ? (server?.gateways ?? []) : [];
  $("gateway-field").hidden = view.status !== "disconnected" || choices.length === 0;
  const options = [new Option("Best gateway", ""), ...choices.map(({ name, address }) => new Option(name, address))];
  $("gateway").replaceChildren(...options);
  // A pick the portal no longer offers falls back to automatic.
  const picked = choices.some((choice) => choice.address === server?.gateway);
  $("gateway").value = picked ? server.gateway : "";

  $("server-options").hidden = !server;
  if (server) {
    $("options-title").textContent = server.address;
    $("hip").checked = server.hip;
    $("trust").checked = server.trustCertificate;
    $("remove").disabled = view.status !== "disconnected";
  }
}

function renderFacts() {
  if (!view.connectedAt) return;
  $("duration").textContent = duration(Date.now() / 1000 - view.connectedAt);
  $("ip").textContent = view.tunnel.ip ?? "–";
  $("received").textContent = bytes(view.received);
  $("sent").textContent = bytes(view.sent);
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
  const password = prompt.kind === "password";
  $("sign-in-title").textContent = password ? "Sign in" : "Verification";
  $("sign-in-message").textContent = prompt.message;
  $("sign-in-error").textContent = prompt.error ?? "";
  $("sign-in-fields").replaceChildren(
    ...(password
      ? [
          field(prompt.usernameLabel, { value: prompt.username, autocapitalize: "off", spellcheck: false }),
          field(prompt.passwordLabel, { type: "password" }),
        ]
      : [field("Code", { autocomplete: "one-time-code" })]),
  );
  if (!dialog.open) dialog.showModal();
  const inputs = [...dialog.querySelectorAll("input")];
  (inputs.find((input) => !input.value) ?? inputs[0]).focus();
}

function selectServer(server) {
  $("address").value = server?.address ?? "";
  $("mode").value = server?.mode ?? "portal";
}

// --- Menus -------------------------------------------------------------------

function toggleMenu(button, menu, open = menu.hidden) {
  menu.hidden = !open;
  button.setAttribute("aria-expanded", String(open));
}

function closeMenus() {
  toggleMenu($("more"), $("more-menu"), false);
  toggleMenu($("saved"), $("saved-menu"), false);
}

$("more").addEventListener("click", () => toggleMenu($("more"), $("more-menu")));
$("saved").addEventListener("click", () => {
  $("saved-menu").replaceChildren(
    ...view.servers.map((server) => {
      const item = Object.assign(document.createElement("button"), {
        type: "button",
        className: "menu-item",
        textContent: server.address,
      });
      item.addEventListener("click", () => {
        selectServer(server);
        closeMenus();
        render();
      });
      return item;
    }),
  );
  toggleMenu($("saved"), $("saved-menu"));
});
document.addEventListener("pointerdown", ({ target }) => {
  if (!target.closest(".popover, #more, #saved")) closeMenus();
});
document.addEventListener("keydown", ({ key }) => {
  if (key === "Escape") closeMenus();
});

// --- Actions -----------------------------------------------------------------

const connect = () => call("connect", { address: address(), mode: $("mode").value });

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
$("mode").addEventListener("change", render);
$("gateway").addEventListener("change", ({ target }) =>
  call("set_gateway", { address: address(), gateway: target.value || null }),
);

const saveOptions = () =>
  call("set_options", { address: address(), hip: $("hip").checked, trustCertificate: $("trust").checked });
$("hip").addEventListener("change", saveOptions);
$("trust").addEventListener("change", saveOptions);
$("remove").addEventListener("click", async () => {
  const removed = address();
  selectServer(view.servers.find((server) => server.address !== removed));
  closeMenus();
  await call("remove_server", { address: removed });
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

$("untrusted-cancel").addEventListener("click", () => $("untrusted").close());
$("untrusted-accept").addEventListener("click", async () => {
  $("untrusted").close();
  const { address, mode, hip } = view.servers[0];
  await call("set_options", { address, hip, trustCertificate: true });
  await call("connect", { address, mode });
});

// --- Start -------------------------------------------------------------------

await listen("view", ({ payload }) => {
  // A connection can also start from the tray, for another server than typed.
  if (view.status === "disconnected" && payload.status !== "disconnected") {
    selectServer(payload.servers[0]);
    localError = "";
  }
  const failed = view.status !== "disconnected" && payload.status === "disconnected";
  view = payload;
  render();
  if (failed && view.error?.untrusted) {
    $("untrusted-server").textContent = view.servers[0].address;
    $("untrusted").showModal();
  }
});
view = await invoke("view");
selectServer(view.servers[0]);
render();
setInterval(renderFacts, 1000);
