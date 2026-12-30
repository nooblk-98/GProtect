# GProtect developer guide

The desktop app from the [main README](../../README.md), which covers what it
does and how to install and use it.

## Certificates

GProtect refuses a server whose certificate it cannot verify, and offers to
connect anyway. That is common for servers used by IP address. Accepting turns
certificate checks off for that profile until you clear **Accept any certificate**
in the menu or change its address, so prefer the server's proper name when it has one.

As in `gpclient`, the tunnel connection itself logs an unverifiable
certificate but does not refuse it. The sign-in before it does.

## How it works

| Part | Runs as | Job |
| --- | --- | --- |
| `src-tauri`, `ui` | you | The window, tray, settings and sign-in |
| `gpauth` | you | The sign-in window for web (SAML) logins |
| `tunnel` | administrator | Opens the tunnel with OpenConnect, then closes it |

The window and the tunnel helper talk over a loopback connection. The helper
proves itself with a one-time token from a private file before it is given the
VPN session. It takes no paths or commands from the window, and disconnects if
the window goes away. The messages are in [`gprotect-ipc`](../../crates/gprotect-ipc/src/lib.rs).

## Reconnecting

OpenConnect reconnects a dropped tunnel with the same session. The helper gives
it a push after sleep, and every 30 seconds while there is no network. When the
gateway refuses the session, or after five minutes, the helper reports the
tunnel as lost. The window then signs in again and sends the new session to the
helper that is still running, so there is no second administrator prompt.

What the server accepted (passwords, the portal's cookie and the unlocked client
certificate) is also kept in memory for this until the VPN is turned off.

## Saved sign-ins

[`vault.rs`](src-tauri/src/vault.rs) keeps what the server accepted in the
system's password store, under the service `GProtect`: passwords by server
address, the client certificate's password, and the portal's cookie after a web
sign-in. The cookie works until the portal says it has expired, and only some
portals give one. `settings.json` only lists which of these exist.

A refused password is deleted before the user is asked again, so it is never
repeated. The app has only an ad-hoc signature on macOS, so the keychain sees
every version as a different app and asks the user again after an update.

With **Accept any certificate** on, a saved password goes to whatever answers at
the address, without the user typing it.

`cargo test` checks the real store on Windows and macOS. On Linux, use
`cargo test -p gprotect -- --ignored` in a desktop session.

## Browser sign-in

`gpauth` opens the system's browser when the server allows it. The browser
returns the result through a `globalprotectcallback:` link, which reaches the
waiting `gpauth` through a desktop file (Linux), the registry (Windows) or the
app itself (macOS). The link can belong to only one program, so signing in this
way takes it over from GP Connect.

## Updates

[`update.rs`](src-tauri/src/update.rs) asks GitHub for the latest release and
offers it when its version is higher and it has a file for this computer. The
file must match the SHA-256 checksum GitHub publishes for it. It is then
installed with the package manager (Linux), by replacing the app bundle (macOS)
or by running the installer (Windows). Releases are not signed with a separate
key, so whoever can publish a release here can update every installation.

## Develop

Install [Rust](https://www.rust-lang.org/tools/install) 1.91 or later. The
"Install build dependencies" steps in the
[build workflow](../../.github/workflows/gprotect.yaml) list what else each
system needs. Then:

```sh
git submodule update --init
cargo build -p gprotect-tunnel -p gpauth
cargo run -p gprotect
```

On Linux, the tests and a stand-in VPN server need Python 3 and `openssl`:

```sh
cargo test -p gprotect -p gprotect-tunnel -p gprotect-ipc
node --test apps/gprotect/tests/*.test.mjs
python3 apps/gprotect/tests/mock_server.py --port 8443   # password: secret
```

Connect to `127.0.0.1:8443` and `ping 10.99.0.1` through the tunnel. Add
`--mfa`, `--saml`, `--browser` or `--client-ca` to try the other sign-ins, and ask
for `/mock/drop` or `/mock/end-sessions` to try reconnecting.

## Release

1. Set the version in `src-tauri/Cargo.toml` and in the main README's download links.
2. Add a section for it to [CHANGELOG.md](../../CHANGELOG.md). It becomes the release notes.
3. Merge to `main`. On GitHub, open **Actions > GProtect app > Run workflow**,
   tick **Release this version** and run it. It builds the installers, or reuses the
   ones from the pull request, creates the tag and publishes the release.
   Pushing a matching tag, such as `v1.1.2`, does the same.
