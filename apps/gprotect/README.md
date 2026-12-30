# GProtect

A small desktop app for GlobalProtect VPNs on Windows, macOS and Linux. Enter
the server address, sign in, and connect.

GProtect is an independent, open-source project (GPL-3.0) built on this
repository's sign-in code and OpenConnect. It is not affiliated with Palo Alto
Networks, and it is not GP Connect, the commercial app from the upstream project.

## What it does

- Connects to a portal or directly to a gateway.
- Signs in with a password, a verification code, or your organization's web page (SAML).
- Remembers servers, usernames and your gateway choice. It never saves passwords.
- Sends the host report (HIP) that some gateways require.
- Stays in the tray while connected, and restores your network settings when it disconnects.

Not included yet: client certificates, sign-in through your own browser (which
some security keys need), local proxy mode, and automatic updates.

## Install

The **GProtect app** workflow builds the installers. Download them from a
workflow run, or push a tag such as `gprotect-v0.1.0` to publish a release.

| System | File | Notes |
| --- | --- | --- |
| Windows 10/11 x64 | `.exe` | Not code-signed, so SmartScreen warns: **More info**, then **Run anyway**. |
| macOS 15+, Apple silicon | `.dmg` | Not notarized. After the first blocked launch, use **System Settings > Privacy & Security > Open Anyway**. |
| Ubuntu 22.04+, Debian 12+ | `.deb` | `sudo apt install ./GProtect_*.deb` |
| Fedora | `.rpm` | `sudo dnf install ./GProtect-*.rpm` |

The system asks for administrator permission when you connect, because
opening a VPN tunnel changes network settings.

## Certificates

GProtect refuses a server whose certificate it cannot verify, and offers to
connect anyway. That is common for servers used by IP address. Accepting turns
certificate checks off for that server until you clear **Accept any certificate**
in the menu, so prefer the server's proper name when it has one.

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

## Develop

Install the build prerequisites from the [main README](../../README.md#building-from-source), then:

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
`--mfa` or `--saml` to try the other sign-ins.
