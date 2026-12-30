# GProtect developer guide

The desktop app from the [main README](../../README.md), which covers what it
does and how to install and use it.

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

Install the build prerequisites from the [main README](../../docs/gpclient.md#building-from-source), then:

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

## Release

1. Set the version in `src-tauri/Cargo.toml` and in the main README's download links.
2. Add a section for it to [CHANGELOG.md](CHANGELOG.md). It becomes the release notes.
3. Push a matching tag, such as `v1.1.1`. The **GProtect app** workflow builds
   the installers and publishes them.
