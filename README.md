<p align="center">
  <img alt="" src="apps/gprotect/src-tauri/icons/128x128@2x.png" width="96">
</p>

<h1 align="center">GProtect</h1>

<p align="center">
  A simple, free GlobalProtect VPN app for Windows, macOS and Linux.
</p>

<p align="center">
  <a href="#download">Download</a> ·
  <a href="#connect">Connect</a> ·
  <a href="#profiles">Profiles</a> ·
  <a href="#updates">Updates</a> ·
  <a href="#options">Options</a> ·
  <a href="#troubleshooting">Troubleshooting</a> ·
  <a href="CHANGELOG.md">What’s new</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/gprotect-showcase-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/gprotect-showcase-light.png">
    <img alt="Two GProtect windows: ready to connect with the Work profile, and connected with the time, VPN address and a graph of the download and upload speed" src="docs/images/gprotect-showcase-light.png" width="640">
  </picture>
</p>

Type your VPN address, sign in, and you’re connected. GProtect works with company and school VPNs that use Palo Alto Networks GlobalProtect.

## Features

- **Works with your usual sign-in:** a password, a verification code, a client certificate, or your organization’s web sign-in page.
- **Can sign in with your own browser,** so your security keys, passkeys and saved passwords work, if your organization allows it.
- **Reconnects by itself** after sleep or a network change.
- **Starts with your computer** if you like, and can connect right away.
- **Shows your download and upload speed** in a small live graph while you’re connected.
- **Picks the best gateway for you,** or lets you choose one.
- **Keeps several VPN profiles,** each with its own name and settings, so you can choose one and connect.
- **Remembers your password** after the first connection, in your computer’s own password store. You can turn this off.
- **Stays out of the way** in the system tray or menu bar while you’re connected.
- **Restores your network settings** when you disconnect.
- **Updates itself.** When a new version is out, press **Update** and the app does the rest.
- **Follows your system’s light or dark theme.**

## Download

| Your computer | Download |
| --- | --- |
| Windows 10 or 11 | [Intel/AMD (.exe)](https://github.com/nooblk-98/GProtect/releases/download/v1.1.5/GProtect_1.1.5_x64-setup.exe) · [ARM (.exe)](https://github.com/nooblk-98/GProtect/releases/download/v1.1.5/GProtect_1.1.5_arm64-setup.exe) |
| Mac with Apple silicon, macOS 15 or later | [Disk image (.dmg)](https://github.com/nooblk-98/GProtect/releases/download/v1.1.5/GProtect_1.1.5_arm64.dmg) |
| Ubuntu 22.04 or later, Debian 12 or later | [Intel/AMD (.deb)](https://github.com/nooblk-98/GProtect/releases/download/v1.1.5/GProtect_1.1.5_amd64.deb) · [ARM (.deb)](https://github.com/nooblk-98/GProtect/releases/download/v1.1.5/GProtect_1.1.5_arm64.deb) |
| Fedora | [Intel/AMD (.rpm)](https://github.com/nooblk-98/GProtect/releases/download/v1.1.5/GProtect-1.1.5-1.x86_64.rpm) · [ARM (.rpm)](https://github.com/nooblk-98/GProtect/releases/download/v1.1.5/GProtect-1.1.5-1.aarch64.rpm) |

### Supported processors

| System | Intel/AMD (x64) | ARM (arm64) |
| --- | --- | --- |
| Windows | ✅ | ✅ |
| macOS | Not available | ✅ Apple silicon (M1 or later) |
| Linux | ✅ | ✅ |

Not sure which you have? On Windows, look at **Settings > System > About > System type**. On a Mac, choose **Apple menu > About This Mac**. On Linux, run `uname -m`: `x86_64` is Intel/AMD and `aarch64` is ARM.

Every version is on the [releases page](https://github.com/nooblk-98/GProtect/releases).

### Windows

Open the installer. The app isn’t code-signed yet, so Windows may show a blue warning. Choose **More info**, then **Run anyway**.

### Mac

1. Open the disk image and drag GProtect into **Applications**.
2. Open GProtect. macOS blocks it the first time because the app isn’t notarized by Apple yet.
3. Go to **System Settings > Privacy & Security**, scroll down, and choose **Open Anyway**.

### Linux

Run the line for your system in the folder you downloaded to:

```sh
sudo apt install ./GProtect_1.1.5_*.deb   # Ubuntu, Debian
sudo dnf install ./GProtect-1.1.5-*.rpm   # Fedora
```

## Connect

1. Open GProtect and type the VPN address your organization gave you, such as `vpn.example.com`. Leave **Portal** selected unless you were told to use a gateway.
2. Choose **Connect** and sign in.
3. Your computer asks for administrator permission, because a VPN changes network settings. Approve it.

The shield turns green when you’re connected. You can close the window and the VPN stays on. Open it again from the tray or menu bar icon, and choose **Disconnect** when you’re done.

## Saved sign-in

After you connect once, GProtect saves your password and doesn’t ask for it again. It keeps it in Windows Credential Manager, the Mac keychain or your Linux keyring, separately for each profile, and never in its own files or log.

- **If the server refuses the saved password,** for example after you changed it, GProtect forgets it and asks you for the new one.
- **Codes** from an app or a text message work only once, so you still enter those.
- **Web sign-in** is remembered for as long as your organization allows. Some organizations ask every time.
- **To use another account,** choose **Forget saved sign-in** in the **•••** menu and connect again.
- **To stop saving,** turn off **Remember my sign-in** in the same menu. This also removes what was saved. Do this too if your password is different every time.

Removing a profile removes its saved sign-in. On a Mac, macOS may ask after an update whether GProtect may use the saved password. Enter your Mac password and choose **Always Allow**. On Linux, saving needs a keyring such as GNOME Keyring or KWallet, which most desktops have.

## Profiles

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/gprotect-profiles-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/gprotect-profiles-light.png">
    <img alt="The GProtect profile list with three VPNs, and the form for adding a profile" src="docs/images/gprotect-profiles-light.png" width="640">
  </picture>
</p>

If you use more than one VPN, make a profile for each. The first address you connect to becomes your first profile.

- **Add one:** press the profile name under the status and choose **Add a profile…**. Enter the server address, and a name such as “Work” if you like.
- **Connect with one:** press the profile name, choose a profile, then **Connect**. If you’re connected, disconnect first.
- **Change or remove one:** choose it, then **Edit this profile…** in the same list.

Each profile keeps its own sign-in, gateway, certificate and options.

## Updates

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/gprotect-update-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/gprotect-update-light.png">
    <img alt="GProtect showing that a new version is available, with an Update button" src="docs/images/gprotect-update-light.png" width="330">
  </picture>
</p>

GProtect looks for a new version on GitHub when it starts and every few hours. When there is one, press **Update**. The app downloads it, checks it, installs it and opens again. Approve the administrator prompt if your computer shows one. If the VPN is on, it disconnects first, so connect again afterwards.

Your version is at the bottom of the window, with a button to check for updates yourself.

## Options

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/gprotect-details-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/gprotect-details-light.png">
    <img alt="The GProtect sign-in form, and the menu with options for the current profile" src="docs/images/gprotect-details-light.png" width="640">
  </picture>
</p>

- **Gateway:** after your first sign-in, choose one above the server address, or leave **Best gateway**.
- **Send host report (HIP):** in the **•••** menu. Some organizations need this report about your computer before they allow access.
- **Sign in with my browser:** in the **•••** menu. Opens your organization’s sign-in page in your own browser instead of a GProtect window. If the server doesn’t allow that, GProtect uses its own window.
- **Choose client certificate:** in the **•••** menu. For organizations that give you a certificate file (`.p12`, `.pfx` or `.pem`). GProtect asks for its password the first time you connect.
- **Reconnect automatically:** in the **•••** menu, and on from the start. When the connection drops, GProtect gets it back. If your sign-in has expired, it signs in again, and asks you only when it needs a new code or web sign-in.
- **Start with the computer:** in the **•••** menu. GProtect starts quietly in the tray or menu bar. Turn on **Then connect the VPN** to connect with the profile you chose last too. You still approve the administrator prompt, and enter a code if your organization uses them.
- **Accept any certificate:** in the **•••** menu. Turns off certificate checks for that profile, so leave it off unless your VPN administrator says otherwise.

## Troubleshooting

**“Can’t verify this server”**
Check the address first, in **Edit this profile…**. Use the server’s name instead of an IP address if you have one. Choose **Connect anyway** only if your VPN administrator says to expect this message.

**The server doesn’t accept my sign-in**
Check your username and password, and try again. If your organization uses codes, wait for a new one.

**GProtect still asks for my password every time**
Check that **Remember my sign-in** is on in the **•••** menu. If a message says the password couldn’t be saved, your computer’s password store is locked or missing.

**I’m connected but can’t reach some sites or apps**
Turn on **Send host report (HIP)** in the **•••** menu and reconnect. If that doesn’t help, ask your VPN administrator whether your account has access.

**“This server needs a client certificate”**
Choose **Choose certificate…** and pick the file your organization gave you. If you don’t have one, ask your VPN administrator.

**My browser signed in, but GProtect is still waiting**
Allow the browser to open GProtect when it asks. If it didn’t ask, choose **Cancel** and connect again, or turn off **Sign in with my browser**.

**An update doesn’t install**
Try again, and approve the administrator prompt. On a Mac, GProtect must be in the **Applications** folder. You can also install the new version yourself from the [releases page](https://github.com/nooblk-98/GProtect/releases).

**It still doesn’t work**
Choose **Open log** in the **•••** menu. The log shows what happened during the last connection and is useful to your VPN administrator. Look through it before you share it, because it can include server addresses and your username.

## Not available yet

- Client certificates on smart cards, or in the Windows or Mac certificate store. Only files work
- Intel Macs

## Open Source Components

| Component | Type | License |
|-----------|------|---------|
| [GProtect](apps/gprotect) | Application | [GPL-3.0](LICENSE) |
| [gpapi](crates/gpapi) | Crate | [MIT](crates/gpapi/LICENSE) |
| [openconnect](crates/openconnect) | Rust wrapper crate | [MIT](crates/openconnect/LICENSE) |
| [upstream OpenConnect](crates/openconnect/deps/openconnect) | C library | [LGPL-2.1](crates/openconnect/deps/openconnect/COPYING.LGPL) |
| [common](crates/common) | Crate | [MIT](crates/common/LICENSE) |
| [browser-launcher](crates/browser-launcher) | Crate | [MIT](crates/browser-launcher/LICENSE) |
| [auth](crates/auth) | Crate | [GPL-3.0](crates/auth/LICENSE) |
| [gpservice](apps/gpservice) | Application | [GPL-3.0](apps/gpservice/LICENSE) |
| [gpclient](apps/gpclient) | Application | [GPL-3.0](apps/gpclient/LICENSE) |
| [gpauth](apps/gpauth) | Application | [GPL-3.0](apps/gpauth/LICENSE) |
| [gpgui-helper](apps/gpgui-helper) | Application | [GPL-3.0](apps/gpgui-helper/LICENSE) |

## About

GProtect is free and open source under the [GPL-3.0 license](LICENSE). It is an independent project and is not affiliated with or endorsed by Palo Alto Networks, Inc.

It is built on [GlobalProtect-openconnect](https://github.com/yuezk/GlobalProtect-openconnect) and [OpenConnect](https://www.infradead.org/openconnect/). GProtect is not GP Connect, the commercial app from the GlobalProtect-openconnect project. For that app or the `gpclient` command line, go to [that project](https://github.com/yuezk/GlobalProtect-openconnect).

Want to build or change GProtect? See the [developer guide](apps/gprotect/README.md).
