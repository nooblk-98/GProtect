# Changelog

## 1.1.2

### Added

- An installer for Windows on ARM, such as Copilot+ PCs with a Snapdragon processor.

### Known limits

- Connecting has been tested only with a test server, on Linux. The Mac app has been tried on a real Mac. The Windows installers are built and tested automatically, but nobody has tried them on a real PC yet.
- The installers aren't signed, so Windows and macOS show a warning the first time. The README explains how to continue.
- There is no version for Intel Macs.
- Client certificates, and security keys that need your own browser, aren't supported yet.

## 1.1.1

The first release of GProtect, a simple GlobalProtect VPN app for Windows, macOS and Linux.

### Added

- Connect to a GlobalProtect portal, or directly to a gateway.
- Sign in with a password, a verification code, or your organization's web page (SAML).
- Choose a gateway, or let the app pick the best one.
- See the connection time, VPN address and data used.
- Save servers and usernames. Passwords are never saved.
- Send the host report (HIP) that some organizations require.
- Keep the VPN running from the system tray or menu bar with the window closed.
- Update from inside the app: it finds new releases on GitHub, and one press installs them and restarts the app.
- See the version at the bottom of the window, and open the project on GitHub from the top corner.
- Get a warning before connecting to a server whose certificate can't be verified.

### Known limits

- Connecting has been tested only on Linux, with a test server. The Windows and Mac installers are built automatically but nobody has connected or updated with them yet.
- The installers aren't signed, so Windows and macOS show a warning the first time. The README explains how to continue.
- There is no version for Intel Macs. Windows on ARM is planned for the next release.
- Client certificates, and security keys that need your own browser, aren't supported yet.
