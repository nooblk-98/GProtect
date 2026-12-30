# Changelog

## 1.1.5

### Added

- **Your password is remembered.** After you connect once, GProtect saves your password and uses it from then on. It is kept in Windows Credential Manager, the Mac keychain or your Linux keyring, separately for each profile. The password of a client certificate is saved too.
- Web sign-in is remembered for as long as your organization allows.
- **Forget saved sign-in** and **Remember my sign-in** in the **•••** menu, to remove what was saved or to turn saving off.
- **A live graph** of your download and upload speed over the last minute, while you're connected.

### Changed

- The window has a new background of connected hexagons, for the light and dark themes.
- The window is smaller and better arranged, without the empty space in the middle. The server address and gateway are together above **Connect**.
- If the server refuses a saved password, GProtect forgets it and asks you, instead of trying it again.

### Known limits

- Codes from an app or a text message work only once, so you still enter those. You also still approve the administrator prompt.
- Connecting with a saved password was tested on Linux, with a test server. On Windows and Mac, only saving and reading passwords was tested, automatically.
- On a Mac, macOS may ask after an update whether GProtect may use the saved password. Choose **Always Allow**.
- The installers aren't signed, so Windows and macOS show a warning the first time. The README explains how to continue.
- There is no version for Intel Macs.

## 1.1.4

### Added

- **VPN profiles.** Save several VPNs, each with its own name, address, username, gateway, certificate and options. Choose one under the status and press **Connect**.
- Profiles can be edited, and two profiles can use the same server, for example with different accounts.

### Changed

- Your saved servers become profiles, with their settings. Until you give one a name, it shows its address.
- **Then connect the VPN** connects to the profile you chose last.
- Removing a server is now in **Edit this profile…**.

### Known limits

- The new features have been tested only on Linux, with a test server. On Windows and Mac they are built automatically but haven't been tried yet.
- To change to another profile, disconnect first.
- The installers aren't signed, so Windows and macOS show a warning the first time. The README explains how to continue.
- There is no version for Intel Macs.

## 1.1.3

### Added

- **Automatic reconnect.** The VPN comes back after sleep, a Wi-Fi change or a dropped connection. If the sign-in has expired, the app signs in again by itself when it can, without another administrator prompt. Turn it off with **Reconnect automatically** in the menu.
- **Sign-in with your own browser**, so security keys, passkeys and saved passwords work. Turn on **Sign in with my browser** in the menu. Your organization's server has to allow it. If it doesn't, the app uses its own sign-in window.
- **Client certificates** from a `.p12`, `.pfx` or `.pem` file.
- **Start with the computer**, with an option to connect the VPN right away.

### Changed

- While reconnecting is on, your password stays in memory until you disconnect. It is still never saved.

### Known limits

- The features new in this version have been tested only on Linux, with a test server. Earlier versions have been tested on real Windows and Mac computers, but these features haven't been tried there yet.
- Client certificates on smart cards, or in the Windows or Mac certificate store, aren't supported yet.
- The installers aren't signed, so Windows and macOS show a warning the first time. The README explains how to continue.
- There is no version for Intel Macs.

## 1.1.2

### Added

- An installer for Windows on ARM, such as Copilot+ PCs with a Snapdragon processor.

### Known limits

- Connecting has been tested only with a test server, on Linux. After this release, the app was also reported working on real Windows and Mac computers.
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
