# Linux Passkey Vault (Sandboxed FIDO2 Add-on for Firefox)

A self-contained, zero-dependency Firefox WebExtension that implements **FIDO2 / WebAuthn Passkeys** directly inside the sandboxed browser environment on Linux (including **Flatpak Firefox** `org.mozilla.firefox`) with local `AES-256-GCM` encryption, **Universal Passcode** signing, and native **CTAP 2.2 Hybrid (`FIDO:/` QR + Bluetooth LE)** phone authentication.

---

## Key Features

1. **WebAuthn Request Interception (`create` & `get`)**:
   - Hooks `navigator.credentials.create`, `navigator.credentials.get`, `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable`, and `PublicKeyCredential.isConditionalMediationAvailable` in both Firefox's CSP-immune `wrappedJSObject` Xray world and page realm.
   - Returns spec-compliant `PublicKeyCredential`, `AuthenticatorAttestationResponse`, and `AuthenticatorAssertionResponse` instances with canonical CBOR `COSE_Key` (`ES256` P-256 `-7` & `RS256` `-257`) and ASN.1 DER-encoded ECDSA signatures.
2. **Local Encrypted Vault with Universal Passcode**:
   - Derives a 256-bit wrapping key from your **Universal Passcode** using `PBKDF2-HMAC-SHA256` (310,000 iterations, 16-byte random salt).
   - Encrypts the Vault Master Key and every passkey's private key (`privateJwk`) using `AES-256-GCM` with unique 12-byte IVs and `credentialId` Additional Authenticated Data (AAD), stored inside `browser.storage.local`.
3. **Native iPhone / Android Passkey Authentication (`FIDO:/` QR + Bluetooth LE)**:
   - Uses the standard **FIDO2 CTAP 2.2 Hybrid Transport (`caBLE v2`)** protocol via the lightweight local bridge service (`linux-passkey-bridge`).
   - Scanning the `FIDO:/...` QR code with your iPhone Camera or Android QR scanner triggers the native iOS Passkey / Face ID or Android Biometric prompt over Bluetooth LE—even when Firefox is running inside a restricted Flatpak sandbox.
   - If `linux-passkey-bridge` is not detected on `127.0.0.1:8765`, the modal automatically replaces the Phone QR button with a **⬇ Download Phone Bridge** button.

---

## Setting Up Phone Authentication (`linux-passkey-bridge`)

Because sandboxed browsers (such as Flatpak Firefox) cannot access raw BlueZ Bluetooth LE advertisements directly from JavaScript, phone QR authentication (`FIDO:/...`) uses a lightweight, single-file local helper script (`linux-passkey-bridge`) that listens on `127.0.0.1:8765` and runs automatically on login.

### 1. Download & Install `linux-passkey-bridge`

Download [`linux-passkey-bridge`](https://github.com/geojeesan/firefoxlinuxpasskeys/releases/download/v1.0/linux-passkey-bridge) (or click **⬇ Download Phone Bridge** inside the extension modal) and run:

```bash
chmod +x linux-passkey-bridge
./linux-passkey-bridge install
```

What `./linux-passkey-bridge install` does:
- Copies the standalone executable to `~/.local/bin/linux-passkey-bridge`.
- Creates and enables a **systemd user service** (`~/.config/systemd/user/linux-passkey-bridge.service`) so it starts automatically on login.
- Creates an **XDG Autostart** entry (`~/.config/autostart/linux-passkey-bridge.desktop`) for non-systemd desktop environments.

### 2. Managing the Bridge Service

```bash
# Check live daemon and service status
linux-passkey-bridge status

# Run manually in the foreground (for debugging)
linux-passkey-bridge run

# Stop and remove the startup service and binary
linux-passkey-bridge uninstall
```

### 3. System Requirements for `linux-passkey-bridge`
- Linux with **BlueZ** (`bluetooth.service` active and Bluetooth powered on).
- Python 3 with `dbus`, `gi` (PyGObject), `cryptography`, and `websockets` (pre-installed on most Fedora/GNOME/Ubuntu/Arch systems, or installable via `pip install cryptography websockets`).

---

## Installing the Firefox Add-on

### Option 1: Install from Mozilla Add-ons (AMO)
Install directly from Firefox Add-ons:
- **Firefox Add-ons (AMO):** https://addons.mozilla.org/en-US/firefox/addon/linux-passkey-vault

Or drag and drop `dist/linux-passkey-vault.xpi` into Firefox if installing a signed `.xpi` locally.

### Option 2: Load in Flatpak Firefox / Development (`about:debugging`)
1. Run `./package-xpi.sh` to build `dist/linux-passkey-vault.xpi` (automatically copied to `~/Downloads/linux-passkey-vault.xpi` for Flatpak Firefox).
2. Open Firefox and navigate to `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on...** and select `~/Downloads/linux-passkey-vault.xpi`.

---

## Updating the `linux-passkey-bridge` Download Link Before Publishing

Before publishing your release, update the `BRIDGE_DOWNLOAD_URL` constant in [`lib/sync.js`](./lib/sync.js) (around line 24) to point to where you host the `linux-passkey-bridge` binary (for example, your GitHub Releases asset URL):

```js
// lib/sync.js
const BRIDGE_DOWNLOAD_URL = 'https://github.com/geojeesan/firefoxlinuxpasskeys/releases/download/v1.0/linux-passkey-bridge';
```
Then run `./package-xpi.sh` to rebuild `dist/linux-passkey-vault.xpi`.

---

## License & Privacy

- **License:** [MIT License](./LICENSE)
- **Privacy Policy:** [PRIVACY.md](./PRIVACY.md) — Zero data collection (`"data_collection_permissions": { "required": ["none"] }`). All passkeys are encrypted with `AES-256-GCM` and stored strictly in local browser storage.
