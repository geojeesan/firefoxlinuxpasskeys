# Privacy Policy for Linux Passkey Vault

**Effective Date:** October 29, 2026  
**Extension Name:** Linux Passkey Vault (Sandboxed FIDO2)  
**Extension ID:** `linux-passkeys@sandbox.local`

---

## 1. Summary: Zero Data Collection

**Linux Passkey Vault does not collect, transmit, store, share, or sell any personal data, browsing history, telemetry, analytics, or passkey credentials on any external server controlled by the developers.**

In accordance with Mozilla's Built-in Data Consent specification, this extension declares:
```json
"data_collection_permissions": {
  "required": ["none"]
}
```

---

## 2. How Passkeys and Credentials Are Stored

- **100% Local Browser Storage:** All passkey records, relying party identifiers (`rpId`), user handles, and cryptographic keys are stored strictly on your local device inside your Firefox profile (`browser.storage.local`).
- **End-to-End Local Encryption (`AES-256-GCM`):**
  - Your Universal Passcode is never stored in plaintext or Reversible form. It is processed locally via `PBKDF2-HMAC-SHA256` (310,000 iterations with a random 16-byte salt) to derive a wrapping key.
  - The Vault Master Key and each individual FIDO2 credential private key (`ES256` / `RS256`) are encrypted locally using `AES-256-GCM` with unique 12-byte initialization vectors (IVs) and authenticated with the credential ID as Additional Authenticated Data (AAD).
- **Encrypted Backups:** If you choose to export a backup from the Preferences page, the exported `.json` file remains encrypted with your Universal Passcode and is saved directly to your local filesystem.

---

## 3. How Phone QR Authentication (`FIDO:/` CTAP 2.2 Hybrid Transport) Works

When you choose to authenticate using a passkey stored on your phone (`FIDO:/...` QR code):

1. **Localhost Bridge (`127.0.0.1:8765`):** The Firefox extension communicates exclusively with the optional `linux-passkey-bridge` helper script running on your own computer (`http://127.0.0.1:8765`) to listen for Bluetooth Low Energy (`BLE`) advertisements from your phone via your local Linux BlueZ stack.
2. **Standard FIDO2 caBLE v2 Tunnel:** Per the FIDO2 CTAP 2.2 specification, your phone and `linux-passkey-bridge` establish an end-to-end encrypted `Noise_KNpsk0_P256_AESGCM_SHA256` channel using keys derived from the ephemeral QR code secret and Bluetooth advertisement. The standard WebSocket rendezvous server selected by your mobile operating system (`wss://cable.ua5v.com` or `wss://cable.auth.com`) only relays opaque, end-to-end encrypted CTAP2 frames and cannot read or decrypt any authentication data.
3. **Ephemeral Session Data:** Ephemeral QR session keys exist only in memory (`RAM`) for a maximum of 90 seconds and are immediately discarded once the WebAuthn assertion completes or expires.

---

## 4. Justification of Browser Permissions

Linux Passkey Vault requests only the minimum WebExtension permissions necessary to function as a FIDO2 / WebAuthn authenticator:

- **`storage`**: Used solely to store your encrypted passkey vault and extension preferences locally in `browser.storage.local`.
- **`<all_urls>` and Content Scripts**: Required so the extension can intercept `navigator.credentials.create()` and `navigator.credentials.get()` WebAuthn API requests on websites where you use passkeys, and render the isolated Shadow DOM authentication prompt.
- **`activeTab` and `tabs`**: Used only to display passkeys matching the currently active website domain in the toolbar popup and to open the extension's local Preferences or Demo pages.

---

## 5. Third-Party Services & Tracking

- **No Analytics or Telemetry:** This extension contains no analytics SDKs, crash reporters, tracking pixels, or remote scripts.
- **No External Vault Dependencies:** Everything runs locally inside Firefox (and optionally `linux-passkey-bridge` on `127.0.0.1`).

---

## 6. Changes to This Privacy Policy

If this Privacy Policy is updated in future versions of the extension, the revised policy will be committed to the project repository and included in the release notes with an updated Effective Date.
