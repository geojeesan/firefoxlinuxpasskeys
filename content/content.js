/**
 * Content Script for Linux Passkey Vault
 * 1. Injects WebAuthn hooks via Firefox `wrappedJSObject` (CSP-immune) + `page-bridge.js`
 * 2. Renders a Shadow-DOM isolated Passkey & QR Code Phone Sync modal
 */
(function () {
  'use strict';

  const extApi = typeof browser !== 'undefined' ? browser : chrome;
  const QRCodeGenerator = globalThis.QRCodeGenerator;

  // 1. Hook WebAuthn in Page Realm (CSP-safe via Firefox wrappedJSObject + script tag fallback)
  function installWebAuthnInterceptor() {
    // Inject page-bridge.js script into DOM for standard pages
    try {
      const script = document.createElement('script');
      script.src = extApi.runtime.getURL('content/page-bridge.js');
      script.async = false;
      (document.head || document.documentElement).appendChild(script);
      script.onload = () => script.remove();
    } catch (e) {}

    // Also install CSP-immune Firefox Xray hook via wrappedJSObject if available
    if (window.wrappedJSObject && typeof exportFunction === 'function') {
      try {
        const pageWin = window.wrappedJSObject;
        if (!pageWin.__linuxPasskeyVaultHooked && pageWin.navigator && pageWin.navigator.credentials) {
          pageWin.__linuxPasskeyVaultHooked = true;
          const nativeCreds = pageWin.navigator.credentials;
          const origCreate = nativeCreds.create ? nativeCreds.create.bind(nativeCreds) : null;
          const origGet = nativeCreds.get ? nativeCreds.get.bind(nativeCreds) : null;

          const toB64Url = (buf) => {
            if (!buf) return '';
            const bytes = new Uint8Array(buf.buffer || buf, buf.byteOffset || 0, buf.byteLength || buf.length || 0);
            let bin = '';
            for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
            return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
          };

          const toPageArrayBuffer = (b64url) => {
            if (!b64url) return new pageWin.ArrayBuffer(0);
            let b64 = String(b64url).replace(/-/g, '+').replace(/_/g, '/');
            while (b64.length % 4 !== 0) b64 += '=';
            const bin = atob(b64);
            const arr = new pageWin.Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
            return arr.buffer;
          };

          const buildPageCredential = (serialized, isCreate) => {
            const rawIdBuf = toPageArrayBuffer(serialized.rawId);
            const clientDataBuf = toPageArrayBuffer(serialized.response.clientDataJSON);
            const respObj = new pageWin.Object();

            if (isCreate) {
              const attBuf = toPageArrayBuffer(serialized.response.attestationObject);
              const authBuf = toPageArrayBuffer(serialized.response.authenticatorData);
              const pkBuf = toPageArrayBuffer(serialized.response.publicKey);
              const alg = serialized.response.publicKeyAlgorithm || -7;
              respObj.clientDataJSON = clientDataBuf;
              respObj.attestationObject = attBuf;
              respObj.getAuthenticatorData = exportFunction(() => authBuf, pageWin);
              respObj.getPublicKey = exportFunction(() => pkBuf, pageWin);
              respObj.getPublicKeyAlgorithm = exportFunction(() => alg, pageWin);
              respObj.getTransports = exportFunction(
                () => cloneInto(serialized.response.transports || ['internal', 'hybrid'], pageWin),
                pageWin
              );
              if (pageWin.AuthenticatorAttestationResponse) {
                pageWin.Object.setPrototypeOf(respObj, pageWin.AuthenticatorAttestationResponse.prototype);
              }
            } else {
              const authBuf = toPageArrayBuffer(serialized.response.authenticatorData);
              const sigBuf = toPageArrayBuffer(serialized.response.signature);
              const uhBuf = serialized.response.userHandle
                ? toPageArrayBuffer(serialized.response.userHandle)
                : null;
              respObj.clientDataJSON = clientDataBuf;
              respObj.authenticatorData = authBuf;
              respObj.signature = sigBuf;
              respObj.userHandle = uhBuf;
              if (pageWin.AuthenticatorAssertionResponse) {
                pageWin.Object.setPrototypeOf(respObj, pageWin.AuthenticatorAssertionResponse.prototype);
              }
            }

            const credObj = new pageWin.Object();
            credObj.id = serialized.id;
            credObj.rawId = rawIdBuf;
            credObj.type = 'public-key';
            credObj.authenticatorAttachment = serialized.authenticatorAttachment || 'platform';
            credObj.response = respObj;
            credObj.getClientExtensionResults = exportFunction(
              () => cloneInto(serialized.clientExtensionResults || {}, pageWin),
              pageWin
            );
            credObj.toJSON = exportFunction(
              () => cloneInto(serialized, pageWin),
              pageWin
            );
            if (pageWin.PublicKeyCredential) {
              pageWin.Object.setPrototypeOf(credObj, pageWin.PublicKeyCredential.prototype);
            }
            return credObj;
          };

          exportFunction(function (options) {
            if (!options || !options.publicKey) {
              return origCreate ? origCreate(options) : pageWin.Promise.reject(new pageWin.DOMException('Not supported', 'NotSupportedError'));
            }
            const pk = options.publicKey;
            const serializedCreate = {
              rpId: (pk.rp && pk.rp.id) || window.location.hostname,
              rpName: (pk.rp && pk.rp.name) || window.location.hostname,
              origin: window.location.origin,
              challengeB64Url: toB64Url(pk.challenge),
              user: {
                idB64Url: pk.user ? toB64Url(pk.user.id) : '',
                name: (pk.user && pk.user.name) || 'user',
                displayName: (pk.user && (pk.user.displayName || pk.user.name)) || 'User'
              },
              pubKeyCredParams: pk.pubKeyCredParams
                ? Array.from(pk.pubKeyCredParams).map((p) => ({ type: p.type, alg: p.alg }))
                : [{ type: 'public-key', alg: -7 }],
              excludeCredentials: pk.excludeCredentials
                ? Array.from(pk.excludeCredentials).map((c) => ({ id: toB64Url(c.id), type: c.type }))
                : [],
              crossOrigin: window.top !== window.self
            };

            return new pageWin.Promise(
              exportFunction((resolve, reject) => {
                handleWebAuthnAction('create', serializedCreate)
                  .then((res) => {
                    if (res.passthrough && origCreate) {
                      origCreate(options).then(resolve, reject);
                    } else if (res.error) {
                      reject(new pageWin.DOMException(res.error, 'NotAllowedError'));
                    } else {
                      resolve(buildPageCredential(res.payload, true));
                    }
                  })
                  .catch((err) => {
                    reject(new pageWin.DOMException(err.message || String(err), 'NotAllowedError'));
                  });
              }, pageWin)
            );
          }, nativeCreds, { defineAs: 'create' });

          exportFunction(function (options) {
            if (!options || !options.publicKey) {
              return origGet ? origGet(options) : pageWin.Promise.reject(new pageWin.DOMException('Not supported', 'NotSupportedError'));
            }
            const pk = options.publicKey;
            const serializedGet = {
              rpId: pk.rpId || window.location.hostname,
              origin: window.location.origin,
              challengeB64Url: toB64Url(pk.challenge),
              allowCredentials: pk.allowCredentials
                ? Array.from(pk.allowCredentials).map((c) => ({ id: toB64Url(c.id), type: c.type }))
                : [],
              userVerification: pk.userVerification || 'preferred',
              mediation: options.mediation || 'optional',
              crossOrigin: window.top !== window.self
            };

            return new pageWin.Promise(
              exportFunction((resolve, reject) => {
                handleWebAuthnAction('get', serializedGet)
                  .then((res) => {
                    if (res.passthrough && origGet) {
                      origGet(options).then(resolve, reject);
                    } else if (res.error) {
                      reject(new pageWin.DOMException(res.error, 'NotAllowedError'));
                    } else {
                      resolve(buildPageCredential(res.payload, false));
                    }
                  })
                  .catch((err) => {
                    reject(new pageWin.DOMException(err.message || String(err), 'NotAllowedError'));
                  });
              }, pageWin)
            );
          }, nativeCreds, { defineAs: 'get' });

          if (pageWin.PublicKeyCredential) {
            exportFunction(
              () => pageWin.Promise.resolve(true),
              pageWin.PublicKeyCredential,
              { defineAs: 'isUserVerifyingPlatformAuthenticatorAvailable' }
            );
            exportFunction(
              () => pageWin.Promise.resolve(true),
              pageWin.PublicKeyCredential,
              { defineAs: 'isConditionalMediationAvailable' }
            );
          }
        }
      } catch (e) {
        // Fallback to postMessage bridge already injected above
      }
    }
  }

  installWebAuthnInterceptor();

  // Listen for postMessage requests from page-bridge.js
  window.addEventListener('message', async (event) => {
    if (event.source !== window || !event.data || event.data.source !== 'LPV_PAGE_BRIDGE') {
      return;
    }
    const { reqId, action, options } = event.data;
    try {
      const res = await handleWebAuthnAction(action, options);
      window.postMessage(
        Object.assign({ source: 'LPV_CONTENT_SCRIPT', reqId, action }, res),
        '*'
      );
    } catch (err) {
      window.postMessage(
        {
          source: 'LPV_CONTENT_SCRIPT',
          reqId,
          action,
          error: err && err.message ? err.message : String(err)
        },
        '*'
      );
    }
  });

  function sendBgMessage(message) {
    return new Promise((resolve, reject) => {
      extApi.runtime.sendMessage(message, (response) => {
        const lastErr = extApi.runtime.lastError;
        if (lastErr) {
          reject(new Error(lastErr.message || String(lastErr)));
          return;
        }
        if (!response || !response.ok) {
          reject(new Error((response && response.error) || 'Background error'));
          return;
        }
        resolve(response);
      });
    });
  }

  /**
   * Coordinates a WebAuthn `create` or `get` call with the Background Vault & In-Page Modal.
   */
  async function handleWebAuthnAction(action, options) {
    if (action === 'create') {
      const preflight = await sendBgMessage({
        type: 'WEBAUTHN_PREFLIGHT_CREATE',
        rpId: options.rpId,
        origin: options.origin,
        excludeCredentials: options.excludeCredentials
      });
      if (!preflight.intercept) {
        return { passthrough: true };
      }
      return showCreateModal(options, preflight);
    } else if (action === 'get') {
      const preflight = await sendBgMessage({
        type: 'WEBAUTHN_PREFLIGHT_GET',
        rpId: options.rpId,
        origin: options.origin,
        challengeB64Url: options.challengeB64Url,
        allowCredentials: options.allowCredentials,
        crossOrigin: options.crossOrigin
      });
      if (!preflight.intercept) {
        return { passthrough: true };
      }
      return showGetModal(options, preflight);
    }
    return { passthrough: true };
  }

  /**
   * Creates the Shadow DOM container for the Passkey Modal.
   */
  function createShadowModalHost() {
    const existing = document.getElementById('__linux_passkey_vault_modal_host');
    if (existing) existing.remove();

    const host = document.createElement('div');
    host.id = '__linux_passkey_vault_modal_host';
    host.style.cssText = 'all: initial; position: fixed; inset: 0; z-index: 2147483647; pointer-events: auto;';
    const shadow = host.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = `
      :host {
        color-scheme: light dark;
        --adw-window-bg: #fafafa;
        --adw-headerbar-bg: #ebebeb;
        --adw-card-bg: #ffffff;
        --adw-entry-bg: #ffffff;
        --adw-fg: #2e3436;
        --adw-dim: #5e5c64;
        --adw-border: rgba(0, 0, 0, 0.12);
        --adw-accent: #3584e4;
        --adw-accent-hover: #1c71d8;
        --adw-accent-text: #1c71d8;
        --adw-button-bg: rgba(0, 0, 0, 0.08);
        --adw-button-hover: rgba(0, 0, 0, 0.12);
      }
      @media (prefers-color-scheme: dark) {
        :host {
          --adw-window-bg: #242424;
          --adw-headerbar-bg: #303030;
          --adw-card-bg: #383838;
          --adw-entry-bg: #2b2b2b;
          --adw-fg: #ffffff;
          --adw-dim: rgba(255, 255, 255, 0.65);
          --adw-border: rgba(255, 255, 255, 0.12);
          --adw-accent: #3584e4;
          --adw-accent-hover: #4a94ec;
          --adw-accent-text: #78aeed;
          --adw-button-bg: rgba(255, 255, 255, 0.1);
          --adw-button-hover: rgba(255, 255, 255, 0.16);
        }
      }
      * { box-sizing: border-box; font-family: Cantarell, Inter, system-ui, -apple-system, 'Segoe UI', Roboto, Ubuntu, sans-serif; }
      .backdrop {
        position: fixed; inset: 0;
        background: rgba(0, 0, 0, 0.55);
        backdrop-filter: blur(3px);
        display: flex; align-items: center; justify-content: center;
        padding: 16px;
        animation: fadeIn 0.15s ease-out;
      }
      @keyframes fadeIn {
        from { opacity: 0; transform: scale(0.98); }
        to { opacity: 1; transform: scale(1); }
      }
      .card {
        width: 100%; max-width: 430px;
        background: var(--adw-window-bg);
        color: var(--adw-fg);
        border: 1px solid var(--adw-border);
        border-radius: 14px;
        box-shadow: 0 18px 42px rgba(0, 0, 0, 0.45);
        overflow: hidden;
      }
      .header {
        display: flex; align-items: center; justify-content: space-between;
        padding: 12px 18px;
        background: var(--adw-headerbar-bg);
        border-bottom: 1px solid var(--adw-border);
      }
      .brand {
        display: flex; align-items: center; gap: 10px;
        font-weight: 700; font-size: 14.5px; color: var(--adw-fg);
      }
      .brand-badge {
        width: 26px; height: 26px; border-radius: 7px;
        background: var(--adw-accent);
        color: #ffffff;
        display: flex; align-items: center; justify-content: center;
        font-size: 13px;
      }
      .close-btn {
        background: var(--adw-button-bg); border: none; color: var(--adw-dim);
        cursor: pointer; font-size: 14px; width: 26px; height: 26px;
        border-radius: 50%; display: flex; align-items: center; justify-content: center;
      }
      .close-btn:hover { background: var(--adw-button-hover); color: var(--adw-fg); }
      .body { padding: 18px 20px; }
      .rp-pill {
        display: inline-flex; align-items: center; gap: 6px;
        background: rgba(53, 132, 228, 0.14); color: var(--adw-accent-text);
        padding: 4px 10px; border-radius: 999px;
        font-size: 12px; font-weight: 600; margin-bottom: 12px;
        border: 1px solid rgba(53, 132, 228, 0.3);
      }
      .title { font-size: 17px; font-weight: 700; margin: 0 0 6px; color: var(--adw-fg); }
      .subtitle { font-size: 13px; color: var(--adw-dim); margin: 0 0 16px; line-height: 1.45; }
      .cred-list { display: flex; flex-direction: column; gap: 8px; margin-bottom: 16px; max-height: 150px; overflow-y: auto; }
      .cred-item {
        display: flex; align-items: center; justify-content: space-between;
        padding: 10px 12px; border-radius: 10px;
        background: var(--adw-card-bg); border: 1.5px solid var(--adw-border);
        cursor: pointer; transition: all 0.12s;
      }
      .cred-item.selected {
        border-color: var(--adw-accent); background: rgba(53, 132, 228, 0.12);
      }
      .cred-user { font-weight: 600; font-size: 14px; color: var(--adw-fg); }
      .cred-meta { font-size: 11px; color: var(--adw-dim); margin-top: 2px; }
      .field { margin-bottom: 14px; }
      .label { display: block; font-size: 12px; font-weight: 600; color: var(--adw-dim); margin-bottom: 6px; }
      .input {
        width: 100%; padding: 10px 12px;
        border-radius: 8px; border: 1px solid var(--adw-border);
        background: var(--adw-entry-bg); color: var(--adw-fg); font-size: 14px;
        outline: none;
      }
      .input:focus { border-color: var(--adw-accent); box-shadow: 0 0 0 2px rgba(53, 132, 228, 0.3); }
      .error-box {
        background: rgba(224, 27, 36, 0.15); border: 1px solid #e01b24;
        color: #ff7b63; padding: 8px 12px; border-radius: 8px;
        font-size: 12px; margin-bottom: 12px; display: none;
      }
      .btn-row { display: flex; gap: 8px; margin-top: 14px; }
      .btn {
        flex: 1; padding: 10px 14px; border-radius: 8px;
        font-weight: 600; font-size: 13px; cursor: pointer;
        border: 1px solid transparent; transition: background-color 0.15s;
        text-align: center;
      }
      .btn-primary {
        background: var(--adw-accent);
        color: #ffffff;
      }
      .btn-primary:hover { background: var(--adw-accent-hover); }
      .btn-secondary {
        background: var(--adw-button-bg); color: var(--adw-fg); border-color: var(--adw-border);
      }
      .btn-secondary:hover { background: var(--adw-button-hover); }
      .divider {
        display: flex; align-items: center; gap: 10px;
        margin: 14px 0; color: var(--adw-dim); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em;
      }
      .divider::before, .divider::after {
        content: ''; flex: 1; height: 1px; background: var(--adw-border);
      }
      .qr-box {
        display: flex; flex-direction: column; align-items: center;
        background: var(--adw-card-bg); padding: 14px; border-radius: 12px;
        border: 1px solid var(--adw-border); margin-bottom: 12px;
      }
      .qr-svg-wrap {
        background: #ffffff; padding: 8px; border-radius: 10px;
        display: flex; align-items: center; justify-content: center;
        box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
      }
      .qr-tabs {
        display: flex; gap: 6px; margin-bottom: 10px; width: 100%;
      }
      .qr-tab {
        flex: 1; padding: 6px 8px; font-size: 11px; font-weight: 600;
        border-radius: 6px; border: 1px solid var(--adw-border);
        background: var(--adw-button-bg); color: var(--adw-dim); cursor: pointer;
      }
      .qr-tab.active {
        background: var(--adw-accent); color: #ffffff; border-color: var(--adw-accent);
      }
      .status-badge {
        display: inline-flex; align-items: center; gap: 6px;
        font-size: 12px; color: var(--adw-accent-text); margin-top: 10px; font-weight: 500;
      }
      .pulse {
        width: 8px; height: 8px; border-radius: 50%; background: var(--adw-accent);
        animation: pulseAnim 1.2s infinite ease-in-out;
      }
      @keyframes pulseAnim {
        0%, 100% { opacity: 0.3; transform: scale(0.85); }
        50% { opacity: 1; transform: scale(1.15); }
      }
      .token-details {
        width: 100%; margin-top: 10px; font-size: 12px; color: var(--adw-dim);
      }
      .token-details summary { cursor: pointer; color: var(--adw-fg); font-weight: 500; }
    `;
    shadow.appendChild(style);
    (document.body || document.documentElement).appendChild(host);
    return { host, shadow };
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  /**
   * Modal for `navigator.credentials.create` (Saving a new encrypted FIDO2 Passkey)
   */
  function showCreateModal(options, preflight) {
    return new Promise((resolve) => {
      const { host, shadow } = createShadowModalHost();
      let pollTimer = null;
      let activeSyncSession = null;

      function cleanupAndResolve(result) {
        if (pollTimer) clearInterval(pollTimer);
        if (activeSyncSession) {
          sendBgMessage({ type: 'SYNC_CANCEL_SESSION', sessionId: activeSyncSession.sessionId }).catch(() => {});
        }
        host.remove();
        resolve(result);
      }

      const backdrop = document.createElement('div');
      backdrop.className = 'backdrop';

      const needInitPasscode = !preflight.vaultInitialized;
      const needEnterPasscode = preflight.vaultInitialized && !preflight.vaultUnlocked;

      backdrop.innerHTML = `
        <div class="card" role="dialog" aria-modal="true">
          <div class="header">
            <div class="brand">
              <div class="brand-badge">🔑</div>
              <span>Linux Passkey Vault</span>
            </div>
            <button class="close-btn" id="lpv-close" title="Cancel">✕</button>
          </div>
          <div class="body" id="lpv-body">
            <div class="rp-pill">🌐 ${escapeHtml(preflight.rpId)}</div>
            <h3 class="title">Save Encrypted Passkey</h3>
            <p class="subtitle">
              Create a FIDO2 passkey for <strong>${escapeHtml(options.user.displayName)}</strong>
              (<code>${escapeHtml(options.user.name)}</code>) encrypted locally in your Firefox vault.
            </p>
            <div class="error-box" id="lpv-error"></div>

            <div id="lpv-local-view">
              ${needInitPasscode ? `
                <div class="field">
                  <label class="label">Create Universal Passcode (encrypts your local vault)</label>
                  <input type="password" class="input" id="lpv-passcode" placeholder="Set Universal Passcode (min 4 chars)" autocomplete="new-password" />
                </div>
                <div class="field">
                  <label class="label">Confirm Universal Passcode</label>
                  <input type="password" class="input" id="lpv-passcode-confirm" placeholder="Confirm Universal Passcode" autocomplete="new-password" />
                </div>
              ` : needEnterPasscode ? `
                <div class="field">
                  <label class="label">Universal Passcode</label>
                  <input type="password" class="input" id="lpv-passcode" placeholder="Enter your Universal Passcode to encrypt & sign" autocomplete="current-password" />
                </div>
              ` : `
                <div class="field" style="font-size:12px; color:#4ade80; background:rgba(74,222,128,0.1); padding:8px 12px; border-radius:8px; border:1px solid rgba(74,222,128,0.3);">
                  ✓ Vault session unlocked — ready to encrypt & sign passkey
                </div>
              `}

              <div class="btn-row">
                <button class="btn btn-primary" id="lpv-create-btn">Save & Sign Passkey</button>
              </div>

              <div class="divider">Or</div>
              <div class="btn-row">
                ${preflight.bridgeDetected ? `
                  <button class="btn btn-secondary" id="lpv-switch-qr">📱 Use Phone Passkey (FIDO:/ QR)</button>
                ` : `
                  <a class="btn btn-secondary" id="lpv-download-bridge" href="${escapeHtml(preflight.bridgeDownloadUrl || 'https://github.com/YOUR_USERNAME/firefoxlinuxpasskeys/releases/latest/download/linux-passkey-bridge')}" target="_blank" rel="noopener noreferrer" style="text-decoration:none; display:inline-flex; align-items:center; justify-content:center;">⬇ Download Phone Bridge</a>
                `}
                <button class="btn btn-secondary" id="lpv-passthrough">Browser / USB Key</button>
              </div>
            </div>

            <div id="lpv-qr-view" style="display:none;"></div>
          </div>
        </div>
      `;

      shadow.appendChild(backdrop);

      const errBox = shadow.getElementById('lpv-error');
      const showError = (msg) => {
        errBox.textContent = msg;
        errBox.style.display = 'block';
      };

      shadow.getElementById('lpv-close').onclick = () =>
        cleanupAndResolve({ error: 'The operation was cancelled by the user.' });
      shadow.getElementById('lpv-passthrough').onclick = () =>
        cleanupAndResolve({ passthrough: true });
      const missingPtBtn = shadow.getElementById('lpv-missing-passthrough');
      if (missingPtBtn) {
        missingPtBtn.onclick = () => cleanupAndResolve({ passthrough: true });
      }

      const passInput = shadow.getElementById('lpv-passcode');
      if (passInput) setTimeout(() => passInput.focus(), 40);

      const handleCreateSubmit = async () => {
        errBox.style.display = 'none';
        let passcode = '';
        if (needInitPasscode) {
          const p1 = shadow.getElementById('lpv-passcode').value;
          const p2 = shadow.getElementById('lpv-passcode-confirm').value;
          if (!p1 || p1.length < 4) {
            showError('Universal Passcode must be at least 4 characters.');
            return;
          }
          if (p1 !== p2) {
            showError('Passcodes do not match.');
            return;
          }
          passcode = p1;
        } else if (needEnterPasscode) {
          passcode = shadow.getElementById('lpv-passcode').value;
          if (!passcode) {
            showError('Please enter your Universal Passcode.');
            return;
          }
        }

        const btn = shadow.getElementById('lpv-create-btn');
        btn.disabled = true;
        btn.textContent = 'Encrypting & Signing...';

        try {
          const res = await sendBgMessage({
            type: 'WEBAUTHN_EXECUTE_CREATE',
            passcode,
            rpId: preflight.rpId,
            rpName: options.rpName,
            origin: options.origin,
            challengeB64Url: options.challengeB64Url,
            user: options.user,
            pubKeyCredParams: options.pubKeyCredParams,
            crossOrigin: options.crossOrigin
          });
          cleanupAndResolve({ payload: res.webauthnResponse });
        } catch (err) {
          btn.disabled = false;
          btn.textContent = 'Save & Sign Passkey';
          showError(err.message);
        }
      };

      shadow.getElementById('lpv-create-btn').onclick = handleCreateSubmit;
      if (passInput) {
        passInput.addEventListener('keydown', (e) => {
          if (e.key === 'Enter') handleCreateSubmit();
        });
      }

      const switchCreateQrBtn = shadow.getElementById('lpv-switch-qr');
      if (switchCreateQrBtn) {
        switchCreateQrBtn.onclick = async () => {
          shadow.getElementById('lpv-local-view').style.display = 'none';
          const qrView = shadow.getElementById('lpv-qr-view');
          qrView.style.display = 'block';
          try {
            const res = await sendBgMessage({
              type: 'SYNC_START_SESSION',
              operation: 'create',
              rpId: preflight.rpId,
              rpName: options.rpName,
              origin: options.origin,
              challengeB64Url: options.challengeB64Url,
              user: options.user,
              pubKeyCredParams: options.pubKeyCredParams,
              excludeCredentials: options.excludeCredentials,
              crossOrigin: options.crossOrigin
            });
            activeSyncSession = res.syncSession;
            renderQrSyncSubView({
              container: qrView,
              syncSession: activeSyncSession,
              preflight,
              isCreate: true,
              onSuccess: (payload) => cleanupAndResolve({ payload }),
              onBack: () => {
                if (pollTimer) clearInterval(pollTimer);
                qrView.style.display = 'none';
                shadow.getElementById('lpv-local-view').style.display = 'block';
              },
              setPollTimer: (t) => {
                if (pollTimer) clearInterval(pollTimer);
                pollTimer = t;
              }
            });
          } catch (err) {
            showError(err.message);
          }
        };
      }
    });
  }

  /**
   * Modal for `navigator.credentials.get` (Signing in with Universal Passcode OR Phone QR Sync)
   */
  function showGetModal(options, preflight) {
    return new Promise((resolve) => {
      const { host, shadow } = createShadowModalHost();
      let pollTimer = null;
      let activeSyncSession = preflight.syncSession || null;
      let selectedCredId = preflight.matchingCredentials.length > 0
        ? preflight.matchingCredentials[0].id
        : null;

      function cleanupAndResolve(result) {
        if (pollTimer) clearInterval(pollTimer);
        if (activeSyncSession) {
          sendBgMessage({ type: 'SYNC_CANCEL_SESSION', sessionId: activeSyncSession.sessionId }).catch(() => {});
        }
        host.remove();
        resolve(result);
      }

      const backdrop = document.createElement('div');
      backdrop.className = 'backdrop';

      const hasLocal = preflight.hasLocalPasskeys;
      const needPasscode = !preflight.vaultUnlocked;

      backdrop.innerHTML = `
        <div class="card" role="dialog" aria-modal="true">
          <div class="header">
            <div class="brand">
              <div class="brand-badge">🔑</div>
              <span>Linux Passkey Vault</span>
            </div>
            <button class="close-btn" id="lpv-close" title="Cancel">✕</button>
          </div>
          <div class="body">
            <div class="rp-pill">🌐 ${escapeHtml(preflight.rpId)}</div>
            <h3 class="title" id="lpv-modal-title">
              ${hasLocal ? 'Sign in with Passkey' : (preflight.bridgeDetected ? 'Sign in with Phone Passkey (FIDO:/ QR)' : 'No Local Passkey Found')}
            </h3>
            <p class="subtitle" id="lpv-modal-sub">
              ${hasLocal
                ? 'Select a saved passkey and enter your Universal Passcode to sign in.'
                : (preflight.bridgeDetected
                    ? `No local passkey found for ${escapeHtml(preflight.rpId)}. Scan this standard FIDO:/ QR code with your iPhone or Android Camera to sign in via Bluetooth.`
                    : `No local passkey found for ${escapeHtml(preflight.rpId)}. Install linux-passkey-bridge to sign in with your phone via Bluetooth QR.`)}
            </p>
            <div class="error-box" id="lpv-error"></div>

            <div id="lpv-local-view" style="${hasLocal ? '' : 'display:none;'}">
              <div class="cred-list" id="lpv-cred-list">
                ${preflight.matchingCredentials.map((c, idx) => `
                  <div class="cred-item ${idx === 0 ? 'selected' : ''}" data-cred-id="${escapeHtml(c.id)}">
                    <div>
                      <div class="cred-user">${escapeHtml(c.userDisplayName || c.userName)}</div>
                      <div class="cred-meta">${escapeHtml(c.userName)} • ${c.source === 'phone-synced' ? '📱 Synced from Phone' : '🔒 Local Encrypted'}</div>
                    </div>
                    <div style="font-size:12px; color:#38bdf8;">#${c.signCount || 0}</div>
                  </div>
                `).join('')}
              </div>

              ${needPasscode ? `
                <div class="field">
                  <label class="label">Universal Passcode</label>
                  <input type="password" class="input" id="lpv-passcode" placeholder="Enter your Universal Passcode to sign" autocomplete="current-password" />
                </div>
              ` : `
                <div class="field" style="font-size:12px; color:#4ade80; background:rgba(74,222,128,0.1); padding:8px 12px; border-radius:8px; border:1px solid rgba(74,222,128,0.3);">
                  ✓ Vault unlocked — ready to sign assertion
                </div>
              `}

              <div class="btn-row">
                <button class="btn btn-primary" id="lpv-sign-btn">Sign in with Passkey</button>
              </div>

              <div class="divider">Or</div>
              <div class="btn-row">
                ${preflight.bridgeDetected ? `
                  <button class="btn btn-secondary" id="lpv-switch-qr">📱 Phone Passkey (FIDO:/ QR)</button>
                ` : `
                  <a class="btn btn-secondary" id="lpv-download-bridge" href="${escapeHtml(preflight.bridgeDownloadUrl || 'https://github.com/YOUR_USERNAME/firefoxlinuxpasskeys/releases/latest/download/linux-passkey-bridge')}" target="_blank" rel="noopener noreferrer" style="text-decoration:none; display:inline-flex; align-items:center; justify-content:center;">⬇ Download Phone Bridge</a>
                `}
                <button class="btn btn-secondary" id="lpv-passthrough">Browser / USB Key</button>
              </div>
            </div>

            <div id="lpv-qr-view" style="${hasLocal ? 'display:none;' : ''}">
              ${!hasLocal && !preflight.bridgeDetected ? `
                <div class="qr-box" style="text-align:center; padding:18px;">
                  <div style="font-size:13px; color:var(--adw-dim); margin-bottom:12px; line-height:1.5;">
                    To authenticate with a passkey stored on your iPhone or Android phone over Bluetooth, download and install <code>linux-passkey-bridge</code>:
                  </div>
                  <a class="btn btn-primary" href="${escapeHtml(preflight.bridgeDownloadUrl || 'https://github.com/YOUR_USERNAME/firefoxlinuxpasskeys/releases/latest/download/linux-passkey-bridge')}" target="_blank" rel="noopener noreferrer" style="text-decoration:none; display:inline-block; width:100%; margin-bottom:10px;">
                    ⬇ Download linux-passkey-bridge
                  </a>
                  <div style="font-size:11.5px; color:var(--adw-dim); background:var(--adw-entry-bg); padding:8px 10px; border-radius:6px; border:1px solid var(--adw-border); text-align:left; font-family:monospace;">
                    chmod +x linux-passkey-bridge<br/>
                    ./linux-passkey-bridge install
                  </div>
                </div>
                <div class="btn-row">
                  <button class="btn btn-secondary" id="lpv-missing-passthrough">Browser / USB Key</button>
                </div>
              ` : ''}
            </div>
          </div>
        </div>
      `;

      shadow.appendChild(backdrop);

      const errBox = shadow.getElementById('lpv-error');
      const showError = (msg) => {
        errBox.textContent = msg;
        errBox.style.display = 'block';
      };

      shadow.getElementById('lpv-close').onclick = () =>
        cleanupAndResolve({ error: 'The operation was cancelled by the user.' });
      shadow.getElementById('lpv-passthrough').onclick = () =>
        cleanupAndResolve({ passthrough: true });
      const missingPtBtn = shadow.getElementById('lpv-missing-passthrough');
      if (missingPtBtn) {
        missingPtBtn.onclick = () => cleanupAndResolve({ passthrough: true });
      }

      // Credential selection handler
      const credItems = shadow.querySelectorAll('.cred-item');
      credItems.forEach((item) => {
        item.onclick = () => {
          credItems.forEach((el) => el.classList.remove('selected'));
          item.classList.add('selected');
          selectedCredId = item.getAttribute('data-cred-id');
        };
      });

      const passInput = shadow.getElementById('lpv-passcode');
      if (hasLocal && passInput) {
        setTimeout(() => passInput.focus(), 40);
      }

      const handleSignSubmit = async () => {
        errBox.style.display = 'none';
        const passcode = passInput ? passInput.value : '';
        if (needPasscode && !passcode) {
          showError('Please enter your Universal Passcode.');
          return;
        }
        const btn = shadow.getElementById('lpv-sign-btn');
        btn.disabled = true;
        btn.textContent = 'Signing with Passkey...';

        try {
          const res = await sendBgMessage({
            type: 'WEBAUTHN_EXECUTE_GET',
            credentialId: selectedCredId,
            passcode,
            rpId: preflight.rpId,
            origin: options.origin,
            challengeB64Url: options.challengeB64Url,
            crossOrigin: options.crossOrigin
          });
          cleanupAndResolve({ payload: res.webauthnResponse });
        } catch (err) {
          btn.disabled = false;
          btn.textContent = 'Sign in with Passkey';
          showError(err.message);
        }
      };

      const signBtn = shadow.getElementById('lpv-sign-btn');
      if (signBtn) signBtn.onclick = handleSignSubmit;
      if (passInput) {
        passInput.addEventListener('keydown', (e) => {
          if (e.key === 'Enter') handleSignSubmit();
        });
      }

      const openQrView = async () => {
        shadow.getElementById('lpv-local-view').style.display = 'none';
        shadow.getElementById('lpv-modal-title').textContent = 'Sign in with Phone Passkey (FIDO:/ QR)';
        shadow.getElementById('lpv-modal-sub').textContent =
          `Scan this FIDO:/ QR code with your iPhone or Android Camera to authenticate on ${preflight.rpId} via Bluetooth.`;
        const qrView = shadow.getElementById('lpv-qr-view');
        qrView.style.display = 'block';

        if (!activeSyncSession) {
          try {
            const res = await sendBgMessage({
              type: 'SYNC_START_SESSION',
              operation: 'get',
              rpId: preflight.rpId,
              rpName: preflight.rpId,
              origin: options.origin,
              challengeB64Url: options.challengeB64Url,
              allowCredentials: options.allowCredentials,
              crossOrigin: options.crossOrigin
            });
            activeSyncSession = res.syncSession;
          } catch (err) {
            showError(err.message);
            return;
          }
        }

        renderQrSyncSubView({
          container: qrView,
          syncSession: activeSyncSession,
          preflight,
          isCreate: false,
          onSuccess: (payload) => cleanupAndResolve({ payload }),
          onBack: hasLocal
            ? () => {
                if (pollTimer) clearInterval(pollTimer);
                qrView.style.display = 'none';
                shadow.getElementById('lpv-local-view').style.display = 'block';
                shadow.getElementById('lpv-modal-title').textContent = 'Sign in with Passkey';
              }
            : null,
          onPassthrough: () => cleanupAndResolve({ passthrough: true }),
          setPollTimer: (t) => {
            if (pollTimer) clearInterval(pollTimer);
            pollTimer = t;
          }
        });
      };

      const switchQrBtn = shadow.getElementById('lpv-switch-qr');
      if (switchQrBtn) switchQrBtn.onclick = openQrView;

      // If no local passkeys exist and the bridge is detected, immediately render the QR Sync view
      if (!hasLocal && preflight.bridgeDetected && activeSyncSession) {
        openQrView();
      }
    });
  }

  /**
   * Renders the Standard CTAP 2.2 FIDO:/ Hybrid QR Code sub-view inside the modal and polls for phone completion.
   */
  function renderQrSyncSubView({
    container,
    syncSession,
    onSuccess,
    onBack,
    onPassthrough,
    setPollTimer
  }) {
    let currentCableStatus = syncSession.cableActive ? 'waiting_ble' : 'disabled';

    const getFidoStatusText = () => {
      if (!syncSession.cableActive) {
        return '⚠️ Run: linux-passkey-bridge install (enables BlueZ BLE + caBLE v2)';
      }
      switch (currentCableStatus) {
        case 'waiting_ble':
          return '🔵 BlueZ BLE Ready — Scan with iPhone / Android Camera';
        case 'connecting_tunnel':
          return '⚡ BLE Advert Matched! Connecting to caBLE v2 hybrid tunnel...';
        case 'handshaking':
          return '🔒 Running Noise KNpsk0 P-256 handshake with phone...';
        case 'awaiting_user_verification':
          return '📱 Connected to Phone! Complete Face ID / Touch ID...';
        case 'completed':
          return '✓ Native Passkey assertion received from phone!';
        case 'error':
          return '⚠️ Connection interrupted — keep Bluetooth on and re-scan';
        default:
          return '🔵 BlueZ BLE + caBLE v2 Hybrid Active';
      }
    };

      const render = () => {
        const svgMarkup = QRCodeGenerator.toSvgString(syncSession.fidoQrUri, {
          size: 215,
          margin: 3
        });

        container.replaceChildren();

        const qrBox = document.createElement('div');
        qrBox.className = 'qr-box';

        const svgWrap = document.createElement('div');
        svgWrap.className = 'qr-svg-wrap';
        svgWrap.id = 'lpv-qr-svg';
        const parsedSvg = new DOMParser().parseFromString(svgMarkup, 'image/svg+xml');
        if (parsedSvg && parsedSvg.documentElement) {
          svgWrap.appendChild(document.importNode(parsedSvg.documentElement, true));
        }
        qrBox.appendChild(svgWrap);

        const statusBadge = document.createElement('div');
        statusBadge.className = 'status-badge';
        statusBadge.id = 'lpv-sync-status';
        const pulseSpan = document.createElement('span');
        pulseSpan.className = 'pulse';
        const textSpan = document.createElement('span');
        textSpan.id = 'lpv-sync-status-text';
        textSpan.textContent = getFidoStatusText();
        statusBadge.appendChild(pulseSpan);
        statusBadge.appendChild(textSpan);
        qrBox.appendChild(statusBadge);
        container.appendChild(qrBox);

        const btnRow = document.createElement('div');
        btnRow.className = 'btn-row';
        btnRow.style.marginTop = '12px';

        if (onBack) {
          const backBtn = document.createElement('button');
          backBtn.className = 'btn btn-secondary';
          backBtn.id = 'lpv-qr-back';
          backBtn.textContent = '← Back to Local Vault';
          backBtn.onclick = onBack;
          btnRow.appendChild(backBtn);
        }
        if (onPassthrough) {
          const ptBtn = document.createElement('button');
          ptBtn.className = 'btn btn-secondary';
          ptBtn.id = 'lpv-qr-passthrough';
          ptBtn.textContent = 'Browser / USB Key';
          ptBtn.onclick = onPassthrough;
          btnRow.appendChild(ptBtn);
        }
        container.appendChild(btnRow);
      };

      const handlePhoneResult = async (result) => {
        setPollTimer(null);
        const textSpan = container.querySelector('#lpv-sync-status-text');
        if (textSpan) {
          textSpan.style.color = '#4ade80';
          textSpan.textContent = '✓ Authenticated with phone passkey!';
        }
        onSuccess(result.webauthnResponse);
      };

      render();

      // Poll background caBLE v2 session status every 650ms
      const timer = setInterval(async () => {
        try {
          const res = await sendBgMessage({
            type: 'SYNC_POLL_SESSION',
            sessionId: syncSession.sessionId
          });
          if (res.cableStatus && res.cableStatus !== currentCableStatus) {
            currentCableStatus = res.cableStatus;
            const textSpan = container.querySelector('#lpv-sync-status-text');
            if (textSpan) {
              textSpan.textContent = getFidoStatusText();
            }
          }
          if (res.status === 'completed' && res.result) {
            handlePhoneResult(res.result);
          }
        } catch (e) {}
      }, 650);

    setPollTimer(timer);
  }
})();
