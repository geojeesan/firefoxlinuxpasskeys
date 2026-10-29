/**
 * Toolbar Popup Script for Linux Passkey Vault
 */
(function () {
  'use strict';

  const extApi = typeof browser !== 'undefined' ? browser : chrome;
  const QRCodeGenerator = globalThis.QRCodeGenerator;

  function sendBg(message) {
    return new Promise((resolve, reject) => {
      extApi.runtime.sendMessage(message, (res) => {
        if (extApi.runtime.lastError) {
          reject(new Error(extApi.runtime.lastError.message));
          return;
        }
        if (!res || !res.ok) {
          reject(new Error((res && res.error) || 'Request failed'));
          return;
        }
        resolve(res);
      });
    });
  }

  function escapeHtml(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  let currentHostname = '';
  let currentOrigin = 'https://localhost';
  let pollTimer = null;

  async function detectActiveTab() {
    try {
      const tabs = await extApi.tabs.query({ active: true, currentWindow: true });
      if (tabs && tabs[0] && tabs[0].url) {
        const u = new URL(tabs[0].url);
        if (u.hostname) {
          currentHostname = u.hostname;
          currentOrigin = u.origin;
        }
      }
    } catch (e) {}
  }

  function showBanner(msg, isError = false) {
    const el = document.getElementById('status-msg');
    el.style.display = 'block';
    el.style.borderColor = isError ? '#ef4444' : 'rgba(56,189,248,0.35)';
    el.style.color = isError ? '#fca5a5' : '#7dd3fc';
    el.textContent = msg;
  }

  async function refreshPopup() {
    await detectActiveTab();
    const status = await sendBg({ type: 'VAULT_STATUS' });
    const listRes = await sendBg({ type: 'VAULT_LIST_CREDENTIALS' });

    document.getElementById('intercept-toggle').checked = Boolean(status.settings.enabled);
    document.getElementById('vault-status-text').textContent = status.initialized
      ? '🔒 AES-256-GCM Encrypted Vault Ready'
      : '⚠️ Set Universal Passcode Below';

    document.getElementById('passcode-setup-panel').style.display = status.initialized
      ? 'none'
      : 'block';

    const creds = listRes.credentials || [];
    document.getElementById('cred-count').textContent = String(creds.length);

    const listEl = document.getElementById('cred-list');
    if (creds.length === 0) {
      listEl.innerHTML = `
        <div class="empty-state">
          No passkeys saved yet.<br/>
          Visit any passkey site or click <strong>Test Passkeys & QR</strong> below!
        </div>
      `;
      return;
    }

    // Sort current tab's passkeys first
    const sorted = creds.slice().sort((a, b) => {
      const aMatch = currentHostname && (currentHostname === a.rpId || currentHostname.endsWith('.' + a.rpId)) ? 1 : 0;
      const bMatch = currentHostname && (currentHostname === b.rpId || currentHostname.endsWith('.' + b.rpId)) ? 1 : 0;
      return bMatch - aMatch || (b.lastUsedAt || 0) - (a.lastUsedAt || 0);
    });

    listEl.innerHTML = sorted
      .map((c) => {
        const isCurrent =
          currentHostname &&
          (currentHostname === c.rpId || currentHostname.endsWith('.' + c.rpId));
        return `
          <div class="cred-card ${isCurrent ? 'current-rp' : ''}">
            <div>
              <div class="cred-rp">${escapeHtml(c.rpId)} ${isCurrent ? '• Active Tab' : ''}</div>
              <div class="cred-user">${escapeHtml(c.userDisplayName || c.userName)}</div>
              <div class="cred-meta">
                ${c.source === 'phone-synced' ? 'Phone Synced' : 'Local Encrypted'} • Uses: ${c.signCount || 0}
              </div>
            </div>
            <button class="del-btn" data-del-id="${escapeHtml(c.id)}" title="Delete Passkey">Delete</button>
          </div>
        `;
      })
      .join('');

    listEl.querySelectorAll('.del-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-del-id');
        await sendBg({ type: 'VAULT_DELETE_CREDENTIAL', credentialId: id });
        refreshPopup();
      });
    });
  }

  document.getElementById('intercept-toggle').addEventListener('change', async (e) => {
    await sendBg({
      type: 'VAULT_UPDATE_SETTINGS',
      settings: { enabled: e.target.checked }
    });
  });

  document.getElementById('init-passcode-btn').addEventListener('click', async () => {
    const p1 = document.getElementById('init-passcode').value;
    const p2 = document.getElementById('init-passcode-confirm').value;
    if (!p1 || p1.length < 4) {
      showBanner('Universal Passcode must be at least 4 characters.', true);
      return;
    }
    if (p1 !== p2) {
      showBanner('Passcodes do not match.', true);
      return;
    }
    try {
      await sendBg({ type: 'VAULT_INIT_PASSCODE', passcode: p1 });
      showBanner('✓ Universal Passcode initialized!');
      refreshPopup();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('open-demo-btn').addEventListener('click', () => {
    extApi.tabs.create({ url: extApi.runtime.getURL('test/demo.html') });
  });

  document.getElementById('open-options-btn').addEventListener('click', () => {
    extApi.runtime.openOptionsPage();
  });

  refreshPopup().catch((err) => {
    showBanner('Vault connection error: ' + (err.message || String(err)), true);
  });
})();
