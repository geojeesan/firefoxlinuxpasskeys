/**
 * Options & Vault Management Controller
 */
(function () {
  'use strict';

  const extApi = typeof browser !== 'undefined' ? browser : chrome;

  function sendBg(message) {
    return new Promise((resolve, reject) => {
      extApi.runtime.sendMessage(message, (res) => {
        if (extApi.runtime.lastError) {
          reject(new Error(extApi.runtime.lastError.message));
          return;
        }
        if (!res || !res.ok) {
          reject(new Error((res && res.error) || 'Failed'));
          return;
        }
        resolve(res);
      });
    });
  }

  function showAlert(msg, isError = false) {
    const box = document.getElementById('alert-box');
    box.className = 'alert ' + (isError ? 'err' : 'ok');
    box.textContent = msg;
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function escapeHtml(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  async function refreshAll() {
    const status = await sendBg({ type: 'VAULT_STATUS' });
    const listRes = await sendBg({ type: 'VAULT_LIST_CREDENTIALS' });

    document.getElementById('init-passcode-section').style.display = status.initialized
      ? 'none'
      : 'block';
    document.getElementById('change-passcode-section').style.display = status.initialized
      ? 'block'
      : 'none';

    document.getElementById('setting-cache-mins').value = String(status.settings.cachePasscodeMinutes || 0);

    const bridgeStatusEl = document.getElementById('bridge-service-status');
    if (bridgeStatusEl) {
      try {
        const resp = await fetch('http://127.0.0.1:8765/status', { cache: 'no-store' });
        const info = await resp.json();
        if (info && info.ok) {
          bridgeStatusEl.innerHTML = `<span style="color:#2ec27e; font-weight:600;">● Active</span> — <code>${escapeHtml(info.app || 'linux-passkey-bridge')} v${escapeHtml(info.version || '1.1.0')}</code> running on <code>127.0.0.1:${escapeHtml(info.port || 8765)}</code> (BlueZ BLE + caBLE v2 Ready)`;
        } else {
          throw new Error('Not ready');
        }
      } catch (e) {
        const dlUrl = status.bridgeDownloadUrl || 'https://github.com/YOUR_USERNAME/firefoxlinuxpasskeys/releases/latest/download/linux-passkey-bridge';
        bridgeStatusEl.innerHTML = `<span style="color:#e01b24; font-weight:600;">○ Not Running</span> — <a href="${escapeHtml(dlUrl)}" target="_blank" rel="noopener noreferrer" style="color:var(--adw-accent-text); font-weight:600;">⬇ Download linux-passkey-bridge</a> and run <code>./linux-passkey-bridge install</code> to auto-start on login.`;
      }
    }

    const tbody = document.getElementById('creds-tbody');
    const creds = listRes.credentials || [];
    if (creds.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" style="color:#64748b; text-align:center; padding:18px;">No passkeys stored in local vault yet.</td></tr>`;
      return;
    }

    tbody.innerHTML = creds
      .map((c) => `
        <tr>
          <td style="font-weight:700; color:#38bdf8;">${escapeHtml(c.rpId)}</td>
          <td>${escapeHtml(c.userDisplayName || c.userName)} <span style="color:#64748b; font-size:11px;">(${escapeHtml(c.userName)})</span></td>
          <td>${c.source === 'phone-synced' ? '📱 Phone Synced' : '🔒 Local'}</td>
          <td>${c.signCount || 0}</td>
          <td style="color:#94a3b8; font-size:12px;">${c.createdAt ? new Date(c.createdAt).toLocaleDateString() : '—'}</td>
          <td><button class="btn btn-secondary del-cred" data-id="${escapeHtml(c.id)}" style="padding:5px 10px; font-size:12px;">Delete</button></td>
        </tr>
      `)
      .join('');

    tbody.querySelectorAll('.del-cred').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-id');
        await sendBg({ type: 'VAULT_DELETE_CREDENTIAL', credentialId: id });
        refreshAll();
      });
    });
  }

  document.getElementById('btn-init-pass').addEventListener('click', async () => {
    const p1 = document.getElementById('new-init-pass').value;
    const p2 = document.getElementById('new-init-pass-confirm').value;
    if (!p1 || p1.length < 4) {
      showAlert('Universal Passcode must be at least 4 characters.', true);
      return;
    }
    if (p1 !== p2) {
      showAlert('Passcodes do not match.', true);
      return;
    }
    try {
      await sendBg({ type: 'VAULT_INIT_PASSCODE', passcode: p1 });
      showAlert('✓ Universal Passcode initialized!');
      refreshAll();
    } catch (err) {
      showAlert(err.message, true);
    }
  });

  document.getElementById('btn-change-pass').addEventListener('click', async () => {
    const cur = document.getElementById('cur-pass').value;
    const next = document.getElementById('next-pass').value;
    try {
      await sendBg({
        type: 'VAULT_CHANGE_PASSCODE',
        currentPasscode: cur,
        newPasscode: next
      });
      document.getElementById('cur-pass').value = '';
      document.getElementById('next-pass').value = '';
      showAlert('✓ Universal Passcode updated and Master Key re-encrypted!');
    } catch (err) {
      showAlert(err.message, true);
    }
  });

  document.getElementById('btn-lock-vault').addEventListener('click', async () => {
    await sendBg({ type: 'VAULT_LOCK' });
    showAlert('✓ Vault session locked.');
  });

  document.getElementById('btn-save-settings').addEventListener('click', async () => {
    const cachePasscodeMinutes = parseInt(document.getElementById('setting-cache-mins').value, 10) || 0;
    try {
      await sendBg({
        type: 'VAULT_UPDATE_SETTINGS',
        settings: { cachePasscodeMinutes }
      });
      showAlert('✓ Preferences saved.');
    } catch (err) {
      showAlert(err.message, true);
    }
  });

  document.getElementById('btn-export').addEventListener('click', async () => {
    const pass = document.getElementById('export-pass').value;
    try {
      const res = await sendBg({ type: 'VAULT_EXPORT_ENCRYPTED', passcode: pass });
      const blob = new Blob([JSON.stringify(res.backup, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `linux-passkey-vault-backup-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showAlert('✓ Encrypted vault backup exported.');
    } catch (err) {
      showAlert(err.message, true);
    }
  });

  document.getElementById('btn-import').addEventListener('click', async () => {
    const fileInput = document.getElementById('import-file');
    const pass = document.getElementById('import-pass').value;
    if (!fileInput.files || !fileInput.files[0]) {
      showAlert('Please select a backup JSON file.', true);
      return;
    }
    try {
      const text = await fileInput.files[0].text();
      const backup = JSON.parse(text);
      const res = await sendBg({
        type: 'VAULT_IMPORT_ENCRYPTED',
        backup,
        backupPasscode: pass,
        currentPasscode: pass
      });
      showAlert(`✓ Imported ${res.importedCount} encrypted passkey(s) into local vault!`);
      refreshAll();
    } catch (err) {
      showAlert(err.message, true);
    }
  });

  document.getElementById('open-demo-top').addEventListener('click', () => {
    extApi.tabs.create({ url: extApi.runtime.getURL('test/demo.html') });
  });

  refreshAll();
})();
