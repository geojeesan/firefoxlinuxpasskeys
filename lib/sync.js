/**
 * FIDO2 CTAP 2.2 Hybrid Transport (`FIDO:/...` caBLE v2) Session Manager
 *
 * Connects the sandboxed Firefox extension to the local CTAP 2.2 caBLE v2
 * BlueZ BLE + WebSocket tunnel service (`./serve-bridge.py` on 127.0.0.1:8765)
 * so scanning the standard `FIDO:/...` QR code with an iPhone or Android Camera
 * triggers native OS Passkey / Face ID / Touch ID authentication.
 */
(function (root) {
  'use strict';

  const { bytesToBase64Url, randomBytes } = root.VaultCrypto;
  const { generateFidoHybridQrUri } = root.Fido2Engine;

  const LOCAL_CABLE_BASE_URL = 'http://127.0.0.1:8765';
  const SESSION_TTL_MS = 90 * 1000; // 90 seconds expiration

  /**
   * ============================================================================
   * TODO: UPDATE BRIDGE DOWNLOAD URL HERE
   * Replace this URL with your GitHub Release / direct download link for `linux-passkey-bridge`
   * ============================================================================
   */
  const BRIDGE_DOWNLOAD_URL = 'https://github.com/YOUR_USERNAME/firefoxlinuxpasskeys/releases/latest/download/linux-passkey-bridge';

  class PhoneSyncManager {
    constructor() {
      this.activeSessions = new Map();
    }

    /**
     * Checks if the local `linux-passkey-bridge` daemon is running on 127.0.0.1:8765.
     */
    async checkBridgeInstalled() {
      const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const timer = controller ? setTimeout(() => controller.abort(), 400) : null;
      try {
        const resp = await fetch(`${LOCAL_CABLE_BASE_URL}/status`, {
          signal: controller ? controller.signal : undefined,
          cache: 'no-store'
        });
        if (timer) clearTimeout(timer);
        if (resp.ok) {
          const data = await resp.json();
          return Boolean(data && data.ok);
        }
      } catch (e) {
        if (timer) clearTimeout(timer);
      }
      return false;
    }

    getBridgeDownloadUrl() {
      return BRIDGE_DOWNLOAD_URL;
    }

    /**
     * Creates a new FIDO2 CTAP 2.2 Hybrid (`FIDO:/...`) QR Session.
     */
    async createSyncSession(params) {
      const {
        operation = 'get',
        rpId,
        rpName,
        origin,
        challengeB64Url,
        user = null,
        allowCredentials = [],
        pubKeyCredParams = null,
        excludeCredentials = [],
        crossOrigin = false
      } = params;

      const sessionId = 'lpv_' + bytesToBase64Url(randomBytes(12));
      const createdAt = Date.now();
      const expiresAt = createdAt + SESSION_TTL_MS;

      let fidoQrUri = await generateFidoHybridQrUri(operation === 'create' ? 'create' : 'ga');
      let cableActive = false;

      // Register a live CTAP 2.2 caBLE v2 session (`FIDO:/` QR + BlueZ BLE scanner) on 127.0.0.1:8765
      try {
        const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = controller ? setTimeout(() => controller.abort(), 600) : null;
        const cableResp = await fetch(`${LOCAL_CABLE_BASE_URL}/cable/start`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller ? controller.signal : undefined,
          body: JSON.stringify({
            sessionId,
            operation,
            rpId,
            rpName: rpName || rpId,
            origin,
            challengeB64Url,
            user,
            allowCredentials,
            pubKeyCredParams,
            excludeCredentials,
            crossOrigin
          })
        });
        if (timer) clearTimeout(timer);
        if (cableResp.ok) {
          const cableData = await cableResp.json();
          if (cableData && cableData.ok && cableData.fidoQrUri) {
            fidoQrUri = cableData.fidoQrUri;
            cableActive = true;
          }
        }
      } catch (e) {}

      const session = {
        sessionId,
        operation,
        rpId,
        rpName: rpName || rpId,
        origin,
        challengeB64Url,
        user,
        fidoQrUri,
        cableActive,
        cableStatus: cableActive ? 'waiting_ble' : 'disabled',
        createdAt,
        expiresAt,
        status: 'waiting',
        result: null,
        cleanupFns: []
      };

      const expiryTimer = setTimeout(() => {
        if (session.status === 'waiting') {
          session.status = 'expired';
          this._cleanupSessionListeners(session);
          this.activeSessions.delete(sessionId);
        }
      }, SESSION_TTL_MS);
      session.cleanupFns.push(() => clearTimeout(expiryTimer));

      this.activeSessions.set(sessionId, session);
      this._startListening(session);

      return {
        sessionId,
        fidoQrUri,
        cableActive,
        expiresAt
      };
    }

    _startListening(session) {
      if (!session.cableActive) return;

      const cablePoll = setInterval(async () => {
        if (session.status !== 'waiting') return;
        if (Date.now() > session.expiresAt) {
          session.status = 'expired';
          this._cleanupSessionListeners(session);
          return;
        }
        try {
          const resp = await fetch(
            `${LOCAL_CABLE_BASE_URL}/cable/status?sid=${encodeURIComponent(session.sessionId)}`,
            { cache: 'no-store' }
          );
          if (!resp.ok) return;
          const data = await resp.json();
          if (!data || !data.ok) return;
          if (data.status) {
            session.cableStatus = data.status;
          }
          if (data.status === 'completed' && data.result) {
            session.status = 'completed';
            session.result = data.result;
            this._cleanupSessionListeners(session);
            if (typeof session.onComplete === 'function') {
              session.onComplete(data.result);
            }
          }
        } catch (e) {}
      }, 650);

      session.cleanupFns.push(() => clearInterval(cablePoll));
    }

    getSession(sessionId) {
      const session = this.activeSessions.get(sessionId);
      if (session && session.status === 'waiting' && Date.now() > session.expiresAt) {
        session.status = 'expired';
        this._cleanupSessionListeners(session);
      }
      return session || null;
    }

    cancelSession(sessionId) {
      const session = this.activeSessions.get(sessionId);
      if (!session) return;
      session.status = 'cancelled';
      this._cleanupSessionListeners(session);
      this.activeSessions.delete(sessionId);
    }

    _cleanupSessionListeners(session) {
      if (!session || !session.cleanupFns) return;
      for (const fn of session.cleanupFns) {
        try {
          fn();
        } catch (e) {}
      }
      session.cleanupFns = [];
    }
  }

  root.PhoneSyncManager = PhoneSyncManager;
})(typeof globalThis !== 'undefined' ? globalThis : window);
