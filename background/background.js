/**
 * Background Service / Controller for Linux Passkey Vault
 * Manages encrypted local storage, Universal Passcode verification,
 * FIDO2 credential creation/signing, and Phone QR Code synchronization.
 */
(function () {
  'use strict';

  const extApi = typeof browser !== 'undefined' ? browser : chrome;
  const {
    createVaultHeader,
    unlockVaultHeader,
    changeVaultPasscode,
    encryptVaultRecord,
    decryptVaultRecord
  } = globalThis.VaultCrypto;
  const {
    resolveAndValidateRpId,
    generatePasskeyCredential,
    signPasskeyAssertion
  } = globalThis.Fido2Engine;
  const PhoneSyncManager = globalThis.PhoneSyncManager;

  const syncManager = new PhoneSyncManager();

  const DEFAULT_SETTINGS = {
    enabled: true,
    cachePasscodeMinutes: 0 // 0 = Always require Universal Passcode on every signature
  };

  // Optional in-memory Master Key cache (only active if user sets cachePasscodeMinutes > 0)
  let cachedMasterKey = null;
  let cachedMasterKeyExpiresAt = 0;

  async function getStorageData() {
    const data = await extApi.storage.local.get(['vaultHeader', 'credentials', 'settings']);
    return {
      vaultHeader: data.vaultHeader || null,
      credentials: Array.isArray(data.credentials) ? data.credentials : [],
      settings: Object.assign({}, DEFAULT_SETTINGS, data.settings || {})
    };
  }

  async function saveStorageData(patch) {
    await extApi.storage.local.set(patch);
  }

  function getCachedMasterKey() {
    if (cachedMasterKey && Date.now() < cachedMasterKeyExpiresAt) {
      return cachedMasterKey;
    }
    cachedMasterKey = null;
    cachedMasterKeyExpiresAt = 0;
    return null;
  }

  function setCachedMasterKey(masterKey, minutes) {
    if (minutes > 0) {
      cachedMasterKey = masterKey;
      cachedMasterKeyExpiresAt = Date.now() + minutes * 60 * 1000;
    } else {
      cachedMasterKey = null;
      cachedMasterKeyExpiresAt = 0;
    }
  }

  /**
   * Obtains the Vault Master Key either from the provided Universal Passcode
   * or from the active session cache (if enabled).
   */
  async function resolveMasterKey(vaultHeader, passcode, settings, allowInit = false) {
    if (!vaultHeader) {
      if (!allowInit) {
        throw new Error('Universal Passcode has not been set up yet.');
      }
      if (!passcode || String(passcode).length < 4) {
        throw new Error('Please set a Universal Passcode of at least 4 characters.');
      }
      const created = await createVaultHeader(passcode);
      await saveStorageData({ vaultHeader: created.vaultHeader });
      setCachedMasterKey(created.masterKey, settings.cachePasscodeMinutes);
      return { masterKey: created.masterKey, vaultHeader: created.vaultHeader };
    }

    if (passcode) {
      const masterKey = await unlockVaultHeader(vaultHeader, passcode);
      setCachedMasterKey(masterKey, settings.cachePasscodeMinutes);
      return { masterKey, vaultHeader };
    }

    const cached = getCachedMasterKey();
    if (cached) {
      return { masterKey: cached, vaultHeader };
    }

    throw new Error('Universal Passcode required to unlock and sign passkey.');
  }

  /**
   * Sanitizes a stored credential record for UI display (strips encryptedSecret).
   */
  function toPublicCredentialSummary(cred) {
    return {
      id: cred.id,
      rpId: cred.rpId,
      rpName: cred.rpName || cred.rpId,
      userId: cred.userId,
      userName: cred.userName,
      userDisplayName: cred.userDisplayName || cred.userName,
      alg: cred.alg || -7,
      publicJwk: cred.publicJwk,
      spkiB64Url: cred.spkiB64Url,
      signCount: cred.signCount || 0,
      createdAt: cred.createdAt,
      lastUsedAt: cred.lastUsedAt,
      source: cred.source || 'local'
    };
  }

  /**
   * Filters credentials matching an rpId and optional allowCredentials list.
   */
  function findMatchingCredentials(allCredentials, rpId, allowCredentials = []) {
    const rpMatches = allCredentials.filter((c) => c.rpId === rpId);
    if (!Array.isArray(allowCredentials) || allowCredentials.length === 0) {
      return rpMatches;
    }
    const allowedIds = new Set(allowCredentials.map((item) => item.id || item));
    return rpMatches.filter((c) => allowedIds.has(c.id));
  }

  /**
   * Encrypts a plaintext credential record (from local generation or phone sync)
   * and saves it into browser.storage.local.
   */
  async function encryptAndStoreCredential(masterKey, credentialRecord, source = 'local') {
    const { credentials } = await getStorageData();
    const encryptedSecret = await encryptVaultRecord(
      masterKey,
      credentialRecord.secret,
      credentialRecord.id
    );

    const storedRecord = {
      id: credentialRecord.id,
      rpId: credentialRecord.rpId,
      rpName: credentialRecord.rpName || credentialRecord.rpId,
      userId: credentialRecord.userId,
      userName: credentialRecord.userName,
      userDisplayName: credentialRecord.userDisplayName || credentialRecord.userName,
      alg: credentialRecord.alg || -7,
      publicJwk: credentialRecord.publicJwk,
      spkiB64Url: credentialRecord.spkiB64Url,
      signCount: credentialRecord.signCount || 0,
      createdAt: credentialRecord.createdAt || Date.now(),
      lastUsedAt: Date.now(),
      source,
      encryptedSecret
    };

    // Replace existing credential with same (rpId, userId) or same credential.id if present
    const filtered = credentials.filter(
      (c) => c.id !== storedRecord.id && !(c.rpId === storedRecord.rpId && c.userId === storedRecord.userId)
    );
    filtered.unshift(storedRecord);
    await saveStorageData({ credentials: filtered });
    return storedRecord;
  }

  /**
   * Message Router
   */
  extApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    handleMessage(message, sender)
      .then((res) => sendResponse(Object.assign({ ok: true }, res)))
      .catch((err) => {
        sendResponse({
          ok: false,
          error: err && err.message ? err.message : String(err)
        });
      });
    return true; // Async response
  });

  async function handleMessage(msg) {
    const type = msg && msg.type;
    const { vaultHeader, credentials, settings } = await getStorageData();

    switch (type) {
      case 'VAULT_STATUS': {
        const bridgeDetected = await syncManager.checkBridgeInstalled();
        return {
          initialized: Boolean(vaultHeader),
          unlocked: Boolean(getCachedMasterKey()),
          credentialCount: credentials.length,
          bridgeDetected,
          bridgeDownloadUrl: syncManager.getBridgeDownloadUrl(),
          settings
        };
      }

      case 'VAULT_UPDATE_SETTINGS': {
        const updatedSettings = Object.assign({}, settings, msg.settings || {});
        if (updatedSettings.cachePasscodeMinutes === 0) {
          cachedMasterKey = null;
          cachedMasterKeyExpiresAt = 0;
        }
        await saveStorageData({ settings: updatedSettings });
        return { settings: updatedSettings };
      }

      case 'VAULT_INIT_PASSCODE': {
        if (vaultHeader) {
          throw new Error('Universal Passcode is already initialized.');
        }
        const passcode = msg.passcode;
        if (!passcode || String(passcode).length < 4) {
          throw new Error('Universal Passcode must be at least 4 characters.');
        }
        const created = await createVaultHeader(passcode);
        await saveStorageData({ vaultHeader: created.vaultHeader });
        setCachedMasterKey(created.masterKey, settings.cachePasscodeMinutes);
        return { initialized: true };
      }

      case 'VAULT_VERIFY_PASSCODE': {
        const masterKey = await unlockVaultHeader(vaultHeader, msg.passcode);
        setCachedMasterKey(masterKey, settings.cachePasscodeMinutes);
        return { verified: true };
      }

      case 'VAULT_LOCK': {
        cachedMasterKey = null;
        cachedMasterKeyExpiresAt = 0;
        return { unlocked: false };
      }

      case 'VAULT_CHANGE_PASSCODE': {
        if (!vaultHeader) {
          throw new Error('Vault is not initialized yet.');
        }
        if (!msg.newPasscode || String(msg.newPasscode).length < 4) {
          throw new Error('New Universal Passcode must be at least 4 characters.');
        }
        const newHeader = await changeVaultPasscode(
          vaultHeader,
          msg.currentPasscode,
          msg.newPasscode
        );
        await saveStorageData({ vaultHeader: newHeader });
        return { updated: true };
      }

      case 'VAULT_LIST_CREDENTIALS': {
        const list = msg.rpId
          ? credentials.filter((c) => c.rpId === msg.rpId)
          : credentials;
        return {
          credentials: list.map(toPublicCredentialSummary),
          initialized: Boolean(vaultHeader)
        };
      }

      case 'VAULT_DELETE_CREDENTIAL': {
        const nextCreds = credentials.filter((c) => c.id !== msg.credentialId);
        await saveStorageData({ credentials: nextCreds });
        return {
          credentials: nextCreds.map(toPublicCredentialSummary)
        };
      }

      case 'VAULT_EXPORT_ENCRYPTED': {
        if (!vaultHeader) {
          throw new Error('Vault is not initialized.');
        }
        // Verify passcode before exporting encrypted backup
        await unlockVaultHeader(vaultHeader, msg.passcode);
        return {
          backup: {
            format: 'linux-passkey-vault-backup-v1',
            exportedAt: Date.now(),
            vaultHeader,
            credentials
          }
        };
      }

      case 'VAULT_IMPORT_ENCRYPTED': {
        const backup = msg.backup;
        if (!backup || backup.format !== 'linux-passkey-vault-backup-v1') {
          throw new Error('Invalid vault backup format.');
        }
        // Verify backup passcode unlocks the backup header
        const importMasterKey = await unlockVaultHeader(backup.vaultHeader, msg.backupPasscode);
        let activeMasterKey;
        let activeHeader = vaultHeader;

        if (!activeHeader) {
          // Adopt backup header directly
          activeHeader = backup.vaultHeader;
          activeMasterKey = importMasterKey;
          await saveStorageData({ vaultHeader: activeHeader });
        } else {
          const resolved = await resolveMasterKey(activeHeader, msg.currentPasscode, settings, false);
          activeMasterKey = resolved.masterKey;
        }

        let importedCount = 0;
        for (const cred of backup.credentials || []) {
          const secret = await decryptVaultRecord(importMasterKey, cred.encryptedSecret, cred.id);
          await encryptAndStoreCredential(
            activeMasterKey,
            Object.assign({}, cred, { secret }),
            cred.source || 'imported'
          );
          importedCount++;
        }
        return { importedCount };
      }

      case 'WEBAUTHN_PREFLIGHT_CREATE': {
        if (!settings.enabled) {
          return { intercept: false };
        }
        const validatedRpId = resolveAndValidateRpId(msg.rpId, msg.origin);
        const existingMatches = findMatchingCredentials(
          credentials,
          validatedRpId,
          msg.excludeCredentials || []
        );
        const existingForRp = credentials.filter((c) => c.rpId === validatedRpId);
        const bridgeDetected = await syncManager.checkBridgeInstalled();

        return {
          intercept: true,
          rpId: validatedRpId,
          vaultInitialized: Boolean(vaultHeader),
          vaultUnlocked: Boolean(getCachedMasterKey()),
          bridgeDetected,
          bridgeDownloadUrl: syncManager.getBridgeDownloadUrl(),
          excludedMatch: existingMatches.length > 0 ? toPublicCredentialSummary(existingMatches[0]) : null,
          existingForRp: existingForRp.map(toPublicCredentialSummary)
        };
      }

      case 'WEBAUTHN_EXECUTE_CREATE': {
        const { masterKey } = await resolveMasterKey(
          vaultHeader,
          msg.passcode,
          settings,
          true // Allow initializing Universal Passcode on first passkey creation
        );

        const { credentialRecord, webauthnResponse } = await generatePasskeyCredential({
          rpId: msg.rpId,
          rpName: msg.rpName,
          origin: msg.origin,
          challengeB64Url: msg.challengeB64Url,
          user: msg.user,
          pubKeyCredParams: msg.pubKeyCredParams,
          crossOrigin: msg.crossOrigin
        });

        const stored = await encryptAndStoreCredential(masterKey, credentialRecord, 'local');

        return {
          webauthnResponse,
          credential: toPublicCredentialSummary(stored)
        };
      }

      case 'WEBAUTHN_PREFLIGHT_GET': {
        if (!settings.enabled) {
          return { intercept: false };
        }
        const validatedRpId = resolveAndValidateRpId(msg.rpId, msg.origin);
        const matching = findMatchingCredentials(
          credentials,
          validatedRpId,
          msg.allowCredentials || []
        );
        const bridgeDetected = await syncManager.checkBridgeInstalled();

        let syncSession = null;
        // If no passkey is available locally and bridge is running, automatically generate QR Code Phone Sync session!
        if (matching.length === 0 && bridgeDetected) {
          syncSession = await syncManager.createSyncSession({
            operation: 'get',
            rpId: validatedRpId,
            rpName: validatedRpId,
            origin: msg.origin,
            challengeB64Url: msg.challengeB64Url,
            allowCredentials: msg.allowCredentials || [],
            crossOrigin: Boolean(msg.crossOrigin)
          });
        }

        return {
          intercept: true,
          rpId: validatedRpId,
          vaultInitialized: Boolean(vaultHeader),
          vaultUnlocked: Boolean(getCachedMasterKey()),
          bridgeDetected,
          bridgeDownloadUrl: syncManager.getBridgeDownloadUrl(),
          hasLocalPasskeys: matching.length > 0,
          matchingCredentials: matching.map(toPublicCredentialSummary),
          syncSession
        };
      }

      case 'WEBAUTHN_EXECUTE_GET': {
        const cred = credentials.find((c) => c.id === msg.credentialId);
        if (!cred) {
          throw new Error('Passkey not found in local vault.');
        }

        const { masterKey } = await resolveMasterKey(
          vaultHeader,
          msg.passcode,
          settings,
          false
        );

        const decryptedSecret = await decryptVaultRecord(
          masterKey,
          cred.encryptedSecret,
          cred.id
        );

        const { webauthnResponse, nextSignCount } = await signPasskeyAssertion({
          credentialRecord: cred,
          decryptedSecret,
          origin: msg.origin,
          rpId: msg.rpId,
          challengeB64Url: msg.challengeB64Url,
          crossOrigin: msg.crossOrigin
        });

        // Update signCount and lastUsedAt
        cred.signCount = nextSignCount;
        cred.lastUsedAt = Date.now();
        await saveStorageData({ credentials });

        return {
          webauthnResponse,
          credential: toPublicCredentialSummary(cred)
        };
      }

      case 'SYNC_START_SESSION': {
        const validatedRpId = resolveAndValidateRpId(msg.rpId, msg.origin);
        const syncSession = await syncManager.createSyncSession({
          operation: msg.operation || 'get',
          rpId: validatedRpId,
          rpName: msg.rpName || validatedRpId,
          origin: msg.origin,
          challengeB64Url: msg.challengeB64Url,
          user: msg.user || null,
          allowCredentials: msg.allowCredentials || [],
          pubKeyCredParams: msg.pubKeyCredParams || null,
          excludeCredentials: msg.excludeCredentials || [],
          crossOrigin: Boolean(msg.crossOrigin)
        });
        return { syncSession };
      }

      case 'SYNC_POLL_SESSION': {
        const session = syncManager.getSession(msg.sessionId);
        if (!session) {
          return { status: 'expired' };
        }
        if (session.status !== 'completed' || !session.result) {
          return {
            status: session.status,
            cableStatus: session.cableStatus || null
          };
        }

        return {
          status: 'completed',
          cableStatus: session.cableStatus || 'completed',
          result: session.result
        };
      }

      case 'SYNC_CANCEL_SESSION': {
        syncManager.cancelSession(msg.sessionId);
        return { cancelled: true };
      }

      default:
        throw new Error('Unknown message type: ' + type);
    }
  }
})();
