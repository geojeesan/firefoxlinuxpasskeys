/**
 * Cryptographic Primitives & Encrypted Vault Key Management
 * Uses WebCrypto API (PBKDF2-HMAC-SHA256 + AES-256-GCM) inside Firefox sandbox.
 */
(function (root) {
  'use strict';

  const PBKDF2_ITERATIONS = 310000;
  const SALT_LENGTH = 16;
  const IV_LENGTH = 12;

  function bytesToBase64Url(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let binary = '';
    for (let i = 0; i < arr.length; i++) {
      binary += String.fromCharCode(arr[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function base64UrlToBytes(b64url) {
    if (!b64url || typeof b64url !== 'string') return new Uint8Array(0);
    let b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4 !== 0) b64 += '=';
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }

  function bytesToHex(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    return Array.from(arr)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  function hexToBytes(hex) {
    const clean = hex.replace(/[^0-9a-fA-F]/g, '');
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.substr(i * 2, 2), 16);
    }
    return out;
  }

  function randomBytes(length) {
    const buf = new Uint8Array(length);
    crypto.getRandomValues(buf);
    return buf;
  }

  async function sha256(data) {
    const bytes = typeof data === 'string'
      ? new TextEncoder().encode(data)
      : (data instanceof Uint8Array ? data : new Uint8Array(data));
    if (typeof crypto !== 'undefined' && crypto.subtle && crypto.subtle.digest) {
      const digest = await crypto.subtle.digest('SHA-256', bytes);
      return new Uint8Array(digest);
    }
    if (root.PureCrypto && root.PureCrypto.sha256Pure) {
      return root.PureCrypto.sha256Pure(bytes);
    }
    throw new Error('WebCrypto subtle.digest and PureCrypto unavailable');
  }

  /**
   * Derives an AES-256-GCM wrapping key from a Universal Passcode and salt.
   */
  async function derivePasscodeKey(passcode, saltBytes, iterations = PBKDF2_ITERATIONS) {
    const rawPass = new TextEncoder().encode(String(passcode));
    const baseKey = await crypto.subtle.importKey(
      'raw',
      rawPass,
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations,
        hash: 'SHA-256'
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Initializes a new Vault Header encrypted with the user's Universal Passcode.
   * Returns { vaultHeader, masterKey }
   */
  async function createVaultHeader(passcode) {
    const salt = randomBytes(SALT_LENGTH);
    const iv = randomBytes(IV_LENGTH);
    const masterKeyBytes = randomBytes(32); // 256-bit random vault master key

    const wrappingKey = await derivePasscodeKey(passcode, salt, PBKDF2_ITERATIONS);
    const aad = new TextEncoder().encode('linux-passkey-vault-v1');
    const wrappedBuffer = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      wrappingKey,
      masterKeyBytes
    );

    const masterKey = await crypto.subtle.importKey(
      'raw',
      masterKeyBytes,
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );

    return {
      vaultHeader: {
        version: 1,
        kdf: 'PBKDF2-SHA256',
        iterations: PBKDF2_ITERATIONS,
        salt: bytesToBase64Url(salt),
        iv: bytesToBase64Url(iv),
        wrappedMasterKey: bytesToBase64Url(new Uint8Array(wrappedBuffer)),
        createdAt: Date.now()
      },
      masterKey
    };
  }

  /**
   * Unlocks the Vault Header using the Universal Passcode and returns the AES-GCM Master CryptoKey.
   */
  async function unlockVaultHeader(vaultHeader, passcode) {
    if (!vaultHeader || !vaultHeader.wrappedMasterKey) {
      throw new Error('Vault is not initialized');
    }
    const salt = base64UrlToBytes(vaultHeader.salt);
    const iv = base64UrlToBytes(vaultHeader.iv);
    const wrappedBytes = base64UrlToBytes(vaultHeader.wrappedMasterKey);
    const iterations = vaultHeader.iterations || PBKDF2_ITERATIONS;

    const wrappingKey = await derivePasscodeKey(passcode, salt, iterations);
    const aad = new TextEncoder().encode('linux-passkey-vault-v1');

    let masterKeyBuffer;
    try {
      masterKeyBuffer = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: aad },
        wrappingKey,
        wrappedBytes
      );
    } catch (err) {
      throw new Error('Invalid Universal Passcode');
    }

    return crypto.subtle.importKey(
      'raw',
      masterKeyBuffer,
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Re-wraps the existing Master Key with a new Universal Passcode.
   */
  async function changeVaultPasscode(vaultHeader, currentPasscode, newPasscode) {
    const masterKey = await unlockVaultHeader(vaultHeader, currentPasscode);
    const masterKeyBytes = new Uint8Array(await crypto.subtle.exportKey('raw', masterKey));

    const salt = randomBytes(SALT_LENGTH);
    const iv = randomBytes(IV_LENGTH);
    const wrappingKey = await derivePasscodeKey(newPasscode, salt, PBKDF2_ITERATIONS);
    const aad = new TextEncoder().encode('linux-passkey-vault-v1');
    const wrappedBuffer = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      wrappingKey,
      masterKeyBytes
    );

    return {
      version: 1,
      kdf: 'PBKDF2-SHA256',
      iterations: PBKDF2_ITERATIONS,
      salt: bytesToBase64Url(salt),
      iv: bytesToBase64Url(iv),
      wrappedMasterKey: bytesToBase64Url(new Uint8Array(wrappedBuffer)),
      createdAt: vaultHeader.createdAt || Date.now(),
      updatedAt: Date.now()
    };
  }

  /**
   * Encrypts a JSON-serializable payload with the Vault Master Key and credentialId AAD.
   */
  async function encryptVaultRecord(masterKey, payloadObj, aadString = '') {
    const iv = randomBytes(IV_LENGTH);
    const plaintext = new TextEncoder().encode(JSON.stringify(payloadObj));
    const aad = new TextEncoder().encode(aadString);
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      masterKey,
      plaintext
    );
    return {
      iv: bytesToBase64Url(iv),
      ciphertext: bytesToBase64Url(new Uint8Array(ciphertext))
    };
  }

  /**
   * Decrypts an encrypted Vault record using the Vault Master Key and credentialId AAD.
   */
  async function decryptVaultRecord(masterKey, encryptedRecord, aadString = '') {
    const iv = base64UrlToBytes(encryptedRecord.iv);
    const ciphertext = base64UrlToBytes(encryptedRecord.ciphertext);
    const aad = new TextEncoder().encode(aadString);
    const plaintextBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      masterKey,
      ciphertext
    );
    const jsonStr = new TextDecoder().decode(plaintextBuffer);
    return JSON.parse(jsonStr);
  }

  /**
   * Encrypts/Decrypts arbitrary JSON with a raw 256-bit base64url key (used for E2EE QR Phone Sync).
   */
  async function encryptWithRawKey(rawKeyB64Url, payloadObj) {
    const keyBytes = base64UrlToBytes(rawKeyB64Url);
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    );
    const iv = randomBytes(IV_LENGTH);
    const plaintext = new TextEncoder().encode(JSON.stringify(payloadObj));
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      cryptoKey,
      plaintext
    );
    return {
      iv: bytesToBase64Url(iv),
      ct: bytesToBase64Url(new Uint8Array(ciphertext))
    };
  }

  async function decryptWithRawKey(rawKeyB64Url, envelope) {
    const keyBytes = base64UrlToBytes(rawKeyB64Url);
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const iv = base64UrlToBytes(envelope.iv);
    const ct = base64UrlToBytes(envelope.ct);
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      cryptoKey,
      ct
    );
    return JSON.parse(new TextDecoder().decode(plaintext));
  }

  root.VaultCrypto = {
    PBKDF2_ITERATIONS,
    bytesToBase64Url,
    base64UrlToBytes,
    bytesToHex,
    hexToBytes,
    randomBytes,
    sha256,
    derivePasscodeKey,
    createVaultHeader,
    unlockVaultHeader,
    changeVaultPasscode,
    encryptVaultRecord,
    decryptVaultRecord,
    encryptWithRawKey,
    decryptWithRawKey
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
