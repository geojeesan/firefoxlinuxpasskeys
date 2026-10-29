/**
 * FIDO2 / WebAuthn Level 3 Virtual Authenticator Engine
 * Implements ES256 (-7) & RS256 (-257), COSE_Key, AuthenticatorData,
 * AttestationObject (fmt: "none"), ASN.1 DER ECDSA conversion, and FIDO:/ QR encoding.
 */
(function (root) {
  'use strict';

  const {
    bytesToBase64Url,
    base64UrlToBytes,
    randomBytes,
    sha256
  } = root.VaultCrypto;
  const CBOR = root.CBOR;

  // Custom AAGUID for "Linux Passkey Vault (Sandboxed FIDO2)"
  // f1d02222-716e-4c6e-9870-6173736b6579
  const VAULT_AAGUID = new Uint8Array([
    0xf1, 0xd0, 0x22, 0x22, 0x71, 0x6e, 0x4c, 0x6e,
    0x98, 0x70, 0x61, 0x73, 0x73, 0x6b, 0x65, 0x79
  ]);

  // AuthenticatorData Flags
  const FLAG_UP = 0x01; // User Present
  const FLAG_UV = 0x04; // User Verified (via Universal Passcode)
  const FLAG_BE = 0x08; // Backup Eligibility (Multi-device passkey)
  const FLAG_BS = 0x10; // Backup State (Backed up / syncable)
  const FLAG_AT = 0x40; // Attested Credential Data included

  function concatUint8Arrays(arrays) {
    let totalLength = 0;
    for (const arr of arrays) totalLength += arr.length;
    const result = new Uint8Array(totalLength);
    let offset = 0;
    for (const arr of arrays) {
      result.set(arr, offset);
      offset += arr.length;
    }
    return result;
  }

  function uint32BE(val) {
    return new Uint8Array([
      (val >>> 24) & 0xff,
      (val >>> 16) & 0xff,
      (val >>> 8) & 0xff,
      val & 0xff
    ]);
  }

  function uint16BE(val) {
    return new Uint8Array([(val >>> 8) & 0xff, val & 0xff]);
  }

  /**
   * Validates and resolves the Relying Party ID (rpId) against the page's origin.
   */
  function resolveAndValidateRpId(requestedRpId, origin) {
    let url;
    try {
      url = new URL(origin);
    } catch (e) {
      throw new Error('Invalid origin URL: ' + origin);
    }
    const hostname = url.hostname || 'localhost';
    const rpId = requestedRpId ? String(requestedRpId).toLowerCase().trim() : hostname;

    if (hostname !== rpId && !hostname.endsWith('.' + rpId)) {
      throw new Error(`SecurityError: RP ID "${rpId}" is not valid for origin "${origin}"`);
    }
    return rpId;
  }

  /**
   * Converts a 64-byte IEEE P1363 ECDSA signature (r || s) from WebCrypto
   * into an ASN.1 DER encoded ECDSA signature required by WebAuthn.
   */
  function p1363ToDer(sigBytes) {
    const sig = sigBytes instanceof Uint8Array ? sigBytes : new Uint8Array(sigBytes);
    if (sig.length !== 64) {
      throw new Error('Expected 64-byte P-256 P1363 signature, got ' + sig.length);
    }

    function encodeDerInt(rawSlice) {
      let start = 0;
      while (start < rawSlice.length - 1 && rawSlice[start] === 0x00) {
        start++;
      }
      const trimmed = rawSlice.slice(start);
      // If high bit is set, prepend 0x00 to keep ASN.1 INTEGER positive
      if (trimmed[0] & 0x80) {
        const padded = new Uint8Array(trimmed.length + 3);
        padded[0] = 0x02;
        padded[1] = trimmed.length + 1;
        padded[2] = 0x00;
        padded.set(trimmed, 3);
        return padded;
      } else {
        const out = new Uint8Array(trimmed.length + 2);
        out[0] = 0x02;
        out[1] = trimmed.length;
        out.set(trimmed, 2);
        return out;
      }
    }

    const rDer = encodeDerInt(sig.slice(0, 32));
    const sDer = encodeDerInt(sig.slice(32, 64));
    const totalLen = rDer.length + sDer.length;
    const der = new Uint8Array(2 + totalLen);
    der[0] = 0x30;
    der[1] = totalLen;
    der.set(rDer, 2);
    der.set(sDer, 2 + rDer.length);
    return der;
  }

  /**
   * Converts an ASN.1 DER encoded ECDSA signature back to 64-byte P1363 (r || s)
   * for verification with WebCrypto `crypto.subtle.verify`.
   */
  function derToP1363(derBytes) {
    const der = derBytes instanceof Uint8Array ? derBytes : new Uint8Array(derBytes);
    if (der[0] !== 0x30) throw new Error('Invalid DER signature sequence tag');
    let offset = 2;
    if (der[1] & 0x80) {
      offset += der[1] & 0x7f;
    }

    function readInt() {
      if (der[offset++] !== 0x02) throw new Error('Invalid DER integer tag');
      const len = der[offset++];
      let slice = der.slice(offset, offset + len);
      offset += len;
      while (slice.length > 32 && slice[0] === 0x00) {
        slice = slice.slice(1);
      }
      if (slice.length > 32) throw new Error('Invalid P-256 coordinate length in DER');
      const padded = new Uint8Array(32);
      padded.set(slice, 32 - slice.length);
      return padded;
    }

    const r = readInt();
    const s = readInt();
    return concatUint8Arrays([r, s]);
  }

  /**
   * Encodes a WebCrypto public JWK into a canonical CBOR COSE_Key byte array.
   */
  function jwkToCosePublicKey(publicJwk, alg) {
    const coseMap = new Map();
    if (alg === -7) {
      // EC2 (P-256 / ES256)
      const x = base64UrlToBytes(publicJwk.x);
      const y = base64UrlToBytes(publicJwk.y);
      coseMap.set(1, 2);   // kty: EC2 (2)
      coseMap.set(3, -7);  // alg: ES256 (-7)
      coseMap.set(-1, 1);  // crv: P-256 (1)
      coseMap.set(-2, x);  // x coordinate (32 bytes)
      coseMap.set(-3, y);  // y coordinate (32 bytes)
    } else if (alg === -257) {
      // RSA (RS256)
      const n = base64UrlToBytes(publicJwk.n);
      const e = base64UrlToBytes(publicJwk.e);
      coseMap.set(1, 3);     // kty: RSA (3)
      coseMap.set(3, -257);  // alg: RS256 (-257)
      coseMap.set(-1, n);    // modulus n
      coseMap.set(-2, e);    // public exponent e
    } else {
      throw new Error('Unsupported COSE algorithm: ' + alg);
    }
    return CBOR.encode(coseMap);
  }

  /**
   * Generates a new FIDO2 Passkey credential and WebAuthn MakeCredential response.
   * Returns { credentialRecord (with plaintext privateJwk to be encrypted by vault), webauthnResponse }
   */
  async function generatePasskeyCredential(params) {
    const {
      rpId,
      rpName,
      origin,
      challengeB64Url,
      user,
      pubKeyCredParams,
      crossOrigin = false
    } = params;

    const validatedRpId = resolveAndValidateRpId(rpId, origin);

    // Choose algorithm: prefer ES256 (-7), fallback to RS256 (-257)
    let selectedAlg = -7;
    if (Array.isArray(pubKeyCredParams) && pubKeyCredParams.length > 0) {
      const hasEs256 = pubKeyCredParams.some((p) => p.alg === -7);
      const hasRs256 = pubKeyCredParams.some((p) => p.alg === -257);
      if (hasEs256) {
        selectedAlg = -7;
      } else if (hasRs256) {
        selectedAlg = -257;
      } else {
        selectedAlg = -7; // Default to ES256
      }
    }

    let privateJwk, publicJwk, spkiBytes;
    if (typeof crypto !== 'undefined' && crypto.subtle && crypto.subtle.generateKey) {
      let keyPair;
      if (selectedAlg === -7) {
        keyPair = await crypto.subtle.generateKey(
          { name: 'ECDSA', namedCurve: 'P-256' },
          true,
          ['sign', 'verify']
        );
      } else {
        keyPair = await crypto.subtle.generateKey(
          {
            name: 'RSASSA-PKCS1-v1_5',
            modulusLength: 2048,
            publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
            hash: 'SHA-256'
          },
          true,
          ['sign', 'verify']
        );
      }
      privateJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);
      publicJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
      const spkiBuffer = await crypto.subtle.exportKey('spki', keyPair.publicKey);
      spkiBytes = new Uint8Array(spkiBuffer);
    } else if (root.PureCrypto) {
      selectedAlg = -7;
      const pureKp = root.PureCrypto.generateP256KeyPairPure(bytesToBase64Url);
      privateJwk = pureKp.privateJwk;
      publicJwk = pureKp.publicJwk;
      spkiBytes = pureKp.spkiBytes;
    } else {
      throw new Error('WebCrypto and PureCrypto unavailable');
    }

    const credentialIdBytes = randomBytes(32);
    const credentialIdB64Url = bytesToBase64Url(credentialIdBytes);

    // Build clientDataJSON
    const clientDataObj = {
      type: 'webauthn.create',
      challenge: challengeB64Url,
      origin,
      crossOrigin: Boolean(crossOrigin)
    };
    const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientDataObj));

    // Build authenticatorData
    const rpIdHash = await sha256(validatedRpId);
    const flags = new Uint8Array([FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT]);
    const signCount = uint32BE(0);
    const credIdLen = uint16BE(credentialIdBytes.length);
    const cosePublicKey = jwkToCosePublicKey(publicJwk, selectedAlg);

    const authData = concatUint8Arrays([
      rpIdHash,
      flags,
      signCount,
      VAULT_AAGUID,
      credIdLen,
      credentialIdBytes,
      cosePublicKey
    ]);

    // Encode attestationObject: { fmt: "none", attStmt: {}, authData }
    const attestationMap = new Map();
    attestationMap.set('fmt', 'none');
    attestationMap.set('attStmt', new Map());
    attestationMap.set('authData', authData);
    const attestationObjectBytes = CBOR.encode(attestationMap);

    const credentialRecord = {
      id: credentialIdB64Url,
      rpId: validatedRpId,
      rpName: rpName || validatedRpId,
      userId: user.idB64Url,
      userName: user.name || 'user',
      userDisplayName: user.displayName || user.name || 'User',
      alg: selectedAlg,
      publicJwk,
      spkiB64Url: bytesToBase64Url(spkiBytes),
      signCount: 0,
      createdAt: Date.now(),
      lastUsedAt: Date.now(),
      source: 'local',
      // Secret material (will be encrypted with Universal Passcode before saving to storage)
      secret: {
        privateJwk,
        userId: user.idB64Url
      }
    };

    const webauthnResponse = {
      id: credentialIdB64Url,
      rawId: credentialIdB64Url,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSON: bytesToBase64Url(clientDataBytes),
        attestationObject: bytesToBase64Url(attestationObjectBytes),
        authenticatorData: bytesToBase64Url(authData),
        publicKey: bytesToBase64Url(spkiBytes),
        publicKeyAlgorithm: selectedAlg,
        transports: ['internal', 'hybrid']
      },
      clientExtensionResults: {
        credProps: { rk: true }
      }
    };

    return { credentialRecord, webauthnResponse };
  }

  /**
   * Signs a WebAuthn assertion (navigator.credentials.get) using a decrypted credential.
   */
  async function signPasskeyAssertion(params) {
    const {
      credentialRecord,
      decryptedSecret,
      origin,
      rpId,
      challengeB64Url,
      crossOrigin = false
    } = params;

    const validatedRpId = resolveAndValidateRpId(rpId || credentialRecord.rpId, origin);
    if (validatedRpId !== credentialRecord.rpId) {
      throw new Error(`RP ID mismatch: expected ${credentialRecord.rpId}, got ${validatedRpId}`);
    }

    const privateJwk = decryptedSecret.privateJwk;
    const alg = credentialRecord.alg || -7;
    const nextSignCount = (credentialRecord.signCount || 0) + 1;

    // Build clientDataJSON
    const clientDataObj = {
      type: 'webauthn.get',
      challenge: challengeB64Url,
      origin,
      crossOrigin: Boolean(crossOrigin)
    };
    const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientDataObj));
    const clientDataHash = await sha256(clientDataBytes);

    // Build authenticatorData (37 bytes: 32-byte rpIdHash + 1-byte flags + 4-byte signCount)
    const rpIdHash = await sha256(validatedRpId);
    const flags = new Uint8Array([FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS]);
    const signCountBytes = uint32BE(nextSignCount);
    const authData = concatUint8Arrays([rpIdHash, flags, signCountBytes]);

    // Data to sign: authData || SHA-256(clientDataJSON)
    const signedData = concatUint8Arrays([authData, clientDataHash]);

    let signatureBytes;
    if (alg === -7) {
      if (typeof crypto !== 'undefined' && crypto.subtle && crypto.subtle.importKey) {
        const cryptoKey = await crypto.subtle.importKey(
          'jwk',
          privateJwk,
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['sign']
        );
        const rawSig = await crypto.subtle.sign(
          { name: 'ECDSA', hash: 'SHA-256' },
          cryptoKey,
          signedData
        );
        signatureBytes = p1363ToDer(new Uint8Array(rawSig));
      } else if (root.PureCrypto) {
        const dBytes = base64UrlToBytes(privateJwk.d);
        let dScalar = 0n;
        for (let i = 0; i < dBytes.length; i++) dScalar = (dScalar << 8n) | BigInt(dBytes[i]);
        const rawSig = root.PureCrypto.ecdsaSignP256Pure(dScalar, signedData);
        signatureBytes = p1363ToDer(rawSig);
      } else {
        throw new Error('WebCrypto and PureCrypto unavailable');
      }
    } else if (alg === -257) {
      const cryptoKey = await crypto.subtle.importKey(
        'jwk',
        privateJwk,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['sign']
      );
      const rawSig = await crypto.subtle.sign(
        { name: 'RSASSA-PKCS1-v1_5' },
        cryptoKey,
        signedData
      );
      signatureBytes = new Uint8Array(rawSig);
    } else {
      throw new Error('Unsupported credential algorithm: ' + alg);
    }

    const webauthnResponse = {
      id: credentialRecord.id,
      rawId: credentialRecord.id,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSON: bytesToBase64Url(clientDataBytes),
        authenticatorData: bytesToBase64Url(authData),
        signature: bytesToBase64Url(signatureBytes),
        userHandle: decryptedSecret.userId || credentialRecord.userId || null
      },
      clientExtensionResults: {}
    };

    return {
      webauthnResponse,
      nextSignCount
    };
  }

  /**
   * Verifies a WebAuthn assertion signature against a stored public JWK.
   * Useful for self-testing and verifying synced mobile assertions.
   */
  async function verifyAssertionSignature({
    publicJwk,
    alg = -7,
    authenticatorDataB64Url,
    clientDataJSONB64Url,
    signatureB64Url
  }) {
    const authData = base64UrlToBytes(authenticatorDataB64Url);
    const clientDataBytes = base64UrlToBytes(clientDataJSONB64Url);
    const clientDataHash = await sha256(clientDataBytes);
    const signedData = concatUint8Arrays([authData, clientDataHash]);
    const sigBytes = base64UrlToBytes(signatureB64Url);

    if (alg === -7) {
      const pubKey = await crypto.subtle.importKey(
        'jwk',
        publicJwk,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
      const p1363Sig = derToP1363(sigBytes);
      return crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        pubKey,
        p1363Sig,
        signedData
      );
    } else {
      const pubKey = await crypto.subtle.importKey(
        'jwk',
        publicJwk,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify']
      );
      return crypto.subtle.verify(
        { name: 'RSASSA-PKCS1-v1_5' },
        pubKey,
        sigBytes,
        signedData
      );
    }
  }

  /**
   * Generates a CTAP 2.2 Hybrid Transport `FIDO:/...` QR URI
   * per FIDO2 v2.2 section "Hybrid Transport QR Code Format".
   */
  async function generateFidoHybridQrUri(operation = 'ga') {
    const keyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const pubJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
    const xBytes = base64UrlToBytes(pubJwk.x);
    const yBytes = base64UrlToBytes(pubJwk.y);
    // Compressed SEC1 P-256 public key (33 bytes: 0x02/0x03 || X)
    const compressedPubKey = new Uint8Array(33);
    compressedPubKey[0] = (yBytes[yBytes.length - 1] & 1) === 0 ? 0x02 : 0x03;
    compressedPubKey.set(xBytes, 1);

    const qrSecret = randomBytes(16);
    const unixSeconds = Math.floor(Date.now() / 1000);

    const qrMap = new Map();
    qrMap.set(0, compressedPubKey);
    qrMap.set(1, qrSecret);
    qrMap.set(2, 2); // assigned tunnel domains count
    qrMap.set(3, unixSeconds);
    qrMap.set(4, true);
    qrMap.set(5, operation === 'create' ? 'mc' : 'ga');

    const cborBytes = CBOR.encode(qrMap);

    // Encode CBOR bytes into FIDO:/ base10 chunked digits
    const partialDigits = [0, 3, 5, 8, 10, 13, 15, 17];
    let digits = '';
    for (let i = 0; i < cborBytes.length; i += 7) {
      const chunk = cborBytes.slice(i, i + 7);
      let val = 0n;
      for (let j = 0; j < chunk.length; j++) {
        val |= BigInt(chunk[j]) << BigInt(8 * j);
      }
      const width = partialDigits[chunk.length];
      digits += val.toString(10).padStart(width, '0');
    }

    return 'FIDO:/' + digits;
  }

  root.Fido2Engine = {
    VAULT_AAGUID,
    FLAG_UP,
    FLAG_UV,
    FLAG_BE,
    FLAG_BS,
    FLAG_AT,
    resolveAndValidateRpId,
    p1363ToDer,
    derToP1363,
    jwkToCosePublicKey,
    generatePasskeyCredential,
    signPasskeyAssertion,
    verifyAssertionSignature,
    generateFidoHybridQrUri
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
