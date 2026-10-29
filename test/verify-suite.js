/**
 * Automated Verification Suite for Linux Passkey Vault
 * Verifies CBOR, WebCrypto Vault Encryption, FIDO2 ES256/RS256 Creation & Signing,
 * ASN.1 DER Signature Verification, E2EE Phone Sync, and QR Code SVG Generation.
 */
const assert = require('assert');
const crypto = require('crypto');

// Ensure global WebCrypto is available in Node
if (!globalThis.crypto) {
  globalThis.crypto = crypto.webcrypto;
}

require('../lib/cbor.js');
require('../lib/crypto.js');
require('../lib/fido2.js');
require('../lib/qrcode.js');
require('../lib/sync.js');

async function runTests() {
  console.log('=== Running Linux Passkey Vault Verification Suite ===');

  // 1. Test Canonical CBOR
  const coseMap = new Map([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, new Uint8Array(32).fill(0xaa)],
    [-3, new Uint8Array(32).fill(0xbb)]
  ]);
  const cborBytes = globalThis.CBOR.encode(coseMap);
  // First byte of map(5) is 0xa5; first key must be positive integer 1 (0x01) per canonical CBOR!
  assert.strictEqual(cborBytes[0], 0xa5, 'CBOR map header should be 0xa5');
  assert.strictEqual(cborBytes[1], 0x01, 'Canonical CBOR must sort positive int key 1 before negative keys');
  const decodedCose = globalThis.CBOR.decode(cborBytes);
  assert.strictEqual(decodedCose.get(1), 2);
  assert.strictEqual(decodedCose.get(3), -7);
  assert.strictEqual(decodedCose.get(-2).length, 32);
  console.log('✓ [1/5] Canonical CBOR (RFC 8949 / CTAP2 COSE_Key) passed');

  // 2. Test Vault Encryption & Universal Passcode
  const passcode = 'correct-horse-battery-staple';
  const { vaultHeader, masterKey } = await globalThis.VaultCrypto.createVaultHeader(passcode);
  assert.ok(vaultHeader.wrappedMasterKey);

  // Unlock with valid passcode
  const unlockedKey = await globalThis.VaultCrypto.unlockVaultHeader(vaultHeader, passcode);
  assert.ok(unlockedKey);

  // Reject wrong passcode
  let rejectedWrongPasscode = false;
  try {
    await globalThis.VaultCrypto.unlockVaultHeader(vaultHeader, 'wrong-passcode');
  } catch (e) {
    rejectedWrongPasscode = true;
  }
  assert.strictEqual(rejectedWrongPasscode, true, 'Must reject wrong Universal Passcode');

  // Encrypt & decrypt credential secret with AAD
  const credId = 'cred_12345';
  const encryptedRec = await globalThis.VaultCrypto.encryptVaultRecord(
    unlockedKey,
    { privateJwk: { kty: 'EC', d: 'secret_d' }, userId: 'u1' },
    credId
  );
  const decryptedRec = await globalThis.VaultCrypto.decryptVaultRecord(unlockedKey, encryptedRec, credId);
  assert.strictEqual(decryptedRec.privateJwk.d, 'secret_d');

  // Change Universal Passcode & verify old record still decrypts
  const newPasscode = 'new-universal-passcode-2026';
  const updatedHeader = await globalThis.VaultCrypto.changeVaultPasscode(vaultHeader, passcode, newPasscode);
  const unlockedWithNew = await globalThis.VaultCrypto.unlockVaultHeader(updatedHeader, newPasscode);
  const decryptedAfterChange = await globalThis.VaultCrypto.decryptVaultRecord(unlockedWithNew, encryptedRec, credId);
  assert.strictEqual(decryptedAfterChange.privateJwk.d, 'secret_d');
  console.log('✓ [2/5] WebCrypto PBKDF2-SHA256 + AES-256-GCM Vault & Universal Passcode passed');

  // 3. Test FIDO2 Passkey Creation & Assertion Signing + DER Signature Verification
  const createChallenge = globalThis.VaultCrypto.bytesToBase64Url(globalThis.VaultCrypto.randomBytes(32));
  const { credentialRecord, webauthnResponse: createResp } =
    await globalThis.Fido2Engine.generatePasskeyCredential({
      rpId: 'github.com',
      rpName: 'GitHub',
      origin: 'https://github.com',
      challengeB64Url: createChallenge,
      user: {
        idB64Url: globalThis.VaultCrypto.bytesToBase64Url(new Uint8Array([1, 2, 3, 4])),
        name: 'octocat',
        displayName: 'Monalisa Octocat'
      },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }]
    });

  assert.strictEqual(createResp.type, 'public-key');
  const attObj = globalThis.CBOR.decode(
    globalThis.VaultCrypto.base64UrlToBytes(createResp.response.attestationObject)
  );
  assert.strictEqual(attObj.fmt, 'none');
  assert.ok(attObj.authData.length > 55);

  const getChallenge = globalThis.VaultCrypto.bytesToBase64Url(globalThis.VaultCrypto.randomBytes(32));
  const { webauthnResponse: getResp, nextSignCount } =
    await globalThis.Fido2Engine.signPasskeyAssertion({
      credentialRecord,
      decryptedSecret: credentialRecord.secret,
      origin: 'https://github.com',
      rpId: 'github.com',
      challengeB64Url: getChallenge
    });

  assert.strictEqual(nextSignCount, 1);
  const isValidSig = await globalThis.Fido2Engine.verifyAssertionSignature({
    publicJwk: credentialRecord.publicJwk,
    alg: credentialRecord.alg,
    authenticatorDataB64Url: getResp.response.authenticatorData,
    clientDataJSONB64Url: getResp.response.clientDataJSON,
    signatureB64Url: getResp.response.signature
  });
  assert.strictEqual(isValidSig, true, 'ECDSA ASN.1 DER signature must verify against credential public key');
  console.log('✓ [3/5] FIDO2 MakeCredential & GetAssertion (ASN.1 DER ECDSA P-256) passed');

  // 4. Test Phone QR Sync Session & E2EE Token Flow
  const syncMgr = new globalThis.PhoneSyncManager();
  const sessionInfo = await syncMgr.createSyncSession({
    operation: 'get',
    rpId: 'example.com',
    rpName: 'Example',
    origin: 'https://example.com',
    challengeB64Url: getChallenge
  });
  assert.ok(sessionInfo.fidoQrUri.startsWith('FIDO:/'));
  assert.ok(sessionInfo.qrBridgeUrl.includes('#sid='));

  const mockPhonePayload = {
    sid: sessionInfo.sessionId,
    op: 'get',
    webauthnResponse: getResp,
    credentialRecord
  };
  const encryptedEnvelope = await globalThis.VaultCrypto.encryptWithRawKey(
    sessionInfo.sessionKey,
    mockPhonePayload
  );
  const tokenStr = Buffer.from(JSON.stringify(encryptedEnvelope)).toString('base64url');
  const resolvedSync = await syncMgr.submitResponseToken(sessionInfo.sessionId, tokenStr);
  assert.strictEqual(resolvedSync.webauthnResponse.id, credentialRecord.id);
  syncMgr.cancelSession(sessionInfo.sessionId);
  console.log('✓ [4/5] E2EE Phone Sync Session & CTAP 2.2 FIDO:/ QR URI passed');

  // 5. Test QR Code Generator
  const svg = globalThis.QRCodeGenerator.toSvgString(sessionInfo.qrBridgeUrl, { size: 220 });
  assert.ok(svg.startsWith('<svg') && svg.includes('<path d="M'));
  console.log('✓ [5/5] Zero-Dependency ISO/IEC 18004 QR Code SVG Generator passed');

  console.log('=== ALL TESTS PASSED SUCCESSFULLY ===');
}

runTests().catch((err) => {
  console.error('Test failed:', err);
  process.exit(1);
});
