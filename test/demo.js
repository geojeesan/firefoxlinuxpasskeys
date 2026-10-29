/**
 * Interactive WebAuthn Relying Party Verification Script
 */
(function () {
  'use strict';

  const { bytesToBase64Url, randomBytes, sha256 } = globalThis.VaultCrypto;
  const { derToP1363 } = globalThis.Fido2Engine;
  const CBOR = globalThis.CBOR;

  const logEl = document.getElementById('output-log');
  let lastRegisteredPublicKeySpki = null;
  let lastRegisteredCredId = null;

  function log(msg) {
    logEl.textContent = msg;
  }

  document.getElementById('btn-test-create').addEventListener('click', async () => {
    try {
      const username = document.getElementById('reg-username').value.trim() || 'linux-user@example.com';
      const challenge = randomBytes(32);
      const userId = new TextEncoder().encode(username);

      log('Calling navigator.credentials.create({ publicKey })...');

      const cred = await navigator.credentials.create({
        publicKey: {
          challenge,
          rp: {
            id: window.location.hostname || 'localhost',
            name: 'Linux Passkey Demo RP'
          },
          user: {
            id: userId,
            name: username,
            displayName: username
          },
          pubKeyCredParams: [
            { type: 'public-key', alg: -7 },
            { type: 'public-key', alg: -257 }
          ],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            residentKey: 'required',
            userVerification: 'required'
          }
        }
      });

      const clientDataJSON = JSON.parse(new TextDecoder().decode(cred.response.clientDataJSON));
      const decodedAttestation = CBOR.decode(new Uint8Array(cred.response.attestationObject));
      lastRegisteredPublicKeySpki = cred.response.getPublicKey();
      lastRegisteredCredId = cred.id;

      log(
        [
          '✓ WebAuthn Passkey Registration Succeeded!',
          '--------------------------------------------',
          `Credential ID: ${cred.id}`,
          `instanceof PublicKeyCredential: ${cred instanceof PublicKeyCredential}`,
          `ClientData Type: ${clientDataJSON.type}`,
          `ClientData Origin: ${clientDataJSON.origin}`,
          `Attestation Format (fmt): ${decodedAttestation.fmt}`,
          `AuthenticatorData Length: ${decodedAttestation.authData.length} bytes`,
          `Public Key Algorithm: ${cred.response.getPublicKeyAlgorithm()} (ES256 = -7)`,
          `Transports: ${JSON.stringify(cred.response.getTransports())}`,
          '',
          'Passkey is now encrypted with AES-256-GCM in your local Firefox Vault!'
        ].join('\n')
      );
    } catch (err) {
      log('✗ Registration Cancelled / Error:\n' + (err.message || String(err)));
    }
  });

  document.getElementById('btn-test-get').addEventListener('click', async () => {
    try {
      const challenge = randomBytes(32);
      log('Calling navigator.credentials.get({ publicKey })...');

      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge,
          rpId: window.location.hostname || 'localhost',
          userVerification: 'required'
        }
      });

      const clientDataBytes = new Uint8Array(assertion.response.clientDataJSON);
      const clientDataJSON = JSON.parse(new TextDecoder().decode(clientDataBytes));
      const authDataBytes = new Uint8Array(assertion.response.authenticatorData);
      const sigDerBytes = new Uint8Array(assertion.response.signature);

      const flags = authDataBytes[32];
      const signCount =
        ((authDataBytes[33] << 24) >>> 0) +
        ((authDataBytes[34] << 16) | (authDataBytes[35] << 8) | authDataBytes[36]);

      let sigVerifiedText = 'Public key from this session not cached (register above to run SPKI check, or check vault)';
      if (lastRegisteredPublicKeySpki && lastRegisteredCredId === assertion.id) {
        const cryptoPubKey = await crypto.subtle.importKey(
          'spki',
          lastRegisteredPublicKeySpki,
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['verify']
        );
        const clientHash = await sha256(clientDataBytes);
        const signedPayload = new Uint8Array(authDataBytes.length + clientHash.length);
        signedPayload.set(authDataBytes, 0);
        signedPayload.set(clientHash, authDataBytes.length);

        const p1363Sig = derToP1363(sigDerBytes);
        const isValid = await crypto.subtle.verify(
          { name: 'ECDSA', hash: 'SHA-256' },
          cryptoPubKey,
          p1363Sig,
          signedPayload
        );
        sigVerifiedText = isValid
          ? '✓ VALID (Verified ASN.1 DER ECDSA P-256 signature via WebCrypto!)'
          : '✗ INVALID SIGNATURE';
      }

      log(
        [
          '✓ WebAuthn Passkey Assertion Signed!',
          '--------------------------------------------',
          `Credential ID: ${assertion.id}`,
          `ClientData Type: ${clientDataJSON.type}`,
          `ClientData Challenge Match: ${clientDataJSON.challenge === bytesToBase64Url(challenge)}`,
          `Authenticator Flags: 0x${flags.toString(16)} (UP=${Boolean(flags & 1)}, UV=${Boolean(flags & 4)})`,
          `Signature Counter: ${signCount}`,
          `ASN.1 DER Signature Length: ${sigDerBytes.length} bytes`,
          `Cryptographic Signature Verification: ${sigVerifiedText}`
        ].join('\n')
      );
    } catch (err) {
      log('✗ Sign-In Cancelled / Error:\n' + (err.message || String(err)));
    }
  });

  document.getElementById('btn-test-qr').addEventListener('click', async () => {
    try {
      const challenge = randomBytes(32);
      const nonExistentCredId = randomBytes(32);
      log('Requesting a passkey not present locally -> Triggering Phone QR Code Sync...');

      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge,
          rpId: window.location.hostname || 'localhost',
          allowCredentials: [
            { type: 'public-key', id: nonExistentCredId }
          ],
          userVerification: 'required'
        }
      });

      const clientDataBytes = new Uint8Array(assertion.response.clientDataJSON);
      const clientDataJSON = JSON.parse(new TextDecoder().decode(clientDataBytes));

      log(
        [
          '✓ Phone QR Code Sync & Assertion Completed!',
          '--------------------------------------------',
          `Synced Credential ID: ${assertion.id}`,
          `ClientData Type: ${clientDataJSON.type}`,
          `Origin: ${clientDataJSON.origin}`,
          `Signature Bytes: ${assertion.response.signature.byteLength} bytes`,
          '',
          'If you entered your Universal Passcode when prompted, this phone passkey is now saved & encrypted in your local Firefox Vault!'
        ].join('\n')
      );
    } catch (err) {
      log('✗ QR Sync Cancelled / Error:\n' + (err.message || String(err)));
    }
  });
})();
