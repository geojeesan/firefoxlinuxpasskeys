/**
 * Page-World WebAuthn Interceptor Bridge (Fallback when wrappedJSObject is unavailable)
 * Hooks navigator.credentials.create & navigator.credentials.get in the page's realm.
 */
(function () {
  'use strict';

  if (window.__linuxPasskeyVaultHooked) return;
  window.__linuxPasskeyVaultHooked = true;

  const nativeCredentials = navigator.credentials;
  const nativeCreate = nativeCredentials && nativeCredentials.create
    ? nativeCredentials.create.bind(nativeCredentials)
    : null;
  const nativeGet = nativeCredentials && nativeCredentials.get
    ? nativeCredentials.get.bind(nativeCredentials)
    : null;

  function bytesToBase64Url(bytes) {
    let arr;
    if (bytes instanceof Uint8Array) {
      arr = bytes;
    } else if (ArrayBuffer.isView(bytes)) {
      arr = new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    } else if (bytes instanceof ArrayBuffer) {
      arr = new Uint8Array(bytes);
    } else {
      return '';
    }
    let binary = '';
    for (let i = 0; i < arr.length; i++) {
      binary += String.fromCharCode(arr[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function base64UrlToArrayBuffer(b64url) {
    if (!b64url) return new ArrayBuffer(0);
    let b64 = String(b64url).replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4 !== 0) b64 += '=';
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out.buffer;
  }

  function buildPublicKeyCredential(serialized, isCreate) {
    const rawIdBuf = base64UrlToArrayBuffer(serialized.rawId);
    const clientDataBuf = base64UrlToArrayBuffer(serialized.response.clientDataJSON);

    let responseObj;
    if (isCreate) {
      const attestationBuf = base64UrlToArrayBuffer(serialized.response.attestationObject);
      const authDataBuf = base64UrlToArrayBuffer(serialized.response.authenticatorData);
      const pubKeyBuf = base64UrlToArrayBuffer(serialized.response.publicKey);
      const transports = serialized.response.transports || ['internal', 'hybrid'];
      const alg = serialized.response.publicKeyAlgorithm || -7;

      responseObj = {
        clientDataJSON: clientDataBuf,
        attestationObject: attestationBuf,
        getAuthenticatorData() {
          return authDataBuf;
        },
        getPublicKey() {
          return pubKeyBuf;
        },
        getPublicKeyAlgorithm() {
          return alg;
        },
        getTransports() {
          return transports.slice();
        }
      };
      if (typeof AuthenticatorAttestationResponse !== 'undefined') {
        Object.setPrototypeOf(responseObj, AuthenticatorAttestationResponse.prototype);
      }
    } else {
      const authDataBuf = base64UrlToArrayBuffer(serialized.response.authenticatorData);
      const sigBuf = base64UrlToArrayBuffer(serialized.response.signature);
      const userHandleBuf = serialized.response.userHandle
        ? base64UrlToArrayBuffer(serialized.response.userHandle)
        : null;

      responseObj = {
        clientDataJSON: clientDataBuf,
        authenticatorData: authDataBuf,
        signature: sigBuf,
        userHandle: userHandleBuf
      };
      if (typeof AuthenticatorAssertionResponse !== 'undefined') {
        Object.setPrototypeOf(responseObj, AuthenticatorAssertionResponse.prototype);
      }
    }

    const credObj = {
      id: serialized.id,
      rawId: rawIdBuf,
      type: 'public-key',
      authenticatorAttachment: serialized.authenticatorAttachment || 'platform',
      response: responseObj,
      getClientExtensionResults() {
        return serialized.clientExtensionResults || {};
      },
      toJSON() {
        return serialized;
      }
    };

    if (typeof PublicKeyCredential !== 'undefined') {
      Object.setPrototypeOf(credObj, PublicKeyCredential.prototype);
    }
    return credObj;
  }

  let reqCounter = 0;
  const pendingRequests = new Map();

  window.addEventListener('message', (event) => {
    if (event.source !== window || !event.data || event.data.source !== 'LPV_CONTENT_SCRIPT') {
      return;
    }
    const { reqId, action, payload, error, passthrough } = event.data;
    const pending = pendingRequests.get(reqId);
    if (!pending) return;
    pendingRequests.delete(reqId);

    if (passthrough) {
      if (action === 'create' && nativeCreate) {
        nativeCreate(pending.originalOptions).then(pending.resolve, pending.reject);
      } else if (action === 'get' && nativeGet) {
        nativeGet(pending.originalOptions).then(pending.resolve, pending.reject);
      } else {
        pending.reject(new DOMException('WebAuthn passthrough unavailable', 'NotSupportedError'));
      }
      return;
    }

    if (error) {
      const errName = error.includes('SecurityError')
        ? 'SecurityError'
        : (error.includes('InvalidStateError') ? 'InvalidStateError' : 'NotAllowedError');
      pending.reject(new DOMException(error, errName));
      return;
    }

    try {
      const cred = buildPublicKeyCredential(payload, action === 'create');
      pending.resolve(cred);
    } catch (e) {
      pending.reject(new DOMException(e.message, 'UnknownError'));
    }
  });

  if (nativeCredentials) {
    navigator.credentials.create = function (options) {
      if (!options || !options.publicKey) {
        return nativeCreate ? nativeCreate(options) : Promise.reject(new DOMException('Not supported', 'NotSupportedError'));
      }
      const pk = options.publicKey;
      const reqId = 'lpv_req_' + (++reqCounter) + '_' + Date.now();

      const serializedCreate = {
        rpId: pk.rp && pk.rp.id ? pk.rp.id : window.location.hostname,
        rpName: pk.rp && pk.rp.name ? pk.rp.name : window.location.hostname,
        origin: window.location.origin,
        challengeB64Url: bytesToBase64Url(pk.challenge),
        user: {
          idB64Url: pk.user ? bytesToBase64Url(pk.user.id) : '',
          name: pk.user && pk.user.name ? pk.user.name : 'user',
          displayName: pk.user && pk.user.displayName ? pk.user.displayName : (pk.user && pk.user.name ? pk.user.name : 'User')
        },
        pubKeyCredParams: Array.isArray(pk.pubKeyCredParams)
          ? pk.pubKeyCredParams.map((p) => ({ type: p.type, alg: p.alg }))
          : [{ type: 'public-key', alg: -7 }],
        excludeCredentials: Array.isArray(pk.excludeCredentials)
          ? pk.excludeCredentials.map((c) => ({ id: bytesToBase64Url(c.id), type: c.type }))
          : [],
        crossOrigin: window.top !== window.self
      };

      return new Promise((resolve, reject) => {
        pendingRequests.set(reqId, { resolve, reject, originalOptions: options });
        window.postMessage(
          {
            source: 'LPV_PAGE_BRIDGE',
            reqId,
            action: 'create',
            options: serializedCreate
          },
          '*'
        );
      });
    };

    navigator.credentials.get = function (options) {
      if (!options || !options.publicKey) {
        return nativeGet ? nativeGet(options) : Promise.reject(new DOMException('Not supported', 'NotSupportedError'));
      }
      const pk = options.publicKey;
      const reqId = 'lpv_req_' + (++reqCounter) + '_' + Date.now();

      const serializedGet = {
        rpId: pk.rpId || window.location.hostname,
        origin: window.location.origin,
        challengeB64Url: bytesToBase64Url(pk.challenge),
        allowCredentials: Array.isArray(pk.allowCredentials)
          ? pk.allowCredentials.map((c) => ({ id: bytesToBase64Url(c.id), type: c.type }))
          : [],
        userVerification: pk.userVerification || 'preferred',
        mediation: options.mediation || 'optional',
        crossOrigin: window.top !== window.self
      };

      return new Promise((resolve, reject) => {
        pendingRequests.set(reqId, { resolve, reject, originalOptions: options });
        window.postMessage(
          {
            source: 'LPV_PAGE_BRIDGE',
            reqId,
            action: 'get',
            options: serializedGet
          },
          '*'
        );
      });
    };
  }

  if (typeof PublicKeyCredential !== 'undefined') {
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = function () {
      return Promise.resolve(true);
    };
    PublicKeyCredential.isConditionalMediationAvailable = function () {
      return Promise.resolve(true);
    };
  }
})();
