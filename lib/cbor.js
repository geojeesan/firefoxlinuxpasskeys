/**
 * Canonical CBOR (RFC 8949 / CTAP2) Encoder & Decoder for WebAuthn / FIDO2
 * Supports COSE_Key (integer keys) and attestationObject (string keys).
 */
(function (root) {
  'use strict';

  function concatBytes(arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
  }

  function encodeTypeAndLength(majorType, length) {
    const mt = majorType << 5;
    if (length < 24) {
      return new Uint8Array([mt | length]);
    } else if (length < 0x100) {
      return new Uint8Array([mt | 24, length]);
    } else if (length < 0x10000) {
      return new Uint8Array([mt | 25, (length >> 8) & 0xff, length & 0xff]);
    } else if (length < 0x100000000) {
      return new Uint8Array([
        mt | 26,
        (length >>> 24) & 0xff,
        (length >>> 16) & 0xff,
        (length >>> 8) & 0xff,
        length & 0xff
      ]);
    } else {
      const hi = Math.floor(length / 0x100000000);
      const lo = length >>> 0;
      return new Uint8Array([
        mt | 27,
        (hi >>> 24) & 0xff,
        (hi >>> 16) & 0xff,
        (hi >>> 8) & 0xff,
        hi & 0xff,
        (lo >>> 24) & 0xff,
        (lo >>> 16) & 0xff,
        (lo >>> 8) & 0xff,
        lo & 0xff
      ]);
    }
  }

  function compareCanonicalBytes(a, b) {
    if (a.length !== b.length) return a.length - b.length;
    for (let i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) return a[i] - b[i];
    }
    return 0;
  }

  function encodeItem(value) {
    if (value === null) {
      return new Uint8Array([0xf6]);
    }
    if (value === undefined) {
      return new Uint8Array([0xf7]);
    }
    if (typeof value === 'boolean') {
      return new Uint8Array([value ? 0xf5 : 0xf4]);
    }
    if (typeof value === 'number') {
      if (!Number.isInteger(value)) {
        throw new Error('CBOR floating point numbers not supported in CTAP2 canonical mode');
      }
      if (value >= 0) {
        return encodeTypeAndLength(0, value);
      } else {
        return encodeTypeAndLength(1, -1 - value);
      }
    }
    if (typeof value === 'string') {
      const utf8 = new TextEncoder().encode(value);
      return concatBytes([encodeTypeAndLength(3, utf8.length), utf8]);
    }
    if (value instanceof Uint8Array) {
      return concatBytes([encodeTypeAndLength(2, value.length), value]);
    }
    if ( value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
      const bytes = value instanceof ArrayBuffer
        ? new Uint8Array(value)
        : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      return concatBytes([encodeTypeAndLength(2, bytes.length), bytes]);
    }
    if (Array.isArray(value)) {
      const parts = [encodeTypeAndLength(4, value.length)];
      for (const item of value) {
        parts.push(encodeItem(item));
      }
      return concatBytes(parts);
    }
    if (value instanceof Map || (typeof value === 'object' && value !== null)) {
      const entries = value instanceof Map
        ? Array.from(value.entries())
        : Object.entries(value);
      const encodedPairs = entries.map(([k, v]) => {
        // If object keys look like integers and came from a plain object only when explicitly numeric
        const keyBytes = encodeItem(k);
        const valBytes = encodeItem(v);
        return { keyBytes, valBytes };
      });
      // CTAP2 / RFC 8949 canonical CBOR sorting
      encodedPairs.sort((a, b) => compareCanonicalBytes(a.keyBytes, b.keyBytes));
      const parts = [encodeTypeAndLength(5, encodedPairs.length)];
      for (const pair of encodedPairs) {
        parts.push(pair.keyBytes, pair.valBytes);
      }
      return concatBytes(parts);
    }
    throw new Error('Unsupported CBOR type: ' + typeof value);
  }

  function decodeItem(bytes, offset) {
    if (offset >= bytes.length) {
      throw new Error('Unexpected end of CBOR input');
    }
    const initial = bytes[offset++];
    const majorType = initial >> 5;
    const addInfo = initial & 0x1f;

    function readLength() {
      if (addInfo < 24) return addInfo;
      if (addInfo === 24) return bytes[offset++];
      if (addInfo === 25) {
        const val = (bytes[offset] << 8) | bytes[offset + 1];
        offset += 2;
        return val;
      }
      if (addInfo === 26) {
        const val =
          ((bytes[offset] << 24) >>> 0) +
          ((bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3]);
        offset += 4;
        return val;
      }
      if (addInfo === 27) {
        const hi =
          ((bytes[offset] << 24) >>> 0) +
          ((bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3]);
        const lo =
          ((bytes[offset + 4] << 24) >>> 0) +
          ((bytes[offset + 5] << 16) | (bytes[offset + 6] << 8) | bytes[offset + 7]);
        offset += 8;
        return hi * 0x100000000 + lo;
      }
      throw new Error('Unsupported CBOR additional info: ' + addInfo);
    }

    switch (majorType) {
      case 0: {
        const val = readLength();
        return { value: val, offset };
      }
      case 1: {
        const val = readLength();
        return { value: -1 - val, offset };
      }
      case 2: {
        const len = readLength();
        const slice = bytes.slice(offset, offset + len);
        offset += len;
        return { value: slice, offset };
      }
      case 3: {
        const len = readLength();
        const slice = bytes.slice(offset, offset + len);
        offset += len;
        return { value: new TextDecoder().decode(slice), offset };
      }
      case 4: {
        const len = readLength();
        const arr = [];
        for (let i = 0; i < len; i++) {
          const res = decodeItem(bytes, offset);
          arr.push(res.value);
          offset = res.offset;
        }
        return { value: arr, offset };
      }
      case 5: {
        const len = readLength();
        const map = new Map();
        let allStringKeys = true;
        for (let i = 0; i < len; i++) {
          const kRes = decodeItem(bytes, offset);
          offset = kRes.offset;
          const vRes = decodeItem(bytes, offset);
          offset = vRes.offset;
          if (typeof kRes.value !== 'string') {
            allStringKeys = false;
          }
          map.set(kRes.value, vRes.value);
        }
        if (allStringKeys) {
          const obj = {};
          for (const [k, v] of map.entries()) obj[k] = v;
          return { value: obj, offset };
        }
        return { value: map, offset };
      }
      case 7: {
        if (addInfo === 20) return { value: false, offset };
        if (addInfo === 21) return { value: true, offset };
        if (addInfo === 22) return { value: null, offset };
        if (addInfo === 23) return { value: undefined, offset };
        throw new Error('Unsupported CBOR simple value: ' + addInfo);
      }
      default:
        throw new Error('Unsupported CBOR major type: ' + majorType);
    }
  }

  const CBOR = {
    encode(value) {
      return encodeItem(value);
    },
    decode(input) {
      const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
      return decodeItem(bytes, 0).value;
    },
    decodeFirst(input) {
      const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
      return decodeItem(bytes, 0);
    }
  };

  root.CBOR = CBOR;
})(typeof globalThis !== 'undefined' ? globalThis : this);
