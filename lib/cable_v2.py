#!/usr/bin/env python3
"""
FIDO2 CTAP 2.2 Hybrid Transport (caBLE v2) Desktop Initiator & BlueZ BLE Scanner.

Implements the exact Chromium / FIDO2 CTAP 2.2 caBLE v2 specification so that scanning
the "Tab 2: Standard FIDO:/ QR" code with the native iPhone Camera app or Android
scanner connects via Bluetooth LE + wss://cable.ua5v.com (or wss://cable.auth.com),
completes the Noise_KNpsk0_P256_AESGCM_SHA256 handshake, and executes CTAP2
authenticatorGetAssertion (0x02) / authenticatorMakeCredential (0x01) with native
iOS Face ID / Touch ID!
"""

import asyncio
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# FIDO2 / caBLE v2 Constants (from Chromium device/fido/cable/v2_constants.h)
FIDO_CABLE_UUID = "0000fff9-0000-1000-8000-00805f9b34fb"
GOOGLE_CABLE_UUID = "0000fde2-0000-1000-8000-00805f9b34fb"
APPLE_CABLE_UUID = "0000fdde-0000-1000-8000-00805f9b34fb"
CABLE_UUIDS = {FIDO_CABLE_UUID, GOOGLE_CABLE_UUID, APPLE_CABLE_UUID}

ASSIGNED_DOMAINS = ["cable.ua5v.com", "cable.auth.com"]
CABLE_WS_PROTOCOL = "fido.cable"

DERIVED_EID_KEY = 1
DERIVED_TUNNEL_ID = 2
DERIVED_PSK = 3
DERIVED_PAIRED_SECRET = 4
DERIVED_IDENTITY_KEY_SEED = 5

MSG_SHUTDOWN = 0
MSG_CTAP = 1
MSG_UPDATE = 2
MSG_JSON = 3

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    if not s:
        return b""
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


# ============================================================================
# Canonical CTAP2 CBOR Encoder & Decoder (RFC 8949)
# ============================================================================


def cbor_encode(val) -> bytes:
    if isinstance(val, bool):
        return b"\xf5" if val else b"\xf4"
    if val is None:
        return b"\xf6"
    if isinstance(val, int):
        if val >= 0:
            return _cbor_head(0, val)
        return _cbor_head(1, -1 - val)
    if isinstance(val, (bytes, bytearray)):
        return _cbor_head(2, len(val)) + bytes(val)
    if isinstance(val, str):
        utf8 = val.encode("utf-8")
        return _cbor_head(3, len(utf8)) + utf8
    if isinstance(val, (list, tuple)):
        out = [_cbor_head(4, len(val))]
        for item in val:
            out.append(cbor_encode(item))
        return b"".join(out)
    if isinstance(val, dict):
        # Canonical CTAP2 CBOR map key sorting: sort by encoded key bytes
        encoded_pairs = []
        for k, v in val.items():
            ek = cbor_encode(k)
            ev = cbor_encode(v)
            encoded_pairs.append((ek, ev))
        encoded_pairs.sort(key=lambda pair: (len(pair[0]), pair[0]))
        out = [_cbor_head(5, len(encoded_pairs))]
        for ek, ev in encoded_pairs:
            out.append(ek)
            out.append(ev)
        return b"".join(out)
    raise TypeError(f"Unsupported CBOR type: {type(val)}")


def _cbor_head(major: int, arg: int) -> bytes:
    prefix = major << 5
    if arg < 24:
        return bytes([prefix | arg])
    if arg <= 0xFF:
        return struct.pack(">BB", prefix | 24, arg)
    if arg <= 0xFFFF:
        return struct.pack(">BH", prefix | 25, arg)
    if arg <= 0xFFFFFFFF:
        return struct.pack(">BI", prefix | 26, arg)
    return struct.pack(">BQ", prefix | 27, arg)


def cbor_decode(data: bytes, offset: int = 0):
    if offset >= len(data):
        raise ValueError("CBOR decode past end of buffer")
    initial = data[offset]
    major = initial >> 5
    addl = initial & 0x1F
    offset += 1

    if addl < 24:
        arg = addl
    elif addl == 24:
        arg = data[offset]
        offset += 1
    elif addl == 25:
        arg = struct.unpack(">H", data[offset : offset + 2])[0]
        offset += 2
    elif addl == 26:
        arg = struct.unpack(">I", data[offset : offset + 4])[0]
        offset += 4
    elif addl == 27:
        arg = struct.unpack(">Q", data[offset : offset + 8])[0]
        offset += 8
    else:
        raise ValueError(f"Unsupported CBOR additional info: {addl}")

    if major == 0:
        return arg, offset
    if major == 1:
        return -1 - arg, offset
    if major == 2:
        end = offset + arg
        return data[offset:end], end
    if major == 3:
        end = offset + arg
        return data[offset:end].decode("utf-8", errors="replace"), end
    if major == 4:
        arr = []
        for _ in range(arg):
            item, offset = cbor_decode(data, offset)
            arr.append(item)
        return arr, offset
    if major == 5:
        mp = {}
        for _ in range(arg):
            k, offset = cbor_decode(data, offset)
            v, offset = cbor_decode(data, offset)
            mp[k] = v
        return mp, offset
    if major == 7:
        if addl == 20:
            return False, offset
        if addl == 21:
            return True, offset
        if addl == 22:
            return None, offset
    raise ValueError(f"Unsupported CBOR major={major} addl={addl}")


def decode_padded_cbor_map(data: bytes):
    """Decodes either unpadded CBOR map, 16-bit padded CBOR map, or 8-bit padded CBOR map."""
    try:
        val, off = cbor_decode(data, 0)
        if isinstance(val, dict):
            return val
    except Exception:
        pass
    # Try 16-bit padding length at end (little-endian uint16)
    if len(data) >= 2:
        pad_len = struct.unpack("<H", data[-2:])[0]
        if pad_len + 2 <= len(data):
            try:
                val, _ = cbor_decode(data[: len(data) - pad_len - 2], 0)
                if isinstance(val, dict):
                    return val
            except Exception:
                pass
    # Try 8-bit padding length at end
    if len(data) >= 1:
        pad_len = data[-1]
        if pad_len + 1 <= len(data):
            try:
                val, _ = cbor_decode(data[: len(data) - pad_len - 1], 0)
                if isinstance(val, dict):
                    return val
            except Exception:
                pass
    raise ValueError("Failed to decode caBLE post-handshake CBOR map")


# ============================================================================
# caBLE v2 Key Derivation, EID Decryption & QR Encoding
# ============================================================================


def cable_derive(secret: bytes, nonce: bytes, derived_type: int, out_len: int) -> bytes:
    """Matches Chromium device::cablev2::internal::Derive."""
    info = struct.pack("<I", derived_type)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=out_len,
        salt=nonce if nonce else None,
        info=info,
    )
    return hkdf.derive(secret)


def ec_key_from_seed(seed: bytes) -> ec.EllipticCurvePrivateKey:
    """
    Matches BoringSSL EC_KEY_derive_from_secret(NID_X9_62_prime256v1, seed, 32).
    """
    info = b"derive EC key P-256"
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=48,
        salt=None,
        info=info,
    ).derive(seed)
    scalar = int.from_bytes(derived, "big") % P256_ORDER
    if scalar == 0:
        scalar = 1
    return ec.derive_private_key(scalar, ec.SECP256R1())


def pubkey_uncompressed(priv_key: ec.EllipticCurvePrivateKey) -> bytes:
    return priv_key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def pubkey_compressed(priv_key: ec.EllipticCurvePrivateKey) -> bytes:
    return priv_key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)


def bytes_to_digits(data: bytes) -> str:
    """Matches Chromium device::cablev2::qr::BytesToDigits (7 bytes -> 17 digits)."""
    widths = [0, 3, 5, 8, 10, 13, 15, 17]
    out = []
    for i in range(0, len(data), 7):
        chunk = data[i : i + 7]
        val = int.from_bytes(chunk, "little")
        out.append(f"{val:0{widths[len(chunk)]}d}")
    return "".join(out)


def encode_fido_qr_uri(identity_seed: bytes, qr_secret: bytes, request_type: str = "ga") -> str:
    """
    Encodes a standard FIDO:/... QR URI matching Chromium device::cablev2::qr::Encode.
    """
    priv_key = ec_key_from_seed(identity_seed)
    compressed_pub = pubkey_compressed(priv_key)
    req_str = "mc" if request_type in ("create", "mc") else "ga"
    qr_map = {
        0: compressed_pub,
        1: qr_secret,
        2: len(ASSIGNED_DOMAINS),
        3: int(time.time()),
        4: False,  # supports_linking = false for WebAuthn one-time hybrid flow
        5: req_str,
    }
    cbor_bytes = cbor_encode(qr_map)
    return "FIDO:/" + bytes_to_digits(cbor_bytes)


def decode_tunnel_domain(domain_id: int) -> str:
    """Matches Chromium device::cablev2::tunnelserver::DecodeDomain."""
    if domain_id < 256:
        if domain_id < len(ASSIGNED_DOMAINS):
            return ASSIGNED_DOMAINS[domain_id]
        raise ValueError(f"Unknown assigned tunnel domain ID: {domain_id}")

    templ = b"caBLEv2 tunnel server domain" + struct.pack("<H", domain_id) + b"\x00"
    digest = hashlib.sha256(templ).digest()
    result = struct.unpack("<Q", digest[:8])[0]
    tld_val = result & 3
    result >>= 2
    base32_chars = "abcdefghijklmnopqrstuvwxyz234567"
    chars = ["cable."]
    while result != 0:
        chars.append(base32_chars[result & 31])
        result >>= 5
    tlds = ["com", "org", "net", "info"]
    chars.append(".")
    chars.append(tlds[tld_val])
    return "".join(chars)


def decrypt_eid(advert: bytes, eid_key: bytes):
    """
    Matches Chromium device::cablev2::eid::Decrypt.
    advert: 20 bytes (16-byte AES-256-ECB block + 4-byte HMAC-SHA256 tag).
    eid_key: 64 bytes (32-byte AES key + 32-byte HMAC key).
    Returns (plaintext_eid, nonce, routing_id_hex, domain_str) or None.
    """
    if len(advert) != 20 or len(eid_key) != 64:
        return None
    aes_key = eid_key[:32]
    hmac_key = eid_key[32:64]

    expected_mac = hmac.new(hmac_key, advert[:16], hashlib.sha256).digest()[:4]
    if not hmac.compare_digest(expected_mac, advert[16:20]):
        return None

    decryptor = Cipher(algorithms.AES(aes_key), modes.ECB()).decryptor()
    plaintext = decryptor.update(advert[:16]) + decryptor.finalize()

    # Reserved byte 0 must be 0
    if plaintext[0] != 0:
        return None

    nonce = plaintext[1:11]
    routing_id = plaintext[11:14]
    domain_id = struct.unpack("<H", plaintext[14:16])[0]
    if domain_id < 256 and domain_id >= len(ASSIGNED_DOMAINS):
        return None

    domain_str = decode_tunnel_domain(domain_id)
    return {
        "plaintext": plaintext,
        "nonce": nonce,
        "routing_id_hex": routing_id.hex().upper(),
        "domain_id": domain_id,
        "domain": domain_str,
    }


# ============================================================================
# Noise_KNpsk0_P256_AESGCM_SHA256 Handshake & Post-Handshake Crypter
# ============================================================================


def hkdf_sha256(ck: bytes, ikm: bytes, length: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=ck,
        info=b"",
    ).derive(ikm)


class NoiseKNpsk0Initiator:
    """
    Matches Chromium device::Noise (kKNpsk0) + HandshakeInitiator for QR handshakes.
    """

    PROTOCOL_NAME = b"Noise_KNpsk0_P256_AESGCM_SHA256"

    def __init__(self, psk: bytes, identity_seed: bytes):
        self.psk = psk
        self.local_identity = ec_key_from_seed(identity_seed)
        self.ephemeral_key = None

        padded = self.PROTOCOL_NAME + b"\x00" * (32 - len(self.PROTOCOL_NAME))
        self.ck = padded
        self.h = padded
        self.sym_key = None
        self.sym_nonce = 0

    def mix_hash(self, data: bytes):
        self.h = hashlib.sha256(self.h + data).digest()

    def initialize_key(self, key: bytes):
        self.sym_key = key
        self.sym_nonce = 0

    def mix_key(self, ikm: bytes):
        out = hkdf_sha256(self.ck, ikm, 64)
        self.ck = out[:32]
        self.initialize_key(out[32:64])

    def mix_key_and_hash(self, ikm: bytes):
        out = hkdf_sha256(self.ck, ikm, 96)
        self.ck = out[:32]
        self.mix_hash(out[32:64])
        self.initialize_key(out[64:96])

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        nonce = struct.pack(">I", self.sym_nonce) + b"\x00" * 8
        self.sym_nonce += 1
        ct = AESGCM(self.sym_key).encrypt(nonce, plaintext, self.h)
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        nonce = struct.pack(">I", self.sym_nonce) + b"\x00" * 8
        self.sym_nonce += 1
        pt = AESGCM(self.sym_key).decrypt(nonce, ciphertext, self.h)
        self.mix_hash(ciphertext)
        return pt

    def build_initial_message(self) -> bytes:
        # Prologue = [1] for QR KNpsk0 handshake
        self.mix_hash(b"\x01")
        self.mix_hash(pubkey_uncompressed(self.local_identity))
        self.mix_key_and_hash(self.psk)

        self.ephemeral_key = ec.generate_private_key(ec.SECP256R1())
        eph_pub_bytes = pubkey_uncompressed(self.ephemeral_key)
        self.mix_hash(eph_pub_bytes)
        self.mix_key(eph_pub_bytes)

        ciphertext = self.encrypt_and_hash(b"")
        return eph_pub_bytes + ciphertext

    def process_response(self, response: bytes):
        if len(response) != 65 + 16:
            raise ValueError(f"Invalid handshake response size: {len(response)}")
        peer_point_bytes = response[:65]
        ciphertext = response[65:]

        peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer_point_bytes)
        shared_ee = self.ephemeral_key.exchange(ec.ECDH(), peer_pub)

        self.mix_hash(peer_point_bytes)
        self.mix_key(peer_point_bytes)
        self.mix_key(shared_ee)

        shared_se = self.local_identity.exchange(ec.ECDH(), peer_pub)
        self.mix_key(shared_se)

        pt = self.decrypt_and_hash(ciphertext)
        if pt != b"":
            raise ValueError("Non-empty handshake response plaintext")

        out = hkdf_sha256(self.ck, b"", 64)
        write_key = out[:32]
        read_key = out[32:64]
        return CableCrypter(read_key=read_key, write_key=write_key), self.h


class CableCrypter:
    """Matches Chromium device::cablev2::Crypter."""

    def __init__(self, read_key: bytes, write_key: bytes):
        self.read_key = read_key
        self.write_key = write_key
        self.read_seq = 0
        self.write_seq = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        granularity = 32
        padded_size = (len(plaintext) + 1 + granularity - 1) & ~(granularity - 1)
        num_zeros = padded_size - len(plaintext) - 1
        padded = plaintext + (b"\x00" * num_zeros) + bytes([num_zeros])

        nonce = (b"\x00" * 8) + struct.pack(">I", self.write_seq)
        self.write_seq += 1
        return AESGCM(self.write_key).encrypt(nonce, padded, None)

    def decrypt(self, ciphertext: bytes) -> bytes:
        nonce = (b"\x00" * 8) + struct.pack(">I", self.read_seq)
        pt = AESGCM(self.read_key).decrypt(nonce, ciphertext, None)
        self.read_seq += 1
        if not pt:
            raise ValueError("Empty decrypted caBLE message")
        pad_len = pt[-1]
        if pad_len + 1 > len(pt):
            raise ValueError("Invalid padding length in decrypted caBLE message")
        return pt[: len(pt) - pad_len - 1]


# ============================================================================
# CTAP2 Command Builders & WebAuthn Response Formatting
# ============================================================================


def build_client_data_json(operation: str, challenge_b64url: str, origin: str, cross_origin: bool = False) -> bytes:
    typ = "webauthn.create" if operation == "create" else "webauthn.get"
    obj = {
        "type": typ,
        "challenge": challenge_b64url,
        "origin": origin,
        "crossOrigin": bool(cross_origin),
    }
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def build_ctap2_command(session_params: dict):
    """
    Builds a CTAP2 authenticatorGetAssertion (0x02) or authenticatorMakeCredential (0x01)
    command payload and returns (ctap_command_bytes, client_data_bytes).
    """
    op = session_params.get("operation", "get")
    rp_id = session_params["rpId"]
    rp_name = session_params.get("rpName") or rp_id
    origin = session_params["origin"]
    challenge_b64url = session_params["challengeB64Url"]
    cross_origin = bool(session_params.get("crossOrigin", False))

    client_data_bytes = build_client_data_json(op, challenge_b64url, origin, cross_origin)
    client_data_hash = hashlib.sha256(client_data_bytes).digest()

    if op == "create":
        user = session_params.get("user") or {}
        user_id_bytes = b64url_decode(user.get("idB64Url") or "") or os.urandom(16)
        user_entity = {
            "id": user_id_bytes,
            "name": user.get("name") or "user",
            "displayName": user.get("displayName") or user.get("name") or "User",
        }
        rp_entity = {"id": rp_id, "name": rp_name}
        pub_key_params = session_params.get("pubKeyCredParams") or [
            {"type": "public-key", "alg": -7},
            {"type": "public-key", "alg": -257},
        ]
        cbor_map = {
            1: client_data_hash,
            2: rp_entity,
            3: user_entity,
            4: pub_key_params,
            7: {"rk": True},
        }
        exclude_creds = session_params.get("excludeCredentials") or []
        if exclude_creds:
            excl = []
            for c in exclude_creds:
                cid = b64url_decode(c.get("id") if isinstance(c, dict) else str(c))
                if cid:
                    excl.append({"type": "public-key", "id": cid})
            if excl:
                cbor_map[5] = excl
        return b"\x01" + cbor_encode(cbor_map), client_data_bytes
    else:
        cbor_map = {
            1: rp_id,
            2: client_data_hash,
        }
        allow_creds = session_params.get("allowCredentials") or []
        if allow_creds:
            allow_list = []
            for c in allow_creds:
                cid = b64url_decode(c.get("id") if isinstance(c, dict) else str(c))
                if cid:
                    allow_list.append({"type": "public-key", "id": cid})
            if allow_list:
                cbor_map[3] = allow_list
        return b"\x02" + cbor_encode(cbor_map), client_data_bytes


def parse_attested_cred_data_from_auth_data(auth_data: bytes):
    """Extracts credentialId and COSE public key from authenticatorData (when AT bit 0x40 is set)."""
    if len(auth_data) < 55:
        return b"", -7
    flags = auth_data[32]
    if not (flags & 0x40):
        return b"", -7
    cred_id_len = struct.unpack(">H", auth_data[53:55])[0]
    cred_id = auth_data[55 : 55 + cred_id_len]
    cose_offset = 55 + cred_id_len
    alg = -7
    try:
        cose_map, _ = cbor_decode(auth_data, cose_offset)
        if isinstance(cose_map, dict) and 3 in cose_map:
            alg = cose_map[3]
    except Exception:
        pass
    return cred_id, alg


def ctap2_reply_to_webauthn_response(operation: str, ctap_reply: bytes, client_data_bytes: bytes, session_params: dict) -> dict:
    """
    Converts a raw CTAP2 response (status byte 0x00 + CBOR map) from the iPhone/Android
    into the exact serialized PublicKeyCredential object expected by our Firefox extension.
    """
    if not ctap_reply:
        raise ValueError("Empty CTAP2 response from phone")
    status = ctap_reply[0]
    if status != 0x00:
        raise ValueError(f"Phone returned CTAP2 error code: 0x{status:02x}")

    decoded, _ = cbor_decode(ctap_reply, 1)
    if not isinstance(decoded, dict):
        raise ValueError("Invalid CTAP2 CBOR map in response")

    client_data_b64 = b64url_encode(client_data_bytes)

    if operation == "create":
        # authenticatorMakeCredential response:
        # 1: fmt (str), 2: authData (bytes), 3: attStmt (map)
        fmt = decoded.get(1, "none")
        auth_data = decoded.get(2, b"")
        att_stmt = decoded.get(3, {})
        cred_id, alg = parse_attested_cred_data_from_auth_data(auth_data)
        att_obj_bytes = cbor_encode({
            "fmt": fmt,
            "attStmt": att_stmt,
            "authData": auth_data,
        })
        cred_id_b64 = b64url_encode(cred_id)
        return {
            "id": cred_id_b64,
            "rawId": cred_id_b64,
            "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": {
                "clientDataJSON": client_data_b64,
                "attestationObject": b64url_encode(att_obj_bytes),
                "authenticatorData": b64url_encode(auth_data),
                "publicKey": "",
                "publicKeyAlgorithm": alg,
                "transports": ["hybrid", "internal"],
            },
            "clientExtensionResults": {},
        }
    else:
        # authenticatorGetAssertion response:
        # 1: credential (map {"id": bytes, "type": "public-key"}), 2: authData (bytes),
        # 3: signature (bytes), 4: user (map {"id": bytes, ...})
        cred_desc = decoded.get(1) or {}
        cred_id = cred_desc.get("id", b"") if isinstance(cred_desc, dict) else b""
        if not cred_id:
            allow_creds = session_params.get("allowCredentials") or []
            if allow_creds:
                first = allow_creds[0]
                cred_id = b64url_decode(first.get("id") if isinstance(first, dict) else str(first))
        auth_data = decoded.get(2, b"")
        signature = decoded.get(3, b"")
        user_ent = decoded.get(4) or {}
        user_handle = user_ent.get("id", b"") if isinstance(user_ent, dict) else b""

        cred_id_b64 = b64url_encode(cred_id)
        return {
            "id": cred_id_b64,
            "rawId": cred_id_b64,
            "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": {
                "clientDataJSON": client_data_b64,
                "authenticatorData": b64url_encode(auth_data),
                "signature": b64url_encode(signature),
                "userHandle": b64url_encode(user_handle) if user_handle else None,
            },
            "clientExtensionResults": {},
        }


# ============================================================================
# BlueZ D-Bus BLE Scanner + caBLE v2 WebSocket Tunnel Session Manager
# ============================================================================


class CableSessionManager:
    """
    Manages active FIDO:/ caBLE v2 hybrid sessions and a shared BlueZ D-Bus BLE
    advertisement scanner thread so Tab 2 ("Standard FIDO:/ QR") works natively
    even when Firefox is running inside a sandboxed Flatpak!
    """

    def __init__(self, on_session_completed=None):
        self.sessions = {}  # session_id -> dict
        self.lock = threading.Lock()
        self.on_session_completed = on_session_completed
        self._scanner_thread = None
        self._scanner_running = False

    def create_session(self, session_params: dict) -> dict:
        session_id = session_params["sessionId"]
        operation = session_params.get("operation", "get")
        identity_seed = os.urandom(32)
        qr_secret = os.urandom(16)

        eid_key = cable_derive(qr_secret, b"", DERIVED_EID_KEY, 64)
        tunnel_id = cable_derive(qr_secret, b"", DERIVED_TUNNEL_ID, 16)
        fido_qr_uri = encode_fido_qr_uri(identity_seed, qr_secret, operation)

        entry = {
            "session_id": session_id,
            "params": session_params,
            "identity_seed": identity_seed,
            "qr_secret": qr_secret,
            "eid_key": eid_key,
            "tunnel_id": tunnel_id,
            "fido_qr_uri": fido_qr_uri,
            "created_at": time.time(),
            "expires_at": time.time() + 90,
            "status": "waiting_ble",
            "matched": False,
            "error": None,
            "result": None,
        }
        with self.lock:
            self.sessions[session_id] = entry

        self._ensure_ble_scanner_started()
        sys.stdout.write(f"[caBLE-v2] Created FIDO:/ session {session_id} for {session_params.get('rpId')} (listening for BLE adverts)\n")
        return {
            "sessionId": session_id,
            "fidoQrUri": fido_qr_uri,
        }

    def get_session_status(self, session_id: str) -> dict:
        with self.lock:
            entry = self.sessions.get(session_id)
            if not entry:
                return {"status": "not_found"}
            return {
                "status": entry["status"],
                "error": entry["error"],
                "result": entry["result"],
            }

    def on_ble_service_data(self, uuid_str: str, advert_bytes: bytes):
        if len(advert_bytes) != 20:
            return
        now = time.time()
        matched_entry = None
        decrypted_info = None

        with self.lock:
            expired = [sid for sid, s in self.sessions.items() if now > s["expires_at"]]
            for sid in expired:
                del self.sessions[sid]

            for sid, entry in self.sessions.items():
                if entry["matched"]:
                    continue
                dec = decrypt_eid(advert_bytes, entry["eid_key"])
                if dec:
                    entry["matched"] = True
                    entry["status"] = "connecting_tunnel"
                    matched_entry = entry
                    decrypted_info = dec
                    break

        if matched_entry and decrypted_info:
            sys.stdout.write(
                f"[caBLE-v2] BLE Advert matched session {matched_entry['session_id']}! "
                f"Domain={decrypted_info['domain']} RoutingID={decrypted_info['routing_id_hex']}\n"
            )
            t = threading.Thread(
                target=self._run_tunnel_thread,
                args=(matched_entry, decrypted_info),
                daemon=True,
            )
            t.start()

    def _run_tunnel_thread(self, entry: dict, dec: dict):
        try:
            asyncio.run(self._execute_cable_tunnel(entry, dec))
        except Exception as e:
            sys.stdout.write(f"[caBLE-v2] Tunnel error for {entry['session_id']}: {e}\n")
            with self.lock:
                entry["status"] = "error"
                entry["error"] = str(e)
                # Allow retry if another advert arrives
                entry["matched"] = False

    async def _execute_cable_tunnel(self, entry: dict, dec: dict):
        import websockets

        domain = dec["domain"]
        routing_id_hex = dec["routing_id_hex"]
        tunnel_id_hex = entry["tunnel_id"].hex().upper()
        ws_url = f"wss://{domain}/cable/connect/{routing_id_hex}/{tunnel_id_hex}"

        psk = cable_derive(entry["qr_secret"], dec["plaintext"], DERIVED_PSK, 32)
        initiator = NoiseKNpsk0Initiator(psk=psk, identity_seed=entry["identity_seed"])
        initial_msg = initiator.build_initial_message()

        sys.stdout.write(f"[caBLE-v2] Connecting WebSocket: {ws_url}\n")
        async with websockets.connect(
            ws_url,
            subprotocols=[CABLE_WS_PROTOCOL],
            origin=f"https://{domain}",
            ping_interval=None,
            max_size=1 << 20,
        ) as ws:
            entry["status"] = "handshaking"
            await ws.send(initial_msg)

            resp_msg = await asyncio.wait_for(ws.recv(), timeout=30.0)
            if isinstance(resp_msg, str):
                resp_msg = resp_msg.encode("latin1")

            crypter, _ = initiator.process_response(resp_msg)
            sys.stdout.write(f"[caBLE-v2] Noise KNpsk0 handshake succeeded for {entry['session_id']}!\n")

            # Wait for post-handshake message (contains authenticatorGetInfo response)
            post_hs_enc = await asyncio.wait_for(ws.recv(), timeout=30.0)
            if isinstance(post_hs_enc, str):
                post_hs_enc = post_hs_enc.encode("latin1")
            post_hs_pt = crypter.decrypt(post_hs_enc)

            protocol_revision = 1
            try:
                post_map, _ = cbor_decode(post_hs_pt, 0)
                if not isinstance(post_map, dict):
                    raise ValueError("Not a map")
            except Exception:
                protocol_revision = 0
                post_map = decode_padded_cbor_map(post_hs_pt)

            sys.stdout.write(
                f"[caBLE-v2] Received post-handshake getInfo (rev={protocol_revision}). "
                f"Sending CTAP2 command (waiting for Face ID / Touch ID on phone)...\n"
            )
            entry["status"] = "awaiting_user_verification"

            ctap_cmd, client_data_bytes = build_ctap2_command(entry["params"])
            wire_out = (bytes([MSG_CTAP]) + ctap_cmd) if protocol_revision >= 1 else ctap_cmd
            await ws.send(crypter.encrypt(wire_out))

            # Read frames until we receive the MSG_CTAP reply (ignoring MSG_UPDATE or CTAP keepalives)
            while True:
                frame_enc = await asyncio.wait_for(ws.recv(), timeout=75.0)
                if isinstance(frame_enc, str):
                    frame_enc = frame_enc.encode("latin1")
                frame_pt = crypter.decrypt(frame_enc)
                if not frame_pt:
                    continue

                if protocol_revision >= 1:
                    msg_type = frame_pt[0]
                    payload = frame_pt[1:]
                    if msg_type == MSG_UPDATE:
                        sys.stdout.write("[caBLE-v2] Received linking update frame (ignoring)\n")
                        continue
                    if msg_type != MSG_CTAP:
                        continue
                else:
                    payload = frame_pt

                ctap_reply = payload
                break

            # Send clean shutdown alert
            if protocol_revision >= 1:
                try:
                    await ws.send(crypter.encrypt(bytes([MSG_SHUTDOWN])))
                except Exception:
                    pass

            webauthn_response = ctap2_reply_to_webauthn_response(
                entry["params"].get("operation", "get"),
                ctap_reply,
                client_data_bytes,
                entry["params"],
            )
            result_obj = {
                "sid": entry["session_id"],
                "transport": "cable-v2",
                "webauthnResponse": webauthn_response,
            }
            with self.lock:
                entry["status"] = "completed"
                entry["result"] = result_obj

            sys.stdout.write(f"[caBLE-v2] ✓ Completed CTAP2 assertion via phone for {entry['session_id']}!\n")
            if callable(self.on_session_completed):
                self.on_session_completed(entry["session_id"], result_obj)

    def _ensure_ble_scanner_started(self):
        with self.lock:
            if self._scanner_running:
                return
            self._scanner_running = True
            self._scanner_thread = threading.Thread(target=self._ble_scanner_loop, daemon=True)
            self._scanner_thread.start()

    def _ble_scanner_loop(self):
        """
        Runs a GLib MainLoop listening to BlueZ org.bluez D-Bus InterfacesAdded /
        PropertiesChanged signals and periodically polling GetManagedObjects so BLE
        ServiceData adverts from iOS / Android are caught immediately.
        """
        try:
            import dbus
            import dbus.mainloop.glib
            from gi.repository import GLib

            dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
            bus = dbus.SystemBus()
            adapter_obj = bus.get_object("org.bluez", "/org/bluez/hci0")
            adapter = dbus.Interface(adapter_obj, "org.bluez.Adapter1")
            obj_mgr = dbus.Interface(bus.get_object("org.bluez", "/"), "org.freedesktop.DBus.ObjectManager")

            def inspect_service_data(sdata):
                if not sdata:
                    return
                for uuid_key, raw_bytes in sdata.items():
                    uuid_lower = str(uuid_key).lower()
                    if (
                        uuid_lower in CABLE_UUIDS
                        or "fff9" in uuid_lower
                        or "fde2" in uuid_lower
                        or "fdde" in uuid_lower
                    ):
                        b = bytes(int(x) for x in raw_bytes)
                        self.on_ble_service_data(uuid_lower, b)

            def on_interfaces_added(path, interfaces):
                dev = interfaces.get("org.bluez.Device1")
                if dev and "ServiceData" in dev:
                    inspect_service_data(dev["ServiceData"])

            def on_properties_changed(interface, changed, invalidated, path=None):
                if interface == "org.bluez.Device1" and "ServiceData" in changed:
                    inspect_service_data(changed["ServiceData"])

            bus.add_signal_receiver(
                on_interfaces_added,
                dbus_interface="org.freedesktop.DBus.ObjectManager",
                signal_name="InterfacesAdded",
            )
            bus.add_signal_receiver(
                on_properties_changed,
                dbus_interface="org.freedesktop.DBus.Properties",
                signal_name="PropertiesChanged",
                path_keyword="path",
            )

            try:
                adapter.SetDiscoveryFilter(
                    {
                        "Transport": dbus.String("le"),
                        "DuplicateData": dbus.Boolean(True),
                    }
                )
            except Exception:
                pass

            try:
                adapter.StartDiscovery()
                sys.stdout.write("[caBLE-v2] BlueZ BLE Discovery started on /org/bluez/hci0\n")
            except Exception as e:
                if "InProgress" not in str(e):
                    sys.stdout.write(f"[caBLE-v2] BlueZ StartDiscovery note: {e}\n")

            def poll_managed_objects():
                try:
                    with self.lock:
                        has_active = any(
                            not s["matched"] and time.time() <= s["expires_at"]
                            for s in self.sessions.values()
                        )
                    if has_active:
                        objs = obj_mgr.GetManagedObjects()
                        for _path, ifaces in objs.items():
                            dev = ifaces.get("org.bluez.Device1")
                            if dev and "ServiceData" in dev:
                                inspect_service_data(dev["ServiceData"])
                except Exception:
                    pass
                return True

            GLib.timeout_add(600, poll_managed_objects)
            loop = GLib.MainLoop()
            loop.run()
        except Exception as e:
            sys.stdout.write(f"[caBLE-v2] BlueZ scanner error: {e}\n")
            with self.lock:
                self._scanner_running = False
