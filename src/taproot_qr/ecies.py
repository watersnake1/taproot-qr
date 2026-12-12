"""Encrypt an envelope payload to a recipient's x-only public key.

Scheme (envelope version 2):

    e        fresh random secret key;  E = xonly(e*G)
    S        x-coordinate of e*R  (= x-coordinate of r*E for the recipient)
    prk      HKDF-Extract(salt = "taproot-qr/ecies/v1", ikm = S || E || R)
    key      HKDF-Expand(prk, "key", 32)
    tag      HKDF-Expand(prk, "view tag", 2)
    sealed   E || tag || ChaCha20-Poly1305(key, nonce = 0^12, aad = E || tag, payload)

Only the x-coordinate of the shared point is used. Negating either key
leaves it unchanged, so x-only (BIP340) keys work as-is. The key is
single-use (fresh E every time), so a fixed nonce is safe.

The view tag lets a scanner reject ~65535/65536 envelopes that are not
addressed to it without running the AEAD. A tag match is not proof:
only a successful Poly1305 check is.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Optional

from .secp256k1 import int_from_bytes, lift_x, point_mul, generate_seckey, pubkey_xonly, seckey_valid

SALT = b"taproot-qr/ecies/v1"
EPHEMERAL_LEN = 32
VIEW_TAG_LEN = 2
TAG_LEN = 16
OVERHEAD = EPHEMERAL_LEN + VIEW_TAG_LEN + TAG_LEN  # 50 bytes


class DecryptionError(ValueError):
    pass


# --- ChaCha20-Poly1305 (RFC 8439) ----------------------------------------------------

def _rotl(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state += list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    w = state[:]
    for _ in range(10):
        _quarter(w, 0, 4, 8, 12); _quarter(w, 1, 5, 9, 13)
        _quarter(w, 2, 6, 10, 14); _quarter(w, 3, 7, 11, 15)
        _quarter(w, 0, 5, 10, 15); _quarter(w, 1, 6, 11, 12)
        _quarter(w, 2, 7, 8, 13); _quarter(w, 3, 4, 9, 14)
    return struct.pack("<16I", *((w[i] + state[i]) & 0xFFFFFFFF for i in range(16)))


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 64):
        block = chacha20_block(key, counter + i // 64, nonce)
        out += bytes(x ^ y for x, y in zip(data[i:i + 64], block))
    return bytes(out)


def poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    return b"\x00" * (-len(b) % 16)


def _aead_tag(key: bytes, nonce: bytes, aad: bytes, ct: bytes) -> bytes:
    otk = chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return poly1305(otk, mac_data)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    ct = chacha20_xor(key, 1, nonce, plaintext)
    return ct + _aead_tag(key, nonce, aad, ct)


def aead_decrypt(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    if len(sealed) < TAG_LEN:
        raise DecryptionError("ciphertext too short")
    ct, tag = sealed[:-TAG_LEN], sealed[-TAG_LEN:]
    if not hmac.compare_digest(_aead_tag(key, nonce, aad, ct), tag):
        raise DecryptionError("authentication failed")
    return chacha20_xor(key, 1, nonce, ct)


# --- HKDF-SHA256 (RFC 5869) -----------------------------------------------------------

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


# --- ECIES ----------------------------------------------------------------------------

def _shared_x(seckey: bytes, pubkey: bytes) -> bytes:
    pt = lift_x(int_from_bytes(pubkey))
    if pt is None:
        raise ValueError("not a valid x-only public key")
    shared = point_mul(pt, int_from_bytes(seckey))
    if shared is None:
        raise ValueError("degenerate shared secret")
    return shared[0].to_bytes(32, "big")


def _derive(shared_x: bytes, eph: bytes, recipient: bytes) -> tuple[bytes, bytes]:
    prk = hkdf_extract(SALT, shared_x + eph + recipient)
    return hkdf_expand(prk, b"key", 32), hkdf_expand(prk, b"view tag", VIEW_TAG_LEN)


NONCE = b"\x00" * 12


def encrypt(recipient_pubkey: bytes, plaintext: bytes, eph_seckey: Optional[bytes] = None) -> bytes:
    if len(recipient_pubkey) != 32 or lift_x(int_from_bytes(recipient_pubkey)) is None:
        raise ValueError("recipient must be a valid 32-byte x-only public key")
    e = eph_seckey or generate_seckey()
    if not seckey_valid(e):
        raise ValueError("invalid ephemeral key")
    eph = pubkey_xonly(e)
    key, tag = _derive(_shared_x(e, recipient_pubkey), eph, recipient_pubkey)
    header = eph + tag
    return header + aead_encrypt(key, NONCE, plaintext, aad=header)


def decrypt(recipient_seckey: bytes, sealed: bytes) -> bytes:
    """Raise DecryptionError if ``sealed`` is not addressed to this key."""
    if len(sealed) < OVERHEAD:
        raise DecryptionError("sealed payload too short")
    eph, tag = sealed[:EPHEMERAL_LEN], sealed[EPHEMERAL_LEN:EPHEMERAL_LEN + VIEW_TAG_LEN]
    recipient = pubkey_xonly(recipient_seckey)
    try:
        key, expected_tag = _derive(_shared_x(recipient_seckey, eph), eph, recipient)
    except ValueError as e:
        raise DecryptionError(str(e))
    if not hmac.compare_digest(tag, expected_tag):
        raise DecryptionError("view tag mismatch: not addressed to this key")
    return aead_decrypt(key, NONCE, sealed[EPHEMERAL_LEN + VIEW_TAG_LEN:], aad=eph + tag)
