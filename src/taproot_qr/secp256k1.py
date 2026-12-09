"""Minimal secp256k1 + BIP340 Schnorr signatures in pure Python.

This is a direct implementation of the BIP340 reference algorithms. It is
not constant-time; it is intended for a CLI that signs a handful of
transactions on a machine the user controls, not for server-side use.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Optional, Tuple

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

Point = Optional[Tuple[int, int]]  # None is the point at infinity


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and p1[1] != p2[1]:
        return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] * pow(2 * p1[1], -1, P)) % P
    else:
        lam = ((p2[1] - p1[1]) * pow(p2[0] - p1[0], -1, P)) % P
    x3 = (lam * lam - p1[0] - p2[0]) % P
    return (x3, (lam * (p1[0] - x3) - p1[1]) % P)


def point_mul(p: Point, k: int) -> Point:
    result: Point = None
    addend = p
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def has_even_y(p: Tuple[int, int]) -> bool:
    return p[1] % 2 == 0


def xonly(p: Tuple[int, int]) -> bytes:
    return p[0].to_bytes(32, "big")


def lift_x(x: int) -> Point:
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq:
        return None
    return (x, y if y % 2 == 0 else P - y)


def int_from_bytes(b: bytes) -> int:
    return int.from_bytes(b, "big")


def seckey_valid(seckey: bytes) -> bool:
    return len(seckey) == 32 and 1 <= int_from_bytes(seckey) < N


def generate_seckey() -> bytes:
    while True:
        k = secrets.token_bytes(32)
        if seckey_valid(k):
            return k


def pubkey_xonly(seckey: bytes) -> bytes:
    if not seckey_valid(seckey):
        raise ValueError("invalid secret key")
    return xonly(point_mul(G, int_from_bytes(seckey)))


def schnorr_sign(msg: bytes, seckey: bytes, aux_rand: Optional[bytes] = None) -> bytes:
    """BIP340 sign. ``msg`` is the 32-byte message (here: a sighash)."""
    if aux_rand is None:
        aux_rand = secrets.token_bytes(32)
    if len(aux_rand) != 32:
        raise ValueError("aux_rand must be 32 bytes")
    d0 = int_from_bytes(seckey)
    if not 1 <= d0 < N:
        raise ValueError("invalid secret key")
    pk = point_mul(G, d0)
    d = d0 if has_even_y(pk) else N - d0
    t = (d ^ int_from_bytes(tagged_hash("BIP0340/aux", aux_rand))).to_bytes(32, "big")
    k0 = int_from_bytes(tagged_hash("BIP0340/nonce", t + xonly(pk) + msg)) % N
    if k0 == 0:
        raise RuntimeError("nonce generation failed")
    r = point_mul(G, k0)
    k = k0 if has_even_y(r) else N - k0
    e = int_from_bytes(tagged_hash("BIP0340/challenge", xonly(r) + xonly(pk) + msg)) % N
    sig = xonly(r) + ((k + e * d) % N).to_bytes(32, "big")
    if not schnorr_verify(msg, xonly(pk), sig):
        raise RuntimeError("created signature does not verify")
    return sig


def schnorr_verify(msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    pk = lift_x(int_from_bytes(pubkey))
    r = int_from_bytes(sig[:32])
    s = int_from_bytes(sig[32:])
    if pk is None or r >= P or s >= N:
        return False
    e = int_from_bytes(tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg)) % N
    rp = point_add(point_mul(G, s), point_mul(pk, N - e))
    if rp is None or not has_even_y(rp) or rp[0] != r:
        return False
    return True
