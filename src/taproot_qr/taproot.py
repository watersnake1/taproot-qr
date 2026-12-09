"""BIP341 helpers for a single-leaf script tree."""

from __future__ import annotations

from dataclasses import dataclass

from .secp256k1 import G, N, has_even_y, int_from_bytes, lift_x, point_add, point_mul, tagged_hash, xonly
from .tx import ser_compact_size

LEAF_VERSION_TAPSCRIPT = 0xC0

# BIP341's suggested "nothing up my sleeve" point: H = lift_x(sha256(G)).
# Nobody knows its discrete log, so an output using it as the internal key
# can only be spent through the script path. That forces the envelope to be
# revealed on-chain when the output is spent.
NUMS_INTERNAL_KEY = bytes.fromhex(
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
)


def tapleaf_hash(script: bytes, leaf_version: int = LEAF_VERSION_TAPSCRIPT) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + ser_compact_size(len(script)) + script)


def taproot_tweak(internal_key: bytes, merkle_root: bytes) -> tuple[bytes, int]:
    """Return (output x-only key, output key y parity)."""
    p = lift_x(int_from_bytes(internal_key))
    if p is None:
        raise ValueError("internal key is not a valid x-only point")
    t = int_from_bytes(tagged_hash("TapTweak", internal_key + merkle_root))
    if t >= N:
        raise ValueError("tweak out of range")
    q = point_add(p, point_mul(G, t))
    if q is None:
        raise ValueError("tweaked key is the point at infinity")
    return xonly(q), 0 if has_even_y(q) else 1


@dataclass
class SingleLeafTree:
    internal_key: bytes
    script: bytes
    leaf_version: int = LEAF_VERSION_TAPSCRIPT

    @property
    def leaf_hash(self) -> bytes:
        return tapleaf_hash(self.script, self.leaf_version)

    @property
    def merkle_root(self) -> bytes:
        return self.leaf_hash  # one leaf: the root is the leaf hash

    def output(self) -> tuple[bytes, int]:
        return taproot_tweak(self.internal_key, self.merkle_root)

    @property
    def output_key(self) -> bytes:
        return self.output()[0]

    @property
    def script_pubkey(self) -> bytes:
        return b"\x51\x20" + self.output_key

    @property
    def control_block(self) -> bytes:
        _, parity = self.output()
        return bytes([self.leaf_version | parity]) + self.internal_key
