"""Address encoding/decoding: bech32/bech32m (BIP173/BIP350) and base58check."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3


@dataclass(frozen=True)
class Network:
    name: str
    hrp: str
    p2pkh_version: int
    p2sh_version: int
    default_esplora: str | None


NETWORKS = {
    "mainnet": Network("mainnet", "bc", 0x00, 0x05, "https://mempool.space/api"),
    "testnet": Network("testnet", "tb", 0x6F, 0xC4, "https://mempool.space/testnet/api"),
    "testnet4": Network("testnet4", "tb", 0x6F, 0xC4, "https://mempool.space/testnet4/api"),
    "signet": Network("signet", "tb", 0x6F, 0xC4, "https://mempool.space/signet/api"),
    "regtest": Network("regtest", "bcrt", 0x6F, 0xC4, None),
}


def get_network(name: str) -> Network:
    try:
        return NETWORKS[name]
    except KeyError:
        raise ValueError(f"unknown network {name!r}; choose from {', '.join(NETWORKS)}")


# --- bech32 / bech32m ---------------------------------------------------------

def _polymod(values) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp: str):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _create_checksum(hrp: str, data, const: int):
    values = _hrp_expand(hrp) + list(data)
    polymod = _polymod(values + [0] * 6) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _bech32_decode(bech: str):
    if any(ord(x) < 33 or ord(x) > 126 for x in bech):
        return None, None, None
    if bech.lower() != bech and bech.upper() != bech:
        return None, None, None
    bech = bech.lower()
    pos = bech.rfind("1")
    if pos < 1 or pos + 7 > len(bech) or len(bech) > 90:
        return None, None, None
    if not all(x in CHARSET for x in bech[pos + 1:]):
        return None, None, None
    hrp = bech[:pos]
    data = [CHARSET.find(x) for x in bech[pos + 1:]]
    const = _polymod(_hrp_expand(hrp) + data)
    if const == BECH32_CONST:
        enc = "bech32"
    elif const == BECH32M_CONST:
        enc = "bech32m"
    else:
        return None, None, None
    return hrp, data[:-6], enc


def _convertbits(data, frombits: int, tobits: int, pad: bool = True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def segwit_encode(hrp: str, witver: int, witprog: bytes) -> str:
    const = BECH32_CONST if witver == 0 else BECH32M_CONST
    data = [witver] + _convertbits(witprog, 8, 5)
    combined = data + _create_checksum(hrp, data, const)
    return hrp + "1" + "".join(CHARSET[d] for d in combined)


def segwit_decode(hrp: str, addr: str):
    hrpgot, data, enc = _bech32_decode(addr)
    if hrpgot != hrp or data is None or len(data) < 1:
        return None, None
    decoded = _convertbits(data[1:], 5, 8, False)
    if decoded is None or len(decoded) < 2 or len(decoded) > 40:
        return None, None
    if data[0] > 16:
        return None, None
    if data[0] == 0 and len(decoded) not in (20, 32):
        return None, None
    if (data[0] == 0 and enc != "bech32") or (data[0] != 0 and enc != "bech32m"):
        return None, None
    return data[0], bytes(decoded)


# --- base58check --------------------------------------------------------------

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check_decode(s: str) -> bytes:
    num = 0
    for c in s:
        if c not in B58:
            raise ValueError("invalid base58 character")
        num = num * 58 + B58.index(c)
    full = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(s) - len(s.lstrip("1"))
    full = b"\x00" * pad + full
    if len(full) < 5:
        raise ValueError("base58 string too short")
    payload, checksum = full[:-4], full[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        raise ValueError("bad base58 checksum")
    return payload


# --- scriptPubKey <-> address ------------------------------------------------

def p2tr_address(output_key: bytes, network: Network) -> str:
    return segwit_encode(network.hrp, 1, output_key)


def address_to_script(addr: str, network: Network) -> bytes:
    """Return the scriptPubKey for ``addr`` on ``network``."""
    witver, prog = segwit_decode(network.hrp, addr)
    if witver is not None:
        return bytes([0x50 + witver if witver else 0, len(prog)]) + prog
    if addr.lower().startswith(network.hrp + "1"):
        raise ValueError(f"invalid segwit address: {addr}")
    try:
        payload = base58check_decode(addr)
    except ValueError as e:
        raise ValueError(f"cannot decode address {addr!r} for {network.name}: {e}")
    if len(payload) == 21 and payload[0] == network.p2pkh_version:
        return b"\x76\xa9\x14" + payload[1:] + b"\x88\xac"
    if len(payload) == 21 and payload[0] == network.p2sh_version:
        return b"\xa9\x14" + payload[1:] + b"\x87"
    raise ValueError(f"address {addr!r} is not valid for {network.name}")
