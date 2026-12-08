"""Transaction (de)serialization and BIP341 signature hashing."""

from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass, field
from typing import List, Optional

from .secp256k1 import tagged_hash

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hash256(b: bytes) -> bytes:
    return sha256(sha256(b))


def ser_compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def read_compact_size(f: io.BytesIO) -> int:
    b = _read(f, 1)[0]
    if b < 0xFD:
        return b
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[b]
    return int.from_bytes(_read(f, size), "little")


def _read(f: io.BytesIO, n: int) -> bytes:
    data = f.read(n)
    if len(data) != n:
        raise ValueError("unexpected end of transaction data")
    return data


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


@dataclass
class TxIn:
    txid: bytes  # display order (big-endian hex as shown by explorers)
    vout: int
    script_sig: bytes = b""
    sequence: int = 0xFFFFFFFD
    witness: List[bytes] = field(default_factory=list)

    def ser_outpoint(self) -> bytes:
        return self.txid[::-1] + self.vout.to_bytes(4, "little")


@dataclass
class TxOut:
    value: int
    script_pubkey: bytes

    def serialize(self) -> bytes:
        return self.value.to_bytes(8, "little") + ser_bytes(self.script_pubkey)


@dataclass
class Tx:
    vin: List[TxIn]
    vout: List[TxOut]
    version: int = 2
    locktime: int = 0

    def has_witness(self) -> bool:
        return any(i.witness for i in self.vin)

    def serialize(self, include_witness: bool = True) -> bytes:
        segwit = include_witness and self.has_witness()
        out = self.version.to_bytes(4, "little")
        if segwit:
            out += b"\x00\x01"
        out += ser_compact_size(len(self.vin))
        for i in self.vin:
            out += i.ser_outpoint() + ser_bytes(i.script_sig) + i.sequence.to_bytes(4, "little")
        out += ser_compact_size(len(self.vout))
        for o in self.vout:
            out += o.serialize()
        if segwit:
            for i in self.vin:
                out += ser_compact_size(len(i.witness))
                for item in i.witness:
                    out += ser_bytes(item)
        out += self.locktime.to_bytes(4, "little")
        return out

    @property
    def txid(self) -> str:
        return hash256(self.serialize(include_witness=False))[::-1].hex()

    @property
    def wtxid(self) -> str:
        return hash256(self.serialize())[::-1].hex()

    @property
    def weight(self) -> int:
        base = len(self.serialize(include_witness=False))
        total = len(self.serialize())
        return base * 3 + total

    @property
    def vsize(self) -> int:
        return (self.weight + 3) // 4

    @classmethod
    def deserialize(cls, raw: bytes) -> "Tx":
        f = io.BytesIO(raw)
        version = int.from_bytes(_read(f, 4), "little")
        n_in = read_compact_size(f)
        segwit = False
        if n_in == 0:
            flag = _read(f, 1)[0]
            if flag != 1:
                raise ValueError("unsupported transaction flag")
            segwit = True
            n_in = read_compact_size(f)
        vin = []
        for _ in range(n_in):
            txid = _read(f, 32)[::-1]
            vout = int.from_bytes(_read(f, 4), "little")
            script_sig = _read(f, read_compact_size(f))
            seq = int.from_bytes(_read(f, 4), "little")
            vin.append(TxIn(txid, vout, script_sig, seq))
        vout_list = []
        for _ in range(read_compact_size(f)):
            value = int.from_bytes(_read(f, 8), "little")
            vout_list.append(TxOut(value, _read(f, read_compact_size(f))))
        if segwit:
            for txin in vin:
                txin.witness = [_read(f, read_compact_size(f)) for _ in range(read_compact_size(f))]
        locktime = int.from_bytes(_read(f, 4), "little")
        if f.read(1):
            raise ValueError("trailing data after transaction")
        return cls(vin, vout_list, version, locktime)


def taproot_sighash(
    tx: Tx,
    input_index: int,
    spent_outputs: List[TxOut],
    hash_type: int = SIGHASH_DEFAULT,
    leaf_hash: Optional[bytes] = None,
    annex: Optional[bytes] = None,
) -> bytes:
    """BIP341 signature hash for SIGHASH_DEFAULT / SIGHASH_ALL.

    Pass ``leaf_hash`` for a script-path spend (BIP342 extension with
    key_version 0 and no OP_CODESEPARATOR executed).
    """
    if hash_type not in (SIGHASH_DEFAULT, SIGHASH_ALL):
        raise ValueError("only SIGHASH_DEFAULT and SIGHASH_ALL are supported")
    if len(spent_outputs) != len(tx.vin):
        raise ValueError("need one spent output per input")
    msg = bytes([0x00, hash_type])  # epoch, hash_type
    msg += tx.version.to_bytes(4, "little") + tx.locktime.to_bytes(4, "little")
    msg += sha256(b"".join(i.ser_outpoint() for i in tx.vin))
    msg += sha256(b"".join(o.value.to_bytes(8, "little") for o in spent_outputs))
    msg += sha256(b"".join(ser_bytes(o.script_pubkey) for o in spent_outputs))
    msg += sha256(b"".join(i.sequence.to_bytes(4, "little") for i in tx.vin))
    msg += sha256(b"".join(o.serialize() for o in tx.vout))
    ext_flag = 1 if leaf_hash is not None else 0
    msg += bytes([ext_flag * 2 + (1 if annex is not None else 0)])
    msg += input_index.to_bytes(4, "little")
    if annex is not None:
        msg += sha256(ser_bytes(annex))
    if leaf_hash is not None:
        msg += leaf_hash + b"\x00" + b"\xff\xff\xff\xff"
    return tagged_hash("TapSighash", msg)
