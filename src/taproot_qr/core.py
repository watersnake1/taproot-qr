"""Commit / reveal / extract logic, independent of the CLI."""

from __future__ import annotations

import hashlib
import json
import math
import os
from dataclasses import asdict, dataclass
from typing import List, Optional, Tuple

from .address import Network, get_network, p2tr_address
from . import ecies
from .script import ENVELOPE_ENCRYPTED, ENVELOPE_PLAIN, Envelope, build_envelope_script, find_envelopes
from .secp256k1 import pubkey_xonly, schnorr_sign, schnorr_verify
from .taproot import LEAF_VERSION_TAPSCRIPT, NUMS_INTERNAL_KEY, SingleLeafTree, tapleaf_hash
from .tx import SIGHASH_DEFAULT, Tx, TxIn, TxOut, taproot_sighash

PLAN_FORMAT = "taproot-qr-plan/1"
KEY_FORMAT = "taproot-qr-key/1"


# --- keys -----------------------------------------------------------------------

def write_key_file(path: str, seckey: bytes) -> dict:
    data = {"format": KEY_FORMAT, "seckey": seckey.hex(), "pubkey": pubkey_xonly(seckey).hex()}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    return data


def read_key_file(path: str) -> bytes:
    with open(path) as f:
        data = json.load(f)
    seckey = bytes.fromhex(data["seckey"])
    if "pubkey" in data and pubkey_xonly(seckey).hex() != data["pubkey"]:
        raise ValueError(f"{path}: pubkey does not match seckey")
    return seckey


# --- plan (everything needed to reveal; contains no secrets) -----------------

@dataclass
class Plan:
    network: str
    pubkey: str
    internal_key: str
    leaf_script: str
    control_block: str
    output_key: str
    script_pubkey: str
    address: str
    payload_size: int
    payload_sha256: str
    ecc: str
    format: str = PLAN_FORMAT
    encrypted_to: Optional[str] = None  # recipient x-only pubkey, if encrypted

    @property
    def tree(self) -> SingleLeafTree:
        return SingleLeafTree(bytes.fromhex(self.internal_key), bytes.fromhex(self.leaf_script))

    def save(self, path: str) -> None:
        with open(path, "w") as f:
            json.dump(asdict(self), f, indent=2)
            f.write("\n")

    @classmethod
    def load(cls, path: str) -> "Plan":
        with open(path) as f:
            data = json.load(f)
        if data.get("format") != PLAN_FORMAT:
            raise ValueError(f"{path} is not a {PLAN_FORMAT} file")
        plan = cls(**data)
        # Re-derive everything so a hand-edited plan cannot send funds astray.
        tree = plan.tree
        if (tree.script_pubkey.hex() != plan.script_pubkey
                or tree.control_block.hex() != plan.control_block
                or p2tr_address(tree.output_key, get_network(plan.network)) != plan.address):
            raise ValueError(f"{path}: plan is internally inconsistent")
        return plan


def create_plan(
    pubkey: bytes,
    payload: bytes,
    network: Network,
    ecc: str = "M",
    encrypt_to: Optional[bytes] = None,
) -> Plan:
    """Build the plan. With ``encrypt_to``, the payload is sealed to that
    x-only pubkey (envelope v2); ``payload_size``/``payload_sha256`` still
    describe the plaintext."""
    if encrypt_to is not None:
        script = build_envelope_script(pubkey, ecies.encrypt(encrypt_to, payload), ENVELOPE_ENCRYPTED)
    else:
        script = build_envelope_script(pubkey, payload, ENVELOPE_PLAIN)
    tree = SingleLeafTree(NUMS_INTERNAL_KEY, script)
    return Plan(
        network=network.name,
        pubkey=pubkey.hex(),
        internal_key=NUMS_INTERNAL_KEY.hex(),
        leaf_script=script.hex(),
        control_block=tree.control_block.hex(),
        output_key=tree.output_key.hex(),
        script_pubkey=tree.script_pubkey.hex(),
        address=p2tr_address(tree.output_key, network),
        payload_size=len(payload),
        payload_sha256=hashlib.sha256(payload).hexdigest(),
        ecc=ecc,
        encrypted_to=encrypt_to.hex() if encrypt_to is not None else None,
    )


# --- reveal ---------------------------------------------------------------------

def dust_threshold(script_pubkey: bytes) -> int:
    """Bitcoin Core's dust limit at the default 3 sat/vB dust relay fee."""
    out_size = 8 + 1 + len(script_pubkey)
    is_witness = len(script_pubkey) >= 4 and (
        script_pubkey[0] == 0 or 0x51 <= script_pubkey[0] <= 0x60
    ) and script_pubkey[1] + 2 == len(script_pubkey)
    in_size = 32 + 4 + 1 + (107 // 4) + 4 if is_witness else 32 + 4 + 1 + 107 + 4
    return 3 * (out_size + in_size)


def _reveal_tx(plan: Plan, txid: bytes, vout: int, out_value: int, dest_spk: bytes, sig: bytes) -> Tx:
    txin = TxIn(txid, vout, witness=[sig, bytes.fromhex(plan.leaf_script), bytes.fromhex(plan.control_block)])
    return Tx([txin], [TxOut(out_value, dest_spk)])


def estimate_reveal_vsize(plan: Plan, dest_spk_len: int = 34) -> int:
    return _reveal_tx(plan, b"\x00" * 32, 0, 0, b"\x00" * dest_spk_len, b"\x00" * 64).vsize


def min_funding(plan: Plan, fee_rate: float, dest_spk_len: int = 34) -> int:
    fee = math.ceil(estimate_reveal_vsize(plan, dest_spk_len) * fee_rate)
    dust = dust_threshold(b"\x51\x20" + b"\x00" * 32) if dest_spk_len == 34 else 546
    return fee + dust


@dataclass
class RevealResult:
    tx: Tx
    fee: int
    input_value: int
    output_value: int


def build_reveal(
    plan: Plan,
    seckey: bytes,
    funding_txid: str,
    funding_vout: int,
    funding_value: int,
    dest_script_pubkey: bytes,
    fee_rate: float,
    aux_rand: Optional[bytes] = None,
) -> RevealResult:
    if pubkey_xonly(seckey).hex() != plan.pubkey:
        raise ValueError("this key does not match the pubkey committed in the plan")
    if fee_rate <= 0:
        raise ValueError("fee rate must be positive")

    txid = bytes.fromhex(funding_txid)
    if len(txid) != 32:
        raise ValueError("funding txid must be 32 bytes of hex")
    vsize = _reveal_tx(plan, txid, funding_vout, 0, dest_script_pubkey, b"\x00" * 64).vsize
    fee = math.ceil(vsize * fee_rate)
    out_value = funding_value - fee
    dust = dust_threshold(dest_script_pubkey)
    if out_value < dust:
        raise ValueError(
            f"funding output of {funding_value} sats cannot pay a {fee}-sat fee "
            f"({vsize} vB at {fee_rate} sat/vB) and leave a non-dust output "
            f"(>= {dust} sats); fund the address with at least {fee + dust} sats"
        )

    tx = _reveal_tx(plan, txid, funding_vout, out_value, dest_script_pubkey, b"")
    spent = [TxOut(funding_value, bytes.fromhex(plan.script_pubkey))]
    leaf_hash = tapleaf_hash(bytes.fromhex(plan.leaf_script))
    sighash = taproot_sighash(tx, 0, spent, SIGHASH_DEFAULT, leaf_hash=leaf_hash)
    sig = schnorr_sign(sighash, seckey, aux_rand)
    if not schnorr_verify(sighash, bytes.fromhex(plan.pubkey), sig):
        raise RuntimeError("signature failed to verify")
    tx.vin[0].witness[0] = sig
    return RevealResult(tx, fee, funding_value, out_value)


# --- extract ----------------------------------------------------------------------

@dataclass
class Found:
    input_index: int
    envelope: Envelope

    @property
    def encrypted(self) -> bool:
        return self.envelope.version == ENVELOPE_ENCRYPTED

    def payload(self, seckey: Optional[bytes] = None) -> bytes:
        """Plaintext payload. Encrypted envelopes need the recipient's key
        and raise ecies.DecryptionError if it is the wrong one."""
        if self.envelope.version == ENVELOPE_PLAIN:
            return self.envelope.payload
        if not self.encrypted:
            raise ValueError(f"unsupported envelope version {self.envelope.version}")
        if seckey is None:
            raise ecies.DecryptionError("envelope is encrypted; a recipient key is required")
        return ecies.decrypt(seckey, self.envelope.payload)


def tapscript_from_witness(witness: List[bytes]) -> Optional[Tuple[bytes, bytes]]:
    """Return (leaf script, control block) if ``witness`` is a tapscript
    script-path spend, else None."""
    items = list(witness)
    if len(items) >= 2 and items[-1] and items[-1][0] == 0x50:
        items = items[:-1]  # strip annex
    if len(items) < 2:
        return None
    control, script = items[-1], items[-2]
    if len(control) < 33 or (len(control) - 33) % 32 != 0 or len(control) > 33 + 32 * 128:
        return None
    if control[0] & 0xFE != LEAF_VERSION_TAPSCRIPT:
        return None
    return script, control


def extract_from_tx(tx: Tx) -> List[Found]:
    found: List[Found] = []
    for idx, txin in enumerate(tx.vin):
        parsed = tapscript_from_witness(txin.witness)
        if parsed is None:
            continue
        for env in find_envelopes(parsed[0]):
            found.append(Found(idx, env))
    return found
