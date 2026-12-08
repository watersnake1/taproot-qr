"""Check the crypto against the official BIP340 / BIP341 / BIP350 vectors."""

import csv
import json
from pathlib import Path

import pytest

from taproot_qr.address import NETWORKS, address_to_script, p2tr_address, segwit_decode, segwit_encode
from taproot_qr.secp256k1 import pubkey_xonly, schnorr_sign, schnorr_verify
from taproot_qr.taproot import SingleLeafTree, taproot_tweak, tapleaf_hash
from taproot_qr.tx import Tx, TxOut, taproot_sighash

DATA = Path(__file__).parent / "data"


def bip340_rows():
    with open(DATA / "bip340-test-vectors.csv") as f:
        return list(csv.DictReader(f))


@pytest.mark.parametrize("row", bip340_rows(), ids=lambda r: r["index"])
def test_bip340(row):
    pubkey = bytes.fromhex(row["public key"])
    msg = bytes.fromhex(row["message"])
    sig = bytes.fromhex(row["signature"])
    expected = row["verification result"] == "TRUE"
    if row["secret key"]:
        seckey = bytes.fromhex(row["secret key"])
        assert pubkey_xonly(seckey) == pubkey
        if len(msg) == 32:  # our signer takes 32-byte sighashes only
            assert schnorr_sign(msg, seckey, bytes.fromhex(row["aux_rand"])) == sig
    if len(msg) == 32:
        assert schnorr_verify(msg, pubkey, sig) == expected


BIP341 = json.loads((DATA / "bip341-wallet-test-vectors.json").read_text())


@pytest.mark.parametrize("case", BIP341["scriptPubKey"], ids=lambda c: c["expected"]["bip350Address"][:16])
def test_bip341_output_keys(case):
    internal = bytes.fromhex(case["given"]["internalPubkey"])
    root = case["intermediary"]["merkleRoot"]
    out_key, _ = taproot_tweak(internal, bytes.fromhex(root) if root else b"")
    assert out_key.hex() == case["intermediary"]["tweakedPubkey"]
    assert p2tr_address(out_key, NETWORKS["mainnet"]) == case["expected"]["bip350Address"]

    tree = case["given"]["scriptTree"]
    if isinstance(tree, dict):  # single leaf: exercise SingleLeafTree end to end
        script = bytes.fromhex(tree["script"])
        t = SingleLeafTree(internal, script, tree["leafVersion"])
        assert tapleaf_hash(script, tree["leafVersion"]).hex() == case["intermediary"]["leafHashes"][0]
        assert t.script_pubkey.hex() == case["expected"]["scriptPubKey"]
        assert t.control_block.hex() == case["expected"]["scriptPathControlBlocks"][0]


def _keypath_cases():
    for block in BIP341["keyPathSpending"]:
        tx = Tx.deserialize(bytes.fromhex(block["given"]["rawUnsignedTx"]))
        spent = [TxOut(u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in block["given"]["utxosSpent"]]
        for inp in block["inputSpending"]:
            if inp["given"]["hashType"] in (0, 1):
                yield tx, spent, inp


@pytest.mark.parametrize("tx,spent,inp", list(_keypath_cases()))
def test_bip341_sighash(tx, spent, inp):
    sighash = taproot_sighash(tx, inp["given"]["txinIndex"], spent, inp["given"]["hashType"])
    assert sighash.hex() == inp["intermediary"]["sigHash"]


def test_unsigned_tx_roundtrip():
    raw = BIP341["keyPathSpending"][0]["given"]["rawUnsignedTx"]
    assert Tx.deserialize(bytes.fromhex(raw)).serialize().hex() == raw


# BIP350 valid segwit addresses
@pytest.mark.parametrize("addr,spk", [
    ("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
    ("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
     "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    ("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
     "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"),
])
def test_bip350_addresses(addr, spk):
    net = NETWORKS["mainnet"] if addr.lower().startswith("bc") else NETWORKS["testnet"]
    assert address_to_script(addr, net).hex() == spk
    ver, prog = segwit_decode(net.hrp, addr)
    assert segwit_encode(net.hrp, ver, prog) == addr.lower()


@pytest.mark.parametrize("addr", [
    "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",  # invalid char
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",  # bech32m checksum on v0
    "bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du",  # bech32 checksum on v2
])
def test_bip350_invalid(addr):
    with pytest.raises(ValueError):
        address_to_script(addr, NETWORKS["mainnet"])


def test_base58_addresses():
    # Genesis coinbase address
    assert address_to_script("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", NETWORKS["mainnet"]).hex() == \
        "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac"
    with pytest.raises(ValueError):
        address_to_script("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", NETWORKS["testnet"])
