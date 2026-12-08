"""Commit -> reveal -> extract, at the library and CLI level."""

import json
import os

import pytest

from taproot_qr.address import NETWORKS, address_to_script
from taproot_qr.cli import main
from taproot_qr.core import Plan, build_reveal, create_plan, extract_from_tx, tapscript_from_witness
from taproot_qr.script import MAX_PUSH, build_envelope_script, find_envelopes, iter_script
from taproot_qr.secp256k1 import pubkey_xonly, schnorr_verify
from taproot_qr.taproot import NUMS_INTERNAL_KEY, tapleaf_hash
from taproot_qr.tx import Tx, TxOut, taproot_sighash

SECKEY = bytes.fromhex("11" * 32)
FUND_TXID = "ab" * 32
REGTEST = NETWORKS["regtest"]
DEST = "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6"


def reveal(payload: bytes, value: int = 100_000, fee_rate: float = 2.0):
    plan = create_plan(pubkey_xonly(SECKEY), payload, REGTEST)
    res = build_reveal(plan, SECKEY, FUND_TXID, 1, value, address_to_script(DEST, REGTEST), fee_rate)
    return plan, res


@pytest.mark.parametrize("size", [1, 16, 75, 76, 255, 256, MAX_PUSH, MAX_PUSH + 1, 1500, 2331])
def test_roundtrip_sizes(size):
    payload = bytes((i * 7 + 3) % 256 for i in range(size))
    plan, res = reveal(payload)
    tx = Tx.deserialize(res.tx.serialize())  # through the wire format
    found = extract_from_tx(tx)
    assert len(found) == 1 and found[0].envelope.payload == payload
    assert res.tx.txid == tx.txid


def test_signature_and_fee():
    plan, res = reveal(b"https://example.com/hello")
    tx = res.tx
    sig, script, control = tx.vin[0].witness
    assert len(sig) == 64  # SIGHASH_DEFAULT: no sighash byte
    assert control[1:] == NUMS_INTERNAL_KEY
    spent = [TxOut(100_000, bytes.fromhex(plan.script_pubkey))]
    sighash = taproot_sighash(tx, 0, spent, leaf_hash=tapleaf_hash(script))
    assert schnorr_verify(sighash, pubkey_xonly(SECKEY), sig)
    assert res.fee == res.input_value - res.output_value
    assert res.fee >= 2 * tx.vsize
    assert res.fee < 2 * tx.vsize + 2


def test_envelope_never_executes_and_pushes_are_bounded():
    script = build_envelope_script(pubkey_xonly(SECKEY), os.urandom(2000))
    ops = list(iter_script(script))
    assert ops[0][1] == pubkey_xonly(SECKEY) and ops[1][0] == 0xAC
    assert ops[2] == (0x00, b"") and ops[3][0] == 0x63 and ops[-1][0] == 0x68
    assert all(d is None or len(d) <= MAX_PUSH for _, d in ops)


def test_wrong_key_rejected():
    plan = create_plan(pubkey_xonly(SECKEY), b"x", REGTEST)
    with pytest.raises(ValueError, match="does not match"):
        build_reveal(plan, bytes.fromhex("22" * 32), FUND_TXID, 0, 100_000,
                     address_to_script(DEST, REGTEST), 1)


def test_underfunded_rejected():
    with pytest.raises(ValueError, match="fund the address with at least"):
        reveal(b"x" * 1000, value=500, fee_rate=1)


def test_extract_ignores_other_spends_and_annex():
    plan, res = reveal(b"hello")
    tx = res.tx
    tx.vin[0].witness.append(b"\x50\x00")  # annex
    assert tapscript_from_witness(tx.vin[0].witness) is not None
    assert extract_from_tx(tx)[0].envelope.payload == b"hello"
    tx.vin[0].witness = [b"\x00" * 64]  # key-path spend
    assert extract_from_tx(tx) == []


def test_find_envelope_rejects_foreign_tags():
    script = bytes.fromhex("0063") + bytes([3]) + b"ord" + bytes([0x51, 2]) + b"hi" + bytes([0x68])
    assert find_envelopes(script) == []


def test_plan_tamper_detected(tmp_path):
    plan = create_plan(pubkey_xonly(SECKEY), b"x", REGTEST)
    path = tmp_path / "plan.json"
    plan.save(str(path))
    assert Plan.load(str(path)).address == plan.address
    data = json.loads(path.read_text())
    data["address"] = DEST
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="inconsistent"):
        Plan.load(str(path))


def test_cli_end_to_end(tmp_path, capsys):
    os.chdir(tmp_path)
    assert main(["keygen", "-o", "key.json"]) == 0
    assert oct(os.stat("key.json").st_mode & 0o777) == "0o600"
    with pytest.raises(SystemExit, match="already exists"):  # never overwrite a key
        main(["keygen", "-o", "key.json"])
    capsys.readouterr()

    url = "https://example.com/" + "q" * 600  # forces two pushes
    assert main(["commit", "--key", "key.json", "--text", url, "-n", "regtest",
                 "--png", "preview.png", "--json"]) == 0
    commit = json.loads(capsys.readouterr().out)
    assert commit["address"].startswith("bcrt1p")

    assert main(["reveal", "--plan", "plan.json", "--key", "key.json", "--to", DEST,
                 "--utxo", f"{FUND_TXID}:0", "--amount", "50000", "--fee-rate", "3",
                 "-o", "reveal.hex", "--json"]) == 0
    rev = json.loads(capsys.readouterr().out)
    assert rev["fee_sats"] + rev["output_sats"] == 50000

    assert main(["extract", "--tx-file", "reveal.hex", "--png", "out.png", "--out", "payload.bin",
                 "--json"]) == 0
    ext = json.loads(capsys.readouterr().out)
    assert ext["payload_text"] == url and ext["txid"] == rev["txid"]
    assert open("payload.bin", "rb").read() == url.encode()
    assert os.path.getsize("out.png") > 0


def test_cli_image_roundtrip(tmp_path, capsys):
    pytest.importorskip("cv2")
    os.chdir(tmp_path)
    main(["keygen", "-o", "k.json"])
    main(["commit", "--key", "k.json", "--text", "bitcoin:bc1qexample?amount=0.1",
          "-n", "regtest", "--png", "src.png", "-o", "p1.json"])
    # Re-commit from the PNG: the decoded payload must produce the identical plan.
    main(["commit", "--key", "k.json", "--image", "src.png", "-n", "regtest", "-o", "p2.json"])
    assert Plan.load("p1.json") == Plan.load("p2.json")


def test_cli_too_big(tmp_path):
    os.chdir(tmp_path)
    (tmp_path / "big.bin").write_bytes(os.urandom(3000))
    with pytest.raises(SystemExit, match="do not fit"):
        main(["commit", "--pubkey", "aa" * 32, "--file", "big.bin"])
