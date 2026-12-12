"""Encrypted envelopes (v2): primitives against RFC vectors, then ECIES and CLI."""

import json
import os

import pytest

from taproot_qr import ecies
from taproot_qr.address import NETWORKS, address_to_script
from taproot_qr.cli import main
from taproot_qr.core import build_reveal, create_plan, extract_from_tx
from taproot_qr.secp256k1 import N, G, int_from_bytes, point_mul, pubkey_xonly
from taproot_qr.tx import Tx

REGTEST = NETWORKS["regtest"]
DEST = "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6"


# --- RFC 8439 / RFC 5869 vectors -------------------------------------------------------

def test_chacha20_rfc8439_2_4_2():
    key = bytes(range(32))
    nonce = bytes.fromhex("000000000000004a00000000")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
          b"for the future, sunscreen would be it.")
    ct = ecies.chacha20_xor(key, 1, nonce, pt)
    assert ct.hex().startswith("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b")
    assert ct.hex().endswith("5af90bbf74a35be6b40b8eedf2785e42874d")


def test_poly1305_rfc8439_2_5_2():
    key = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    assert ecies.poly1305(key, b"Cryptographic Forum Research Group").hex() == \
        "a8061dc1305136c6c22b8baf0c0127a9"


def test_aead_rfc8439_2_8_2():
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
          b"for the future, sunscreen would be it.")
    sealed = ecies.aead_encrypt(key, nonce, pt, aad)
    assert sealed[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"
    assert sealed.hex().startswith("d31a8d34648e60db7b86afbc53ef7ec2")
    assert ecies.aead_decrypt(key, nonce, sealed, aad) == pt


def test_hkdf_rfc5869_case1():
    prk = ecies.hkdf_extract(bytes.fromhex("000102030405060708090a0b0c"), b"\x0b" * 22)
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    okm = ecies.hkdf_expand(prk, bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
    assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                         "34007208d5b887185865")


@pytest.mark.parametrize("size", [0, 1, 63, 64, 65, 1000])
def test_aead_matches_cryptography_library(size):
    aead = pytest.importorskip("cryptography.hazmat.primitives.ciphers.aead")
    key, nonce, aad, pt = os.urandom(32), os.urandom(12), os.urandom(9), os.urandom(size)
    ours = ecies.aead_encrypt(key, nonce, pt, aad)
    assert ours == aead.ChaCha20Poly1305(key).encrypt(nonce, pt, aad)


# --- ECIES ------------------------------------------------------------------------------

def _key_with_odd_y() -> bytes:
    # A secret whose public point has odd y: its x-only pubkey lifts to the
    # *negated* point, so this exercises the x-only ECDH symmetry.
    k = 2
    while point_mul(G, k)[1] % 2 == 0:
        k += 1
    return k.to_bytes(32, "big")


@pytest.mark.parametrize("recipient", [bytes.fromhex("11" * 32), _key_with_odd_y()])
@pytest.mark.parametrize("ephemeral", [bytes.fromhex("22" * 32), _key_with_odd_y(), None])
def test_ecies_roundtrip_all_parities(recipient, ephemeral):
    if ephemeral == recipient:
        ephemeral = (N - int_from_bytes(recipient)).to_bytes(32, "big")
    msg = b"a presigned tx, or anything else"
    sealed = ecies.encrypt(pubkey_xonly(recipient), msg, ephemeral)
    assert len(sealed) == len(msg) + ecies.OVERHEAD
    assert ecies.decrypt(recipient, sealed) == msg


def test_ecies_wrong_key_and_tampering():
    alice, mallory = bytes.fromhex("33" * 32), bytes.fromhex("44" * 32)
    sealed = ecies.encrypt(pubkey_xonly(alice), b"secret")
    with pytest.raises(ecies.DecryptionError):
        ecies.decrypt(mallory, sealed)
    for i in (0, 33, 40, len(sealed) - 1):  # ephemeral key, view tag, ciphertext, MAC
        bad = bytearray(sealed)
        bad[i] ^= 1
        with pytest.raises(ecies.DecryptionError):
            ecies.decrypt(alice, bytes(bad))


def test_ecies_fresh_ephemeral_each_time():
    pk = pubkey_xonly(bytes.fromhex("55" * 32))
    assert ecies.encrypt(pk, b"same") != ecies.encrypt(pk, b"same")


def test_ecies_rejects_bad_recipient():
    with pytest.raises(ValueError):
        ecies.encrypt(b"\x00" * 32, b"x")  # x=0 is not on the curve


# --- through a real reveal transaction --------------------------------------------------

def test_encrypted_reveal_extract():
    signer, recipient = bytes.fromhex("66" * 32), bytes.fromhex("77" * 32)
    payload = os.urandom(1200)  # spans several 520-byte pushes once sealed
    plan = create_plan(pubkey_xonly(signer), payload, REGTEST, encrypt_to=pubkey_xonly(recipient))
    assert plan.encrypted_to == pubkey_xonly(recipient).hex()
    assert payload not in bytes.fromhex(plan.leaf_script)
    res = build_reveal(plan, signer, "ab" * 32, 0, 100_000, address_to_script(DEST, REGTEST), 1)
    (found,) = extract_from_tx(Tx.deserialize(res.tx.serialize()))
    assert found.encrypted and found.envelope.version == 2
    assert found.payload(recipient) == payload
    with pytest.raises(ecies.DecryptionError):
        found.payload()
    with pytest.raises(ecies.DecryptionError):
        found.payload(signer)  # the reveal signer can't read it either


def test_cli_encrypted_roundtrip(tmp_path, capsys):
    os.chdir(tmp_path)
    main(["keygen", "-o", "sender.json"])
    main(["keygen", "-o", "recipient.json"])
    main(["keygen", "-o", "other.json"])
    recipient_pub = json.load(open("recipient.json"))["pubkey"]
    # The sender only ever sees the recipient's pubkey.
    json.dump({"pubkey": recipient_pub}, open("recipient.pub.json", "w"))
    capsys.readouterr()

    text = "bitcoin:bcrt1qexample?amount=0.01&label=secret"
    assert main(["commit", "--key", "sender.json", "--text", text, "-n", "regtest",
                 "--encrypt-to", "recipient.pub.json", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["encrypted_to"] == recipient_pub
    main(["reveal", "--plan", "plan.json", "--key", "sender.json", "--to", DEST,
          "--utxo", f"{'cd' * 32}:1", "--amount", "20000", "--fee-rate", "1", "-o", "r.hex"])
    capsys.readouterr()

    assert main(["extract", "--tx-file", "r.hex", "--decrypt-with", "recipient.json", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["payload_text"] == text and out["encrypted"] is True

    with pytest.raises(SystemExit, match="pass the recipient's key"):
        main(["extract", "--tx-file", "r.hex"])
    with pytest.raises(SystemExit, match="different key"):
        main(["extract", "--tx-file", "r.hex", "--decrypt-with", "other.json"])

    # hex pubkey form works too
    assert main(["commit", "--key", "sender.json", "--text", "x", "-n", "regtest",
                 "--encrypt-to", recipient_pub, "-o", "p2.json"]) == 0
    with pytest.raises(SystemExit, match="x-only"):
        main(["commit", "--key", "sender.json", "--text", "x", "--encrypt-to", "zz"])
