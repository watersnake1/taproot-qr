"""taproot-qr command-line interface.

Workflow:

  1. keygen   create the key that will authorize the reveal spend
  2. commit   build the envelope tapscript and print the P2TR address to fund
  3. (fund the address from any wallet)
  4. reveal   spend the funded output through the envelope leaf, putting the
              QR payload into the witness on-chain
  5. extract  anyone: read a reveal transaction and regenerate the QR code
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .address import address_to_script, get_network
from .core import (
    Plan,
    build_reveal,
    create_plan,
    estimate_reveal_vsize,
    extract_from_tx,
    min_funding,
    read_key_file,
    write_key_file,
)
from . import ecies
from .ecies import DecryptionError
from .esplora import Esplora, EsploraError
from .qr import ECC_LEVELS, decode_image, make_qr, save_png, to_ascii
from .script import script_to_asm
from .secp256k1 import generate_seckey, int_from_bytes, lift_x, pubkey_xonly
from .tx import Tx


def eprint(*args) -> None:
    print(*args, file=sys.stderr)


def _esplora(args, network_name: str) -> Esplora:
    url = args.esplora or get_network(network_name).default_esplora
    if not url:
        raise SystemExit(f"--esplora URL is required for {network_name}")
    return Esplora(url)


# --- keygen -----------------------------------------------------------------------

def cmd_keygen(args) -> int:
    try:
        data = write_key_file(args.out, generate_seckey())
    except FileExistsError:
        raise SystemExit(f"{args.out} already exists; refusing to overwrite a key")
    print(f"wrote {args.out} (mode 600)")
    print(f"pubkey: {data['pubkey']}")
    eprint("Back this file up: without it the committed funds cannot be spent.")
    return 0


# --- commit -----------------------------------------------------------------------

def _read_payload(args) -> bytes:
    if args.text is not None:
        return args.text.encode("utf-8")
    if args.file is not None:
        with open(args.file, "rb") as f:
            return f.read()
    return decode_image(args.image)


def _read_pubkey_arg(value: str, flag: str) -> bytes:
    """A 32-byte x-only pubkey given as hex, or a JSON file with a "pubkey"
    field (a `keygen` file, or a copy holding only the pubkey)."""
    try:
        if os.path.isfile(value):
            with open(value) as f:
                key = bytes.fromhex(json.load(f)["pubkey"])
        else:
            key = bytes.fromhex(value)
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit(f"{flag} must be a 32-byte x-only pubkey in hex, "
                         "or a JSON file with a \"pubkey\" field")
    if len(key) != 32 or lift_x(int_from_bytes(key)) is None:
        raise SystemExit(f"{flag}: not a valid 32-byte x-only public key")
    return key


def cmd_commit(args) -> int:
    network = get_network(args.network)
    if args.pubkey:
        pubkey = bytes.fromhex(args.pubkey)
        if len(pubkey) != 32:
            raise SystemExit("--pubkey must be a 32-byte x-only key in hex")
    else:
        pubkey = pubkey_xonly(read_key_file(args.key))

    payload = _read_payload(args)
    if not payload:
        raise SystemExit("payload is empty")
    try:
        qr = make_qr(payload, args.ecc)
    except ValueError as e:
        raise SystemExit(str(e))

    encrypt_to = _read_pubkey_arg(args.encrypt_to, "--encrypt-to") if args.encrypt_to else None
    plan = create_plan(pubkey, payload, network, args.ecc, encrypt_to)
    plan.save(args.out)
    if args.png:
        save_png(qr, args.png)

    vsize = estimate_reveal_vsize(plan)
    if args.json:
        print(json.dumps({
            "address": plan.address,
            "plan": args.out,
            "payload_size": plan.payload_size,
            "encrypted_to": plan.encrypted_to,
            "qr_version": qr.version,
            "reveal_vsize": vsize,
            "min_funding_sats": min_funding(plan, args.fee_rate),
            "fee_rate": args.fee_rate,
        }, indent=2))
        return 0

    print(f"payload:        {plan.payload_size} bytes (QR version {qr.version}, ECC {args.ecc})")
    if plan.encrypted_to:
        print(f"encrypted to:   {plan.encrypted_to} (+{ecies.OVERHEAD} bytes on-chain)")
    print(f"plan written:   {args.out}")
    if args.png:
        print(f"QR preview:     {args.png}" + ("  (plaintext: keep it private)" if plan.encrypted_to else ""))
    print(f"leaf script:    {script_to_asm(bytes.fromhex(plan.leaf_script))}")
    print(f"reveal size:    ~{vsize} vB")
    print()
    print(f"Fund this {network.name} address:")
    print(f"  {plan.address}")
    print(f"with at least {min_funding(plan, args.fee_rate)} sats "
          f"(reveal fee at {args.fee_rate} sat/vB + dust limit).")
    print()
    print("Then run:  taproot-qr reveal --plan", args.out, "--key <key.json> --to <your address>")
    return 0


# --- reveal -----------------------------------------------------------------------

def _parse_outpoint(s: str):
    try:
        txid, vout = s.rsplit(":", 1)
        if len(bytes.fromhex(txid)) != 32:
            raise ValueError
        return txid.lower(), int(vout)
    except ValueError:
        raise SystemExit(f"bad outpoint {s!r}; expected <txid>:<vout>")


def _find_funding(args, plan: Plan):
    """Return (txid, vout, value) of the output funding the plan address."""
    if args.utxo and args.amount is not None:
        txid, vout = _parse_outpoint(args.utxo)
        return txid, vout, args.amount

    api = _esplora(args, plan.network)
    if args.utxo:
        txid, vout = _parse_outpoint(args.utxo)
        tx = api.tx(txid)
        if vout >= len(tx["vout"]):
            raise SystemExit(f"{txid} has no output {vout}")
        out = tx["vout"][vout]
        if out["scriptpubkey"] != plan.script_pubkey:
            raise SystemExit(f"{txid}:{vout} does not pay the plan address {plan.address}")
        return txid, vout, out["value"]

    utxos = api.address_utxos(plan.address)
    if not utxos:
        raise SystemExit(f"no unspent outputs found for {plan.address}; fund it first")
    if len(utxos) > 1:
        listing = "\n".join(f"  {u['txid']}:{u['vout']}  {u['value']} sats" for u in utxos)
        raise SystemExit(f"{plan.address} has several outputs; pick one with --utxo:\n{listing}")
    u = utxos[0]
    if not u.get("status", {}).get("confirmed", False):
        eprint("note: funding output is unconfirmed; the reveal will chain off it")
    return u["txid"], u["vout"], u["value"]


def cmd_reveal(args) -> int:
    plan = Plan.load(args.plan)
    network = get_network(plan.network)
    seckey = read_key_file(args.key)
    try:
        dest_spk = address_to_script(args.to, network)
    except ValueError as e:
        raise SystemExit(str(e))

    fee_rate = args.fee_rate
    if fee_rate is None:
        try:
            fee_rate = float(_esplora(args, plan.network).fee_estimates().get("6", 2.0))
        except (EsploraError, SystemExit):
            fee_rate = 2.0
        eprint(f"using fee rate {fee_rate} sat/vB")

    try:
        txid, vout, value = _find_funding(args, plan)
        result = build_reveal(plan, seckey, txid, vout, value, dest_spk, fee_rate)
    except (ValueError, EsploraError) as e:
        raise SystemExit(str(e))

    raw = result.tx.serialize().hex()
    if args.out:
        with open(args.out, "w") as f:
            f.write(raw + "\n")

    summary = {
        "txid": result.tx.txid,
        "spends": f"{txid}:{vout}",
        "input_sats": result.input_value,
        "output_sats": result.output_value,
        "fee_sats": result.fee,
        "vsize": result.tx.vsize,
        "fee_rate": round(result.fee / result.tx.vsize, 3),
    }
    if args.broadcast:
        try:
            summary["broadcast"] = _esplora(args, plan.network).broadcast(raw)
        except EsploraError as e:
            raise SystemExit(f"broadcast failed: {e}")

    if args.json:
        summary["hex"] = raw
        print(json.dumps(summary, indent=2))
        return 0
    for k, v in summary.items():
        eprint(f"{k + ':':<12} {v}")
    if args.out:
        eprint(f"raw tx written to {args.out}")
    if not args.broadcast:
        eprint("not broadcast; send the hex below with `bitcoin-cli sendrawtransaction` "
               "or rerun with --broadcast")
        print(raw)
    return 0


# --- extract ----------------------------------------------------------------------

def cmd_extract(args) -> int:
    if args.tx_hex:
        raw = args.tx_hex
    elif args.tx_file:
        with open(args.tx_file) as f:
            raw = f.read()
    else:
        try:
            raw = _esplora(args, args.network).tx_hex(args.txid)
        except EsploraError as e:
            raise SystemExit(str(e))
    try:
        tx = Tx.deserialize(bytes.fromhex(raw.strip()))
    except ValueError as e:
        raise SystemExit(f"could not parse transaction: {e}")

    found = extract_from_tx(tx)
    if not found:
        raise SystemExit(f"no taproot-qr envelope found in {tx.txid}")
    if args.index is not None:
        found = [f for f in found if f.input_index == args.index]
        if not found:
            raise SystemExit(f"no envelope in input {args.index}")

    seckey = read_key_file(args.decrypt_with) if args.decrypt_with else None
    readable = []  # (Found, plaintext) for every envelope we can open
    for f in found:
        try:
            readable.append((f, f.payload(seckey)))
        except DecryptionError:
            pass
        except ValueError as e:
            eprint(f"input {f.input_index}: {e}")
    if not readable:
        if any(f.encrypted for f in found):
            if seckey is None:
                raise SystemExit("the envelope is encrypted; pass the recipient's key with --decrypt-with")
            raise SystemExit("the envelope is encrypted to a different key")
        raise SystemExit(f"no readable taproot-qr envelope in {tx.txid}")
    if len(readable) > 1:
        eprint(f"{len(readable)} readable envelopes; using input {readable[0][0].input_index} "
               "(choose with --index)")
    item, payload = readable[0]

    if args.out:
        with open(args.out, "wb") as f:
            f.write(payload)

    qr = None
    try:
        qr = make_qr(payload, args.ecc)
    except ValueError as e:
        eprint(f"warning: {e}")
    if qr is not None and args.png:
        save_png(qr, args.png)

    if args.json:
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        print(json.dumps({
            "txid": tx.txid,
            "input_index": item.input_index,
            "envelope_version": item.envelope.version,
            "encrypted": item.encrypted,
            "payload_size": len(payload),
            "payload_hex": payload.hex(),
            "payload_text": text,
            "qr_version": qr.version if qr else None,
            "png": args.png,
        }, indent=2))
        return 0

    eprint(f"tx {tx.txid}, input {item.input_index}: {len(payload)}-byte payload "
           f"(envelope v{item.envelope.version}{', decrypted' if item.encrypted else ''})")
    if args.png and qr is not None:
        eprint(f"QR code written to {args.png}")
    if args.out:
        eprint(f"payload written to {args.out}")
    if qr is not None and not args.no_ascii:
        print(to_ascii(qr))
    try:
        print(payload.decode("utf-8"))
    except UnicodeDecodeError:
        print(payload.hex())
    return 0


# --- parser -----------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="taproot-qr",
        description="Store a QR code payload in a Taproot script-path envelope and read it back.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    k = sub.add_parser("keygen", help="generate the key that authorizes the reveal")
    k.add_argument("-o", "--out", default="key.json", help="key file to create (default key.json)")
    k.set_defaults(func=cmd_keygen)

    c = sub.add_parser("commit", help="build the envelope and print the address to fund")
    src = c.add_mutually_exclusive_group(required=True)
    src.add_argument("--text", help="payload text (e.g. a URL)")
    src.add_argument("--file", help="read raw payload bytes from a file")
    src.add_argument("--image", help="decode the payload from an existing QR image (needs OpenCV)")
    who = c.add_mutually_exclusive_group(required=True)
    who.add_argument("--key", help="key file from `keygen`")
    who.add_argument("--pubkey", help="32-byte x-only pubkey in hex (key stays elsewhere)")
    c.add_argument("--encrypt-to", metavar="PUBKEY",
                   help="encrypt the payload to this x-only pubkey (hex, or a JSON file with a "
                        "\"pubkey\" field); only its holder can read it with extract --decrypt-with")
    c.add_argument("-n", "--network", default="mainnet", help="mainnet, testnet, testnet4, signet, regtest")
    c.add_argument("--ecc", default="M", choices=ECC_LEVELS, help="QR error-correction level (default M)")
    c.add_argument("--fee-rate", type=float, default=2.0, help="sat/vB used for the funding estimate")
    c.add_argument("-o", "--out", default="plan.json", help="plan file to write (default plan.json)")
    c.add_argument("--png", help="also write a preview PNG of the QR code")
    c.add_argument("--json", action="store_true", help="machine-readable output")
    c.set_defaults(func=cmd_commit)

    r = sub.add_parser("reveal", help="spend the funded output, publishing the payload")
    r.add_argument("--plan", default="plan.json", help="plan file from `commit`")
    r.add_argument("--key", required=True, help="key file from `keygen`")
    r.add_argument("--to", required=True, help="address that receives the remaining sats")
    r.add_argument("--utxo", help="funding outpoint <txid>:<vout> (default: look it up)")
    r.add_argument("--amount", type=int, help="value of --utxo in sats (skips the lookup)")
    r.add_argument("--fee-rate", type=float, help="sat/vB (default: Esplora 6-block estimate)")
    r.add_argument("--esplora", help="Esplora API base URL (default: mempool.space for the network)")
    r.add_argument("--broadcast", action="store_true", help="broadcast through Esplora")
    r.add_argument("-o", "--out", help="also write the raw tx hex to this file")
    r.add_argument("--json", action="store_true", help="machine-readable output")
    r.set_defaults(func=cmd_reveal)

    x = sub.add_parser("extract", help="read the payload from a reveal transaction")
    tx_src = x.add_mutually_exclusive_group(required=True)
    tx_src.add_argument("--txid", help="fetch the transaction from Esplora")
    tx_src.add_argument("--tx-hex", help="raw transaction hex")
    tx_src.add_argument("--tx-file", help="file containing raw transaction hex")
    x.add_argument("-n", "--network", default="mainnet", help="network for --txid lookups")
    x.add_argument("--esplora", help="Esplora API base URL")
    x.add_argument("--index", type=int, help="input index to read (if several envelopes)")
    x.add_argument("--decrypt-with", metavar="KEYFILE",
                   help="recipient key file (from keygen) to open an encrypted envelope")
    x.add_argument("--ecc", default="M", choices=ECC_LEVELS, help="QR error-correction level for rendering")
    x.add_argument("--png", help="write the regenerated QR code as PNG")
    x.add_argument("--out", help="write the raw payload bytes to this file")
    x.add_argument("--no-ascii", action="store_true", help="do not print the QR code to the terminal")
    x.add_argument("--json", action="store_true", help="machine-readable output")
    x.set_defaults(func=cmd_extract)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as e:
        eprint(f"error: {e}")
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
