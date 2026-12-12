# taproot-qr

Store a QR code's payload in a Taproot script-path **envelope**, then let
anyone recover it from the chain and regenerate the QR code.

The data lives in an unexecuted `OP_FALSE OP_IF … OP_ENDIF` block inside a
tapscript leaf. A Taproot output only shows a 32-byte key, so the data
becomes public when the output is spent through that leaf. The spend puts
the full script into the witness. After that, anyone can extract it.

## Install

```sh
pip install .              # CLI + qrcode/Pillow
pip install '.[image]'     # also read existing QR images (OpenCV)
pip install '.[test]'      # pytest
```

## Usage

```sh
# 1. Key that authorizes the reveal spend (written with mode 600)
taproot-qr keygen -o key.json

# 2. Build the envelope and get the address to fund
taproot-qr commit --key key.json --text "https://example.com" -n signet --png preview.png
#   ...or --file payload.bin, or --image existing-qr.png
#   -> writes plan.json, prints a tb1p... address and the minimum amount to send

# 3. Send sats to that address from any wallet

# 4. Spend it through the envelope leaf (finds the UTXO via mempool.space)
taproot-qr reveal --plan plan.json --key key.json --to <your address> --broadcast
#   offline: --utxo <txid>:<vout> --amount <sats>, then broadcast the printed hex yourself

# 5. Anyone, later:
taproot-qr extract --txid <reveal txid> -n signet --png qr.png
taproot-qr extract --tx-hex <raw hex>          # no network needed
```

### Encrypting to a recipient

```sh
# Recipient: create a key and share only its pubkey
taproot-qr keygen -o recipient.json      # prints "pubkey: <hex>"

# Sender: seal the payload to that pubkey (hex, or a JSON file with "pubkey")
taproot-qr commit --key key.json --file presigned-tx.hex --encrypt-to <recipient pubkey>
taproot-qr reveal ...                    # as above

# Recipient, later:
taproot-qr extract --txid <reveal txid> --decrypt-with recipient.json
```

Without the recipient's key, `extract` reports that the envelope is
encrypted. The reveal signer can't read it either.

Networks: `mainnet`, `testnet`, `testnet4`, `signet`, `regtest`. Use
`--esplora <url>` to point at your own Esplora instance; regtest requires it
for lookups. Every command takes `--json` for machine-readable output.

**Try it on signet first.** Or run the whole flow on a private regtest node
with `scripts/regtest-e2e.sh` (add `--encrypt` to test the encrypted mode).

## Envelope format

```
<32-byte x-only pubkey> OP_CHECKSIG
OP_FALSE OP_IF
  "tqr"           protocol tag
  OP_1 | OP_2     envelope version: 1 = plaintext, 2 = encrypted
  <chunk>...      payload, split into pushes of at most 520 bytes
OP_ENDIF
```

For version 2 the payload is `E || view_tag || ciphertext || mac`
(50 bytes of overhead):

- `E` is a fresh x-only public key; its secret `e` is discarded after commit.
- The shared secret is the x-coordinate of `e·R` (R = recipient key). Only
  x is used, so x-only keys work regardless of which y they lift to.
- HKDF-SHA256 (salt `taproot-qr/ecies/v1`, input `S‖E‖R`) gives the
  ChaCha20-Poly1305 key and a 2-byte view tag. The nonce is zero because
  every key is used once. `E‖view_tag` is authenticated as associated data.
- The view tag lets a scanner discard almost all envelopes that aren't
  for it without running the cipher; only the MAC check proves a match.

- **Internal key = BIP341 NUMS point**
  (`50929b74…3ac0`). Nobody can spend through the key path, so the payload
  is always revealed when the output is spent.
- **`OP_CHECKSIG` first**: only the holder of `key.json` can spend the
  output, so nobody else can sweep the funds even after seeing the script.
- **The payload is stored, not the image.** The QR code is regenerated on
  extraction. That takes a fraction of the space, and the result scans the
  same. `--ecc` (L/M/Q/H) controls the error-correction level. The maximum
  payload is 2,331 bytes at the default level M, or 2,953 bytes at L.

## Cost

Witness bytes are discounted 4×. Measured reveal sizes:

| payload | reveal vsize |
|---:|---:|
| 19 bytes (a URL) | 136 vB |
| 600 bytes | 282 vB |
| 2,331 bytes (max at ECC M) | 717 vB |
| 2,953 bytes (max at ECC L) | 874 vB |

You also pay for the funding transaction, a normal send from your wallet.

## Things to know

- **Once revealed, the payload is public and permanent.** `--encrypt-to`
  hides the contents, but the ciphertext stays on-chain forever: if the
  recipient key leaks, or elliptic-curve crypto is broken in future (for
  example by a quantum computer), every message to that key can be read.
- **Encryption hides content, not activity.** The envelope still carries
  the `tqr` tag and version 2, so observers can see that an encrypted
  taproot-qr message exists and who funded it. They can't see the
  recipient, because `E` is random and the recipient key never appears.
  If the payload is a presigned transaction, it becomes an ordinary public
  transaction once broadcast, and its inputs can be double-spent by the
  sender until it confirms.
- Use a separate key for decrypting rather than reusing your reveal key.
- **Losing `key.json` locks the funds forever.** The NUMS internal key means
  there is no other way to spend them. `plan.json` holds no secrets, but
  you also need it, or the same payload and pubkey, to rebuild the script.
- `commit --image` uses OpenCV, which decodes QR contents as text. Use
  `--file` for binary payloads.
- Reveals are standard under Bitcoin Core's policy. Some nodes, such as
  Knots with data filtering on, may refuse to relay them; most miners
  still mine them.
- The secp256k1/Schnorr code is a small pure-Python implementation of BIP340.
  It is correct but not constant-time. Fine for a CLI on your own machine;
  don't embed it in a server.

## Verification

- `pytest` covers:
  - RFC 8439 ChaCha20/Poly1305/AEAD and RFC 5869 HKDF vectors, plus a
    cross-check against the `cryptography` library
  - encryption round trips for every key-parity combination, with wrong
    keys and every tampered field rejected
  - the official BIP340 Schnorr vectors
  - the BIP341 output-key, control-block and sighash vectors
  - the BIP350 address vectors
  - commit → reveal → extract round trips across push-size boundaries
  - CLI end-to-end runs, including re-reading a generated QR image
- Reveal transactions, from a 1-byte payload up to the 2,953-byte maximum,
  were also checked against Bitcoin Core's own script interpreter
  (`libbitcoinconsensus` with taproot flags), encrypted reveals included.
  Each one validated. Flipping a
  signature bit, changing the input amount, or editing a payload byte each
  made validation fail.
