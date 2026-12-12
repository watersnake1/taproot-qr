#!/usr/bin/env bash
# End-to-end regtest run of taproot-qr:
#   start a private regtest node -> create a wallet and mine spendable coins ->
#   keygen -> commit (build the envelope, get the address) -> fund it ->
#   reveal (spend through the envelope leaf) -> broadcast and confirm ->
#   read the reveal back from the chain -> extract the payload and QR code.
#
# The script runs its own bitcoind with its own data directory and ports, so it
# never touches an existing node or wallet. The node is stopped on exit unless
# --keep-node is given.
#
# Usage:
#   scripts/regtest-e2e.sh [--text TEXT | --file PATH] [options]
#
# Options:
#   -t, --text TEXT     payload text (default: https://example.com)
#   -f, --file PATH     read the payload bytes from a file instead
#   -o, --out DIR       working directory for keys, plan, txs and PNGs
#                       (default: a new directory under $TMPDIR or /tmp)
#   -e, --ecc LEVEL     QR error-correction level L, M, Q or H (default: M)
#       --fee-rate N    sat/vB for the reveal (default: 2)
#       --encrypt       encrypt the payload to a separate recipient key and
#                       decrypt it with that key when extracting
#       --keep-node     leave bitcoind running afterwards
#   -h, --help          show this help
#
# Environment:
#   BITCOIN_BIN   directory holding bitcoind and bitcoin-cli
#                 (default: PATH, then ~/bitcoin-*/bin)
#   TAPROOT_QR    taproot-qr executable (default: the repo's .venv, then PATH)
#   RPC_PORT      RPC port for the private node (default: 18643)

set -euo pipefail

TEXT="https://example.com"
FILE=""
OUT=""
ECC="M"
FEE_RATE="2"
KEEP_NODE=0
ENCRYPT=0
EXTRA_SATS=10000      # sent on top of the minimum; it comes back as change
WALLET="tqr-e2e"
RPC_PORT="${RPC_PORT:-18643}"

die()  { echo "error: $*" >&2; exit 1; }
step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
info() { printf '    %-16s %s\n' "$1" "$2"; }

while [ $# -gt 0 ]; do
    case "$1" in
        -t|--text)    TEXT="${2:?--text needs a value}"; FILE=""; shift 2 ;;
        -f|--file)    FILE="${2:?--file needs a path}"; shift 2 ;;
        -o|--out)     OUT="${2:?--out needs a directory}"; shift 2 ;;
        -e|--ecc)     ECC="${2:?--ecc needs a level}"; shift 2 ;;
        --fee-rate)   FEE_RATE="${2:?--fee-rate needs a number}"; shift 2 ;;
        --keep-node)  KEEP_NODE=1; shift ;;
        --encrypt)    ENCRYPT=1; shift ;;
        -h|--help)    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)            die "unknown argument: $1 (see --help)" ;;
    esac
done

# --- locate tools ------------------------------------------------------------------

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ -z "${TAPROOT_QR:-}" ]; then
    if [ -x "$REPO/.venv/bin/taproot-qr" ]; then
        TAPROOT_QR="$REPO/.venv/bin/taproot-qr"
    elif command -v taproot-qr >/dev/null; then
        TAPROOT_QR="$(command -v taproot-qr)"
    else
        die "taproot-qr not found; install it into $REPO/.venv or set TAPROOT_QR"
    fi
fi

if [ -z "${BITCOIN_BIN:-}" ]; then
    if command -v bitcoind >/dev/null; then
        BITCOIN_BIN="$(dirname "$(command -v bitcoind)")"
    else
        # newest ~/bitcoin-<version>/bin, if any
        BITCOIN_BIN="$(ls -d "$HOME"/bitcoin-*/bin 2>/dev/null | sort -V | tail -n1 || true)"
    fi
fi
BITCOIND="$BITCOIN_BIN/bitcoind"
BITCOIN_CLI="$BITCOIN_BIN/bitcoin-cli"
[ -x "$BITCOIND" ] && [ -x "$BITCOIN_CLI" ] \
    || die "bitcoind/bitcoin-cli not found; set BITCOIN_BIN to Bitcoin Core's bin directory"
command -v jq >/dev/null || die "jq is required (sudo apt install jq)"

# --- working directory -------------------------------------------------------------

if [ -z "$OUT" ]; then
    OUT="$(mktemp -d "${TMPDIR:-/tmp}/taproot-qr-regtest.XXXXXX")"
elif [ -e "$OUT" ] && [ -n "$(ls -A "$OUT")" ]; then
    die "$OUT is not empty; pick a new --out directory"
fi
mkdir -p "$OUT/bitcoin"
OUT="$(cd "$OUT" && pwd)"
DATADIR="$OUT/bitcoin"

if [ -n "$FILE" ]; then
    [ -f "$FILE" ] || die "no such file: $FILE"
    cp "$FILE" "$OUT/original.bin"
    PAYLOAD_ARGS=(--file "$OUT/original.bin")
else
    printf '%s' "$TEXT" > "$OUT/original.bin"
    PAYLOAD_ARGS=(--text "$TEXT")
fi

tqr()  { "$TAPROOT_QR" "$@"; }
cli()  { "$BITCOIN_CLI" -regtest -datadir="$DATADIR" -rpcport="$RPC_PORT" "$@"; }
wcli() { cli -rpcwallet="$WALLET" "$@"; }
mine() { cli generatetoaddress "$1" "$MINER_ADDR" >/dev/null; }

sats_to_btc() { printf '%d.%08d' $(($1 / 100000000)) $(($1 % 100000000)); }

# --- 1. private regtest node -------------------------------------------------------

step "Starting a private regtest node"
"$BITCOIND" -regtest -datadir="$DATADIR" -rpcport="$RPC_PORT" -listen=0 \
    -txindex -fallbackfee=0.0002 -daemon >/dev/null

cleanup() {
    if [ "$KEEP_NODE" -eq 0 ]; then
        cli stop >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

cli -rpcwait -rpcwaittimeout=60 getblockchaininfo >/dev/null
info "bitcoind" "$("$BITCOIND" -version | head -n1)"
info "datadir" "$DATADIR"
info "rpc port" "$RPC_PORT"

# --- 2. wallet and spendable coins -------------------------------------------------

step "Creating wallet '$WALLET' and mining 101 blocks"
cli createwallet "$WALLET" >/dev/null
MINER_ADDR="$(wcli getnewaddress)"
mine 101     # coinbase outputs need 100 confirmations before they can be spent
info "height" "$(cli getblockcount)"
info "balance" "$(wcli getbalance) BTC"

# --- 3. key and envelope -----------------------------------------------------------

step "Generating the reveal key"
tqr keygen -o "$OUT/key.json" >/dev/null 2>&1
info "key" "$OUT/key.json"

ENCRYPT_ARGS=()
DECRYPT_ARGS=()
if [ "$ENCRYPT" -eq 1 ]; then
    step "Generating the recipient key"
    tqr keygen -o "$OUT/recipient.json" >/dev/null 2>&1
    # The sender only needs the recipient's public key.
    jq '{pubkey}' "$OUT/recipient.json" > "$OUT/recipient.pub.json"
    ENCRYPT_ARGS=(--encrypt-to "$OUT/recipient.pub.json")
    DECRYPT_ARGS=(--decrypt-with "$OUT/recipient.json")
    info "recipient" "$(jq -r .pubkey "$OUT/recipient.json")"
fi

step "Committing the payload"
tqr commit --key "$OUT/key.json" "${PAYLOAD_ARGS[@]}" ${ENCRYPT_ARGS[@]+"${ENCRYPT_ARGS[@]}"} -n regtest --ecc "$ECC" \
    --fee-rate "$FEE_RATE" -o "$OUT/plan.json" --png "$OUT/preview.png" --json \
    > "$OUT/commit.json"
COMMIT_ADDR="$(jq -r .address "$OUT/commit.json")"
MIN_SATS="$(jq -r .min_funding_sats "$OUT/commit.json")"
info "payload" "$(jq -r .payload_size "$OUT/commit.json") bytes"
info "address" "$COMMIT_ADDR"
info "min funding" "$MIN_SATS sats"
info "preview" "$OUT/preview.png"

# --- 4. fund the envelope address --------------------------------------------------

FUND_SATS=$((MIN_SATS + EXTRA_SATS))
FUND_BTC="$(sats_to_btc "$FUND_SATS")"

step "Funding $COMMIT_ADDR with $FUND_BTC BTC ($FUND_SATS sats)"
FUND_TXID="$(wcli sendtoaddress "$COMMIT_ADDR" "$FUND_BTC")"
mine 1

# Find the output that pays the envelope address and read its value from the chain.
read -r FUND_VOUT FUND_VALUE < <(
    cli getrawtransaction "$FUND_TXID" 1 \
    | jq -r --arg a "$COMMIT_ADDR" \
        '.vout[] | select(.scriptPubKey.address == $a) | "\(.n) \(.value * 100000000 | round)"'
)
[ -n "${FUND_VOUT:-}" ] || die "funding tx $FUND_TXID has no output to $COMMIT_ADDR"
[ "$FUND_VALUE" -eq "$FUND_SATS" ] || die "funded $FUND_VALUE sats, expected $FUND_SATS"
info "funding txid" "$FUND_TXID"
info "outpoint" "$FUND_TXID:$FUND_VOUT ($FUND_VALUE sats)"

# --- 5. reveal ---------------------------------------------------------------------

step "Building the reveal transaction"
REVEAL_TO="$(wcli getnewaddress)"
tqr reveal --plan "$OUT/plan.json" --key "$OUT/key.json" --to "$REVEAL_TO" \
    --utxo "$FUND_TXID:$FUND_VOUT" --amount "$FUND_VALUE" --fee-rate "$FEE_RATE" \
    -o "$OUT/reveal.hex" --json > "$OUT/reveal.json"
info "pays" "$(jq -r .output_sats "$OUT/reveal.json") sats to $REVEAL_TO"
info "fee" "$(jq -r .fee_sats "$OUT/reveal.json") sats ($(jq -r .vsize "$OUT/reveal.json") vB)"

step "Broadcasting the reveal and mining a block"
REVEAL_TXID="$(cli sendrawtransaction "$(jq -r .hex "$OUT/reveal.json")")"
[ "$REVEAL_TXID" = "$(jq -r .txid "$OUT/reveal.json")" ] \
    || die "node returned txid $REVEAL_TXID, expected $(jq -r .txid "$OUT/reveal.json")"
mine 1
info "reveal txid" "$REVEAL_TXID"
info "confirmations" "$(cli getrawtransaction "$REVEAL_TXID" 1 | jq -r .confirmations)"

# --- 6. recover the payload from the chain -----------------------------------------

step "Reading the reveal back from the chain and extracting the QR code"
cli getrawtransaction "$REVEAL_TXID" > "$OUT/reveal-from-chain.hex"
if [ "$ENCRYPT" -eq 1 ]; then
    if tqr extract --tx-file "$OUT/reveal-from-chain.hex" --no-ascii >/dev/null 2>&1; then
        die "encrypted envelope was readable without the recipient key"
    fi
    info "without key" "unreadable, as expected"
fi
tqr extract --tx-file "$OUT/reveal-from-chain.hex" ${DECRYPT_ARGS[@]+"${DECRYPT_ARGS[@]}"} --ecc "$ECC" \
    --png "$OUT/qr.png" --out "$OUT/payload.bin" --json > "$OUT/extract.json"

if cmp -s "$OUT/original.bin" "$OUT/payload.bin"; then
    info "payload match" "yes ($(wc -c < "$OUT/payload.bin") bytes)"
else
    die "extracted payload differs from the original (see $OUT/payload.bin)"
fi
info "QR code" "$OUT/qr.png"
echo
tqr extract --tx-file "$OUT/reveal-from-chain.hex" ${DECRYPT_ARGS[@]+"${DECRYPT_ARGS[@]}"} --ecc "$ECC" 2>/dev/null

step "Done"
info "files" "$OUT"
if [ "$KEEP_NODE" -eq 1 ]; then
    info "node" "still running; stop it with:"
    echo "    $BITCOIN_CLI -regtest -datadir=$DATADIR -rpcport=$RPC_PORT stop"
fi
