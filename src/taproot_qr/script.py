"""Tapscript construction/parsing and the taproot-qr data envelope.

Leaf script layout::

    <32-byte x-only pubkey> OP_CHECKSIG
    OP_FALSE OP_IF
      "tqr"            # protocol tag
      OP_1 | OP_2      # envelope version: 1 = plaintext, 2 = encrypted (see ecies.py)
      <chunk 1>        # payload, split into pushes of <= 520 bytes
      <chunk 2>
      ...
    OP_ENDIF

The OP_FALSE OP_IF ... OP_ENDIF block never executes, so the pushes inside
it are inert data. OP_CHECKSIG before it means only the holder of the key
can spend the output; anyone can read the payload once it is spent.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator, List, Optional, Tuple, Union

OP_0 = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1NEGATE = 0x4F
OP_1 = 0x51
OP_16 = 0x60
OP_IF = 0x63
OP_ENDIF = 0x68
OP_CHECKSIG = 0xAC

MAX_PUSH = 520  # MAX_SCRIPT_ELEMENT_SIZE

ENVELOPE_TAG = b"tqr"
ENVELOPE_PLAIN = 1
ENVELOPE_ENCRYPTED = 2


def push_data(data: bytes) -> bytes:
    """Minimal push encoding of ``data``."""
    n = len(data)
    if n > MAX_PUSH:
        raise ValueError(f"push of {n} bytes exceeds the {MAX_PUSH}-byte limit")
    if n == 0:
        return bytes([OP_0])
    if n == 1 and 1 <= data[0] <= 16:
        return bytes([OP_1 + data[0] - 1])
    if n == 1 and data[0] == 0x81:
        return bytes([OP_1NEGATE])
    if n < OP_PUSHDATA1:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    return bytes([OP_PUSHDATA2]) + n.to_bytes(2, "little") + data


def chunk(data: bytes, size: int = MAX_PUSH) -> List[bytes]:
    return [data[i:i + size] for i in range(0, len(data), size)] or [b""]


Op = Tuple[int, Optional[bytes]]  # (opcode, pushed data or None)


def iter_script(script: bytes) -> Iterator[Op]:
    """Yield (opcode, data). ``data`` is the pushed bytes for push opcodes
    (including OP_0 -> b"" and OP_1..OP_16 -> their small-int byte)."""
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if 0x01 <= op <= 0x4B:
            size = op
        elif op == OP_PUSHDATA1:
            if i + 1 > n:
                raise ValueError("truncated OP_PUSHDATA1")
            size = script[i]
            i += 1
        elif op == OP_PUSHDATA2:
            if i + 2 > n:
                raise ValueError("truncated OP_PUSHDATA2")
            size = int.from_bytes(script[i:i + 2], "little")
            i += 2
        elif op == OP_PUSHDATA4:
            if i + 4 > n:
                raise ValueError("truncated OP_PUSHDATA4")
            size = int.from_bytes(script[i:i + 4], "little")
            i += 4
        elif op == OP_0:
            yield op, b""
            continue
        elif OP_1 <= op <= OP_16:
            yield op, bytes([op - OP_1 + 1])
            continue
        elif op == OP_1NEGATE:
            yield op, b"\x81"
            continue
        else:
            yield op, None
            continue
        if i + size > n:
            raise ValueError("push extends past end of script")
        yield op, script[i:i + size]
        i += size


def build_envelope_script(pubkey: bytes, payload: bytes, version: int = ENVELOPE_PLAIN) -> bytes:
    if version not in (ENVELOPE_PLAIN, ENVELOPE_ENCRYPTED):
        raise ValueError(f"unknown envelope version {version}")
    if len(pubkey) != 32:
        raise ValueError("pubkey must be a 32-byte x-only key")
    script = push_data(pubkey) + bytes([OP_CHECKSIG, OP_0, OP_IF])
    script += push_data(ENVELOPE_TAG)
    script += push_data(bytes([version]))
    for part in chunk(payload):
        script += push_data(part)
    script += bytes([OP_ENDIF])
    return script


@dataclass
class Envelope:
    version: int
    payload: bytes


def find_envelopes(script: bytes) -> List[Envelope]:
    """Find every taproot-qr envelope in a tapscript.

    Looks for ``OP_0 OP_IF "tqr" <version> <data...> OP_ENDIF`` anywhere in
    the script, so it does not depend on what comes before the envelope.
    """
    try:
        ops = list(iter_script(script))
    except ValueError:
        return []
    found: List[Envelope] = []
    i = 0
    while i + 3 < len(ops):
        if (ops[i] == (OP_0, b"") and ops[i + 1][0] == OP_IF
                and ops[i + 2][1] == ENVELOPE_TAG):
            version_data = ops[i + 3][1]
            j = i + 4
            parts: List[bytes] = []
            ok = version_data is not None and len(version_data) == 1
            while ok and j < len(ops) and ops[j][0] != OP_ENDIF:
                if ops[j][1] is None:  # a non-push opcode inside the envelope
                    ok = False
                    break
                parts.append(ops[j][1])
                j += 1
            if ok and j < len(ops):
                found.append(Envelope(version_data[0], b"".join(parts)))
                i = j + 1
                continue
        i += 1
    return found


def script_to_asm(script: bytes) -> str:
    names = {OP_0: "OP_0", OP_IF: "OP_IF", OP_ENDIF: "OP_ENDIF", OP_CHECKSIG: "OP_CHECKSIG"}
    out: List[str] = []
    for op, data in iter_script(script):
        if op in names:
            out.append(names[op])
        elif OP_1 <= op <= OP_16:
            out.append(f"OP_{op - OP_1 + 1}")
        elif data is not None:
            out.append(data.hex() if len(data) <= 40 else f"<{len(data)} bytes>")
        else:
            out.append(f"OP_UNKNOWN_{op:#04x}")
    return " ".join(out)
