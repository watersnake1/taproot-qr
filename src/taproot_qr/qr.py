"""QR code rendering (via ``qrcode``) and optional decoding (via OpenCV).

The chain stores the QR *payload*, not the image. Rendering is
deterministic for a given payload, error-correction level, version and
mask, so a reader can regenerate the code.
"""

from __future__ import annotations

import io
from typing import Optional

ECC_LEVELS = ("L", "M", "Q", "H")


def _qrcode():
    try:
        import qrcode  # noqa: F401
        import qrcode.constants
    except ImportError as e:  # pragma: no cover
        raise SystemExit("the 'qrcode' package is required: pip install 'qrcode[pil]'") from e
    return qrcode


def make_qr(payload: bytes, ecc: str = "M", version: Optional[int] = None):
    """Build a QR code for ``payload``. Raises ValueError if it does not fit."""
    qrcode = _qrcode()
    from qrcode.exceptions import DataOverflowError

    levels = {
        "L": qrcode.constants.ERROR_CORRECT_L,
        "M": qrcode.constants.ERROR_CORRECT_M,
        "Q": qrcode.constants.ERROR_CORRECT_Q,
        "H": qrcode.constants.ERROR_CORRECT_H,
    }
    if ecc not in levels:
        raise ValueError(f"error correction must be one of {', '.join(ECC_LEVELS)}")
    qr = qrcode.QRCode(version=version, error_correction=levels[ecc], border=4, box_size=10)
    qr.add_data(payload)
    try:
        qr.make(fit=version is None)
    except (DataOverflowError, ValueError):
        # qrcode raises DataOverflowError, or ValueError("Invalid version")
        # when the data would need a version above 40.
        raise ValueError(
            f"{len(payload)} bytes do not fit in a QR code at error-correction level {ecc} "
            "(the binary maximum is 2953 bytes at level L)"
        )
    if qr.version > 40:
        raise ValueError(f"payload does not fit in a QR code at level {ecc}")
    return qr


def save_png(qr, path: str) -> None:
    qr.make_image(fill_color="black", back_color="white").save(path)


def to_ascii(qr) -> str:
    buf = io.StringIO()
    qr.print_ascii(out=buf, invert=True)
    return buf.getvalue()


def decode_image(path: str) -> bytes:
    """Read a QR code from an image file and return its payload bytes.

    Requires ``opencv-python-headless`` (``pip install taproot-qr[image]``).
    OpenCV returns the payload as text, so this suits QR codes holding text
    or URLs; for arbitrary binary data, pass the raw bytes with --file.
    """
    try:
        import cv2
    except ImportError as e:
        raise SystemExit(
            "reading QR images needs OpenCV: pip install opencv-python-headless "
            "(or pip install 'taproot-qr[image]')"
        ) from e
    img = cv2.imread(path)
    if img is None:
        raise ValueError(f"could not read image {path!r}")
    data, points, _ = cv2.QRCodeDetector().detectAndDecode(img)
    if points is None or not data:
        raise ValueError(f"no QR code found in {path!r}")
    return data.encode("utf-8")
