"""Tiny Esplora REST client (mempool.space, blockstream.info, self-hosted)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

USER_AGENT = "taproot-qr"


class EsploraError(RuntimeError):
    pass


class Esplora:
    def __init__(self, base_url: str, timeout: float = 30.0):
        self.base = base_url.rstrip("/")
        self.timeout = timeout

    def _request(self, path: str, data: bytes | None = None) -> bytes:
        req = urllib.request.Request(
            self.base + path,
            data=data,
            headers={"User-Agent": USER_AGENT, "Content-Type": "text/plain"},
            method="POST" if data is not None else "GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace").strip()
            raise EsploraError(f"{self.base}{path}: HTTP {e.code}: {body}") from e
        except urllib.error.URLError as e:
            raise EsploraError(f"{self.base}{path}: {e.reason}") from e

    def get_json(self, path: str):
        return json.loads(self._request(path))

    def tx_hex(self, txid: str) -> str:
        return self._request(f"/tx/{txid}/hex").decode().strip()

    def tx(self, txid: str) -> dict:
        return self.get_json(f"/tx/{txid}")

    def address_utxos(self, address: str) -> list:
        return self.get_json(f"/address/{address}/utxo")

    def fee_estimates(self) -> dict:
        return self.get_json("/fee-estimates")

    def broadcast(self, tx_hex: str) -> str:
        return self._request("/tx", tx_hex.encode()).decode().strip()
