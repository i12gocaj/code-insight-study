"""Cliente minimo de la API v3 de VirusTotal con reintentos y control de cuota."""
from __future__ import annotations

import time
from typing import Any, Iterator

import httpx

from .config import vt_key

BASE = "https://www.virustotal.com/api/v3"


class QuotaExceeded(RuntimeError):
    pass


class VT:
    def __init__(self, key: str | None = None, timeout: float = 60.0):
        self._c = httpx.Client(
            base_url=BASE,
            headers={"x-apikey": key or vt_key(), "accept": "application/json"},
            timeout=timeout,
            follow_redirects=True,
        )

    def close(self) -> None:
        self._c.close()

    def _req(self, method: str, path: str, **kw: Any) -> httpx.Response:
        delay = 2.0
        for attempt in range(6):
            r = self._c.request(method, path, **kw)
            if r.status_code == 429:
                body = r.text
                if "QuotaExceededError" in body and "minute" not in body.lower():
                    raise QuotaExceeded(body[:300])
                time.sleep(delay)
                delay = min(delay * 2, 60)
                continue
            if r.status_code >= 500 and attempt < 5:
                time.sleep(delay)
                delay = min(delay * 2, 60)
                continue
            return r
        return r

    def get(self, path: str, **params: Any) -> dict:
        r = self._req("GET", path, params=params or None)
        if r.status_code == 404:
            return {}
        r.raise_for_status()
        return r.json()

    def file(self, sha256: str) -> dict:
        return self.get(f"/files/{sha256}").get("data", {})

    def behaviour_summary(self, sha256: str) -> dict:
        return self.get(f"/files/{sha256}/behaviour_summary").get("data", {})

    def search(self, query: str, limit: int = 300, max_items: int | None = None,
               descriptors_only: bool = False) -> Iterator[dict]:
        """Busqueda Intelligence paginada por cursor."""
        cursor = None
        seen = 0
        while True:
            params: dict[str, Any] = {"query": query, "limit": limit}
            if cursor:
                params["cursor"] = cursor
            if descriptors_only:
                params["descriptors_only"] = "true"
            j = self.get("/intelligence/search", **params)
            for item in j.get("data", []):
                yield item
                seen += 1
                if max_items and seen >= max_items:
                    return
            cursor = j.get("meta", {}).get("cursor")
            if not cursor:
                return

    def search_page(self, query: str, limit: int = 10, **extra: Any) -> dict:
        return self.get("/intelligence/search", query=query, limit=limit, **extra)

    def download(self, sha256: str) -> bytes:
        r = self._req("GET", f"/files/{sha256}/download")
        r.raise_for_status()
        return r.content

    def user(self, user_id: str) -> dict:
        return self.get(f"/users/{user_id}").get("data", {})

    def quotas(self, user_id: str) -> dict:
        return self.get(f"/users/{user_id}/overall_quotas").get("data", {})
