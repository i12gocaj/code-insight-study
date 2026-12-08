"""Descarga de muestras elegibles. Se guardan comprimidas (gzip) y en solo lectura.

Nunca se escriben en claro ni se ejecutan. Se leen en memoria con `load()`.
"""
from __future__ import annotations

import gzip
import hashlib
import os

from .config import SAMPLES
from .db import connect
from .vt import VT


def sample_path(sha256: str):
    return SAMPLES / sha256[:2] / f"{sha256}.gz"


def load(sha256: str) -> bytes:
    with gzip.open(sample_path(sha256), "rb") as f:
        return f.read()


def run(study: str, limit: int | None = None) -> None:
    SAMPLES.mkdir(parents=True, exist_ok=True)
    os.chmod(SAMPLES, 0o700)
    con = connect()
    todo = [r[0] for r in con.execute(
        """SELECT e.sha256 FROM eligibility e
           LEFT JOIN downloads d ON d.sha256 = e.sha256 AND d.ok
           WHERE e.study = ? AND e.eligible AND d.sha256 IS NULL ORDER BY e.sha256""",
        [study]).fetchall()]
    if limit:
        todo = todo[:limit]
    vt = VT()
    ok_n = 0
    for sha in todo:
        try:
            raw = vt.download(sha)
            if hashlib.sha256(raw).hexdigest() != sha:
                raise ValueError("sha256 no coincide")
            p = sample_path(sha)
            p.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(p.parent, 0o700)
            tmp = p.with_suffix(".tmp")
            with gzip.open(tmp, "wb") as f:
                f.write(raw)
            os.chmod(tmp, 0o400)
            tmp.replace(p)
            con.execute("INSERT OR REPLACE INTO downloads (sha256, path, size, ok, error) VALUES (?, ?, ?, true, NULL)",
                        [sha, str(p), len(raw)])
            ok_n += 1
        except Exception as e:  # noqa: BLE001
            con.execute("INSERT OR REPLACE INTO downloads (sha256, path, size, ok, error) VALUES (?, NULL, NULL, false, ?)",
                        [sha, str(e)[:300]])
    print(f"descargadas {ok_n} de {len(todo)}")
    con.close()
    vt.close()
