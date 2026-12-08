"""Reanalisis en VT de las muestras juzgadas: validacion externa del juez.

request(): POST /files/{sha}/analyse para cada muestra juzgada (una sola vez por muestra).
collect(): GET /analyses/{id}; cuando el analisis termina guarda sus stats y los motores que
detectan, mas el veredicto de Code Insight y la etiqueta de amenaza actuales del fichero.

Aviso: el reanalisis crea un analisis nuevo, visible en la ficha publica de cada fichero.
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from .collect import code_insight
from .db import connect
from .judge import PRIMARY
from .vt import VT

SCHEMA = """
CREATE TABLE IF NOT EXISTS rescan (
    sha256 TEXT PRIMARY KEY, requested_at TIMESTAMP, analysis_id TEXT, http_status INTEGER,
    status TEXT, completed_at TIMESTAMP, av_malicious INTEGER, av_suspicious INTEGER,
    engines INTEGER, detections JSON, ci_verdict TEXT, threat_label TEXT
);
"""


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _con():
    con = connect()
    con.execute(SCHEMA)
    return con


def _targets(con, study: str) -> list[str]:
    return [r[0] for r in con.execute(
        """SELECT DISTINCT e.sha256 FROM eligibility e JOIN judgments j
           ON j.study=e.study AND j.sha256=e.sha256 AND j.pass=1 AND j.judge=?
           LEFT JOIN rescan r ON r.sha256=e.sha256
           WHERE e.study=? AND e.eligible AND (r.sha256 IS NULL OR r.analysis_id IS NULL)""",
        [PRIMARY, study]).fetchall()]


def request(study: str, workers: int = 8) -> None:
    con = _con()
    shas = _targets(con, study)
    vt = VT()

    def one(sha):
        try:
            r = vt._req("POST", f"/files/{sha}/analyse")
            aid = r.json().get("data", {}).get("id") if r.status_code == 200 else None
            return sha, r.status_code, aid
        except Exception:  # noqa: BLE001
            return sha, None, None

    ok = 0
    with ThreadPoolExecutor(workers) as ex:
        for sha, code, aid in ex.map(one, shas):
            con.execute("INSERT OR REPLACE INTO rescan (sha256, requested_at, analysis_id, "
                        "http_status, status) VALUES (?, ?, ?, ?, ?)",
                        [sha, _now(), aid, code, "queued" if aid else "error"])
            ok += aid is not None
    print(f"reanalisis pedidos {ok} de {len(shas)}")
    con.close()
    vt.close()


def collect(study: str, workers: int = 8) -> None:
    con = _con()
    rows = con.execute("SELECT sha256, analysis_id FROM rescan WHERE analysis_id IS NOT NULL "
                       "AND status <> 'completed'").fetchall()
    vt = VT()

    def one(row):
        sha, aid = row
        try:
            a = vt.get(f"/analyses/{aid}").get("data", {}).get("attributes", {})
            if a.get("status") != "completed":
                return sha, a.get("status") or "unknown", None, None
            f = vt.file(sha).get("attributes", {})
            return sha, "completed", a, f
        except Exception:  # noqa: BLE001
            return sha, "error", None, None

    done = 0
    pending = 0
    with ThreadPoolExecutor(workers) as ex:
        for sha, status, a, f in ex.map(one, rows):
            if status != "completed":
                con.execute("UPDATE rescan SET status=? WHERE sha256=?", [status, sha])
                pending += 1
                continue
            s = a.get("stats", {})
            engines = sum(s.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless"))
            dets = {eng: r.get("result") for eng, r in (a.get("results") or {}).items()
                    if r.get("category") in ("malicious", "suspicious")}
            ptc = (f.get("popular_threat_classification") or {}).get("suggested_threat_label")
            con.execute("""UPDATE rescan SET status='completed', completed_at=?, av_malicious=?,
                           av_suspicious=?, engines=?, detections=?, ci_verdict=?, threat_label=?
                           WHERE sha256=?""",
                        [_now(), s.get("malicious", 0), s.get("suspicious", 0), engines,
                         json.dumps(dets), code_insight(f)[0], ptc, sha])
            done += 1
    total = con.execute("SELECT count(*) FROM rescan WHERE status='completed'").fetchone()[0]
    print(f"completados ahora {done}; pendientes {pending}; completados en total {total}")
    con.close()
    vt.close()
