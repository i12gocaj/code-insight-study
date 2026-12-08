"""Muestreo estratificado: tipo de fichero x semana de primera subida.

1. Para cada estrato se estima el tamano por semana (total_hits de VT).
2. El objetivo del estrato se reparte entre semanas en proporcion a ese tamano.
3. Para cada hueco: dia aleatorio de la semana, orden aleatorio (asc/desc) y un id aleatorio
   de la primera pagina (300) de ese dia. Se recoge el objeto y se comprueba elegibilidad;
   si no es elegible (indice con retraso, pocos motores...) se sigue sacando.
"""
from __future__ import annotations

import random
import zlib
from datetime import date, timedelta

from .collect import collect_one
from .config import SEED
from .db import connect
from .studies import STUDIES, Study, type_clause
from .vt import VT

PAGE = 300
MAX_TRIES_PER_SLOT = 8


def _weeks(study: Study) -> list[tuple[date, date]]:
    out, d = [], study.start
    while d <= study.end:
        e = min(d + timedelta(days=6), study.end)
        out.append((d, e))
        d = e + timedelta(days=1)
    return out


def _window(a: date, b: date) -> str:
    return f"fs:{a.isoformat()}T00:00:00+ fs:{b.isoformat()}T23:59:59-"


def stratum_query(study: Study, stratum: str) -> str:
    return f"{study.base_query} {type_clause(study.strata[stratum])}"


def count_weeks(con, vt: VT, study: Study, stratum: str, refresh: bool = False) -> int:
    have = con.execute("SELECT count(*) FROM week_counts WHERE study=? AND stratum=?",
                       [study.name, stratum]).fetchone()[0]
    if not have or refresh:
        q = stratum_query(study, stratum)
        for a, b in _weeks(study):
            j = vt.search_page(f"{q} {_window(a, b)}", limit=1, descriptors_only="true")
            n = int(j.get("meta", {}).get("total_hits") or 0)
            con.execute("INSERT OR REPLACE INTO week_counts VALUES (?, ?, ?, ?)",
                        [study.name, stratum, a, n])
    total = con.execute("SELECT sum(n_est) FROM week_counts WHERE study=? AND stratum=?",
                        [study.name, stratum]).fetchone()[0] or 0
    return int(total)


def _allocate(counts: list[int], n: int) -> list[int]:
    total = sum(counts)
    if total == 0:
        return [0] * len(counts)
    n = min(n, total)
    raw = [c * n / total for c in counts]
    alloc = [int(x) for x in raw]
    rest = sorted(range(len(raw)), key=lambda i: raw[i] - alloc[i], reverse=True)
    for i in rest[: n - sum(alloc)]:
        alloc[i] += 1
    return alloc


def draw(study_name: str, stratum: str, target: int, log=print) -> dict:
    study = STUDIES[study_name]
    con = connect()
    vt = VT()
    rng = random.Random(SEED + zlib.crc32(f"{study_name}/{stratum}".encode()))
    n_est = count_weeks(con, vt, study, stratum)
    con.execute("INSERT OR REPLACE INTO strata VALUES (?, ?, ?, ?, ?)",
                [study.name, stratum, stratum_query(study, stratum), n_est, target])
    weeks = con.execute(
        "SELECT week_start, n_est FROM week_counts WHERE study=? AND stratum=? ORDER BY week_start",
        [study.name, stratum]).fetchall()
    alloc = _allocate([n for _, n in weeks], target)
    pages: dict = {}
    stats = {"stratum": stratum, "n_est": n_est, "target": target, "eligible": 0,
             "drawn": 0, "excluded": {}}

    for (ws, _n), want in zip(weeks, alloc):
        we = min(ws + timedelta(days=6), study.end)
        have = con.execute(
            """SELECT count(*) FROM candidates c JOIN eligibility e USING (study, sha256)
               WHERE c.study=? AND c.stratum=? AND e.eligible AND c.day BETWEEN ? AND ?""",
            [study.name, stratum, ws, we]).fetchone()[0]
        tries = 0
        while have < want and tries < want * MAX_TRIES_PER_SLOT:
            tries += 1
            day = ws + timedelta(days=rng.randint(0, (we - ws).days))
            order = rng.choice(["first_submission_date-", "first_submission_date+"])
            key = (day, order)
            if key not in pages:
                q = f"{stratum_query(study, stratum)} {_window(day, day)}"
                j = vt.search_page(q, limit=PAGE, descriptors_only="true", order=order)
                pages[key] = [d["id"] for d in j.get("data", [])]
            pool = [s for s in pages[key] if not con.execute(
                "SELECT 1 FROM candidates WHERE study=? AND sha256=?", [study.name, s]).fetchone()]
            if study.fresh:
                pool = [s for s in pool if not con.execute(
                    "SELECT 1 FROM candidates WHERE study<>? AND sha256=?", [study.name, s]).fetchone()]
            if not pool:
                continue
            sha = rng.choice(pool)
            con.execute("INSERT INTO candidates (study, sha256, stratum, day, search_order) VALUES (?, ?, ?, ?, ?)",
                        [study.name, sha, stratum, day, order])
            stats["drawn"] += 1
            ok, reason = collect_one(con, vt, study, sha)
            if ok:
                have += 1
            else:
                stats["excluded"][reason.split("_")[0]] = stats["excluded"].get(reason.split("_")[0], 0) + 1
        stats["eligible"] += have

    con.close()
    vt.close()
    log(stats)
    return stats
