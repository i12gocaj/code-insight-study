"""Juez LLM con subagentes de Claude Code (sin API).

`prepare` escribe lotes JSON en data/judge/<study>/p<pass>_<judge>/batch_NNN.json; cada
subagente lee la rubrica (docs/judge_pass<N>.md) y su lote, y escribe
batch_NNN.result.jsonl. `merge` valida y carga los resultados en la tabla `judgments`.
"""
from __future__ import annotations

import json
import random

from .config import DATA, ROOT, SEED
from .db import connect

LABELS = {"malicious", "pua_grayware", "dual_use_hacktool", "benign", "indeterminate"}
CATEGORIES_INVERSE = {"payload_not_visible", "obfuscation_missed", "capability_underweighted",
                      "benign_framing", "legit_tool_abuse", "truncated_or_partial",
                      "binary_superficial", "verdict_mismatch", "definition_boundary", "other"}
CATEGORIES = {"admin_tool", "installer_updater", "legit_library_component", "security_research",
              "legit_obfuscation", "alarming_keywords", "capability_not_intent", "hallucination",
              "truncated_or_partial", "test_or_template", "definition_boundary", "verdict_mismatch",
              "other"}


def batch_dir(study: str, pass_: int, judge: str):
    from .studies import JUDGE_ALIAS
    return DATA / "judge" / JUDGE_ALIAS.get(study, study) / f"p{pass_}_{judge}"


PRIMARY = "opus"


def _todo(con, study: str, pass_: int, judge: str) -> list[dict]:
    from .resolve import nonresponse_shas
    skip = nonresponse_shas(con, study)
    if pass_ == 1:
        rows = con.execute(
            """SELECT x.sha256, x.path FROM eligibility e JOIN extracts x USING (sha256)
               LEFT JOIN judgments j ON j.study=e.study AND j.sha256=e.sha256 AND j.pass=1 AND j.judge=?
               WHERE e.study=? AND e.eligible AND x.error IS NULL AND j.sha256 IS NULL
               ORDER BY x.sha256""", [judge, study]).fetchall()
        return [{"sha256": s, "extract": str(p)} for s, p in rows if s not in skip]
    if pass_ == 3:
        # Indeterminados tras las pasadas 1 y 2 del juez principal, con anexo de contexto.
        rows = con.execute(
            """SELECT x.path, a.path, j1.sha256, j1.summary FROM judgments j1
               JOIN extracts x USING (sha256)
               JOIN annexes a ON a.study=j1.study AND a.sha256=j1.sha256 AND a.purpose='context'
               LEFT JOIN judgments j2 ON j2.study=j1.study AND j2.sha256=j1.sha256 AND j2.pass=2 AND j2.judge=j1.judge
               LEFT JOIN judgments j3 ON j3.study=j1.study AND j3.sha256=j1.sha256 AND j3.pass=3 AND j3.judge=?
               WHERE j1.study=? AND j1.pass=1 AND j1.judge=?
                 AND coalesce(j2.label, j1.label)='indeterminate' AND j3.sha256 IS NULL
               ORDER BY j1.sha256""", [judge, study, PRIMARY]).fetchall()
        return [{"sha256": s, "extract": str(x), "annex": str(a), "previous_summary": summ}
                for x, a, s, summ in rows if s not in skip]
    if pass_ == 4:
        # Revision con anexo (parte no vista de truncados o desensamblado de binarios).
        rows = con.execute(
            """SELECT x.path, a.path, a.purpose, j1.sha256, coalesce(j2.label, j1.label), j1.summary
               FROM judgments j1 JOIN extracts x USING (sha256)
               JOIN annexes a ON a.study=j1.study AND a.sha256=j1.sha256
                 AND a.purpose IN ('complement', 'disasm') AND a.n_items > 0
               LEFT JOIN judgments j2 ON j2.study=j1.study AND j2.sha256=j1.sha256 AND j2.pass=2 AND j2.judge=j1.judge
               LEFT JOIN judgments j4 ON j4.study=j1.study AND j4.sha256=j1.sha256 AND j4.pass=4 AND j4.judge=?
               WHERE j1.study=? AND j1.pass=1 AND j1.judge=? AND j4.sha256 IS NULL
                 AND coalesce(j2.label, j1.label) NOT IN ('malicious', 'indeterminate')
               ORDER BY j1.sha256""", [judge, study, PRIMARY]).fetchall()
        out = {}
        for x, a, purpose, s, lab, summ in rows:
            if s in skip:
                continue
            it = out.setdefault(s, {"sha256": s, "extract": str(x), "annexes": [],
                                    "current_label": lab, "previous_summary": summ})
            it["annexes"].append({"purpose": purpose, "path": str(a)})
        return list(out.values())
    # Pasada 2: desacuerdo con Code Insight. En fp (y gold), lo que la pasada 1 no considera
    # malicioso y Code Insight si; en inverse, lo que la pasada 1 considera malicioso y Code
    # Insight no.
    cond = ("j1.label = 'malicious'" if study == "inverse"
            else "j1.label <> 'malicious' AND f.ci_verdict = 'malicious'")
    rows = con.execute(
        f"""SELECT x.sha256, x.path, f.ci_analysis, j1.label, j1.summary
           FROM judgments j1 JOIN extracts x USING (sha256) JOIN files f USING (sha256)
           LEFT JOIN judgments j2 ON j2.study=j1.study AND j2.sha256=j1.sha256 AND j2.pass=2 AND j2.judge=j1.judge
           WHERE j1.study=? AND j1.pass=1 AND j1.judge=? AND {cond}
             AND j2.sha256 IS NULL
           ORDER BY x.sha256""", [study, judge]).fetchall()
    return [{"sha256": s, "extract": str(p), "code_insight_analysis": ci,
             "pass1_label": lab, "pass1_summary": summ} for s, p, ci, lab, summ in rows]


def prepare(study: str, pass_: int, judge: str, batch_size: int = 10, subset: float = 1.0) -> list:
    con = connect()
    items = _todo(con, study, pass_, judge)
    con.close()
    if subset < 1.0:
        rng = random.Random(SEED + pass_)
        items = sorted(rng.sample(items, round(len(items) * subset)), key=lambda i: i["sha256"])
    d = batch_dir(study, pass_, judge)
    d.mkdir(parents=True, exist_ok=True)
    existing = sorted(d.glob("batch_*.json"))
    pending = {i["sha256"] for b in existing if not b.with_suffix(".result.jsonl").exists()
               for i in json.loads(b.read_text())["items"]}
    items = [i for i in items if i["sha256"] not in pending]
    start = len(existing)
    out = []
    for k in range(0, len(items), batch_size):
        p = d / f"batch_{start + k // batch_size:04d}.json"
        p.write_text(json.dumps({
            "study": d.parent.name, "pass": pass_, "judge": judge,
            "rubric": str(ROOT / "docs" / (f"judge_pass{pass_}_inverse.md"
                                           if study == "inverse" and pass_ == 2
                                           else f"judge_pass{pass_}.md")),
            "result_path": str(p.with_suffix(".result.jsonl")),
            "items": items[k:k + batch_size]}, ensure_ascii=False, indent=1))
        out.append(str(p))
    print(f"{len(items)} muestras en {len(out)} lotes nuevos en {d}")
    for p in out:
        print(p)
    return out


def _validate(pass_: int, r: dict, study: str = "fp") -> str | None:
    if not isinstance(r.get("sha256"), str) or len(r["sha256"]) != 64:
        return "sha256"
    if pass_ == 1:
        if r.get("label") not in LABELS:
            return f"label {r.get('label')}"
        try:
            c = float(r.get("confidence"))
        except (TypeError, ValueError):
            return "confidence"
        if not 0 <= c <= 1:
            return "confidence rango"
    elif pass_ == 3:
        if r.get("label") not in LABELS - {"indeterminate"}:
            return f"label {r.get('label')}"
        if r.get("basis") not in {"directo", "contextual", "debil"}:
            return f"basis {r.get('basis')}"
        try:
            c = float(r.get("confidence"))
        except (TypeError, ValueError):
            return "confidence"
        if not 0 <= c <= 1:
            return "confidence rango"
    elif pass_ == 4:
        if r.get("revised") not in (LABELS - {"indeterminate"}) | {None}:
            return f"revised {r.get('revised')}"
        try:
            c = float(r.get("confidence"))
        except (TypeError, ValueError):
            return "confidence"
    else:
        cats = CATEGORIES_INVERSE if study == "inverse" else CATEGORIES
        if r.get("category") not in cats:
            return f"category {r.get('category')}"
        if r.get("secondary") not in cats | {None}:
            return f"secondary {r.get('secondary')}"
        if r.get("p1_revised") not in LABELS | {None}:
            return f"p1_revised {r.get('p1_revised')}"
    return None


def merge(study: str, pass_: int, judge: str) -> None:
    con = connect()
    d = batch_dir(study, pass_, judge)
    loaded, bad, missing = 0, [], []
    for b in sorted(d.glob("batch_*.json")):
        expected = {i["sha256"] for i in json.loads(b.read_text())["items"]}
        rp = b.with_suffix(".result.jsonl")
        if not rp.exists():
            missing += sorted(expected)
            continue
        got = set()
        for n, line in enumerate(rp.read_text().splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                bad.append(f"{rp.name}:{n} json")
                continue
            err = _validate(pass_, r, study)
            if err or r["sha256"] not in expected:
                bad.append(f"{rp.name}:{n} {err or 'sha256 fuera de lote'}")
                continue
            got.add(r["sha256"])
            if pass_ in (1, 3):
                vals = [study, r["sha256"], pass_, judge, r["label"], float(r["confidence"]),
                        r.get("basis"), None, r.get("summary"),
                        json.dumps(r.get("evidence") or []), json.dumps(r)]
            elif pass_ == 4:
                vals = [study, r["sha256"], 4, judge, r.get("revised"), float(r["confidence"]),
                        None, None, r.get("reason"), json.dumps(r.get("evidence") or []),
                        json.dumps(r)]
            else:
                vals = [study, r["sha256"], 2, judge, r.get("p1_revised"), None, r["category"],
                        r.get("secondary"), r.get("ci_error"), json.dumps([r.get("fix_hint")]),
                        json.dumps(r)]
            con.execute("""INSERT OR REPLACE INTO judgments
                (study, sha256, pass, judge, label, confidence, category, secondary, summary, evidence, raw)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", vals)
            loaded += 1
        missing += sorted(expected - got)
    con.close()
    print(f"cargados {loaded}; invalidos {len(bad)}; sin resultado {len(missing)}")
    for x in bad[:20]:
        print("  invalido:", x)
