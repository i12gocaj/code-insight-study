"""Recogida de metadatos de VT por sha256 y evaluacion de elegibilidad."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from .studies import MIN_ENGINES, Study
from .vt import VT

DROP_ATTRS = {"last_analysis_results"}


def _ts(v):
    return datetime.fromtimestamp(v, tz=timezone.utc).replace(tzinfo=None) if v else None


def code_insight(attrs: dict) -> tuple[str | None, str | None]:
    for r in attrs.get("crowdsourced_ai_results") or []:
        if r.get("source") == "palm" and r.get("category") == "code_insight":
            return r.get("verdict"), r.get("analysis")
    return None, None


def file_row(sha256: str, attrs: dict) -> dict:
    st = attrs.get("last_analysis_stats") or {}
    sig = attrs.get("signature_info") or {}
    gti = attrs.get("gti_assessment") or {}
    verdict, analysis = code_insight(attrs)
    signer = sig.get("signers") or sig.get("signers details") or None
    return {
        "sha256": sha256,
        "type_tag": attrs.get("type_tag"),
        "type_description": attrs.get("type_description"),
        "magic": attrs.get("magic"),
        "size": attrs.get("size"),
        "first_submission_date": _ts(attrs.get("first_submission_date")),
        "last_analysis_date": _ts(attrs.get("last_analysis_date")),
        "av_malicious": st.get("malicious", 0),
        "av_suspicious": st.get("suspicious", 0),
        "av_undetected": st.get("undetected", 0),
        "av_harmless": st.get("harmless", 0),
        "engines_analyzed": sum(st.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless")),
        "ci_verdict": verdict,
        "ci_analysis": analysis,
        "times_submitted": attrs.get("times_submitted"),
        "unique_sources": attrs.get("unique_sources"),
        "signed": bool(sig.get("verified") == "Signed" or sig.get("signers")),
        "signer": json.dumps(signer, default=str) if signer else None,
        "trusted_verdict": json.dumps(attrs.get("trusted_verdict")) if attrs.get("trusted_verdict") else None,
        "gti_verdict": (gti.get("verdict") or {}).get("value"),
        "gti_score": (gti.get("threat_score") or {}).get("value"),
        "names": json.dumps((attrs.get("names") or [])[:50]),
        "tags": json.dumps(attrs.get("tags") or []),
        "sandbox_verdicts": json.dumps(attrs.get("sandbox_verdicts") or {}),
        "yara": json.dumps([
            {k: y.get(k) for k in ("rule_name", "ruleset_name", "source", "author")}
            for y in attrs.get("crowdsourced_yara_results") or []]),
        "sigma": json.dumps(attrs.get("sigma_analysis_stats") or {}),
        "ids": json.dumps(attrs.get("crowdsourced_ids_stats") or {}),
        "attrs": json.dumps({k: v for k, v in attrs.items() if k not in DROP_ATTRS}, default=str),
    }


def eligibility(study: Study, row: dict) -> tuple[bool, str]:
    if row["ci_verdict"] is None and study.ci_verdict != "any":
        return False, "sin_code_insight"
    if study.ci_verdict != "any" and row["ci_verdict"] != study.ci_verdict:
        return False, f"ci_{row['ci_verdict']}"
    if not study.av_ok(row["av_malicious"], row["av_suspicious"]):
        return False, f"av_{row['av_malicious']}_{row['av_suspicious']}"
    if row["engines_analyzed"] < MIN_ENGINES:
        return False, f"pocos_motores_{row['engines_analyzed']}"
    if study.pe_machines:
        try:
            mt = (json.loads(row.get("attrs") or "{}").get("pe_info") or {}).get("machine_type")
        except (TypeError, ValueError):
            mt = None
        if mt not in study.pe_machines:
            return False, f"arquitectura_{mt}"
    fs = row["first_submission_date"]
    if fs is None or not (study.start <= fs.date() <= study.end):
        return False, "fuera_de_ventana"
    return True, "ok"


def collect_one(con, vt: VT, study: Study, sha256: str) -> tuple[bool, str]:
    """Descarga el objeto (si no esta), lo guarda y evalua elegibilidad."""
    have = con.execute("SELECT 1 FROM files WHERE sha256 = ?", [sha256]).fetchone()
    if not have:
        data = vt.file(sha256)
        if not data:
            con.execute("INSERT OR REPLACE INTO eligibility VALUES (?, ?, false, 'no_encontrado')",
                        [study.name, sha256])
            return False, "no_encontrado"
        row = file_row(sha256, data.get("attributes", {}))
        cols = ", ".join(row)
        con.execute(f"INSERT OR REPLACE INTO files ({cols}) VALUES ({', '.join('?' * len(row))})",
                    list(row.values()))
    r = con.execute("SELECT * FROM files WHERE sha256 = ?", [sha256]).fetchdf().iloc[0].to_dict()
    r["first_submission_date"] = r["first_submission_date"].to_pydatetime() if r["first_submission_date"] is not None else None
    ok, reason = eligibility(study, r)
    con.execute("INSERT OR REPLACE INTO eligibility VALUES (?, ?, ?, ?)", [study.name, sha256, ok, reason])
    return ok, reason
