"""Fase 0: verificar campos, operadores de busqueda y cuotas antes de muestrear.

No descarga muestras ni imprime contenido de ficheros: solo estructura y recuentos.
"""
from __future__ import annotations

import json
from collections import Counter

import httpx

from .config import vt_key
from .vt import VT

# Candidatos de operador para filtrar solo Code Insight. Se prueba cual responde.
OPERATOR_CANDIDATES = [
    "crowdsourced_ai_verdict:malicious",
    "codeinsight_verdict:malicious",
    "code_insight_verdict:malicious",
    "codeinsight:malicious",
    "palm_verdict:malicious",
    "gemini_verdict:malicious",
]


def _probe_operator(vt: VT, op: str) -> dict:
    try:
        j = vt.search_page(f"{op} p:0", limit=10)
    except httpx.HTTPStatusError as e:
        return {"op": op, "error": e.response.status_code, "msg": e.response.text[:200]}
    data = j.get("data", [])
    return {"op": op, "hits_page": len(data), "meta_keys": sorted(j.get("meta", {}).keys()),
            "meta": {k: v for k, v in j.get("meta", {}).items() if k != "cursor"}}


def _ai_fields(attrs: dict) -> dict:
    return {k: v for k, v in attrs.items() if "ai" in k.lower().split("_") or "insight" in k.lower()}


def run() -> None:
    vt = VT()
    out: dict = {}

    # Cuotas (la API admite la propia clave como id de usuario).
    key = vt_key()
    try:
        q = vt.quotas(key)
        out["quotas"] = q
    except httpx.HTTPStatusError as e:
        out["quotas_error"] = e.response.status_code
    try:
        u = vt.user(key)
        out["user_privileges"] = sorted(
            k for k, v in u.get("attributes", {}).get("privileges", {}).items()
            if isinstance(v, dict) and v.get("granted"))
    except httpx.HTTPStatusError as e:
        out["user_error"] = e.response.status_code

    # Operadores de busqueda.
    out["operators"] = [_probe_operator(vt, op) for op in OPERATOR_CANDIDATES]

    # Estructura de los resultados de IA en objetos reales.
    j = vt.search_page("crowdsourced_ai_verdict:malicious p:0", limit=20)
    sources: Counter = Counter()
    verdicts: Counter = Counter()
    result_keys: Counter = Counter()
    ai_attr_names: Counter = Counter()
    types: Counter = Counter()
    example = None
    for item in j.get("data", []):
        a = item.get("attributes", {})
        types[a.get("type_tag") or a.get("type_description")] += 1
        for name in _ai_fields(a):
            ai_attr_names[name] += 1
        for r in a.get("crowdsourced_ai_results", []) or []:
            sources[r.get("source")] += 1
            verdicts[r.get("verdict")] += 1
            result_keys.update(r.keys())
            if example is None:
                example = {k: (v if k != "analysis" else f"<{len(v or '')} chars>")
                           for k, v in r.items()}
        out.setdefault("stats_example", a.get("last_analysis_stats"))
    out["ai_attr_names"] = dict(ai_attr_names)
    out["ai_sources"] = dict(sources)
    out["ai_verdicts"] = dict(verdicts)
    out["ai_result_keys"] = dict(result_keys)
    out["ai_result_example"] = example
    out["types_first_page"] = dict(types)

    # Valores de veredicto alternativos.
    for v in ("benign", "suspicious", "undetected"):
        out.setdefault("verdict_values", {})[v] = _probe_operator(
            vt, f"crowdsourced_ai_verdict:{v}").get("hits_page")

    vt.close()
    print(json.dumps(out, indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__":
    run()
