"""Fase 2: estudio inverso (Code Insight dice benigno y 10 o mas AV dicen malicioso).

Lectura de las etiquetas del juez en este estudio:
- malicious: Code Insight se equivoco (falso negativo de Code Insight).
- benign: acierta Code Insight; las detecciones AV son falsos positivos.
- pua_grayware / dual_use_hacktool: zona gris (depende de la definicion).
"""
from __future__ import annotations

import json

import pandas as pd

from .analyze import _generic, load, rates, wilson
from .config import REPORTS
from .db import connect

STUDY = "inverse"
NAMES = {"TP": "Malicioso (Code Insight falla: falso negativo)",
         "FP": "Benigno (acierta Code Insight; FP de los AV)",
         "GRAY": "Zona gris (PUA, dual-use)", "INDET": "Indeterminado"}
CAT_ES = {
    "payload_not_visible": "Carga no visible (cifrada, empaquetada, descargada)",
    "obfuscation_missed": "Ofuscación no resuelta",
    "capability_underweighted": "Ve el comportamiento pero lo da por legítimo",
    "benign_framing": "Se cree el disfraz (comentarios, nombres, textos)",
    "legit_tool_abuse": "Herramienta legítima usada con fin malicioso",
    "truncated_or_partial": "Input truncado o parcial",
    "binary_superficial": "Binario: describe estructura, no comportamiento",
    "verdict_mismatch": "Veredicto incoherente con su propia explicación",
    "definition_boundary": "Frontera de definición (PUA, hacktool)",
    "other": "Otro",
}


def pct(x) -> str:
    return "n/d" if x is None or x != x else f"{100 * x:.1f}%"


def _threat(attrs) -> tuple[str | None, str | None]:
    try:
        a = json.loads(attrs) if isinstance(attrs, str) else (attrs or {})
    except (TypeError, ValueError):
        return None, None
    p = a.get("popular_threat_classification") or {}
    cat = (p.get("popular_threat_category") or [{}])[0].get("value")
    return p.get("suggested_threat_label"), cat


def analyze() -> dict:
    con = connect()
    con.execute("CREATE TABLE IF NOT EXISTS recheck (sha256 TEXT PRIMARY KEY, checked_at TIMESTAMP, last_analysis_date TIMESTAMP, av_malicious INTEGER, av_suspicious INTEGER, engines INTEGER, ci_verdict TEXT, threat_label TEXT)")
    df = load(con, STUDY)
    con.close()
    if df.empty:
        print("sin juicios cargados")
        return {}
    t, glob = rates(df)
    W = (t.set_index("stratum")["N_est"] / t["N_est"].sum())

    # Fallos de Code Insight (pasada 2 sobre lo que el juez llama malicioso).
    fn = df[(df["outcome"] == "TP") & df["category"].notna()]
    cats = []
    if not fn.empty:
        share_w = {}
        for st, g in df.groupby("stratum"):
            c = g[(g["outcome"] == "TP") & g["category"].notna()]["category"].value_counts()
            for k, v in c.items():
                share_w[k] = share_w.get(k, 0) + W[st] * v / len(g)
        tot = sum(share_w.values())
        for k, v in fn["category"].value_counts().items():
            cats.append({"category": k, "n": int(v), "share_fn": v / len(fn),
                         "share_weighted_fn": share_w[k] / tot if tot else None})

    # Lo que el juez llama malicioso depende del numero de motores: mas motores, mas FN.
    df["av_bucket"] = pd.cut(df["av_malicious"], [9, 19, 39, 1000], labels=["10-19", "20-39", "40+"])
    by_av = []
    for b, g in df.groupby("av_bucket", observed=True):
        k = int((g["outcome"] == "TP").sum())
        kb = int((g["outcome"] == "FP").sum())
        by_av.append({"bucket": str(b), "n": len(g), "fn": k, "fn_rate": k / len(g),
                      "fn_ci": wilson(k, len(g)), "benign": kb, "benign_rate": kb / len(g)})

    th = df["attrs"].map(_threat)
    df["threat_label"] = th.map(lambda x: x[0])
    df["threat_cat"] = th.map(lambda x: x[1])
    by_cat = (df.groupby("threat_cat")["outcome"].value_counts().unstack(fill_value=0)
              .assign(n=lambda d: d.sum(axis=1)).sort_values("n", ascending=False))
    df["label_generic"] = df["threat_label"].map(lambda s: _generic(s) if isinstance(s, str) else None)

    # Que dice Code Insight cuando acierta y cuando falla: longitud de la explicacion y
    # menciones de riesgo pese al veredicto benigno.
    risk = ("malicious", "malware", "suspicious", "obfusc", "download", "execute", "inject",
            "persist", "credential", "exfil", "backdoor", "shellcode", "payload", "packed",
            "trojan", "ransom", "stealer", "c2", "command and control")
    df["ci_len"] = df["ci_analysis"].fillna("").str.len()
    df["ci_risk_terms"] = df["ci_analysis"].fillna("").str.lower().map(
        lambda s: sum(w in s for w in risk))
    ci_text = df.groupby("outcome")[["ci_len", "ci_risk_terms", "truncated"]].mean().round(2)

    # Pasada 3: el anexo de contexto incluye las detecciones AV de objetos relacionados, que en
    # este estudio empujan hacia "malicioso". Sensibilidad: lo resuelto en pasada 3 sin base
    # directa en el contenido se aparta (cota inferior del FN de Code Insight).
    ind = df[df["outcome_p12"] == "INDET"]
    p3 = {"n": int(len(ind)),
          "label_by_basis": pd.crosstab(ind["p3_basis"], ind["p3_label"]).to_dict("index")}
    sens = df.copy()
    sens.loc[(sens["outcome_p12"] == "INDET") & (sens["p3_basis"] != "directo"), "outcome"] = "INDET"
    _, gs = rates(sens)
    p3["tp_only_direct"] = gs["TP"]
    p3["fp_only_direct"] = gs["FP"]

    res = {"study": STUDY, "global": glob, "strata": t.to_dict("records"), "p3_sensitivity": p3,
           "categories": cats, "by_av": by_av,
           "by_threat_category": by_cat.reset_index().to_dict("records"),
           "generic_label_by_outcome": df.groupby("outcome")["label_generic"].mean().round(3).to_dict(),
           "ci_text": ci_text.reset_index().to_dict("records"),
           "revised_after_ci": int(df["revised"].sum()),
           "revised_to": df.loc[df["revised"], "p1_revised"].value_counts().to_dict(),
           "p3": df["p3_label"].value_counts().to_dict(),
           "p4": {"n": int(df["p4_done"].fillna(False).astype(bool).sum()),
                  "changed": int(df["p4_revised"].notna().sum()),
                  "to": df["p4_revised"].value_counts().to_dict()},
           "n_indet_final": int((df["outcome"] == "INDET").sum())}
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "inverse_analysis.json").write_text(
        json.dumps(res, indent=1, default=str, ensure_ascii=False))
    df.drop(columns=["attrs", "features", "p2_raw"], errors="ignore").to_csv(
        REPORTS / "inverse_samples.csv", index=False)
    return res




LAB_ES = {"malicious": "malicioso", "benign": "benigno", "pua_grayware": "PUA o grayware",
          "dual_use_hacktool": "doble uso", "indeterminate": "indeterminado"}


def _lab(d: dict) -> str:
    return ", ".join(f"{v} a {LAB_ES.get(k, k)}" for k, v in d.items()) or "ninguna"

def _pe_notes(gold: dict, st, pe: dict) -> list[str]:
    """Especificidad de PE (brazo benigno atipico) y sensibilidad con verdad estricta."""
    out = []
    a = gold.get("pe_arch")
    c = gold.get("correction", {})
    if a:
        neg = a["neg_by_arch"]
        n_neg = sum(neg.values())
        odd = sum(v for k, v in neg.items() if k not in ("I386", "AMD64"))
        nt = neg.get("ALPHA", 0) + neg.get("POWERPC", 0)
        ci = a.get("sp_x86_ci") or [None, None]
        txt = (f"- Especificidad en PE: {odd} de los {n_neg} PE benignos de referencia no son x86 "
               f"ni x64 ({nt} son Alpha o PowerPC de Windows NT), mientras que los PE del inverso "
               "son prácticamente todos x86 o x64, y llamar benigno a un binario Alpha que no se "
               "puede desensamblar es fácil. ")
        if c.get("pe_sp_x86_only"):
            alt = c.get("inverse_all_pe_neg", {}).get("corrected")
            txt += (f"Por eso se añadieron PE benignos x86/x64 y la corrección usa solo esos "
                    f"{a['neg_x86']}: el juez acierta en {a['sp_x86_k']} "
                    f"({pct(a['sp_x86'])}, IC 95% {pct(ci[0])} a {pct(ci[1])}).")
            if alt is not None:
                cur = c["inverse"]["corrected"]
                if abs(alt - cur) < 0.005:
                    txt += (f" La corrección sale igual con todos los PE benignos que con solo los "
                            f"x86/x64 ({pct(cur)}): la arquitectura no sesgaba el resultado.")
                else:
                    txt += (f" Con todos los PE benignos la corrección daría {pct(alt)}; con solo "
                            f"los x86/x64, {pct(cur)}.")
        else:
            txt += (f"En los {a['neg_x86']} PE benignos x86/x64 acierta {a['sp_x86_k']} "
                    f"(IC 95% {pct(ci[0])} a {pct(ci[1])}).")
        out.append(txt)
    t = gold.get("tiers", {}).get("peexe")
    if t and c.get("inverse_strict"):
        mw = t.get("malware", {})
        oth = {k: v for k, v in t.items() if k != "malware"}
        s_ = c["inverse_strict"]
        txt = (f"- Verdad de PE: el \"malicioso\" de la referencia viene del consenso AV. Con la "
               "clasificación de VT, " + ", ".join(f"{v['n']} {TIER_PHRASE.get(k, k)}" for k, v in oth.items())
               + f" y {mw.get('n', 0)} son malware clasificado. El juez reconoce "
               f"{mw.get('se_k', 0)} de esos {mw.get('n', 0)} ({pct(mw.get('se', 0))}), frente a "
               f"{pct(pe['se'])} con la verdad por consenso AV")
        if abs(mw.get("se", 0) - pe["se"]) < 0.05:
            txt += (": afinar la verdad apenas mueve la sensibilidad, así que el fallo del juez en "
                    "PE no se explica por PUA ni herramientas mal etiquetadas.")
        else:
            txt += ": parte del fallo aparente del juez era ruido de la verdad."
        txt += (f" Midiendo al juez solo contra malware clasificado (en todos los estratos), el "
                f"falso negativo corregido del inverso pasa de {pct(c['inverse']['corrected'])} a "
                f"{pct(s_['corrected'])} (IC 95% {pct(s_['ci'][0])} a {pct(s_['ci'][1])}).")
        out.append(txt)
    cp = REPORTS / "pe_capa.json"
    if cp.exists():
        x = json.loads(cp.read_text())
        b, a_ = x["before"], x["after"]
        txt = (f"- Extracto de PE con capa: en los PE de referencia y de los dos estudios (no en la validación de reglas) el juez "
               "lee además las capacidades que detecta capa (reglas estáticas sobre el código) y las "
               "cargas incrustadas, desempaquetando UPX y sacando ejecutables escondidos, incluso "
               "cifrados con XOR de un byte. Ningún fichero se ejecuta. Contra malware clasificado "
               f"pasa de reconocer {b['se_k']} de {b['n_pos']} ({pct(b['se'])}) a {a_['se_k']} "
               f"({pct(a_['se'])}), sin perder especificidad ({a_['sp_k']} de {a_['n_neg']}).")
        if "inv_corrected" in b and "inv_corrected" in a_:
            txt += (f" Con eso, el falso negativo corregido (verdad estricta) pasa de "
                    f"{pct(b['inv_corrected'])} a {pct(a_['inv_corrected'])}.")
        out.append(txt)
    return out


TIER_PHRASE = {"pua_tool": "son PUA, adware o herramientas legítimas",
               "sin_clasificar": "no tienen clasificación en VT"}
TIER_ES = {"pua_tool": "PUA, adware o herramientas legítimas", "sin_clasificar": "sin clasificación en VT",
           "malware": "malware clasificado"}


def report(gold: dict | None = None) -> None:
    res = analyze()
    if not res:
        return
    df = pd.read_csv(REPORTS / "inverse_samples.csv")
    g = res["global"]
    L = ["# Code Insight, estudio inverso: lo que no detecta", "",
         "Población: ficheros en los que Code Insight dice **benign** y 10 o más motores AV dicen "
         "malicioso, con la misma ventana de madurez que el estudio principal. Mismo juez ciego "
         "(no ve ni a Code Insight ni a los AV en la pasada 1).", "",
         "Visión conjunta con el estudio principal (simulación de correcciones y quién acierta "
         "cuando Code Insight y los AV discrepan): `synthesis.md`.", "",
         "## Resultado global (ponderado por estrato)", "",
         f"Población estimada: {g['N_population']:,} ficheros. Muestra juzgada: {g['n_sample']}.", "",
         "| Resultado | Estimación | IC 95% |", "|---|---|---|"]
    for o, nm in NAMES.items():
        L.append(f"| {nm} | {pct(g[o]['estimate'])} | {pct(g[o]['lo'])} a {pct(g[o]['hi'])} |")
    st = pd.DataFrame(res["strata"])
    npe = st[st["stratum"] != "peexe"]
    tp_npe = float((npe["N_est"] * npe["TP_rate"]).sum() / npe["N_est"].sum())
    fp_npe = float((npe["N_est"] * npe["FP_rate"]).sum() / npe["N_est"].sum())
    pe_share = float(st.loc[st["stratum"] == "peexe", "N_est"].sum() / st["N_est"].sum())
    p3s = res["p3_sensitivity"]["tp_only_direct"]["estimate"]
    if gold and gold.get("correction", {}).get("inverse"):
        c, cb = gold["correction"]["inverse"], gold["correction"]["inverse_benign"]
        pe = next(r for r in gold["by_stratum"] if r["stratum"] == "peexe")
        L += ["", "### Cuánto fiarse de estas cifras", "",
              f"- Corregido por el acierto medido del juez (Rogan-Gladen, ver informe principal): "
              f"falso negativo de Code Insight {pct(c['corrected'])} (IC 95% {pct(c['ci'][0])} a "
              f"{pct(c['ci'][1])}) y benigno {pct(cb['corrected'])}, frente a {pct(c['observed'])} "
              f"y {pct(cb['observed'])} observados.",
              f"- Ese salto sale casi entero de PE, que es el {pct(pe_share)} de la población. En "
              f"el conjunto de referencia el juez solo reconoció como malicioso {pe['se_k']} de "
              f"{pe['n_pos']} PE maliciosos conocidos (el resto lo llamó benigno, gris o "
              "indeterminado): en PE ve estructura y cadenas, no comportamiento. La corrección "
              f"reparte esa ceguera sobre los PE del inverso. Con {pe['n_pos']} PE maliciosos y "
              f"{pe['n_neg']} benignos en el conjunto de referencia, la sensibilidad en PE es "
              f"{pct(pe['se'])} (IC 95% {pct(pe['se_ci'][0])} a {pct(pe['se_ci'][1])}). Sigue "
              "siendo malware que Code Insight sí acusaba (otra población), y parte de los fallos "
              "del juez son ruido de la verdad por consenso AV.",
              *_pe_notes(gold, st, pe),
              f"- Fuera de PE, donde el juez es fiable, el falso negativo de Code Insight es "
              f"{pct(tp_npe)} y el benigno {pct(fp_npe)} (ponderado por estrato).",
              f"- Lectura recomendada: el falso negativo global está entre {pct(p3s)} (cota "
              f"inferior: solo decisiones con base en el contenido) y {pct(c['corrected'])} (si el "
              f"juez falla en PE tanto como en el conjunto de referencia). La cifra observada, "
              f"{pct(c['observed'])}, es un mínimo razonable; la incertidumbre está en PE."]
    p3 = res["p3_sensitivity"]
    lb = p3["label_by_basis"]
    p4 = res["p4"]
    L += ["", f"Revisadas por el juez tras ver la explicación de Code Insight: "
          f"{res['revised_after_ci']} ({_lab(res['revised_to'])}).", "",
          "## Revisión con desensamblado y contenido no visto (pasada 4)", "",
          f"Las {p4['n']} muestras no maliciosas con extracto truncado o binario se revisaron con "
          "un anexo: las líneas con indicadores de la parte del fichero que el juez no vio y el "
          f"desensamblado del punto de entrada y los exports. Cambió la etiqueta de "
          f"{p4['changed']} ({_lab(p4['to'])}). El anexo no cambia el veredicto: lo que el juez no ve en "
          "un PE no está en el punto de entrada ni en las cadenas sueltas, sino en el "
          "comportamiento, que el análisis estático no muestra."]
    gsp = REPORTS / "gold_samples.csv"
    if gsp.exists():
        gs = pd.read_csv(gsp)
        gpe = gs[(gs["stratum"] == "peexe") & (gs["truth"] == "malicious")]
        if "p4_done" in gs and gpe["p4_done"].fillna(False).astype(bool).any():
            rev = gpe[gpe["p4_done"].fillna(False).astype(bool)]
            L += ["", f"La misma revisión sobre los PE maliciosos conocidos del conjunto de "
                  f"referencia que el juez no marcó como maliciosos: {len(rev)} revisados, "
                  f"{int((rev['p4'] == 'malicious').sum())} pasan a malicioso. Es la prueba directa "
                  "de que el desensamblado no corrige la ceguera del juez en PE."]
    L += ["",
          "## Cierre de los indeterminados (pasada 3)", "",
          f"{p3['n']} muestras quedaron indeterminadas tras las pasadas 1 y 2 y se cerraron con "
          "decisión forzada y un anexo de contexto (relaciones en VT, contenido completo, "
          "desensamblado). Etiqueta según la base de la decisión:", "",
          "| Base | Malicioso | PUA/grayware | Dual-use | Benigno |", "|---|---|---|---|---|"]
    for b in ("directo", "contextual", "debil"):
        r = lb.get(b, {})
        L.append(f"| {b} | {r.get('malicious', 0)} | {r.get('pua_grayware', 0)} | "
                 f"{r.get('dual_use_hacktool', 0)} | {r.get('benign', 0)} |")
    L += ["", "En este estudio las relaciones de VT incluyen detecciones AV de ficheros "
          "relacionados (dropper, padre, hermanos), y casi siempre las hay, porque el propio "
          "fichero tiene 10 o más detecciones. Por eso la base contextual empuja hacia "
          "malicioso. Si se apartan las decisiones de pasada 3 que no se apoyan en el contenido "
          f"(base contextual o débil), el falso negativo de Code Insight queda en "
          f"{pct(p3['tp_only_direct']['estimate'])} (IC 95% {pct(p3['tp_only_direct']['lo'])} a "
          f"{pct(p3['tp_only_direct']['hi'])}), una cota inferior; el benigno, en "
          f"{pct(p3['fp_only_direct']['estimate'])}.", "",
          "## Por estrato", "",
          "| Estrato | N est. | n | Malicioso (FN de CI) | Benigno | Gris | FN IC 95% |",
          "|---|---|---|---|---|---|---|"]
    for r in res["strata"]:
        L.append(f"| {r['stratum']} | {r['N_est']:,} | {r['n']} | {pct(r['TP_rate'])} | "
                 f"{pct(r['FP_rate'])} | {pct(r['GRAY_rate'])} | {pct(r['TP_lo'])} a {pct(r['TP_hi'])} |")

    L += ["", "## Según cuántos motores AV lo detectan", "",
          "| Motores | n | Malicioso (FN de CI) | IC 95% | Benigno |", "|---|---|---|---|---|"]
    for b in res["by_av"]:
        L.append(f"| {b['bucket']} | {b['n']} | {pct(b['fn_rate'])} | {pct(b['fn_ci'][0])} a "
                 f"{pct(b['fn_ci'][1])} | {pct(b['benign_rate'])} |")

    if res["by_threat_category"]:
        L += ["", "## Según la categoría de amenaza que asigna VT", "",
              "| Categoría VT | n | Malicioso | Benigno | Gris |", "|---|---|---|---|---|"]
        for r in res["by_threat_category"]:
            L.append(f"| {r.get('threat_cat') or 'sin categoría'} | {r['n']} | {r.get('TP', 0)} | "
                     f"{r.get('FP', 0)} | {r.get('GRAY', 0)} |")

    if res["categories"]:
        L += ["", "## Por qué Code Insight no lo vio (falsos negativos)", "",
              "| Categoría | n | % de los FN | % ponderado |", "|---|---|---|---|"]
        for c in res["categories"]:
            L.append(f"| {CAT_ES.get(c['category'], c['category'])} | {c['n']} | "
                     f"{pct(c['share_fn'])} | {pct(c['share_weighted_fn'])} |")
        L += ["", "### Ejemplos", ""]
        for c in res["categories"]:
            sub = df[(df["category"] == c["category"]) & (df["outcome"] == "TP")].head(4)
            L += [f"**{CAT_ES.get(c['category'], c['category'])}**", ""]
            for _, r in sub.iterrows():
                L.append(f"- `{r['sha256']}` ({r['stratum']}): {r['ci_error']}")
            L.append("")

    L += ["## Texto de Code Insight según el resultado", "",
          "Longitud media de la explicación, términos de riesgo mencionados pese al veredicto "
          "benigno y proporción de extractos truncados.", "",
          pd.DataFrame(res["ci_text"]).to_markdown(index=False), "",
          f"Etiqueta VT genérica o heurística, por resultado: {res['generic_label_by_outcome']}.", "",
          "## Limitaciones", "",
          "- El acierto del juez se midió sobre malware conocido que Code Insight marcó malicioso; "
          "aquí el malware es el que Code Insight no vio, que puede ser más difícil también para el "
          "juez. La sensibilidad real del juez en esta población puede ser menor, y entonces el "
          "falso negativo de Code Insight estaría infraestimado.",
          "- 10 motores no es verdad absoluta: hay detecciones genéricas y en cadena entre motores. "
          "Por eso lo que el juez llama benigno se presenta como acierto de Code Insight, no como "
          "error seguro de los AV.",
          "- En binarios el juez no ve el mismo input que Code Insight.", ""]
    (REPORTS / "inverse_report.md").write_text("\n".join(L), encoding="utf-8")
    print(f"informe: {REPORTS / 'inverse_report.md'}")
