"""Sintesis de los dos estudios.

1. Simulacion de arreglos: para cada correccion propuesta se define una regla observable (sin
   usar la etiqueta del juez) y se mide sobre las muestras ya juzgadas cuantos errores de Code
   Insight arreglaria y cuantos aciertos estropearia, extrapolado a la poblacion con el peso de
   cada estrato (N_h / n_h).
2. Quien acierta cuando Code Insight y los AV discrepan, juntando las dos poblaciones.

Todo se calcula con las etiquetas observadas del juez (sin la correccion de Rogan-Gladen).
"""
from __future__ import annotations

import ast
import json
import re

import pandas as pd

from .analyze import load, wilson
from .config import DATA, REPORTS
from .db import connect

CC = DATA / "judge" / "cc"

# Arquitectura que nombra Code Insight frente a la real (e_machine del ELF).
ARCH_WORDS = {"risc-v": "RISCV", "riscv": "RISCV", "aarch64": "ARM", "arm64": "ARM", "arm": "ARM",
              "mips": "MIPS", "x86-64": "X86", "x86_64": "X86", "x86": "X86", "intel 80386": "X86",
              "i386": "X86", "powerpc": "PPC", "superh": "SH", "sh-4": "SH", "sh4": "SH",
              "arc": "ARC", "sparc": "SPARC", "m68k": "M68K", "motorola 68": "M68K"}
REAL_ARCH = {"ARC_COMPACT": "ARC", "ARC_COMPACT2": "ARC", "X86_64": "X86", "I386": "X86",
             "AARCH64": "ARM", "ARM": "ARM", "SH": "SH", "SPARC": "SPARC", "SPARCV9": "SPARC",
             "M68K": "M68K", "MIPS": "MIPS", "MIPS_RS3_LE": "MIPS", "RISCV": "RISCV",
             "PPC": "PPC", "PPC64": "PPC"}


def pct(x) -> str:
    return "n/d" if x is None or x != x else f"{100 * x:.1f}%"


def num(x) -> str:
    return f"{int(round(x)):,}"


def _cc() -> pd.DataFrame:
    key = json.loads((CC / "key.json").read_text())
    rows = []
    for p in sorted(CC.glob("batch_*.result.jsonl")):
        for line in p.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                k = key.get(r.get("id"))
                if k and r.get("reading") in ("malicious", "benign", "mixed"):
                    rows.append({**k, "reading": r["reading"], "reading_conf": r.get("confidence")})
    return pd.DataFrame(rows)


def _pdf_text_len(path: str) -> int:
    try:
        t = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return -1
    m = re.search(r"== Texto[^\n]*==\n(.*?)\n== ", t, re.S)
    return len(re.sub(r"\s+", "", m.group(1))) if m else -1


def _ci_arch(text) -> str | None:
    t = (text or "").lower() if isinstance(text, str) else ""
    for k, v in ARCH_WORDS.items():
        if re.search(r"\b" + re.escape(k) + r"\b", t):
            return v
    return None


def _elf_arch(df: pd.DataFrame) -> pd.Series:
    from .elf import profile
    out = {}
    for sha, names in zip(df["sha256"], df["names"]):
        try:
            nm = ast.literal_eval(names) if isinstance(names, str) else list(names or [])
        except (ValueError, SyntaxError):
            nm = []
        out[sha] = profile(sha, nm).get("arch")
    return df["sha256"].map(out)


def _weights(df: pd.DataFrame) -> pd.Series:
    nh = df.groupby("stratum")["sha256"].transform("size")
    return df["stratum_n"] / nh


def _effect(df: pd.DataFrame, m: pd.Series, direction: str) -> dict:
    """direction='suppress': la regla quita el veredicto malicioso (estudio fp).
    direction='flag': la regla convierte el veredicto benigno en malicioso (estudio inverso)."""
    w = _weights(df)
    N = float(w.sum())
    o = df["outcome"]
    k_tp, k_fp, k_gray = int((m & (o == "TP")).sum()), int((m & (o == "FP")).sum()), int((m & (o == "GRAY")).sum())
    n = int(m.sum())
    r = {"n_matched": n, "tp": k_tp, "fp": k_fp, "gray": k_gray,
         "N_matched": float(w[m].sum()), "share_pop": float(w[m].sum() / N)}
    if direction == "suppress":
        # Aciertos de la regla: FP de Code Insight que deja de cometer.
        r["rule_precision"] = k_fp / n if n else None
        r["rule_precision_ci"] = wilson(k_fp, n) if n else None
        r["fp_removed"] = float(w[m & (o == "FP")].sum())
        r["gray_removed"] = float(w[m & (o == "GRAY")].sum())
        r["tp_lost"] = float(w[m & (o == "TP")].sum())
        r["fp_removed_share"] = r["fp_removed"] / float(w[o == "FP"].sum())
        r["precision_before"] = float(w[o == "TP"].sum() / N)
        keep = ~m
        r["precision_after"] = float(w[keep & (o == "TP")].sum() / w[keep].sum()) if keep.any() else None
    else:
        r["rule_precision"] = k_tp / n if n else None
        r["rule_precision_ci"] = wilson(k_tp, n) if n else None
        r["fn_recovered"] = float(w[m & (o == "TP")].sum())
        r["benign_flagged"] = float(w[m & (o == "FP")].sum())
        r["gray_flagged"] = float(w[m & (o == "GRAY")].sum())
        r["fn_recovered_share"] = r["fn_recovered"] / float(w[o == "TP"].sum())
        r["fn_before"] = float(w[o == "TP"].sum() / N)
        r["fn_after"] = float(w[~m & (o == "TP")].sum() / N)
    return r


def simulate() -> dict:
    con = connect()
    fp, inv = load(con, "fp"), load(con, "inverse")
    gold = con.execute("""SELECT g.sha256, g.stratum, g.truth, f.names, x.path, x.features, f.ci_analysis
                          FROM gold_truth g JOIN files f USING (sha256) JOIN extracts x USING (sha256)""").fetchdf()
    con.close()
    cc = _cc()
    for d, st in ((fp, "fp"), (inv, "inverse")):
        c = cc[cc["study"] == st][["sha256", "reading", "reading_conf"]]
        d.drop(columns=[c2 for c2 in ("reading", "reading_conf") if c2 in d], inplace=True)
        d[["reading", "reading_conf"]] = d[["sha256"]].merge(c, on="sha256", how="left")[["reading", "reading_conf"]].values

    out: dict = {"fp": {}, "inverse": {}, "notes": {}}

    # ---- fp: reglas que quitan el veredicto malicioso
    prof = pd.read_csv(REPORTS / "elf_profile.csv")
    libaot = set(prof.loc[prof["name_libaot"].astype(bool) | prof["mono_aot"].astype(bool), "sha256"])
    m_libaot = fp["sha256"].isin(libaot)
    m_cons_fp = fp["reading"] == "benign"
    out["fp"]["libaot"] = _effect(fp, m_libaot, "suppress")
    m_cons_fp2 = fp["reading"].isin(["benign", "mixed"])
    out["fp"]["consistency"] = _effect(fp, m_cons_fp, "suppress")
    out["fp"]["consistency_loose"] = _effect(fp, m_cons_fp2, "suppress")
    out["fp"]["combined"] = _effect(fp, m_libaot | m_cons_fp, "suppress")
    out["fp"]["combined_loose"] = _effect(fp, m_libaot | m_cons_fp2, "suppress")
    out["fp"]["reading_by_outcome"] = pd.crosstab(fp["reading"].fillna("sin texto"), fp["outcome"]).to_dict("index")

    # Riesgo de la regla libaot sobre malware conocido: libaot entre los ELF maliciosos del
    # conjunto de referencia.
    ge = gold[gold["stratum"] == "elf"].copy()
    ge["libaot"] = ge["names"].map(lambda n: any("libaot-" in str(x).lower() for x in (n if isinstance(n, list) else (ast.literal_eval(n) if isinstance(n, str) and n.startswith("[") else []))))
    out["notes"]["libaot_in_gold_malicious_elf"] = int((ge["libaot"] & (ge["truth"] == "malicious")).sum())
    out["notes"]["gold_malicious_elf"] = int((ge["truth"] == "malicious").sum())

    # ---- inverso: reglas que levantan el veredicto a malicioso
    m_cons_inv = inv["reading"] == "malicious"
    pdf = inv["stratum"] == "pdf"
    inv["pdf_text"] = -1
    inv.loc[pdf, "pdf_text"] = inv.loc[pdf, "path"].map(_pdf_text_len) if "path" in inv else -1
    if "path" not in inv:
        con = connect()
        paths = dict(con.execute("SELECT sha256, path FROM extracts").fetchall())
        con.close()
        inv.loc[pdf, "pdf_text"] = inv.loc[pdf, "sha256"].map(lambda s: _pdf_text_len(paths.get(s, "")))
    m_pdf = pdf & (inv["pdf_text"] < 300) & (inv["f_n_urls"].fillna(0) >= 1)
    elf = inv["stratum"] == "elf"
    inv["real_arch"] = None
    inv.loc[elf, "real_arch"] = _elf_arch(inv[elf]).map(lambda a: REAL_ARCH.get(str(a), str(a)) if a else None)
    inv["ci_arch"] = inv["ci_analysis"].map(_ci_arch)
    m_arch = elf & inv["ci_arch"].notna() & inv["real_arch"].notna() & (inv["ci_arch"] != inv["real_arch"])
    out["inverse"]["consistency"] = _effect(inv, m_cons_inv, "flag")
    out["inverse"]["pdf_link_only"] = _effect(inv, m_pdf, "flag")
    out["inverse"]["elf_arch"] = _effect(inv, m_arch, "flag")
    out["inverse"]["combined"] = _effect(inv, m_cons_inv | m_pdf | m_arch, "flag")
    out["inverse"]["reading_by_outcome"] = pd.crosstab(inv["reading"].fillna("sin texto"), inv["outcome"]).to_dict("index")
    out["inverse"]["arch_pairs"] = (inv[m_arch].groupby(["real_arch", "ci_arch"]).size()
                                    .rename("n").reset_index().to_dict("records"))

    # Falsas alarmas de la regla PDF sobre PDF legitimos del conjunto de referencia.
    gp = gold[(gold["stratum"] == "pdf")].copy()
    gp["txt"] = gp["path"].map(_pdf_text_len)
    gp["urls"] = gp["features"].map(lambda s: (json.loads(s) if isinstance(s, str) else {}).get("n_urls", 0) or 0)
    gp["hit"] = (gp["txt"] < 300) & (gp["urls"] >= 1)
    out["notes"]["pdf_rule_gold_benign"] = [int((gp["hit"] & (gp["truth"] == "benign")).sum()),
                                            int((gp["truth"] == "benign").sum())]
    out["notes"]["pdf_rule_gold_malicious"] = [int((gp["hit"] & (gp["truth"] == "malicious")).sum()),
                                               int((gp["truth"] == "malicious").sum())]
    # Lectura de la explicacion en el conjunto de referencia no disponible: se avisa.
    return out


# ------------------------------------------------------------------ quien acierta

def who_is_right(fp_an: dict, inv_an: dict, gm: dict | None) -> dict:
    Na, Nb = fp_an["global"]["N_population"], inv_an["global"]["N_population"]
    a = {k: fp_an["global"][k]["estimate"] for k in ("TP", "FP", "GRAY")}
    b = {k: inv_an["global"][k]["estimate"] for k in ("TP", "FP", "GRAY")}
    ci_right = (Na * a["TP"] + Nb * b["FP"]) / (Na + Nb)
    av_right = (Na * a["FP"] + Nb * b["TP"]) / (Na + Nb)
    gray = 1 - ci_right - av_right
    res = {"N_fp": Na, "N_inv": Nb, "fp": a, "inverse": b, "ci_right": ci_right,
           "av_right": av_right, "gray": gray}
    if gm and gm.get("correction", {}).get("fp") and gm["correction"].get("inverse"):
        c = gm["correction"]
        res["fp_corrected"] = {"TP": c["fp"]["corrected"], "FP": c["fp_benign"]["corrected"]}
        res["inv_corrected"] = {"TP": c["inverse"]["corrected"], "FP": c["inverse_benign"]["corrected"]}
        if c.get("inverse_strict"):
            res["inv_corrected_strict"] = c["inverse_strict"]["corrected"]
    res["by_av"] = inv_an.get("by_av", [])
    return res


# ------------------------------------------------------------------ informe

def _validation_lines(val: dict | None) -> list[str]:
    if not val:
        return []
    names = {"libaot": "`libaot`", "consistency": "Coherencia", "consistency_loose": "Coherencia amplia",
             "pdf_link_only": "PDF casi sin texto y con enlace", "elf_arch": "ELF: arquitectura distinta"}
    L = ["## Validación con muestras nuevas", "",
         "Las precisiones de arriba se midieron con las mismas muestras que sirvieron para diseñar "
         "las reglas. Repetidas sin cambios en muestras nuevas (detalle en `validation.md`):", "",
         "| Regla | Precisión original | Precisión en muestras nuevas | IC 95% |", "|---|---|---|---|"]
    fa = None
    for r in val["rules"]:
        if r["kind"] == "false_alarm":
            fa = r
            continue
        orig = (f"{pct(r['in_sample_precision'])} (n={r['in_sample_n']})"
                if r.get("in_sample_precision") is not None else "n/d")
        ci = f"{pct(r['ci'][0])} a {pct(r['ci'][1])}" if r.get("ci") else "n/d"
        L.append(f"| {names[r['rule']]} | {orig} | {pct(r['precision'])} (n={r['n_matched']}) | {ci} |")
    L.append("")
    if fa:
        from .validate import fa_sentence
        L += ["Coste de la regla de PDF fuera de la zona estudiada. " + fa_sentence(fa), ""]
    return L


def report() -> None:
    vp = REPORTS / "validation.json"
    val = json.loads(vp.read_text()) if vp.exists() else None
    sim = simulate()
    fp_an = json.loads((REPORTS / "fp_analysis.json").read_text())
    inv_an = json.loads((REPORTS / "inverse_analysis.json").read_text())
    gp = REPORTS / "gold_metrics.json"
    gm = json.loads(gp.read_text()) if gp.exists() else None
    who = who_is_right(fp_an, inv_an, gm)
    (REPORTS / "synthesis.json").write_text(json.dumps({"simulation": sim, "who_is_right": who},
                                                       indent=1, default=str, ensure_ascii=False))
    f, i, nt = sim["fp"], sim["inverse"], sim["notes"]
    L = ["# Code Insight frente a los antivirus: síntesis y efecto de los arreglos", "",
         "Junta los dos estudios: Code Insight dice malicioso y ningún AV detecta (estudio "
         "principal) y Code Insight dice benigno y 10 o más AV detectan (estudio inverso).", "",
         "## Cuando Code Insight y los AV discrepan, ¿quién acierta?", "",
         f"Las dos zonas de desacuerdo estudiadas suman {who['N_fp'] + who['N_inv']:,} ficheros "
         f"({who['N_fp']:,} y {who['N_inv']:,}). Según el juez:", "",
         "| Zona | Ficheros | Acierta Code Insight | Aciertan los AV | Zona gris |",
         "|---|---|---|---|---|",
         f"| CI malicioso, 0 AV | {who['N_fp']:,} | {pct(who['fp']['TP'])} | {pct(who['fp']['FP'])} | {pct(who['fp']['GRAY'])} |",
         f"| CI benigno, 10+ AV | {who['N_inv']:,} | {pct(who['inverse']['FP'])} | {pct(who['inverse']['TP'])} | {pct(who['inverse']['GRAY'])} |",
         f"| **Total ponderado** | {who['N_fp'] + who['N_inv']:,} | **{pct(who['ci_right'])}** | **{pct(who['av_right'])}** | {pct(who['gray'])} |",
         ""]
    if "fp_corrected" in who:
        L += [f"Con la corrección por el acierto del juez, la zona \"0 AV\" pasa a "
              f"{pct(who['fp_corrected']['TP'])} de acierto de Code Insight y la zona \"10+ AV\" a "
              f"{pct(who['inv_corrected']['TP'])} de acierto de los AV"
              + (f" ({pct(who['inv_corrected_strict'])} si al juez se le mide solo contra malware "
                 "clasificado por VT, sin PUA ni herramientas)" if who.get("inv_corrected_strict") else "")
              + ". Esta última es una cota alta, dominada por la incertidumbre del juez en PE; ver el "
              "informe inverso.", ""]
    fc = who.get("fp_corrected", {}).get("TP")
    L += ["Lectura: en el desacuerdo no hay un ganador claro, y el resultado depende sobre todo de "
          f"la zona. Cuando ningún AV detecta, Code Insight acierta en {pct(who['fp']['TP'])} de los "
          "casos" + (f" ({pct(fc)} corregido)" if fc is not None else "") + ": menos de la mitad. "
          "Cuando detectan 10 o más, los AV aciertan en una parte del desacuerdo que crece "
          "con el número de motores:", "",
          "| Motores AV | n | Aciertan los AV (FN de CI) | Acierta CI (benigno) |", "|---|---|---|---|"]
    for b in who["by_av"]:
        L.append(f"| {b['bucket']} | {b['n']} | {pct(b['fn_rate'])} | {pct(b['benign_rate'])} |")
    L += ["", "Cautelas: los umbrales no son simétricos (0 frente a 10 o más motores), así que la "
          "cifra total no es un \"Code Insight contra AV\" neutral. Quedan fuera las zonas "
          "intermedias (1 a 9 motores), que no se han muestreado. El juez es otro LLM: donde es "
          "ciego (PE) puede favorecer a Code Insight.", "",
          "## Efecto simulado de cada arreglo", "",
          "Cada arreglo se traduce en una regla que se puede calcular sin saber la respuesta "
          "(nombre del fichero, cabecera, texto del PDF, lectura de la propia explicación de Code "
          "Insight) y se aplica a las muestras ya juzgadas. \"Precisión de la regla\" es la parte "
          "de los casos que toca que de verdad eran un error de Code Insight. Las cifras de "
          "población se extrapolan con el peso de cada estrato. Son efectos de primer orden: "
          "suponen que el arreglo hace exactamente lo que dice la regla.", "",
          "### Menos falsos positivos (Code Insight malicioso, 0 AV)", "",
          "| Arreglo | Muestras | Precisión de la regla | FP eliminados (población) | % de todos los FP | Aciertos perdidos | Precisión de CI después |",
          "|---|---|---|---|---|---|---|"]
    names_fp = {"libaot": "Regla `libaot` (.NET AOT de Android)",
                "consistency": "Coherencia: la explicación de CI se lee benigna",
                "consistency_loose": "Coherencia amplia: no se lee maliciosa (benigna o ambigua)",
                "combined": "`libaot` + coherencia",
                "combined_loose": "`libaot` + coherencia amplia"}
    for k, nm in names_fp.items():
        r = f[k]
        L.append(f"| {nm} | {r['n_matched']} | {pct(r['rule_precision'])} | {num(r['fp_removed'])} | "
                 f"{pct(r['fp_removed_share'])} | {num(r['tp_lost'])} | {pct(r['precision_after'])} |")
    L += ["", f"Precisión de Code Insight en esta zona antes de cualquier arreglo: "
          f"{pct(f['combined']['precision_before'])} (observada; corregida, ver informe principal).",
          "", f"- `libaot`: en el conjunto de referencia hay {nt['libaot_in_gold_malicious_elf']} "
          f"ELF maliciosos con ese nombre de {nt['gold_malicious_elf']}. La regla no tiene coste "
          "conocido en aciertos.",
          "- Coherencia: un modelo lee solo la explicación de Code Insight, sin ver el veredicto, y "
          "dice qué conclusión se sigue del texto. Si la explicación se lee benigna y el veredicto "
          "es malicioso, el veredicto se descarta. Reparto de esa lectura según el juez:", "",
          _xtab(f["reading_by_outcome"], {"TP": "Malicioso", "FP": "Benigno", "GRAY": "Gris"}), "",
          "### Menos falsos negativos (Code Insight benigno, 10+ AV)", "",
          "| Arreglo | Muestras | Precisión de la regla | FN recuperados (población) | % de todos los FN | Benignos marcados | FN de CI después |",
          "|---|---|---|---|---|---|---|"]
    names_inv = {"consistency": "Coherencia: la explicación de CI se lee maliciosa",
                 "pdf_link_only": "PDF casi sin texto y con enlace",
                 "elf_arch": "ELF: arquitectura distinta de la real",
                 "combined": "Las tres juntas"}
    for k, nm in names_inv.items():
        r = i[k]
        L.append(f"| {nm} | {r['n_matched']} | {pct(r['rule_precision'])} | {num(r['fn_recovered'])} | "
                 f"{pct(r['fn_recovered_share'])} | {num(r['benign_flagged'])} | {pct(r['fn_after'])} |")
    gb, gmx = nt["pdf_rule_gold_benign"], nt["pdf_rule_gold_malicious"]
    pairs = ", ".join(f"{p['real_arch']} descrito como {p['ci_arch']} ({p['n']})" for p in i["arch_pairs"])
    L += ["", f"FN de Code Insight en esta zona antes de cualquier arreglo: {pct(i['combined']['fn_before'])} (observado).",
          "", f"- PDF: menos de 300 caracteres de texto y al menos un enlace. En PDF legítimos del "
          f"conjunto de referencia salta en {gb[0]} de {gb[1]}; en PDF maliciosos conocidos, en "
          f"{gmx[0]} de {gmx[1]}." + ("" if val else " Fuera de esta zona (PDF con menos de 10 "
          "AV) no se ha medido el coste en falsas alarmas."),
          f"- ELF: Code Insight nombra una arquitectura que no es la de la cabecera: {pairs}. "
          "La regla supone que con la arquitectura correcta Code Insight vería el código; es una "
          "cota alta del efecto.",
          "- Coherencia: reparto de la lectura de la explicación según el juez:", "",
          _xtab(i["reading_by_outcome"], {"TP": "Malicioso", "FP": "Benigno", "GRAY": "Gris"}), "",
          *_validation_lines(val),
          "## Conclusión para el modelo", "",
          f"- La regla de `libaot` es la de más impacto y menos riesgo: elimina "
          f"{pct(f['libaot']['fp_removed_share'])} de los FP de la zona \"0 AV\" sin aciertos "
          f"perdidos en la muestra, y la precisión de Code Insight en esa zona pasa de "
          f"{pct(f['libaot']['precision_before'])} a {pct(f['libaot']['precision_after'])}.",
          f"- La comprobación de coherencia entre explicación y veredicto es casi gratis y muy "
          f"precisa en la zona \"0 AV\" ({pct(f['consistency']['rule_precision'])} de los casos que "
          f"toca son FP; {pct(f['consistency_loose']['rule_precision'])} en la versión amplia, que "
          f"elimina {pct(f['consistency_loose']['fp_removed_share'])} de los FP). Con `libaot`, la "
          f"precisión de Code Insight llega a {pct(f['combined']['precision_after'])} "
          f"({pct(f['combined_loose']['precision_after'])} con la versión amplia).",
          f"- En la zona \"10+ AV\" la coherencia apenas ayuda: cuando Code Insight no ve el "
          f"malware, su explicación casi nunca lo describe ({_k(i, 'benign', 'TP')} de los "
          f"{_tp(i)} FN se leen benignos y solo {_k(i, 'malicious', 'TP')} malicioso). Allí el error "
          "es de percepción (no vio la carga), no de incoherencia, y se arregla con mejor input, "
          "no con una comprobación posterior.",
          f"- Las reglas de PDF y ELF aciertan casi siempre que saltan "
          f"({pct(i['pdf_link_only']['rule_precision'])} y {pct(i['elf_arch']['rule_precision'])}), "
          f"pero entre las tres solo recuperan {pct(i['combined']['fn_recovered_share'])} de los "
          f"FN de la población, porque el grueso del FN está en PE, donde no hay una regla simple.", "",
          "Detalle numérico en `synthesis.json`."]
    text = "\n".join(L)
    (REPORTS / "synthesis.md").write_text(text, encoding="utf-8")
    print(f"informe: {REPORTS / 'synthesis.md'}")


def _xtab(d: dict, cols: dict) -> str:
    L = ["| Lectura de la explicación | " + " | ".join(cols.values()) + " |",
         "|---|" + "---|" * len(cols)]
    for k, row in d.items():
        L.append(f"| {k} | " + " | ".join(str(row.get(c, 0)) for c in cols) + " |")
    return "\n".join(L)


def _k(sec: dict, reading: str, outcome: str) -> int:
    return int(sec["reading_by_outcome"].get(reading, {}).get(outcome, 0))


def _tp(sec: dict) -> int:
    return int(sum(r.get("TP", 0) for r in sec["reading_by_outcome"].values()))
