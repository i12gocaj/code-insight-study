"""Informe visual del estudio (reports/informe.html): una pagina, cifras sacadas de los JSON."""
from __future__ import annotations

import csv
import json

from .config import REPORTS

BRICK, INK, GREY = "e", "a", "g"   # se equivoca, acierta, dudoso

CAT_FP = {"legit_library_component": "Toma una librería legítima por malware",
          "verdict_mismatch": "Su propia explicación dice que es inofensivo",
          "hallucination": "Describe cosas que no están en el fichero",
          "capability_not_intent": "Confunde lo que el código puede hacer con lo que hace",
          "definition_boundary": "Zona gris: adware, PUA, herramientas"}
CAT_FN = {"payload_not_visible": "La parte maliciosa no estaba a la vista",
          "binary_superficial": "Se quedó en la superficie del binario",
          "truncated_or_partial": "Solo vio un trozo del fichero"}
TYPE_ES = {"elf": "Linux y Android (ELF)", "pdf": "PDF", "python": "Python", "macho": "macOS (Mach-O)",
           "lnk": "Accesos directos", "peexe": "Windows (PE)", "zip": "ZIP", "batch": "Batch",
           "text": "Texto", "crx": "Extensiones de Chrome", "powershell": "PowerShell",
           "shell": "Shell", "web_script": "JavaScript y web", "office": "Office", "other": "Otros"}


def pc(x: float) -> str:
    return f"{round(x * 100)}&nbsp;%"


def num(n: float) -> str:
    return f"{round(n):,}".replace(",", ".")


def mill(n: float) -> str:
    return f"{n / 1e6:.2f}".replace(".", ",") + "&nbsp;millones"



def _load():
    j = lambda n: json.loads((REPORTS / n).read_text())  # noqa: E731
    d = {"syn": j("synthesis.json"), "fp": j("fp_analysis.json"), "inv": j("inverse_analysis.json"),
         "gold": j("gold_metrics.json"), "val": j("validation.json")}
    d["strata"] = list(csv.DictReader(open(REPORTS / "fp_strata.csv")))
    d["cats"] = list(csv.DictReader(open(REPORTS / "fp_categories.csv")))
    p = REPORTS / "pe_capa.json"
    d["pe"] = json.loads(p.read_text()) if p.exists() else None
    return d


def waffle(parts: list[tuple[str, float]]) -> str:
    counts = [round(v * 100) for _, v in parts]
    counts[-1] = 100 - sum(counts[:-1])
    cells = "".join(f'<i class="{c}"></i>' * n for (c, _), n in zip(parts, counts))
    label = ", ".join(f"{n} de 100" for n in counts)
    return f'<div class="waffle" role="img" aria-label="Cien cuadrados: {label}">{cells}</div>'


def stack(parts: list[tuple[str, float]]) -> str:
    return '<div class="stack-bar">' + "".join(
        f'<span class="{c}" style="width:{v * 100:.1f}%"></span>' for c, v in parts) + "</div>"


def bars(rows: list[tuple[str, float, str]], cls: str = BRICK) -> str:
    top = max(v for _, v, _ in rows) or 1
    return '<div class="bars">' + "".join(
        f'<div class="row"><span class="lab">{lab}</span><span class="track">'
        f'<span class="{cls}" style="width:{v / top * 100:.1f}%"></span></span>'
        f'<span class="val">{val}</span></div>' for lab, v, val in rows) + "</div>"


def build() -> str:
    d = _load()
    who = d["syn"]["who_is_right"]
    sim = d["syn"]["simulation"]
    g = d["fp"]["global"]
    fp_rate, tp_rate, gray = g["FP"]["estimate"], g["TP"]["estimate"], g["GRAY"]["estimate"]
    n_fp = who["N_fp"]

    # Donde: falsas alarmas de la poblacion por tipo de fichero
    st = [(r["stratum"], float(r["N_est"]) * float(r["FP_rate"]), float(r["FP_rate"])) for r in d["strata"]]
    tot = sum(x for _, x, _ in st)
    st.sort(key=lambda r: -r[1])
    elf_share = next(x for s, x, _ in st if s == "elf") / tot
    where = bars([(TYPE_ES[s], x, num(x)) for s, x, _ in st[:8]])

    # Por que
    cats = sorted(d["cats"], key=lambda r: -float(r["share_weighted"]))
    why_rows = [(CAT_FP[r["category"]], float(r["share_weighted"]), pc(float(r["share_weighted"])))
                for r in cats if r["category"] in CAT_FP]
    why_rows.append(("Otros motivos", 1 - sum(v for _, v, _ in why_rows),
                     pc(1 - sum(v for _, v, _ in why_rows))))
    why = bars(why_rows)

    # El caso contrario
    inv = d["inv"]["global"]
    by_av = who["by_av"]
    inv_rows = "".join(
        f'<div class="row"><span class="lab">{b["bucket"].replace("-", " a ")} antivirus</span>'
        f'{stack([(BRICK, b["fn_rate"]), (GREY, 1 - b["fn_rate"] - b["benign_rate"]), (INK, b["benign_rate"])])}'
        f'<span class="val">{pc(b["fn_rate"])}</span></div>' for b in by_av)
    fn_cats = {c["category"]: c["share_weighted_fn"] for c in d["inv"]["categories"]}
    fn_rows = [(lab, fn_cats.get(k, 0), pc(fn_cats.get(k, 0))) for k, lab in CAT_FN.items()]
    fn_rows.append(("Otros motivos", 1 - sum(v for _, v, _ in fn_rows), pc(1 - sum(v for _, v, _ in fn_rows))))
    inv_n = d["inv"]["global"]["N_population"]
    pe_share = next(s["N_est"] for s in d["inv"]["strata"] if s["stratum"] == "peexe") / inv_n

    # Arreglos
    lib, comb = sim["fp"]["libaot"], sim["fp"]["combined"]
    steps = [("Hoy", lib["precision_before"]), ("Reconociendo las librerías libaot", lib["precision_after"]),
             ("Y descartando el veredicto cuando su explicación lo contradice", comb["precision_after"])]
    step_html = "".join(
        f'<div class="row"><span class="lab">{lab}</span><span class="track">'
        f'<span class="{INK}" style="width:{v * 100:.1f}%"></span></span><span class="val">{pc(v)}</span></div>'
        for lab, v in steps)
    vr = {r["rule"]: r for r in d["val"]["rules"] if r["kind"] != "false_alarm"}
    fixes = [
        ("Reconocer las librerías <b>libaot</b> de Android (.NET compilado)",
         f'quita el {pc(lib["fp_removed_share"])} de las falsas alarmas', "libaot"),
        ("Si su propia explicación dice que es inofensivo, no marcarlo como malicioso",
         f'quita el {pc(sim["fp"]["consistency"]["fp_removed_share"])}', "consistency"),
        ("Tratar como sospechoso un PDF casi sin texto y con un enlace",
         f'recupera el {pc(sim["inverse"]["pdf_link_only"]["fn_recovered_share"])} de los fallos', "pdf_link_only"),
        ("Leer los ELF con su arquitectura real",
         f'recupera el {pc(sim["inverse"]["elf_arch"]["fn_recovered_share"])}', "elf_arch"),
    ]
    fix_rows = "".join(
        f'<tr><td>{a}</td><td>{b}</td><td class="n" data-l="Acierta al saltar">{pc(vr[k]["in_sample_precision"])}</td>'
        f'<td class="n" data-l="En ficheros nuevos">{pc(vr[k]["precision"])}</td></tr>' for a, b, k in fixes)
    fa = next(r for r in d["val"]["rules"] if r["kind"] == "false_alarm")

    # Confianza
    gm = d["gold"]
    ov, strict = gm["overall"], gm["strict"]
    pe = d["pe"]
    if pe:
        pe_line = (f'<p>Donde más le cuesta es en los programas de Windows: reconocía el {pc(pe["before"]["se"])} '
                   f'del malware conocido. Dándole además el análisis de capacidades de '
                   f'<a href="https://github.com/mandiant/capa">capa</a> y las cargas que el fichero lleva '
                   f'escondidas, {"sube al" if pe["after"]["se"] > pe["before"]["se"] else "se queda en el"} '
                   f'{pc(pe["after"]["se"])}, sin dejar de acertar con los legítimos '
                   f'({pe["after"]["sp_k"]} de {pe["after"]["n_neg"]}).</p>')
        inv_corr = pe["after"].get("inv_corrected", who["inv_corrected"]["TP"])
        inv_ci = pe["after"].get("inv_corrected_ci")
    else:
        pe_line = (f'<p>Donde más le cuesta es en los programas de Windows: reconoce el '
                   f'{pc(gm["pe_strict"]["se"])} del malware conocido.</p>')
        inv_corr, inv_ci = who["inv_corrected_strict"], None
    corr_fp = gm["correction"]["fp"]["corrected"]
    inv_range = (f'entre el {pc(inv_ci[0])} y el {pc(inv_ci[1])}' if inv_ci else f'alrededor del {pc(inv_corr)}')

    tpl = (REPORTS.parent / "ci_study" / "visual_template.html").read_text(encoding="utf-8")
    vals = {
        "FP_RATE": pc(fp_rate), "FP_N": str(round(fp_rate * 100)), "N_FP": mill(n_fp),
        "WAFFLE": waffle([(BRICK, fp_rate), (GREY, gray), (INK, tp_rate)]),
        "TP": pc(tp_rate), "GRAY": pc(gray), "LIB_SHARE": pc(lib["fp_removed_share"]),
        "AFTER": pc(comb["precision_after"]), "BEFORE": pc(lib["precision_before"]),
        "ELF_SHARE": pc(elf_share), "WHERE": where, "WHY": why,
        "INV_N": num(inv_n), "INV_ROWS": inv_rows, "INV_AV": pc(inv["TP"]["estimate"]),
        "INV_CI": pc(inv["FP"]["estimate"]), "FN_WHY": bars(fn_rows), "PE_SHARE": pc(pe_share),
        "TOP_BUCKET": pc(by_av[-1]["fn_rate"]), "LOW_BUCKET": pc(by_av[0]["fn_rate"]),
        "STEPS": step_html, "FIX_ROWS": fix_rows, "FA_N": str(fa["n_tested"]), "FA_K": str(fa["n_matched"]),
        "NEG_K": str(ov["sp_k"]), "NEG_N": str(ov["n_neg"]), "SE": pc(ov["se"]), "SE_STRICT": pc(strict["se"]),
        "PE_LINE": pe_line, "CORR_FP": pc(corr_fp), "INV_RANGE": inv_range,
        "N_GOLD": num(ov["n_pos"] + ov["n_neg"]), "N_VAL": num(sum(d["val"]["n_source"].values())),
        "N_INV_S": num(d["inv"]["global"]["n_sample"]), "N_FP_S": num(g["n_sample"]),
    }
    for k, v in vals.items():
        tpl = tpl.replace("{{" + k + "}}", v)
    assert "{{" not in tpl, tpl[tpl.index("{{"):tpl.index("{{") + 40]
    return tpl


def run() -> None:
    out = REPORTS / "informe.html"
    out.write_text(build(), encoding="utf-8")
    print(f"informe: {out}")
