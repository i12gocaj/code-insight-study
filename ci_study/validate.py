"""Validacion de las reglas de arreglo con muestras nuevas.

Las reglas de la sintesis (libaot, coherencia explicacion/veredicto, PDF casi sin texto con
enlace, arquitectura ELF) se disenaron mirando las mismas muestras con las que se midio su
precision. Aqui se miden en muestras nuevas de las mismas poblaciones:

- val_fp: zona "CI malicioso, 0 AV". Lectura ciega de la explicacion de todas; se juzgan las
  que tocan una regla (lectura benigna o ambigua, o nombre libaot).
- val_inv: zona "CI benigno, 10+ AV", solo PDF y ELF. Se juzgan las que tocan una regla.
- val_pdf_ben: PDF que Code Insight llama benignos y ningun AV detecta, donde la regla de PDF
  daria falsas alarmas. Se juzgan las que tocan la regla.

Las muestras que se juzgan van al estudio "val" (ruta de lotes s3), mezcladas.
"""
from __future__ import annotations

import ast
import json

import pandas as pd

from .analyze import wilson
from .config import DATA, REPORTS
from .db import connect
from .studies import VAL

CCV = DATA / "judge" / "cc_val"
SCHEMA = """CREATE TABLE IF NOT EXISTS val_rules (
    source TEXT, sha256 TEXT, stratum TEXT, rule TEXT, matched BOOLEAN,
    PRIMARY KEY (source, sha256, rule));"""


def _names(v) -> list[str]:
    if isinstance(v, list):
        return v
    try:
        return list(json.loads(v)) if isinstance(v, str) else []
    except ValueError:
        try:
            return list(ast.literal_eval(v))
        except (ValueError, SyntaxError):
            return []


def _eligible(con, study: str) -> pd.DataFrame:
    return con.execute("""SELECT c.sha256, c.stratum, f.ci_analysis, f.names FROM candidates c
                          JOIN eligibility e USING (study, sha256) JOIN files f USING (sha256)
                          WHERE c.study=? AND e.eligible""", [study]).fetchdf()


def prepare_readings(batch: int = 100) -> None:
    """Lotes de lectura ciega de la explicacion para val_fp (mismo formato que data/judge/cc)."""
    con = connect()
    df = _eligible(con, "val_fp")
    con.close()
    df = df[df["ci_analysis"].fillna("").str.strip() != ""].sort_values("sha256")
    CCV.mkdir(parents=True, exist_ok=True)
    key = {}
    items = []
    for i, r in enumerate(df.itertuples()):
        k = f"v{i:05d}"
        key[k] = {"study": "val_fp", "sha256": r.sha256}
        items.append({"id": k, "text": r.ci_analysis})
    (CCV / "key.json").write_text(json.dumps(key))
    rubric = str(DATA.parent / "docs" / "consistency_check.md")
    for b in range(0, len(items), batch):
        p = CCV / f"batch_{b // batch:04d}.json"
        p.write_text(json.dumps({"rubric": rubric,
                                 "result_path": str(p).replace(".json", ".result.jsonl"),
                                 "items": items[b:b + batch]}, indent=1, ensure_ascii=False))
    print(f"lecturas: {len(items)} en {(len(items) + batch - 1) // batch} lotes en {CCV}")


def readings() -> pd.DataFrame:
    key = json.loads((CCV / "key.json").read_text())
    rows = []
    for p in sorted(CCV.glob("batch_*.result.jsonl")):
        for line in p.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                k = key.get(r.get("id"))
                if k and r.get("reading") in ("malicious", "benign", "mixed"):
                    rows.append({"sha256": k["sha256"], "reading": r["reading"]})
    return pd.DataFrame(rows, columns=["sha256", "reading"])


def apply_rules() -> None:
    """Evalua cada regla en las muestras nuevas y mete en 'val' las que tocan alguna."""
    from .elf import profile
    from .synthesis import REAL_ARCH, _ci_arch, _pdf_text_len

    con = connect()
    con.execute(SCHEMA)
    rows = []
    # zona 0 AV
    fp = _eligible(con, "val_fp").merge(readings(), on="sha256", how="left")
    for r in fp.itertuples():
        libaot = any("libaot-" in str(n).lower() for n in _names(r.names))
        rows += [("val_fp", r.sha256, r.stratum, "libaot", libaot),
                 ("val_fp", r.sha256, r.stratum, "consistency", r.reading == "benign"),
                 ("val_fp", r.sha256, r.stratum, "consistency_loose", r.reading in ("benign", "mixed")),
                 ("val_fp", r.sha256, r.stratum, "reading_" + str(r.reading), True)]
    # zona 10+ AV y PDF benignos
    for src in ("val_inv", "val_pdf_ben"):
        d = con.execute("""SELECT c.sha256, c.stratum, f.ci_analysis, f.names, x.path, x.features
                           FROM candidates c JOIN eligibility e USING (study, sha256)
                           JOIN files f USING (sha256) JOIN extracts x USING (sha256)
                           WHERE c.study=? AND e.eligible AND x.error IS NULL""", [src]).fetchdf()
        for r in d.itertuples():
            if r.stratum == "pdf":
                urls = (json.loads(r.features) if isinstance(r.features, str) else {}).get("n_urls", 0) or 0
                rows.append((src, r.sha256, r.stratum, "pdf_link_only",
                             _pdf_text_len(r.path) < 300 and urls >= 1))
            elif r.stratum == "elf":
                real = profile(r.sha256, _names(r.names)).get("arch")
                real = REAL_ARCH.get(str(real), str(real)) if real else None
                ci = _ci_arch(r.ci_analysis)
                rows.append((src, r.sha256, r.stratum, "elf_arch",
                             bool(ci and real and ci != real)))
    con.executemany("INSERT OR REPLACE INTO val_rules VALUES (?, ?, ?, ?, ?)",
                    [list(x) for x in rows])
    hit = con.execute("""SELECT DISTINCT v.source, v.sha256, v.stratum, c.day, c.search_order
                         FROM val_rules v JOIN candidates c ON c.study=v.source AND c.sha256=v.sha256
                         WHERE v.matched AND v.rule NOT LIKE 'reading_%'""").fetchall()
    for src, sha, st, day, order in hit:
        con.execute("INSERT OR IGNORE INTO candidates (study, sha256, stratum, day, search_order) "
                    "VALUES (?, ?, ?, ?, ?)", [VAL, sha, st, day, order])
        con.execute("INSERT OR REPLACE INTO eligibility VALUES (?, ?, true, ?)", [VAL, sha, src])
    print(con.execute("""SELECT source, rule, count(*) FILTER (WHERE matched), count(*)
                         FROM val_rules GROUP BY ALL ORDER BY 1, 2""").fetchall())
    print("a juzgar:", len(hit))
    con.close()


def _in_sample() -> dict:
    p = REPORTS / "synthesis.json"
    if not p.exists():
        return {}
    sim = json.loads(p.read_text()).get("simulation", {})
    out = {}
    for zone in ("fp", "inverse"):
        for k, v in (sim.get(zone) or {}).items():
            if isinstance(v, dict) and "rule_precision" in v:
                out[(zone, k)] = (v["rule_precision"], v["n_matched"])
    return out


def results() -> dict:
    from .gold import _final_labels

    con = connect()
    lab = _final_labels(con, VAL)[["sha256", "final"]]
    vr = con.execute("SELECT * FROM val_rules").fetchdf()
    n_src = dict(con.execute("""SELECT study, count(*) FROM eligibility
                                WHERE study IN ('val_fp','val_inv','val_pdf_ben') AND eligible
                                GROUP BY 1""").fetchall())
    elf_fp = con.execute("""SELECT count(*) FROM candidates c JOIN eligibility e USING (study, sha256)
                            WHERE c.study='val_fp' AND e.eligible AND c.stratum='elf'""").fetchone()[0]
    con.close()
    m = vr[vr["matched"] & ~vr["rule"].str.startswith("reading_")].merge(lab, on="sha256", how="left")
    if m["final"].isna().any():
        raise SystemExit(f"faltan juicios: {int(m['final'].isna().sum())}")
    ins = _in_sample()
    res = {"n_source": n_src, "rules": []}
    spec = [("val_fp", "libaot", "fp", "suppress"), ("val_fp", "consistency", "fp", "suppress"),
            ("val_fp", "consistency_loose", "fp", "suppress"),
            ("val_inv", "pdf_link_only", "inverse", "flag"), ("val_inv", "elf_arch", "inverse", "flag"),
            ("val_pdf_ben", "pdf_link_only", None, "false_alarm")]
    for src, rule, zone, kind in spec:
        d = m[(m["source"] == src) & (m["rule"] == rule)]
        tot = int(((vr["source"] == src) & (vr["rule"] == rule)).sum())
        n = len(d)
        good = int((d["final"] == ("malicious" if kind == "flag" else "benign")).sum()) if kind != "false_alarm" \
            else int((d["final"] != "malicious").sum())
        r = {"source": src, "rule": rule, "kind": kind, "n_tested": tot, "n_matched": n,
             "match_rate": n / tot if tot else None, "k": good,
             "precision": good / n if n else None, "ci": wilson(good, n) if n else None,
             "labels": d["final"].value_counts().to_dict()}
        if zone and (zone, rule) in ins:
            r["in_sample_precision"], r["in_sample_n"] = ins[(zone, rule)]
        res["rules"].append(r)
    rd = vr[vr["rule"].str.startswith("reading_")].copy()
    rd["reading"] = rd["rule"].str.replace("reading_", "")
    res["readings"] = rd["reading"].value_counts().to_dict()
    lib = vr[(vr["source"] == "val_fp") & (vr["rule"] == "libaot") & vr["matched"]]
    res["libaot_share_elf"] = [int(len(lib)), int(elf_fp)]
    (REPORTS / "validation.json").write_text(json.dumps(res, indent=1, default=str))
    return res


NAMES = {"libaot": "Regla `libaot`", "consistency": "Coherencia (explicación benigna)",
         "consistency_loose": "Coherencia amplia (benigna o ambigua)",
         "pdf_link_only": "PDF casi sin texto y con enlace", "elf_arch": "ELF: arquitectura distinta"}


LAB_ES = {"malicious": "maliciosa", "benign": "benigna", "mixed": "ambigua",
          "pua_grayware": "PUA", "dual_use_hacktool": "doble uso", "indeterminate": "indeterminada"}


def _dist(d: dict) -> str:
    return ", ".join(f"{LAB_ES.get(k, k)} {v}" for k, v in sorted(d.items(), key=lambda x: -x[1]))


def fa_sentence(fa: dict) -> str:
    """Falsas alarmas de la regla de PDF en PDF que CI llama benignos con 0 AV."""
    from .synthesis import pct
    n, m = fa["n_tested"], fa["n_matched"]
    head = (f"Entre {n} PDF nuevos que Code Insight llama benignos y ningún AV detecta, la regla "
            f"salta en {m}")
    if m == 0:
        hi = wilson(0, n)[1]
        return (head + f". No hay falsas alarmas medibles: con 0 de {n}, la tasa real de disparo en "
                f"esa población está por debajo de {pct(hi)} (IC 95%).")
    return (head + f" ({pct(fa['match_rate'])}). De esos, el juez considera no maliciosos "
            f"{fa['k']}: son las falsas alarmas que añadiría la regla si se aplicase a todos los "
            f"PDF que Code Insight da por benignos. Etiquetas del juez: {_dist(fa['labels'])}.")


def report() -> None:
    from .synthesis import pct
    res = results()
    L = ["# Validación de las reglas con muestras nuevas", "",
         "Las reglas de `synthesis.md` se diseñaron mirando las mismas muestras con las que se midió "
         "su precisión, así que esa precisión es optimista. Aquí se aplican sin cambios a muestras "
         "nuevas de las mismas poblaciones (ninguna estaba en ningún estudio anterior) y se juzgan "
         "con el mismo juez ciego las que tocan alguna regla.", "",
         f"Muestras nuevas: {res['n_source'].get('val_fp', 0)} de la zona \"CI malicioso, 0 AV\" "
         f"(todos los estratos), {res['n_source'].get('val_inv', 0)} de la zona \"CI benigno, 10+ "
         f"AV\" (PDF y ELF) y {res['n_source'].get('val_pdf_ben', 0)} PDF que Code Insight llama "
         "benignos sin ninguna detección AV.", "",
         "| Regla | Zona | Probadas | Tocan la regla | Precisión nueva | IC 95% | Precisión en la muestra original |",
         "|---|---|---|---|---|---|---|"]
    zone = {"val_fp": "0 AV", "val_inv": "10+ AV", "val_pdf_ben": "PDF benignos, 0 AV"}
    for r in res["rules"]:
        if r["kind"] == "false_alarm":
            continue
        ins = (f"{pct(r['in_sample_precision'])} (n={r['in_sample_n']})"
               if r.get("in_sample_precision") is not None else "n/d")
        L.append(f"| {NAMES[r['rule']]} | {zone[r['source']]} | {r['n_tested']} | {r['n_matched']} | "
                 f"{pct(r['precision'])} | {pct(r['ci'][0]) if r['ci'] else 'n/d'} a "
                 f"{pct(r['ci'][1]) if r['ci'] else 'n/d'} | {ins} |")
    L += ["", "\"Precisión\" es la parte de los casos que toca la regla que de verdad eran un error "
          "de Code Insight según el juez: benignos en la zona \"0 AV\" (falsos positivos que la "
          "regla quitaría) y maliciosos en la zona \"10+ AV\" (falsos negativos que recuperaría).", ""]
    fa = next(r for r in res["rules"] if r["kind"] == "false_alarm")
    L += ["## Coste de la regla de PDF fuera de la zona estudiada", "", fa_sentence(fa), ""]
    la = res["libaot_share_elf"]
    L += ["## Peso de `libaot` en la muestra nueva", "",
          f"{la[0]} de los {la[1]} ELF nuevos de la zona \"0 AV\" son librerías `libaot`.", "",
          "## Lectura ciega de las explicaciones nuevas", "",
          f"Reparto: {_dist(res['readings'])}.", ""]
    (REPORTS / "validation.md").write_text("\n".join(L), encoding="utf-8")
    print(f"informe: {REPORTS / 'validation.md'}")
