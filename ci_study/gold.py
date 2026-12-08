"""Conjunto de referencia para medir el acierto del juez.

Se muestrea por estrato desde tres poblaciones (ver studies.py): gold_mal, gold_ben y
gold_ben_any (relleno). Despues se combinan en el estudio "gold", que es el que se descarga,
se extrae (con la procedencia oculta) y se juzga mezclado y a ciegas. La etiqueta conocida se
guarda en la tabla gold_truth, que el juez nunca ve.
"""
from __future__ import annotations

import json

import pandas as pd

from .db import connect
from .sample import draw
from .studies import GOLD, GOLD_PARTS, STRATA

SCHEMA = """
CREATE TABLE IF NOT EXISTS gold_truth (
    sha256 TEXT PRIMARY KEY, stratum TEXT, part TEXT, truth TEXT, ci_verdict TEXT
);
"""


def _eligible(con, study: str, stratum: str) -> int:
    return con.execute(
        """SELECT count(*) FROM candidates c JOIN eligibility e USING (study, sha256)
           WHERE c.study=? AND c.stratum=? AND e.eligible""", [study, stratum]).fetchone()[0]


def sample_all(per_arm: int = 30, strata: list[str] | None = None) -> None:
    for st in strata or list(STRATA):
        draw("gold_mal", st, per_arm)
        draw("gold_ben", st, per_arm)
        con = connect()
        have = _eligible(con, "gold_ben", st)
        con.close()
        if have < per_arm:
            draw("gold_ben_any", st, per_arm - have)
    combine(per_arm, strata)


def combine(per_arm: int = 30, strata: list[str] | None = None) -> None:
    con = connect()
    con.execute(SCHEMA)
    in_fp = {r[0] for r in con.execute(
        "SELECT sha256 FROM eligibility WHERE study='fp' AND eligible").fetchall()}
    for st in strata or list(STRATA):
        taken = {"malicious": [], "benign": []}
        for part, truth in GOLD_PARTS.items():
            rows = con.execute(
                """SELECT c.sha256, c.day, c.search_order, f.ci_verdict FROM candidates c
                   JOIN eligibility e USING (study, sha256) JOIN files f USING (sha256)
                   WHERE c.study=? AND c.stratum=? AND e.eligible ORDER BY c.picked_at""",
                [part, st]).fetchall()
            for sha, day, order, ci in rows:
                if sha in in_fp or len(taken[truth]) >= per_arm:
                    continue
                if any(sha == s for lst in taken.values() for s, *_ in lst):
                    continue
                taken[truth].append((sha, day, order, ci, part))
        for truth, lst in taken.items():
            for sha, day, order, ci, part in lst:
                con.execute("INSERT OR IGNORE INTO candidates (study, sha256, stratum, day, search_order) "
                            "VALUES (?, ?, ?, ?, ?)", [GOLD, sha, st, day, order])
                con.execute("INSERT OR REPLACE INTO eligibility VALUES (?, ?, true, ?)", [GOLD, sha, part])
                con.execute("INSERT OR REPLACE INTO gold_truth VALUES (?, ?, ?, ?, ?)",
                            [sha, st, part, truth, ci])
    print(con.execute("""SELECT stratum, truth, part, count(*) FROM gold_truth
                         GROUP BY ALL ORDER BY 1, 2, 3""").fetchall())
    con.close()


# ------------------------------------------------------------------ medida del juez

MACHINE = {0x14c: "I386", 0x8664: "AMD64", 0x184: "ALPHA", 0x284: "ALPHA64", 0x1f0: "POWERPC",
           0x1c4: "ARMNT", 0xaa64: "ARM64", 0x200: "IA64"}
# Software legitimo de administracion o utilidades que los AV clasifican como amenaza.
TOOL_NAMES = {"connectwise", "screenconnect", "connectscreen", "passview", "netpass", "nirsoft",
              "gamehack", "anydesk", "teamviewer", "radmin", "ammyy"}
GRAY_CATS = {"pua", "adware", "hacktool"}


def truth_tier(attrs: dict) -> str:
    """Nivel de la verdad 'malicioso' segun la clasificacion popular de VT.

    malware: categoria dominante no es PUA, adware ni hacktool y no es una herramienta conocida.
    pua_tool: lo contrario. sin_clasificar: VT no da clasificacion.
    """
    p = attrs.get("popular_threat_classification") or {}
    cats = {c.get("value"): c.get("count", 0) for c in p.get("popular_threat_category") or []}
    names = {str(n.get("value", "")).lower() for n in p.get("popular_threat_name") or []}
    label = str(p.get("suggested_threat_label") or "").lower()
    if not cats and not names:
        return "sin_clasificar"
    if names & TOOL_NAMES or any(t in label for t in TOOL_NAMES):
        return "pua_tool"
    gray = sum(v for k, v in cats.items() if k in GRAY_CATS)
    other = sum(v for k, v in cats.items() if k not in GRAY_CATS)
    return "pua_tool" if gray >= other and gray > 0 else "malware"

def _final_labels(con, study: str, judge: str | None = None):
    """Etiqueta final del juez con la misma logica que analyze.load; en PE de la referencia,
    la del juez con capa si esta completa."""
    from .judge import PRIMARY
    if judge is None:
        df = _final_labels(con, study, PRIMARY)
        from .pecapa import ADOPT, JUDGE, adopted
        keep = adopted(con, study) if ADOPT else set()
        if keep:
            dx = _final_labels(con, study, JUDGE)
            dx = dx[dx["sha256"].isin(keep)]
            df = pd.concat([df[~df["sha256"].isin(keep)], dx], ignore_index=True)
        return df
    df = con.execute("""
        SELECT j1.sha256, j1.label AS p1, j2.label AS p2rev, j3.label AS p3, j4.label AS p4,
               j4.sha256 IS NOT NULL AS p4_done
        FROM judgments j1
        LEFT JOIN judgments j2 ON j2.study=j1.study AND j2.sha256=j1.sha256 AND j2.pass=2 AND j2.judge=j1.judge
        LEFT JOIN judgments j3 ON j3.study=j1.study AND j3.sha256=j1.sha256 AND j3.pass=3 AND j3.judge=j1.judge
        LEFT JOIN judgments j4 ON j4.study=j1.study AND j4.sha256=j1.sha256 AND j4.pass=4 AND j4.judge=j1.judge
        WHERE j1.study=? AND j1.pass=1 AND j1.judge=?""", [study, judge]).fetchdf()
    df["label_p12"] = df["p2rev"].where(df["p2rev"].notna(), df["p1"])
    df["final"] = df["label_p12"]
    m = df["p3"].notna() & (df["label_p12"] == "indeterminate")
    df.loc[m, "final"] = df.loc[m, "p3"]
    m4 = df["p4"].notna()
    df.loc[m4, "final"] = df.loc[m4, "p4"]
    return df


def metrics(n_boot: int = 2000) -> dict:
    import numpy as np
    import pandas as pd

    from .analyze import load, wilson

    con = connect()
    con.execute(SCHEMA)
    g = con.execute("SELECT * FROM gold_truth").fetchdf().merge(_final_labels(con, GOLD), on="sha256")
    fp = load(con, "fp")
    inv = load(con, "inverse")
    con.close()
    g["pred_mal"] = g["final"] == "malicious"
    g["pred_ben"] = g["final"] == "benign"
    g["is_ben"] = g["truth"] == "benign"
    g["pred_mal_p1"] = g["p1"] == "malicious"
    g["is_mal"] = g["truth"] == "malicious"
    con = connect()
    attrs = dict(con.execute("""SELECT g.sha256, f.attrs FROM gold_truth g JOIN files f USING (sha256)""").fetchall())
    con.close()
    parsed = {k: json.loads(v or "{}") for k, v in attrs.items()}
    g["arch"] = g["sha256"].map(lambda x: MACHINE.get((parsed.get(x, {}).get("pe_info") or {}).get("machine_type"), "?"))
    g["x86"] = g["arch"].isin(["I386", "AMD64"])
    g["tier"] = [truth_tier(parsed.get(x, {})) if m else "benign" for x, m in zip(g["sha256"], g["is_mal"])]

    def se_sp(d, col="pred_mal"):
        pos, neg = d[d["is_mal"]], d[~d["is_mal"]]
        se_k, sp_k = int(pos[col].sum()), int((~neg[col]).sum())
        return {"se": se_k / len(pos) if len(pos) else None, "se_k": se_k, "n_pos": int(len(pos)),
                "se_ci": wilson(se_k, len(pos)) if len(pos) else None,
                "sp": sp_k / len(neg) if len(neg) else None, "sp_k": sp_k, "n_neg": int(len(neg)),
                "sp_ci": wilson(sp_k, len(neg)) if len(neg) else None}

    out = {"overall": se_sp(g), "overall_p1": se_sp(g, "pred_mal_p1"),
           "hard_neg": se_sp(g[g["is_mal"] | (g["part"] == "gold_ben")]),
           "easy_neg": se_sp(g[g["is_mal"] | (g["part"] == "gold_ben_any")]),
           "labels_by_truth": g.groupby(["truth", "final"]).size().unstack(fill_value=0).to_dict("index"),
           "by_stratum": []}
    for st, d in g.groupby("stratum"):
        out["by_stratum"].append({"stratum": st, **se_sp(d),
                                  "n_hard_neg": int((d["part"] == "gold_ben").sum())})

    # Correccion de Rogan-Gladen del reparto del estudio principal (malicioso frente a no
    # malicioso), por estrato. Se/Sp del estrato si tiene al menos 20 y 20; si no, global.
    MIN = 20
    pooled = (g["pred_mal"][g["is_mal"]].mean(), (~g["pred_mal"][~g["is_mal"]]).mean())
    W = fp.groupby("stratum")["stratum_n"].first()
    W = W / W.sum()

    def corrected(gd, fd, pred="pred_mal", pos="is_mal", oc="TP"):
        pis = {}
        p_se, p_sp = gd[pred][gd[pos]].mean(), (~gd[pred][~gd[pos]]).mean()
        for st in W.index:
            gs, fs = gd[gd["stratum"] == st], fd[fd["stratum"] == st]
            npos, nneg = int(gs[pos].sum()), int((~gs[pos]).sum())
            if npos >= MIN and nneg >= MIN:
                se, sp = gs[pred][gs[pos]].mean(), (~gs[pred][~gs[pos]]).mean()
            else:
                se, sp = p_se, p_sp
            if se + sp - 1 <= 0.05:
                se, sp = p_se, p_sp
            q = (fs["outcome"] == oc).mean()
            pis[st] = float(np.clip((q + sp - 1) / (se + sp - 1), 0, 1))
        s = pd.Series(pis)
        return float((W * s).sum()), pis

    def correct_study(fd, pred="pred_mal", pos="is_mal", oc="TP", gg=None):
        g_ = gc if gg is None else gg
        Wd = fd.groupby("stratum")["stratum_n"].first()
        Wd = Wd / Wd.sum()
        nonlocal W
        W, keep = Wd, W
        est, per = corrected(g_, fd, pred, pos, oc)
        rng = np.random.default_rng(20261207)
        boots = []
        gi = [ix.to_numpy() for _, ix in g_.groupby("stratum").groups.items()]
        fi = [ix.to_numpy() for _, ix in fd.groupby("stratum").groups.items()]

        def resample(df, groups):
            return df.loc[np.concatenate([rng.choice(ix, len(ix)) for ix in groups])]
        for _ in range(n_boot):
            boots.append(corrected(resample(g_, gi), resample(fd, fi), pred, pos, oc)[0])
        lo, hi = np.nanpercentile(boots, [2.5, 97.5])
        obs = float((W * (fd["outcome"] == oc).groupby(fd["stratum"]).mean()).sum())
        W = keep
        return {"observed": obs, "corrected": est,
                "ci": [float(lo), float(hi)], "per_stratum": per}

    # Los PE de los estudios son x86/x64: si hay bastantes negativos PE x86/x64 en la
    # referencia, la especificidad de PE se mide solo con ellos.
    pe_neg_x86 = int(((g["stratum"] == "peexe") & ~g["is_mal"] & g["x86"]).sum())
    drop_pe = (g["stratum"] == "peexe") & ~g["is_mal"] & ~g["x86"]
    gc = g[~drop_pe] if pe_neg_x86 >= MIN else g
    # Verdad estricta: solo malware con clasificacion de VT que no es PUA ni herramienta.
    gs = gc[~(gc["is_mal"] & (gc["tier"] != "malware"))]
    pb = (g["pred_ben"][g["is_ben"]].mean(), (~g["pred_ben"][~g["is_ben"]]).mean())
    out["correction"] = {"fp": correct_study(fp), "fp_benign": correct_study(fp, "pred_ben", "is_ben", "FP"),
                         "pooled_se": float(pooled[0]), "pooled_sp": float(pooled[1]),
                         "benign_pooled_se": float(pb[0]), "benign_pooled_sp": float(pb[1]),
                         "rule": f"Se/Sp del estrato si n>={MIN} en ambos brazos; si no, global"}
    if not inv.empty and (inv["outcome"] != "INDET").all():
        out["correction"]["inverse"] = correct_study(inv)
        out["correction"]["inverse_benign"] = correct_study(inv, "pred_ben", "is_ben", "FP")
        out["correction"]["inverse_strict"] = correct_study(inv, gg=gs)
        out["correction"]["inverse_all_pe_neg"] = correct_study(inv, gg=g)
    out["correction"]["fp_strict"] = correct_study(fp, gg=gs)
    out["correction"]["pe_sp_x86_only"] = gc is not g
    pe_gs = gs[gs["stratum"] == "peexe"]
    out["pe_strict"] = se_sp(pe_gs)
    out["strict"] = se_sp(gs)
    # Arquitectura de los PE de referencia y nivel de la verdad maliciosa.
    pe = g[g["stratum"] == "peexe"]
    neg = pe[~pe["is_mal"]]
    nx = neg[neg["x86"]]
    k = int((~nx["pred_mal"]).sum())
    out["pe_arch"] = {"neg_by_arch": neg["arch"].value_counts().to_dict(),
                      "pos_by_arch": pe[pe["is_mal"]]["arch"].value_counts().to_dict(),
                      "neg_x86": int(len(nx)), "sp_x86_k": k,
                      "sp_x86": k / len(nx) if len(nx) else None,
                      "sp_x86_ci": wilson(k, len(nx)) if len(nx) else None}
    pos = g[g["is_mal"]]
    out["tiers"] = {"overall": {}, "peexe": {}}
    for scope, d in (("overall", pos), ("peexe", pos[pos["stratum"] == "peexe"])):
        for t, dd in d.groupby("tier"):
            kk = int(dd["pred_mal"].sum())
            out["tiers"][scope][t] = {"n": int(len(dd)), "se_k": kk, "se": kk / len(dd),
                                      "se_ci": wilson(kk, len(dd)),
                                      "labels": dd["final"].value_counts().to_dict()}
    out["tiers_by_stratum"] = pos.groupby(["stratum", "tier"]).size().unstack(fill_value=0).to_dict("index")
    errs = g[g["pred_mal"] != g["is_mal"]][["sha256", "stratum", "part", "truth", "final", "ci_verdict"]]
    from .config import REPORTS
    errs.to_csv(REPORTS / "gold_errors.csv", index=False)
    g.drop(columns=[], errors="ignore").to_csv(REPORTS / "gold_samples.csv", index=False)
    return out
