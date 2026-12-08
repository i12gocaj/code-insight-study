"""Analisis: tasas ponderadas por estrato, taxonomia de fallos, acuerdo entre jueces,
variables asociadas a los FP y clusters de las explicaciones de Code Insight."""
from __future__ import annotations

import json
import math

import numpy as np
import pandas as pd

from .config import REPORTS
from .db import connect

PRIMARY = "opus"
SECONDARY = "sonnet"
Z = 1.96


def wilson(k: int, n: int) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def outcome(label: str | None) -> str:
    return {"malicious": "TP", "benign": "FP", "pua_grayware": "GRAY",
            "dual_use_hacktool": "GRAY", "indeterminate": "INDET"}.get(label or "", "NA")


def _load(con, study: str, judge: str = PRIMARY) -> pd.DataFrame:
    df = con.execute("""
        SELECT c.stratum, s.n_est AS stratum_n, f.*, x.kind, x.truncated, x.features,
               j1.label AS p1_label, j1.confidence AS p1_conf, j1.summary AS p1_summary,
               j2.label AS p1_revised, j2.category, j2.secondary, j2.summary AS ci_error,
               j2.raw AS p2_raw, jb.label AS b_label,
               j3.label AS p3_label, j3.confidence AS p3_conf, j3.category AS p3_basis,
               j3.summary AS p3_summary, j3b.label AS p3b_label,
               j4.label AS p4_revised, j4.summary AS p4_reason, j4.raw IS NOT NULL AS p4_done,
               r.av_malicious AS av_now, r.av_suspicious AS av_susp_now,
               r.last_analysis_date AS last_scan_now
        FROM eligibility e
        JOIN candidates c USING (study, sha256)
        JOIN strata s ON s.study = c.study AND s.stratum = c.stratum
        JOIN files f ON f.sha256 = e.sha256
        JOIN extracts x ON x.sha256 = e.sha256
        JOIN judgments j1 ON j1.study = e.study AND j1.sha256 = e.sha256 AND j1.pass = 1 AND j1.judge = ?
        LEFT JOIN judgments j2 ON j2.study = e.study AND j2.sha256 = e.sha256 AND j2.pass = 2 AND j2.judge = ?
        LEFT JOIN judgments jb ON jb.study = e.study AND jb.sha256 = e.sha256 AND jb.pass = 1 AND jb.judge = ?
        LEFT JOIN judgments j3 ON j3.study = e.study AND j3.sha256 = e.sha256 AND j3.pass = 3 AND j3.judge = ?
        LEFT JOIN judgments j3b ON j3b.study = e.study AND j3b.sha256 = e.sha256 AND j3b.pass = 3 AND j3b.judge = ?
        LEFT JOIN judgments j4 ON j4.study = e.study AND j4.sha256 = e.sha256 AND j4.pass = 4 AND j4.judge = ?
        LEFT JOIN recheck r ON r.sha256 = e.sha256
        WHERE e.study = ? AND e.eligible
    """, [judge, judge, SECONDARY, judge, SECONDARY, judge, study]).fetchdf()
    # Etiqueta antes de las pasadas de cierre (1 y 2) y etiqueta final (3 resuelve
    # indeterminados; 4 revisa con la parte no vista o el desensamblado).
    df["label_p12"] = df["p1_revised"].where(df["p1_revised"].notna(), df["p1_label"])
    df["final_label"] = df["label_p12"]
    m3 = df["p3_label"].notna() & (df["label_p12"] == "indeterminate")
    df.loc[m3, "final_label"] = df.loc[m3, "p3_label"]
    m4 = df["p4_revised"].notna()
    df.loc[m4, "final_label"] = df.loc[m4, "p4_revised"]
    df["outcome_p12"] = df["label_p12"].map(outcome)
    df["outcome"] = df["final_label"].map(outcome)
    df["revised"] = df["p1_revised"].notna()
    feats = df["features"].map(lambda s: json.loads(s) if isinstance(s, str) else {})
    fdf = pd.json_normalize(feats).add_prefix("f_")
    df = pd.concat([df.reset_index(drop=True), fdf], axis=1)
    return df



def load(con, study: str) -> pd.DataFrame:
    """Juicios del juez principal; en PE, los del juez con capa si ese estudio esta completo."""
    df = _load(con, study)
    from .pecapa import ADOPT, JUDGE, adopted
    keep = adopted(con, study) if ADOPT else set()
    if keep:
        dx = _load(con, study, JUDGE)
        dx = dx[dx["sha256"].isin(keep)]
        df = pd.concat([df[~df["sha256"].isin(keep)], dx], ignore_index=True)
    return df


def rates(df: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    rows = []
    N = df.groupby("stratum")["stratum_n"].first()
    total_N = N.sum()
    for st, g in df.groupby("stratum"):
        n = len(g)
        row = {"stratum": st, "N_est": int(N[st]), "n": n}
        for o in ("TP", "FP", "GRAY", "INDET"):
            k = int((g["outcome"] == o).sum())
            lo, hi = wilson(k, n)
            row[o] = k
            row[f"{o}_rate"] = k / n
            row[f"{o}_lo"], row[f"{o}_hi"] = lo, hi
        rows.append(row)
    t = pd.DataFrame(rows).sort_values("N_est", ascending=False)
    glob = {}
    for o in ("TP", "FP", "GRAY", "INDET"):
        w = t["N_est"] / total_N
        p = t[f"{o}_rate"]
        est = float((w * p).sum())
        # Varianza con pseudo-conteos (k+1)/(n+2): evita varianza 0 en estratos al 0% o 100%.
        pt = (t[o] + 1) / (t["n"] + 2)
        se = float(math.sqrt(((w ** 2) * pt * (1 - pt) / t["n"]).sum()))
        glob[o] = {"estimate": est, "lo": max(0.0, est - Z * se), "hi": min(1.0, est + Z * se)}
    glob["N_population"] = int(total_N)
    glob["n_sample"] = int(len(df))
    return t, glob


def categories(df: pd.DataFrame) -> pd.DataFrame:
    nm = df[df["outcome"].isin(["FP", "GRAY"]) & df["category"].notna()].copy()
    if nm.empty:
        return pd.DataFrame()
    # Peso de cada muestra en la poblacion: N_h / n_h.
    nh = df.groupby("stratum").size()
    nm["w"] = nm.apply(lambda r: r["stratum_n"] / nh[r["stratum"]], axis=1)
    out = nm.groupby("category").agg(n=("sha256", "size"), weight=("w", "sum")).reset_index()
    out["share_sample"] = out["n"] / out["n"].sum()
    out["share_weighted"] = out["weight"] / out["weight"].sum()
    by_stratum = nm.pivot_table(index="category", columns="stratum", values="sha256",
                                aggfunc="count", fill_value=0)
    return out.merge(by_stratum, left_on="category", right_index=True).sort_values("share_weighted", ascending=False)


def agreement(df: pd.DataFrame) -> dict:
    both = df[df["b_label"].notna()]
    if both.empty:
        return {}
    a = both["p1_label"]
    b = both["b_label"]

    def kappa(x, y):
        labels = sorted(set(x) | set(y))
        po = float((x == y).mean())
        pe = sum(float((x == l).mean()) * float((y == l).mean()) for l in labels)
        return (po - pe) / (1 - pe) if pe < 1 else 1.0, po

    k5, po5 = kappa(a, b)
    k2, po2 = kappa(a == "malicious", b == "malicious")
    conf = pd.crosstab(a, b).to_dict()
    return {"n": int(len(both)), "kappa_5": k5, "agree_5": po5, "kappa_bin": k2,
            "agree_bin": po2, "confusion": conf}


def vt_signals(df: pd.DataFrame) -> pd.DataFrame:
    s = df.copy()
    s["gti_mal"] = s["gti_verdict"].fillna("").str.contains("MALICIOUS", case=False)
    s["has_yara"] = s["yara"].map(lambda v: bool(json.loads(v)) if isinstance(v, str) else False)
    s["sandbox_mal"] = s["sandbox_verdicts"].map(
        lambda v: any(x.get("category") == "malicious" for x in json.loads(v).values())
        if isinstance(v, str) and v not in ("", "{}") else False)
    cols = ["signed", "gti_mal", "has_yara", "sandbox_mal", "truncated"]
    return s.groupby("outcome")[cols].mean().round(3)


def drivers(df: pd.DataFrame) -> dict:
    d = df[df["outcome"].isin(["TP", "FP"])].copy()
    if d["outcome"].nunique() < 2 or len(d) < 20:
        return {"note": "muestra insuficiente para el modelo explicativo", "n": int(len(d))}
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler
    y = (d["outcome"] == "FP").astype(int)
    X = pd.DataFrame({
        "log_size": np.log1p(d["size"].fillna(0)),
        "log_times_submitted": np.log1p(d["times_submitted"].fillna(0)),
        "unique_sources": d["unique_sources"].fillna(0),
        "signed": d["signed"].fillna(False).astype(int),
        "truncated": d["truncated"].fillna(False).astype(int),
        "entropy": d.get("f_entropy", 0),
        "has_behaviour": d.get("f_has_behaviour", False).astype(int),
        "b64_blob": d.get("f_b64_blob", False).astype(int),
        "has_urls": (d.get("f_n_urls", 0) > 0).astype(int),
    })
    for c in [c for c in d.columns if c.startswith("f_kw_")]:
        X[c[2:]] = d[c].fillna(False).astype(int)
    X = pd.concat([X, pd.get_dummies(d["stratum"], prefix="st").astype(int)], axis=1).fillna(0)
    Xs = StandardScaler().fit_transform(X)
    m = LogisticRegression(C=0.5, max_iter=2000).fit(Xs, y)
    coef = sorted(zip(X.columns, m.coef_[0]), key=lambda t: -abs(t[1]))
    uni = {}
    for c in X.columns:
        if X[c].nunique() == 2:
            g = y.groupby(X[c]).agg(["mean", "size"])
            uni[c] = {str(int(k)): {"fp_rate": float(v["mean"]), "n": int(v["size"])} for k, v in g.iterrows()}
    return {"n": int(len(d)), "coef_std": [(k, float(v)) for k, v in coef],
            "univariate": uni}


def clusters(df: pd.DataFrame, k: int = 8) -> list[dict]:
    nm = df[df["outcome"].isin(["FP", "GRAY"]) & df["ci_analysis"].notna()]
    if len(nm) < 15:
        return []
    from sklearn.cluster import KMeans
    from sklearn.feature_extraction.text import TfidfVectorizer
    k = min(k, max(2, len(nm) // 5))
    vec = TfidfVectorizer(max_features=3000, stop_words="english", ngram_range=(1, 2), min_df=2)
    X = vec.fit_transform(nm["ci_analysis"])
    km = KMeans(n_clusters=k, n_init=10, random_state=0).fit(X)
    terms = np.array(vec.get_feature_names_out())
    out = []
    for c in range(k):
        idx = np.where(km.labels_ == c)[0]
        top = terms[np.argsort(-km.cluster_centers_[c])[:12]].tolist()
        sub = nm.iloc[idx]
        out.append({"cluster": c, "n": int(len(idx)), "top_terms": top,
                    "strata": sub["stratum"].value_counts().to_dict(),
                    "categories": sub["category"].value_counts().to_dict(),
                    "examples": sub["sha256"].head(5).tolist()})
    return sorted(out, key=lambda r: -r["n"])


def resolution(df: pd.DataFrame, t: pd.DataFrame) -> dict:
    """Pasada 3 (indeterminados), pasada 4 (anexos) y sensibilidad."""
    ind = df[df["outcome_p12"] == "INDET"]
    res = {"n_indet": int(len(ind)), "resolved": int(ind["p3_label"].notna().sum()),
           "p3_labels": ind["p3_label"].value_counts().to_dict(),
           "p3_basis": ind["p3_basis"].value_counts().to_dict(),
           "p3_label_by_basis": pd.crosstab(ind["p3_basis"], ind["p3_label"]).to_dict()}
    both = ind[ind["p3_label"].notna() & ind["p3b_label"].notna()]
    if len(both):
        a, b = both["p3_label"], both["p3b_label"]
        res["p3_agree"] = float((a == b).mean())
        res["p3_agree_bin"] = float(((a == "malicious") == (b == "malicious")).mean())
        res["p3_n_both"] = int(len(both))
    # Sensibilidad: resoluciones "debil" vueltas a indeterminado.
    weak = df.copy()
    mw = (weak["outcome_p12"] == "INDET") & (weak["p3_basis"] == "debil")
    weak.loc[mw, "outcome"] = "INDET"
    _t, g = rates(weak)
    res["global_if_weak_unresolved"] = {o: g[o]["estimate"] for o in ("TP", "FP", "GRAY", "INDET")}
    # Pasada 4
    p4 = df[df["p4_done"].fillna(False)]
    rev = p4[p4["p4_revised"].notna()]
    res["p4_n"] = int(len(p4))
    res["p4_revised"] = int(len(rev))
    res["p4_transitions"] = (rev["label_p12"] + " -> " + rev["p4_revised"]).value_counts().to_dict()
    return res


def annex_breakdown(con, df: pd.DataFrame, study: str) -> dict:
    a = con.execute("SELECT sha256, purpose, n_items FROM annexes WHERE study=?", [study]).fetchdf()
    out = {}
    for purpose in ("complement", "disasm"):
        shas = set(a[(a.purpose == purpose)].sha256)
        sub = df[df["sha256"].isin(shas)]
        judged = sub[sub["p4_done"].fillna(False)] if purpose == "disasm" else \
            sub[sub["sha256"].isin(set(a[(a.purpose == purpose) & (a.n_items > 0)].sha256))]
        k = int((judged["p4_revised"].notna() & (judged["p4_revised"] != judged["label_p12"])).sum())
        to_mal = int((judged["p4_revised"] == "malicious").sum())
        lo, hi = wilson(k, len(judged))
        out[purpose] = {"n_total": int(len(sub)), "n_judged": int(len(judged)),
                        "n_no_new_indicators": int(len(sub) - len(judged)) if purpose == "complement" else 0,
                        "revised": k, "to_malicious": to_mal, "rate": k / len(judged) if len(judged) else 0,
                        "lo": lo, "hi": hi}
    return out


def recheck_stats(df: pd.DataFrame) -> dict:
    d = df[df["last_scan_now"].notna()].copy()
    if d.empty:
        return {}
    gap = (pd.to_datetime(d["last_scan_now"]) - pd.to_datetime(d["first_submission_date"])).dt.days
    age = (pd.Timestamp.utcnow().tz_localize(None) - pd.to_datetime(d["last_scan_now"])).dt.days
    return {"n": int(len(d)), "detected_now": int(((d["av_now"] + d["av_susp_now"]) > 0).sum()),
            "scanned_only_at_upload": float((gap < 2).mean()),
            "last_scan_older_60d": float((age > 60).mean()),
            "median_gap_days": float(gap.median())}


def nonresponse_stats(con, t: pd.DataFrame, study: str) -> dict:
    con.execute("CREATE TABLE IF NOT EXISTS nonresponse (study TEXT, sha256 TEXT, stratum TEXT, reason TEXT, substitute TEXT)")
    nr = con.execute("SELECT stratum, substitute FROM nonresponse WHERE study=?", [study]).fetchdf()
    if nr.empty:
        return {"n": 0}
    add = nr["stratum"].value_counts().to_dict()
    W = t["N_est"] / t["N_est"].sum()
    bounds = {}
    for case in ("FP", "TP"):
        fp = []
        for _, r in t.iterrows():
            k = add.get(r["stratum"], 0)
            fp.append((r["FP"] + (k if case == "FP" else 0)) / (r["n"] + k))
        bounds[f"all_{case}"] = float((W * pd.Series(fp, index=t.index)).sum())
    return {"n": int(len(nr)), "substituted": int(nr["substitute"].notna().sum()),
            "by_stratum": add, "fp_bounds": bounds}


def sample_size(t: pd.DataFrame) -> dict:
    N = t["N_est"].to_numpy(float)
    n = t["n"].to_numpy(float)
    W = N / N.sum()
    p = t["FP_rate"].to_numpy()

    def half(nn):
        return float(Z * np.sqrt((W ** 2 * p * (1 - p) / nn).sum()))

    S = np.sqrt(np.clip(p * (1 - p), 0.01, None))
    ney = N * S / (N * S).sum() * n.sum()
    i = list(t["stratum"]).index("elf") if "elf" in list(t["stratum"]) else None
    out = {"fp_halfwidth": half(n),
           "fp_halfwidth_neyman_same_n": half(np.maximum(ney, 30)),
           "neyman_alloc": dict(zip(t["stratum"], np.round(ney).astype(int).tolist())),
           "stratum_halfwidth_max": float(max((t["FP_hi"] - t["FP_lo"]) / 2))}
    if i is not None:
        for add in (200, 400):
            n2 = n.copy()
            n2[i] += add
            out[f"fp_halfwidth_elf_plus_{add}"] = half(n2)
        sens = {}
        for f in (0.8, 1.2):
            N2 = N.copy()
            N2[i] *= f
            W2 = N2 / N2.sum()
            sens[f"elf_x{f}"] = {"FP": float((W2 * p).sum()), "TP": float((W2 * t["TP_rate"].to_numpy()).sum())}
        out["sensitivity_N_elf"] = sens
    return out


GENERIC = ("heur", "generic", "gen:", "gen.", "ml.", "ai.", "score", "static", "suspicious",
           "malicious", "unsafe", "riskware", "behaveslike", "confidence", "artemis", "susgen",
           "agent", "trojan.script", "malware.ai")


def _generic(name: str) -> bool:
    n = (name or "").lower()
    return any(g in n for g in GENERIC)


def rescan_stats(con, df: pd.DataFrame) -> dict:
    con.execute("CREATE TABLE IF NOT EXISTS rescan (sha256 TEXT PRIMARY KEY)")
    cols = {r[0] for r in con.execute("DESCRIBE rescan").fetchall()}
    if "status" not in cols:
        return {}
    r = con.execute("SELECT * FROM rescan WHERE status='completed'").fetchdf()
    if r.empty:
        return {}
    d = df[["sha256", "stratum", "stratum_n", "outcome", "final_label", "category"]].merge(r, on="sha256")
    d["det"] = d["av_malicious"].fillna(0).astype(int)
    d["det_any"] = d["det"] + d["av_suspicious"].fillna(0).astype(int)
    out = {"n_requested": int(con.execute("SELECT count(*) FROM rescan").fetchone()[0]),
           "n_completed": int(len(d)), "engines_median": float(d["engines"].median()),
           "ci_still_malicious": float((d["ci_verdict"] == "malicious").mean()),
           "by_outcome": {}, "by_stratum": [], "lift": {}}
    for k in (1, 2, 5):
        for o in ("TP", "FP", "GRAY"):
            g = d[d["outcome"] == o]
            x = int((g["det"] >= k).sum())
            lo, hi = wilson(x, len(g))
            out["by_outcome"].setdefault(f"ge{k}", {})[o] = {
                "k": x, "n": int(len(g)), "rate": x / len(g) if len(g) else float("nan"),
                "lo": lo, "hi": hi}
        b = out["by_outcome"][f"ge{k}"]
        out["lift"][f"ge{k}"] = (b["TP"]["rate"] / b["FP"]["rate"]) if b["FP"]["rate"] else None
        # tasa ponderada de deteccion en toda la poblacion
        w = d.groupby("stratum")["stratum_n"].first()
        rate = d.groupby("stratum").apply(lambda g: (g["det"] >= k).mean())
        out[f"pop_detected_ge{k}"] = float((w * rate).sum() / w.sum())
    for st, g in d.groupby("stratum"):
        row = {"stratum": st, "n": int(len(g))}
        for o in ("TP", "FP", "GRAY"):
            gg = g[g["outcome"] == o]
            row[o] = f"{int((gg['det'] >= 2).sum())}/{len(gg)}"
        out["by_stratum"].append(row)
    # nombres de deteccion: genericos/heuristicos frente a familias concretas
    for o in ("TP", "FP"):
        names = [v for js in d.loc[(d["outcome"] == o) & (d["det"] > 0), "detections"]
                 for v in json.loads(js or "{}").values() if v]
        out[f"generic_share_{o}"] = (sum(map(_generic, names)) / len(names)) if names else None
        out[f"n_names_{o}"] = len(names)
    # FP del juez con deteccion fuerte: candidatos a error del juez
    fpd = d[(d["outcome"] == "FP") & (d["det"] >= 2)].sort_values("det", ascending=False)
    fpd[["sha256", "stratum", "final_label", "category", "det", "engines", "threat_label",
         "detections"]].to_csv(REPORTS / "fp_rescan_disagreements.csv", index=False)
    tpu = d[(d["outcome"] == "TP") & (d["det"] == 0)]
    out["fp_detected_ge2"] = int(len(fpd))
    out["tp_undetected"] = int(len(tpu))
    out["fp_detected_categories"] = fpd["category"].value_counts().to_dict()
    out["fp_detected_strata"] = fpd["stratum"].value_counts().to_dict()
    return out


def run(study: str) -> dict:
    con = connect()
    con.execute("CREATE TABLE IF NOT EXISTS recheck (sha256 TEXT PRIMARY KEY, checked_at TIMESTAMP, last_analysis_date TIMESTAMP, av_malicious INTEGER, av_suspicious INTEGER, engines INTEGER, ci_verdict TEXT, threat_label TEXT)")
    df = load(con, study)
    con.close()
    REPORTS.mkdir(parents=True, exist_ok=True)
    if df.empty:
        print("sin juicios cargados")
        return {}
    t, glob = rates(df)
    cats = categories(df)
    con = connect()
    extra = {"resolution": resolution(df, t), "annexes": annex_breakdown(con, df, study),
             "recheck": recheck_stats(df), "nonresponse": nonresponse_stats(con, t, study),
             "sample_size": sample_size(t), "rescan": rescan_stats(con, df)}
    con.close()
    res = {
        "study": study,
        "global": glob,
        "strata": t.to_dict("records"),
        "categories": cats.to_dict("records") if not cats.empty else [],
        "agreement": agreement(df),
        "vt_signals": vt_signals(df).reset_index().to_dict("records"),
        "drivers": drivers(df),
        "clusters": clusters(df),
        "revised_after_ci": int(df["revised"].sum()),
        "revised_to": df.loc[df["revised"], "p1_revised"].value_counts().to_dict(),
        **extra,
    }
    (REPORTS / f"{study}_analysis.json").write_text(json.dumps(res, indent=1, default=str, ensure_ascii=False))
    df.drop(columns=["attrs", "features", "p2_raw"], errors="ignore").to_csv(REPORTS / f"{study}_samples.csv", index=False)
    if not cats.empty:
        cats.to_csv(REPORTS / f"{study}_categories.csv", index=False)
    t.to_csv(REPORTS / f"{study}_strata.csv", index=False)
    print(json.dumps(res["global"], indent=1))
    return res
