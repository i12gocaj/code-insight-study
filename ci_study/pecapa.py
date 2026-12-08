"""PE con capa: extracto ampliado para medir mejor al juez en PE.

El juez falla sobre todo en PE con la carga incrustada o cifrada (loaders y droppers): el
codigo anfitrion parece inocuo. Este modulo anade al extracto de cada PE:

- capacidades detectadas por capa (reglas estaticas de comportamiento; no ejecuta nada);
- ejecutables incrustados (en claro o con XOR de un byte), con su estructura, strings y capa.

Los binarios se escriben en claro solo mientras capa los analiza, en data/pe_clear (0400, sin
permiso de ejecucion), y se borran al terminar. Los PE se vuelven a juzgar a ciegas con el
juez JUDGE (las pasadas 1 a 3 de siempre), sin tocar los juicios anteriores.
"""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from .config import DATA, ROOT
from .db import connect
from .download import load
from .studies import X86_MACHINES

JUDGE = "opusx"
# Usar los juicios de JUDGE en PE (solo cuando los tres estudios esten juzgados).
ADOPT = True
CLEAR = DATA / "pe_clear"
CAPA_OUT = DATA / "capa"
XDIR = DATA / "extracts_x"
RULES = ROOT / "tools" / "capa-rules-10.0.0"
SIGS = ROOT / "tools" / "capa-sigs"
DOS_STUB = b"This program cannot be run in DOS mode"
STUDIES = ("gold", "fp", "inverse")


def targets(con) -> list[tuple[str, str]]:
    """(study, sha256) de los PE a rejuzgar: referencia (positivos y negativos x86/x64) e
    inverso y principal (todo el estrato PE)."""
    out = []
    for sha, truth, attrs in con.execute(
            """SELECT g.sha256, g.truth, f.attrs FROM gold_truth g JOIN files f USING (sha256)
               WHERE g.stratum='peexe' ORDER BY g.sha256""").fetchall():
        mt = (json.loads(attrs or "{}").get("pe_info") or {}).get("machine_type")
        if truth == "malicious" or mt in X86_MACHINES:
            out.append(("gold", sha))
    for st in ("fp", "inverse"):
        out += [(st, s) for (s,) in con.execute(
            """SELECT e.sha256 FROM eligibility e JOIN candidates c USING (study, sha256)
               WHERE e.study=? AND e.eligible AND c.stratum='peexe' ORDER BY e.sha256""",
            [st]).fetchall()]
    return out


# ---------------------------------------------------------------- capa

def _capa_bin() -> str:
    b = shutil.which("capa") or str(ROOT / ".venv" / "bin" / "capa")
    return b


def _run_capa(name: str, data: bytes, timeout: int = 900) -> dict:
    CLEAR.mkdir(parents=True, exist_ok=True)
    os.chmod(CLEAR, 0o700)
    p = CLEAR / f"{name}.bin"
    try:
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, 0o400)
        r = subprocess.run([_capa_bin(), "-j", "-r", str(RULES), "-s", str(SIGS), str(p)],
                           capture_output=True, timeout=timeout, cwd=str(CLEAR))
        if not r.stdout.strip():
            return {"error": (r.stderr.decode(errors="replace").strip().splitlines() or ["sin salida"])[-1][:300]}
        return json.loads(r.stdout)
    except subprocess.TimeoutExpired:
        return {"error": f"timeout {timeout}s"}
    except Exception as e:  # noqa: BLE001
        return {"error": f"{type(e).__name__}: {str(e)[:200]}"}
    finally:
        try:
            os.chmod(p, 0o600)
            p.unlink()
        except FileNotFoundError:
            pass


def condense(res: dict, limit: int = 120) -> tuple[str, dict]:
    """Capacidades legibles (sin reglas de libreria ni internas) y resumen numerico."""
    if not res or "error" in res:
        return f"(capa no pudo analizarlo: {res.get('error') if res else 'sin resultado'})", {"error": True}
    rows, limits = [], []
    for name, r in (res.get("rules") or {}).items():
        meta = r.get("meta") or {}
        ns = meta.get("namespace") or ""
        if ns.startswith("internal/limitation"):
            limits.append(name)
            continue
        if meta.get("lib") or ns.startswith("internal"):
            continue
        att = ", ".join(sorted({a.get("id", "") for a in meta.get("attack") or [] if a.get("id")}))
        n = len(r.get("matches") or [])
        rows.append((ns, name, att, n))
    rows.sort()
    lines = [f"- {name}  [{ns}]" + (f" ATT&CK {att}" if att else "") + (f" (x{n})" if n > 1 else "")
             for ns, name, att, n in rows[:limit]]
    if len(rows) > limit:
        lines.append(f"... y {len(rows) - limit} capacidades mas")
    if limits:
        lines.insert(0, "Limitaciones que avisa capa: " + "; ".join(limits))
    if not rows:
        lines.append("(ninguna capacidad reconocida)")
    return "\n".join(lines), {"n_caps": len(rows), "limits": limits,
                              "namespaces": Counter(ns.split("/")[0] for ns, *_ in rows)}


# ---------------------------------------------------------------- cargas incrustadas

def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _pe_size(sub: bytes) -> int:
    """Tamano del PE que empieza en sub[0], segun su tabla de secciones."""
    try:
        e = int.from_bytes(sub[0x3C:0x40], "little")
        nsec = int.from_bytes(sub[e + 6:e + 8], "little")
        opt = int.from_bytes(sub[e + 20:e + 22], "little")
        t = e + 24 + opt
        end = 0
        for i in range(min(nsec, 96)):
            s = t + 40 * i
            rsz = int.from_bytes(sub[s + 16:s + 20], "little")
            rptr = int.from_bytes(sub[s + 20:s + 24], "little")
            end = max(end, rptr + rsz)
        return min(end, len(sub)) if end > 0x200 else 0
    except Exception:  # noqa: BLE001
        return 0


def _is_pe(b: bytes) -> bool:
    if len(b) < 0x40 or b[:2] != b"MZ":
        return False
    e = int.from_bytes(b[0x3C:0x40], "little")
    return 0x40 <= e < 0x1000 and b[e:e + 4] == b"PE\0\0"


def carve(raw: bytes, max_n: int = 6) -> list[dict]:
    """Ejecutables incrustados: en claro a partir del offset 1, y cifrados con XOR de un byte
    (se busca el texto del stub DOS cifrado con cada clave)."""
    found, seen = [], set()
    for m in re.finditer(rb"MZ", raw[1:]):
        off = m.start() + 1
        if _is_pe(raw[off:off + 0x1000]):
            size = _pe_size(raw[off:])
            if size:
                found.append({"offset": off, "xor": None, "data": raw[off:off + size]})
                seen.add(off)
        if len(found) >= max_n:
            break
    for key in range(1, 256):
        if len(found) >= max_n:
            break
        pat = bytes(c ^ key for c in DOS_STUB)
        for m in re.finditer(re.escape(pat), raw):
            start = m.start() - 0x4E
            if start < 0 or start in seen:
                continue
            head = bytes(c ^ key for c in raw[start:start + 0x1000])
            if not _is_pe(head):
                continue
            dec = bytes(c ^ key for c in raw[start:])
            size = _pe_size(dec)
            if size:
                found.append({"offset": start, "xor": key, "data": dec[:size]})
                seen.add(start)
            if len(found) >= max_n:
                break
    return found


def _overlay_line(raw: bytes) -> str | None:
    size = _pe_size(raw) if _is_pe(raw) else 0
    if not size or size >= len(raw):
        return None
    ov = raw[size:]
    return (f"Overlay (datos tras el final del PE): {len(ov)} bytes, entropia "
            f"{_entropy(ov[:2_000_000]):.2f} (8 = aleatorio o cifrado)")


def embedded_text(raw: bytes, run_capa: bool = True) -> tuple[str, dict]:
    from .extract import strings_section
    lines, info = [], {"n_embedded": 0, "xor": 0}
    ov = _overlay_line(raw)
    if ov:
        lines.append(ov)
    items = carve(raw)
    info["n_embedded"] = len(items)
    info["xor"] = sum(1 for i in items if i["xor"] is not None)
    if not items:
        lines.append("No se encontraron ejecutables incrustados (ni en claro ni con XOR de un byte).")
    for k, it in enumerate(items):
        d = it["data"]
        how = f"cifrado con XOR 0x{it['xor']:02x} (descifrado aqui)" if it["xor"] is not None else "en claro"
        lines.append(f"\n-- Ejecutable incrustado {k + 1}: offset {it['offset']}, {len(d)} bytes, {how}, "
                     f"entropia {_entropy(d):.2f}")
        try:
            import lief
            lief.logging.disable()
            b = lief.parse(d)
            if b is not None:
                imps = sorted({f.name for f in b.imported_functions if f.name})
                lines.append("imports: " + ", ".join(imps[:150]))
                lines.append("secciones: " + ", ".join(f"{s.name}({s.size}, ent {s.entropy:.2f})"
                                                     for s in list(b.sections)[:20]))
        except Exception:  # noqa: BLE001
            pass
        s, _t, n = strings_section(d, 3000)
        lines.append(f"strings ({n} unicas, primero las relevantes):\n{s}")
        if run_capa and k < 2 and len(d) > 4096:
            txt, _ = condense(_run_capa(f"emb_{k}_{os.getpid()}_{it['offset']}", d), limit=60)
            lines.append("capacidades (capa):\n" + txt)
    return "\n".join(lines), info


# ---------------------------------------------------------------- pipeline

def _one(sha: str) -> tuple[str, dict]:
    out = CAPA_OUT / f"{sha}.json"
    if out.exists():
        return sha, json.loads(out.read_text())
    raw = load(sha)
    res = _run_capa(sha, raw)
    emb, einfo = embedded_text(raw)
    caps, cinfo = condense(res)
    rec = {"caps_text": caps, "caps_info": cinfo, "embedded_text": emb, "embedded_info": einfo,
           "capa_error": res.get("error") if isinstance(res, dict) else None}
    out.write_text(json.dumps(rec, default=list, ensure_ascii=False))
    return sha, rec


def run(workers: int = 6, limit: int | None = None, studies: tuple[str, ...] = STUDIES) -> None:
    CAPA_OUT.mkdir(parents=True, exist_ok=True)
    con = connect()
    shas = list(dict.fromkeys(s for st in studies for t, s in targets(con) if t == st))
    con.close()
    if limit:
        shas = shas[:limit]
    todo = [s for s in shas if not (CAPA_OUT / f"{s}.json").exists()]
    print(f"{len(shas)} PE, {len(todo)} por analizar", flush=True)
    done = 0
    with ThreadPoolExecutor(workers) as ex:
        for sha, rec in ex.map(_one, todo):
            done += 1
            if done % 20 == 0 or done == len(todo):
                print(f"  {done}/{len(todo)}", flush=True)
    if CLEAR.exists() and not any(CLEAR.iterdir()):
        CLEAR.rmdir()


def build_extracts(studies: tuple[str, ...] = STUDIES) -> None:
    XDIR.mkdir(parents=True, exist_ok=True)
    con = connect()
    n = 0
    for _study, sha in targets(con):
        if _study not in studies:
            continue
        rec = json.loads((CAPA_OUT / f"{sha}.json").read_text())
        base = open(con.execute("SELECT path FROM extracts WHERE sha256=?", [sha]).fetchone()[0],
                    encoding="utf-8").read()
        doc = (base.rstrip() + "\n\n### CAPACIDADES DETECTADAS (capa: reglas estaticas de "
               "comportamiento sobre el codigo; no son veredictos)\n" + rec["caps_text"]
               + "\n\n### CARGAS INCRUSTADAS\n" + rec["embedded_text"] + "\n")
        (XDIR / f"{sha}.txt").write_text(doc, encoding="utf-8")
        n += 1
    con.close()
    print(f"extractos ampliados: {n}")


def _xpath(sha: str) -> str:
    return str(XDIR / f"{sha}.txt")


def prepare(pass_: int, studies: tuple[str, ...] = STUDIES, batch_size: int = 10) -> list[str]:
    """Lotes para JUDGE con el extracto ampliado; misma logica de pasadas que judge._todo."""
    from .judge import batch_dir
    from .resolve import build_context
    con = connect()
    tg = targets(con)
    paths = []
    for st in studies:
        shas = [s for t, s in tg if t == st]
        done = {s for (s,) in con.execute(
            "SELECT sha256 FROM judgments WHERE study=? AND pass=? AND judge=?", [st, pass_, JUDGE]).fetchall()}
        j1 = {s: (lab, summ) for s, lab, summ in con.execute(
            "SELECT sha256, label, summary FROM judgments WHERE study=? AND pass=1 AND judge=?",
            [st, JUDGE]).fetchall()}
        j2 = {s: lab for s, lab in con.execute(
            "SELECT sha256, label FROM judgments WHERE study=? AND pass=2 AND judge=?", [st, JUDGE]).fetchall()}
        items = []
        if pass_ == 1:
            items = [{"sha256": s, "extract": _xpath(s)} for s in shas if s not in done]
        elif pass_ == 2:
            for s in shas:
                if s in done or s not in j1:
                    continue
                ci, civ = con.execute("SELECT ci_analysis, ci_verdict FROM files WHERE sha256=?", [s]).fetchone()
                lab = j1[s][0]
                need = lab == "malicious" if st == "inverse" else (lab != "malicious" and civ == "malicious")
                if need:
                    items.append({"sha256": s, "extract": _xpath(s), "code_insight_analysis": ci,
                                  "pass1_label": lab, "pass1_summary": j1[s][1]})
        elif pass_ == 3:
            ind = [s for s in shas if s in j1 and s not in done
                   and (j2.get(s) or j1[s][0]) == "indeterminate"]
            have = {s for (s,) in con.execute(
                "SELECT sha256 FROM annexes WHERE study=? AND purpose='context'", [st]).fetchall()}
            missing = [s for s in ind if s not in have]
            if missing:
                con.close()
                build_context(st, missing)
                con = connect()
            for s in ind:
                a = con.execute("SELECT path FROM annexes WHERE study=? AND sha256=? AND purpose='context'",
                                [st, s]).fetchone()[0]
                items.append({"sha256": s, "extract": _xpath(s), "annex": a,
                              "previous_summary": j1[s][1]})
        d = batch_dir(st, pass_, JUDGE)
        d.mkdir(parents=True, exist_ok=True)
        existing = sorted(d.glob("batch_*.json"))
        pending = {i["sha256"] for b in existing if not b.with_suffix(".result.jsonl").exists()
                   for i in json.loads(b.read_text())["items"]}
        items = [i for i in items if i["sha256"] not in pending]
        start = len(existing)
        for k in range(0, len(items), batch_size):
            p = d / f"batch_{start + k // batch_size:04d}.json"
            rub = ("judge_pass2_inverse.md" if st == "inverse" and pass_ == 2 else f"judge_pass{pass_}.md")
            p.write_text(json.dumps({"study": d.parent.name, "pass": pass_, "judge": JUDGE,
                                     "rubric": str(ROOT / "docs" / rub),
                                     "result_path": str(p.with_suffix(".result.jsonl")),
                                     "items": items[k:k + batch_size]}, ensure_ascii=False, indent=1))
            paths.append(str(p))
        print(f"{st}: {len(items)} muestras en lotes nuevos de pasada {pass_}")
    con.close()
    for p in paths:
        print(p)
    return paths


def merge(pass_: int, studies: tuple[str, ...] = STUDIES) -> None:
    from .judge import merge as jmerge
    for st in studies:
        print(st, end=": ")
        jmerge(st, pass_, JUDGE)


def adopted(con, study: str) -> set[str]:
    """PE de `study` con juicio JUDGE completo; vacio si el estudio no esta entero."""
    want = {s for t, s in targets(con) if t == study}
    have = {s for (s,) in con.execute(
        "SELECT sha256 FROM judgments WHERE study=? AND pass=1 AND judge=?", [study, JUDGE]).fetchall()}
    return want if want and want <= have else set()


def upx_pass() -> None:
    """Los PE empaquetados con UPX se desempaquetan (upx -d es estatico, no ejecuta) y se pasa
    capa por el resultado."""
    upx = shutil.which("upx")
    if not upx:
        print("upx no disponible")
        return
    CLEAR.mkdir(parents=True, exist_ok=True)
    os.chmod(CLEAR, 0o700)
    n = 0
    for f in sorted(CAPA_OUT.glob("*.json")):
        rec = json.loads(f.read_text())
        if "packed with UPX" not in rec["caps_text"] or rec.get("upx_done"):
            continue
        sha = f.stem
        src, dst = CLEAR / f"{sha}.upx", CLEAR / f"{sha}.unp"
        note = ""
        try:
            src.write_bytes(load(sha))
            os.chmod(src, 0o400)
            r = subprocess.run([upx, "-d", "-q", "-o", str(dst), str(src)], capture_output=True, timeout=120)
            if r.returncode == 0 and dst.exists():
                data = dst.read_bytes()
                txt, _ = condense(_run_capa(f"unp_{sha}", data), limit=80)
                note = f"\n\nTras desempaquetar UPX (estatico, {len(data)} bytes):\n{txt}"
            else:
                note = "\n\n(UPX no pudo desempaquetarlo: " + r.stderr.decode(errors="replace").strip()[-150:] + ")"
        finally:
            for p in (src, dst):
                if p.exists():
                    os.chmod(p, 0o600)
                    p.unlink()
        rec["caps_text"] += note
        rec["upx_done"] = True
        f.write_text(json.dumps(rec, default=list, ensure_ascii=False))
        n += 1
    print(f"UPX: {n}")


def compare() -> dict:
    """Acierto del juez en los PE de referencia, con el extracto de siempre y con capa."""
    from .analyze import wilson
    from .gold import _final_labels, truth_tier
    from .judge import PRIMARY
    con = connect()
    shas = [s for t, s in targets(con) if t == "gold"]
    truth = {s: (t, json.loads(a or "{}")) for s, t, a in con.execute(
        "SELECT g.sha256, g.truth, f.attrs FROM gold_truth g JOIN files f USING (sha256)").fetchall()}
    out = {}
    for name, judge in (("before", PRIMARY), ("after", JUDGE)):
        lab = _final_labels(con, "gold", judge).set_index("sha256")["final"].to_dict()
        pos = [s for s in shas if truth[s][0] == "malicious" and truth_tier(truth[s][1]) == "malware"]
        pos_all = [s for s in shas if truth[s][0] == "malicious"]
        neg = [s for s in shas if truth[s][0] != "malicious"]
        miss = [s for s in shas if s not in lab]
        k = sum(lab.get(s) == "malicious" for s in pos)
        ka = sum(lab.get(s) == "malicious" for s in pos_all)
        kn = sum(lab.get(s) != "malicious" for s in neg if s in lab)
        out[name] = {"se": k / len(pos), "se_k": k, "n_pos": len(pos), "se_ci": wilson(k, len(pos)),
                     "se_all": ka / len(pos_all), "se_all_k": ka, "n_pos_all": len(pos_all),
                     "sp": kn / len(neg), "sp_k": kn, "n_neg": len(neg), "sp_ci": wilson(kn, len(neg)),
                     "missing": len(miss),
                     "labels_pos": dict(Counter(lab.get(s) for s in pos))}
    con.close()
    return out
