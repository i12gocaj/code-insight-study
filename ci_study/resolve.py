"""Cierre de limitaciones del estudio.

- No respuesta: muestras que el juez no pudo juzgar (lote bloqueado por los filtros de
  seguridad del modelo). Se registran y se sustituyen por otra muestra del mismo estrato y
  la misma semana. Las originales no se reenvian a ningun modelo.
- Revalidacion AV: se vuelve a pedir el objeto a VT para ver si algun motor detecta ahora.
- Contexto VT para indeterminados: relaciones (padres, ficheros hermanos, red, similares)
  con las detecciones de los objetos relacionados, mas contenido completo y desensamblado.
- Complemento de truncados: lineas con indicadores que estan en la parte del fichero que el
  juez no vio.
- Desensamblado de binarios con la arquitectura real del fichero (capstone).

Todo se escribe como anexo de texto en data/extracts/<sha256>.annex.txt; nada se ejecuta.
"""
from __future__ import annotations

import io
import json
import random
import re
import tarfile
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from .collect import code_insight, collect_one
from .config import SEED
from .db import connect
from .download import load
from .extract import (EXTRACTS, HEAD, KEYWORDS, TAIL, decode_text, looks_text, pick_kind,
                      strings)
from .sample import PAGE, _window, stratum_query
from .studies import STUDIES
from .vt import VT

SCHEMA = """
CREATE TABLE IF NOT EXISTS nonresponse (
    study TEXT, sha256 TEXT, stratum TEXT, reason TEXT, substitute TEXT,
    PRIMARY KEY (study, sha256)
);
CREATE TABLE IF NOT EXISTS recheck (
    sha256 TEXT PRIMARY KEY, checked_at TIMESTAMP, last_analysis_date TIMESTAMP,
    av_malicious INTEGER, av_suspicious INTEGER, engines INTEGER, ci_verdict TEXT,
    threat_label TEXT
);
CREATE TABLE IF NOT EXISTS relations (
    sha256 TEXT, rel TEXT, data JSON, PRIMARY KEY (sha256, rel)
);
CREATE TABLE IF NOT EXISTS annexes (
    study TEXT, sha256 TEXT, purpose TEXT, path TEXT, n_items INTEGER,
    PRIMARY KEY (study, sha256, purpose)
);
"""


def _con():
    con = connect()
    con.execute(SCHEMA)
    return con


def _ts(v):
    return datetime.fromtimestamp(v, tz=timezone.utc).replace(tzinfo=None) if v else None


# ------------------------------------------------------------------ no respuesta

def mark_nonresponse(study: str, batch: str, reason: str) -> None:
    con = _con()
    items = json.load(open(batch))["items"]
    for it in items:
        st = con.execute("SELECT stratum FROM candidates WHERE study=? AND sha256=?",
                         [study, it["sha256"]]).fetchone()[0]
        con.execute("INSERT OR IGNORE INTO nonresponse VALUES (?, ?, ?, ?, NULL)",
                    [study, it["sha256"], st, reason])
    print(f"{len(items)} muestras registradas como no respuesta")
    con.close()


def substitute(study_name: str, max_tries: int = 40) -> None:
    """Una sustituta por cada no respuesta: mismo estrato, misma semana de primera subida."""
    study = STUDIES[study_name]
    con = _con()
    vt = VT()
    todo = con.execute("""SELECT n.sha256, n.stratum, c.day FROM nonresponse n
                          JOIN candidates c USING (study, sha256)
                          WHERE n.study=? AND n.substitute IS NULL""", [study_name]).fetchall()
    for sha, stratum, day in todo:
        rng = random.Random(SEED + zlib.crc32(sha.encode()))
        ws = day - timedelta(days=day.weekday())
        we = min(ws + timedelta(days=6), study.end)
        got = None
        for _ in range(max_tries):
            d = ws + timedelta(days=rng.randint(0, (we - ws).days))
            order = rng.choice(["first_submission_date-", "first_submission_date+"])
            j = vt.search_page(f"{stratum_query(study, stratum)} {_window(d, d)}", limit=PAGE,
                               descriptors_only="true", order=order)
            pool = [x["id"] for x in j.get("data", []) if not con.execute(
                "SELECT 1 FROM candidates WHERE study=? AND sha256=?", [study_name, x["id"]]).fetchone()]
            if not pool:
                continue
            cand = rng.choice(pool)
            con.execute("INSERT INTO candidates (study, sha256, stratum, day, search_order) VALUES (?, ?, ?, ?, ?)",
                        [study_name, cand, stratum, d, order])
            ok, _reason = collect_one(con, vt, study, cand)
            if ok:
                got = cand
                break
        con.execute("UPDATE nonresponse SET substitute=? WHERE study=? AND sha256=?",
                    [got, study_name, sha])
        print(stratum, sha[:12], "->", (got or "SIN SUSTITUTA")[:12])
    con.close()
    vt.close()


def nonresponse_shas(con, study: str) -> set[str]:
    con.execute(SCHEMA)
    return {r[0] for r in con.execute("SELECT sha256 FROM nonresponse WHERE study=?", [study]).fetchall()}


# ------------------------------------------------------------------ revalidacion AV

def recheck(study: str, workers: int = 8) -> None:
    con = _con()
    shas = [r[0] for r in con.execute(
        """SELECT DISTINCT e.sha256 FROM eligibility e JOIN judgments j
           ON j.study=e.study AND j.sha256=e.sha256 AND j.pass=1
           LEFT JOIN recheck r ON r.sha256=e.sha256
           WHERE e.study=? AND e.eligible AND r.sha256 IS NULL""", [study]).fetchall()]
    vt = VT()
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    def one(sha):
        try:
            return sha, vt.file(sha).get("attributes", {})
        except Exception:  # noqa: BLE001
            return sha, None

    n = 0
    with ThreadPoolExecutor(workers) as ex:
        for sha, a in ex.map(one, shas):
            if a is None:
                continue
            s = a.get("last_analysis_stats", {})
            engines = sum(s.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless"))
            ptc = (a.get("popular_threat_classification") or {}).get("suggested_threat_label")
            con.execute("INSERT OR REPLACE INTO recheck VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        [sha, now, _ts(a.get("last_analysis_date")), s.get("malicious", 0),
                         s.get("suspicious", 0), engines, code_insight(a)[0], ptc])
            n += 1
    print(f"revalidadas {n} de {len(shas)}")
    con.close()
    vt.close()


# ------------------------------------------------------------------ relaciones VT

RELS = ["execution_parents", "compressed_parents", "bundled_files", "dropped_files",
        "overlay_parents", "pe_resource_parents", "email_parents", "itw_urls",
        "contacted_domains", "contacted_ips", "contacted_urls", "embedded_urls", "similar_files"]


def _slim(obj: dict) -> dict:
    a = obj.get("attributes", {})
    s = a.get("last_analysis_stats") or {}
    gti = (a.get("gti_assessment") or {}).get("verdict", {}).get("value")
    out = {"type": obj.get("type"), "id": obj.get("id"),
           "av": f"{s.get('malicious', 0)}/{sum(s.values()) if s else 0}"}
    if obj.get("type") == "file":
        out.update(name=a.get("meaningful_name") or (a.get("names") or [None])[0],
                   tipo=a.get("type_tag"), size=a.get("size"),
                   amenaza=(a.get("popular_threat_classification") or {}).get("suggested_threat_label"),
                   ci=code_insight(a)[0])
    elif obj.get("type") == "url":
        out["url"] = a.get("url") or a.get("last_final_url")
    elif obj.get("type") == "domain":
        out["categorias"] = sorted(set((a.get("categories") or {}).values()))[:4]
    if gti:
        out["gti"] = gti
    return out


def fetch_relations(shas: list[str], workers: int = 8) -> None:
    con = _con()
    have = {(s, r) for s, r in con.execute("SELECT sha256, rel FROM relations").fetchall()}
    jobs = [(s, r) for s in shas for r in RELS if (s, r) not in have]
    vt = VT()

    def one(job):
        s, r = job
        try:
            j = vt.get(f"/files/{s}/{r}", limit=10)
            return s, r, [_slim(o) for o in j.get("data", [])]
        except Exception as e:  # noqa: BLE001
            return s, r, {"error": str(e)[:150]}

    with ThreadPoolExecutor(workers) as ex:
        for s, r, data in ex.map(one, jobs):
            con.execute("INSERT OR REPLACE INTO relations VALUES (?, ?, ?)", [s, r, json.dumps(data)])
    print(f"relaciones: {len(jobs)} consultas para {len(shas)} muestras")
    con.close()
    vt.close()


def relations_text(con, sha: str) -> str:
    out = []
    for rel, data in con.execute("SELECT rel, data FROM relations WHERE sha256=? ORDER BY rel", [sha]).fetchall():
        d = json.loads(data)
        if isinstance(d, dict) or not d:
            continue
        out.append(f"{rel}:")
        for o in d:
            out.append("  " + json.dumps(o, ensure_ascii=False))
    return "\n".join(out) or "(VT no devuelve relaciones para este fichero)"


# ------------------------------------------------------------------ desensamblado

def _cs_mode(binary) -> tuple | None:
    import capstone as cs
    import lief
    if isinstance(binary, lief.ELF.Binary):
        m = str(binary.header.machine_type).split(".")[-1].upper()
        big = "MSB" in str(binary.header.identity_data).upper()
        b64 = "64" in str(binary.header.identity_class)
        end = cs.CS_MODE_BIG_ENDIAN if big else cs.CS_MODE_LITTLE_ENDIAN
        table = {
            "X86_64": (cs.CS_ARCH_X86, cs.CS_MODE_64), "I386": (cs.CS_ARCH_X86, cs.CS_MODE_32),
            "AARCH64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM), "ARM": (cs.CS_ARCH_ARM, cs.CS_MODE_ARM | end),
            "MIPS": (cs.CS_ARCH_MIPS, (cs.CS_MODE_MIPS64 if b64 else cs.CS_MODE_MIPS32) | end),
            "MIPS_RS3_LE": (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32 | cs.CS_MODE_LITTLE_ENDIAN),
            "PPC": (cs.CS_ARCH_PPC, cs.CS_MODE_32 | cs.CS_MODE_BIG_ENDIAN),
            "PPC64": (cs.CS_ARCH_PPC, cs.CS_MODE_64 | end),
            "SPARC": (cs.CS_ARCH_SPARC, cs.CS_MODE_BIG_ENDIAN),
            "SPARCV9": (cs.CS_ARCH_SPARC, cs.CS_MODE_BIG_ENDIAN | cs.CS_MODE_V9),
            "SH": (cs.CS_ARCH_SH, cs.CS_MODE_SH4 | end),
            "M68K": (cs.CS_ARCH_M68K, cs.CS_MODE_M68K_040),
            "RISCV": (cs.CS_ARCH_RISCV, cs.CS_MODE_RISCV64 if b64 else cs.CS_MODE_RISCV32),
        }
        return (m, *table[m]) if m in table else (m, None, None)
    if isinstance(binary, lief.PE.Binary):
        m = str(binary.header.machine).split(".")[-1].upper()
        table = {"AMD64": (cs.CS_ARCH_X86, cs.CS_MODE_64), "I386": (cs.CS_ARCH_X86, cs.CS_MODE_32),
                 "ARM64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM), "ARMNT": (cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)}
        return (m, *table[m]) if m in table else (m, None, None)
    if isinstance(binary, lief.MachO.Binary):
        m = str(binary.header.cpu_type).split(".")[-1].upper()
        table = {"X86_64": (cs.CS_ARCH_X86, cs.CS_MODE_64), "X86": (cs.CS_ARCH_X86, cs.CS_MODE_32),
                 "ARM64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM), "ARM": (cs.CS_ARCH_ARM, cs.CS_MODE_ARM)}
        return (m, *table[m]) if m in table else (m, None, None)
    return None


IMM_RE = re.compile(r"0x[0-9a-f]{4,16}")


def disassemble(raw: bytes, budget: int = 14_000) -> str:
    import capstone as cs
    import lief
    lief.logging.disable()
    if raw[:4] == b"\xca\xfe\xba\xbe":
        fat = lief.MachO.parse(list(raw))
        b = fat.at(0) if fat is not None and fat.size else None
    else:
        b = lief.parse(raw)
    if b is None:
        return "(lief no pudo interpretar el binario: sin desensamblado)"
    mode = _cs_mode(b)
    if mode is None:
        return "(formato no soportado para desensamblar)"
    arch_name, arch, cmode = mode
    if arch is None:
        return f"Arquitectura real del fichero: {arch_name}. Capstone no la soporta: sin desensamblado."
    md = cs.Cs(arch, cmode)
    md.detail = True
    base = b.optional_header.imagebase if isinstance(b, lief.PE.Binary) else 0

    def read(va, size):
        try:
            return bytes(b.get_content_from_virtual_address(va, size))
        except Exception:  # noqa: BLE001
            return b""

    def text_range(va):
        try:
            sec = b.section_from_virtual_address(va - base if base else va) if base else b.section_from_virtual_address(va)
            return sec is not None
        except Exception:  # noqa: BLE001
            return False

    roots = []
    try:
        ep = int(b.entrypoint)
        if ep and ep != base:
            roots.append(("entry", ep))
    except Exception:  # noqa: BLE001
        pass
    try:
        for f in list(b.exported_functions)[:12]:
            a = int(f.address)
            if base and a < base:
                a += base
            if a:
                roots.append((f.name or hex(a), a))
    except Exception:  # noqa: BLE001
        pass

    if not roots:
        # Librerias y objetos sin entrada ni exports de funcion (stubs AOT, .o): simbolos de
        # funcion y, si no hay, el inicio de la seccion de codigo.
        try:
            for sym in list(getattr(b, "symbols", []))[:2000]:
                if "FUNC" in str(getattr(sym, "type", "")) and int(sym.value) > 0:
                    roots.append((sym.name or hex(int(sym.value)), int(sym.value)))
                if len(roots) >= 12:
                    break
        except Exception:  # noqa: BLE001
            pass
        try:
            for sec in b.sections:
                if sec.name in (".text", "__text") and sec.size:
                    roots.append((f"inicio de {sec.name}", int(sec.virtual_address) + base))
        except Exception:  # noqa: BLE001
            pass

    out = [f"Arquitectura real del fichero: {arch_name} (desensamblado con esa arquitectura)."]
    seen, used, queue = set(), len(out[0]), list(roots)
    follow = 8
    while queue and used < budget:
        name, va = queue.pop(0)
        if va in seen:
            continue
        seen.add(va)
        code = read(va - (va & 1) if arch == cs.CS_ARCH_ARM else va, 600)
        if not code:
            continue
        lines = [f"--- {name} @ {hex(va)} ---"]
        for i, ins in enumerate(md.disasm(code, va)):
            if i >= 90:
                break
            lines.append(f"{ins.address:x}: {ins.mnemonic} {ins.op_str}")
            try:
                is_call = ins.group(cs.CS_GRP_CALL)
            except Exception:  # noqa: BLE001
                is_call = False
            if follow > 0 and is_call:
                for h in IMM_RE.findall(ins.op_str):
                    t = int(h, 16)
                    if t not in seen and text_range(t):
                        queue.append((f"sub_{t:x}", t))
                        follow -= 1
        block = "\n".join(lines)
        out.append(block[: budget - used])
        used += len(block)
    if len(out) == 1:
        out.append("(no se pudo leer codigo en el punto de entrada ni en exports)")
    return "\n".join(out)


# ------------------------------------------------------------------ complemento de truncados

STRONG = re.compile("|".join(list(KEYWORDS.values()) + [
    r"CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|NtUnmapViewOfSection|SetWindowsHookEx",
    r"GetAsyncKeyState|keylog|\.onion\b|ransom|chrome\.cookies|document\.cookie|sendBeacon",
    r"child_process|mshta|regsvr32|rundll32|certutil|-enc(odedcommand)?\s|base64\s+-d",
    r"/dev/tcp/|nc\s+-e|chmod\s+\+x|LD_PRELOAD|authorized_keys|wallet\.dat|seed phrase|mnemonic",
    r"webhook|chrome\.webRequest|chrome\.tabs\.executeScript|chrome\.scripting|Shell\(|CreateObject",
]), re.I)
URL_RE = re.compile(r"https?://([^\s\"'<>()/]{3,120})[^\s\"'<>()]{0,200}", re.I)
B64_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")


def _members(raw: bytes):
    if raw[:4] == b"Cr24":
        i = raw.find(b"PK\x03\x04")
        raw = raw[i:] if i > 0 else raw
    if raw[:2] == b"\x1f\x8b":
        import gzip
        inner = gzip.decompress(raw)[:50_000_000]
        if inner[257:262] != b"ustar":
            yield "(gzip)", inner
            return
        raw = inner
    if raw[257:262] == b"ustar":
        tf = tarfile.open(fileobj=io.BytesIO(raw))
        for m in tf.getmembers():
            if m.isfile() and m.size <= 20_000_000:
                yield m.name, tf.extractfile(m).read()
        return
    z = zipfile.ZipFile(io.BytesIO(raw))
    for i in z.infolist():
        if i.flag_bits & 0x1 or i.file_size > 20_000_000:
            continue
        try:
            yield i.filename, z.read(i)
        except Exception:  # noqa: BLE001
            continue


def full_lines(raw: bytes, kind: str) -> list[tuple[str, str]]:
    """(origen, linea) de todo el fichero, para comparar con lo que vio el juez."""
    if kind == "script":
        t = decode_text(raw)
        mid = t[HEAD:len(t) - TAIL] if len(t) > HEAD + TAIL else ""
        return [("parte omitida", ln) for ln in mid.splitlines()]
    if kind == "archive":
        out = []
        try:
            for name, data in _members(raw):
                src = name
                if looks_text(data):
                    out += [(src, ln) for ln in decode_text(data).splitlines()]
                else:
                    out += [(src + " (strings)", s) for s in strings(data)]
        except Exception:  # noqa: BLE001
            out = [("strings", s) for s in strings(raw)]
        return out
    if kind == "office":
        out = []
        try:
            from oletools.olevba import VBA_Parser
            vp = VBA_Parser("sample", data=raw)
            if vp.detect_vba_macros():
                for (_f, _s, name, vba) in vp.extract_macros():
                    out += [(f"macro {name}", ln) for ln in vba.splitlines()]
            vp.close()
        except Exception:  # noqa: BLE001
            pass
        return out + [("strings", s) for s in strings(raw)]
    return [("strings", s) for s in strings(raw)]


def complement(raw: bytes, kind: str, seen_text: str, budget: int = 12_000) -> tuple[str, int]:
    seen = set(ln.strip() for ln in seen_text.splitlines())
    strong, b64, hosts = [], [], {}
    for src, ln in full_lines(raw, kind):
        s = ln.strip()
        if not s or s in seen:
            continue
        s = s[:300]
        if STRONG.search(s):
            strong.append(f"[{src}] {s}")
        elif B64_RE.search(s):
            b64.append(f"[{src}] {s[:200]}...")
        else:
            m = URL_RE.search(s)
            if m and m.group(1).lower() not in hosts:
                hosts[m.group(1).lower()] = f"[{src}] {s}"
    items = list(dict.fromkeys(strong)) + list(dict.fromkeys(b64))[:15] + list(hosts.values())[:60]
    out, used = [], 0
    for it in items:
        if used + len(it) > budget:
            out.append(f"[... {len(items) - len(out)} lineas mas con indicadores no mostradas ...]")
            break
        out.append(it)
        used += len(it) + 1
    return "\n".join(out), len(items)


# ------------------------------------------------------------------ anexos

def _write_annex(con, study: str, sha: str, purpose: str, sections: list[tuple[str, str]], n: int) -> None:
    p = EXTRACTS / f"{sha}.{purpose}.annex.txt"
    p.write_text("\n\n".join(f"### {t}\n{b}" for t, b in sections) + "\n", encoding="utf-8")
    con.execute("INSERT OR REPLACE INTO annexes VALUES (?, ?, ?, ?, ?)", [study, sha, purpose, str(p), n])


def _kind(con, sha):
    return con.execute("SELECT kind FROM extracts WHERE sha256=?", [sha]).fetchone()[0]


def build_context(study: str, shas: list[str]) -> None:
    """Anexo para indeterminados: relaciones VT + contenido completo + desensamblado."""
    fetch_relations(shas)
    con = _con()
    for sha in shas:
        raw = load(sha)
        kind = _kind(con, sha)
        secs = [("RELACIONES EN VIRUSTOTAL (objetos relacionados y sus detecciones; "
                 "av = motores que detectan / motores totales)", relations_text(con, sha))]
        if kind == "binary" or pick_kind(None, raw) == "binary":
            secs.append(("DESENSAMBLADO (punto de entrada, exports y llamadas directas)", disassemble(raw)))
        seen = open(con.execute("SELECT path FROM extracts WHERE sha256=?", [sha]).fetchone()[0]).read()
        comp, n = complement(raw, kind, seen, budget=40_000)
        if n:
            secs.append(("LINEAS CON INDICADORES QUE NO ESTABAN EN EL EXTRACTO", comp))
        _write_annex(con, study, sha, "context", secs, len(secs))
    print(f"anexos de contexto: {len(shas)}")
    con.close()


def build_complements(study: str, shas: list[str]) -> None:
    con = _con()
    empty = 0
    for sha in shas:
        raw = load(sha)
        kind = _kind(con, sha)
        seen = open(con.execute("SELECT path FROM extracts WHERE sha256=?", [sha]).fetchone()[0]).read()
        comp, n = complement(raw, kind, seen)
        if n == 0:
            empty += 1
            con.execute("INSERT OR REPLACE INTO annexes VALUES (?, ?, 'complement', NULL, 0)", [study, sha])
            continue
        _write_annex(con, study, sha, "complement",
                     [("LINEAS CON INDICADORES EN LA PARTE DEL FICHERO QUE NO VISTE", comp)], n)
    print(f"complementos: {len(shas)} truncadas, {empty} sin indicadores nuevos")
    con.close()


def build_disasm(study: str, shas: list[str]) -> None:
    con = _con()
    for sha in shas:
        _write_annex(con, study, sha, "disasm",
                     [("DESENSAMBLADO (punto de entrada, exports y llamadas directas)", disassemble(load(sha)))], 1)
    print(f"desensamblados: {len(shas)}")
    con.close()
