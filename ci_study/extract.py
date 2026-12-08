"""Prepara, por muestra, un fichero de texto que el juez puede leer sin riesgo.

Nada se ejecuta: las muestras se leen en memoria desde el .gz. El resultado es texto plano en
data/extracts/<sha256>.txt con una cabecera de metadatos neutros (sin detecciones AV, sin
veredicto de Code Insight, sin veredictos de sandbox ni reglas YARA) y el contenido relevante
segun el tipo. Tambien calcula variables simples para el analisis posterior.
"""
from __future__ import annotations

import io
import json
import math
import re
import zipfile
import zlib
from collections import Counter

from .config import DATA
from .db import connect
from .download import load
from .vt import VT

EXTRACTS = DATA / "extracts"
MAX_CHARS = 30_000        # presupuesto total de contenido por muestra
HEAD, TAIL = 20_000, 8_000

TEXT_TAGS = {"python", "shell", "batch", "powershell", "text", "javascript", "vba", "vbs",
             "html", "svg", "json", "xml", "php", "perl", "ruby", "csv", "rtf", "c", "c++",
             "java", "go", "lua"}
OFFICE_TAGS = {"doc", "docx", "xls", "xlsx", "ppt", "pptx", "docm", "xlsm", "pptm", "outlook"}
ARCHIVE_TAGS = {"zip", "crx", "gzip", "tar", "jar", "apk", "android", "msi", "rar", "7zip", "cab"}
BIN_TAGS = {"elf", "macho", "peexe", "pedll", "pe", "dll", "coff"}

SCRIPT_EXT = (".js", ".mjs", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".py", ".sh",
              ".json", ".html", ".htm", ".php", ".pl", ".rb", ".hta", ".wsf", ".xml", ".txt",
              ".svg", ".lua", ".go", ".c", ".cpp", ".ts", ".md", ".yml", ".yaml", ".plist",
              ".desktop", ".service", ".ini", ".cfg", ".conf")

BEHAVIOUR_KEYS = ["command_executions", "processes_created", "processes_injected",
                  "files_written", "files_dropped", "files_deleted", "registry_keys_set",
                  "registry_keys_deleted", "services_created", "services_started",
                  "dns_lookups", "ip_traffic", "http_conversations", "mutexes_created",
                  "modules_loaded", "permissions_requested", "text_highlighted",
                  "memory_pattern_urls", "calls_highlighted"]

# Patrones para variables del analisis (no son la etiqueta).
KEYWORDS = {
    "kw_download_exec": r"(DownloadString|DownloadFile|Invoke-WebRequest|curl\s|wget\s|urllib|requests\.get|XMLHTTP|bitsadmin)",
    "kw_iex_eval": r"(Invoke-Expression|\biex\b|\beval\(|exec\(|FromBase64String|atob\()",
    "kw_defender": r"(Set-MpPreference|DisableRealtimeMonitoring|Add-MpPreference|ExclusionPath)",
    "kw_persistence": r"(schtasks|CurrentVersion\\Run|crontab|systemctl enable|LaunchAgents|\\Startup\\)",
    "kw_credentials": r"(password|passwd|credential|cookie|Login Data|keychain|wallet)",
    "kw_shell": r"(WScript\.Shell|cmd\.exe|/bin/sh|/bin/bash|subprocess|os\.system|Start-Process)",
    "kw_crypto_mining": r"(xmrig|stratum\+tcp|monero|cryptonight)",
    "kw_exfil_chat": r"(api\.telegram\.org|discord(app)?\.com/api/webhooks)",
}
URL_RE = re.compile(r"https?://[^\s\"'<>()]{4,200}", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
B64_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def decode_text(raw: bytes) -> str:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if len(raw) > 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":
        return raw.decode("utf-16-le", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def looks_text(raw: bytes) -> bool:
    sample = raw[:4096]
    if not sample:
        return False
    if b"\x00" in sample and not (sample[1:2] == b"\x00"):
        return False
    printable = sum(32 <= b < 127 or b in (9, 10, 13) or b >= 128 for b in sample)
    return printable / len(sample) > 0.9


def clip(text: str, head: int = HEAD, tail: int = TAIL) -> tuple[str, bool]:
    if len(text) <= head + tail:
        return text, False
    cut = len(text) - head - tail
    return (text[:head] + f"\n\n[... TRUNCADO: {cut} caracteres omitidos ...]\n\n" + text[-tail:], True)


def strings(raw: bytes, min_len: int = 6) -> list[str]:
    out = [m.decode("ascii", "replace") for m in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, raw)]
    out += [m.decode("utf-16-le", "replace") for m in re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, raw)]
    seen, uniq = set(), []
    for s in out:
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    return uniq


INTERESTING = re.compile(
    r"(https?://|\b(?:\d{1,3}\.){3}\d{1,3}\b|/bin/|/etc/|/tmp/|/dev/|\\\\|[A-Z]:\\|HKEY_|"
    r"\.exe|\.dll|\.sh\b|\.ps1|cmd|powershell|chmod|wget|curl|socket|connect|kill|"
    r"password|passwd|wallet|bitcoin|token|cookie|crypt|ransom|encrypt|decrypt|keylog|"
    r"inject|debug|vmware|virtualbox|sandbox|sudo|root|ssh|telnet|busybox|cron|systemd|"
    r"LaunchAgents|osascript|security |keychain|mining|stratum|User-Agent|POST |GET )", re.I)


def strings_section(raw: bytes, budget: int = 12_000) -> tuple[str, bool, int]:
    ss = strings(raw)
    hot = [s for s in ss if INTERESTING.search(s)]
    cold = [s for s in ss if not INTERESTING.search(s)]
    lines, used, trunc = [], 0, False
    for s in hot + cold:
        s = s[:300]
        if used + len(s) + 1 > budget:
            trunc = True
            break
        lines.append(s)
        used += len(s) + 1
    return "\n".join(lines), trunc, len(ss)


# ------------------------------------------------------------------ por tipo

def ex_script(raw: bytes) -> tuple[str, bool]:
    return clip(decode_text(raw))


def ex_pdf(raw: bytes) -> tuple[str, bool]:
    parts = []
    try:
        import pypdf
        r = pypdf.PdfReader(io.BytesIO(raw), strict=False)
        parts.append(f"Paginas: {len(r.pages)}")
        text = ""
        for pg in r.pages[:3]:
            try:
                text += (pg.extract_text() or "") + "\n"
            except Exception:  # noqa: BLE001
                pass
        parts.append("== Texto (3 primeras paginas) ==\n" + text[:5000])
        uris = []
        for pg in r.pages[:50]:
            for a in pg.get("/Annots") or []:
                try:
                    o = a.get_object()
                    act = o.get("/A")
                    if act is not None:
                        act = act.get_object()
                        if act.get("/URI"):
                            uris.append(str(act.get("/URI")))
                except Exception:  # noqa: BLE001
                    pass
        if uris:
            parts.append("== Enlaces de anotaciones ==\n" + "\n".join(dict.fromkeys(uris))[:4000])
    except Exception as e:  # noqa: BLE001
        parts.append(f"(pypdf no pudo leerlo: {str(e)[:120]})")
    # Escaneo crudo + streams descomprimidos
    blobs = [raw]
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.S):
        try:
            blobs.append(zlib.decompress(m.group(1)))
        except Exception:  # noqa: BLE001
            pass
    flags = Counter()
    js, uris = [], []
    for b in blobs:
        for k in (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch", b"/EmbeddedFile",
                  b"/SubmitForm", b"/AcroForm", b"/XFA", b"/URI", b"/RichMedia", b"/GoToR"):
            flags[k.decode()] += b.count(k)
        for m in re.finditer(rb"/JS\s*\((.*?)\)\s*>>", b, re.S):
            js.append(m.group(1)[:3000].decode("latin-1"))
        if re.search(rb"(app\.alert|this\.exportDataObject|util\.printf|eval\(|unescape\()", b):
            js.append(b[:3000].decode("latin-1", "replace"))
        uris += [u.decode("latin-1") for u in re.findall(rb"/URI\s*\(([^)]{4,300})\)", b)]
    parts.append("== Marcadores PDF ==\n" + json.dumps({k: v for k, v in flags.items() if v}))
    if uris:
        parts.append("== URIs crudas ==\n" + "\n".join(dict.fromkeys(uris))[:4000])
    if js:
        parts.append("== JavaScript ==\n" + "\n---\n".join(js)[:10000])
    return clip("\n\n".join(parts))


def ex_office(raw: bytes) -> tuple[str, bool]:
    parts = []
    try:
        from oletools.olevba import VBA_Parser
        vp = VBA_Parser("sample", data=raw)
        if vp.detect_vba_macros():
            code = []
            for (_f, _s, name, vba) in vp.extract_macros():
                code.append(f"--- {name} ---\n{vba}")
            parts.append("== Macros VBA ==\n" + "\n".join(code))
            kw = [f"{t}: {k} ({d})" for (t, k, d) in vp.analyze_macros()]
            parts.append("== Indicadores olevba ==\n" + "\n".join(kw[:60]))
        else:
            parts.append("Sin macros VBA.")
        vp.close()
    except Exception as e:  # noqa: BLE001
        parts.append(f"(olevba no pudo leerlo: {str(e)[:120]})")
    if raw[:2] == b"PK":
        try:
            z = zipfile.ZipFile(io.BytesIO(raw))
            parts.append("== Miembros OOXML ==\n" + "\n".join(f"{i.filename} {i.file_size}" for i in z.infolist()[:80]))
            ext = []
            for i in z.infolist():
                if i.filename.endswith(".rels"):
                    t = z.read(i).decode("utf-8", "replace")
                    ext += re.findall(r'Target="([^"]+)"[^>]*TargetMode="External"', t)
            if ext:
                parts.append("== Relaciones externas ==\n" + "\n".join(ext[:40]))
            for name in ("word/document.xml", "xl/sharedStrings.xml", "ppt/slides/slide1.xml"):
                if name in z.namelist():
                    t = re.sub(r"<[^>]+>", " ", z.read(name).decode("utf-8", "replace"))
                    parts.append(f"== Texto {name} ==\n" + re.sub(r"\s+", " ", t)[:4000])
        except Exception:  # noqa: BLE001
            pass
    else:
        s, _t, _n = strings_section(raw, 6000)
        parts.append("== Strings ==\n" + s)
    return clip("\n\n".join(parts))


def ex_lnk(raw: bytes) -> tuple[str, bool]:
    parts = []
    try:
        import LnkParse3
        j = LnkParse3.lnk_file(indata=raw).get_json()
        keep = {k: j.get(k) for k in ("header", "data", "link_info") if j.get(k)}
        parts.append("== LNK ==\n" + json.dumps(keep, default=str, indent=1)[:12000])
    except Exception as e:  # noqa: BLE001
        parts.append(f"(LnkParse3 no pudo leerlo: {str(e)[:120]})")
    s, _t, _n = strings_section(raw, 6000)
    parts.append("== Strings ==\n" + s)
    if len(raw) > 4096:
        parts.append(f"Nota: el LNK pesa {len(raw)} bytes; puede llevar contenido anexado.")
    return clip("\n\n".join(parts))


def ex_archive(raw: bytes) -> tuple[str, bool]:
    parts, trunc = [], False
    try:
        if raw[:2] == b"\x1f\x8b":
            import gzip
            inner = gzip.decompress(raw)[:5_000_000]
            if inner[257:262] == b"ustar":
                raw = inner
            else:
                parts.append("== Contenido gzip ==")
                body, t = (ex_script(inner) if looks_text(inner) else
                           (strings_section(inner)[0], True))
                return clip("\n".join(parts) + "\n" + body)
        if raw[257:262] == b"ustar":
            import tarfile
            tf = tarfile.open(fileobj=io.BytesIO(raw))
            members = [(m.name, m.size, (lambda m=m: tf.extractfile(m).read() if m.isfile() else b""))
                       for m in tf.getmembers()]
        else:
            z = zipfile.ZipFile(io.BytesIO(raw))
            members = [(i.filename, i.file_size,
                        (lambda i=i: b"[CIFRADO]" if i.flag_bits & 0x1 else z.read(i)))
                       for i in z.infolist()]
    except Exception as e:  # noqa: BLE001
        s, t, _n = strings_section(raw)
        return clip(f"(no se pudo abrir como archivo: {str(e)[:120]})\n\n== Strings ==\n{s}")

    parts.append(f"== Miembros ({len(members)}) ==\n" +
                 "\n".join(f"{n}  {s}" for n, s, _ in members[:200]))
    if len(members) > 200:
        parts.append(f"[... {len(members) - 200} miembros mas]")
        trunc = True
    budget = MAX_CHARS - 6000
    ordered = sorted(members, key=lambda m: (not m[0].lower().endswith(SCRIPT_EXT), m[1]))
    for name, size, read in ordered:
        if budget <= 500:
            trunc = True
            break
        if size > 20_000_000:
            continue
        try:
            data = read()
        except Exception:  # noqa: BLE001
            continue
        if data == b"[CIFRADO]":
            parts.append(f"--- {name}: cifrado ---")
            continue
        if looks_text(data):
            txt = decode_text(data)
            take = min(len(txt), budget, 8000)
            trunc |= take < len(txt)
            parts.append(f"--- {name} ---\n{txt[:take]}")
            budget -= take
        else:
            s, _t, _n = strings_section(data, min(budget, 2500))
            parts.append(f"--- {name} (binario, strings) ---\n{s}")
            budget -= len(s)
    text, t2 = clip("\n\n".join(parts))
    return text, trunc or t2


def ex_binary(raw: bytes) -> tuple[str, bool]:
    parts = []
    try:
        import lief
        lief.logging.disable()
        b = lief.parse(raw)
        if b is None:
            raise ValueError("lief devolvio None")
        fmt = type(b).__module__ + "." + type(b).__name__
        info = {"formato": fmt}
        try:
            info["libs"] = [str(x) for x in b.libraries][:60]
        except Exception:  # noqa: BLE001
            pass
        try:
            info["imports"] = sorted({f.name for f in b.imported_functions if f.name})[:400]
        except Exception:  # noqa: BLE001
            pass
        try:
            info["exports"] = sorted({f.name for f in b.exported_functions if f.name})[:100]
        except Exception:  # noqa: BLE001
            pass
        try:
            info["secciones"] = [
                {"n": s.name, "size": s.size, "ent": round(s.entropy, 2)} for s in b.sections][:40]
        except Exception:  # noqa: BLE001
            pass
        if hasattr(b, "header"):
            try:
                h = b.header
                for attr in ("machine_type", "file_type", "cpu_type", "machine", "identity_class"):
                    if hasattr(h, attr):
                        info[attr] = str(getattr(h, attr))
            except Exception:  # noqa: BLE001
                pass
        if hasattr(b, "interpreter"):
            try:
                info["interprete"] = b.interpreter
            except Exception:  # noqa: BLE001
                pass
        if hasattr(b, "has_signatures"):
            info["firmado_authenticode"] = bool(b.has_signatures)
        parts.append("== Estructura (lief) ==\n" + json.dumps(info, default=str)[:12000])
    except Exception as e:  # noqa: BLE001
        parts.append(f"(lief no pudo leerlo: {str(e)[:120]})")
    s, t, n = strings_section(raw, 14_000)
    parts.append(f"== Strings ({n} unicas, primero las relevantes) ==\n{s}")
    text, t2 = clip("\n\n".join(parts))
    return text, t or t2


def pick_kind(type_tag: str | None, raw: bytes) -> str:
    t = (type_tag or "").lower()
    if t in TEXT_TAGS:
        return "script"
    if t == "pdf" or raw[:5] == b"%PDF-":
        return "pdf"
    if t in OFFICE_TAGS:
        if raw[:2] == b"PK":
            try:
                names = zipfile.ZipFile(io.BytesIO(raw)).namelist()
                if "[Content_Types].xml" not in names:
                    return "archive"
            except Exception:  # noqa: BLE001
                pass
        return "office"
    if t == "lnk" or raw[:4] == b"L\x00\x00\x00":
        return "lnk"
    if t in ARCHIVE_TAGS or raw[:2] in (b"PK", b"\x1f\x8b") or raw[:4] == b"Cr24":
        return "archive"
    if t in BIN_TAGS or raw[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe") or raw[:2] == b"MZ":
        return "binary"
    return "script" if looks_text(raw) else "binary"


EXTRACTORS = {"script": ex_script, "pdf": ex_pdf, "office": ex_office, "lnk": ex_lnk,
              "archive": ex_archive, "binary": ex_binary}


# ------------------------------------------------------------------ comportamiento

def behaviour_text(summary: dict) -> str:
    if not summary:
        return ""
    out = []
    for k in BEHAVIOUR_KEYS:
        v = summary.get(k)
        if not v:
            continue
        items = v[:25] if isinstance(v, list) else v
        out.append(f"{k}: " + json.dumps(items, default=str)[:1500])
    return "\n".join(out)[:7000]


def features(raw: bytes, content: str, kind: str, truncated: bool) -> dict:
    f = {
        "kind": kind, "truncated": truncated, "size": len(raw),
        "entropy": round(entropy(raw[:2_000_000]), 3),
        "n_urls": len(set(URL_RE.findall(content))),
        "n_ips": len(set(IP_RE.findall(content))),
        "b64_blob": bool(B64_RE.search(content)),
    }
    lines = content.splitlines() or [""]
    f["max_line_len"] = max(len(x) for x in lines)
    for k, pat in KEYWORDS.items():
        f[k] = bool(re.search(pat, content, re.I))
    return f


# Tags de VT que revelan procedencia o verificacion externa. En el conjunto de referencia se
# ocultan (junto con la firma verificada por VT) para que el juez no vea la etiqueta.
PROVENANCE_TAGS = {"known-distributor", "signed", "invalid-signature", "trusted",
                   "revoked-cert", "overlay-signed"}


def header(row: dict, blind: bool = False) -> str:
    names = json.loads(row["names"] or "[]")[:5]
    tags = json.loads(row["tags"] or "[]")
    fs = row["first_submission_date"]
    if blind:
        tags = [t for t in tags if t not in PROVENANCE_TAGS]
        lines = [
            f"sha256: {row['sha256']}",
            f"tipo: {row['type_tag']} ({row['type_description']})",
            f"magic: {row['magic']}",
            f"tamano: {row['size']} bytes",
            f"nombres vistos: {names}",
            f"primera subida: {fs}",
            f"veces subido: {row['times_submitted']}, fuentes unicas: {row['unique_sources']}",
            f"tags VT: {tags}",
        ]
        return "\n".join(lines)
    return "\n".join([
        f"sha256: {row['sha256']}",
        f"tipo: {row['type_tag']} ({row['type_description']})",
        f"magic: {row['magic']}",
        f"tamano: {row['size']} bytes",
        f"nombres vistos: {names}",
        f"primera subida: {fs}",
        f"veces subido: {row['times_submitted']}, fuentes unicas: {row['unique_sources']}",
        f"firmado: {bool(row['signed'])} {row['signer'] if isinstance(row['signer'], str) else ''}",
        f"tags VT: {tags}",
    ])


def run(study: str, limit: int | None = None, force: bool = False) -> None:
    EXTRACTS.mkdir(parents=True, exist_ok=True)
    con = connect()
    q = """SELECT f.* FROM eligibility e JOIN files f USING (sha256)
           JOIN downloads d ON d.sha256 = e.sha256 AND d.ok
           LEFT JOIN extracts x ON x.sha256 = e.sha256
           WHERE e.study = ? AND e.eligible""" + ("" if force else " AND x.sha256 IS NULL")
    df = con.execute(q + " ORDER BY f.sha256", [study]).fetchdf()
    if limit:
        df = df.head(limit)
    vt = VT()
    n = 0
    for row in df.to_dict("records"):
        sha = row["sha256"]
        try:
            raw = load(sha)
            kind = pick_kind(row["type_tag"], raw)
            body, truncated = EXTRACTORS[kind](raw)
            beh = con.execute("SELECT summary FROM behaviour WHERE sha256=?", [sha]).fetchone()
            if beh is None:
                summary = vt.behaviour_summary(sha)
                con.execute("INSERT OR REPLACE INTO behaviour (sha256, summary) VALUES (?, ?)",
                            [sha, json.dumps(summary, default=str)])
            else:
                summary = json.loads(beh[0] or "{}")
            btxt = behaviour_text(summary)
            doc = (f"### METADATOS\n{header(row, blind=study == 'gold')}\n\n### CONTENIDO ({kind})\n{body}\n"
                   + (f"\n### COMPORTAMIENTO EN SANDBOX (crudo, sin veredictos)\n{btxt}\n" if btxt else ""))
            p = EXTRACTS / f"{sha}.txt"
            p.write_text(doc, encoding="utf-8")
            feats = features(raw, body, kind, truncated)
            feats["has_behaviour"] = bool(btxt)
            con.execute("INSERT OR REPLACE INTO extracts (sha256, path, kind, truncated, chars, features, error) VALUES (?, ?, ?, ?, ?, ?, NULL)",
                        [sha, str(p), kind, truncated, len(doc), json.dumps(feats)])
            n += 1
        except Exception as e:  # noqa: BLE001
            con.execute("INSERT OR REPLACE INTO extracts (sha256, path, kind, truncated, chars, features, error) VALUES (?, NULL, NULL, NULL, NULL, NULL, ?)",
                        [sha, f"{type(e).__name__}: {str(e)[:250]}"])
    print(f"extraidas {n} de {len(df)}")
    con.close()
    vt.close()
