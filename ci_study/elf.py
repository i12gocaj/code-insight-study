"""Analisis a fondo de los ELF del estudio fp: que tipo concreto de ELF provoca los FP.

Perfila cada ELF de forma estatica (lief, en memoria; nada se ejecuta) y lo asigna a una
familia. Despues cruza familia con el veredicto del juez y, con busquedas de VT, estima el
peso de cada familia en la poblacion.
"""
from __future__ import annotations

import json
import re

import lief
import pandas as pd

from .config import REPORTS
from .download import load

lief.logging.disable()

ABI_RE = re.compile(r"lib/(arm64-v8a|armeabi-v7a|armeabi|x86_64|x86|mips64|mips)/")


def profile(sha: str, names: list[str]) -> dict:
    raw = load(sha)
    p: dict = {"sha256": sha, "size": len(raw), "is_elf": raw[:4] == b"\x7fELF"}
    names_l = [n.lower() for n in names]
    p["name_libaot"] = any("libaot-" in n for n in names_l)
    p["name_apk_lib"] = any(ABI_RE.search(n) for n in names_l)
    p["name_dotnet"] = any(n.endswith(".dll.so") for n in names_l)
    p["name_obj"] = any(n.endswith(".o") for n in names_l)
    p["name_fatbin"] = any("fatbin" in n or "cubin" in n for n in names_l)
    p["name_mo"] = any(n.endswith(".mo") for n in names_l)
    if not p["is_elf"]:
        p["family"] = "no_elf_or_corrupt"
        return p
    b = lief.parse(raw)
    if b is None:
        p["family"] = "no_elf_or_corrupt"
        return p
    h = b.header
    p["etype"] = str(h.file_type).split(".")[-1]
    p["arch"] = str(h.machine_type).split(".")[-1]
    p["bits"] = 64 if "64" in str(h.identity_class) else 32
    secs = {s.name for s in b.sections}
    p["n_sections"] = len(secs)
    p["stripped"] = ".symtab" not in secs
    p["interp"] = b.interpreter if b.has_interpreter else None
    try:
        dyn_syms = [s.name for s in b.dynamic_symbols]
    except Exception:  # noqa: BLE001
        dyn_syms = []
    try:
        syms = [s.name for s in b.symbols]
    except Exception:  # noqa: BLE001
        syms = dyn_syms
    exports = [s.name for s in b.exported_functions] if hasattr(b, "exported_functions") else []
    p["n_exports"] = len(exports)
    libs = list(b.libraries)
    p["libs"] = libs[:15]
    p["n_imports"] = len([s for s in dyn_syms if s])
    blob = raw[:8_000_000]
    p["mono_aot"] = (b"mono_aot_file_info" in blob or any("mono_aot" in s for s in syms[:5000]))
    p["dart_aot"] = b"_kDartVmSnapshot" in blob
    p["go"] = ".go.buildinfo" in secs or b"Go build ID" in blob or b"runtime.gopanic" in blob
    p["rust"] = b"/rustc/" in blob or b"rust_panic" in blob
    p["jni"] = "JNI_OnLoad" in exports or any(s.startswith("Java_") for s in exports)
    p["android_note"] = ".note.android.ident" in secs or any("libandroid" in x or "liblog.so" == x for x in libs)
    p["il2cpp"] = b"il2cpp" in blob[:2_000_000] and "il2cpp_init" in exports
    p["hermes"] = b"hermes" in blob[:2_000_000] and any("hermes" in x for x in libs + exports[:200])
    p["kernel_module"] = ".modinfo" in secs or ".gnu.linkonce.this_module" in secs
    p["gpu"] = p["arch"] in {"CUDA", "AMDGPU"} or ".nv_fatbin" in secs or p["name_fatbin"]
    p["upx"] = b"UPX!" in blob[:4096] or "UPX0" in secs
    p["family"] = family(p)
    return p


def family(p: dict) -> str:
    if p.get("mono_aot") or p["name_libaot"]:
        return "dotnet_aot_android"      # ensamblados .NET MAUI/Xamarin compilados AOT en APK
    if p.get("gpu"):
        return "gpu_kernel"
    if p.get("kernel_module"):
        return "kernel_module"
    if p.get("etype") == "REL" or p["name_obj"]:
        return "object_file"
    if p.get("dart_aot"):
        return "flutter_dart_aot"
    if p.get("il2cpp") or p.get("hermes"):
        return "app_runtime_lib"
    if p.get("upx"):
        return "packed"
    if p.get("go"):
        return "go_binary"
    if p.get("rust"):
        return "rust_binary"
    if p.get("etype") == "DYN" and (p["name_apk_lib"] or p.get("jni") or p.get("android_note")):
        return "android_native_lib"
    if p.get("etype") == "DYN" and not p.get("interp"):
        return "linux_shared_lib"
    return "linux_executable"


def run(samples_csv: str | None = None) -> pd.DataFrame:
    d = pd.read_csv(samples_csv or REPORTS / "fp_samples.csv")
    e = d[d["stratum"] == "elf"].copy()
    rows = []
    for r in e.itertuples():
        try:
            rows.append(profile(r.sha256, json.loads(r.names or "[]")))
        except Exception as ex:  # noqa: BLE001
            rows.append({"sha256": r.sha256, "family": "error", "error": str(ex)[:200]})
    prof = pd.DataFrame(rows)
    out = e[["sha256", "outcome", "final_label", "category", "ci_analysis", "names", "size"]].merge(
        prof.drop(columns=["size"], errors="ignore"), on="sha256")
    out.to_csv(REPORTS / "elf_profile.csv", index=False)
    return out


# ------------------------------------------------------------------ poblacion e informe

W = "fs:2025-12-08T00:00:00+ fs:2026-10-08T23:59:59-"
POP_QUERIES = {
    "population": "codeinsight_verdict:malicious p:0",
    "elf": "codeinsight_verdict:malicious p:0 type:elf",
    "elf_libaot": "codeinsight_verdict:malicious p:0 type:elf name:libaot-",
    "elf_dllso": "codeinsight_verdict:malicious p:0 type:elf name:\".dll.so\"",
    "libaot_0av_any": "type:elf name:libaot- p:0",
    "libaot_0av_ci_malicious": "codeinsight_verdict:malicious type:elf name:libaot- p:0",
    "libaot_0av_ci_suspicious": "codeinsight_verdict:suspicious type:elf name:libaot- p:0",
    "libaot_0av_ci_benign": "codeinsight_verdict:benign type:elf name:libaot- p:0",
}


def population() -> dict:
    from .vt import VT
    vt = VT()
    out = {}
    for k, q in POP_QUERIES.items():
        j = vt.search_page(f"{q} {W}", limit=1, descriptors_only="true")
        out[k] = int(j.get("meta", {}).get("total_hits") or 0)
    vt.close()
    (REPORTS / "elf_population.json").write_text(json.dumps(out, indent=1))
    return out


FAMILY_ES = {
    "dotnet_aot_android": ".NET MAUI/Xamarin compilado AOT (libaot-*.dll.so en APK)",
    "android_native_lib": "librería nativa Android (NDK, JNI)",
    "linux_executable": "ejecutable Linux",
    "linux_shared_lib": "librería compartida Linux",
    "no_elf_or_corrupt": "no es ELF o está corrupto",
    "gpu_kernel": "kernel de GPU (AMDGPU/CUDA)",
    "object_file": "fichero objeto (.o)",
    "go_binary": "binario Go",
    "rust_binary": "binario Rust",
    "packed": "empaquetado (UPX)",
    "flutter_dart_aot": "Flutter/Dart AOT",
    "app_runtime_lib": "runtime de app (il2cpp, Hermes)",
    "kernel_module": "módulo de kernel",
    "object_file_or_other": "otro",
}


def report(fp_global: float | None = None) -> str:
    o = pd.read_csv(REPORTS / "elf_profile.csv")
    pop = json.loads((REPORTS / "elf_population.json").read_text())
    n = len(o)
    tab = o.groupby("family")["outcome"].value_counts().unstack(fill_value=0)
    for c in ("TP", "FP", "GRAY"):
        if c not in tab:
            tab[c] = 0
    tab["n"] = tab[["TP", "FP", "GRAY"]].sum(axis=1)
    tab = tab.sort_values("n", ascending=False)
    a = o[o["family"] == "dotnet_aot_android"]
    share_elf_vt = pop["elf_libaot"] / pop["elf"]
    share_pop_vt = pop["elf_libaot"] / pop["population"]
    ci_tot = pop["libaot_0av_ci_malicious"] + pop["libaot_0av_ci_suspicious"] + pop["libaot_0av_ci_benign"]
    L = ["# ELF: qué tipo concreto provoca los falsos positivos", "",
         f"Muestra: los {n} ELF del estudio fp. Perfil estático (lief, en memoria, nada se "
         "ejecuta) y familia asignada por estructura, símbolos y nombres de fichero.", "",
         "| Familia | n | Malicioso | FP | Zona gris |", "|---|---|---|---|---|"]
    for fam, r in tab.iterrows():
        L.append(f"| {FAMILY_ES.get(fam, fam)} | {r['n']} | {r['TP']} | {r['FP']} | {r['GRAY']} |")
    L += ["",
          "## El patrón dominante: .NET MAUI/Xamarin compilado AOT", "",
          f"- {len(a)} de {n} ELF de la muestra, y {int((a['outcome'] == 'FP').sum())} de "
          f"{int((o['outcome'] == 'FP').sum())} FP de ELF. Ninguno es malicioso.",
          f"- Son los ensamblados .NET de una app Android compilados por adelantado: van en "
          f"`lib/<abi>/libaot-<Ensamblado>.dll.so` dentro del APK. Tamaño mediano "
          f"{a['size'].median() / 1024:.1f} KB; {int(a['stripped'].sum())} de {len(a)} sin tabla "
          f"de símbolos; como mucho {int(a['n_exports'].max())} exports (`mono_aot_file_info`) y "
          f"sin imports.",
          "- Qué lee mal Code Insight: desensambla como código las tablas de datos del AOT y ve "
          "\"instrucciones basura\" (in/out, daa, das, aam), \"resolución dinámica de API\" y "
          "\"motor polimórfico\"; la ausencia de imports y el tamaño pequeño los toma por "
          "\"stager\" o \"shellcode loader\". En el diagnóstico, "
          f"{int((a['category'] == 'legit_library_component').sum())} quedan como componente "
          f"legítimo leído como malicioso y {int((a['category'] == 'hallucination').sum())} como "
          "alucinación (afirma comportamientos que no están).",
          "",
          "## Peso en la población (búsquedas de VirusTotal, recuentos estimados)", "",
          f"- ELF con nombre `libaot-`: {pop['elf_libaot']:,} de {pop['elf']:,} ELF de la "
          f"población ({100 * share_elf_vt:.0f}%; en la muestra, {100 * len(a) / n:.0f}%).",
          f"- Eso es el {100 * share_pop_vt:.0f}% de toda la población \"Code Insight malicious "
          f"con 0 AV\" ({pop['population']:,}).",
          f"- Sobre todos los `libaot-` con 0 AV que Code Insight ha analizado ({ci_tot:,}), los "
          f"llama malicious el {100 * pop['libaot_0av_ci_malicious'] / ci_tot:.0f}%, suspicious "
          f"el {100 * pop['libaot_0av_ci_suspicious'] / ci_tot:.0f}% y benign el "
          f"{100 * pop['libaot_0av_ci_benign'] / ci_tot:.0f}%. El veredicto depende de qué "
          "ensamblado le toque, no del fichero: es ruido del modelo sobre una familia homogénea.",
          ""]
    if fp_global:
        L += [f"- Con un FP global del {100 * fp_global:.1f}%, esta sola familia explica entre "
              f"el {100 * pop['elf'] / pop['population'] * len(a) / n / fp_global:.0f}% (según la muestra) y el "
              f"{100 * share_pop_vt / fp_global:.0f}% (según el recuento de VT) de todos los FP.", ""]
    rest = o[(o["family"] != "dotnet_aot_android")]
    L += ["## El resto de ELF", "",
          f"- Ejecutables Linux: {int((rest['family'] == 'linux_executable').sum())}, casi todos "
          "maliciosos de verdad (MIPS, M68K, ARM: perfil de bots IoT). Aquí Code Insight acierta.",
          "- Librerías Android nativas, librerías Linux, kernels de GPU (AMDGPU), ficheros objeto "
          "y ficheros que no son ELF: FP pequeños y variados.", "",
          "## Corrección propuesta para el modelo", "",
          "1. Regla de contexto: un `.so` en `lib/<abi>/` con nombre `libaot-*.dll.so` o con el "
          "símbolo `mono_aot_file_info` es un ensamblado .NET AOT; no clasificar su contenido "
          "como código máquina malicioso.",
          "2. No desensamblar secciones de datos como código; si el desensamblado tiene "
          "instrucciones privilegiadas o BCD (in/out, daa, das, aam) en un binario de usuario, "
          "tratarlo como datos mal interpretados, no como anti-análisis.",
          "3. Pasar al modelo el contexto del contenedor (APK padre, ruta dentro del paquete): "
          "\"sin imports\" y \"pequeño\" son normales en componentes AOT.",
          "4. Conjunto de evaluación: estos ficheros son un caso de regresión barato y masivo "
          "(cientos de miles), ideal para fine-tuning y para medir el arreglo.", ""]
    txt = "\n".join(L)
    (REPORTS / "elf_report.md").write_text(txt)
    return txt
