"""Definicion de los estudios (poblacion, ventana, estratos y criterio de elegibilidad)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

# Estratos por tipo de fichero (ver docs/fase0.md). Los grupos pequenos se agrupan.
STRATA: dict[str, list[str]] = {
    "elf": ["elf"],
    "pdf": ["pdf"],
    "python": ["python"],
    "macho": ["macho"],
    "lnk": ["lnk"],
    "peexe": ["peexe", "pedll"],
    "zip": ["zip"],
    "batch": ["batch"],
    "text": ["text"],
    "crx": ["crx"],
    "powershell": ["powershell"],
    "shell": ["shell"],
    "web_script": ["javascript", "vbs", "html", "svg"],
    "office": ["doc", "docx", "xls", "xlsx", "ppt"],
    "other": ["json", "msi", "apk", "php", "gzip", "xml", "tar", "jar"],
}


def type_clause(types: list[str]) -> str:
    if len(types) == 1:
        return f"type:{types[0]}"
    return "(" + " OR ".join(f"type:{t}" for t in types) + ")"


@dataclass(frozen=True)
class Study:
    name: str
    base_query: str
    ci_verdict: str
    start: date          # primera subida desde (incluido)
    end: date            # primera subida hasta (incluido)
    av_rule: str         # "zero" o "min:N"
    strata: dict[str, list[str]] = field(default_factory=lambda: STRATA)
    # Solo PE de estas arquitecturas (pe_info.machine_type); vacio = cualquiera.
    pe_machines: tuple[int, ...] = ()
    # Muestra nueva: descarta ficheros ya sacados en cualquier otro estudio.
    fresh: bool = False

    def av_ok(self, mal: int, susp: int) -> bool:
        if self.av_rule == "zero":
            return mal == 0 and susp == 0
        if self.av_rule.startswith("range:"):
            lo, hi = map(int, self.av_rule.split(":")[1:])
            return lo <= mal <= hi
        n = int(self.av_rule.split(":")[1])
        return mal >= n


X86_MACHINES = (0x14c, 0x8664)  # I386, AMD64

# Ventana fijada el 2026-12-07: primera vista hace entre 60 y 365 dias.
WINDOW = (date(2025, 12, 8), date(2026, 10, 8))

STUDIES = {
    "fp": Study("fp", "codeinsight_verdict:malicious p:0", "malicious", *WINDOW, "zero"),
    "inverse": Study("inverse", "codeinsight_verdict:benign p:10+", "benign", *WINDOW, "min:10"),
    # Conjunto de referencia para medir el acierto del juez (etiqueta conocida sin LLM).
    # Maliciosos: Code Insight malicious y confirmados por 5 a 20 motores (pocos, para que se
    # parezcan a los casos dificiles). Benignos: ficheros de distribuidores conocidos con 0 AV;
    # primero los que Code Insight marca malicious (FP reales de Code Insight) y, si no hay
    # bastantes en el estrato, cualquier veredicto de Code Insight.
    "gold_mal": Study("gold_mal", "codeinsight_verdict:malicious p:5+ p:20-", "malicious",
                      *WINDOW, "range:5:20"),
    "gold_ben": Study("gold_ben", "codeinsight_verdict:malicious p:0 tag:known-distributor",
                      "malicious", *WINDOW, "zero"),
    "gold_ben_any": Study("gold_ben_any", "p:0 tag:known-distributor", "any", *WINDOW, "zero"),
    # PE benignos x86/x64 para la referencia (el brazo benigno PE salio casi todo Alpha y
    # PowerPC de Windows NT, que no se parecen a los PE de los estudios).
    "gold_ben_x86": Study("gold_ben_x86", "codeinsight_verdict:malicious p:0 tag:known-distributor",
                          "malicious", *WINDOW, "zero", pe_machines=X86_MACHINES, fresh=True),
    "gold_ben_any_x86": Study("gold_ben_any_x86", "p:0 tag:known-distributor", "any", *WINDOW,
                              "zero", pe_machines=X86_MACHINES, fresh=True),
    # Validacion de las reglas de arreglo con muestras nuevas de las mismas poblaciones.
    "val_fp": Study("val_fp", "codeinsight_verdict:malicious p:0", "malicious", *WINDOW, "zero",
                    fresh=True),
    "val_inv": Study("val_inv", "codeinsight_verdict:benign p:10+", "benign", *WINDOW, "min:10",
                     fresh=True),
    # Donde la regla de PDF daria falsas alarmas: PDF que Code Insight llama benignos y ningun AV.
    "val_pdf_ben": Study("val_pdf_ben", "codeinsight_verdict:benign p:0", "benign", *WINDOW,
                         "zero", fresh=True),
}

# Estudio combinado que juzga el juez (los tres anteriores mezclados) y alias de directorio de
# lotes: el juez no debe deducir del nombre de la ruta que es una prueba ni que los AV
# detectan. "fp2" replica las condiciones del estudio principal (su ruta era data/judge/fp).
GOLD = "gold"
GOLD_PARTS = {"gold_mal": "malicious", "gold_ben": "benign", "gold_ben_any": "benign",
              "gold_ben_x86": "benign", "gold_ben_any_x86": "benign"}
JUDGE_ALIAS = {"gold": "fp2", "inverse": "s2", "val": "s3"}
# Estudio juzgado de la validacion: las muestras de val_* que tocan alguna regla.
VAL = "val"

# Motores que analizaron realmente el fichero (excluye unsupported/timeout) por debajo de
# este umbral: el "0 AV" no significa nada.
MIN_ENGINES = 15
