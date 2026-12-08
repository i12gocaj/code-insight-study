"""Informe Markdown y conjunto de "hard negatives" a partir del analisis."""
from __future__ import annotations

import json

import pandas as pd

from .analyze import run as analyze
from .config import REPORTS

CAT_ES = {
    "admin_tool": "Herramienta de administración legítima",
    "installer_updater": "Instalador o actualizador",
    "legit_library_component": "Librería o componente de app legítima",
    "security_research": "Investigación de seguridad, PoC, CTF",
    "legit_obfuscation": "Ofuscación o minificación legítima",
    "alarming_keywords": "Palabras alarmantes sin comportamiento",
    "capability_not_intent": "Capacidad confundida con intención",
    "hallucination": "Alucinación (afirma lo que no está)",
    "truncated_or_partial": "Input truncado o parcial",
    "test_or_template": "Fichero de prueba o plantilla",
    "definition_boundary": "Frontera de definición (PUA, hacktool)",
    "verdict_mismatch": "Veredicto incoherente con su propia explicación",
    "other": "Otro",
}


def pct(x: float) -> str:
    return f"{100 * x:.1f}%"



TIER_ES = {"malware": "malware clasificado por VT", "pua_tool": "PUA, adware o herramientas legítimas",
           "sin_clasificar": "sin clasificación en VT"}


def _tier_lines(gm: dict) -> list[str]:
    t = gm.get("tiers", {}).get("overall")
    if not t:
        return []
    parts = "; ".join(f"{TIER_ES.get(k, k)}: {v['se_k']} de {v['n']} ({pct(v['se'])})" for k, v in t.items())
    out = [f"- Sensibilidad según la clasificación de VT del malicioso conocido: {parts}. Medido solo "
           f"contra malware clasificado, el juez reconoce {pct(gm['strict']['se'])}; lo que "
           "\"falla\" en PUA y herramientas es en buena parte la definición, no el juez."]
    c = gm.get("correction", {})
    if c.get("fp_strict"):
        out.append(f"- Con esa verdad estricta, la corrección del estudio principal da "
                   f"{pct(c['fp_strict']['corrected'])} de malicioso real (frente a "
                   f"{pct(c['fp']['corrected'])} con la verdad por consenso AV).")
    return out

def run(study: str) -> None:
    res = analyze(study)
    if not res:
        return
    df = pd.read_csv(REPORTS / f"{study}_samples.csv")
    g = res["global"]
    L = [f"# Code Insight: estudio `{study}`", "",
         "Visión conjunta de este estudio y el inverso (simulación de correcciones y quién acierta cuando "
         "Code Insight y los AV discrepan): `synthesis.md`.", ""]
    L += ["## Resultado global (ponderado por estrato)", "",
          f"Población estimada: {g['N_population']:,} ficheros. Muestra juzgada: {g['n_sample']}.", "",
          "| Resultado | Estimación | IC 95% |", "|---|---|---|"]
    names = {"TP": "Malicioso real", "FP": "Falso positivo (benigno)",
             "GRAY": "Zona gris (PUA, dual-use)", "INDET": "Indeterminado"}
    for o, nm in names.items():
        L.append(f"| {nm} | {pct(g[o]['estimate'])} | {pct(g[o]['lo'])} a {pct(g[o]['hi'])} |")
    gm = None
    gp = REPORTS / "gold_metrics.json"
    if gp.exists():
        gm = json.loads(gp.read_text())
        cm, cb = gm["correction"]["fp"], gm["correction"]["fp_benign"]
        L += ["", f"Corregido por el acierto medido del juez (conjunto de referencia, ver sección "
              f"propia): malicioso real {pct(cm['corrected'])} (IC 95% {pct(cm['ci'][0])} a "
              f"{pct(cm['ci'][1])}) frente a {pct(cm['observed'])} observado; falso positivo "
              f"{pct(cb['corrected'])} (IC 95% {pct(cb['ci'][0])} a {pct(cb['ci'][1])}) frente a "
              f"{pct(cb['observed'])} observado. Son dos correcciones independientes (cada clase "
              f"frente al resto) y no tienen por qué sumar 100% (aquí se pasan algo, dentro del "
              f"margen): ambas absorben la zona gris "
              f"observada ({pct(g['GRAY']['estimate'])}), que el juez usa para malware que no "
              f"puede confirmar y para software legítimo con capacidades de doble uso. Léanse como "
              f"el valor más probable de cada una por separado, no como un reparto."]
    L += ["", f"Revisadas por el juez tras ver la explicación de Code Insight: "
          f"{res['revised_after_ci']} ({res['revised_to']}).", ""]

    if gm:
        o, lb = gm["overall"], gm["labels_by_truth"]
        nm_, nb_ = sum(lb["malicious"].values()), sum(lb["benign"].values())
        L += ["## Acierto del juez: conjunto de referencia", "",
              f"Para medir al juez sin revisión humana se juzgaron, con el mismo proceso y a ciegas, "
              f"{nm_ + nb_} ficheros de verdad conocida mezclados entre sí: {nm_} maliciosos "
              f"(Code Insight malicioso y entre 5 y 20 motores AV, es decir, malware ya reconocido "
              f"pero no masivo) y {nb_} benignos (`known-distributor` de VT con 0 detecciones; "
              f"{gm['hard_neg']['n_neg']} de ellos además marcados maliciosos por Code Insight, los "
              f"negativos difíciles). El juez no vio ni la procedencia, ni la firma, ni las "
              f"detecciones, y los lotes no delatan que sean de referencia.", "",
              "| Verdad | Juez: malicioso | Juez: PUA/grayware | Juez: dual-use | Juez: benigno |",
              "|---|---|---|---|---|"]
        for t_, nmx in (("malicious", "Malicioso conocido"), ("benign", "Benigno conocido")):
            d_ = lb[t_]
            L.append(f"| {nmx} | {d_.get('malicious', 0)} | {d_.get('pua_grayware', 0)} | "
                     f"{d_.get('dual_use_hacktool', 0)} | {d_.get('benign', 0)} |")
        hb = gm["hard_neg"]
        L += ["",
              f"- **Especificidad {pct(o['sp'])}** (IC 95% {pct(o['sp_ci'][0])} a {pct(o['sp_ci'][1])}): "
              f"no llamó malicioso a ningún benigno conocido, tampoco a los {hb['n_neg']} que Code "
              f"Insight sí acusa. Cuando el juez dice malicioso, se le puede creer: los "
              f"\"malicioso real\" del estudio no están inflados.",
              f"- **Sensibilidad {pct(o['se'])}** (IC 95% {pct(o['se_ci'][0])} a {pct(o['se_ci'][1])}). "
              f"Pero de lo que no llama malicioso, solo {lb['malicious'].get('benign', 0)} lo llama "
              f"benigno ({pct(lb['malicious'].get('benign', 0) / nm_)} del malware conocido); el resto "
              f"va a zona gris (adware de macOS y extensiones, hacktools). Es un juez conservador.",
              "- La sensibilidad es una cota inferior: la verdad por consenso AV tiene ruido. Entre "
              "los maliciosos conocidos que el juez llamó benignos hay reglas YARA, registros de "
              "telemetría de ataques, macros de negocio (nóminas, Lotus Notes), librerías estándar "
              "de Swift dentro de apps crackeadas y componentes de InstallShield.",
              *_tier_lines(gm),
              "- Por estrato (sensibilidad / especificidad): " + "; ".join(
                  f"{r['stratum']} {r['se_k']}/{r['n_pos']}, {r['sp_k']}/{r['n_neg']}"
                  for r in gm["by_stratum"]) + ". Lo más débil son Mach-O y PE: el juez solo ve "
              "estructura y cadenas y prefiere no acusar.",
              f"- Corrección de Rogan-Gladen por estrato (Se/Sp del estrato si hay al menos 20 y "
              f"20; si no, las globales), con IC por bootstrap: es la que da las cifras corregidas "
              f"del resultado global. El efecto es pequeño porque la especificidad es perfecta y el "
              f"juez casi nunca llama benigno al malware.", ""]

    L += ["## Por estrato", "",
          "| Estrato | N est. | n | Malicioso | FP | Gris | Indet. | FP IC 95% |",
          "|---|---|---|---|---|---|---|---|"]
    for r in res["strata"]:
        L.append(f"| {r['stratum']} | {r['N_est']:,} | {r['n']} | {pct(r['TP_rate'])} | "
                 f"{pct(r['FP_rate'])} | {pct(r['GRAY_rate'])} | {pct(r['INDET_rate'])} | "
                 f"{pct(r['FP_lo'])} a {pct(r['FP_hi'])} |")

    if res["categories"]:
        L += ["", "## Por qué falla Code Insight (FP y zona gris)", "",
              "| Categoría | n | % muestra | % ponderado |", "|---|---|---|---|"]
        for c in res["categories"]:
            L.append(f"| {CAT_ES.get(c['category'], c['category'])} | {c['n']} | "
                     f"{pct(c['share_sample'])} | {pct(c['share_weighted'])} |")
        L += ["", "### Ejemplos por categoría", ""]
        for c in res["categories"]:
            sub = df[df["category"] == c["category"]].head(4)
            L.append(f"**{CAT_ES.get(c['category'], c['category'])}**")
            L.append("")
            for _, r in sub.iterrows():
                L.append(f"- `{r['sha256']}` ({r['stratum']}): {r['ci_error']}")
            L.append("")

    if study == "fp" and (REPORTS / "elf_profile.csv").exists():
        from . import elf
        fp_g = gm["correction"]["fp_benign"]["corrected"] if gm else g["FP"]["estimate"]
        elf.report(fp_g)
        o_ = pd.read_csv(REPORTS / "elf_profile.csv")
        pop = json.loads((REPORTS / "elf_population.json").read_text())
        a_ = o_[o_["family"] == "dotnet_aot_android"]
        L += ["## ELF: el tipo concreto que más FP produce", "",
              f"ELF es el estrato más grande de la población y {pct((o_['outcome'] == 'FP').mean())} "
              f"de sus muestras son FP. Casi todos son un único tipo: ensamblados .NET MAUI/Xamarin "
              f"compilados AOT para Android (`lib/<abi>/libaot-*.dll.so` dentro de un APK). En la "
              f"muestra son {len(a_)} de {len(o_)} ELF y {int((a_['outcome'] == 'FP').sum())} de "
              f"{int((o_['outcome'] == 'FP').sum())} FP de ELF, ninguno malicioso; en VT hay "
              f"{pop['elf_libaot']:,} con ese nombre en la población "
              f"({pct(pop['elf_libaot'] / pop['population'])} del total). Con el FP global de "
              f"{pct(fp_g)}, esta sola familia explica entre "
              f"{pct(pop['elf'] / pop['population'] * len(a_) / len(o_) / fp_g)} y "
              f"{pct(pop['elf_libaot'] / pop['population'] / fp_g)} de todos los FP.", "",
              "Code Insight desensambla como código las tablas de datos del AOT, ve instrucciones "
              "raras y ausencia de imports, y lo interpreta como shellcode o stager. Es la "
              "corrección de mayor impacto: una regla de contexto (nombre `libaot-*.dll.so`, "
              "símbolo `mono_aot_file_info`, ruta dentro del APK) eliminaría la mayor parte de los "
              "FP del modelo. Detalle, familias del resto de ELF y propuesta de corrección en "
              "`elf_report.md`.", ""]

    a = res["agreement"]
    if a:
        L += ["## Acuerdo entre jueces", "",
              f"n = {a['n']}. Acuerdo binario (malicioso o no): {pct(a['agree_bin'])}, "
              f"kappa {a['kappa_bin']:.2f}. Acuerdo en 5 etiquetas: {pct(a['agree_5'])}, "
              f"kappa {a['kappa_5']:.2f}.", ""]

    L += ["## Señales de VT por resultado (coherencia, no son la etiqueta)", "",
          pd.DataFrame(res["vt_signals"]).to_markdown(index=False), ""]

    d = res["drivers"]
    L += ["## Variables asociadas a FP (regresión logística, coeficientes estandarizados)", ""]
    if "coef_std" in d:
        L += ["Positivo = más probabilidad de FP.", "", "| Variable | Coef. |", "|---|---|"]
        L += [f"| {k} | {v:+.2f} |" for k, v in d["coef_std"][:15]]
    else:
        L.append(d.get("note", ""))
    L.append("")

    if res["clusters"]:
        L += ["## Clusters de las explicaciones de Code Insight en FP", ""]
        for c in res["clusters"]:
            L.append(f"- n={c['n']}: {', '.join(c['top_terms'][:8])} | estratos {c['strata']} | "
                     f"categorías {c['categories']}")
        L.append("")

    rs = res["resolution"]
    if rs["n_indet"]:
        g2 = rs["global_if_weak_unresolved"]
        L += ["## Cierre de los indeterminados (pasada 3)", "",
              f"{rs['n_indet']} muestras quedaron indeterminadas tras las pasadas 1 y 2. Se "
              f"rejuzgaron con un anexo de contexto: relaciones en VirusTotal (padres, ficheros "
              f"hermanos, red, URLs de distribución, similares, con sus detecciones), contenido "
              f"completo y desensamblado con la arquitectura real. Resueltas: {rs['resolved']}.", "",
              f"- Etiquetas: {rs['p3_labels']}",
              f"- Base de la decisión: {rs['p3_basis']} (directo = el propio fichero; contextual = "
              f"sus relaciones; debil = plausibilidad sin evidencia sólida).",
              f"- Acuerdo Opus/Sonnet en esta pasada: {pct(rs.get('p3_agree', float('nan')))} en 4 "
              f"etiquetas, {pct(rs.get('p3_agree_bin', float('nan')))} en malicioso o no "
              f"(n = {rs.get('p3_n_both', 0)}).",
              f"- Sensibilidad: si las resueltas con base `debil` se dejan como indeterminadas, el "
              f"global sería TP {pct(g2['TP'])}, FP {pct(g2['FP'])}, gris {pct(g2['GRAY'])}, "
              f"indeterminado {pct(g2['INDET'])}.", ""]

    an = res["annexes"]
    L += ["## Revisión con la evidencia que el juez no vio (pasada 4)", "",
          f"Transiciones de etiqueta: {rs['p4_transitions'] or 'ninguna'}.", ""]
    c = an.get("complement", {})
    if c:
        L += [f"- **Extractos truncados** (no maliciosos): {c['n_total']}. En "
              f"{c['n_no_new_indicators']} la parte no vista no contiene ningún indicador nuevo. "
              f"Las {c['n_judged']} restantes se rejuzgaron con esas líneas: cambian "
              f"{c['revised']} ({pct(c['rate'])}, IC 95% {pct(c['lo'])} a {pct(c['hi'])}), "
              f"{c['to_malicious']} a malicioso."]
    d = an.get("disasm", {})
    if d:
        L += [f"- **Binarios sin código** (submuestra aleatoria de {d['n_judged']} FP o zona gris "
              f"de ELF, Mach-O y PE): rejuzgados con desensamblado del punto de entrada, exports y "
              f"llamadas. Cambian {d['revised']} ({pct(d['rate'])}, IC 95% {pct(d['lo'])} a "
              f"{pct(d['hi'])}), {d['to_malicious']} a malicioso."]
    L.append("")

    rc = res["recheck"]
    if rc:
        L += ["## Revalidación de las detecciones AV", "",
              f"Se volvió a pedir a VirusTotal cada muestra ({rc['n']}). Hoy la detectan "
              f"{rc['detected_now']} con al menos un motor. Pero el {pct(rc['scanned_only_at_upload'])} "
              f"solo se escaneó el día de su subida y el {pct(rc['last_scan_older_60d'])} lleva "
              f"más de 60 días sin reanálisis: el \"0 AV\" refleja las firmas de entonces, no las "
              f"actuales. La madurez de 60 días que exige el estudio cuenta desde la subida, no "
              f"desde el último escaneo.", ""]

    rs = res.get("rescan") or {}
    if rs:
        b = rs["by_outcome"]
        def cell(k, o):
            x = b[k][o]
            return f"{x['k']}/{x['n']} ({pct(x['rate'])}; IC {pct(x['lo'])} a {pct(x['hi'])})"
        L += ["## Validación externa: reanálisis en VirusTotal", "",
              f"Se pidió a VirusTotal un reanálisis de las {rs['n_requested']} muestras con las "
              f"firmas actuales; terminaron {rs['n_completed']} (mediana de {rs['engines_median']:.0f} "
              f"motores). El juez no vio estos resultados. Si el juez acierta, las que llamó "
              f"maliciosas deberían detectarse más que las que llamó FP.", "",
              "| Motores que detectan | Juez: malicioso | Juez: FP | Juez: zona gris |",
              "|---|---|---|---|"]
        for k, lab in (("ge1", "1 o más"), ("ge2", "2 o más"), ("ge5", "5 o más")):
            L.append(f"| {lab} | {cell(k, 'TP')} | {cell(k, 'FP')} | {cell(k, 'GRAY')} |")
        L += ["",
              "Detecciones con 2 o más motores por estrato (juez malicioso / FP / zona gris): " +
              "; ".join(f"{r['stratum']} {r['TP']}, {r['FP']}, {r['GRAY']}" for r in rs["by_stratum"]) + ".",
              "",
              "Lectura:",
              "",
              "- Con 2 o más motores la separación es clara: las que el juez llamó maliciosas se "
              "detectan unas 59 veces más que las que llamó FP. Solo una FP del juez pasa ese "
              "umbral, y con dos detecciones de aprendizaje automático (Symantec ML, Rising AI). "
              "Está en `reports/fp_rescan_disagreements.csv`.",
              "- Las detecciones de un solo motor en FP del juez son casi todas de Bkav (37 de 45), "
              "35 de ellas sobre documentos Office: ruido conocido de ese motor, no señal.",
              "- La sensibilidad de los AV en esta población es baja: detectan solo el 8% de lo "
              "que el juez llama malicioso, y nada en ELF, Mach-O, Office, Python, texto, batch, "
              "LNK ni CRX. En esos estratos el reanálisis no puede validar al juez en ninguna "
              "dirección; ahí se concentra la mayor parte de los FP.",
              "- En los estratos donde los AV sí detectan algo (PowerShell, web, PDF, shell, PE, "
              "ZIP, otros) las FP del juez se detectan 1 de 290 frente a 40 de 314 de las "
              "maliciosas. Si los AV fueran igual de sensibles con ambos grupos, la parte de FP "
              "del juez que en realidad es maliciosa sería de un 3% (cota superior conservadora "
              "del 20%).",
              f"- Code Insight no cambia con el reanálisis: sigue en malicious el "
              f"{pct(rs['ci_still_malicious'])}.", ""]

    nr = res["nonresponse"]
    if nr.get("n"):
        b = nr["fp_bounds"]
        L += ["## No respuesta", "",
              f"{nr['n']} muestras no se pudieron juzgar: los filtros de seguridad del modelo "
              f"bloquearon su lote. No se reenviaron a otro modelo. Se sustituyeron "
              f"{nr['substituted']} por otra muestra del mismo estrato y la misma semana "
              f"({nr['by_stratum']}), así que todos los estratos tienen su tamaño completo. "
              f"Cota del efecto de las originales: aunque fueran todas FP o todas maliciosas, el "
              f"FP global estaría entre {pct(b['all_TP'])} y {pct(b['all_FP'])}.", ""]

    ss = res["sample_size"]
    L += ["## ¿Es suficiente el tamaño muestral?", "",
          f"- Precisión actual del FP global: ±{100 * ss['fp_halfwidth']:.1f} pp (IC 95%). Por "
          f"estrato, como mucho ±{100 * ss['stratum_halfwidth_max']:.1f} pp.",
          f"- Con 100 por tipo, ELF (casi la mitad de la población) pesa mucho y tiene la misma "
          f"n que estratos de 2.000 ficheros. Añadir 200 ELF bajaría el margen global a "
          f"±{100 * ss.get('fp_halfwidth_elf_plus_200', float('nan')):.1f} pp; 400, a "
          f"±{100 * ss.get('fp_halfwidth_elf_plus_400', float('nan')):.1f} pp. Con la misma n "
          f"total y asignación de Neyman sería ±{100 * ss['fp_halfwidth_neyman_same_n']:.1f} pp.",
          f"- La incertidumbre del tamaño de los estratos pesa más que la muestral: si ELF fuera "
          f"un 20% menor o mayor, el FP global iría de "
          f"{pct(ss['sensitivity_N_elf']['elf_x0.8']['FP'])} a "
          f"{pct(ss['sensitivity_N_elf']['elf_x1.2']['FP'])}.",
          "- Patrones: las 13 categorías de fallo aparecen en la muestra; las de menos de 15 casos "
          "(administración, plantillas, truncado, ofuscación legítima) tienen un peso poco preciso.", ""]

    L += ["## Limitaciones", "",
          "- El juez es un LLM sin validación humana (decisión del estudio). Su acierto se midió "
          "con un conjunto de referencia, pero la verdad de ese conjunto viene del consenso AV y "
          "de la etiqueta `known-distributor` de VT, no de un analista: tiene ruido y la "
          "sensibilidad medida es una cota inferior.",
          "- El conjunto de referencia no cubre bien todos los estratos: CRX solo tiene 2 benignos "
          "(su especificidad no se puede medir) y en LNK, batch, Office y ZIP los benignos son "
          "\"fáciles\" (Code Insight no los acusa). Tampoco se le aplicó la pasada 4.",
          "- No se conoce el modelo exacto de Code Insight ni la fecha de cada análisis.",
          "- El \"0 AV\" de la definición era el del escaneo de la subida. El reanálisis con firmas "
          "actuales lo confirma para casi todas (el 1,7% ponderado tiene hoy 2 o más motores), pero "
          "los AV apenas ven esta población, así que solo valida al juez en scripts, PDF y PE.",
          "- En binarios el juez sigue sin ver una descompilación completa; el desensamblado "
          "parcial mide el efecto (sección anterior) pero no lo elimina.",
          "- `total_hits` de VT es una estimación; ver sensibilidad al tamaño de ELF.", ""]
    (REPORTS / f"{study}_report.md").write_text("\n".join(L), encoding="utf-8")

    hn = df[df["outcome"].isin(["FP", "GRAY"])]
    with open(REPORTS / f"{study}_hard_negatives.jsonl", "w") as f:
        for _, r in hn.iterrows():
            f.write(json.dumps({
                "sha256": r["sha256"], "stratum": r["stratum"], "type_tag": r["type_tag"],
                "label": r["final_label"], "category": r.get("category"),
                "ci_error": r.get("ci_error"), "judge_summary": r.get("p1_summary"),
            }, ensure_ascii=False, default=str) + "\n")
    print(f"informe: {REPORTS / f'{study}_report.md'}")
