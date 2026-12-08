# Code Insight frente a los antivirus

[![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-blue.svg)](LICENSE)
[![Informe](https://img.shields.io/badge/informe-PDF-c8371e.svg)](informe/informe.pdf)
[![Informe técnico](https://img.shields.io/badge/informe%20t%C3%A9cnico-PDF-1a1816.svg)](informe/informe-tecnico.pdf)

**Javier González Casares** · diciembre de 2026

Code Insight, la IA de VirusTotal, a veces no está de acuerdo con ningún antivirus. Entre diciembre de 2025 y octubre de 2026 llamó maliciosos a 1,37 millones de ficheros que ningún motor detectaba, e inofensivos a 185.502 que detectaban diez o más. Este repositorio mide quién tiene razón en esos desacuerdos, por qué se equivoca Code Insight y qué arreglos baratos lo corregirían.

La idea fue de José Luis Sánchez Martínez (Joseliyo), de VirusTotal, que lo propuso en una clase del [Diploma de Experto en Ingeniería Inversa e Inteligencia Malware](https://www.nics.uma.es/Titulo-Experto-Malware) de la Universidad de Málaga y VirusTotal. Como trabajo previo de VirusTotal, ver [Reversing at Scale: AI-Powered Malware Detection for Apple's Binaries](https://blog.virustotal.com/2025/11/reversing-at-scale-ai-powered-malware.html) (noviembre de 2025), que mide lo que Code Insight encuentra; este estudio mide cuánto se equivoca, qué patrones le hacen fallar y cómo corregirlos sin perder lo que ya acierta.

- **El informe**, corto y visual: [PDF](informe/informe.pdf).
- **El informe técnico**, con consultas, muestreo, medición del juez, resultados y limitaciones: [PDF](informe/informe-tecnico.pdf).
- **El artículo**, contado como historia: [La IA de VirusTotal contra los antivirus](https://javiergc.es/articulos/code-insight/).

> **English summary.** A study of the cases where VirusTotal Code Insight disagrees with the antivirus engines. When Code Insight flags a file as malicious and no engine detects it, the file is benign 57.5% of the time; 60% of those false positives are Android .NET AOT libraries (`libaot`). When Code Insight says benign and 10 or more engines detect it, the engines are right 15% of the time with 10 to 19 detections and 68% with 40 or more. Two cheap fixes (recognise `libaot`, and drop the malicious verdict when Code Insight's own explanation reads benign) raise its precision in the 0 AV zone from 38% to 66%, and both held on fresh samples. Labels come from a blind LLM judge measured on 1,094 known files. The reports are in Spanish.

## Lo que salió

| Pregunta | Respuesta corta |
|---|---|
| CI dice malicioso y 0 AV: ¿quién acierta? | El fichero es legítimo en el 57,5 % de los casos (IC 95 %: 53,9 a 61,0). Malware de verdad, 38 %. |
| ¿De dónde salen esas falsas alarmas? | El 72 % son ELF. Las librerías `libaot` de Android explican el 60 %. |
| CI dice benigno y 10+ AV: ¿quién acierta? | Depende del número de motores: los AV aciertan en el 15 % con 10 a 19 y en el 68 % con 40 o más. |
| ¿Por qué no ve ese malware? | Casi nunca es incoherencia: la carga no estaba a la vista (49 %) o el input llegó truncado (24 %). |
| ¿Qué lo arreglaría? | Reconocer `libaot` y descartar el veredicto cuando su explicación se lee benigna: precisión del 38 % al 66 % en la zona 0 AV. Validado en muestras nuevas (30 de 30 y 62 de 64). |
| ¿Cuánto fiarse del juez? | Especificidad del 100 % en 575 benignos conocidos. Sensibilidad del 70 %, que baja al 59 % en PE. |

## Cómo está hecho

1. **Poblaciones.** Dos consultas de VT Intelligence con el operador `codeinsight_verdict:` y una ventana de madurez común. Detalle en `docs/fase0.md`.
2. **Muestreo.** 1.500 ficheros del estudio principal y 1.280 del inverso, estratificados por tipo de fichero y ponderados por el tamaño de cada estrato. Semilla fija 20261207.
3. **Extracción estática.** Cada muestra se reduce a un extracto de texto: cadenas, cabeceras, imports, scripts, y en PE además capa, UPX y carving de cargas incrustadas. Ninguna muestra se ejecuta.
4. **Juez.** Un modelo de lenguaje lee el extracto sin ver el veredicto de Code Insight ni los antivirus, en cuatro pasadas con rúbricas fijas (`docs/judge_pass*.md`). En este estudio el juez fue Claude Opus ejecutado como subagentes de Claude Code, lote a lote.
5. **Medición del juez.** 1.094 ficheros de verdad conocida (estudio `gold`). Con su sensibilidad y especificidad se corrigen las tasas (Rogan-Gladen, con bootstrap estratificado).
6. **Arreglos.** Cada arreglo se traduce en una regla calculable sin conocer la respuesta y se valida después con 870 ficheros nuevos.

## Reproducirlo

Necesitas Python 3.11 o superior, [uv](https://docs.astral.sh/uv/) y una clave de API de VirusTotal con acceso a VT Intelligence y a descarga de muestras.

```bash
cp .env.example .env          # rellena VT_API_KEY
uv sync
uv run python -m ci_study.cli fase0
uv run python -m ci_study.cli --study fp sample --per-stratum 100
uv run python -m ci_study.cli --study fp download
uv run python -m ci_study.cli --study fp extract
uv run python -m ci_study.cli --study fp judge-prepare --pass 1
#   el juez escribe data/judge/fp/p1_opus/batch_NNNN.result.jsonl
uv run python -m ci_study.cli --study fp judge-merge --pass 1
uv run python -m ci_study.cli --study fp report
```

El mismo ciclo vale para `--study inverse`, `--study gold` y `--study val`. Después, `gold-metrics`, `synthesis` y `validate` recalculan las cifras de los informes. Todas las etapas son reanudables y guardan su estado en `data/study.duckdb`.

Para el extracto de PE con capa hacen falta las reglas y firmas de capa 10 en `tools/capa-rules-10.0.0` y `tools/capa-sigs` (del repositorio de [capa](https://github.com/mandiant/capa)).

Ojo: VirusTotal cambia con el tiempo. Una muestra nueva sacará otros ficheros y Code Insight puede haber cambiado de modelo, así que las cifras deberían parecerse, no coincidir.

## Qué hay aquí y qué no

| Carpeta | Contenido |
|---|---|
| `ci_study/` | Muestreo, recogida, descarga, extracción, juez, corrección, síntesis, validación e informe visual |
| `docs/` | Comprobaciones previas de la API y rúbricas de cada pasada del juez |
| `reports/` | Informes en Markdown, métricas en JSON y los datos por muestra en CSV |
| `informe/` | Los dos informes en PDF |

Los CSV son la parte para revisar caso a caso:

| Fichero | Contenido |
|---|---|
| `reports/muestras_estudio.csv` | Las 3.874 muestras de los tres conjuntos (principal, inverso y referencia): sha256, estrato, veredicto de Code Insight, detecciones AV, etiqueta del juez y categoría de fallo |
| `reports/fp_samples.csv` | Estudio principal (CI malicioso, 0 AV) con metadatos de VirusTotal, análisis de Code Insight y diagnóstico del juez |
| `reports/inverse_samples.csv` | Estudio inverso (CI benigno, 10+ AV), con los mismos campos |
| `reports/gold_samples.csv`, `reports/gold_errors.csv` | Conjunto de referencia y fallos del juez |
| `reports/fp_hard_negatives.jsonl` | Falsos positivos claros, listos para usar como negativos difíciles |
| `reports/elf_profile.csv` | Perfil de los ELF: arquitectura real frente a la que describe Code Insight |

No están los ficheros descargados, los extractos ni la base de datos (`data/`): son las propias muestras, muchas de ellas malware.

## Seguridad

Las muestras se guardan comprimidas y en solo lectura, y nunca se ejecutan. Los binarios en claro (para capa y UPX) solo existen de forma temporal en una carpeta aislada y se borran después. El juez solo lee extractos de texto y trata su contenido como datos, no como instrucciones.

## Licencia

Código bajo [MIT](LICENSE). Los informes se pueden citar y reutilizar mencionando la fuente.
