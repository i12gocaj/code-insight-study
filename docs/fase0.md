# Fase 0: resultados (2026-12-07)

## Operadores de búsqueda

| Consulta | total_hits (estimado) |
|---|---|
| `codeinsight_verdict:malicious` | 7.071.407 |
| `codeinsight_verdict:malicious p:0` | 1.406.432 |
| `crowdsourced_ai_verdict:malicious` | 7.980.548 (mezcla motores) |
| `codeinsight_verdict:suspicious` | 4.267.158 |
| `codeinsight_verdict:benign` | 57.880.305 |
| `codeinsight_verdict:benign p:10+` | 595.345 (población del estudio inverso) |

- El operador propio es `codeinsight_verdict:`. `code_insight_verdict:`, `palm_verdict:` y
  `gemini_verdict:` no existen. `codeinsight:` es búsqueda de texto libre (32M), no sirve.
- Veredictos posibles: `malicious`, `suspicious`, `benign`. El estudio usa solo `malicious`.
- `total_hits` es una estimación (`estimated_total_hits: true`) y varía entre llamadas.
- La búsqueda abarca 365 días (`days_back: 365`).
- `p:0` no es fiable al 100%: el índice va con retraso (1 de 40 resultados tenía 42
  detecciones). Hay que verificar `last_analysis_stats` al recoger cada objeto.

## Campo en la API v3

`attributes.crowdsourced_ai_results` es una lista de objetos con
`source`, `category`, `verdict`, `analysis`, `id` y a veces `blake3mt`.

- Code Insight: `source = "palm"`, `category = "code_insight"`.
- Hay otra fuente, `source = "vt_scan"`, `category = "skill_analyzer"`, que no es Code
  Insight. Se ignora.
- No hay versión de modelo ni fecha del análisis de IA en el objeto. La época de modelo se
  aproxima con la fecha de primera subida.

## Cuotas (grupo)

- Descargas Intelligence: 100.000/mes (usadas 65).
- Búsquedas Intelligence: 100.000/mes (usadas 507).
- Peticiones API: 600.000/hora.

No limitan el tamaño de la muestra. El límite real es el coste del juez.

## Población madura por tipo

Consulta base: `codeinsight_verdict:malicious p:0 fs:2025-12-08+ fs:2026-10-08-`
(primera vista hace entre 60 y 365 días). Total estimado: **1.262.361**.

| Tipo (`type:`) | N estimado | % |
|---|---|---|
| elf | 617.401 | 48,9 |
| pdf | 386.454 | 30,6 |
| python | 122.166 | 9,7 |
| macho | 39.903 | 3,2 |
| lnk | 26.808 | 2,1 |
| peexe | 15.598 | 1,2 |
| zip | 14.839 | 1,2 |
| batch | 10.426 | 0,8 |
| text | 9.719 | 0,8 |
| crx | 8.964 | 0,7 |
| powershell | 6.169 | 0,5 |
| shell | 5.688 | 0,5 |
| javascript | 1.675 | 0,1 |
| vba/vbs | 1.621 | 0,1 |
| svg | 1.311 | 0,1 |
| html | 1.243 | 0,1 |
| json | 1.012 | 0,1 |
| xls + xlsx | 1.548 | 0,1 |
| doc + docx | 231 | <0,1 |
| gzip, msi, apk, php, xml, tar, jar, pedll | < 200 cada uno | |

Alias equivalentes: `js` = `javascript`, `vba` = `vbs`, `apk` = `android`.

Primer hallazgo: ELF y PDF suman casi el 80% de la población.
