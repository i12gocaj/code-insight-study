# Code Insight frente a los antivirus: síntesis y efecto de los arreglos

Junta los dos estudios: Code Insight dice malicioso y ningún AV detecta (estudio principal) y Code Insight dice benigno y 10 o más AV detectan (estudio inverso).

## Cuando Code Insight y los AV discrepan, ¿quién acierta?

Las dos zonas de desacuerdo estudiadas suman 1,550,814 ficheros (1,365,312 y 185,502). Según el juez:

| Zona | Ficheros | Acierta Code Insight | Aciertan los AV | Zona gris |
|---|---|---|---|---|
| CI malicioso, 0 AV | 1,365,312 | 38.4% | 57.5% | 4.1% |
| CI benigno, 10+ AV | 185,502 | 46.2% | 32.8% | 21.0% |
| **Total ponderado** | 1,550,814 | **39.3%** | **54.5%** | 6.1% |

Con la corrección por el acierto del juez, la zona "0 AV" pasa a 41.9% de acierto de Code Insight y la zona "10+ AV" a 60.4% de acierto de los AV (51.8% si al juez se le mide solo contra malware clasificado por VT, sin PUA ni herramientas). Esta última es una cota alta, dominada por la incertidumbre del juez en PE; ver el informe inverso.

Lectura: en el desacuerdo no hay un ganador claro, y el resultado depende sobre todo de la zona. Cuando ningún AV detecta, Code Insight acierta en 38.4% de los casos (41.9% corregido): menos de la mitad. Cuando detectan 10 o más, los AV aciertan en una parte del desacuerdo que crece con el número de motores:

| Motores AV | n | Aciertan los AV (FN de CI) | Acierta CI (benigno) |
|---|---|---|---|
| 10-19 | 627 | 15.3% | 60.4% |
| 20-39 | 546 | 40.3% | 34.2% |
| 40+ | 107 | 68.2% | 25.2% |

Cautelas: los umbrales no son simétricos (0 frente a 10 o más motores), así que la cifra total no es un "Code Insight contra AV" neutral. Quedan fuera las zonas intermedias (1 a 9 motores), que no se han muestreado. El juez es otro LLM: donde es ciego (PE) puede favorecer a Code Insight.

## Efecto simulado de cada arreglo

Cada arreglo se traduce en una regla que se puede calcular sin saber la respuesta (nombre del fichero, cabecera, texto del PDF, lectura de la propia explicación de Code Insight) y se aplica a las muestras ya juzgadas. "Precisión de la regla" es la parte de los casos que toca que de verdad eran un error de Code Insight. Las cifras de población se extrapolan con el peso de cada estrato. Son efectos de primer orden: suponen que el arreglo hace exactamente lo que dice la regla.

### Menos falsos positivos (Code Insight malicioso, 0 AV)

| Arreglo | Muestras | Precisión de la regla | FP eliminados (población) | % de todos los FP | Aciertos perdidos | Precisión de CI después |
|---|---|---|---|---|---|---|
| Regla `libaot` (.NET AOT de Android) | 73 | 100.0% | 471,846 | 60.1% | 0 | 58.7% |
| Coherencia: la explicación de CI se lee benigna | 155 | 92.9% | 95,728 | 12.2% | 105 | 41.4% |
| Coherencia amplia: no se lee maliciosa (benigna o ambigua) | 356 | 87.6% | 129,762 | 16.5% | 896 | 42.6% |
| `libaot` + coherencia | 228 | 95.2% | 567,574 | 72.3% | 105 | 65.9% |
| `libaot` + coherencia amplia | 429 | 89.7% | 601,609 | 76.6% | 896 | 69.2% |

Precisión de Code Insight en esta zona antes de cualquier arreglo: 38.4% (observada; corregida, ver informe principal).

- `libaot`: en el conjunto de referencia hay 0 ELF maliciosos con ese nombre de 30. La regla no tiene coste conocido en aciertos.
- Coherencia: un modelo lee solo la explicación de Code Insight, sin ver el veredicto, y dice qué conclusión se sigue del texto. Si la explicación se lee benigna y el veredicto es malicioso, el veredicto se descarta. Reparto de esa lectura según el juez:

| Lectura de la explicación | Malicioso | Benigno | Gris |
|---|---|---|---|
| benign | 1 | 144 | 10 |
| malicious | 500 | 444 | 200 |
| mixed | 8 | 168 | 25 |

### Menos falsos negativos (Code Insight benigno, 10+ AV)

| Arreglo | Muestras | Precisión de la regla | FN recuperados (población) | % de todos los FN | Benignos marcados | FN de CI después |
|---|---|---|---|---|---|---|
| Coherencia: la explicación de CI se lee maliciosa | 49 | 77.6% | 574 | 0.9% | 0 | 32.5% |
| PDF casi sin texto y con enlace | 59 | 96.6% | 2,263 | 3.7% | 40 | 31.6% |
| ELF: arquitectura distinta de la real | 32 | 100.0% | 1,542 | 2.5% | 0 | 31.9% |
| Las tres juntas | 140 | 90.7% | 4,380 | 7.2% | 40 | 30.4% |

FN de Code Insight en esta zona antes de cualquier arreglo: 32.8% (observado).

- PDF: menos de 300 caracteres de texto y al menos un enlace. En PDF legítimos del conjunto de referencia salta en 0 de 30; en PDF maliciosos conocidos, en 18 de 30.
- ELF: Code Insight nombra una arquitectura que no es la de la cabecera: ARC descrito como RISCV (9), M68K descrito como PPC (2), M68K descrito como RISCV (2), SH descrito como RISCV (16), SPARC descrito como MIPS (3). La regla supone que con la arquitectura correcta Code Insight vería el código; es una cota alta del efecto.
- Coherencia: reparto de la lectura de la explicación según el juez:

| Lectura de la explicación | Malicioso | Benigno | Gris |
|---|---|---|---|
| benign | 331 | 544 | 239 |
| malicious | 38 | 0 | 11 |
| mixed | 20 | 49 | 48 |

## Validación con muestras nuevas

Las precisiones de arriba se midieron con las mismas muestras que sirvieron para diseñar las reglas. Repetidas sin cambios en muestras nuevas (detalle en `validation.md`):

| Regla | Precisión original | Precisión en muestras nuevas | IC 95% |
|---|---|---|---|
| `libaot` | 100.0% (n=73) | 100.0% (n=30) | 88.6% a 100.0% |
| Coherencia | 92.9% (n=155) | 96.9% (n=64) | 89.3% a 99.1% |
| Coherencia amplia | 87.6% (n=356) | 83.2% (n=155) | 76.6% a 88.3% |
| PDF casi sin texto y con enlace | 96.6% (n=59) | 97.1% (n=34) | 85.1% a 99.5% |
| ELF: arquitectura distinta | 100.0% (n=32) | 100.0% (n=13) | 77.2% a 100.0% |

Coste de la regla de PDF fuera de la zona estudiada. Entre 150 PDF nuevos que Code Insight llama benignos y ningún AV detecta, la regla salta en 0. No hay falsas alarmas medibles: con 0 de 150, la tasa real de disparo en esa población está por debajo de 2.5% (IC 95%).

## Conclusión para el modelo

- La regla de `libaot` es la de más impacto y menos riesgo: elimina 60.1% de los FP de la zona "0 AV" sin aciertos perdidos en la muestra, y la precisión de Code Insight en esa zona pasa de 38.4% a 58.7%.
- La comprobación de coherencia entre explicación y veredicto es casi gratis y muy precisa en la zona "0 AV" (92.9% de los casos que toca son FP; 87.6% en la versión amplia, que elimina 16.5% de los FP). Con `libaot`, la precisión de Code Insight llega a 65.9% (69.2% con la versión amplia).
- En la zona "10+ AV" la coherencia apenas ayuda: cuando Code Insight no ve el malware, su explicación casi nunca lo describe (331 de los 389 FN se leen benignos y solo 38 malicioso). Allí el error es de percepción (no vio la carga), no de incoherencia, y se arregla con mejor input, no con una comprobación posterior.
- Las reglas de PDF y ELF aciertan casi siempre que saltan (96.6% y 100.0%), pero entre las tres solo recuperan 7.2% de los FN de la población, porque el grueso del FN está en PE, donde no hay una regla simple.

Detalle numérico en `synthesis.json`.