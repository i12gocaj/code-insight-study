# Validación de las reglas con muestras nuevas

Las reglas de `synthesis.md` se diseñaron mirando las mismas muestras con las que se midió su precisión, así que esa precisión es optimista. Aquí se aplican sin cambios a muestras nuevas de las mismas poblaciones (ninguna estaba en ningún estudio anterior) y se juzgan con el mismo juez ciego las que tocan alguna regla.

Muestras nuevas: 600 de la zona "CI malicioso, 0 AV" (todos los estratos), 120 de la zona "CI benigno, 10+ AV" (PDF y ELF) y 150 PDF que Code Insight llama benignos sin ninguna detección AV.

| Regla | Zona | Probadas | Tocan la regla | Precisión nueva | IC 95% | Precisión en la muestra original |
|---|---|---|---|---|---|---|
| Regla `libaot` | 0 AV | 600 | 30 | 100.0% | 88.6% a 100.0% | 100.0% (n=73) |
| Coherencia (explicación benigna) | 0 AV | 600 | 64 | 96.9% | 89.3% a 99.1% | 92.9% (n=155) |
| Coherencia amplia (benigna o ambigua) | 0 AV | 600 | 155 | 83.2% | 76.6% a 88.3% | 87.6% (n=356) |
| PDF casi sin texto y con enlace | 10+ AV | 60 | 34 | 97.1% | 85.1% a 99.5% | 96.6% (n=59) |
| ELF: arquitectura distinta | 10+ AV | 60 | 13 | 100.0% | 77.2% a 100.0% | 100.0% (n=32) |

"Precisión" es la parte de los casos que toca la regla que de verdad eran un error de Code Insight según el juez: benignos en la zona "0 AV" (falsos positivos que la regla quitaría) y maliciosos en la zona "10+ AV" (falsos negativos que recuperaría).

## Coste de la regla de PDF fuera de la zona estudiada

Entre 150 PDF nuevos que Code Insight llama benignos y ningún AV detecta, la regla salta en 0. No hay falsas alarmas medibles: con 0 de 150, la tasa real de disparo en esa población está por debajo de 2.5% (IC 95%).

## Peso de `libaot` en la muestra nueva

30 de los 40 ELF nuevos de la zona "0 AV" son librerías `libaot`.

## Lectura ciega de las explicaciones nuevas

Reparto: maliciosa 445, ambigua 91, benigna 64.
