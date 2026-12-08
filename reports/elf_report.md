# ELF: qué tipo concreto provoca los falsos positivos

Muestra: los 100 ELF del estudio fp. Perfil estático (lief, en memoria, nada se ejecuta) y familia asignada por estructura, símbolos y nombres de fichero.

| Familia | n | Malicioso | FP | Zona gris |
|---|---|---|---|---|
| .NET MAUI/Xamarin compilado AOT (libaot-*.dll.so en APK) | 70 | 0 | 70 | 0 |
| ejecutable Linux | 11 | 9 | 2 | 0 |
| librería nativa Android (NDK, JNI) | 6 | 1 | 5 | 0 |
| librería compartida Linux | 4 | 0 | 4 | 0 |
| no es ELF o está corrupto | 3 | 0 | 3 | 0 |
| kernel de GPU (AMDGPU/CUDA) | 2 | 0 | 2 | 0 |
| binario Go | 1 | 0 | 0 | 1 |
| fichero objeto (.o) | 1 | 0 | 1 | 0 |
| empaquetado (UPX) | 1 | 1 | 0 | 0 |
| binario Rust | 1 | 0 | 1 | 0 |

## El patrón dominante: .NET MAUI/Xamarin compilado AOT

- 70 de 100 ELF de la muestra, y 70 de 88 FP de ELF. Ninguno es malicioso.
- Son los ensamblados .NET de una app Android compilados por adelantado: van en `lib/<abi>/libaot-<Ensamblado>.dll.so` dentro del APK. Tamaño mediano 7.5 KB; 67 de 70 sin tabla de símbolos; como mucho 2 exports (`mono_aot_file_info`) y sin imports.
- Qué lee mal Code Insight: desensambla como código las tablas de datos del AOT y ve "instrucciones basura" (in/out, daa, das, aam), "resolución dinámica de API" y "motor polimórfico"; la ausencia de imports y el tamaño pequeño los toma por "stager" o "shellcode loader". En el diagnóstico, 62 quedan como componente legítimo leído como malicioso y 8 como alucinación (afirma comportamientos que no están).

## Peso en la población (búsquedas de VirusTotal, recuentos estimados)

- ELF con nombre `libaot-`: 511,365 de 626,670 ELF de la población (82%; en la muestra, 70%).
- Eso es el 44% de toda la población "Code Insight malicious con 0 AV" (1,167,734).
- Sobre todos los `libaot-` con 0 AV que Code Insight ha analizado (2,795,868), los llama malicious el 18%, suspicious el 33% y benign el 49%. El veredicto depende de qué ensamblado le toque, no del fichero: es ruido del modelo sobre una familia homogénea.

- Con un FP global del 58.9%, esta sola familia explica entre el 64% (según la muestra) y el 74% (según el recuento de VT) de todos los FP.

## El resto de ELF

- Ejecutables Linux: 11, casi todos maliciosos de verdad (MIPS, M68K, ARM: perfil de bots IoT). Aquí Code Insight acierta.
- Librerías Android nativas, librerías Linux, kernels de GPU (AMDGPU), ficheros objeto y ficheros que no son ELF: FP pequeños y variados.

## Corrección propuesta para el modelo

1. Regla de contexto: un `.so` en `lib/<abi>/` con nombre `libaot-*.dll.so` o con el símbolo `mono_aot_file_info` es un ensamblado .NET AOT; no clasificar su contenido como código máquina malicioso.
2. No desensamblar secciones de datos como código; si el desensamblado tiene instrucciones privilegiadas o BCD (in/out, daa, das, aam) en un binario de usuario, tratarlo como datos mal interpretados, no como anti-análisis.
3. Pasar al modelo el contexto del contenedor (APK padre, ruta dentro del paquete): "sin imports" y "pequeño" son normales en componentes AOT.
4. Conjunto de evaluación: estos ficheros son un caso de regresión barato y masivo (cientos de miles), ideal para fine-tuning y para medir el arreglo.
