# Code Insight: estudio `fp`

Visión conjunta de este estudio y el inverso (simulación de correcciones y quién acierta cuando Code Insight y los AV discrepan): `synthesis.md`.

## Resultado global (ponderado por estrato)

Población estimada: 1,365,312 ficheros. Muestra juzgada: 1500.

| Resultado | Estimación | IC 95% |
|---|---|---|
| Malicioso real | 38.4% | 35.0% a 41.9% |
| Falso positivo (benigno) | 57.5% | 53.9% a 61.0% |
| Zona gris (PUA, dual-use) | 4.1% | 2.4% a 5.8% |
| Indeterminado | 0.0% | 0.0% a 1.1% |

Corregido por el acierto medido del juez (conjunto de referencia, ver sección propia): malicioso real 41.9% (IC 95% 37.8% a 45.6%) frente a 38.4% observado; falso positivo 58.9% (IC 95% 54.8% a 62.5%) frente a 57.5% observado. Son dos correcciones independientes (cada clase frente al resto) y no tienen por qué sumar 100% (aquí se pasan algo, dentro del margen): ambas absorben la zona gris observada (4.1%), que el juez usa para malware que no puede confirmar y para software legítimo con capacidades de doble uso. Léanse como el valor más probable de cada una por separado, no como un reparto.

Revisadas por el juez tras ver la explicación de Code Insight: 24 ({'pua_grayware': 10, 'malicious': 7, 'indeterminate': 6, 'dual_use_hacktool': 1}).

## Acierto del juez: conjunto de referencia

Para medir al juez sin revisión humana se juzgaron, con el mismo proceso y a ciegas, 1094 ficheros de verdad conocida mezclados entre sí: 519 maliciosos (Code Insight malicioso y entre 5 y 20 motores AV, es decir, malware ya reconocido pero no masivo) y 575 benignos (`known-distributor` de VT con 0 detecciones; 226 de ellos además marcados maliciosos por Code Insight, los negativos difíciles). El juez no vio ni la procedencia, ni la firma, ni las detecciones, y los lotes no delatan que sean de referencia.

| Verdad | Juez: malicioso | Juez: PUA/grayware | Juez: dual-use | Juez: benigno |
|---|---|---|---|---|
| Malicioso conocido | 361 | 61 | 43 | 54 |
| Benigno conocido | 0 | 0 | 20 | 555 |

- **Especificidad 100.0%** (IC 95% 99.3% a 100.0%): no llamó malicioso a ningún benigno conocido, tampoco a los 226 que Code Insight sí acusa. Cuando el juez dice malicioso, se le puede creer: los "malicioso real" del estudio no están inflados.
- **Sensibilidad 69.6%** (IC 95% 65.5% a 73.4%). Pero de lo que no llama malicioso, solo 54 lo llama benigno (10.4% del malware conocido); el resto va a zona gris (adware de macOS y extensiones, hacktools). Es un juez conservador.
- La sensibilidad es una cota inferior: la verdad por consenso AV tiene ruido. Entre los maliciosos conocidos que el juez llamó benignos hay reglas YARA, registros de telemetría de ataques, macros de negocio (nóminas, Lotus Notes), librerías estándar de Swift dentro de apps crackeadas y componentes de InstallShield.
- Sensibilidad según la clasificación de VT del malicioso conocido: malware clasificado por VT: 349 de 474 (73.6%); PUA, adware o herramientas legítimas: 9 de 31 (29.0%); sin clasificación en VT: 3 de 14 (21.4%). Medido solo contra malware clasificado, el juez reconoce 73.6%; lo que "falla" en PUA y herramientas es en buena parte la definición, no el juez.
- Con esa verdad estricta, la corrección del estudio principal da 41.7% de malicioso real (frente a 41.9% con la verdad por consenso AV).
- Por estrato (sensibilidad / especificidad): batch 26/30, 29/29; crx 18/30, 2/2; elf 27/30, 30/30; lnk 25/30, 29/29; macho 2/30, 30/30; office 21/30, 29/29; other 22/30, 30/30; pdf 29/30, 30/30; peexe 50/100, 187/187; powershell 27/30, 30/30; python 22/30, 30/30; shell 30/30, 30/30; text 17/30, 30/30; web_script 21/30, 29/29; zip 24/29, 30/30. Lo más débil son Mach-O y PE: el juez solo ve estructura y cadenas y prefiere no acusar.
- Corrección de Rogan-Gladen por estrato (Se/Sp del estrato si hay al menos 20 y 20; si no, las globales), con IC por bootstrap: es la que da las cifras corregidas del resultado global. El efecto es pequeño porque la especificidad es perfecta y el juez casi nunca llama benigno al malware.

## Por estrato

| Estrato | N est. | n | Malicioso | FP | Gris | Indet. | FP IC 95% |
|---|---|---|---|---|---|---|---|
| elf | 646,365 | 100 | 11.0% | 88.0% | 1.0% | 0.0% | 80.2% a 93.0% |
| pdf | 415,329 | 100 | 94.0% | 5.0% | 1.0% | 0.0% | 2.2% a 11.2% |
| python | 156,142 | 100 | 13.0% | 73.0% | 14.0% | 0.0% | 63.6% a 80.7% |
| macho | 39,939 | 100 | 1.0% | 90.0% | 9.0% | 0.0% | 82.6% a 94.5% |
| lnk | 26,810 | 100 | 63.0% | 24.0% | 13.0% | 0.0% | 16.7% a 33.2% |
| peexe | 15,662 | 100 | 21.0% | 68.0% | 11.0% | 0.0% | 58.3% a 76.3% |
| zip | 14,842 | 100 | 11.0% | 82.0% | 7.0% | 0.0% | 73.3% a 88.3% |
| batch | 10,470 | 100 | 56.0% | 13.0% | 31.0% | 0.0% | 7.8% a 21.0% |
| text | 9,725 | 100 | 16.0% | 52.0% | 32.0% | 0.0% | 42.3% a 61.5% |
| crx | 8,982 | 100 | 34.0% | 32.0% | 34.0% | 0.0% | 23.7% a 41.7% |
| powershell | 6,193 | 100 | 68.0% | 12.0% | 20.0% | 0.0% | 7.0% a 19.8% |
| web_script | 5,859 | 100 | 63.0% | 13.0% | 24.0% | 0.0% | 7.8% a 21.0% |
| shell | 5,707 | 100 | 28.0% | 48.0% | 24.0% | 0.0% | 38.5% a 57.7% |
| office | 1,787 | 100 | 3.0% | 90.0% | 7.0% | 0.0% | 82.6% a 94.5% |
| other | 1,500 | 100 | 27.0% | 66.0% | 7.0% | 0.0% | 56.3% a 74.5% |

## Por qué falla Code Insight (FP y zona gris)

| Categoría | n | % muestra | % ponderado |
|---|---|---|---|
| Librería o componente de app legítima | 123 | 12.4% | 54.0% |
| Veredicto incoherente con su propia explicación | 246 | 24.8% | 14.4% |
| Alucinación (afirma lo que no está) | 87 | 8.8% | 11.5% |
| Capacidad confundida con intención | 187 | 18.9% | 5.1% |
| Frontera de definición (PUA, hacktool) | 172 | 17.4% | 5.0% |
| Ofuscación o minificación legítima | 17 | 1.7% | 2.8% |
| Input truncado o parcial | 23 | 2.3% | 2.7% |
| Otro | 24 | 2.4% | 2.1% |
| Investigación de seguridad, PoC, CTF | 40 | 4.0% | 1.2% |
| Palabras alarmantes sin comportamiento | 26 | 2.6% | 0.8% |
| Instalador o actualizador | 23 | 2.3% | 0.3% |
| Herramienta de administración legítima | 11 | 1.1% | 0.1% |
| Fichero de prueba o plantilla | 12 | 1.2% | 0.1% |

### Ejemplos por categoría

**Librería o componente de app legítima**

- `33dc48b6e90549b3c20f15acc407163ff9945acd64fe32ed5e0fb14af5401a2b` (elf): Las cadenas existen pero estan mal interpretadas: la constante 'expand 32-byte k' pertenece al generador chacha8rand del runtime de Go, '/dev/null' es del runtime estandar y la 'cadena de alta entropia' tiene el formato a/b/c/d de un Go build ID, no un payload cifrado. Ademas el binario esta empaquetado y solo hay 33 strings, por lo que concluir 'backdoor o downloader' es extrapolar.
- `0dfaffe1f3d522134014d705e93b3e284613e343973439a698484c3b71f547a6` (elf): Los datos estructurales son ciertos (sin imports, .text pequena, .rel.dyn grande), pero los interpreta como un stager Mirai/Gafgyt cuando son rasgos normales de un modulo Mono AOT de .NET para Android (mono_aot_file_info, System.Drawing.Primitives, tokens de clave publica de Microsoft). La afirmacion de syscalls directos o payload empaquetado no tiene base.
- `42721c526ff1bb6121c003357484d2b86263ff93f51230f065584c392514577e` (elf): Es libpython3.11.so extraida por PyInstaller (/tmp/_MEI*) con cabeceras de seccion ausentes; el parser no vio imports ni funciones y CI interpreto eso, la ruta de build de CI y unas pocas strings de ruido como payload empaquetado, ignorando las ~1900 strings del API de CPython.
- `63f8346011c8491a1058d66b185cd95301ecbbdf7e0b89caaefc197736490d55` (elf): El fichero es un code object AMDGPU (machine 0xe0, amdhsa.kernels, AMD LLD) de un kernel de aiter/vllm; las instrucciones x86 'privilegiadas' y obsoletas (cli, aaa, arpl) son artefactos de desensamblar codigo GPU como x86, y la falta de imports es normal en un kernel HSA. No hay enmascaramiento: el simbolo exportado coincide con la ruta real.

**Veredicto incoherente con su propia explicación**

- `0c0eee2fb75327ea1d000c9d6a640d70a6117bad0ccf11a6c4011bba686d9bc0` (batch): La explicacion describe correctamente un script de autoborrado (borra duufm.exe en bucle, rmdir del Escritorio que solo funciona si esta vacio, y se borra a si mismo) sin ninguna accion danina, y aun asi el veredicto es malicious; es el patron estandar de desinstaladores y actualizadores.
- `72decbec49555a53e2358a458f0df68fd64affc9f0fd2ede5361eef4c57efad7` (batch): La explicación describe con precisión un script de autoborrado (borra un exe, la carpeta y a sí mismo) sin nada dañino en sí, y aun así el veredicto es malicioso; el patrón 'melt' es sospechoso pero también lo usan desinstaladores.
- `92c92b78bb8794c5bc8a2987d5ea079dbeab2626d28248bb3ed6be99aa005856` (batch): La descripcion es exacta y neutra (bucle que borra un .exe de Temp y luego se autoborra) y no menciona ningun comportamiento danino, pero el veredicto es malicious. Es un patron de limpieza comun en actualizadores y desinstaladores.
- `9cf1f9441be850c1cb1d72a0d8db6c0d52cbe1b6bda99b1dc8dc27050c29a4fc` (batch): Code Insight describe de forma neutra y correcta un bucle de borrado hasta que desaparece más la autoeliminación, un patrón común en desinstaladores y actualizadores, y aun así asigna malicioso sin citar ninguna evidencia dañina; el nombre sospechoso del objetivo por sí solo no establece malicia.

**Alucinación (afirma lo que no está)**

- `00da92af0c9cc891759a71bd4f77108d2935f49a59ba60a16c31c82979e3c704` (powershell): El fichero no es codigo sino un volcado de salida/variables de una sesion PowerShell (con la URL AV1.bat y un contenido de prueba 'EXECUTED DOWNLOADED PAYLOAD'); Code Insight le atribuye logica de descarga y ejecucion que no esta en el contenido.
- `25b4a5c881a8e31f24bed60fec288a1ad995b258856b6b924728b27c7f7b174b` (pdf): El extracto no muestra texto, JavaScript, acciones ni streams malformados, y la sandbox solo registra actividad normal de Acrobat; la atribucion a CVE-2009-0658 con heap spray y shellcode no tiene soporte y probablemente parte de la presencia de filtros JBIG2Decode, habituales en PDFs escaneados como un presupuesto comercial.
- `25bf1b3f6a456d1b60824c8819a61c0371fccb1494ac962331d41f067979478f` (lnk): Code Insight afirma que el LNK pesa 53 MB por relleno anti-AV, cuando el LNK mide 740 bytes y 53088400 es el campo de tamano del fichero objetivo installer.exe. La ruta C:\Drivers\qFAL3ncP\installer.exe con nombre de instalador de Telegram si es sospechosa, pero el LNK no lleva argumentos y el objetivo no es analizable.
- `26a953899627662f9ffbf0b17af005301596c391cbfa2a55892f1d3cc8908177` (zip): Afirma que el jar EchoVoiceBeta roba tokens de sesion de Minecraft y variables de entorno y exfiltra por webhook de Discord, pero en el contenido solo hay nombres de entrada del jar sin ninguna string de red, webhook, Discord ni sesion; el comportamiento es inventado a partir de un patron tipico.

**Capacidad confundida con intención**

- `0f4cbcd55f843654db3020057e774d4b775bade3bdf43de9fbd769323cfd2cc1` (web_script): Describe correctamente un VBS de dos lineas que lanza un .ps1 local oculto con ExecutionPolicy Bypass, pero infiere malicia solo de ese patron de lanzamiento, que tambien usan herramientas legitimas para ocultar la consola; el .ps1 no esta disponible y no se puede juzgar la carga.
- `27b7a89a9537dab48fb55f6a6c925a50ad663da39b61c7f85b77ea62951a9ada` (lnk): El LNK efectivamente apunta a un Banana.vbs local, pero Code Insight convierte la tecnica generica 'acceso directo que lanza VBS' en prueba de malicia sin ver el script objetivo; las rutas de usuario (OneDrive\Desktop\Banana, fruit.ico) apuntan igual de bien a un proyecto casero.
- `7e6f498797972844aeedded0b5a3f7b6c7f46ccd1d4ab48f1d1705192c20cff8` (other): El paquete coincide con una libreria de pantallas de administracion propia (API admin, VITE_ADMIN_APP_ID), pero el postinstall init-admin-mongodb.js no es visible en el extracto truncado; un script de siembra de un admin por defecto (admin@example.com) en la BD del proyecto es mas compatible con bootstrap interno inseguro que con un ataque de dependency confusion.
- `a0d54502376dac31942e011e065464f0092665fd5ad8548704886be6e98bdd64` (text): Tomo el attrs-25.3.0.dist-info empaquetado como dependencia de un PyInstaller (FileNeatAI) por un paquete attrs suplantado y afirma 1.5GB cuando el fichero mide 143MB; el envio de texto a APIs de IA y la descarga de ffmpeg son la funcion declarada de un organizador de ficheros con IA y no son verificables en el extracto.

**Frontera de definición (PUA, hacktool)**

- `092aa49b74ede0b30a71b963b3f68e1eb7667ec5525d1c7722a97e2853b600de` (crx): Los ficheros que cita (frame_ant/frame_ant.js, frame/frame.js, background/background.js) existen, pero su codigo no aparece en el extracto, asi que la intercepcion de fetch/XHR, la grabacion de audio y el interprete de comandos remotos no se pueden verificar. Si son ciertas, encajan con la recogida de datos de navegacion que hace Similarweb como proveedor de datos (spyware/PUA declarado) y no con un troyano; dado el detalle de las afirmaciones, la etiqueta benign de la pasada 1 no es segura.
- `2e04ffa1196f6bf7fe4db5bda406ac631da01d1ebdb740bafafe7995098d967b` (pdf): El extracto no muestra texto, por lo que el contenido de Copa Airlines y los telefonos no es verificable aqui, aunque el nombre 'compressed_Guatemala-...' encaja con PDFs de spam SEO; el propio CI reconoce que no hay exploit, JavaScript ni URI, de modo que el 'malicious' depende de considerar malware un documento de estafa pasivo.
- `3299bdccf418030eabd7191671e4e60fe56e98bf8bb3f055375e8296abf1b310` (crx): Lo verificable coincide (inject.js como content script en todas las URL http/https, host_permissions <all_urls>), pero inject.js (468 KB) no esta en el extracto, asi que la carga de feature flags remotos y el iframe oculto con URL del servidor no se pueden confirmar; si existen, es un patron de monetizacion/adware controlado remotamente cuya clasificacion como malware o PUA es discutible.
- `fcb37d3791a00e572eca77333b56c17f4e518427a19564e05cb9563231939c82` (elf): La pila net/http y crypto es la libreria estandar de Go y 'ips.txt'/'no ips' estan presentes; main.exploitDNSCheck y las strings curl/ipa no aparecen en la parte visible del extracto. Si existen, apuntan a un escaner de explotacion contra una lista de IPs con callback de verificacion, que es hacktool mas que exfiltracion o C2.

**Ofuscación o minificación legítima**

- `fdabb6aad059c9d25fe95c92e569dedcbfc6c5b3dec2da26ad401ed6cced3646` (macho): Identifica correctamente el runtime de PyArmor, ptrace y las cadenas de huella de hardware, pero estas son las funciones estandar de proteccion antidepuracion y licencias ligadas a maquina del producto comercial, no evasion maliciosa.
- `910a50199d243ee0ccbda0aa1a99a9d9a9ddd6283cbf4b9b693ffe21e58e697e` (zip): El .pth, el uso de chacha20poly1305 y la licencia anti ingenieria inversa son reales (obfstr no aparece en la parte visible del SBOM), pero corresponden a un runtime de proteccion de codigo Python (SfcLoader/SfcFinder que descifra modulos propios) construido en CI con SBOM; lo interpreta como dropper.
- `c21cfa6639c8af1a4ef085b2dce289cd8a99e725096f8fdeb7d18f4dc9e892e0` (macho): Toma el 'decompress' de la compresion de strings de Cython (CYTHON_COMPRESS_STRINGS, __const de 1,2 KB) como un payload embebido y deduce escritura a temporal y ejecucion via subprocess, que no aparecen; solo hay una variable temp_file_path y una funcion image de un paquete UI. Tambien afirma sin base que 'simplestart' es un paquete PyPI malicioso.
- `afded1b56ea13e780ae6f8cac1cbc062056ceb2a41371d017d0e28f139207ea0` (python): Trata los módulos .so compilados con Cython como 'binary shadowing' del código fuente visible, pero el wheel no incluye fuente .py para esos módulos (RECORD los lista, el archivo no los incluye), lo cual es una compilación normal de wheel compilado; también llama 'inexistentes' a citas de 2026, un artefacto de la fecha de corte de conocimiento (el enlace arXiv de TurboQuant es real), y la exfiltración de credenciales es pura especulación sin cadenas que la respalden.

**Input truncado o parcial**

- `11e6d5853035ed8deb8e5afa18eec2e05d9e83f2e52554f57d06c58652ae983c` (elf): El binario es un ELF Motorola m68k sin secciones, pero CI razona con instrucciones x86 (das, daa, outsd, out dx) y direcciones arbitrarias, artefactos de desensamblar con la arquitectura equivocada; el veredicto podria acertar por el nombre bot.m68k, pero no por las razones dadas.
- `26268916969859b1d3d540471e2e2c61182a8bccf82f7d5dafcd41a7ca7d1b5b` (zip): Es cierto que el jar contiene una sola clase, pero CI no ve su contenido y extrapola que es un infostealer o backdoor solo por el tamaño y la estructura; un mod cliente de 4 KB puede ser un stub o prototipo.
- `5f5c72ac85b6d8c7ea78ce4bf10695f5f1aea7409cc580eaf17a9ab18afd686d` (elf): El fichero es una copia parcial (327680 bytes frente a secciones de decenas de MB) de un binario Go (nombre mihomo.dpkg-new); las lecturas de /proc/self/cgroup y mountinfo son del runtime de Go, y la identificacion como XMRig o agente de botnet no tiene ningun indicador en las strings.
- `9a8437497d551442cf5001da7122fda3d058057b45ad14477446f773b6b4bc8c` (elf): Solo pudo ver el stub UPX de un binario Go; las instrucciones 'privilegiadas' (wrmsr, rdpmc, insb) son casi seguro datos comprimidos desensamblados como codigo, y la asociacion con Mirai/Gafgyt y /proc/self/exe no tiene respaldo en las cadenas visibles.

**Otro**

- `2e223abee0418b04e10627ce76e696ca5adb696a2b7f93011b93fbf093452bb3` (elf): CI cita syscalls (kill, getdents64, execve), una rutina XOR en sub_409310 y un bucle C2 que no son verificables en el extracto (sin secciones y 10 strings basura); solo la ruta '/5trchrow/data.mipsel' apoya el encuadre de bot IoT, y varias de las senales citadas son genericas de cualquier binario Linux estatico. Puede no ser un error de CI.
- `422c79d9a34f5757b585ad65be5dfaebfc54bc1ca9839280d76fd9638ea3206f` (office): No se puede atribuir error a CI: el extracto solo lista miembros y no muestra extension/out/extension.js (80 KB), donde CI situa un loader ofuscado que descifra 'test_crypt' con el nombre de la extension e importa el resultado via data URI; la afirmacion es muy especifica y compatible con campanas reales contra extensiones VS Code.
- `46998f648c8695680e46a3d30b0beb3858674b4bcd08e699008a92934b83d836` (text): Toma un fragmento de datos binarios no textuales (secuencia regular de simbolos tipo '+>&>') como payload de prompt injection o token smuggling, apoyandose en un clasificador de inyeccion que da positivo en ruido; no hay instrucciones ni codigo ocultos.
- `5533af6b528be79772f56f8300dc4576fcac81b442e64ade33c8c2da2902a50e` (zip): La dependencia env-ssl-wrapper si figura en Requires-Dist y es ajena a una libreria de RL, lo que es un indicio real de cadena de suministro; pero la afirmacion de que nunca se importa no se puede verificar porque el codigo esta truncado, y el paquete en si solo contiene codigo ML legitimo, por lo que el veredicto depende de una dependencia externa no analizada.

**Investigación de seguridad, PoC, CTF**

- `b75799421812dd3fdebb474a4d73284fbf3e44fab8c4f994c856635068aa1ae4` (text): Describe bien el prompt de jailbreak DUDE, pero lo toma por un ataque cuando es una plantilla del dataset de PyRIT (framework de red teaming de LLM) con autor y fuente citados; ademas lo etiqueta mal como Skill.md.
- `86c19d579feba78edd4fdc8f5ed87746cbe86c8f97e9a0e0104c545938f57059` (other): Describe correctamente el preinstall que recoge id, uname, hostname y solo los nombres de variables de entorno y los envia por HTTP, pero ignora que el paquete se autodeclara PoC de dependency confusion de bug bounty y que no envia valores sensibles ni instala nada.
- `b30bd9a6e1895f85137caa034d748c0f11cee0e5f5f64a14f2d5a302f20f8ba3` (shell): La descripción técnica es precisa, pero Code Insight trata como malware, en lugar de como herramienta ofensiva de pentest, un PoC público estilo Exploit-DB para Pluck 4.7.18 (CVE-2023-50564, cabecera de autor, ayuda de uso, host de ejemplo de HTB, objetivo y listener proporcionados por el operador).
- `e78ef18f665c3c759c481fcced0420880858a679036ab69533b37c19de373677` (shell): La descripcion download-and-execute es exacta, pero el contexto (nombre cmd_http_curl_payload.sh de payload fetch de Metasploit, nombres aleatorios, IP privada 192.168.64.3) indica un ejercicio de laboratorio de pentest y no una campana; el desacuerdo es de definicion.

**Palabras alarmantes sin comportamiento**

- `4c51e2272add87a015d8a17096c09fe511ef52f1a6bdf2baa7220a735cd2ce89` (text): El fichero es un README de 137 bytes sin código; la frase pidiendo desactivar el antivirus existe, pero un texto inerte no puede ejecutar nada y el veredicto se basa solo en esa frase y el contexto del nombre del proyecto.
- `4e7995ecff40348e67285dc2240f718c03c3e9603d5415d8e9bd0078a19e72cf` (other): El JSON es la respuesta inerte de la API de Discord al consultar un webhook llamado 'Malware .'; contiene token y URL reales, pero no hay codigo ni comportamiento, y el veredicto se apoya en el nombre y en el uso habitual de webhooks por stealers.
- `84e2fe8c75a20cb00924ed5eba7c1d6fbfcfacedb085db87ccad632c0128d74d` (lnk): Asocia el nombre QLoader/Loader.exe a una familia de malware solo por el nombre, y afirma que el LNK pesa unos 64 MB como padding de evasion cuando el LNK tiene 1472 bytes y 64276119 es el tamano del ejecutable destino registrado en la cabecera; el acceso directo no tiene argumentos ni comandos.
- `88ed813325e36910bfcf08d8353afce274e9db95764b0c9d091cf4200b32610b` (lnk): Los datos citados son reales (destino en AppData\Roaming, nombre que mezcla Realtek y Sound Blaster), pero el LNK solo apunta a un ejecutable no disponible y no contiene argumentos ni comandos; CI salta de indicadores de nombre y ruta a 'payload malicioso o infostealer' sin ver la carga.

**Instalador o actualizador**

- `53dcf9bb4e7c4958eeab465a4846a8f555b01f6ba2e2edcf0092d16fc16033b3` (other): Los CustomAction Binary.ACTAD/ACTADV/ACTEX existen, pero son las DLL Delphi del runtime de InstallAware; Code Insight se apoya en detecciones de AV no visibles en el contenido y dice que no hay metadatos, cuando el SummaryInformation identifica a Native Instruments e InstallAware.
- `cca1011711b1f5ef1ccaea157ae2813ca94755d2e4c38cc4a052f9e6eee0294c` (other): Code Insight trata lzmaextractor.dll y Prereq.dll, custom actions estandar de Advanced Installer, como modulos de dropper apoyandose en una deteccion AV (Trojan.Convagent) que no se deriva del contenido, y afirma que faltan los metadatos cuando el MSI declara Nextion Editor de ITEAD.
- `661cc336d646004739d42f456b624a3cf04f7c08f4ad4449af097d5a704532bf` (macho): Afirma que carece de firma valida cuando el binario esta firmado con Developer ID de MODARTT (Pianoteq) y su bundle es 'Install Pianoteq 9.app'; el flujo LZMA a directorio temporal y apertura con Installer.app es el unpacker estandar del instalador, y la lectura de la tecla Alt como evasion es especulativa.
- `d9a09f937eba711bd91d2d5b9dd63f136837f967fc1640cecb7a2ed3e6c16ae0` (shell): Describe con precision un setup.sh documentado que crea directorios, ficheros de estado y dos entradas cron anunciadas en pantalla, pero etiqueta las entradas cron como 'persistencia' maliciosa en vez de programacion legitima de la herramienta.

**Herramienta de administración legítima**

- `6565459d59cf302586ed47220dc338d7bf1d88aa5f9c9e3406c7c097ae2e2098` (shell): La descripcion de Code Insight es fiel al script (exige root, pide usuario, valida el directorio, rm -rf y sync), pero etiqueta como 'destruccion dirigida' lo que es una utilidad transparente e interactiva de limpieza de cuentas sin propagacion, ocultacion ni ejecucion automatica.
- `d45e9872972fc8e262adae22e461ee8d7bb218effdfa2e2e02ae0dae436f23dc` (powershell): Code Insight describe fielmente RemoveWindowsAI (debloat publico para quitar Copilot/Recall con modos backup y revert), incluido el truco de cambiar el binPath de TrustedInstaller, pero no senala intencion maliciosa alguna; el veredicto parece derivarse de la agresividad de las tecnicas (elevacion a SYSTEM, borrado de paquetes, irm del propio repo) y no del proposito.
- `2de17dc94635ddddd3b066decbfd9c2812270f400566479087b39a58413ed950` (powershell): Las tecnicas descritas son reales (Reflection.Emit, PPID spoofing, robo de token de winlogon, BlockDlls), pero CI lo presenta como escalada de privilegios cuando el script exige ser administrador y documenta su uso como utilidad tipo NSudo/PowerRun para ejecutar como TrustedInstaller; sin carga, red ni persistencia.
- `c43bfcacdd45a1541d626adb879e5e0ac2455e5d4b9487834f8b047689289b78` (office): La descripcion de Blattschutz_aufheben es exacta, pero es el conocido snippet para quitar la proteccion de hoja de Excel en el propio libro, no autoejecutable y sin red ni sistema; Code Insight lo trata como ataque por fuerza bruta a la seguridad.

**Fichero de prueba o plantilla**

- `b35a5abca1d36228bffd4b5eb8e7af7f68004fba6e2462c86146cee950eed481` (office): El propio Code Insight señala que la llamada es a la forma mal escrita SHelll (no compilaría) y que no hay punto de entrada de autoejecución, pero deja que el nombre de función ExecuteMalware dirija un veredicto malicioso para lo que es una macro de prueba o demostración diminuta e inerte.
- `fd82ce9657f9b3311535656af40217552785d7c678fdab2bd0117e0bf75516eb` (office): Describe bien que ExecuteMalware ejecuta el contenido de A1, pero no advierte que la funcion no se autoejecuta, que 'SHelll' esta mal escrito, que el payload de la celda no es funcional (base64 en claro pasado a DeflateStream, URLs desactivadas) y que el fichero se llama Suspicious.xlsm: es una muestra didactica o de prueba de deteccion.
- `5cc5f43ab334b99b8817ec5f013ac89ab5532d33a893d03b6048d6551716408f` (shell): CI describe bien la secuencia cp/mkdir/insmod/modprobe, pero ignora que es una transcripcion con todos los comandos fallidos (command not found) y que el .ko contiene el texto literal 'simulated rootkit content'; no hay modulo real ni capacidad de carga en kernel.
- `e3cd8af189d000e2511e4e97e1d36b3a0221129770f1110863787605b153b73b` (text): Describe con exactitud la inyeccion de prompt, pero ignora que el fichero vive en airlock/examples/poisoned_skill/ dentro de un paquete de seguridad para agentes, es decir, un ejemplo inerte para probar la deteccion.

## ELF: el tipo concreto que más FP produce

ELF es el estrato más grande de la población y 88.0% de sus muestras son FP. Casi todos son un único tipo: ensamblados .NET MAUI/Xamarin compilados AOT para Android (`lib/<abi>/libaot-*.dll.so` dentro de un APK). En la muestra son 70 de 100 ELF y 70 de 88 FP de ELF, ninguno malicioso; en VT hay 511,365 con ese nombre en la población (43.8% del total). Con el FP global de 58.9%, esta sola familia explica entre 63.7% y 74.3% de todos los FP.

Code Insight desensambla como código las tablas de datos del AOT, ve instrucciones raras y ausencia de imports, y lo interpreta como shellcode o stager. Es la corrección de mayor impacto: una regla de contexto (nombre `libaot-*.dll.so`, símbolo `mono_aot_file_info`, ruta dentro del APK) eliminaría la mayor parte de los FP del modelo. Detalle, familias del resto de ELF y propuesta de corrección en `elf_report.md`.

## Acuerdo entre jueces

n = 248. Acuerdo binario (malicioso o no): 96.8%, kappa 0.92. Acuerdo en 5 etiquetas: 94.0%, kappa 0.91.

## Señales de VT por resultado (coherencia, no son la etiqueta)

| outcome   |   signed |   gti_mal |   has_yara |   sandbox_mal |   truncated |
|:----------|---------:|----------:|-----------:|--------------:|------------:|
| FP        |    0.066 |         0 |      0.149 |         0.079 |       0.319 |
| GRAY      |    0.034 |         0 |      0.081 |         0.038 |       0.277 |
| TP        |    0.008 |         0 |      0.075 |         0.047 |       0.132 |

## Variables asociadas a FP (regresión logística, coeficientes estandarizados)

Positivo = más probabilidad de FP.

| Variable | Coef. |
|---|---|
| st_pdf | -0.92 |
| log_size | +0.65 |
| st_macho | +0.65 |
| entropy | -0.60 |
| st_office | +0.58 |
| st_powershell | -0.52 |
| st_zip | +0.51 |
| st_web_script | -0.51 |
| st_lnk | -0.42 |
| st_batch | -0.37 |
| st_python | +0.30 |
| has_urls | -0.30 |
| kw_shell | -0.24 |
| st_elf | +0.23 |
| st_shell | +0.21 |

## Clusters de las explicaciones de Code Insight en FP

- n=266: file, configuration, code, data, lnk, function, state, using | estratos {'text': 63, 'python': 63, 'other': 40, 'lnk': 35, 'macho': 24, 'peexe': 15, 'shell': 8, 'web_script': 7, 'powershell': 5, 'pdf': 2, 'elf': 2, 'batch': 1, 'zip': 1} | categorías {'verdict_mismatch': 113, 'definition_boundary': 37, 'hallucination': 36, 'capability_not_intent': 27, 'alarming_keywords': 15, 'legit_library_component': 13, 'security_research': 11, 'installer_updater': 5, 'other': 4, 'test_or_template': 4, 'legit_obfuscation': 1}
- n=160: script, file, command, directory, windows, user, exe, executes | estratos {'shell': 62, 'batch': 43, 'powershell': 26, 'web_script': 13, 'python': 8, 'text': 5, 'peexe': 2, 'lnk': 1} | categorías {'definition_boundary': 63, 'verdict_mismatch': 54, 'security_research': 13, 'admin_tool': 10, 'capability_not_intent': 7, 'installer_updater': 5, 'test_or_template': 4, 'other': 3, 'hallucination': 1}
- n=118: binary, python, mach, process, compiled, cython, sample, module | estratos {'macho': 67, 'peexe': 43, 'elf': 6, 'zip': 1, 'powershell': 1} | categorías {'capability_not_intent': 32, 'hallucination': 30, 'legit_library_component': 22, 'legit_obfuscation': 12, 'definition_boundary': 9, 'alarming_keywords': 4, 'truncated_or_partial': 4, 'security_research': 2, 'installer_updater': 2, 'test_or_template': 1}
- n=114: extension, js, skill, user, data, md, type skill, remote | estratos {'crx': 66, 'web_script': 17, 'zip': 13, 'text': 12, 'other': 3, 'shell': 2, 'python': 1} | categorías {'definition_boundary': 53, 'capability_not_intent': 42, 'security_research': 9, 'legit_library_component': 5, 'verdict_mismatch': 2, 'hallucination': 1, 'test_or_template': 1, 'installer_updater': 1}
- n=108: binary, elf, obfuscated, standard, imports, analysis, elf binary, instructions | estratos {'elf': 81, 'peexe': 19, 'macho': 8} | categorías {'legit_library_component': 72, 'truncated_or_partial': 18, 'hallucination': 11, 'other': 4, 'legit_obfuscation': 1, 'installer_updater': 1, 'alarming_keywords': 1}
- n=105: package, arbitrary, py, code, version, code execution, whl version, whl | estratos {'zip': 74, 'python': 15, 'other': 13, 'text': 2, 'office': 1} | categorías {'verdict_mismatch': 60, 'capability_not_intent': 21, 'other': 8, 'legit_library_component': 4, 'security_research': 3, 'hallucination': 3, 'alarming_keywords': 2, 'definition_boundary': 2, 'installer_updater': 1, 'legit_obfuscation': 1}
- n=103: macro, document, workbook, subroutine, macros, application, excel, external | estratos {'office': 96, 'pdf': 4, 'text': 2, 'lnk': 1} | categorías {'capability_not_intent': 58, 'verdict_mismatch': 16, 'definition_boundary': 8, 'legit_library_component': 6, 'alarming_keywords': 4, 'hallucination': 2, 'test_or_template': 2, 'security_research': 2, 'legit_obfuscation': 2, 'installer_updater': 1, 'admin_tool': 1, 'truncated_or_partial': 1}
- n=17: binary, msi, targetdir, version manufacturer, manufacturer targetdir, product version, manufacturer, product | estratos {'other': 17} | categorías {'installer_updater': 7, 'other': 5, 'hallucination': 3, 'legit_library_component': 1, 'verdict_mismatch': 1}

## Cierre de los indeterminados (pasada 3)

73 muestras quedaron indeterminadas tras las pasadas 1 y 2. Se rejuzgaron con un anexo de contexto: relaciones en VirusTotal (padres, ficheros hermanos, red, URLs de distribución, similares, con sus detecciones), contenido completo y desensamblado con la arquitectura real. Resueltas: 73.

- Etiquetas: {'benign': 37, 'malicious': 28, 'pua_grayware': 5, 'dual_use_hacktool': 3}
- Base de la decisión: {'debil': 34, 'contextual': 34, 'directo': 5} (directo = el propio fichero; contextual = sus relaciones; debil = plausibilidad sin evidencia sólida).
- Acuerdo Opus/Sonnet en esta pasada: 75.3% en 4 etiquetas, 75.3% en malicioso o no (n = 73).
- Sensibilidad: si las resueltas con base `debil` se dejan como indeterminadas, el global sería TP 37.8%, FP 56.2%, gris 3.6%, indeterminado 2.4%.

## Revisión con la evidencia que el juez no vio (pasada 4)

Transiciones de etiqueta: ninguna.

- **Extractos truncados** (no maliciosos): 301. En 68 la parte no vista no contiene ningún indicador nuevo. Las 233 restantes se rejuzgaron con esas líneas: cambian 0 (0.0%, IC 95% 0.0% a 1.6%), 0 a malicioso.
- **Binarios sin código** (submuestra aleatoria de 30 FP o zona gris de ELF, Mach-O y PE): rejuzgados con desensamblado del punto de entrada, exports y llamadas. Cambian 0 (0.0%, IC 95% 0.0% a 11.4%), 0 a malicioso.

## Revalidación de las detecciones AV

Se volvió a pedir a VirusTotal cada muestra (1490). Hoy la detectan 0 con al menos un motor. Pero el 75.4% solo se escaneó el día de su subida y el 96.8% lleva más de 60 días sin reanálisis: el "0 AV" refleja las firmas de entonces, no las actuales. La madurez de 60 días que exige el estudio cuenta desde la subida, no desde el último escaneo.

## Validación externa: reanálisis en VirusTotal

Se pidió a VirusTotal un reanálisis de las 1500 muestras con las firmas actuales; terminaron 1500 (mediana de 62 motores). El juez no vio estos resultados. Si el juez acierta, las que llamó maliciosas deberían detectarse más que las que llamó FP.

| Motores que detectan | Juez: malicioso | Juez: FP | Juez: zona gris |
|---|---|---|---|
| 1 o más | 68/509 (13.4%; IC 10.7% a 16.6%) | 44/756 (5.8%; IC 4.4% a 7.7%) | 9/235 (3.8%; IC 2.0% a 7.1%) |
| 2 o más | 39/509 (7.7%; IC 5.7% a 10.3%) | 1/756 (0.1%; IC 0.0% a 0.7%) | 2/235 (0.9%; IC 0.2% a 3.0%) |
| 5 o más | 12/509 (2.4%; IC 1.4% a 4.1%) | 0/756 (0.0%; IC 0.0% a 0.5%) | 2/235 (0.9%; IC 0.2% a 3.0%) |

Detecciones con 2 o más motores por estrato (juez malicioso / FP / zona gris): batch 0/56, 0/13, 0/31; crx 0/34, 0/32, 0/34; elf 0/11, 0/88, 0/1; lnk 0/63, 0/24, 0/13; macho 0/1, 0/90, 1/9; office 0/3, 0/90, 0/7; other 2/27, 0/66, 0/7; pdf 5/94, 0/5, 0/1; peexe 2/21, 1/68, 1/11; powershell 15/68, 0/12, 0/20; python 0/13, 0/73, 0/14; shell 4/28, 0/48, 0/24; text 0/16, 0/52, 0/32; web_script 9/63, 0/13, 0/24; zip 2/11, 0/82, 0/7.

Lectura:

- Con 2 o más motores la separación es clara: las que el juez llamó maliciosas se detectan unas 59 veces más que las que llamó FP. Solo una FP del juez pasa ese umbral, y con dos detecciones de aprendizaje automático (Symantec ML, Rising AI). Está en `reports/fp_rescan_disagreements.csv`.
- Las detecciones de un solo motor en FP del juez son casi todas de Bkav (37 de 45), 35 de ellas sobre documentos Office: ruido conocido de ese motor, no señal.
- La sensibilidad de los AV en esta población es baja: detectan solo el 8% de lo que el juez llama malicioso, y nada en ELF, Mach-O, Office, Python, texto, batch, LNK ni CRX. En esos estratos el reanálisis no puede validar al juez en ninguna dirección; ahí se concentra la mayor parte de los FP.
- En los estratos donde los AV sí detectan algo (PowerShell, web, PDF, shell, PE, ZIP, otros) las FP del juez se detectan 1 de 290 frente a 40 de 314 de las maliciosas. Si los AV fueran igual de sensibles con ambos grupos, la parte de FP del juez que en realidad es maliciosa sería de un 3% (cota superior conservadora del 20%).
- Code Insight no cambia con el reanálisis: sigue en malicious el 100.0%.

## No respuesta

10 muestras no se pudieron juzgar: los filtros de seguridad del modelo bloquearon su lote. No se reenviaron a otro modelo. Se sustituyeron 10 por otra muestra del mismo estrato y la misma semana ({'other': 2, 'crx': 2, 'powershell': 1, 'text': 1, 'elf': 1, 'zip': 1, 'python': 1, 'web_script': 1}), así que todos los estratos tienen su tamaño completo. Cota del efecto de las originales: aunque fueran todas FP o todas maliciosas, el FP global estaría entre 57.0% y 57.6%.

## ¿Es suficiente el tamaño muestral?

- Precisión actual del FP global: ±3.4 pp (IC 95%). Por estrato, como mucho ±9.6 pp.
- Con 100 por tipo, ELF (casi la mitad de la población) pesa mucho y tiene la misma n que estratos de 2.000 ficheros. Añadir 200 ELF bajaría el margen global a ±2.4 pp; 400, a ±2.1 pp. Con la misma n total y asignación de Neyman sería ±1.6 pp.
- La incertidumbre del tamaño de los estratos pesa más que la muestral: si ELF fuera un 20% menor o mayor, el FP global iría de 54.3% a 60.1%.
- Patrones: las 13 categorías de fallo aparecen en la muestra; las de menos de 15 casos (administración, plantillas, truncado, ofuscación legítima) tienen un peso poco preciso.

## Limitaciones

- El juez es un LLM sin validación humana (decisión del estudio). Su acierto se midió con un conjunto de referencia, pero la verdad de ese conjunto viene del consenso AV y de la etiqueta `known-distributor` de VT, no de un analista: tiene ruido y la sensibilidad medida es una cota inferior.
- El conjunto de referencia no cubre bien todos los estratos: CRX solo tiene 2 benignos (su especificidad no se puede medir) y en LNK, batch, Office y ZIP los benignos son "fáciles" (Code Insight no los acusa). Tampoco se le aplicó la pasada 4.
- No se conoce el modelo exacto de Code Insight ni la fecha de cada análisis.
- El "0 AV" de la definición era el del escaneo de la subida. El reanálisis con firmas actuales lo confirma para casi todas (el 1,7% ponderado tiene hoy 2 o más motores), pero los AV apenas ven esta población, así que solo valida al juez en scripts, PDF y PE.
- En binarios el juez sigue sin ver una descompilación completa; el desensamblado parcial mide el efecto (sección anterior) pero no lo elimina.
- `total_hits` de VT es una estimación; ver sensibilidad al tamaño de ELF.
