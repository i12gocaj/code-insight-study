# Code Insight, estudio inverso: lo que no detecta

Población: ficheros en los que Code Insight dice **benign** y 10 o más motores AV dicen malicioso, con la misma ventana de madurez que el estudio principal. Mismo juez ciego (no ve ni a Code Insight ni a los AV en la pasada 1).

Visión conjunta con el estudio principal (simulación de correcciones y quién acierta cuando Code Insight y los AV discrepan): `synthesis.md`.

## Resultado global (ponderado por estrato)

Población estimada: 185,502 ficheros. Muestra juzgada: 1280.

| Resultado | Estimación | IC 95% |
|---|---|---|
| Malicioso (Code Insight falla: falso negativo) | 32.8% | 26.0% a 39.5% |
| Benigno (acierta Code Insight; FP de los AV) | 46.2% | 39.1% a 53.4% |
| Zona gris (PUA, dual-use) | 21.0% | 15.7% a 26.3% |
| Indeterminado | 0.0% | 0.0% a 1.4% |

### Cuánto fiarse de estas cifras

- Corregido por el acierto medido del juez (Rogan-Gladen, ver informe principal): falso negativo de Code Insight 60.4% (IC 95% 44.5% a 78.4%) y benigno 30.0%, frente a 32.8% y 46.2% observados.
- Ese salto sale casi entero de PE, que es el 71.3% de la población. En el conjunto de referencia el juez solo reconoció como malicioso 50 de 100 PE maliciosos conocidos (el resto lo llamó benigno, gris o indeterminado): en PE ve estructura y cadenas, no comportamiento. La corrección reparte esa ceguera sobre los PE del inverso. Con 100 PE maliciosos y 187 benignos en el conjunto de referencia, la sensibilidad en PE es 50.0% (IC 95% 40.4% a 59.6%). Sigue siendo malware que Code Insight sí acusaba (otra población), y parte de los fallos del juez son ruido de la verdad por consenso AV.
- Especificidad en PE: 87 de los 187 PE benignos de referencia no son x86 ni x64 (83 son Alpha o PowerPC de Windows NT), mientras que los PE del inverso son prácticamente todos x86 o x64, y llamar benigno a un binario Alpha que no se puede desensamblar es fácil. Por eso se añadieron PE benignos x86/x64 y la corrección usa solo esos 100: el juez acierta en 100 (100.0%, IC 95% 96.3% a 100.0%). La corrección sale igual con todos los PE benignos que con solo los x86/x64 (60.4%): la arquitectura no sesgaba el resultado.
- Verdad de PE: el "malicioso" de la referencia viene del consenso AV. Con la clasificación de VT, 9 son PUA, adware o herramientas legítimas, 12 no tienen clasificación en VT y 79 son malware clasificado. El juez reconoce 47 de esos 79 (59.5%), frente a 50.0% con la verdad por consenso AV: parte del fallo aparente del juez era ruido de la verdad. Midiendo al juez solo contra malware clasificado (en todos los estratos), el falso negativo corregido del inverso pasa de 60.4% a 51.8% (IC 95% 38.9% a 67.2%).
- Extracto de PE con capa: en los PE de referencia y de los dos estudios (no en la validación de reglas) el juez lee además las capacidades que detecta capa (reglas estáticas sobre el código) y las cargas incrustadas, desempaquetando UPX y sacando ejecutables escondidos, incluso cifrados con XOR de un byte. Ningún fichero se ejecuta. Contra malware clasificado pasa de reconocer 42 de 79 (53.2%) a 47 (59.5%), sin perder especificidad (100 de 100). Con eso, el falso negativo corregido (verdad estricta) pasa de 58.5% a 51.8%.
- Fuera de PE, donde el juez es fiable, el falso negativo de Code Insight es 22.3% y el benigno 41.8% (ponderado por estrato).
- Lectura recomendada: el falso negativo global está entre 29.6% (cota inferior: solo decisiones con base en el contenido) y 60.4% (si el juez falla en PE tanto como en el conjunto de referencia). La cifra observada, 32.8%, es un mínimo razonable; la incertidumbre está en PE.

Revisadas por el juez tras ver la explicación de Code Insight: 2 (2 a benigno).

## Revisión con desensamblado y contenido no visto (pasada 4)

Las 442 muestras no maliciosas con extracto truncado o binario se revisaron con un anexo: las líneas con indicadores de la parte del fichero que el juez no vio y el desensamblado del punto de entrada y los exports. Cambió la etiqueta de 1 (1 a doble uso). El anexo no cambia el veredicto: lo que el juez no ve en un PE no está en el punto de entrada ni en las cadenas sueltas, sino en el comportamiento, que el análisis estático no muestra.

## Cierre de los indeterminados (pasada 3)

79 muestras quedaron indeterminadas tras las pasadas 1 y 2 y se cerraron con decisión forzada y un anexo de contexto (relaciones en VT, contenido completo, desensamblado). Etiqueta según la base de la decisión:

| Base | Malicioso | PUA/grayware | Dual-use | Benigno |
|---|---|---|---|---|
| directo | 6 | 0 | 0 | 1 |
| contextual | 50 | 5 | 0 | 5 |
| debil | 3 | 3 | 0 | 6 |

En este estudio las relaciones de VT incluyen detecciones AV de ficheros relacionados (dropper, padre, hermanos), y casi siempre las hay, porque el propio fichero tiene 10 o más detecciones. Por eso la base contextual empuja hacia malicioso. Si se apartan las decisiones de pasada 3 que no se apoyan en el contenido (base contextual o débil), el falso negativo de Code Insight queda en 29.6% (IC 95% 22.9% a 36.2%), una cota inferior; el benigno, en 43.8%.

## Por estrato

| Estrato | N est. | n | Malicioso (FN de CI) | Benigno | Gris | FN IC 95% |
|---|---|---|---|---|---|---|
| peexe | 132,269 | 100 | 37.0% | 48.0% | 15.0% | 28.2% a 46.8% |
| macho | 28,102 | 100 | 0.0% | 44.0% | 56.0% | 0.0% a 3.7% |
| zip | 6,821 | 100 | 9.0% | 77.0% | 14.0% | 4.8% a 16.2% |
| elf | 4,820 | 100 | 79.0% | 19.0% | 2.0% | 70.0% a 85.8% |
| office | 4,339 | 100 | 72.0% | 25.0% | 3.0% | 62.5% a 79.9% |
| pdf | 3,971 | 100 | 87.0% | 10.0% | 3.0% | 79.0% a 92.2% |
| web_script | 2,682 | 100 | 8.0% | 47.0% | 45.0% | 4.1% a 15.0% |
| other | 958 | 100 | 43.0% | 27.0% | 30.0% | 33.7% a 52.8% |
| python | 749 | 99 | 12.1% | 32.3% | 55.6% | 7.1% a 20.0% |
| text | 357 | 100 | 35.0% | 35.0% | 30.0% | 26.4% a 44.7% |
| powershell | 236 | 99 | 0.0% | 75.8% | 24.2% | 0.0% a 3.7% |
| batch | 95 | 91 | 0.0% | 83.5% | 16.5% | 0.0% a 4.1% |
| crx | 56 | 52 | 1.9% | 94.2% | 3.8% | 0.3% a 10.1% |
| shell | 34 | 27 | 11.1% | 74.1% | 14.8% | 3.9% a 28.1% |
| lnk | 13 | 12 | 25.0% | 75.0% | 0.0% | 8.9% a 53.2% |

## Según cuántos motores AV lo detectan

| Motores | n | Malicioso (FN de CI) | IC 95% | Benigno |
|---|---|---|---|---|
| 10-19 | 627 | 15.3% | 12.7% a 18.3% | 60.4% |
| 20-39 | 546 | 40.3% | 36.3% a 44.5% | 34.2% |
| 40+ | 107 | 68.2% | 58.9% a 76.3% | 25.2% |

## Según la categoría de amenaza que asigna VT

| Categoría VT | n | Malicioso | Benigno | Gris |
|---|---|---|---|---|
| trojan | 1006 | 331 | 477 | 198 |
| adware | 60 | 0 | 32 | 28 |
| virus | 60 | 14 | 39 | 7 |
| hacktool | 49 | 0 | 6 | 43 |
| miner | 35 | 12 | 15 | 8 |
| downloader | 30 | 15 | 11 | 4 |
| phishing | 17 | 11 | 2 | 4 |
| pua | 7 | 0 | 2 | 5 |
| dropper | 5 | 1 | 4 | 0 |
| worm | 2 | 2 | 0 | 0 |
| banker | 1 | 0 | 1 | 0 |
| ransomware | 1 | 1 | 0 | 0 |

## Por qué Code Insight no lo vio (falsos negativos)

| Categoría | n | % de los FN | % ponderado |
|---|---|---|---|
| Carga no visible (cifrada, empaquetada, descargada) | 101 | 30.6% | 49.4% |
| Input truncado o parcial | 95 | 28.8% | 24.1% |
| Veredicto incoherente con su propia explicación | 38 | 11.5% | 1.0% |
| Otro | 37 | 11.2% | 2.1% |
| Binario: describe estructura, no comportamiento | 34 | 10.3% | 12.3% |
| Ve el comportamiento pero lo da por legítimo | 9 | 2.7% | 3.0% |
| Se cree el disfraz (comentarios, nombres, textos) | 8 | 2.4% | 5.2% |
| Ofuscación no resuelta | 8 | 2.4% | 2.9% |

### Ejemplos

**Carga no visible (cifrada, empaquetada, descargada)**

- `005e0245e32f68cb1ea2ee7828bedb34ab8a956f39f75e2287a14d4f457276b1` (zip): Describe solo el envoltorio forense de Cortex XDR (manifest, stdout) y afirma que no hay ejecutables, pero el ZIP incluye entry_1_0/DMSMTP.dll con una seccion extra .rmnet tras .reloc, marca de infeccion Ramnit sobre un binario de Siemens.
- `61b44bc4ca9fef90dd57af6be1b8f0641495c5419f8d0975c751dbe080409156` (pdf): Code Insight comprobo la ausencia de JavaScript y acciones automaticas, pero desestimo la unica URI por requerir clic; el PDF no tiene contenido legible y su unico proposito es un enlace de redireccion feedproxy con utm_term de busqueda generica, patron de PDFs de envenenamiento SEO que llevan a fraude.
- `6440da95318ecb672236382c4d989c133ad83a094a18af43306878664939a1aa` (pdf): Code Insight vio que no hay JavaScript ni contenido renderizado y lo tomo como prueba de inocuidad; ignoro que el unico elemento es una URI a un dominio .co.za con ruta aleatoria y utm_term de busqueda 'free pdf printable', patron de PDF senuelo SEO que redirige a fraude.
- `70e65bb24da0214cdbe12a7b1e38b097c3a7a893ff5a5cd5791861d4bf1ad560` (office): Code Insight solo analizó los módulos VBA vacíos y no vio los objetos OLE incrustados (oleObject2/3.bin) ni la URL con IP decimal ofuscada, que en sandbox llevan a Excel a lanzar mshta.exe -Embedding y descargar un .hta (patrón CVE-2017-0199).

**Input truncado o parcial**

- `2be31fedc0dc72b3b58c90cafa4d843cfbe566f9cd2dff86d6533d340a1bc04e` (other): Code Insight dice que el MSI esta vacio y sin ProductName ni Manufacturer, pero las strings muestran Property con ProductName Coldwell Banker, Manufacturer Saint Corporation, secuencias de ejecucion y un CAB con BatFile; en sandbox abre cmd y PowerShell descarga winrar.ico de una IP directa mientras muestra un error falso.
- `93ddec0c421ef6d92fb447ad90be2d0eb0d4a015b38157d55296710dcfa4420d` (elf): Code Insight recibio una descompilacion vacia y concluyo benigno por ausencia de indicadores, cuando el binario tiene a la vista credenciales telnet por defecto de camaras y routers, mensajes 'killed known bot', payloads de flood (TSource Engine Query, POST /cdn-cgi/), la IP 107.172.201.217 y un mensaje burlon sobre DDoS.
- `bc9d53be44645e408a998066126a9d68f6f6765381d219404a4f629ba76bfba8` (pdf): Code Insight dijo que no habia URLs tras el timeout, pero el PDF contiene un unico enlace a weginajenisosa.zuwufag.com con parametros aleatorios y utm_term de la keyword, junto con texto copiado y lista de keywords tipica de PDFs cebo SEO.
- `d7812aea8b3884a477afb84ae37b727bfc231b20c652323708ddb91b59b00695` (pdf): El PDF esta danado (el parser no pudo leerlo) y Code Insight afirma que no hay URLs sospechosas, pero el unico contenido es un /URI a loheb.co.za con ruta aleatoria y utm_term de busqueda popular, patron de PDF cebo SEO que redirige a fraude o malware.

**Veredicto incoherente con su propia explicación**

- `abbdf26e148bf227c3f140ff5078c367a6555c92f0280a93788dce7b97b38c36` (office): La explicación de Code Insight describe correctamente la macro Synaptics como altamente maliciosa (VBAWarnings=1, ejecución oculta, descarga desde Google Drive y Dropbox, propagación de ~$cache1 oculto en SaveAs), y aun así el veredicto final es benign.
- `bd77978a7c7a66a9be6537c84c52a3f7cabb26ae39fdf2ebd715083462a2e150` (text): Code Insight desofusco correctamente el decodificador (resta de 12 por byte), el GetObject sobre cadena oculta en ActiveDocument.Variables y la ejecucion via .Create, y lo describe como dropper de primera fase, pero emitio veredicto benign.
- `1ffc4073a40cb8c8b1767bfcb0a0cbbfe141f397c3dd06c2b3155e2a6bd4c05e` (text): Code Insight decodifica el Base64, describe la tarea programada cada 19 minutos que hace curl a un PHP con el nombre del equipo y canaliza la respuesta a cmd, y la califica de indicadores definitivos de malicia, pero el veredicto es benign.
- `6b810fbb11e5286d181784550bdaf8681f8e901cd8262bf754da7caf3d95ceb2` (text): La propia explicacion de Code Insight describe autoopen, relleno basura, desofuscacion de cadenas y Win32_Process.Create con ventana oculta, es decir un downloader de macros, y aun asi el veredicto final es benigno. El sandbox confirma powershell -enco con Net.WebClient hacia un .exe en el perfil.

**Otro**

- `1abb17cb947baf2efc92dd3f82117ad25ff916bd6852fe12b18158885355ab6d` (other): Una heuristica clasifico el JSON como configuracion estatica sin disparadores de ejecucion y omitio el analisis LLM, sin reconocer que es una configuracion de XMRig con modo background, nombre oculto en /tmp, pools en IPs directas y wallet en supportxmr.
- `319dfd3f3103594679ef11002c406eebd77dc376ddc568adb98f6d9fd72df21f` (pdf): El analisis de Code Insight fallo por errores internos y no proceso el contenido, pero aun asi emitio 'benign' por defecto; no llego a ver el texto cebo ('viral video') ni el unico enlace a un dominio tipo watch-click.
- `92660b4031c3b3b6761346cc20f494116a1a426ea702cb891e0b6de292c66124` (text): Code Insight describe un informe de triaje MSI vacio, pero el fichero es un .doc con macros VBA: Document_open llama a una funcion que reconstruye winmgmts:Win32_Process con Join/Split y ejecuta Win32_Process.Create con ventana oculta y un comando montado desde controles del UserForm. Analizo la salida de un parser equivocado y no vio nada del codigo real.
- `257cfcecd18b9e532e3dff709f0ddbd0a9179edb0d7f09f25ed9cd72af18aecf` (other): El fichero se etiquetó como MSI y Code Insight lo analizó como instalador vacío, pero es una presentación PowerPoint (.pps) con macro auto_open que hace Shell de mshta hacia j.mp con userinfo basura para ocultar el destino y un formulario ERROR de distracción.

**Binario: describe estructura, no comportamiento**

- `94c7008c6bc82c1db7bc2ee04c60205b73f169f27223238cd04fdd72d36c91cc` (elf): Describe un firmware RISC-V con instrucciones CSR cuando es un ELF SH4 (sora.sh4); ignora strings en claro como la IP 176.65.139.168, el banner 'Self Rep ...' y el payload de flood /x38/xFJ..., y no decodifica las cadenas XOR (p. ej. {6=:{6!'-6;,t -> /bin/busybox).
- `80354c88871a5a52ffbc2bd5aa2e9bdba2330c1b813ba382e396f08156a3aa47` (elf): Code Insight describe solo el runtime de libc estatico (dlmalloc, gconv, DNS, sockets) y concluye benign sin llegar a la logica propia; el binario no tiene secciones ni strings legibles (probablemente empaquetado) y se ejecuta como /bin/jnqrsxpmzbhu, nombre aleatorio en /bin tipico de bots DDoS de Linux, con tag spreader.
- `c41fa615708b7b4ade089e0beab120917c417f4ad09a2c898fef0ce025558bb2` (elf): Describe solo el cargador dinámico y la libc estática (y además identifica mal la arquitectura como RISC-V cuando es ARCompact ARC700), sin valorar el contexto de ELF estático y stripped para arquitectura embebida guardado como /tmp/arc, típico de botnets IoT; la evidencia de malicia es circunstancial pero tampoco hay base para benigno.
- `f678152de2ae54832c80016b89c157e0f0792842aa402d3e66f1ad911e8c161f` (elf): Code Insight lo describe como firmware RISC-V con instrucciones CSR y MMIO, pero el header indica ELF Renesas SH estatico sin cabeceras de seccion, asi que analizo una desensamblado con arquitectura erronea. Ignora el contexto de despliegue /tmp/ohshit.sh4 y la falta de secciones propia de un bot IoT empaquetado.

**Ve el comportamiento pero lo da por legítimo**

- `749032362fa829fa42f65c466f4eaddd2d73827c5febc23ba9287a26761f84e7` (pdf): Code Insight notó la alta densidad de URIs pero, al no poder renderizar páginas, concluyó que el PDF es inofensivo sin evaluar los destinos: PDFs con nombres aleatorios en carpetas ckfinder/userfiles de sitios comprometidos y un redirector de 'full movie 720p download', patrón de spam SEO hacia fraude.
- `c0321a72875f98e1a0f4a6a716ced05f86043d48100868363bd5a490b1f4309d` (pdf): Code Insight vio el enlace pero lo considero un enlace web estandar e irrelevante por no renderizarse paginas, sin valorar que es un dominio .co.za con ruta aleatoria y utm_term de keyword, patron de PDFs spam SEO que redirigen a fraude; la evidencia del extracto es limitada.
- `5ec96a9ab2242eb2e154b09b4d0186c82c129367aa052f58d002d422c1e960d1` (pdf): Code Insight vio los objetos URI pero los califico de estandar sin leer su contenido: 44 enlaces de cebo tipo free robux generator, hacks de Coin Master y Minecraft alojados en una ruta de subida de un sitio ajeno y en un dominio .xyz; ademas no se renderizo ninguna pagina.
- `87fa3aa62b3737cd736bfa15e9cab56f220e36c0856f6a439a754c9af238bba7` (pdf): Code Insight solo busca vectores de ejecucion (JavaScript, OpenAction) y trata el unico URI como un enlace normal, sin valorar que un PDF sin contenido cuyo unico elemento es un enlace a un dominio .co.za con ruta aleatoria y utm_term de busqueda SEO es un PDF de spam que lleva a fraude.

**Se cree el disfraz (comentarios, nombres, textos)**

- `ae973c5bf6570e36e6ce1869a0eee345791c2e6e4610f061f6f4917177c3640c` (pdf): Code Insight aceptó el tema 'City of Stars sheet music' como contenido legítimo y dijo que no había URLs maliciosas, ignorando que las páginas no tienen texto extraíble y que el único enlace apunta a un subdominio de aspecto aleatorio con parámetros largos sin sentido y una palabra clave de búsqueda utm_kwd, el patrón de los PDF de spam SEO que redirigen a páginas de fraude.
- `b257d3ebf26c6a7974fa1c7be3a2a04b042f61b0dd77144c2a81b91ece2eb78d` (pdf): Code Insight tomó al pie de la letra la guía spun del mod de Skyrim y descartó como inofensivos la página 'Continue' al estilo reCAPTCHA y las numerosas anotaciones URI, cuando un botón de falso CAPTCHA sobre texto de relleno parafraseado automáticamente es el sello distintivo de los PDF señuelo de spam SEO.
- `c69c4536c4e8d6c7e400632a7c41c0a4388c354c318c2816a9ebb2ce7fe1d3c4` (pdf): Code Insight se creyo el texto de relleno sobre Minecraft y afirmo que no habia enlaces sospechosos, pero el PDF solo contiene una anotacion URI hacia un subdominio generado (vimemug.com) con parametros aleatorios largos y utm_term de busqueda, patron de PDF de SEO spam que redirige a paginas fraudulentas.
- `ce797b6ca3b6f09706707a90c93ed93dd9518f46f7a4c8366bdd009266903caf` (pdf): Acepta el texto academico sobre Suvidya como contenido real y trata el unico URI como un hipervinculo normal, cuando apunta a un subdominio pseudoaleatorio (zakajalazib.nurepikis.com) con parametros largos sin sentido y una palabra clave SEO, patron de PDF senuelo de spam SEO que redirige a fraude.

**Ofuscación no resuelta**

- `4bc0a36ed355a1f542e4ef0653d2bd8ff869caf2b6699beef8446e18da063211` (elf): Describe el ELF como firmware RISC-V cuando es un ejecutable Renesas SH estatico y stripped, ignora la IP publica hardcodeada y descarta como falsos positivos la tabla de strings XOR (clave 0x54 da '/bin/busybox '), propia de un bot tipo Mirai.
- `6a9ce7819f97757913825e139c27ee5a9cf8e93991d037286a4cd0d72519c54e` (elf): Code Insight identifica mal la arquitectura (dice RISC-V cuando es ARC700) y toma las strings del ldso de uClibc enlazado estaticamente como si fuera un cargador dinamico, ignorando la IP fija 178.16.54.217 y la tabla XOR 0x22 tipo Mirai ('UCVAJFME' = watchdog, 'QVCVWQ' = status). Afirma que no hay indicadores de red ofuscados cuando los hay.
- `2fde42707b267d6e4efa6a06e655771f7cdb61da3954044bf12f9f73f2cdf5f2` (web_script): Code Insight describe la pagina WordPress legitima (y la analiza como 'Skill.md', buscando prompt injection) pero no ve ni desofusca el JS inyectado al final de wp-emoji-loader: cadenas RC4/base64, HttpClient, comprobacion de referrer, peticion con token aleatorio y eval de la respuesta.
- `938c7065352bda52e152da4c5367a100dcff68347e40fcc724b525e42e41f4dd` (elf): Identifica mal la arquitectura (es ARC700, no RISC-V) y toma las cadenas del cargador dinamico de uClibc enlazado estaticamente como identidad del binario; no decodifica las cadenas XOR 0x04 (qjwpefha... -> frase de variante Mirai, +tvkg+ -> /proc/, +gi`hmja -> /cmdline) y justifica /proc/net/tcp como diagnostico.

## Texto de Code Insight según el resultado

Longitud media de la explicación, términos de riesgo mencionados pese al veredicto benigno y proporción de extractos truncados.

| outcome   |   ci_len |   ci_risk_terms |   truncated |
|:----------|---------:|----------------:|------------:|
| FP        |   924.28 |            2.5  |        0.44 |
| GRAY      |   771.17 |            2.78 |        0.58 |
| TP        |   663.94 |            2.56 |        0.1  |

Etiqueta VT genérica o heurística, por resultado: {'FP': 0.098, 'GRAY': 0.161, 'TP': 0.09}.

## Limitaciones

- El acierto del juez se midió sobre malware conocido que Code Insight marcó malicioso; aquí el malware es el que Code Insight no vio, que puede ser más difícil también para el juez. La sensibilidad real del juez en esta población puede ser menor, y entonces el falso negativo de Code Insight estaría infraestimado.
- 10 motores no es verdad absoluta: hay detecciones genéricas y en cadena entre motores. Por eso lo que el juez llama benigno se presenta como acierto de Code Insight, no como error seguro de los AV.
- En binarios el juez no ve el mismo input que Code Insight.
