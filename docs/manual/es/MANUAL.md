# EmailSnex — Manual de usuario

## Para qué sirve

EmailSnex sirve para **evaluar el riesgo de un correo**. Cuando recibes un mensaje que no te convence (un banco que te pide confirmar la contraseña, una empresa de mensajería que pide un pequeño pago, una factura inesperada adjunta), EmailSnex te ayuda a saber, antes de hacer clic o responder, si es phishing, una estafa o un mensaje legítimo.

Le das el archivo del correo y obtienes:

- un **nivel de riesgo de 0 a 5**, de «ninguna señal» a «peligroso» (ver [La escala de peligrosidad](#5-la-escala-de-peligrosidad));
- los **motivos** del veredicto, es decir, los indicadores encontrados, cada uno explicado;
- las **pruebas**: de dónde salió el correo, quién lo envió de verdad, adónde llevan los enlaces, qué contienen los adjuntos;
- un **informe** HTML y PDF para guardar o enviar a quien se ocupa de la seguridad.

Está pensado tanto para quien no es experto y quiere una respuesta clara como para quien analiza correos por trabajo.

EmailSnex analiza un correo sospechoso y te dice lo peligroso que es y por qué. Reconstruye el recorrido entre los servidores, comprueba la autenticación (SPF, DKIM, DMARC, ARC), examina enlaces y adjuntos y lo pone todo en un mapa y en un grafo. Trabaja en **solo lectura**: el archivo no se modifica, los enlaces no se abren y los adjuntos nunca se ejecutan.

Los números naranjas de las imágenes corresponden a las listas numeradas del texto.

## Índice

1. [Antes de empezar](#1-antes-de-empezar)
2. [Primer inicio: idioma y términos de uso](#2-primer-inicio-idioma-y-términos-de-uso)
3. [La ventana principal](#3-la-ventana-principal)
4. [Abrir un correo](#4-abrir-un-correo)
5. [La escala de peligrosidad](#5-la-escala-de-peligrosidad)
6. [Resumen](#6-resumen)
7. [Indicadores](#7-indicadores)
8. [Recorrido](#8-recorrido)
9. [Mapa](#9-mapa)
10. [Grafo](#10-grafo)
11. [Autenticación](#11-autenticación)
12. [Cabeceras](#12-cabeceras)
13. [Enlaces](#13-enlaces)
14. [Adjuntos](#14-adjuntos)
15. [En profundidad](#15-en-profundidad)
16. [Servicios externos](#16-servicios-externos)
17. [DNS](#17-dns)
18. [Ajustes](#18-ajustes)
19. [Informes y exportaciones](#19-informes-y-exportaciones)
20. [Comparar varios correos](#20-comparar-varios-correos)
21. [El manual](#21-el-manual)
22. [Información y licencias](#22-información-y-licencias)
23. [Consejos y problemas frecuentes](#23-consejos-y-problemas-frecuentes)

---

## 1. Antes de empezar

EmailSnex funciona en Windows 10 y 11 y no instala nada en el sistema.

Formatos que puedes abrir:

- `.eml` (el formato estándar, que casi todos los programas de correo pueden guardar);
- `.msg` (Outlook);
- `.emlx` (Apple Mail);
- `.mbox` (archivo con varios mensajes: eliges cuál analizar);
- `.zip` con un correo dentro;
- `.txt` solo con las cabeceras.

Para un análisis completo usa el **archivo original**: un correo reenviado pierde las cabeceras de quien lo envió y solo muestra tu propio servidor.

Con los interruptores apagados el análisis es **totalmente sin conexión**: ninguna petición sale del PC. Las funciones en línea (DNS y servicios externos) solo se ponen en marcha si las activas.

## 2. Primer inicio: idioma y términos de uso

La primera vez aparece una ventana que no se puede cerrar ni poner detrás de las demás.

![Elección del idioma](01-language.png)

1. **Elige el idioma**: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά o Shqip. Se puede cambiar más tarde en Ajustes.

![Términos de uso](02-terms.png)

1. **Lee los términos de uso** en el idioma elegido.
2. **Acepto** solo se activa después de desplazar el texto hasta el final.
3. **Rechazo** cierra el programa.

La aceptación se guarda: la ventana solo vuelve a aparecer si los términos cambian de versión. Los términos se pueden releer desde Ajustes y desde [Información y licencias](#22-información-y-licencias).

## 3. La ventana principal

![Ventana principal](03-main.png)

1. **Abrir correo…** (Ctrl+O) elige el archivo que se va a analizar. Ver [Abrir un correo](#4-abrir-un-correo).
2. **Pegar cabeceras…** analiza las cabeceras copiadas del programa de correo, sin archivo.
3. **Reanalizar** (F5) repite el análisis del mismo archivo, por ejemplo después de activar las consultas DNS.
4. **Comparar correos…** busca lo que tienen en común varios correos. Ver [Comparar varios correos](#20-comparar-varios-correos).
5. **Consultar servicios** envía dominios, IP, URL y hashes a los servicios externos (nunca el contenido del correo). Debajo se indica qué servicios están activos. Ver [Servicios externos](#16-servicios-externos).
6. **Datos**: **Crear informe**, **Exportar JSON**, **Exportar IOC (STIX · MISP)**, **Guardar adjuntos…** y **Abrir la carpeta de exportación**. Ver [Informes y exportaciones](#19-informes-y-exportaciones).
7. **Opciones**: **Consultas DNS (en línea)** verifica de verdad SPF, DKIM y DMARC y busca los nombres de los servidores; **Servicios externos automáticos** consulta los servicios con cada correo que abres.
8. **Estado**: el resultado de SPF, DKIM, DMARC, ARC y la peligrosidad, siempre a la vista.
9. El nombre del correo abierto. El botón 📂 abre otro archivo.
10. **Manual** (F1) abre este manual.
11. **OFFLINE** u **ONLINE · DNS**, y el veredicto con los puntos.
12. Las tarjetas de arriba resumen el correo: **Peligrosidad**, **SPF · DKIM · DMARC**, **Saltos** (servidores atravesados), **Tiempo de entrega**, **Indicadores** y **Enlaces · adjuntos**.
13. Las pestañas del análisis: Ajustes, Resumen, Indicadores, Recorrido, Mapa, Grafo, Autenticación, Cabeceras, Enlaces, Adjuntos, En profundidad, Servicios y DNS. El número junto al nombre indica cuántos elementos contiene.
14. **Detalles**: todo lo que se sabe de la fila seleccionada en una tabla, del punto del mapa o del nodo del grafo.
15. **Log**: lo que ha hecho el programa, paso a paso, con los errores en rojo.
16. La barra inferior muestra el último mensaje. A la derecha están los atajos de teclado y el enlace **Información y licencias**.

Cada correo o comparación nueva vacía todas las pantallas de los datos anteriores.

## 4. Abrir un correo

- **Abrir correo…** (Ctrl+O): elige un archivo `.eml`, `.msg`, `.emlx`, `.mbox`, `.zip` o `.txt`. Con un `.mbox` aparece la lista de mensajes; el botón **Otro mensaje del mbox** permite luego elegir otro.
- También puedes abrir un archivo arrastrándolo sobre el icono de EmailSnex.
- **Pegar cabeceras…** abre una ventana donde pegar las cabeceras (o el mensaje completo):

![Pegar cabeceras](18-paste.png)

1. Dónde encontrar las cabeceras: en Gmail ⋮ → **Mostrar original**; en Outlook **Archivo → Propiedades → Encabezados de Internet**; en Outlook en la web ⋯ → **Ver → Ver detalles del mensaje**.
2. Pega aquí el texto.
3. **Analizar** inicia el análisis.
4. **Cancelar** cierra la ventana.

Sin el cuerpo del mensaje faltan enlaces y adjuntos: el recorrido, la autenticación y las cabeceras se analizan igualmente.

## 5. La escala de peligrosidad

Cada indicador encontrado vale unos puntos. La suma da el nivel de 0 a 5:

| Nivel | Puntos | Significado |
|---|---|---|
| 0 | 0 | ninguna señal |
| 1 | 1–2 | algún detalle inusual |
| 2 | 3–4 | hay que mirarlo con atención |
| 3 | 5–7 | sospechoso |
| 4 | 8–11 | muy sospechoso |
| 5 | 12 o más | peligroso |

SPF, DKIM y DMARC válidos solo dicen que el correo lo envió de verdad el dominio remitente, no que ese dominio sea de confianza. Muchos correos de phishing usan dominios comprados pocos días antes y autenticados correctamente: por eso también cuentan la antigüedad de los dominios, los nombres que imitan marcas conocidas, los enlaces y los adjuntos.

Una puntuación baja no garantiza que el correo sea seguro.

## 6. Resumen

![Resumen](04-summary.png)

1. **El veredicto**: nivel, puntos y número de indicadores. Debajo están los indicadores más graves.
2. **La escala** usada para el nivel, con el nivel de este correo resaltado.
3. **Remitente y destinatarios**: asunto, remitente (De), destinatarios, Responder a, Return-Path, fecha, Message-ID y programa usado para enviarlo.
4. Los valores en naranja son **sospechosos**: aquí las respuestas irían a una dirección de Gmail distinta del remitente.
5. **Autenticación**: el resumen de SPF, DKIM, DMARC y ARC. Más abajo están el **recorrido** entre los servidores y el **contenido** (texto, HTML, enlaces, adjuntos).

Al final del resumen, en la parte **File**, aparecen el nombre, el formato, el tamaño y la ruta del archivo y sus **hashes MD5, SHA-1 y SHA-256**. Se calculan sobre el archivo tal como está en el disco, antes de cualquier procesamiento, y sirven como **cadena de custodia**: cualquiera que vuelva a calcular el hash del mismo archivo (por ejemplo con `certutil -hashfile archivo.eml SHA256` en Windows) debe obtener el mismo valor, así se puede demostrar que el archivo analizado es exactamente el recibido y que no ha sido modificado. Para los archivos .msg, .mbox y .zip también está el **SHA-256 del mensaje** realmente analizado, extraído del archivo.

## 7. Indicadores

![Indicadores](05-indicators.png)

1. **Puntos**: cuánto pesa el indicador en la peligrosidad.
2. **Categoría**: Identidad, Recorrido, Autenticación, Contenido, Adjuntos o Servicios externos.
3. **Indicador**: lo que se ha encontrado, dicho de forma sencilla.
4. **Detalle**: la prueba (la cabecera, el enlace, el hash…).
5. **Detalles**: selecciona una fila para leer la explicación completa.

Los indicadores están ordenados del más grave al menos grave. El color de la fila sigue la escala de peligrosidad.

## 8. Recorrido

![Recorrido](06-route.png)

1. **#**: el orden de los saltos, del remitente al destinatario.
2. **IP** del servidor que entregó el correo al salto siguiente.
3. **Posición** y **Org / ASN**: ciudad, país y organización que gestiona la IP.
4. **Retraso** respecto al salto anterior. Un retraso negativo significa un reloj equivocado o una cabecera falsa.
5. **Detalles** del salto seleccionado: nombre declarado (HELO), DNS inverso, reputación de la IP, protocolo, cifrado TLS y el texto original de la cabecera `Received`.

Un doble clic en una fila abre el mapa. En las cabeceras el recorrido se lee de abajo arriba: EmailSnex ya lo pone en orden.

## 9. Mapa

![Mapa](07-map.png)

1. **La leyenda**: servidores del recorrido, destinatario, IP de los enlaces y otras IP encontradas en las cabeceras, con los colores de la escala de peligrosidad.
2. **El recorrido del correo** es la línea naranja. El botón de arriba con el dominio del remitente la oculta y la vuelve a mostrar.
3. **⧉** separa el mapa en otra ventana (útil con dos pantallas). **Volver a acoplar** lo devuelve a su sitio.
4. **◐** colorea los países atravesados.
5. **Un servidor**: el número es el salto, el color la peligrosidad. Clic en el punto = detalles.
6. **Detalles** del punto seleccionado.

Los demás botones: **+** y **−** acercan y alejan, **⌖** encuadra el recorrido, **⌂** vuelve a la vista inicial, **◯** muestra el mundo entero. Se arrastra con el ratón y se hace zoom con la rueda.

Para ver ciudades y organizaciones hace falta la base DB-IP (ver [Ajustes](#18-ajustes)); el mapa detallado con costas, ríos y nombres de ciudades también se descarga en Ajustes.

## 10. Grafo

![Grafo](08-graph.png)

1. **La leyenda**: el correo en el centro, el recorrido de los servidores en naranja, los elementos sospechosos en rojo. Doble clic en un nodo = abrir o cerrar sus conexiones.
2. **Los botones**: ⧉ separa el grafo en una ventana, **+** y **−** zoom, ⌂ ajusta la vista, ⟳ recalcula la disposición.
3. **Disposición**: **Orgánico**, **Circular**, **Jerárquico** (predeterminado) y **Cuadrícula**. **Reducir cruces** reordena los nodos para que se crucen menos líneas.
4. **Detalles** del nodo seleccionado.

El grafo une el correo con los servidores, los dominios (remitente, Responder a, Return-Path), los enlaces y los adjuntos: se ve enseguida qué tienen en común y adónde apunta cada cosa.

## 11. Autenticación

![Autenticación](09-auth.png)

1. **SPF**: ¿el servidor que entregó el correo estaba autorizado por el dominio del sobre (Return-Path)?
2. **DKIM**: las firmas criptográficas del dominio, con el algoritmo, las cabeceras firmadas y la verificación de la firma.
3. **DMARC**: qué pide hacer el dominio del remitente visible (De) cuando SPF y DKIM fallan, y si los dominios están alineados.
4. **ARC**: la cadena de autenticación de los servidores de reenvío (listas de correo, reenvíos automáticos).

Más abajo están los **veredictos escritos por los servidores de paso** (Authentication-Results). Sin conexión, SPF, DKIM y DMARC no se verifican de verdad: activa **Consultas DNS (en línea)** y pulsa F5.

## 12. Cabeceras

![Cabeceras](10-headers.png)

1. **Nombre** de la cabecera. Las importantes para el análisis aparecen en color.
2. **Valor**, ya decodificado (también los asuntos con acentos y emoji).
3. **Filtrar cabeceras** muestra solo las cabeceras que contienen el texto escrito.
4. **Fuente completa** abre el mensaje original tal cual.
5. **Detalles** de la cabecera seleccionada, completa.

## 13. Enlaces

![Enlaces](11-links.png)

1. **URL** de destino. Los enlaces detrás de redirecciones y rastreadores se "desenrollan" para mostrar adónde llevan de verdad.
2. **Texto visible**: lo que lee quien recibe el correo. Si muestra una dirección distinta de la URL real, es una señal fuerte de phishing.
3. **Notas**: enlaces sin cifrar, IP en lugar del nombre, dominios que imitan marcas, URL acortadas…
4. **Copiar**, **VirusTotal ↗** y **urlscan ↗** copian el enlace o abren su página en el servicio. El enlace en sí nunca se abre.
5. **Detalles** del enlace seleccionado.

## 14. Adjuntos

![Adjuntos](12-attachments.png)

1. **Nombre** declarado por el correo.
2. **Tipo real**, leído del contenido del archivo: un `.pdf.exe` se reconoce como programa de Windows.
3. **SHA-256**: la huella del archivo, para buscarla en los servicios antivirus.
4. **MalwareBazaar ↗** y **VirusTotal ↗** buscan la huella en el servicio (el archivo no se envía).
5. **Guardar…** guarda el adjunto seleccionado. Los adjuntos peligrosos reciben una extensión desactivada (`_`), así no se ejecutan con un doble clic.
6. **Detalles**: tamaño, tipo declarado y real, hashes MD5, SHA-1 y SHA-256.

## 15. En profundidad

![En profundidad](13-deep.png)

1. **Adjuntos en profundidad**: macros de Office, JavaScript y acciones en los PDF, códigos QR en imágenes y PDF, archivos comprimidos anidados y protegidos con contraseña.
2. **Firmas DKIM y cadena ARC**: quién firmó qué, con qué clave y si la firma ha caducado.
3. **Cronología**: todas las fechas del correo en orden, con zona horaria y retrasos. Fechas en el futuro o hacia atrás indican cabeceras falsas.
4. **Antigüedad de dominios y certificados**: cuándo se registraron los dominios y cuántos días antes del envío (requiere los servicios externos). Un dominio de pocos días es una señal fuerte.

Más abajo: **dominios y remitentes que imitan** marcas conocidas o los dominios a proteger (letras cambiadas, caracteres de otros alfabetos), enlaces ocultos en el HTML, formularios que envían datos, redes y alojamientos usados, la estructura del mensaje (cabeceras falsificadas, MIME malformado) y el programa de envío.

## 16. Servicios externos

**Consultar servicios** (o **Consultar ahora** en la pestaña) pide información sobre los dominios, IP, URL y hashes del correo. A los servicios se envían **solo estos indicadores, nunca el contenido del correo**.

![Servicios externos](14-intel.png)

1. **Indicador**: dominio, IP, URL o hash.
2. **Servicio**: RDAP (antigüedad del dominio), DNSBL (listas negras), VirusTotal, AbuseIPDB, abuse.ch, urlscan.io, OTX, Safe Browsing, Shodan, ipinfo.io…
3. **Resultado**: malicioso, sospechoso, limpio o desconocido.
4. **Respuesta**: el resumen de la respuesta. Doble clic = abre la página del servicio.
5. **Consultar ahora** repite la consulta.

Sin claves solo funcionan los servicios gratuitos sin registro (RDAP, DNSBL, urlscan, OTX). Las claves API gratuitas se introducen en [Ajustes](#18-ajustes). Los resultados añaden indicadores y pueden subir la peligrosidad.

## 17. DNS

![DNS](15-dns.png)

1. **DNS de los dominios**: los registros SPF, DMARC y MX y las IP de los dominios del correo y de los enlaces, y la lista de consultas realizadas.
2. Las consultas solo se hacen con **Consultas DNS (en línea)** activado. El servidor DNS y el tiempo de espera se eligen en Ajustes.

## 18. Ajustes

![Ajustes](16-config.png)

1. **Bases de ciudades y ASN de las IP · DB-IP Lite**: sin ellas el mapa queda vacío. **Descargar / actualizar** la descarga (unos 70 MB, gratis), **Elegir archivo .mmdb…** usa un archivo que ya tienes.
2. **Mapa vectorial · nivel ciudad**: **Descargar mapa** instala costas, fronteras, ríos y nombres de ciudades.
3. **Mapa oscuro** cambia los colores del mapa.
4. **Listas de reputación**: nodos Tor, rastreadores, malware, rangos cloud y Public Suffix List. **Descargar / actualizar listas** las actualiza.
5. **DNS y red**: servidor DNS, tiempo de espera, ubicación desde ip-api.com si falta la base, servicios sin clave y los **dominios a proteger** (tus dominios: EmailSnex señala a quien los imita). **Guardar** confirma.

Cada descarga empieza solo cuando pulsas el botón y se detiene con **Interrumpir**. **Abrir carpeta de datos** y **Carpeta de exportación** abren las carpetas.

![Ajustes, segunda parte](17-config-2.png)

1. **Servicios externos · claves API**: **Registrarse ↗** abre la página para crear la cuenta gratuita, **Clave API ↗** la página donde copiar la clave.
2. **Guardar claves** las guarda en `config.json`. No compartas ese archivo.
3. **Idioma · Language**: el idioma de la interfaz.
4. **Términos de uso** los vuelve a mostrar.
5. **Buscar actualizaciones** comprueba, solo cuando lo pulsas, si hay una versión nueva. No descarga nada.

## 19. Informes y exportaciones

Todos los archivos van a la carpeta de exportación, con el nombre del correo y la fecha.

- **Crear informe** crea el informe del correo abierto en dos archivos con el mismo nombre, HTML y PDF, y abre la carpeta de informes. El PDF se imprime con Edge o Chrome; sin navegador solo se crea el HTML.
- **Exportar JSON**: todos los datos del análisis, para usarlos con otros programas.
- **Exportar IOC (STIX · MISP)**: los indicadores (dominios, IP, URL, hashes, direcciones) en los formatos estándar STIX 2.1 y MISP, para importarlos en una plataforma de threat intelligence.
- **Guardar adjuntos…**: guarda todos los adjuntos en una carpeta; los peligrosos reciben una extensión desactivada (`_`).
- **Abrir la carpeta de exportación** abre la carpeta.

Los hashes del archivo del correo (MD5, SHA-1, SHA-256) también se escriben en el informe HTML y PDF (fila **Hash del archivo**), en el JSON (sección `file`) y en los IOC STIX y MISP, como objeto *file* con el nombre del correo: así el informe queda ligado al archivo original.

## 20. Comparar varios correos

**Comparar correos…** pide elegir al menos dos correos (o un archivo `.mbox`). EmailSnex los analiza todos y busca lo que tienen en común.

![Comparación](19-compare.png)

1. **Los correos** comparados, numerados, con nivel, asunto y remitente.
2. **Grupos**: los correos que probablemente pertenecen a la misma campaña.
3. **Elementos en común**: remitentes, servidores, IP, enlaces, adjuntos, texto casi idéntico, formularios, orden de las cabeceras, cabeceras falsificadas… con los números de los correos que los comparten.
4. **Informe HTML** abre el informe de la comparación, guardado en la carpeta de exportación.
5. **Exportar MISP** y **Exportar STIX** exportan los indicadores de todos los correos.

## 21. El manual

**Manual** arriba (o F1) abre esta ventana.

![Manual](21-manual.png)

1. **Buscar en el manual** (Ctrl+F): Intro va al resultado siguiente, Mayús+Intro al anterior; ▼ y ▲ hacen lo mismo.
2. **Índice**: haz clic en un capítulo para ir a él.
3. Los resultados de la búsqueda están resaltados; el actual en amarillo.

Un clic en una imagen la abre a tamaño completo. Esc vacía la búsqueda y, pulsado otra vez, cierra la ventana.

## 22. Información y licencias

Se abre con el enlace **Información y licencias** abajo a la derecha.

![Información y licencias](20-about.png)

Muestra la versión, el autor y la licencia (GNU GPL v3), los datos y componentes de terceros con sus licencias, los **Términos de uso** y el texto completo de las licencias.

La licencia es la GPL v3 con un **término adicional de atribución** (sección 7 de la GPLv3): quien redistribuya EmailSnex, modificado o no, debe conservar el nombre del autor y los avisos de copyright, y las versiones modificadas deben indicarse como tales. El botón **NOTICE** muestra el texto completo de estos términos, **Todas las licencias** abre la lista de bibliotecas, datos y servicios de terceros.

## 23. Consejos y problemas frecuentes

- **Usa el archivo original.** Un correo reenviado pierde las cabeceras de quien lo envió.
- **Las cabeceras escritas por el remitente se pueden inventar.** Solo son fiables los `Received` añadidos por los servidores de llegada, arriba del mensaje.
- **El mapa está vacío.** Falta la base de ciudades: descárgala en Ajustes.
- **SPF, DKIM y DMARC aparecen como "—".** Estás sin conexión: activa **Consultas DNS (en línea)** y pulsa F5.
- **Algunos servidores no tienen IP.** El mensaje de Detalles explica por qué: el servidor no escribió su dirección, usó un nombre interno de la red del proveedor o el nombre no existe en el DNS público.
- **No se crea el PDF.** Hace falta Edge o Chrome instalado: el informe HTML sigue ahí y se puede imprimir en PDF desde el navegador.
- **Una puntuación baja no garantiza nada.** Desconfía siempre de enlaces, adjuntos y peticiones inusuales, sobre todo de dinero o contraseñas.
