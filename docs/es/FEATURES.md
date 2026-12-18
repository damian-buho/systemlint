<!--
SPDX-FileCopyrightText: 2026 Damián Búho <damian.buho@proton.me>
SPDX-License-Identifier: AGPL-3.0-only
-->

<!-- textlint-disable terminology,common-misspellings -->

[English](../FEATURES.md) · [Українська](../uk/FEATURES.md)

# Características

## Características del proyecto

### En cada pipeline y en cada panel

- JSON, SARIF 2.1.0 y el textfile de node-exporter llevan los mismos hallazgos, así el escaneo de código, Prometheus y Alertmanager ven lo mismo que una persona. Ver [salidas](../how-to/outputs.md).
- Una GitHub Action analiza la raíz de una imagen de contenedor sin ejecutarla y sube SARIF con un resumen del trabajo. Ver [CI](../how-to/ci.md).
- Cada tipo de fallo tiene su propio código de salida, así un pipeline distingue un host con fallos de un conjunto de reglas roto o una entrada ilegible.

### Recolectar una vez, juzgar en cualquier lugar

- Recolectar los hechos y juzgarlos son pasos separados: guarda un documento de hechos de un host y júzgalo después contra cuantas políticas quieras, en otra máquina, más tarde, sin acceso al host. Ver [recolectores](../how-to/collectors.md).
- La misma ejecución analiza un host en vivo, un sistema de archivos raíz montado con `--root` o el entorno de una imagen de contenedor con `--image-config`, así una imagen de referencia se revisa antes de publicarse.
- Los recolectores se ejecutan en paralelo y cada archivo, comando y respuesta tiene un límite de tamaño y de tiempo, así un montaje NFS muerto o un registro enorme nunca detiene la ejecución.
- Un documento guardado recuerda cuándo se recolectó: los hechos que caducan, como los procesos en ejecución, expiran y sus reglas informan `Not run` en lugar de juzgar el host de ayer.
- `systemlint facts diff OLD NEW` compara dos documentos guardados ruta por ruta e imprime lo añadido, lo quitado o lo cambiado, ignorando lo que cambia en cada ejecución (identificadores de proceso, uso de los montajes, la tabla de procesos), con `--format json` para máquinas y salida 1 si hay diferencias.
- `systemlint facts query PATH` imprime lo que vincula una ruta de regla, con `*` tomando cada clave, desde un documento de hechos guardado o desde una ejecución en vivo que recolecta solo lo que toca la ruta, así un documento de 14 000 líneas se lee ruta por ruta.

### El host y cada contenedor en una sola ejecución

- `--containers` encuentra cada contenedor en ejecución, incluidos los anidados, y revisa cada uno desde dentro con sus propios espacios de nombres, etiqueta de AppArmor y capacidades, así un contenedor se juzga tal como se ejecuta. Ver [contenedores](../how-to/collectors.md#containers).
- Un hallazgo compartido por muchos contenedores es un solo bloque que los nombra, y los contenedores de una misma imagen se juzgan como uno.
- Un archivo que falla y que el contenedor nunca cambió se atribuye a su imagen, con el paso de construcción que lo arregla, mientras que uno cambiado en ejecución es deriva propia del contenedor.
- Las revisiones exclusivas del host, como el kernel, el cargador de arranque y el hardware, se apartan dentro de los contenedores en lugar de fallar allí.

### Ajustes juzgados como los aplica el programa

- A OpenSSH se le pregunta por sus propios ajustes efectivos, una vez de forma global y una vez por cuenta, así se encuentra un bloque `Match` que vuelve a activar el acceso por contraseña para un usuario, sin un analizador de configuración al que engañar. Ver [sshd](../how-to/sshd.md).
- Las concesiones de sudo y los `Defaults` vienen del propio sudo, tanto el sudo clásico como sudo-rs, con inclusiones, alias y grupos resueltos, y se informa de una línea de sudoers que sudo omite en silencio por estar rota.
- Las pilas de PAM, `login.defs`, la calidad de contraseñas y los límites de recursos se leen en el orden y con la precedencia que usan sus bibliotecas, así la línea que gana es la línea juzgada. Ver [autenticación](../how-to/auth.md).
- Los ajustes del kernel y las listas de bloqueo de módulos vienen de `sysctl` y `modprobe` cuando se ejecutan, y de sus directorios de fragmentos en el mismo orden en caso contrario, así una imagen montada se juzga como el host arrancado.
- Un ajuste de `sysctl.d` se juzga contra lo que mantiene el kernel en ejecución, y un patrón con `*` contra cada clave con la que coincide, así una línea de endurecimiento que nunca surtió efecto es un hallazgo y no un archivo que se lee como aplicado. Ver [services](../how-to/services.md#sysctl).
- El modo de un archivo de registro se juzga según lo que lo recrea: un registro que logrotate reabrirá con permisos seguros no es un hallazgo, lo es su regla de rotación.

### Permisos de archivos que importan, no cada bit

- Los archivos que conceden root, guardan hashes de contraseñas o claves del host, o están en el `PATH`, se reservan a root, y también se revisa cada directorio por encima de un programa con set-user-ID, pues un directorio padre escribible equivale a un programa escribible. Ver [archivos](../how-to/files.md).
- El directorio personal de cada usuario, `~/.ssh` y las claves autorizadas se revisan desde fuera: un archivo de claves escribible por todos, una RSA corta o una clave DSA, un directorio personal al que otros pueden entrar.
- Se nombran los montajes que respetan los bits set-user-ID, los archivos de dispositivo o los programas donde cualquier usuario puede escribir, tanto en `/etc/fstab` como tal como están montados ahora.
- Las cuentas se revisan en conjunto en `passwd`, `shadow` y `group`: un segundo root, un nombre o ID repetido, una cuenta sin contraseña.

### Cada hallazgo es real

- Una regla falla solo ante un riesgo, nunca por la mera presencia: la unidad generada de un snap, el propio entorno de una imagen de contenedor o una ruta de solo lectura propiedad de root son normales para su dueño y no dan aviso. Ver [el libro de reglas](../how-to/rule-book.md).
- Lo que la ejecución no pudo revisar dice por qué: `Not run` nombra el privilegio que faltó, `Unknown` significa que falta un hecho que debería existir, y un programa que no está instalado simplemente no es nada que revisar.
- Un conjunto de reglas nombra los hosts para los que está escrito, así en cualquier otro host sus reglas responden no aplicable y quedan fuera de la calificación. Ver [reglas](../how-to/rules.md).
- Donde un estándar admite que un host puede necesitar algo, la regla lo deja en paz: un módulo del kernel en uso, overlay donde se ejecutan contenedores, squashfs donde se usan snaps, nunca se piden bloqueados.
- Un procedimiento que ningún hecho puede probar es una regla manual, listada para que una persona la revise y nunca contada como superada.

### Arreglos que hace por sí mismo, con las herramientas que los gestionan

- `systemlint fix` aplica los arreglos que imprime un informe, en el host en vivo o en el sistema de archivos raíz de una imagen con `--root`, y pregunta antes; una segunda ejecución no cambia nada. Ver [remedios](../how-to/rules.md#remedies).
- Cada arreglo pasa por la herramienta que gestiona el ajuste: `sysctl --load` tras un fragmento, `visudo --check` antes de instalar una línea de sudoers, `systemctl mask`, `dockerd --validate` antes de reiniciar Docker.
- Un arreglo solo quita acceso: borra bits de permiso, da un archivo a root, comenta una línea que concede acceso o bloquea un módulo, así un conjunto de reglas que no escribiste nunca puede abrir el host.
- Una línea editada desde el análisis, un módulo del kernel en uso y la única clave autorizada de una cuenta se dejan intactos, así un arreglo nunca te deja fuera.

### Endurecimiento del kernel y la CPU, según lo informa el kernel en ejecución

- Los fallos de CPU que el kernel en ejecución informa como no mitigados, y los ajustes del kernel que entregan a usuarios sin privilegios disposiciones de memoria, direcciones del kernel o superficie de ataque adicional, son cada uno un hallazgo.
- Los módulos del kernel de sistemas de archivos, protocolos y dispositivos poco comunes que se cargan bajo demanda se encuentran a partir de los módulos incluidos para cada kernel instalado, y se informa de un controlador USB que confía en cada dispositivo nuevo. Ver [módulos del kernel](../how-to/services.md#kernel-modules).
- Las reglas de auditoría se juzgan por lo que registran, en disco y cargadas, no por la redacción de un estándar, así una regla equivalente escrita de otra manera pasa. Ver [reglas de auditoría del kernel](../how-to/services.md#kernel-audit-rules).
- AppArmor no cargado, un menú de GRUB que cualquiera puede editar, un shell de rescate que no pide contraseña y los volcados de memoria de programas privilegiados son cada uno un hallazgo.

### Lo que el host expone a la red

- Los sockets que escuchan más allá del loopback se asocian con los servicios que responden a cualquiera que los alcance, como la API sin cifrar de Docker, memcached sobre UDP o `cups-browsed`, con el programa que mantiene cada puerto. Ver [sockets en escucha](../how-to/services.md#listening-sockets).
- El cortafuegos se juzga por lo que hace, no por lo que dice: las cadenas de nftables se siguen a través de cada salto para saber si algo enviado al host se descarta alguna vez, y se nombra un ufw instalado pero apagado.
- Un servicio del sistema que escucha en un puerto que el kernel puede asignar a una conexión saliente se detecta antes de que ambos choquen en el arranque.
- Redis y MongoDB abiertos sin contraseña, una comunidad SNMP que cualquiera adivina, Postfix que revela a extraños qué direcciones existen, y los servidores telnet, rsh, TFTP y NIS son cada uno un hallazgo.
- Con `--network`, se pregunta a los servidores de nombres si resuelven para este host y se obtienen certificados para detectar caducidad y confianza rota, con tiempos de espera, reintentos y proxies tomados del entorno. Ver [sondeos de red](../how-to/collectors.md#network-probes).

### Hallazgos que leen una persona, un pipeline y un lector de pantalla

- Cada regla que falla es un bloque con su nivel, una puntuación de 0.0 a 9.9, su título, por qué importa, cada sujeto afectado y un arreglo en pasos numerados, el peor primero. Ver [reglas](../how-to/rules.md).
- Una calificación de S a F y un recuento por fila cierran la ejecución, y separan las reglas que aún puedes activar de las que no tienen nada que juzgar en el host.
- `--plain` imprime una línea separada por tabuladores por hallazgo, para `grep`, `awk` y lectores de pantalla, y el color nunca lleva el significado por sí solo y se apaga con `NO_COLOR`, `TERM=dumb` o una tubería.
- Los recuentos y tamaños se agrupan y se escalan como los escribe la configuración regional del lector.
- `check --baseline PREVIOUS` marca cada hallazgo como `new` o `unchanged` por su huella SARIF y cuenta los corregidos en una fila `Baseline` del resumen, y `--fail-on new` falla solo ante regresiones, para CI sobre una imagen que empieza con hallazgos conocidos.

### Secretos y código inyectado en cada entorno

- Se buscan en los entornos de archivos del sistema, archivos de unidad, servicios en ejecución, contenedores e imágenes credenciales, inyección de código con `LD_PRELOAD`, verificaciones TLS desactivadas y una entrada vacía o relativa en `PATH`. Ver [entornos](../how-to/env.md).
- Cada valor se sustituye por un hash con clave antes de llegar a un complemento, al documento de hechos o al informe, así un escaneo nunca copia un secreto a ninguna parte.
- Las contraseñas en texto plano en `~/.netrc`, la confianza `.rhosts` que respeta un rsh instalado y las configuraciones legibles de PostgreSQL, Squid y CUPS se informan cada una donde otros usuarios pueden alcanzarlas.

### Discos que fallan y sistemas de archivos llenos antes de que tumben el host

- Los discos se juzgan por sus propias comprobaciones de salud: fallos y desgaste SMART de NVMe y ATA, matrices RAID por software que perdieron un miembro, errores de dispositivo de Btrfs y sensores de temperatura cuya alarma está activada.
- Los sistemas de archivos casi llenos, las tablas de archivos y de IO asíncrona del kernel cerca de su límite, y los ajustes de memoria virtual que bloquean a los escritores o agotan la memoria antes de tiempo se informan antes de que falle la siguiente escritura.
- Los servicios que aún ejecutan código que una actualización reemplazó en disco, las actualizaciones que solo surten efecto tras un reinicio y las unidades fallidas se listan con el servicio que hay que reiniciar. Ver [servicios en ejecución](../how-to/services.md#running-services).
- La sincronización horaria apagada o sin servidor indicado, y un diario que no conserva nada entre reinicios, se detectan antes de que fallen los registros y los certificados.

### Reglas que citan los estándares que cumplen

- Las reglas llevan como etiquetas los controles de CIS Ubuntu Linux 26.04, DISA STIG, CIS Controls v8, NIST SP 800-53 y 800-171, PCI DSS 4, ISO 27001:2022, HIPAA y las líneas base de dev-sec, así `--tags cis`, `--tags 'cis-ubuntu-26.04:5.2.*'` o `--tags pci-dss` ejecuta un estándar o una de sus secciones. Ver [reglas](../how-to/rules.md).
- Una regla que coincide con una prueba de Lynis la nombra, así un equipo que viene de Lynis conserva sus puntos de referencia.
- Donde dos estándares se contradicen, como la rotación forzada de contraseñas frente a NIST SP 800-63B, la ejecución informa un conflicto y no hace fallar al host por ninguno, y `--prefer 'cis-ubuntu-26.04:*'` permite que un estándar gane cada conflicto. Ver [estándares en conflicto](../how-to/rule-book.md#conflicting-standards).
- Un umbral que elige un estándar toma por defecto el número de ese estándar y cambia con `--var`, y una exención con fecha de caducidad silencia un hallazgo que aceptas hasta que vence de nuevo.

### Seguro de ejecutar como root en un host en el que no confías

- Cada ruta se lee dentro de la raíz que se revisa, así un enlace simbólico de una imagen no confiable nunca puede hacer que el escaneo lea los archivos del propio host.
- Cada complemento es un programa estático separado que solo convierte en hechos los bytes que leyó el núcleo; no abre ningún archivo, no ejecuta ningún comando y no toca la red. Ver [protocolo](../how-to/protocol.md).
- Los complementos, recolectores y conjuntos de reglas se cargan solo desde directorios propiedad de root o tuyos y escribibles por nadie más, y un recolector escrito en línea en un archivo de configuración no puede ejecutar un comando.
- Nada sale del host salvo que `--network` lo pida.

## Heredado de B19 / Ubuntu

### Caché APT persistente entre compilaciones

- Las cachés de paquetes e índices de APT sobreviven entre compilaciones mediante montajes de caché de BuildKit, con clave por serie de Ubuntu y arquitectura.
- Las compilaciones repetidas reutilizan los paquetes descargados en lugar de volver a descargarlos.
- Proxy opcional de caché APT en LAN, se activa con `M6E_APT_CACHE_HOST`.

### Gestión de procesos de servicio con enrutado de logs (b19-exec)

- Los procesos de larga duración (demonios, servidores) tienen stdout y stderr enrutados automáticamente a través del logger estructurado.
- Cada señal llega al servicio exactamente una vez, así `docker stop` lo termina de forma elegante y se conservan sus últimas líneas de log.
- Los niveles de log de los flujos stdout y stderr se configuran de forma independiente.
- Varios demonios comparten un contenedor: cada línea lleva la etiqueta de su demonio, se detienen en orden inverso al de arranque y un demonio obligatorio que falla detiene el contenedor para que actúe la política de reinicio.
- El modo passthrough entrega el log propio del servicio al recolector byte a byte, así los parsers hechos para ese demonio siguen coincidiendo.

### Descargas de artefactos con caché y verificación de integridad (b19-fetch)

- Todas las descargas externas pasan por una caché de tres niveles: directorio local `.fetch/`, caché persistente de BuildKit y luego upstream vía aria2c con hasta 16 conexiones.
- Verificación SHA-512 opcional en cada nivel; un hash que no coincide provoca caída al siguiente nivel en lugar de fallo.
- El modo offgrid bloquea todas las descargas por completo, fallando rápido con un error claro si se produce un fallo de caché.
- Admite un proxy de near-cache para compilaciones solo-LAN que pasan por un proxy de caché.

### Ejecución de comandos temporizada con informe de fallos (b19-run)

- Cualquier comando puede envolverse para obtener medición automática del tiempo transcurrido e informe de éxito o fallo.
- La salida correcta solo es visible en niveles de verbosidad mayores; la salida de fallo siempre se muestra.
- En modo debug, la salida del comando se transmite en vivo en lugar de almacenarse en búfer.

### Inicialización de una sola vez (bootstrap.d)

- Las tareas de configuración únicas (migraciones de base de datos, creación del usuario administrador, init de directorios) se ejecutan solo en el primer arranque del contenedor.
- Idempotencia automática: los scripts completados no vuelven a ejecutarse jamás, ni siquiera entre reinicios del contenedor.
- Los scripts fallidos se reintentan en el siguiente arranque; los exitosos quedan bloqueados.
- El estado puede resetearse limpiando un volumen, lo que dispara un re-bootstrap completo.
- Las imágenes derivadas añaden sus propios scripts de init dejándolos caer en un directorio.

### Hooks de compilación modulares (build.d)

- Toda la lógica de compilación de la imagen vive en scripts de shell numerados en lugar de comandos `RUN` inline en el Dockerfile.
- Los hooks se organizan en fases `pre/on/post` y se autodescubren por el nombre de etapa pasado a `build-stage`.
- El ámbito reservado `always/{pre,post}` enmarca cada etapa, se llame como se llame, de modo que la configuración transversal se escribe una vez en lugar de por etapa.
- Los hooks heredables se propagan a las imágenes derivadas automáticamente vía superposición de capas de Docker: las derivadas obtienen gratis la lógica de compilación del padre.
- Los hooks no heredables se limpian tras su ejecución para evitar que se filtren en etapas posteriores.

### Autoridades de certificación comprometidas desconfiadas antes que upstream

- Los certificados listados por huella SHA-256 se eliminan del almacén de confianza del sistema durante la construcción, antes de que la distribución publique su propia corrección.
- Una sola lista sirve a todo el linaje de imágenes, y `b19-ca-distrust bundle` recorta con ella cualquier paquete PEM incluido.
- Incluye la desconfianza de los intermedios de eMudhra cuyas claves privadas pueden recuperarse (octubre de 2026), junto con sus firmas cruzadas y raíces.
- Las imágenes derivadas añaden huellas con una variable o un archivo, y `B19_CA_DISTRUST_ENABLED=false` desactiva el recorte. [Guía](https://codeberg.org/b19/ubuntu/src/branch/main/docs/how-to/use-ca-distrust.md)

### Detección automática del número de CPUs (NUMPROCS)

- Las CPUs disponibles se detectan automáticamente con la downward API de Kubernetes, cgroups v2 o `nproc` como respaldo.
- El recuento detectado está disponible como `NUMPROCS` durante toda la compilación y el runtime, y se usa para compilación paralela, renderizado de plantillas y ejecución de tests.
- Elimina los recuentos de jobs hardcodeados y garantiza un paralelismo consistente entre Docker, Kubernetes y CI.

### Gestión declarativa de dependencias (b19-deps)

- Los metadatos de dependencias externas (URL, versión, hash SHA-512) se guardan como archivos de texto plano, completamente separados de los scripts de compilación.
- Admite descargas específicas por arquitectura, series multiversión y rutas de componentes anidadas.
- Las dependencias se autodescubren al parsear el Makefile: añade archivos al directorio correcto y la compilación los recoge sin declaraciones manuales.
- `make fetch` predescarga todo para compilaciones offline; los cambios de versión disparan un re-fetch y una actualización de hashes automáticos.

### Sistema de arranque conectable (entrypoint.d)

- Cada arranque de contenedor pasa por una secuencia de hooks numerados: configuración de señales, carga de secretos, detección de CPU, validación de puertos, renderizado de plantillas, bootstrap y arranque del servicio.
- Los comandos ad hoc (`docker run img command`) saltan automáticamente parte de la cadena de arranque y se ejecutan directamente.
- Tanto los hooks individuales como el entrypoint completo pueden omitirse en runtime mediante variables de entorno, sin reconstruir la imagen.
- Las imágenes derivadas sobrescriben un único hook (slot 5000) para lanzar su servicio; todo lo demás se hereda.

### Conmutadores de funcionalidades para todos los subsistemas

- Cada subsistema mayor (entrypoint, healthchecks, bootstrap, tests, secrets, validación de puertos, i18n, shell hooks) puede desactivarse en runtime mediante variables de entorno.
- Los hooks individuales del entrypoint, del bootstrap y de las comprobaciones de salud pueden omitirse por nombre sin desactivar el subsistema entero.
- No hace falta reconstruir la imagen: los conmutadores son solo de runtime.

### Monitorización de estado integrada (healthcheck.d)

- Healthcheck nativo de Docker heredado por todas las imágenes derivadas sin configuración extra, más una respuesta de liveness aparte para Kubernetes: una dependencia lenta solo saca el contenedor de la rotación, y solo un proceso muerto lo reinicia.
- Las comprobaciones de salida son opcionales: un contenedor que nunca llega a internet no lleva ninguna comprobación que un tercero pueda hacer fallar, mientras que uno cuyo trabajo es internet se marca como no disponible en cuanto el exterior desaparece.
- Funciona igual sin conexión que en línea: las comprobaciones de salida se retiran automáticamente en modo offgrid.
- Añadir una comprobación es dejar caer un script en un directorio, no escribir configuración de Docker.
- Las comprobaciones pesadas o con límite de peticiones se ejecutan cada hora en segundo plano, de modo que un escaneo lento nunca agota el tiempo del healthcheck ni consume un límite de peticiones.

Consulte [use-healthcheck.d](https://codeberg.org/b19/ubuntu/src/branch/main/docs/how-to/use-healthcheck.d.md) para la lista de comprobaciones, la numeración de slots y la configuración.

### Salida de shell multilingüe (b19-i18n)

- Todos los mensajes de log y la salida de scripts orientados al usuario son traducibles vía GNU gettext.
- Trae de fábrica inglés, español (`es_CL`) y ucraniano (`uk_UA`).
- Las imágenes derivadas heredan automáticamente todas las traducciones del padre; solo las cadenas nuevas o sobrescritas necesitan traducción.
- Las traducciones se compilan en tiempo de compilación sin coste en runtime.

### Seguimiento del linaje de la imagen

- Cada imagen registra sus metadatos de compilación (namespace, proyecto, versión, imagen base) en un archivo de linaje durante la compilación.
- Las imágenes derivadas encadenan el linaje de su padre, produciendo una cadena de procedencia completa desde la base hasta la actual.
- Toda la cadena de linaje se registra al arrancar (verbosidad debug) y puede leerse del archivo en cualquier momento, lo que facilita rastrear a partir de qué se construyó un contenedor en ejecución.

### Logging estructurado con filtro por nivel (b19-log)

- Toda la salida del contenedor pasa por un logger con niveles y cuatro umbrales: error, warn, info, debug.
- Los mensajes por debajo de la verbosidad configurada se descartan silenciosamente, manteniendo limpios los logs de producción.
- Los colores autodetectan el soporte del terminal y respetan `NO_COLOR=1`.
- Encauzable: la salida de comandos puede enrutarse a través del logger para aplicar filtrado por nivel y tags.
- `B19_LOG_FORMAT=json` convierte cada línea en un objeto JSON que una canalización de logs lee sin parser; las líneas propias del servicio también se convierten en campos, y la línea original se conserva junto a ellos.

### Contenedor sin privilegios de root por defecto

- El contenedor se ejecuta como usuario sin privilegios de root (`ubuntu`, UID/GID 1000) con todos los archivos de runtime en propiedad de ese usuario.
- Una compilación en dos etapas separa la instalación del sistema a nivel root de la configuración del runtime a nivel de usuario.
- La identidad del usuario es configurable en tiempo de compilación, y un arranque opcional como root la reasigna al usuario del host para que los montajes bind conserven su propietario.

### Soporte de compilación y runtime aislados de internet (air-gapped/offline)

- Una única variable de entorno (`B19_OFFGRID_MODE=Y`) corta todo acceso a internet en tiempo de compilación y en runtime.
- En compilación: se bloquean las descargas, se saltan las actualizaciones de APT y se saltan los keyscans de SSH. Todos los artefactos deben provenir de los niveles de caché.
- En runtime: las comprobaciones de estado de red se saltan automáticamente con resultado saludable, así los contenedores permanecen en verde en redes aisladas.
- Las listas de paquetes APT pueden capturarse como snapshot e inyectarse para compilaciones de imagen totalmente offline.
- Los servicios de LAN (proxies de caché, registros) siguen siendo accesibles: offgrid bloquea internet, no toda la red.

### Inyección de overlays en runtime

- Se pueden inyectar archivos de configuración o datos al arrancar el contenedor estableciendo en `B19_OVERLAY` el nombre de un directorio.
- El contenido del overlay se copia recursivamente a la raíz del contenedor, sobrescribiendo los archivos existentes; no hace falta reconstruir la imagen.
- Se omite en modo inmutable, impidiendo la modificación en runtime de imágenes bloqueadas para producción.

### Imagen base reproducible (fijada por digest)

- La imagen base de Ubuntu está fijada por digest SHA-256, no por tag, lo que garantiza compilaciones deterministas.
- Admite varias series de Ubuntu (resolute, noble, jammy) seleccionables en tiempo de compilación.
- Los mirrors de APT son configurables por arquitectura para mirrors de LAN o entornos aislados.

### Validación de puertos

- Todas las variables de entorno `*PORT*` se validan al arrancar contra la lista de puertos prohibidos de WHATWG y contra los puertos privilegiados (\<1024).
- Detecta temprano configuraciones erróneas como `HTTP_PORT=22`, antes de que el servicio falle en silencio.
- Puede desactivarse en runtime sin reconstruir la imagen.

### Familia unificada de runners del ciclo de vida

- Ocho runners de hooks numerados cubren el ciclo de vida completo del contenedor: arranque, healthchecks, tests, bootstrap, hooks de compilación, benchmarks, reports y sesiones de shell.
- Todos los runners comparten el mismo patrón: deja caer un script numerado en un directorio y se autodescubre y ejecuta.
- Los scripts de distintas capas de imagen se mezclan: los hooks upstream y los derivados coexisten sin conflicto.
- Cada runner tiene semántica de fallo a medida: abortar ante error (entrypoint, bootstrap), continuar y contar fallos (healthchecks, tests), tener siempre éxito (reports).

### Autocarga de secretos de Docker (secrets)

- Los archivos de secretos de Docker se autodescubren y convierten en variables de entorno al arrancar.
- Los nombres de archivo en notación de puntos se mapean a variables de entorno en mayúsculas (`b19.npm.registry_host` se convierte en `B19_NPM_REGISTRY_HOST`).
- Los secretos requeridos pueden declararse por nombre; el contenedor se niega a arrancar si falta alguno.
- Las variables de entorno existentes tienen precedencia sobre los valores derivados de secretos.
- Los secretos también están disponibles en sesiones de shell interactivas y en healthchecks.
- Los secretos no UTF-8/binarios (claves, blobs DER, tarballs comprimidos con gzip) **no** se exportan como variables de entorno: Bash los trunca en el primer NUL y los bytes sueltos hacen fallar a cualquier herramienta que lea el entorno como UTF-8 (p. ej., `minijinja --env`, usado para plantillar configuraciones). Permanecen en disco en `/run/secrets/<name>` para lecturas basadas en archivo — que, de todos modos, es la única forma correcta de consumir un secreto binario.

### Hooks de shell interactivo (shell.d)

- Las sesiones `docker exec bash` cargan automáticamente los secretos de Docker y cualquier hook personalizado añadido por las imágenes derivadas.
- Los hooks se mezclan vía superposición de capas de Docker, así que la configuración de shell heredada y la específica del proyecto coexisten.

### Gestión elegante de señales

- El PID 1 es `catatonit -g`, que recoge los procesos zombi y reenvía señales a todo el grupo de procesos.
- Un conjunto configurable de señales Unix (TERM, INT, HUP, USR1, USR2, etc.) se captura y reenvía a cada proceso de servicio, que se detienen en orden inverso al de arranque.
- `docker stop` termina limpiamente el servicio sin procesos huérfanos ni pérdida de señales.

### Plantillas de configuración Jinja2 (minijinja-cli)

- Renderizado de plantillas compatible con Jinja2 tanto en tiempo de compilación como al arrancar el contenedor.
- Deja caer un archivo `.j2` en cualquier parte del directorio de la aplicación; se descubre en tiempo de compilación y se renderiza en cada arranque con todas las variables de entorno disponibles.
- El renderizado en runtime es paralelo y automático: las imágenes derivadas lo obtienen sin configuración alguna.
- Funciona con la raíz en solo lectura: las plantillas se renderizan en el tmpfs `/run/b19`, y si falta ese tmpfs el arranque se detiene en lugar de servir valores de compilación.

### Framework de tests integrado (test.d)

- Los tests se ejecutan dentro del contenedor en marcha vía `make test` o `docker exec`.
- Espera automáticamente a que pasen los healthchecks antes de ejecutar.
- Sin dependencia de ningún framework de tests: los tests son scripts de shell simples con códigos de salida, y una comprobación fallida indica qué esperaba y qué encontró.
- Admite plantillas Jinja2 en los tests, útil para afirmar en runtime valores fijados en compilación.
- Continúa ante fallos e informa del recuento total; nunca oculta resultados parciales.

### Nada se cuelga para siempre

- Cada paso de arranque, prueba y comando puntual tiene un límite de tiempo, así que una herramienta bloqueada falla de forma visible en lugar de detener un despliegue o una ejecución de CI.
- Las descargas estancadas se abortan, mientras que las lentas de cualquier tamaño se completan.
- Una llamada inestable puede reintentarse con espera progresiva con una sola opción, sin escribir un bucle a mano.
- Un reinicio opcional convierte un servicio atascado en estado no saludable en un contenedor que la política de reinicio recupera.

Consulta [use-timeouts](https://codeberg.org/b19/ubuntu/src/branch/main/docs/how-to/use-timeouts.md) para las opciones, los valores por defecto y cómo cambiarlos.

### Herramientas de utilidad preinstaladas

- `fd` para búsqueda de archivos, `minijinja-cli` para renderizado de plantillas.
- `aria2c` para descargas multiconexión, `catatonit` como PID 1 para recoger zombis.
- Herramientas de compresión paralela: `pbzip2`, `pigz`, `pixz`.
- Herramientas gettext para la compilación de i18n, `cURL` para operaciones de red.

### Rutas XDG Base Directory

- Las rutas XDG estándar (`XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`) se establecen bajo el directorio home de la aplicación.
- Todas las rutas son escribibles por el usuario sin privilegios de root, sin escalada de privilegios.
<!-- textlint-enable -->
