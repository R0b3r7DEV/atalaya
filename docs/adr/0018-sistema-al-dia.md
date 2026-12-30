# 0018. Avisar si el servidor no está al día

Fecha: 2026-12-30 · Estado: propuesta

Atalaya avisa cuando alguien ataca o cuando alguien se ha quedado dentro. Pero muchos ataques entran porque el
servidor no está al día: un fallo con parche desde hace meses, un núcleo actualizado que nunca se cargó, o una versión
que ya no recibe parches. Instalar y olvidarse es lo normal: mucha gente no sabe que hay que actualizar, o cree que se
hace solo. Con agentes de IA, esos fallos se encuentran y se explotan antes que nunca.

Hoy Atalaya no lo mira. Este ADR añade un aviso **antes** del ataque: el servidor no tiene puestos los parches de
seguridad, y lleva así días.

En el laboratorio se vio que las fechas que deja apt no sirven para esto. `update-stamp` y `pkgcache.bin` se ponen al
día aunque `apt update` falle: los dos servidores llevaban dos días sin internet y esos ficheros decían «hoy». La
fecha que sí sirve es la del campo `Date:` del `InRelease` de seguridad: la pone el servidor de Debian o de Ubuntu, y
va firmada.

Los requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

### Qué se mira

El recolector, en la parte `sistema` (root, en su unidad aislada, [ADR 0012](0012-unidades-de-systemd.md)), lo
mira una vez cada hora (`[medidas] actualizaciones_cada`, `1h`) y lo deja en el lote con las medidas
([ADR 0011](0011-cpu-y-disco.md)):

| Dato | De dónde sale |
| --- | --- |
| Actualizaciones pendientes, de seguridad y otras | `apt-get -s -qq -o Debug::NoLocking=1 dist-upgrade`, como `nobody`. `-s` solo simula: no instala ni bloquea nada. De seguridad, las que salen de una suite que acaba en `-security` (`Debian-Security:12/oldstable-security`, `Ubuntu:24.04/noble-security`) |
| Cuándo se descargó la lista de seguridad | El campo `Date:` del `InRelease` (o `Release`) más nuevo de una suite `-security`, en `/var/lib/apt/lists`. Si no hay ninguna, el servidor no tiene fuente de parches de seguridad |
| Actualizaciones automáticas | Que esté `/usr/bin/unattended-upgrade`, que `apt-config dump` (como `nobody`) no diga `APT::Periodic::Unattended-Upgrade "0"` y que el temporizador `apt-daily-upgrade.timer` esté activado y no enmascarado |
| Reinicio pendiente | Un núcleo en `/boot/vmlinuz-*` más nuevo que el que corre (`uname -r`), del mismo tipo (`-generic`, `-cloud-arm64`…), o `/run/reboot-required`. Desde cuándo: la fecha del fichero |
| Fin del soporte | La fecha de `/usr/share/distro-info/<sistema>.csv` (paquete `distro-info-data`) para la versión de `/etc/os-release`: en Debian, el fin del LTS; en Ubuntu, el de la versión de servidor sin ESM |

| Servicios con librerías viejas | `/proc/<pid>/maps`: una librería del sistema (`.so`) marcada como `(deleted)`, o el programa mismo (`/proc/<pid>/exe`). Por servicio de systemd (`/proc/<pid>/cgroup`); las sesiones de los usuarios no cuentan. Lo mira su propia unidad, cada hora (ver abajo) |

Cada dato es independiente: si uno no se puede saber (un servidor sin `distro-info-data`, apt que falla), falta ese y
sale un problema en el parte, pero los demás llegan.

### Qué se avisa

Una regla nueva, `al_dia`, con un aviso URGENTE por cada problema. Cada uno tiene su grupo de cupo
([ADR 0017](0017-cupo-de-avisos.md)) y una clave con la semana: llega en cuanto se ve y, si sigue igual, se recuerda
**una vez por semana**. El parte diario lo dice siempre, en una línea.

| Aviso | Cuándo (opción y valor por defecto) |
| --- | --- |
| «Hay 12 actualizaciones de seguridad sin instalar desde hace 5 días» | Pendientes de seguridad durante `dias_seguridad` (2) |
| «El servidor no descarga la lista de actualizaciones de seguridad desde hace 9 días» | `dias_lista` (7); o no hay ninguna fuente de seguridad |
| «Hace falta reiniciar: el núcleo 6.12.130 lleva 8 días instalado sin usarse» | `dias_reinicio` (7) |
| «Las actualizaciones automáticas de seguridad están apagadas» | `automaticas` (sí: avisar) |
| «Debian 12 se queda sin soporte el 2028-06-30» | `dias_soporte` (90) antes del final, o si ya ha pasado |
| «nginx.service sigue usando una versión vieja de libc.so.6 tras actualizar» | `dias_servicios` (1), con la orden para reiniciarlo (o, si es systemd o dbus, reiniciar el servidor) |

Cada aviso explica, en pocas palabras y sin dar nada por sabido, qué pasa y qué hacer, con las órdenes exactas
(`sudo apt update && sudo apt upgrade`, `sudo dpkg-reconfigure -plow unattended-upgrades`, reiniciar en un momento
tranquilo…).

Cuánto tiempo llevan pendientes las de seguridad lo sabe el analizador: guarda en su estado desde cuándo hay alguna
(`seguridad_desde`), y lo borra cuando no queda ninguna. apt no lo dice.

### Servicios con librerías viejas: su propia unidad

Al poner un parche de glibc u OpenSSL, apt cambia los ficheros, pero los servicios que ya corrían siguen con la
versión vieja en memoria, la que tiene el fallo, hasta que se reinician. El servidor parece al día y no lo está. El
núcleo lo dice en `/proc/<pid>/maps`: la librería sale como `(deleted)`. Es lo que mira `needrestart`.

Leer `/proc/<pid>/maps` de un proceso de otro usuario, o con más permisos, exige `CAP_SYS_PTRACE`. En el laboratorio,
sin él no se ve ninguno de los servicios que importan (nginx, sshd, fail2ban, systemd). Pero ese permiso deja leer
también la memoria y el entorno de los procesos (`/proc/<pid>/mem`, `environ`), con contraseñas o claves dentro. Por
eso va en una unidad propia, `atalaya-procesos`, con el mínimo:

- **Solo `CAP_SYS_PTRACE` y `CAP_CHOWN`** (el grupo del lote). Sin `CAP_DAC_READ_SEARCH`: no lee ningún fichero
  ajeno. La foto del sistema, que lee `/etc/shadow`, sigue sin este permiso.
- **Sin ptrace ni `process_vm_readv`** (`SystemCallFilter=~@debug`), sin red (`PrivateNetwork=yes`) y sin `/home`.
- **El código solo abre `maps`, `exe` (el enlace) y `cgroup`**, nunca `mem` ni `environ`. Los nombres que salen pasan
  una lista cerrada de caracteres: un usuario puede cargar un fichero con el nombre que quiera.
- **Cada hora** (y a los 10 minutos de arrancar), como mucho 10.000 procesos y 4 MB de cada `maps`.
- **R16 también en los nombres.** Una instancia puede llevar una IP (`autossh@10.0.0.1.service`); se guarda solo su
  plantilla (`autossh@.service`) y el aviso propone reiniciar todas sus instancias. El analizador rechaza el lote si
  aun así llega una.
- **`atalaya simular` lo mira también**, para decir lo mismo que dirá la pasada.

Comprobado en el laboratorio: un servicio de prueba como `nobody` que carga una copia de libz desde `/usr/lib`,
borrada después (como deja apt la vieja tras un parche). La unidad, dentro de su caja, la ve; el lote la lleva, el
analizador la apunta y, con `dias_servicios = 0`, `simular` deja el aviso urgente con su orden.

### Una vez por semana: `repetir` en el contrato `Aviso`

El freno no repite un aviso antes de `repetir_tras` (1 hora, como mucho 1 día). Pero esta regla mira el estado del
servidor en cada pasada, y un servidor sin parches lo sigue estando una hora después: llegaría el mismo aviso cada
hora. Por eso el `Aviso` tiene otro campo opcional, `repetir` (en segundos, de 0 a 30 días):

- Con `repetir`, el freno apunta hasta cuándo no se manda otra vez esa clave (`recordados`, en el estado del
  analizador). Entre medias no se manda, ni se cuenta como repetido: no ha vuelto a pasar nada.
- La clave cambia cuando el problema vuelve a empezar: la de los parches lleva el día en que empezaron a faltar; la
  del reinicio, el núcleo. Si se arregla y vuelve a pasar, llega enseguida, sin esperar a la semana.
- Sin `repetir` (0), todo sigue como hasta ahora. La API de módulos sigue siendo la 1.

## Por qué

- **Es lo que más ataques evitaría.** Los demás avisos llegan cuando el atacante ya está; este, antes.
- **Para quien no sabe que tiene que mirarlo:** un correo claro, con lo que hay que hacer, una vez por semana. Si
  cada día llegara el mismo, se acabaría ignorando. El parte diario lo dice siempre, para quien sí lo lee.
- **Con días de margen, para que no avise en servidores bien llevados.** Con `unattended-upgrades`, un parche de
  seguridad puede pasar horas pendiente entre la descarga de la lista y la instalación. Dos días no los pasa nunca
  si todo funciona.
- **`apt-get -s` y no leer la base de dpkg a mano.** Comparar versiones, dependencias, paquetes nuevos (un núcleo con
  otro nombre)… es lo que hace apt, y equivocarse daría falsos «al día». Es la forma que usan herramientas de
  monitorización conocidas (el `check_apt` de Nagios) y no necesita red ni root.
- **Como `nobody`, sin red y con tiempo máximo.** apt es un programa grande para el proceso de root: se lanza con
  ruta fija, argumentos fijos, sin intérprete de órdenes, con el entorno vacío (`LANG=C`), sin los privilegios del
  recolector, 2 minutos como mucho y 4 MB de salida como mucho. La unidad ya no deja conectar a nada.
- **La fecha firmada de la lista y no las del disco:** es la única que dice si de verdad llegó una lista nueva.
- **Con las medidas, y no con un lote propio:** es el mismo tipo de dato (cómo está el servidor ahora) y ya tiene
  validación estricta en el analizador. Lo único nuevo es que se mira cada hora y no cada 5 minutos: apt tarda 0,2 s,
  pero usa unos 120 MB.

## Alternativas descartadas

- **Leer `/var/lib/update-notifier/updates-available`.** Solo existe en Ubuntu, en inglés, y lo escribe otro programa
  cuando quiere.
- **Comparar las versiones nosotros, con la base de dpkg y las listas.** Mucho código delicado que apt ya hace bien.
- **Avisar cada día, o en cada pasada (con `repetir_tras`).** Es ruido, y el ruido hace que se ignoren también los
  avisos de ataques.
- **Que la regla recuerde a quién ha avisado.** Las reglas no tienen estado: es lo que las hace fáciles de probar y
  de escribir para cada cliente. El freno ya guarda cuándo se mandó cada aviso; `repetir` solo le dice cuánto
  esperar.
- **Dar `CAP_SYS_PTRACE` a la unidad de la foto, o adivinar sin leer `maps`.** Lo primero juntaría en un proceso
  los dos permisos más fuertes (leer `/etc/shadow` y la memoria de los demás). Lo segundo (los procesos que
  arrancaron antes de actualizar glibc) no sabe qué librerías usa cada uno: avisaría de más y de menos.
- **Instalar las actualizaciones nosotros.** Atalaya vigila y avisa; no cambia el sistema. Para instalarlas ya está
  `unattended-upgrades`, y el aviso dice cómo activarlo.
- **Consultar en internet los fallos de cada versión (CVE).** Sacaría información del servidor (R16 y el espíritu de
  «nada sale del servidor») y necesitaría red. Lo que dice la lista de seguridad de la distribución es suficiente.

## Compromiso

- **Solo Debian y Ubuntu con apt**, como todo Atalaya hasta ahora. Otro gestor de paquetes sería otra fuente.
- **Lo que no esté en una suite `-security` no cuenta como de seguridad**, aunque lo sea (un repositorio de terceros,
  o una corrección que Debian publica en `-updates`). Sale en el parte como «otras».
- **La tabla de fin de soporte es tan nueva como `distro-info-data`.** Si no está instalado, ese aviso no existe.
- **`atalaya-procesos` tiene `CAP_SYS_PTRACE`.** Si alguien consiguiera ejecutar código en esa unidad, podría leer
  la memoria de los procesos. Lo que lee es poco y del núcleo (`/proc`), y la unidad no tiene red ni puede escribir
  fuera de `/var/lib/atalaya`. Se apaga con `[medidas] actualizaciones = no` o desactivando su temporizador.
- **El recolector de root lanza un programa más** (apt-get y apt-config). Va como `nobody`, sin red y con el
  aislamiento de la unidad; aun así, es más código que corre en el servidor. Se puede apagar con
  `[medidas] actualizaciones = no`.
