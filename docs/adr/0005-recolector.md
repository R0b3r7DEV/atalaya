# 0005. El recolector y las rutas que no se escapan

Fecha: 2026-12-28 · Estado: aceptada

El recolector es la única pieza que corre como root. Lee los registros, los copia tal cual en un lote para el
analizador y no interpreta nada (R1). Este ADR fija cómo sigue los ficheros, cómo deja los lotes y cómo se asegura
de que ninguna ruta lo lleva adonde no debe (R12). Los requisitos R1 a R23 son los del
[modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

### R12 por capas: que la clase entera de ataque sea imposible

Una lista de rutas prohibidas nunca está completa: el 2026-12-28 se coló `//etc/shadow`. Por eso no se depende de
ella, sino de cuatro capas. Cada una basta por sí sola para los casos que cubre, y la siguiente frena lo que se le
escape a la anterior:

1. **Lista de permitidas.** Solo se puede vigilar un fichero dentro de `/var/log`. La ruta se normaliza (barras
   repetidas, `.` y `..` fuera) antes de comparar. Las prohibidas (`/home`, `/root`, `/etc/shadow`…) quedan como
   segunda comprobación. Ampliar la lista para un cliente, si hace falta, será con su propio ADR.
2. **Abrir sin seguir ningún enlace.** La ruta se abre carpeta a carpeta desde `/`, con `O_NOFOLLOW` en cada paso
   y `dir_fd` para el siguiente (`abrir_sin_enlaces`). Lo que se ha comprobado es exactamente lo que se abre: un
   enlace simbólico en cualquier punto del camino hace fallar la apertura. No hace falta `realpath`, porque no se
   resuelve ningún enlace.
3. **Enlaces duros.** Un fichero con más de un nombre (`st_nlink > 1`) se rechaza: podría ser `/etc/shadow` con otro
   nombre dentro de `/var/log`. `atalaya comprobar` ([ADR 0013](0013-atalaya-comprobar.md)) avisa si
   `fs.protected_hardlinks` está desactivado, que es lo que impide a un usuario crear esos enlaces a ficheros que no
   son suyos.
4. **Que lo impida el núcleo de Linux.** La unidad de systemd del recolector solo ve lo que necesita
   (`TemporaryFileSystem=` y `BindReadOnlyPaths=` para `/var/log`, `InaccessiblePaths=` para el resto). Si las tres
   primeras capas fallaran, `/home` o `/etc/shadow` ni siquiera existirían para el proceso. Para que sea así, la foto
   y las medidas van en otra unidad ([ADR 0012](0012-unidades-de-systemd.md)).

**Por qué importan las capas 2 y 3 aunque solo se vigile `/var/log`:** en Ubuntu 26.04, `/var/log` es
`root:syslog 0775` (comprobado en el laboratorio el 2026-12-29). El usuario `syslog`, y quien comprometa rsyslog,
puede crear ficheros y enlaces dentro. La lista de permitidas sola no basta: dentro de `/var/log` también puede haber
un enlace a `/etc/shadow`.

**Para estar al día:** cada técnica nueva de rutas o enlaces que aparezca se añade como prueba al catálogo
(`tests/recolector/test_rutas.py`). Un generador de variantes en las pruebas combina barras, puntos, enlaces
simbólicos y duros, y comprueba que ninguna da acceso a un fichero secreto. En cada hito se revisan CWE-22 y CWE-59,
los avisos de herramientas parecidas (fail2ban, logrotate) y lo que llegue por SECURITY.md.

### El recolector no carga módulos ni lee lo que no le toca (R19)

El recolector lee la configuración con el mismo código que el resto (`atalaya.nucleo.config`), pero solo las claves
que le tocan: de cada `[entrada.*]`, `tipo`, `fuente` (solo el nombre, para el lote), `ruta` y `unidad`. Lo demás no
lo valida y no carga ningún módulo para hacerlo: eso lo hacen el analizador y `atalaya config`. Así el proceso de
root nunca ejecuta código de un módulo, ni siquiera de uno de Atalaya.

### Cómo sigue un fichero

- **Por dispositivo, inodo y posición.** El estado guarda, por entrada, el `st_dev`, el `st_ino` y hasta dónde ha
  leído. En cada pasada lee desde ahí hasta el último salto de línea; una línea a medias se deja para la siguiente.
- **La primera vez, desde el final.** Al empezar a vigilar un fichero no se lee su historia: Atalaya avisa de lo que
  pasa desde que vigila.
- **Rotación.** Si el inodo ha cambiado, se busca el anterior en `<ruta>.1` (logrotate con `delaycompress`, lo normal
  en Debian y Ubuntu), se acaba de leer y se empieza el nuevo desde el principio. Si el fichero ha encogido, se ha
  vaciado: se empieza desde el principio.
- **Límites (R6):** 20 MB por entrada y pasada, 64 MB por lote. Lo que no cabe se lee en la siguiente pasada; no se
  pierde mientras siga en el fichero.

### Cómo deja un lote

1. Crea una carpeta nueva en la suya (`/var/lib/atalaya/recogida`, root 0700) con un fichero por entrada, las líneas
   en bruto, y un `lote.json` con lo que hay dentro (versión, momento, y por entrada: fuente, bytes, líneas, si se
   cortó o rotó).
2. Pone el grupo `atalaya` y los permisos con `fchown` y `fchmod` sobre cada descriptor.
3. La mueve de una vez con `os.rename` a la carpeta compartida (`/var/lib/atalaya/entrada`, `root:atalaya 2770`),
   con `dir_fd` de las dos carpetas y un nombre que no se puede adivinar (`lote-<fecha>-<aleatorio>`). El recolector
   nunca abre nada dentro de la compartida (R9, R10): solo cuenta cuántos lotes hay.
4. Si el analizador no los va recogiendo y hay más de 30 lotes sin leer, no deja más y no avanza la posición: los
   registros esperan en su sitio y el disco no se llena. El parte diario deja de llegar (R23).

El estado del recolector se guarda en su carpeta con `escribir_atomico`. Nunca lee nada que escriba el analizador
(R13).

### Cómo recoge de journald

- `journalctl --output=json --output-fields=MESSAGE,_COMM,_UID,_PID,_SYSTEMD_UNIT --unit=<unidad>
  --cursor-file=<cursor>.nuevo`, con ruta fija (`/usr/bin/journalctl`), argumentos en lista, sin intérprete de
  órdenes y cada opción como `--opción=valor`. Entorno mínimo (sin paginador ni colores) y 60 s como mucho.
- El recolector copia la salida tal cual (R1). Quien la interpreta es la fuente `ssh_journald`, en el analizador, y
  solo cuenta un registro si lo dicen los campos que pone journald (`_COMM` sshd o sshd-session y `_UID` 0): un
  `logger -t sshd` de un usuario tiene otro `_COMM` y otro `_UID` (R3).
- **El cursor, después del lote:** journalctl escribe en una copia (`<cursor>.nuevo`), que pasa a ser la buena con
  `os.replace` cuando el lote ya está en la carpeta compartida. La primera vez, `--lines=1` solo deja el cursor al
  final. Si no hay cursor (se ha perdido, o en la primera pasada no había nada que leer), se sigue desde la hora de la
  primera pasada (`--since=@<segundos>`). journalctl no admite `--since` con `--cursor-file` desde systemd 257, así que
  el cursor sale del campo `__CURSOR` de la última línea. Es la única excepción a «copiar tal cual»: solo esa línea,
  solo ese campo, que pone journald, y solo si tiene su forma.
- **R6:** lo que pasa de 20 MB se cuenta («descartados N bytes») y se descarta por líneas enteras, pero journalctl
  termina y el cursor avanza: un ataque enorme no atasca al recolector.

### En los siguientes

La foto del sistema (usuarios, claves, sudo, puertos, nftables) tiene su propio [ADR 0006](0006-foto-del-sistema.md).
La capa 4 está en las unidades de systemd ([ADR 0012](0012-unidades-de-systemd.md)), comprobada en el laboratorio.

### Probado en el laboratorio (2026-12-29, lab-ubuntu)

- Primera pasada desde el final; después, intentos reales de SSH en el lote, leídos por `ssh_authlog` (OpenSSH 10,
  `sshd-session`), sin el nombre de los usuarios inexistentes (R8).
- Rotación real con logrotate (`delaycompress`): la línea de justo antes de rotar, del fichero viejo en
  `auth.log.1`, y la de justo después, del nuevo, en el mismo lote, con la nota «rotado».
- Un enlace a `/etc/shadow` dentro de `/var/log`: rechazado al abrir y anotado en el lote; `//etc/shadow` y
  `/var/log/../etc/shadow` en la configuración: rechazados con su fichero y su línea.

### Probado en el laboratorio (2026-12-29, lab-debian)

- Debian 13 sin `auth.log`, solo journald (systemd 257, OpenSSH 10): intentos reales de SSH en el lote, leídos por
  `ssh_journald`.
- Un `logger -t sshd "Accepted publickey for root…"` de un usuario normal no llega ni al lote (no es de la unidad),
  y la fuente lo rechazaría igualmente por `_COMM` y `_UID`.
- `journalctl --rotate`: el cursor sigue valiendo y no se pierde nada.

## Por qué

- **Lista de permitidas antes que de prohibidas:** una de prohibidas falla con cada variante que nadie apuntó; una
  de permitidas no necesita conocer las variantes. Es el criterio que ya se usa para los tipos de evento.
- **Carpeta a carpeta con `dir_fd`:** `realpath` y después `open` dejan un hueco entre las dos llamadas para cambiar
  un enlace (una carrera, CWE-367). Abrir sin seguir enlaces no deja ese hueco. `openat2` con
  `RESOLVE_NO_SYMLINKS` haría lo mismo en una llamada, pero no está en la biblioteca estándar de Python.
- **Empezar por el final y no perder nada después:** leer la historia entera la primera vez llenaría el primer parte
  de avisos viejos. A partir de ahí, ni una línea se salta.
- **Lotes en vez de un fichero que crece:** el analizador ve un lote completo o ninguno, y el recolector no tiene que
  saber qué ha leído el analizador.

## Alternativas descartadas

- **Solo la lista de prohibidas, ampliándola con cada variante:** es lo que falló con `//etc/shadow`.
- **`realpath` y comprobar la ruta real:** deja una carrera entre la comprobación y la apertura.
- **inotify:** avisa de los cambios al momento, pero el recolector corre cada pocos minutos con un temporizador de
  systemd, y un proceso de root siempre despierto es más superficie. Para los avisos basta la pasada.
- **Leer también los `.gz` rotados:** más código y un descompresor procesando datos del atacante como root. Con
  `delaycompress`, `<ruta>.1` basta para no perder líneas en una rotación.

## Compromiso

- **Solo `/var/log`:** una aplicación con los registros en otra parte (`/srv/app/logs`) tendrá que escribirlos en
  `/var/log` o esperar al ADR de las excepciones.
- **Un fichero con dos nombres no se vigila**, aunque sea legítimo. Es raro en `/var/log`.
- **Sin `delaycompress`**, una rotación entre dos pasadas puede perder las últimas líneas del fichero viejo. La guía
  de instalación lo dirá.
- **Si el analizador está parado, los lotes se acumulan hasta 30** y después se espera. Con pasadas cada 2 minutos son
  unos 60 minutos de margen antes de dejar de recoger.
