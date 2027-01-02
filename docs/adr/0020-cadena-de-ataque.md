# 0020. La cadena de ataque y los cambios fantasma

Fecha: 2026-12-30 · Estado: aceptada

Atalaya ya avisa de cada paso que da un atacante para quedarse en el servidor: un usuario nuevo, alguien que entra en
sudo, una clave de SSH, un cambio en cron ([ADR 0006](0006-foto-del-sistema.md)). Cada aviso llega suelto. Lo que no
dice es **que esos pasos van juntos**: una entrada por SSH y, en tres minutos, un usuario, sudo y una clave. Ese ritmo
no es el de una persona que administra su servidor: es el de un programa o el de una IA que ataca. Y quien recibe
cuatro avisos sueltos no siempre ve que son uno solo.

Tampoco ve lo contrario: un paso para quedarse **sin nadie conectado**. Si el atacante entra por la web, no hay
entrada por SSH, pero en algún momento tendrá que crear algo en el servidor. Si no lo ha hecho apt y no había nadie
dentro, alguien lo ha hecho a escondidas: es un cambio fantasma.

Y hay sitios para quedarse que la foto no mira: el crontab de cada usuario, las unidades de systemd o lo que se
ejecuta cuando alguien entra.

Los requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

Cuatro piezas. Las tres primeras no son de esta regla: sirven a todas, y a la del acceso por la web que vendrá
después.

### 1. Las reglas ven los eventos recientes

Hoy cada regla solo ve los eventos de su pasada (dos minutos). Una cadena dura más y se reparte entre varias.

- El analizador guarda en el estado (`eventos_recientes`) los eventos **de los tipos que importan** de la última hora:
  `ssh.entrada`, los cambios de la foto (`sistema.fichero`, `usuario`, `grupo`, `clave`, `puerto`, `nftables`),
  `fail2ban.estado` y los dos nuevos de este ADR (`sistema.sesion` y `sistema.apt`). No guarda los que llegan a miles
  (`ssh.fallo`, `nftables.paquete`) ni las medidas. La lista va en `contratos.py` (`RECIENTES`), junto a
  `TIPOS_EVENTO`.
- Como mucho **1.000 eventos**; si hay más, se quedan los más nuevos. Y como mucho 100 de una misma cuenta (sus
  entradas y sus sesiones) o de una carpeta en la que un usuario puede crear lo que quiera: el ruido de uno no echa las
  entradas de los demás. Cada uno se guarda con su tipo, momento,
  fuente, datos y país (el código de dos letras, nunca la IP: R16). Al leer el estado se vuelven a crear con
  `Evento(...)`, que los valida otra vez: un estado tocado a mano no mete nada que no cumpla el contrato.
- Las reglas los reciben en `contexto.recientes`, una tupla **solo para leer**, de los más viejos a los más nuevos,
  sin los de la pasada en curso (esos siguen llegando como siempre). Una regla no puede escribir en el estado.
- `contexto.conectados`: las sesiones abiertas según el último lote, para que una regla no tenga que reconstruirlas.
- `atalaya simular` los rellena igual, con los eventos que va leyendo.

Es un cambio del contrato de las reglas, compatible hacia atrás: una regla que no los usa sigue igual (`API` no
cambia, porque solo se añaden dos campos al contexto).

### 2. Quién está conectado y si apt estaba trabajando

El recolector, en la parte `sistema`, añade al lote:

- **Las sesiones abiertas**, con `loginctl list-sessions --no-legend` (solo la primera columna, el número) y
  `loginctl show-session <n> -p Name -p Service -p Class -p Type -p TimestampMonotonic`, con `LC_ALL=C` y sin
  entorno. De cada una solo se guardan el usuario, el servicio (`sshd`, `login`…), la clase y la hora de
  inicio (`TimestampMonotonic` más el arranque: `Timestamp` sale escrito para personas); **nunca de dónde
  viene**. Las de la clase `manager` (el `systemd --user` de cada sesión) no cuentan. Como mucho 100 sesiones.
- **Cuándo trabajó apt por última vez**: la hora de la última línea de `/var/log/dpkg.log` (leído con `O_NOFOLLOW` y
  como mucho los últimos 64 KB). Solo vale si es de root y nadie más puede escribir en él.
- **Cuándo arrancó el servidor** (`btime` de `/proc/stat`).

Igual que la foto, las sesiones solo van en el lote si han cambiado. El analizador compara y saca
`sistema.sesion` (`usuario`, `servicio`, `clase`, `cambio`: abierta o cerrada, `desde`) y, si apt ha trabajado desde
la vez anterior, `sistema.apt` (`ultima`). Estos dos eventos no avisan solos: solo los usan las reglas que los miran.

Si `loginctl` falla o no hay logind (un contenedor, un sistema sin systemd), no se sabe quién está conectado:
`contexto.conectados` es `None`, **el fantasma no avisa** y el parte dice el problema. Sin esto, cada cambio parecería
hecho sin nadie dentro.

### 3. La foto mira todos los sitios para quedarse

Además de lo que ya mira, sacado de la lista de persistencia en Linux de MITRE ATT&CK (TA0003):

| Qué | Dónde | Cómo |
| --- | --- | --- |
| cron | `/etc/cron.hourly`, `.daily`, `.weekly`, `.monthly` | Huella de cada fichero, como `/etc/cron.d` |
| El crontab de cada usuario | `/var/spool/cron/crontabs/<usuario>` | Ver abajo: sin abrirlo como root |
| Trabajos de at | `/var/spool/cron/atjobs` | Solo el nombre, el dueño, el tamaño y la fecha (`fstatat`, sin abrir) |
| Unidades de systemd del sistema | `/etc/systemd/system`, `/usr/local/lib/systemd/system` y `/etc/systemd/user` (con sus carpetas `*.wants`, `*.requires`, `*.upholds` y `*.d`) | Huella de cada fichero; los enlaces, con su destino (`readlinkat`, sin seguirlos) |
| Unidades que vienen con los paquetes | `/usr/lib/systemd/system` | Solo las que no son de ningún paquete, o las que no coinciden con lo que instaló apt |
| Unidades de cada usuario | `~/.config/systemd/user` | Como las claves: leídas con los permisos de ese usuario |
| Lo que se ejecuta al entrar | `/etc/profile`, `/etc/profile.d`, `/etc/bash.bashrc`, `/etc/environment`, `/etc/update-motd.d` | Huella de cada fichero |
| Lo que se ejecuta al entrar, de cada usuario | `~/.bashrc`, `~/.profile`, `~/.bash_profile`, `~/.bash_login`, `~/.bash_logout` | Como las claves |
| Puertas traseras del sistema | `/etc/pam.d`, `/etc/rc.local`, `/etc/udev/rules.d`, `/etc/modules-load.d`, `/etc/modprobe.d`, `/etc/ld.so.conf.d`, `/etc/apt/apt.conf.d`, `/etc/init.d`, los `system-generators` de `/etc/systemd` y `/usr/local/lib/systemd` | Huella de cada fichero |

**El crontab de cada usuario sin abrirlo como root.** La carpeta es `1730 root:crontab`: el grupo `crontab` puede
escribir en ella (el programa `crontab` tiene ese grupo). La regla del recolector dice que root nunca abre nada por su
nombre en una carpeta así. Root solo lista la carpeta; para cada nombre que sea un usuario que existe, el mismo hijo
que lee sus claves (ya sin ser root) entra con `setgroups([crontab])` y lee su propio crontab, que es suyo y `0600`. Si
el fichero no es de ese usuario, sale `inseguro`. Así se lee solo lo que el usuario ya podía leer.

**Sin cientos de avisos al actualizar Atalaya.** La foto empieza con una línea `mira <sitio>` por cada grupo de cosas
que vigila (`mira cron-usuarios`, `mira systemd`…). Si un sitio no estaba en la foto anterior, sus líneas son el punto
de partida: no avisan, y el parte dice «Atalaya vigila desde hoy: …». Sin esto, la primera foto tras actualizar
daría un aviso crítico por cada fichero de `pam.d` o de systemd.

Lo mismo vale para una carpeta que se añade a un sitio que ya se miraba. La línea de cada carpeta va siempre en la
foto, aunque no exista («ausente»), así que crearla no la convierte en punto de partida: eso sí avisa.

**Lo que no se puede leer se dice.** El hijo que lee la carpeta de un usuario tiene su uid, y ese usuario lo puede
parar. Si no contesta, o contesta algo raro, la foto lleva `~usuario/* error`: es un aviso y un paso, y sus ficheros no
salen como desaparecidos. De las unidades de cada usuario se miran 200 como mucho; si hay más, se dice.

**Ficheros de cada usuario.** Salen como `sistema.fichero` con la ruta `~usuario/.bashrc` (o
`~usuario/.config/systemd/user/x.service`); el crontab, como `~usuario/crontab`.

**Lo que dejó apt no es un fantasma.** dpkg guarda la huella MD5 de cada fichero que instala
(`/var/lib/dpkg/info/*.md5sums`) y de cada fichero de configuración (`Conffiles` en `/var/lib/dpkg/status`). Si un
fichero vigilado coincide con la de su paquete, la línea de la foto lo marca (`apt`), y el evento
`sistema.fichero` gana el campo `apt` (1 o 0). `/var/lib/dpkg/info` ocupa decenas de MB: no se recorre en cada pasada.
El recolector guarda en su carpeta (de root, `0700`) un índice de las rutas vigiladas con su paquete y su MD5, y solo
lo rehace cuando cambia `/var/lib/dpkg/status`. Una unidad de
`/usr/lib/systemd/system` que coincide con su paquete ni siquiera va en la foto: son cientos y cambian con cada
actualización. Los enlaces, en cambio, van siempre en la foto aunque sean de un paquete: dpkg no guarda a dónde
apuntan, y reapuntar un alias (por ejemplo `sshd.service`) a una unidad propia es una forma de quedarse. Y la marca
solo vale para un fichero de root que nadie más puede escribir, sin setuid ni setgid: un `pam.d/sshd` con el contenido
de Debian pero escribible por todos no es «lo de apt», y un cambio de dueño o de permisos nunca se disculpa por apt. MD5 está roto para buscar dos ficheros que choquen entre sí, pero no para crear uno con la huella de un
fichero que ya existe (segunda preimagen). Lo que sí puede hacer un atacante que ya es root es cambiar la huella en el
registro de dpkg. Por eso la marca sola no basta: apt tiene que haber trabajado en los 15 minutos anteriores, y lo más
grave (`/etc/sudoers`, `/etc/sudoers.d`, `/etc/cron.d`, `/etc/crontab` y `/etc/ld.so.preload`) sigue siendo crítico
aunque lleve la marca.

**Sin el índice de dpkg**, `/usr/lib/systemd/system` no se mira en esa pasada (`sin-indice`): si no, sus cientos de
unidades saldrían como nuevas. El problema sale en el parte, y el analizador guarda lo último que vio de esa carpeta: lo
que alguien añada mientras falta el índice avisa cuando vuelve.

**La foto espera a dpkg.** Mientras dpkg instala, los ficheros están a medio cambiar y el índice aún no tiene sus
huellas nuevas: cada uno daría un aviso falso. Si hay un proceso llamado `dpkg` (`/proc/<pid>/comm`) con el uid
real y el efectivo de root (`/proc/<pid>/status`), la foto de esa pasada no se hace. `/proc/<pid>/exe` no sirve: sin
`CAP_SYS_PTRACE`, `atalaya-sistema` no puede leerlo en un proceso de root. Un atacante sin ser root no puede
fingirlo: un proceso suyo que se llame `dpkg` no es de root. Y uno que ya es root puede hacer cualquier cosa. Como mucho espera 30 minutos; después se hace igual, con el problema «dpkg lleva
más de 30 minutos trabajando».

**El grupo `crontab`, solo para el crontab.** El hijo que lee los ficheros de un usuario hoy no lleva ningún grupo
extra. Para su crontab lleva también `crontab`, y nada más.

Los cambios en los sitios nuevos son **críticos**, como los de cron y sudoers. Con apt recién terminado:

- lo que lleva la marca `apt` solo va en el parte (menos lo más grave, de arriba);
- lo que un paquete cambia sin huella es **urgente**, no crítico: el enlace que activa una unidad de
  `/usr/lib/systemd/system` y los `/etc/pam.d/common-*`, que escribe `pam-auth-update`;
- los demás avisos sueltos dicen que apt estaba trabajando, pero solo si apt puede hacer algo así. En una clave, un
  grupo con poder o la carpeta de un usuario, esa frase tranquilizaría sin motivo.

**Lo que se crea en masa es un solo aviso.** Cualquiera con una cuenta puede crear miles de ficheros en
`~/.config/systemd/user` o en la cola de at, y tapar con ellos los avisos de verdad. Con más de 5 cambios en una hora en
una de esas carpetas sale un resumen crítico, como mucho uno cada hora. En la cadena y en el fantasma, cada carpeta de
esas es un solo paso.

**Un nombre raro no calla a los demás.** Si una regla falla con un evento, se le vuelven a dar de uno en uno y solo se
pierde ese; el parte lo dice.

### 4. La regla `cadena`

Usa los eventos recientes. Un **paso para quedarse** es cualquiera de estos:

- un usuario nuevo, o con otro uid o shell;
- alguien que entra en un grupo con poder;
- una clave de SSH nueva o cambiada;
- un cambio en un fichero vigilado (no cuenta lo que desaparece: borrar no es quedarse; y un cambio
  de contenido en `/etc/passwd`, `/etc/shadow`, `/etc/group` o `/etc/gshadow` no cuenta si en la misma foto hay un
  evento de usuario o de grupo que lo explica: crear una cuenta es un paso, no cinco. Sin ese evento, o con otros
  permisos, sí cuenta: la contraseña de root escrita a mano es un paso);
- un puerto nuevo abierto a la red;
- una tabla de nftables cambiada o borrada;
- fail2ban parado.

**No es un paso lo que explica apt**, si ha trabajado en los 15 minutos anteriores: un usuario nuevo sin shell, un
fichero con la marca `apt`, el enlace que activa una unidad de un paquete, `common-*` de pam, `/etc/group` y
`/etc/gshadow`, un puerto que se abre o fail2ban que para. Así, un `apt install` hecho a mano no es una cadena. La hora
sola no basta: apt no crea usuarios con shell, ni los mete en sudo, ni pone claves, ni toca la carpeta de nadie.
Tampoco son pasos los `.bashrc` que `useradd` copia de `/etc/skel` en la misma foto que crea al usuario: van al parte.

**Cadena tras entrar.** Una entrada por SSH (o una sesión que empieza) y, en los `minutos` siguientes (15 por
defecto), `pasos` o más (2 por defecto). Cada paso es del usuario que entró el último en los `minutos` anteriores. Si
ese usuario ha entrado varias veces, sus pasos cuentan juntos: abrir una conexión por paso no esquiva la cadena. Los
pasos repetidos (el mismo fichero cambiado dos veces) cuentan una vez. Da un aviso **crítico**:

```text
Posible ataque en marcha: entrada de deploy y 3 pasos para quedarse en 4 minutos
Hora de la entrada: 2026-12-30T11:02:10 (desde Rumanía, con contraseña)
- 11:03 Usuario nuevo: soporte
- 11:04 soporte ahora está en el grupo sudo
- 11:06 Clave de SSH nueva de soporte
Este ritmo es el de un programa o un ataque automatizado, no el de una persona.
Qué hacer ya: corta la sesión (loginctl terminate-session), bloquea la cuenta y revisa los pasos de arriba.
```

Su clave lleva la entrada y el número de pasos. Vuelve a avisar, con la lista entera, al llegar a 4, 8 y 16 pasos;
no en cada uno. Así un ataque que da cincuenta pasos manda cuatro avisos, no cincuenta.

**Fantasma.** Un paso para quedarse cuando, a la vez:

- no hay ninguna sesión abierta (ni en este lote ni en el anterior);
- no ha habido ninguna entrada por SSH en los `minutos` anteriores;
- no es algo que explique apt (lo de arriba);
- el servidor no acaba de arrancar (los 10 primeros minutos no cuentan: cloud-init crea usuarios y claves sin nadie
  conectado).

Da un aviso **crítico**: «Cambio sin nadie conectado: Usuario nuevo: soporte». Dice por qué es raro y que lo más
probable es que alguien haya entrado por la web o por un servicio.

**Opciones**, en `[regla.cadena]`:

| Opción | Por defecto | Para qué |
| --- | --- | --- |
| `minutos` | 15 | La ventana, de 5 a 60 |
| `pasos` | 2 | Cuántos pasos tras entrar hacen una cadena, de 2 a 10 |
| `fantasma` | sí | «no» en servidores que se cambian sin sesión (Plesk, Puppet…) |
| `fantasma_ignorar` | vacío | Rutas (con `*`) cuyos cambios sin sesión no avisan |
| `usuarios_de_confianza` | vacío | Cuentas que hacen cadenas a propósito (Ansible); sus pasos siguen avisando sueltos |

Los avisos sueltos **siguen como hoy**. La cadena va además de ellos, no en su lugar: si esta regla fallara, o el
atacante fuera lento, no se pierde nada.

### Comprobado en el laboratorio

En los dos servidores (Debian 13 y Ubuntu 26.04), con el paquete instalado y la unidad real `atalaya-sistema` en su
caja:

- loginctl funciona dentro de la caja: la foto trae la sesión abierta (usuario, servicio, clase, desde), sin IP.
- La primera foto 2 no dio ningún aviso: lo de los sitios nuevos entró como línea base y el día apuntó «vigila desde
  hoy: cron, systemd, entrar, puertas». La foto marcó 28 y 54 ficheros como de apt.
- **Cadena:** entrando como el usuario de prueba, un guion creó un usuario, lo metió en sudo y le puso una clave en un
  segundo. Salió un aviso `cadena.ataque` crítico con todos los pasos, además de los sueltos de siempre.
- **Fantasma:** con `systemd-run`, un fichero nuevo en `/etc/cron.d` sin nadie conectado (y `minutos = 5` para no
  esperar un cuarto de hora). Salió «Cambio sin nadie conectado: Ha aparecido /etc/cron.d/prueba-fantasma».
- **apt sin sesión:** el laboratorio no tiene red, así que se instaló con `systemd-run` un paquete de prueba hecho a
  propósito, que crea un usuario del sistema y un fichero en `/etc/cron.d`. Ni cadena ni fantasma: el fichero salió
  con la marca « apt» (solo al parte) y el usuario, con su aviso suelto y la frase de que apt estaba instalando.
- La prueba enseñó dos cosas que se arreglaron: borrar el usuario de prueba daba una cadena (lo que desaparece y los
  ficheros de cuentas contaban como pasos), y el aviso de un usuario nuevo de apt no decía que apt estaba trabajando.

Tras los cambios de la revisión se repitió en los dos servidores: actualizar el paquete no dio ningún aviso; un
`useradd -m` solo, su aviso suelto y ninguna cadena; un fichero en `/etc/sudoers.d` desde otra conexión, la cadena de 2
pasos; y 30 unidades de golpe en la carpeta de un usuario, un único aviso. El fantasma no se repitió.

Después se quitó todo lo de prueba (usuarios, paquete, ficheros, unidades y la configuración de 5 minutos) y
`atalaya comprobar` quedó sin nada mal en los dos.

## Por qué

- **El ritmo es la señal.** Una persona tarda en crear un usuario, darle sudo y poner una clave; un programa lo hace en
  segundos. Juntar los pasos es lo único que distingue un ataque automatizado de un administrador, y es lo que pide el
  plan.
- **Quien entra por la web no deja entrada por SSH.** El fantasma es la otra cara: no hace falta saber por dónde entró,
  basta con ver que algo ha cambiado sin nadie dentro.
- **Los eventos recientes son para todas las reglas.** La regla del acceso por la web (una shell bajo el servidor web
  y, después, un usuario nuevo) y las de cada cliente necesitan lo mismo. Hacerlo una vez, validado por el contrato,
  es más seguro que dejar que cada regla guarde lo suyo.
- **Sin apt, el fantasma daría avisos falsos cada noche**: las actualizaciones automáticas crean usuarios del sistema
  y tocan `pam.d` o `update-motd.d`. Las huellas de dpkg dicen exactamente qué es de apt, sin fiarse de la hora.

## Alternativas descartadas

- **Que el analizador saque un evento «cadena» ya hecho.** Más sencillo, pero la lógica queda dentro del analizador
  y la regla de la web tendría que repetirla.
- **Una memoria propia para cada regla.** Cada regla, también las de terceros, escribiría lo que quisiera en el
  estado: validar que no mete una IP ni crece sin límite es mucho más difícil que validar eventos.
- **auditd o inotify.** Dirían qué proceso hizo cada cambio, al momento. Pero son una pieza más corriendo como root
  todo el tiempo y con muchas reglas que mantener ([ADR 0006](0006-foto-del-sistema.md)). Con la foto cada minuto basta
  para ver el ritmo.
- **Leer `/run/systemd/sessions/` directamente.** Es lo que usa `loginctl` por dentro, pero cada fichero empieza con
  «This is private data. Do not parse.»: su forma puede cambiar en cualquier versión.
- **`who` o `/run/utmp`.** No ven las sesiones sin terminal (`scp`, `sftp`, `ssh servidor orden`), que es justo como
  trabaja un programa.
- **`loginctl --json`.** No trae ni el servicio ni la hora de inicio, y no existe en las versiones de systemd de
  Debian 12 y Ubuntu 24.04.
- **Fiarse de la hora de apt para todo.** Un atacante que actúe mientras corren las actualizaciones pasaría por apt.
  Por eso hacen falta las dos cosas: la hora y que el cambio sea de los que hace apt.

## Compromiso

- Quien crea un usuario y, en la misma foto, cambia la contraseña de otra cuenta tiene un paso menos en la cadena: el
  cambio de `/etc/shadow` lo «explica» el usuario nuevo. El aviso suelto de shadow sale igual. Arreglarlo del todo
  pide un evento por cuenta (cuándo cambió su contraseña); queda para más adelante.
- La foto se hace cada minuto: la hora de cada paso es la de la foto que lo vio, no la exacta. El ritmo se mide en
  minutos, no en segundos.
- Un atacante que entre y espere más de `minutos` entre cada paso no hace cadena. Sus pasos siguen avisando sueltos,
  como hoy.
- Un fantasma hecho durante una sesión de otra persona no es fantasma: si el administrador está conectado, no se puede
  saber quién hizo el cambio sin auditd.
- `loginctl show-session -p` existe en todas las versiones, pero en el laboratorio solo se ha probado con systemd 257
  (Debian 13) y 259 (Ubuntu 26.04).
- El estado crece hasta 1.000 eventos (unos 300 KB como mucho), dentro de su límite de 8 MB.
- Mientras dpkg trabaja (como mucho 30 minutos) no hay foto: un cambio hecho en ese rato se ve al acabar.
- La foto mira más ficheros: unos cientos más por minuto, todos pequeños.
- Un atacante que ya es root puede cambiar el registro de dpkg y esperar a que apt trabaje: un cambio suyo en
  `pam.d` iría entonces solo al parte. En sudoers y cron, no. Contra root no hay defensa completa dentro del servidor.
- Un usuario sin shell o un puerto nuevos, justo después de apt, no suman a la cadena. Sus avisos sueltos salen igual.
- Si Ansible trabaja con el administrador conectado, la cadena sale a nombre del administrador y dice que los pasos
  pueden ser de Ansible. Callarla dejaría que un atacante se escondiera detrás de la cuenta de confianza.
- Los enlaces de `/etc/rc?.d` no se miran: apuntan a `/etc/init.d`, que sí.
- Todo lo que hace Docker en el cortafuegos tras una entrada cuenta como un solo paso
  ([ADR 0025](0025-cortafuegos-con-docker.md)).
- Quien use Plesk, Puppet o Ansible sin sesión tendrá que apagar el fantasma o decirle qué ignorar.
