# 0006. La foto del sistema

Fecha: 2026-12-29 · Estado: aceptada

Un atacante que entra quiere quedarse: crea un usuario, se mete en `sudo`, deja su clave en un `authorized_keys`,
abre un puerto o toca el cortafuegos. Nada de eso deja por fuerza una línea en los registros. La foto del sistema
lo ve comparando el estado de ahora con el anterior. La hace el recolector, porque hace falta ser root para leer
`/etc/shadow` o `sudoers`, y la interpreta el analizador, que avisará de cada cambio. Los requisitos R1 a R23 son
los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

### Qué lleva la foto

Un texto (`foto.txt` en el lote) con una línea por cosa vigilada, siempre en el mismo orden: dos fotos del mismo
sistema son iguales byte a byte.

| Línea | De dónde sale | Qué guarda |
|---|---|---|
| `huella <fichero> <sha256> <dueño> <permisos>` | `/etc/passwd`, `group`, `shadow`, `gshadow`, `sudoers`, `ssh/sshd_config`, `crontab`, `ld.so.preload` y los ficheros de `sudoers.d`, `ssh/sshd_config.d` y `cron.d` | Solo la huella, el dueño y los permisos. Nunca el contenido. |
| `usuario <nombre> <uid> <gid> shell\|sin-shell` | `/etc/passwd` | Cuentas que existen (R8); sin el campo de comentario. |
| `grupo <sudo\|admin\|wheel> <gid> [<miembro>]` | `/etc/group` y el grupo principal de cada usuario | Quién tiene poder. |
| `clave <usuario> <fichero> <sha256> <dueño> <permisos>` | `~/.ssh/authorized_keys` y `authorized_keys2` de cada usuario | Solo la huella, leída como ese usuario. |
| `puerto <tcp\|udp> <número> local\|red` | `/proc/net/tcp`, `tcp6`, `udp`, `udp6` | Si escucha solo en local o en la red. Nunca la dirección. |
| `nftables <familia> <tabla> <sha256>` | `nft -s list ruleset` | Una huella por tabla, sin contadores. |

En vez de la huella puede ir `ausente`, `inseguro` (enlace, enlace duro, tubería, carpeta que es un enlace),
`sin-acceso`, `grande` o `error`. El analizador también avisa de esos cambios. La lista de ficheros va en el código
y la configuración no la amplía (R12, R19).

### Las claves, con los permisos de su dueño

Las carpetas de los usuarios son justo donde un usuario puede preparar una trampa al root: un `authorized_keys` que
es un enlace a `/etc/shadow`, una carpeta `.ssh` que apunta a `/root/.ssh`, una tubería que cuelga a quien la lee o
una carrera entre comprobar y abrir. Las capas 2 y 3 de R12 ya frenan eso, pero aquí se va un paso más allá: **por
construcción, la foto solo puede leer lo que el usuario ya podía leer.**

- Por cada usuario con carpeta, un proceso hijo deja de ser root (`setgroups([])`, `setgid`, `setuid`) y comprueba
  que lo ha conseguido antes de abrir nada. Después abre carpeta a carpeta con `O_NOFOLLOW` y rechaza lo que no es
  un fichero normal con un solo nombre, como en el resto del recolector.
- Al cambiar de usuario, el núcleo marca al hijo como no volcable: ese usuario no puede depurarlo para cambiar su
  respuesta. Aun así, el padre la valida entera (una línea por fichero, con un formato cerrado) y, si no contesta
  en 5 segundos (una carpeta en FUSE, por ejemplo), lo mata.
- No hay excepción a R12: el recolector, como root, nunca abre ni lee nada dentro de `/home`. Solo mira con
  `lstat` si existe la carpeta del usuario, para no lanzar un proceso por cada cuenta de servicio sin carpeta.

### Cuándo se manda

La foto se hace en cada pasada, pero solo va en el lote si ha cambiado desde la última que se mandó, o si hace
`cada` (un día, por defecto) que no se manda. Así sirve también de latido (R23): si el analizador deja de recibirla,
el recolector no está funcionando. El estado guarda solo la huella y el momento de la última foto mandada.

```ini
[foto]
; «no» para no hacerla
activa = sí
; latido: de 1h a 7d
cada = 1d
; tablas de nftables que cambian solas (fail2ban, crowdsec…)
ignorar_tablas = f2b-*
```

### Probado en el laboratorio (2026-12-29, lab-debian)

Se crea un usuario con `sudo`, una puerta en `sudoers.d`, un `authorized_keys` que es un enlace a `/etc/shadow`, un
`authorized_keys2` con una clave, un puerto a la escucha y una tabla de nftables. Cada cambio sale en la foto
siguiente; el enlace sale como `inseguro`. En la foto no hay ninguna IP ni nada de `/etc/shadow` aparte de su
huella. Sin cambios, la pasada no deja lote.

## Por qué

- **Huellas y no contenido:** el lote lo lee un proceso sin privilegios (R1). Con la huella sabe que `/etc/shadow`
  ha cambiado sin ver ni una contraseña cifrada.
- **Dejar de ser root para leer las carpetas de otros:** una lista de comprobaciones siempre puede tener un hueco;
  si el proceso que abre no tiene más permisos que el usuario, ese hueco no da nada. Es el mismo criterio que R12
  por capas: que la clase entera de ataque sea imposible, no solo las variantes conocidas.
- **`/proc/net` y no `ss`:** se lee sin lanzar otro programa, y la dirección se mira para saber si es local y se
  olvida.
- **Una huella por tabla de nftables:** dice qué tabla ha cambiado sin guardar las reglas, que pueden llevar IPs.

## Alternativas descartadas

- **Copiar `/etc/passwd`, `sudoers` o las claves enteras en el lote:** el analizador tendría más detalle, pero
  `sudoers` o las claves pueden llevar comentarios, nombres de máquinas o IPs (R16).
- **Leer las claves como root con las capas 2 y 3:** frena los ataques conocidos, pero si un día falla una capa, el
  root lee lo que no debe. Como el usuario, no.
- **Leer `AuthorizedKeysFile` de `sshd_config`:** es más completo, pero hay que interpretar la configuración de sshd
  (comodines, `%h`, `%u`, `Match`) como root. Se queda para cuando un cliente lo necesite, con su ADR.
- **inotify o auditd:** avisan al momento, pero son más piezas corriendo como root todo el tiempo. Con pasadas cada
  pocos minutos basta para H1.

## Compromiso

- **Un proceso por usuario con carpeta en cada pasada.** En un servidor normal son pocos (root, los usuarios y
  algunas cuentas de servicio); con miles de usuarios habrá que espaciar la foto.
- **Solo los `authorized_keys` por defecto.** Si un servidor usa otro `AuthorizedKeysFile`, esas claves no se
  vigilan todavía (la huella de `sshd_config` sí avisa si alguien cambia esa línea).
- **La foto ve cambios, no intenciones.** Un `apt upgrade` que toca `sshd_config` también cambia la foto; el
  analizador tendrá que decir qué cambió para que quien lo lea lo reconozca.
- **La capa 4 de R12 (H2) no puede esconder `/home`** al recolector, porque los hijos lo necesitan: la unidad lo
  dejará de solo lectura (`ProtectHome=read-only`). El root sigue sin leer nada dentro.
- **Las tablas con conjuntos que cambian solos** (fail2ban, crowdsec, sshguard) hay que añadirlas a
  `ignorar_tablas`, o cada baneo cambiará la foto. Las de Docker, no: la foto separa sus reglas
  ([ADR 0025](0025-cortafuegos-con-docker.md)).
