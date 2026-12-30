# 0012. Las unidades de systemd y el recolector partido en dos

Fecha: 2026-12-29 · Estado: aceptada

Hasta ahora Atalaya se lanzaba a mano. Para el paquete (H2) hacen falta unidades de systemd, y son la capa 4 de R12
([ADR 0005](0005-recolector.md)): aunque fallaran las tres capas del código, el núcleo de Linux debe hacer que lo que
no toca leer ni siquiera exista para el proceso. Los requisitos R1 a R23 son los del
[modelo de amenazas](0003-modelo-de-amenazas.md).

Al escribirlas sale un problema: el recolector hace dos trabajos que necesitan ver cosas muy distintas.

- **Seguir los registros** abre las rutas que pone la configuración. Es la parte expuesta a R12, y no necesita ver
  nada fuera de `/var/log` y el journal.
- **La foto y las medidas** ([ADR 0006](0006-foto-del-sistema.md), [ADR 0011](0011-cpu-y-disco.md)) solo abren rutas
  fijas del código, pero necesitan ver mucho: la huella de `/etc/shadow` y de `/etc/sudoers`, las claves de cada
  carpeta personal, las reglas de nftables y todos los discos.

Con una sola unidad, el aislamiento tendría que dejar ver lo que pide la foto, y la parte expuesta a R12 lo vería
también.

## Decisión

### El recolector, en dos partes

`atalaya recoger --parte registros|sistema|todo`:

| Parte | Hace | Estado |
| --- | --- | --- |
| `registros` | Sigue las entradas de la configuración | `recogida/estado.json` |
| `sistema` | La foto y las medidas, con rutas fijas del código | `recogida/estado-sistema.json` |
| `todo` (por defecto) | Las dos, para lanzarlo a mano | `recogida/estado.json` |
| `procesos` | Los servicios con librerías viejas ([ADR 0018](0018-sistema-al-dia.md)), en su propia unidad | `recogida/estado-procesos.json` |

Cada parte hace sus propios lotes y guarda su propio estado, para que las dos unidades nunca escriban el mismo fichero
a la vez. El analizador no nota la diferencia: un lote sin foto ni medidas, o sin registros, ya era válido.

### Cuatro unidades, cada una con lo justo

| Unidad | Usuario | Capacidades | Ve | Red |
| --- | --- | --- | --- | --- |
| `atalaya-recoger` | root | `CAP_DAC_READ_SEARCH`, `CAP_CHOWN` | `/var/log` (solo lectura) y `/var/lib/atalaya` | No |
| `atalaya-sistema` | root | además `CAP_SETUID`, `CAP_SETGID`, `CAP_NET_ADMIN` | El sistema en solo lectura, sin secretos que no mire | No |
| `atalaya-procesos` ([ADR 0018](0018-sistema-al-dia.md)) | root | Solo `CAP_SYS_PTRACE` y `CAP_CHOWN` | `/proc`, la configuración y `/var/lib/atalaya`; nada de `/home` | Ninguna |
| `atalaya-analizar` | atalaya | Ninguna | Sus carpetas y la base de países (solo lectura) | No |
| `atalaya-paises` | atalaya | Ninguna | Solo su carpeta | Solo hacia fuera |

En las cuatro:

- `ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `ProtectKernel*`, `ProtectClock`,
  `RestrictNamespaces`, `RestrictSUIDSGID`, `MemoryDenyWriteExecute` y `LockPersonality`.
- `SystemCallFilter=@system-service`, sin las llamadas de montar, cargar módulos, depurar ni cambiar la hora
  (`EPERM`).
- `UMask=0077` y límites de R6: memoria (256 MB; 512 MB para construir el índice de países), 50 % de CPU, tareas,
  `Nice` y entrada/salida en `idle`.

El recolector y el analizador corren cada minuto y cada dos minutos con temporizadores (`OnUnitInactiveSec`, para que
una pasada lenta no se pise con la siguiente). La base de países se baja el día 3 de cada mes, con hasta 6 horas de
retraso al azar para no llegar todos a la vez a DB-IP.

**`atalaya-recoger`** es la capa 4 de R12:

- `ProtectHome=yes`: no existen `/home`, `/root` ni `/run/user`.
- `TemporaryFileSystem=/var:ro` más `BindReadOnlyPaths=/var/log`: de `/var` solo existen los registros y
  `/var/lib/atalaya`.
- `InaccessiblePaths=`: `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/ssh`, `/etc/ssl/private`, `/boot`, `/srv`,
  `/opt`, `/mnt` y `/media`, además de las carpetas del analizador.
- `PrivateNetwork=yes`, `IPAddressDeny=any` y solo `AF_UNIX`.

**`atalaya-sistema`**:

- Ve `/etc/shadow` y `/etc/sudoers` porque guarda su huella, y `/home` en solo lectura porque sus hijos leen
  `~/.ssh/authorized_keys` como el dueño de cada carpeta.
- De `/etc/ssh` solo ve la configuración de sshd (`TemporaryFileSystem=/etc/ssh:ro` más `BindReadOnlyPaths=`). Las
  claves privadas del servidor no existen para ella.
- Tiene la red del sistema, porque los puertos (`/proc/net`) y nftables (netlink) son los del sistema. Aun así,
  `IPAddressDeny=any` y solo `AF_UNIX` y `AF_NETLINK`: no puede conectar a nada.

**`atalaya-analizar`** no ve `recogida/` (lo del recolector) ni los registros, que le llegan en los lotes. Tampoco ve
nada de `/home` ni secretos de `/etc`.

**`atalaya-paises`** es la única con salida a internet: solo `AF_INET` y `AF_INET6`. No ve `/etc/atalaya`, porque no le
hace falta la configuración. Solo puede escribir en `/var/lib/atalaya/paises`.

### Comprobado en el laboratorio y en la CI

Prueba de lo que ve cada unidad, en Debian 13 (systemd 257) y en Ubuntu 26.04 (systemd 259). Se lanza un guion con el
mismo aislamiento que cada unidad y se cuentan los bytes que de verdad puede leer. Contar ficheros con `ls` no sirve:
lista lo que existe aunque no se pueda leer.

| Desde | `/etc/shadow` | `/etc/sudoers` | Clave privada de SSH | `sshd_config` | `~lab/.ssh` | `/var/log` | Red |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `recoger` | 0 | 0 | 0 | 0 | 0 | Sí | No |
| `sistema` | Sí | Sí | 0 | Sí | Sí | Sí (no lo lee) | No |
| `analizar` | 0 | 0 | 0 | 0 | 0 | 0 | No |

- Las tres partes corren bien desde sus unidades.
- La foto sacada desde `atalaya-sistema` es igual a la sacada sin aislamiento: 0 avisos.
- Las medidas coinciden con `df` (`/` y `/boot`).
- `systemd-analyze security` da 1,3 en `recoger`, 2,5 en `sistema`, 0,4 en `analizar` y 1,2 en `paises`. La escala
  va de 0 (lo más cerrado) a 10.
- La descarga de países no se puede probar en el laboratorio, que no sale a internet. Desde su unidad se comprobó lo
  demás: hay red, se leen los certificados del sistema y solo se puede escribir en su carpeta (y en su `/tmp`
  privado).

En la CI, `ci/unidades.sh` pasa `systemd-analyze verify` con el systemd de cada uno de los cuatro sistemas (252, 255,
257 y 259). Falla con cualquier aviso, no solo con los errores: una opción que un systemd viejo no conoce solo da un
aviso y se ignora, y sería un aislamiento que desaparece sin que nadie se entere.

### Lo que enseñaron las pruebas

- **`rename` no cruza montajes.** Con `BindPaths=/var/lib/atalaya/recogida` y otro para `entrada`, mover el lote daba
  `EXDEV` («Invalid cross-device link»): cada `BindPaths` es un montaje aparte. Se monta `/var/lib/atalaya` entera y
  se tapan sus carpetas ajenas con `InaccessiblePaths=`.
- **Las carpetas personales no solo están en `/home`.** Al tapar `/var/www`, `/var/mail` y `/var/backups`, la foto
  dejó de poder leer `~www-data/.ssh`, y salieron avisos falsos de claves. Una clave en `~www-data/.ssh`, puesta desde
  una *webshell*, es justo lo que la foto debe ver, así que no se tapan.
- **Las medidas ven el sistema como lo ve la unidad.** Con `ProtectSystem=strict` cada montaje sale de solo lectura, y
  el único que quedaba con escritura era el de `/var/lib/atalaya`: el disco salía con ese nombre y `/boot`
  desaparecía. Ahora se lee `/proc/self/mountinfo`, que separa las opciones del montaje de las del sistema de
  ficheros. Se usan estas últimas para saber si es de solo lectura, y un sistema de ficheros montado en varios sitios
  se nombra por el que lo monta entero. Un punto con otro montaje encima ya no se mide, porque `statvfs` daría lo de
  encima. Por eso `atalaya-sistema` no tapa `/var/log`: si es un disco aparte, hay que poder medirlo.
- **Un estado roto marca la unidad como fallida.** En Ubuntu quedaba un estado de una prueba vieja con otro formato.
  El recolector avisa, empieza desde el final de cada entrada y sale con 1. systemd deja la unidad fallida, y es lo que
  debe ver el administrador. La pasada siguiente va bien.

## Por qué

- **Dividir es la única forma de que la capa 4 cierre de verdad.** La parte que abre rutas de la configuración no ve
  ni los secretos ni las carpetas personales. La que sí los ve solo abre rutas escritas en el código, y las tres
  primeras capas de R12 ya las cubren por construcción.
- **Root sin casi nada.** Sin `CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE` ni `CAP_FOWNER`, root no puede montar, ni saltarse
  los permisos de escritura de ficheros ajenos: `CAP_DAC_READ_SEARCH` solo deja leer. Y con `ProtectSystem=strict`
  todo está en solo lectura salvo `/var/lib/atalaya`, también lo que es de root.
- **Temporizadores, no un proceso siempre despierto** ([ADR 0005](0005-recolector.md)). Cada pasada empieza limpia, y
  un fallo en una no arrastra a la siguiente.
- **Comprobar con el systemd de cada sistema** porque las opciones cambian entre versiones, y el fallo es silencioso.

## Alternativas descartadas

- **Una sola unidad para todo el recolector.** Tendría que ver `/etc/shadow` y `/home` por la foto, y la capa 4 no
  protegería de nada a la parte que abre rutas de la configuración.
- **`DynamicUser=` para el analizador.** Crea un usuario nuevo en cada arranque, y el grupo `atalaya` de las carpetas
  (`entrada/` en 2770) dejaría de valer. Además el paquete ya crea el usuario.
- **Dar `CAP_SYS_PTRACE` o leer `/proc/1/mountinfo` para ver los montajes «de fuera».** Es más poder del que hace
  falta, y los puntos se medirían con rutas que dentro de la unidad pueden ser otra cosa.
- **Tapar `/var/www`, `/var/mail` y `/var/backups` en `sistema`.** Son carpetas personales de usuarios del sistema.
  La foto quedaría ciega justo donde un atacante web pondría su clave.
- **Que el analizador descargue la base de países.** Tendría red, y es el que lee lo que escribe el atacante
  (R13).

## Compromiso

- **`atalaya-sistema` lee `/etc/shadow` y `/etc/sudoers`.** Es a propósito, para su huella, y nunca guarda su
  contenido. Si alguien lograra que esa parte abriera otra cosa, el núcleo no lo pararía. Por eso solo abre rutas
  fijas del código, y las pruebas de la foto comprueban que no se sigue ningún enlace.
- **`atalaya-sistema` tiene la red del sistema** (sin poder conectar). Hace falta para ver los puertos y nftables.
- **Un disco montado debajo de algo que la unidad tapa** (por ejemplo, dentro de `/etc/ssl/private`) no se mide. Nadie
  monta discos ahí, y medirlo mal sería peor que no medirlo.
- **Los números de `systemd-analyze security` no son 0.** Lo que falta es lo que necesitan: ser root en las dos del
  recolector, la red en `sistema` y `paises`.
- **Las pruebas de visibilidad son del laboratorio, no de la CI.** Un contenedor no arranca systemd con sus espacios
  de nombres. En la CI se comprueba la sintaxis en las cuatro versiones; el aislamiento de verdad, en las máquinas
  virtuales antes de cada versión.
