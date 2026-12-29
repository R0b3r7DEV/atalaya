# 0014. El paquete `.deb`: reproducible, con procedencia firmada y sin dejar rastro

Fecha: 2026-12-29 · Estado: propuesta

El [ADR 0001](0001-base-del-proyecto.md) decidió que Atalaya se distribuye como paquete `.deb` firmado, nunca con
`curl | sudo bash`. Hasta ahora se instalaba a mano en el laboratorio: código copiado, unidades en `/etc/systemd`,
usuario creado con `useradd` y carpetas con `install -d`. El plan (H2) pide:

- un paquete construido en la CI, reproducible y firmado;
- que el paquete cree el usuario y las carpetas;
- que `apt purge` deje el sistema como estaba.

Los requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

### Un solo paquete para los cuatro sistemas, con debhelper

Atalaya es Python sin compilar, así que el paquete es `Architecture: all`. Se construye una vez, en Debian 13, y el
mismo `.deb` se instala en Debian 12 y 13 y en Ubuntu 24.04 y 26.04 (probado en los cuatro). Dependencias:
`python3 (>= 3.11)` y `systemd`, nada más.

Se construye con **debhelper** (compat 13), que es como se hacen los paquetes de Debian. Así las partes delicadas
salen de herramientas probadas, no de scripts escritos a mano:

| Qué | Cómo | Resultado |
| --- | --- | --- |
| El código | `debian/install` | `/usr/lib/python3/dist-packages/atalaya` |
| La orden | `paquete/atalaya` | `/usr/bin/atalaya`: `exec /usr/bin/python3 -I -m atalaya "$@"` (R19) |
| Compilar el Python | `dh_python3` | `py3compile` al instalar y `py3clean` al desinstalar |
| El usuario `atalaya` | `dh_installsysusers` | `systemd-sysusers`, sin shell, con su carpeta en `/var/lib/atalaya` |
| Las carpetas | `dh_installtmpfiles` | `systemd-tmpfiles`, con el dueño y los permisos de cada una |
| Las unidades | `dh_installsystemd` | En `/usr/lib/systemd/system`; los temporizadores, activados y en marcha |
| La configuración | `debian/install` | `/etc/atalaya/atalaya.conf` (conffile) y `conf.d/` vacía |
| Página de manual | `debian/manpages` | `atalaya(8)` |

Algunos detalles:

- **Carpetas con `tmpfiles`:** no solo se crean al instalar; en cada arranque, systemd les vuelve a poner el dueño y
  los permisos de la tabla del [ADR 0013](0013-atalaya-comprobar.md). Si alguien las cambia, se arreglan solas.
- **Al instalar solo arrancan los temporizadores.** Los servicios los lanzan ellos. Si se arrancaran desde el
  `postinst`, `apt` esperaría a que acabaran, y la descarga de países puede tardar minutos.
- **La base de países llega poco después de instalar:** `OnActiveSec=10min`, más el retraso al azar de hasta 6
  horas. Sin esto, la primera llegaría el día 3 del mes siguiente. Como ese disparo se repite en cada arranque,
  `atalaya paises` no descarga otra si la que hay vale y tiene menos de 20 días.
- **La configuración del paquete** solo trae la entrada de SSH (journald, `ssh.service`), con lo que hay que saber
  escrito en comentarios: los cambios propios van en `conf.d/`, para que una actualización no choque con ellos.

### Reproducible

Dos construcciones del mismo commit dan el mismo `.deb`, byte a byte. Así, cualquiera puede construirlo y comprobar
que el paquete publicado sale de este código. `ci/paquete.sh` lo construye dos veces, la segunda en otra carpeta, con
otras fechas en los ficheros y otra `umask`, y falla si los dos `.deb` difieren.

La primera prueba falló: debhelper no ajusta solo las fechas de los ficheros, y git no las guarda. `debian/rules` les
pone a todos la fecha de `debian/changelog` (`SOURCE_DATE_EPOCH`) antes de empaquetar. Además, `ci/paquete.sh`
comprueba que la versión del changelog es la del código y pasa **lintian**, que falla con cualquier error o aviso.

### La procedencia, firmada por la CI

En cada cambio en `main`, la CI firma una atestación del `.deb` con `actions/attest-build-provenance`: «este fichero,
con esta huella, lo construyó este workflow de este repositorio a partir de este commit». La firma es de Sigstore,
con la identidad del workflow, así que no hay ninguna clave privada que guardar ni que se pueda robar. Se comprueba
con:

```sh
gh attestation verify atalaya_0.0.1_all.deb --repo R0b3r7DEV/atalaya
```

En las PR el paquete se construye y se prueba, pero no se firma: la firma necesita `id-token: write`, y ese permiso
solo lo tiene el trabajo de `main`.

### Instalar y quitar, sin dejar rastro

| Acción | Qué queda |
| --- | --- |
| `apt install` | Usuario, carpetas, configuración, unidades activadas y temporizadores en marcha |
| `apt install --reinstall` | Igual, sin tocar los datos ni la configuración |
| `apt remove` | La configuración, los datos y el usuario, como manda Debian, por si se vuelve a instalar |
| `apt purge` | Nada: ni `/var/lib/atalaya`, ni `/etc/atalaya`, ni el usuario y el grupo, ni las marcas de los temporizadores |

`ci/instalar.sh` lo prueba en los cuatro sistemas:

1. Saca una foto del sistema de ficheros: cada ruta con su tipo, permisos, dueño y grupo, más la huella de
   `/etc/passwd`, `/etc/group`, `/etc/shadow` y `/etc/gshadow`.
2. Instala el paquete y comprueba el usuario, los permisos de cada carpeta y los temporizadores activados.
3. Lanza `config`, `comprobar`, una pasada de `recoger --parte sistema` y una de `analizar` como `atalaya`.
4. Reinstala, desinstala y purga.
5. Saca otra foto y exige que sea igual a la primera.

Para fiarse de la prueba, también se comprobó al revés: con `remove` en vez de `purge`, falla y enseña lo que sobra.

### Probado en el laboratorio, con systemd de verdad

En Debian 13 y en Ubuntu 26.04 se quitó la instalación a mano y se lanzó el mismo `ci/instalar.sh`:

- Tras instalar, `comprobar` solo dio un aviso: falta la base de países, porque el laboratorio no sale a internet.
- Tras `purge`, el sistema quedó igual que antes, también con los temporizadores en marcha.

Después se volvió a instalar el paquete con la configuración del laboratorio. Las tres partes corren solas desde
sus temporizadores, y el de países tiene su primer disparo programado.

Al probarlo salió un aviso falso de `comprobar`: «SSH: 519 bytes y ningún evento». Eran las líneas de cerrar la sesión
de quien instalaba. Ahora «datos sin eventos» espera también a los 2 días, como «no da nada».

## Por qué

- **debhelper y no `dpkg-deb` a mano:** crear usuarios, arrancar unidades o limpiar al purgar tiene casos que no se
  ven (`abort-upgrade`, actualizaciones, `DPKG_ROOT`). debhelper los resuelve igual que en miles de paquetes de
  Debian. Solo se usa al construir, en el contenedor de la CI; en el servidor no añade nada.
- **`systemd-sysusers` y `systemd-tmpfiles`,** porque Atalaya ya depende de systemd. Es lo que usa Debian hoy, y
  `tmpfiles` arregla los permisos en cada arranque.
- **Reproducible,** para que la firma signifique algo: si cualquiera puede rehacer el `.deb` y obtener la misma huella,
  no hace falta fiarse de la máquina que lo construyó.
- **Atestación sin claves:** una clave GPG guardada como secreto en GitHub es justo lo que se roba. La identidad del
  workflow no se puede sacar de allí.
- **Borrar el usuario al purgar,** aunque Debian suele dejarlos, porque el plan pide que el sistema quede como
  estaba. El riesgo de borrarlo es que otro usuario nuevo herede su uid y, con él, ficheros que quedaran suyos. Pero
  el purgado borra antes todas las carpetas de Atalaya, y la prueba comprueba que no queda nada.

## Alternativas descartadas

- **Un paquete por sistema.** No hace falta: el mismo `.deb` funciona en los cuatro, y uno solo es más fácil de
  verificar.
- **Construirlo en Debian 12, el más viejo.** Su debhelper solo sabe instalar las unidades en `/lib/systemd/system`,
  que Debian 13 ya no quiere. Construido en Debian 13, las unidades van a `/usr/lib/systemd/system`, que los cuatro
  leen.
- **Firmar el `.deb` con `debsigs` o con una clave GPG.** `dpkg` no comprueba esas firmas por defecto, y habría que
  guardar una clave. La firma de un repositorio `apt` propio llegará cuando haya versiones publicadas.
- **Crear el usuario con `adduser` o `useradd` en un `postinst` escrito a mano.** Es más código propio en la parte que
  corre como root al instalar.
- **Arrancar los servicios al instalar.** `apt` se quedaría esperando, y sin red la descarga de países fallaría
  durante la instalación.

## Compromiso

- **`apt` no comprueba la atestación.** Hay que hacerlo a mano con `gh attestation verify` antes de instalar, hasta
  que haya un repositorio `apt` firmado.
- **La atestación dice quién construyó el paquete y de qué commit,** no que el código sea bueno. Para eso están las
  pruebas, las revisiones y que el repositorio sea público.
- **Si queda algún proceso del usuario `atalaya`** al purgar (una pasada que no ha terminado), `userdel` falla: el
  usuario se queda y se avisa. Se puede borrar después con `userdel atalaya`.
- **Los registros de journald** de las unidades de Atalaya no se borran al purgar: son del journal del sistema y
  caducan con él.
- **Las copias `/etc/passwd-`, `/etc/group-`, `/etc/shadow-` y `/etc/gshadow-`** cambian al crear y borrar el
  usuario. Son las copias de seguridad que hacen esas herramientas, y la prueba no las cuenta.
- **Construirlo necesita debhelper, dh-python, lintian y make** en el contenedor de la CI. No es dependencia del
  programa ni del servidor, y no pide ADR propio por la regla de dependencias.
