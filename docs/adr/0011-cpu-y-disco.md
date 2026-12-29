# 0011. CPU y disco: medidas del recolector y la regla `recursos`

Fecha: 2026-12-29 · Estado: aceptada

Dos señales de que algo va mal no salen en ningún registro. Una es un disco que se llena: el servidor deja de guardar
registros, Atalaya se queda ciega, y es justo lo que busca quien inunda los registros para tapar lo que hace. La otra
es la CPU ocupada durante mucho rato, la señal típica de un minero de criptomonedas metido en el servidor. Hay que
medirlas. Los requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

### Mide el recolector, cada 5 minutos

El recolector (`recolector/medidas.py`) mide y deja las medidas en el `lote.json`, en un apartado `medidas`:

```json
"medidas": {"carga": [0.06, 0.03, 0.01], "nucleos": 2, "discos": [{"punto": "/", "uso": 6, "inodos": 3}]}
```

- **La carga** sale de `/proc/loadavg` (medias de 1, 5 y 15 minutos) y los núcleos, de `os.cpu_count()`.
- **Los discos** salen de `/proc/self/mountinfo`, y de cada uno se pide `os.statvfs`. El uso es como en `df`, redondeado
  hacia arriba, y también los inodos (btrfs no tiene un número fijo y va sin ellos).
- **Solo sistemas de ficheros locales de una lista cerrada:** ext2/3/4, xfs, btrfs, f2fs, jfs, reiserfs, zfs y
  bcachefs. Nunca FUSE ni los de red (nfs, cifs, sshfs): el de un usuario, o un servidor de red caído, pueden dejar
  a `statvfs` esperando para siempre, y el recolector es root. Tampoco tmpfs ni los de solo lectura (los squashfs de
  los snaps), que no se llenan con lo que hace un atacante. Es una lista de permitidos, no de prohibidos: un tipo
  nuevo no entra hasta que se añade.
- **R6:** como mucho 4096 líneas de montajes y 20 discos. Un mismo sistema de ficheros montado en varios sitios
  cuenta una vez (por su `f_fsid`).
- **Cada `cada`** (5 minutos por defecto, de 1 minuto a 1 hora). El estado del recolector guarda cuándo midió por
  última vez. Si no se puede medir, se apunta como problema del lote, y no se reintenta en cada pasada sino en la
  siguiente que toque.

```ini
[medidas]
activa = sí
cada = 5m
```

Mide el recolector y no el analizador porque el analizador corre aislado por systemd, con carpetas tapadas
(`ProtectHome`, `InaccessiblePaths`): desde dentro, `statvfs` daría el tamaño de lo que tapa, no el del disco. La
unidad que mide (`atalaya-sistema`) también está aislada, y por eso se lee `mountinfo` y no `mounts`
([ADR 0012](0012-unidades-de-systemd.md)).

### El analizador las valida y las cuenta

- `lote.json` con unas `medidas` que no tengan la forma exacta invalida el lote entero, como pasa con la foto. La
  forma exacta es: tres números de carga entre 0 y un millón, núcleos de 1 a 100 000, como mucho 20 discos, puntos
  de 1 a 200 caracteres y usos de 0 a 100.
- Cada medida es un evento: `recursos.carga` (la media de 15 minutos por núcleo, en %: 100 son todos los núcleos
  ocupados) y `recursos.disco` (punto, uso e inodos).
- Un punto de montaje que no puede salir, porque lleva algo con forma de IP (como `/mnt/10.0.0.1`), va como
  «(un disco)»: la medida cuenta igual (R16).
- El estado guarda por día la carga más alta y el uso más alto de cada disco. En el informe semanal se toma el máximo
  de la semana, no la suma.

```
Recursos: carga más alta, 40 % de los núcleos (media de 15 minutos). Discos, lo más lleno: / 50 %, /var 10 %.
```

### La regla `recursos`

Con la última medida de la pasada, avisa (URGENTE) si un disco pasa de `umbral_disco` o de `umbral_inodos`, o si la
carga pasa de `umbral_carga`. Al ser URGENTE, tiene cupo y no se repite antes de `repetir_tras` (R7).

```ini
[regla.recursos]
; uso de un disco, en %
umbral_disco = 90
; inodos usados, en %
umbral_inodos = 90
; carga media de 15 minutos, en % de los núcleos (200 = el doble de lo que pueden hacer)
umbral_carga = 200
```

El aviso dice qué mirar (`du -xh --max-depth=1`, `top -o %CPU`). La orden no lleva el nombre del punto de montaje:
ese nombre puede venir de la etiqueta de un USB, y quien copie la orden ejecutaría lo que lleve dentro. Hay una
prueba con un disco llamado `/media/x; rm -rf ~`.

### Probado en el laboratorio (2026-12-29, lab-debian)

- **Las medidas cuadran con `df`:** `/` al 6 %, con el 3 % de los inodos, y la carga de `/proc/loadavg` con 2
  núcleos. La partición EFI (vfat) queda fuera.
- **Un disco lleno:** un disco de prueba (un fichero de 64 MB con ext4, montado y llenado con `dd`) da el aviso
  «El disco /mnt/prueba está al 100 %». Después se desmontó y se borró.

## Por qué

- **La media de 15 minutos:** un pico de un minuto (una actualización, una compilación) no es un minero. Quince
  minutos seguidos por encima del doble de los núcleos, en un servidor que normalmente está tranquilo, sí es raro.
- **Inodos además del espacio:** un disco se puede quedar sin inodos con espacio libre, por millones de ficheros
  pequeños, y el efecto es el mismo: no se pueden crear ficheros.
- **En el `lote.json` y no en un fichero aparte:** son unos cientos de bytes, y así van validadas con el resto del
  manifiesto, sin abrir nada más.

## Alternativas descartadas

- **Medir en el analizador:** vería los discos a través del aislamiento de systemd (ver arriba).
- **Medir todos los sistemas de ficheros menos una lista de prohibidos:** un FUSE de un usuario podría colgar al
  recolector. Con la lista de permitidos, eso no puede pasar.
- **Avisar con la carga de 1 minuto, o de la memoria:** la de 1 minuto es demasiado ruidosa. La memoria se queda para
  más adelante: en Linux, la «libre» casi siempre parece poca (caché), y medirla bien necesita su propio criterio.
- **Avisar cuando el disco crece muy deprisa:** necesita el estado propio de las reglas, que todavía no existe.

## Compromiso

- **Un disco lleno avisa cada `repetir_tras`** (una hora por defecto) hasta el cupo diario del tipo, no una sola
  vez. Es lo que se quiere mientras siga lleno.
- **Los discos de un tipo que no está en la lista no se miden** (vfat, exfat, ntfs, los de red). Un cliente que los
  necesite tendrá que añadirlos con su ADR.
- **La carga cuenta procesos que esperan al disco** (estado D), no solo la CPU: un disco muy lento también la sube.
  El aviso dice que se mire con `top`.
