# 0013. `atalaya comprobar`: si está bien instalada y si vigila de verdad

Fecha: 2026-12-29 · Estado: aceptada

Un vigilante que no vigila es peor que ninguno, porque da tranquilidad falsa. Hay fallos que no dan ningún error:

- Una entrada con la ruta mal puesta.
- Una regla de nftables que falta ([ADR 0010](0010-nftables.md)).
- Un fail2ban con otro formato de registro ([ADR 0009](0009-fail2ban.md)).
- Un temporizador sin activar.
- Una carpeta con permisos de más.

Los ADR 0005, 0009 y 0010 dejaron dicho que `atalaya comprobar` avisaría de esos fallos. Los requisitos R1 a R23 son
los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

`atalaya comprobar` (como root) mira la instalación y dice, línea a línea, qué está **bien**, qué es un **aviso**, qué
está **mal** y qué es una **nota**. No cambia nada. Cuando algo falla, da la orden que lo arregla, para que el
administrador la copie si quiere:

```
Atalaya 0.0.1: comprobación (no cambia nada).
  bien   /var/lib/atalaya/entrada: root:atalaya 2770.
  aviso  fs.protected_hardlinks = 0: un usuario puede crear enlaces a ficheros que no son suyos. Actívalo: …
  nota   Entrada f2b: todavía no ha dado nada (el analizador lleva 1 día; se avisa a partir de 2).
  aviso  Entrada nf: ninguna regla de nftables tiene log prefix «atalaya:», así que no dará nada. …
  mal    La última pasada de atalaya-analizar falló (exit-code): journalctl -u atalaya-analizar.service
17 bien, 2 avisos y 1 mal.
```

El código de salida es 0 si todo está bien, 1 si hay avisos y 2 si algo está mal. Las notas no cuentan. Así sirve
también para un script o una herramienta de monitorización.

### Qué mira

| Qué | Cómo | Mal / aviso |
| --- | --- | --- |
| Usuario y grupo `atalaya` | `pwd`, `grp` | No existe o es root · tiene shell |
| Carpetas de `/var/lib/atalaya` | `lstat`: dueño, grupo y permisos exactos | Otro dueño, permisos de más, un enlace · permisos de menos |
| `fs.protected_hardlinks` y `fs.protected_symlinks` | `/proc/sys/fs` | — · desactivado (capa 4 de R12) |
| Cada entrada de tipo fichero | Se abre como la abre el recolector (capas 2 y 3 de R12) | Un enlace, dos nombres · no existe |
| Cada entrada de journald | `journalctl --lines=1` de la unidad | journald no responde · no hay nada de esa unidad |
| Cada entrada de nftables | `nft list ruleset` busca su `log prefix` | nft no responde · no hay regla |
| La configuración entera, con sus módulos | Como la lee el analizador | Cualquier error |
| Lo que da cada entrada | El estado del analizador, últimos 7 días | — · no ha dado nada, o da datos pero ningún evento |
| Base de países y parte diario | El índice y la fecha del último parte | — · falta, no vale o es viejo |
| Unidades de systemd | `systemctl show` de los temporizadores y los servicios | Temporizador apagado, última pasada fallida |
| Lotes sin analizar | Nombres y fechas de `entrada/` | 30 o más (el recolector para), o uno de más de 15 minutos |

En las unidades, un fallo de `atalaya-paises` es solo un aviso: sin la base de países se sigue vigilando.

### Lo que da cada entrada

El analizador cuenta ahora, por día y por entrada de la configuración, los lotes, los bytes y los eventos
(`entrada_lotes`, `entrada_bytes` y `entrada_eventos` en su estado). Con eso, `comprobar` sabe dos cosas:

- **No da nada.** El recolector no mete en el lote una entrada sin nada nuevo. Por eso «nada» es que la entrada no
  aparezca en ningún lote mientras el analizador sí pasa. Solo se avisa cuando el analizador lleva al menos 2 días
  pasando; antes es una nota, para que una instalación recién hecha no salga llena de avisos.
- **Da datos, pero ningún evento.** El programa escribe, pero la fuente no entiende las líneas: un formato de
  registro cambiado, o la fuente que no toca. También aquí se espera a los 2 días: al instalar el paquete en el
  laboratorio, las únicas líneas de SSH eran las de cerrar la sesión de quien instalaba, que no son eventos.

### Root solo para lo que lo necesita

Hace falta root para ver lo mismo que el recolector: los registros, `recogida/`, nftables y el journal. Pero dos
cosas no se hacen como root. Las hace un proceso hijo que deja de ser root y pasa a ser `atalaya` antes de abrir nada
(`nucleo/hijo.py`, el mismo código con el que la foto lee las claves de cada usuario):

- **La configuración entera, con sus módulos.** Cargar un módulo es ejecutar código. El recolector nunca lo hace
  (R19), y `comprobar` tampoco como root.
- **El estado del analizador y la base de países.** Están en carpetas en las que escribe `atalaya`, y root nunca abre
  por nombre nada de una carpeta en la que escribe otro usuario (R12).

El hijo contesta en JSON, de 256 KB como mucho y con un tiempo límite. root valida la respuesta entera: las claves
exactas, nombres con la forma de la configuración, números enteros dentro de su rango y fechas con su forma. Si algo
no cuadra, no se cree nada y sale «mal». Los errores de la configuración pasan por `limpiar` (R5).

**Nada de lo que enseña sale de un registro.** De una entrada, solo si se puede abrir y cuántos bytes tiene. De
journald, solo si hay algo, nunca qué. Las reglas de nftables solo se buscan, nunca se enseñan.

### Probado en el laboratorio

En Debian 13 y en Ubuntu 26.04:

- **Como quedaron tras el ADR 0012:** dice bien lo que hay. Faltan la base de países (el laboratorio no sale a
  internet) y la regla de nftables. En Ubuntu, los temporizadores estaban sin activar, y salieron como «mal» con la
  orden para activarlos.
- **Al reinstalar el código mientras corría el temporizador,** el analizador falló por un módulo a medias.
  `comprobar` lo sacó como «mal» con la orden para ver el registro. En la pasada siguiente, todo bien.
- **Casos malos provocados:** con `fs.protected_hardlinks = 0` sale un aviso, con `salida/` en 2777 sale «mal», y
  sin root se niega a correr. Todo se dejó como estaba.

## Por qué

- **Lo que no da error también hay que verlo.** Las pruebas del recolector y del analizador comprueban que el código
  hace bien su trabajo. `comprobar` comprueba que en este servidor ese trabajo sirve para algo.
- **Una orden y no un aviso por correo** para lo que solo pasa al instalar o al cambiar la configuración. Lo que se
  rompe mientras funciona ya avisa por su lado: el latido, el parte diario y `fail2ban_parado`. Más adelante, el parte
  podrá decir que una entrada lleva días sin dar nada (ver «Compromiso»).
- **Con la orden que lo arregla:** el administrador de un cliente no tiene por qué saberse los ADR.
- **Separar root del resto** sigue la misma idea que el ADR 0012: cada parte, con lo justo.

## Alternativas descartadas

- **Que el recolector apunte cuándo dio datos cada entrada.** Diría «no da nada», pero no «da datos y ningún evento»,
  que solo lo sabe el analizador.
- **Que `comprobar` lea una muestra del registro y la pase por la fuente.** Sería interpretar como root lo que puede
  escribir un atacante (R13).
- **Validar la configuración entera como root,** como hace `atalaya config`. Cargaría los módulos como root sin
  necesidad.
- **Una lista de comprobaciones que se amplía con módulos.** Por ahora son pocas y fijas. Si un cliente necesita las
  suyas, se verá con su propio ADR.

## Compromiso

- **Un servidor muy tranquilo** puede tener días sin una línea de fail2ban, y saldrá el aviso «no ha dado nada». El
  texto lo pregunta, no lo afirma.
- **«Ningún evento» no siempre es un error:** una entrada de SSH en un servidor al que no entra nadie en 7 días. Es
  raro en un servidor de verdad, y el aviso dice qué mirar.
- **Los temporizadores se miran por sus nombres.** Si un cliente los renombra o lanza Atalaya con cron, saldrán como
  no instalados (aviso).
- **Leer la base de países entera** cuesta unos segundos y unos 75 MB, en el hijo.
- **El parte diario todavía no dice** qué entrada lleva días sin dar nada: solo lo dice `comprobar`. Queda para
  después, con su propio cambio en el parte.
