# 0010. nftables: los paquetes que apunta el cortafuegos

Fecha: 2026-12-29 · Estado: aceptada

La foto del sistema ya avisa cuando alguien cambia las reglas de nftables ([ADR 0006](0006-foto-del-sistema.md)). Lo
que falta es saber qué llama a la puerta: cuántos paquetes rechaza el cortafuegos, a qué puertos y desde qué países.
Eso dice si hay escaneos y qué servicios buscan. Atalaya no toca el cortafuegos (R20), y Debian y Ubuntu no apuntan
nada por defecto. Por eso esta fuente es **opcional**: solo cuenta lo que el administrador decida apuntar. Los
requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

### Lo que pone el administrador

Una regla `log` con el prefijo `atalaya: ` y un límite de ritmo, al final de la cadena `input` (con `policy drop`,
así solo se apunta lo que se va a rechazar):

```
nft add rule inet filter input limit rate 10/second log prefix \"atalaya: \" level info
```

En `/etc/nftables.conf` va como `limit rate 10/second log prefix "atalaya: " level info`, como última línea de la
cadena `input`. El límite evita que un escaneo llene el journal: con 10 por segundo, como mucho 864 000 al día.

### Lo que lee Atalaya

Una entrada de journald con el valor especial `unidad = kernel`, que no es una unidad sino los mensajes del núcleo:

```ini
[entrada.nf]
tipo = journald
fuente = nftables
unidad = kernel
; el «log prefix», sin el espacio del final (es el valor por defecto)
prefijo = atalaya:
```

- **El recolector** pide a journalctl el filtro fijo `_TRANSPORT=kernel` en vez de `--unit=`. Es el único argumento
  que no va como `--opción=valor`, y no sale de la configuración. No usa `--dmesg`, que se queda en el arranque
  actual: tras un reinicio, el cursor sigue en el arranque anterior y no se pierde nada. Pide además los campos
  `_TRANSPORT` y `SYSLOG_FACILITY`.
- **La fuente `nftables`** convierte cada paquete en un evento `nftables.paquete`, con el protocolo (`tcp`, `udp`,
  `icmp`…), el puerto de destino en los que lo tienen y el país de origen.

**Cómo evita los registros falsificados (R3).**

- **La facility.** Solo cuenta un registro si journald dice que viene del núcleo (`_TRANSPORT=kernel`) con la
  facility 0 (`kern`). `_TRANSPORT=kernel` incluye también lo que los programas escriben en `/dev/kmsg` (systemd y
  journald lo hacen), y en el laboratorio se ve que eso llega con otra facility. Lo he comprobado escribiendo como
  root `echo "<0>atalaya: IN=… DPT=4444" > /dev/kmsg`: el núcleo lo cambia a la facility 1, la fuente no lo cuenta,
  y en la prueba de principio a fin no aparece. Además, `/dev/kmsg` solo lo puede escribir root.
- **El formato.** Detrás del prefijo tiene que venir `IN=`, que es lo primero que escribe siempre el núcleo. Así
  `atalaya:x` no se toma por `atalaya:`.
- **Los campos.** Se leen como `CLAVE=valor` separados por espacios, sin expresiones regulares que puedan atascarse
  (R2): como mucho 60 campos, con las claves en mayúsculas.
- **Los campos que se usan** (`IN`, `SRC`, `PROTO` y `DPT`) no pueden venir repetidos. Otros sí, porque el núcleo
  repite `LEN` en UDP.
- **Lo que elige el atacante.** Del paquete, el atacante solo elige números (puertos, longitudes); los nombres de los
  campos los escribe el núcleo.

**R16.** La IP de origen no sale de la fuente: el evento lleva el país. La de destino es la del servidor y no se mira.
Solo cuentan los paquetes que entran (`IN=` con una interfaz), porque en los que salen el origen es el servidor.

### En el parte

```
nftables: 8 paquetes apuntados. Puertos más probados: tcp/23 (6), tcp/3389 (2).
  Desde: China (8).
```

Como mucho se guardan 200 puertos distintos por día; los demás van a «otros» (R6). No hay regla que avise: un
escaneo no es un ataque que haya salido bien, y el parte basta para ver la tendencia.

### Probado en el laboratorio (2026-12-29, lab-debian)

Con la regla `log` puesta a mano (y quitada después), cuatro conexiones desde lab-ubuntu a los puertos 23 y 3389 dan
8 paquetes en el estado: `{"tcp/23": 6, "tcp/3389": 2}`. Son el doble porque TCP repite el SYN cuando no recibe
respuesta. El estado no lleva ninguna IP. El mensaje falso de `/dev/kmsg` no se cuenta. De paso, la foto del sistema
avisó del cambio en la tabla `inet filter` al poner la regla.

## Por qué

- **El journal del núcleo y no `/var/log/kern.log`:** `kern.log` solo existe si está instalado rsyslog (Debian 12 y
  posteriores ya no lo traen), y en un fichero no se distingue lo que escribe el núcleo de lo que escribe un
  programa en `/dev/kmsg`. En el journal, `SYSLOG_FACILITY` sí lo distingue.
- **`unidad = kernel` y no un tipo nuevo de entrada:** el recolector ya sabe leer journald con cursor, límites y
  tiempo máximo. Un valor especial reutiliza todo eso con un cambio de una línea.
- **Opcional y con la regla puesta por el administrador:** R20. Además, solo él sabe qué tiene que estar cerrado.

## Alternativas descartadas

- **Leer los contadores de nftables (`nft list ruleset` con contadores):** dicen cuántos paquetes, pero no a qué
  puerto ni de qué país, y obligan a que el recolector corra `nft` en cada pasada.
- **Una regla que avise de los escaneos:** mucho ruido (en internet todo servidor recibe escaneos a diario) y
  necesitaría estado propio de las reglas, que todavía no existe. Se puede añadir más adelante con los mismos eventos.
- **Que Atalaya añada la regla `log` al instalarse:** rompe R20 y tocaría el cortafuegos de un cliente sin que él lo
  decida.

## Compromiso

- **Son paquetes apuntados, no conexiones ni todos los paquetes:** el límite de ritmo corta los picos, y una conexión
  puede dar varios paquetes (TCP repite el SYN).
- **Si rsyslog está instalado,** los mismos mensajes van también a `kern.log` y ocupan disco dos veces. El límite de
  ritmo lo acota.
- **Sin la regla no hay datos:** la fuente no da eventos y el parte no dice nada de nftables. `atalaya comprobar`
  avisa si no hay ninguna regla con el prefijo, y de una entrada que no da nada ([ADR 0013](0013-atalaya-comprobar.md)).
