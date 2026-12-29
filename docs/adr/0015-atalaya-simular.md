# 0015. `atalaya simular`: qué haría ahora, con el mismo código y sin tocar nada

Fecha: 2026-12-29 · Estado: propuesta

R22 pide que el administrador pueda ver qué vigila Atalaya de verdad: «con la configuración real, qué fuentes lee, qué
reglas aplica y a quién avisaría, sin tocar nada». `atalaya config` enseña la configuración, y `atalaya comprobar`
([ADR 0013](0013-atalaya-comprobar.md)) dice si está bien instalada. Pero ninguna de las dos contesta a la pregunta
de quien acaba de cambiar una regla o de instalar en un servidor nuevo: «si pasara ahora, ¿de qué me avisaría?».

Los requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

`atalaya simular [--horas N]` (como root) hace una pasada de prueba con lo de las últimas N horas (24 si no se dice;
de 1 a 168). La pasada usa el mismo código que las de verdad, pero no deja nada escrito:

```
Atalaya 0.0.1: simulación.
Qué haría Atalaya con lo de la última hora (no cambia nada).

Lee:
  ssh: journald, unidad ssh.service, fuente ssh_journald: 4096 bytes y 12 eventos.
  foto del sistema: comparada con la última que vio el analizador.
  carga y discos: sí.

Aplica 4 reglas:
  ssh_entrada (metodos_esperados = publickey, paises_esperados = (nada))
  …

Dejaría 1 mensaje para el envío:
  [critico] Usuario nuevo: prueba
      Detalle: uid 1001, shell
Frenados (repetidos o por encima del cupo): 0. Solo para el parte diario: 9.
Irían a /var/lib/atalaya/salida; el envío por correo llega con el hito H4, así que de momento no salen del servidor.
```

### Las mismas piezas, en los mismos procesos

| Paso | Quién | Cómo |
| --- | --- | --- |
| La configuración de las entradas | root | `recolector.ajustes`, como el recolector: R11 y sin cargar ningún módulo (R19) |
| Leer cada entrada | root | journald: `journalctl --since=@…` sin `--cursor-file`. Fichero: las últimas líneas, con `abrir_sin_enlaces` (R12) |
| La foto y las medidas | root | `recolector.foto.hacer` y `recolector.medidas.hacer`. Las medidas pasan por la misma validación que al leer un lote |
| Fuentes, reglas, freno, parte e informe | `atalaya`, en un hijo | `analizador.pasada.decidir`, la misma función que usa la pasada de verdad |
| Enseñar el resultado | root | Respuesta validada entera; cada aviso vuelve a pasar por el contrato (sin IPs, R16) y por `limpiar` (R5) |

Para que la simulación no pueda separarse con el tiempo de lo que hace el analizador, se ha partido la pasada en
dos:

- `decidir` hace todo lo que no toca el disco: eventos, reglas, freno, parte e informe semanal.
- La pasada lee los lotes, llama a `decidir` y, después, guarda el estado y borra los lotes.

Cada mensaje que toca dejar se da a una función: la pasada lo deja en la salida, y `simular` solo lo apunta. Un
cambio en una regla o en el freno cambia las dos cosas a la vez.

El hijo es el mismo mecanismo que el de `comprobar` (`nucleo/hijo.py`). Deja de ser root antes de abrir nada, carga
la configuración entera con los módulos y lee una **copia** del estado del analizador, que no se guarda. Con esa
copia:

- el freno sabe lo que ya se mandó;
- la foto se compara con la última que vio el analizador;
- se sabe si hoy toca el parte diario.

Así `simular` dice lo que pasaría de verdad en la siguiente pasada, no lo que pasaría en un servidor recién
instalado.

### Sin tocar nada

| Qué | Qué pasa |
| --- | --- |
| La posición de cada fichero y los cursores de journald | No se tocan; journalctl corre sin `--cursor-file` |
| Lotes | No se escribe ninguno: el lote solo está en la memoria |
| El estado del analizador | Se lee una copia; no se guarda |
| La salida | No se deja ningún mensaje |
| Las marcas de los temporizadores | No se tocan: no se lanza ninguna unidad |

Se ha comprobado en el laboratorio, en Debian 13 y en Ubuntu 26.04, con una lista de cada fichero de
`/var/lib/atalaya`, `/etc/atalaya` y `/var/lib/systemd/timers`, con su tamaño y su fecha, antes y después: no cambia
nada. Con un usuario nuevo creado un momento, `simular` dijo que avisaría de él (crítico) y de los cuatro ficheros
de cuentas cambiados. Después se borró el usuario.

### «A quién avisaría»

El envío por correo llega con H4. Hasta entonces, `simular` dice adónde irían los mensajes (la carpeta de salida) y
que no salen del servidor. Cuando haya envío, aquí saldrán los destinatarios de cada clase de mensaje.

## Por qué

- **El mismo código, no una copia:** una simulación que se parece a la pasada, pero no es la pasada, acaba mintiendo
  el día que se cambia una de las dos. Por eso hay una sola función que decide.
- **Root solo lee, y los módulos corren como `atalaya`:** es la misma separación que en las pasadas de verdad (R19).
  La única diferencia es que root lee sin el aislamiento de la unidad de systemd, como ya pasa con
  `atalaya recoger --parte todo` a mano.
- **Con el estado real:** sin él, la simulación avisaría de todo lo que el freno ya ha callado, y cada foto parecería
  la primera.
- **Las últimas horas, y no «lo nuevo desde la última pasada»:** lo nuevo suele ser casi nada (el recolector pasa cada
  minuto). Lo que interesa al cambiar una regla es qué habría dicho con lo que ya ha pasado.

## Alternativas descartadas

- **Una opción `--simular` en `recoger` y `analizar`.** Serían dos órdenes, y entre las dos hace falta un lote, que es
  justo lo que no se quiere escribir.
- **Copiar `/var/lib/atalaya` a una carpeta temporal y hacer una pasada normal allí.** Escribe en disco, y como root
  habría que crear carpetas con los dueños de verdad. Es más superficie para equivocarse que pasar el lote en
  memoria.
- **Simular siempre desde un estado vacío.** Más simple, pero no contesta a la pregunta («¿de qué me avisaría
  ahora?»): el freno y la foto dependen del estado.
- **Leer también los ficheros rotados (`auth.log.1`).** Las pasadas no los leen enteros, solo acaban el último
  rotado. Leerlos aquí haría que la simulación viera cosas que el vigilante no vería.

## Compromiso

- **De los ficheros, se leen las últimas líneas (hasta 20 MB por entrada) y se descartan los eventos de antes de las N
  horas.** Si el fichero rotó hace poco, lo de antes de rotar no está. journald no tiene ese problema.
- **Los eventos sin fecha propia** (la foto y las medidas) son de ahora: la foto se compara con la última que vio el
  analizador, aunque fuera hace más de N horas.
- **Root lee sin el aislamiento de la unidad.** Lee lo mismo que las unidades de recoger y sistema, pero sin
  `ProtectHome`, `InaccessiblePaths` ni `TemporaryFileSystem`. Solo abre las rutas de la configuración (que ya pasan
  R12) y las de la foto, que son fijas, del código.
- **El hijo recibe los registros en memoria,** como el analizador los recibe en un lote. Lo que contesta no lleva
  registros: solo nombres, números y avisos que han pasado el contrato.
- **Con mucho que leer** (64 MB entre todas las entradas como mucho), tarda lo que tarden journalctl y las fuentes.
  El hijo tiene 5 minutos; si no acaba, se mata y `simular` sale con 2.
