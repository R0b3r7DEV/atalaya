# 0022. El latido visto desde fuera y el aviso de apagado

Fecha: 2026-12-30 · Estado: aceptada

Con el correo ([ADR 0021](0021-correo.md)), Atalaya avisa de lo que ve. Pero si alguien la apaga, si se rompe o si el
servidor se cae, no llega nada, y **no recibir nada parece que todo va bien**. El parte diario ya hace de latido (R23
del [modelo de amenazas](0003-modelo-de-amenazas.md)), pero hay que darse cuenta de que falta, y puede tardar un día.

Un programa no puede avisar de su propia muerte: tiene que notarlo alguien de fuera.

## Decisión

Dos piezas que se completan:

| Qué pasa | Correo de apagado | Latido |
| --- | --- | --- |
| Alguien para Atalaya con `systemctl stop` | Sí, al momento | Sí, en unos minutos |
| El servidor se reinicia o se apaga bien | Sí, y dice que es eso | Solo si tarda en volver |
| Se va la luz, se cuelga o se queda sin red | No | Sí |
| El recolector o el analizador fallan | No | Sí |
| El correo lleva una hora sin salir | No puede | Sí |

### 1. El latido

Cada minuto, si todo funciona, Atalaya visita por HTTPS una dirección de un servicio externo. Si las visitas dejan de
llegar, es el servicio el que avisa, por su propio canal. Sirve cualquiera que funcione así. La guía lo explica con
**Healthchecks.io**, que tiene plan gratuito y es de código abierto (BSD): también se puede instalar en otro servidor.

**Solo late si vigila de verdad.** Antes de cada visita comprueba:

- que los temporizadores `recoger`, `sistema`, `procesos` y `analizar` están activos;
- que la última pasada de cada uno acabó bien y no es vieja: 10 minutos, y 2 horas para `procesos`, que pasa cada
  hora. Tras arrancar, se les da ese mismo tiempo para la primera;
- si el correo está configurado, que no lleva más de una hora fallando.

Si algo falla, **se calla**. No manda «ha fallado», porque no todos los servicios lo entienden y callarse vale con
todos. El motivo lo dicen el registro de la unidad y `atalaya comprobar`.

**La unidad.** `atalaya-latido.service`, con su temporizador y el usuario `atalaya-envio`, sin la clave del correo.
Lo que necesita saber se lo pregunta a systemd, que lo contesta sin privilegios: no hay ficheros nuevos que falsificar.

**La dirección es un secreto:** quien la tenga puede latir en lugar del servidor. Va en
`/etc/atalaya/credenciales/latido`, solo para root, y llega con `LoadCredential=`. Si el fichero no existe, no hay
latido y `comprobar` lo avisa. Nunca se enseña, tampoco en los errores.

**Lo que sale del servidor:** la visita, sin datos: ni nombre, ni avisos, ni versión. Solo HTTPS con el certificado
comprobado, sin seguir redirecciones y leyendo como mucho 1 KB de la respuesta.

**`sudo atalaya probar-latido`** hace una visita de prueba y enseña lo que contesta el servicio. Hace falta leerlo:
Healthchecks.io responde «200 OK» también cuando la dirección no existe, con `not found` en el texto.

### 2. El correo de apagado

Una unidad, `atalaya-guardia.service`, está activa mientras lo estén los temporizadores. Si alguien para uno de los
cuatro, systemd la para a ella **antes**, y al pararse manda un correo:

- **«Están parando Atalaya en web-1»**, con qué temporizador, y qué hacer si no has sido tú;
- **«web-1 se está reiniciando»** o **«se está apagando»**, si es eso lo que pasa. Se puede quitar con
  `avisar_reinicio = no` en `[atalaya]`.

Con él salen los avisos que esperaban. No le afecta el freno del correo, pero tiene su tope: 10 por hora. Usa la misma
salida que los demás avisos y un cerrojo, para no pisarse con `atalaya-envio`.

- **Al actualizar el paquete no manda nada:** systemd dice que es un reinicio de la unidad, no una parada. Al
  desinstalarlo, sí.
- **Tiene 20 segundos.** Si el correo no responde, el servidor se apaga igual.
- **El correo lo manda el propio proceso de la guardia**, cuando systemd le pide que acabe (`SIGTERM`). Entre medias es
  un `sh` que espera (de 0,6 a 1,9 MB de memoria). Si lo matan, systemd lo vuelve a arrancar.
- **Guarda la clave con la que arrancó.** Si se cambia, `comprobar` lo avisa y `probar-correo` hace que coja la nueva.
- **No pide que haya red para arrancar.** Hacerlo podría retrasar dos minutos el arranque de un servidor sin salida.
  Solo se ordena detrás de `network.target`, para que al apagar se pare antes que la red.
- **Sale aunque no se puedan leer los avisos que esperaban.** Su carpeta es del analizador, y quien lo controlara
  podría cerrarla para que no saliera este correo.

## Por qué

- **El que vigila está fuera.** Es lo único que root no puede callar solo con parar un servicio.
- **Dos piezas:** el correo es inmediato y dice qué pasa; el latido llega aunque el servidor ya no exista.
- **Latir solo si todo va bien.** Un latido que solo dice «el servidor está encendido» escondería justo el fallo que
  importa: encendido y sin vigilar.
- **Vigila también al correo**, que no puede avisar de que él mismo no sale.

## Alternativas descartadas

- **Un servidor propio que pregunte.** Hay que tener otro servidor y mantenerlo. Quien lo tenga puede poner ahí
  Healthchecks.
- **Que alguien de fuera entre a mirar** por SSH o por un puerto. Abre una puerta nueva en cada servidor.
- **Mandar el correo con `ExecStop=`.** Era la idea inicial. Con el aislamiento puesto, systemd ya no deja ver la clave
  a esa orden, y aflojar el aislamiento para eso no compensa.
- **Encadenar el latido al analizador.** El analizador puede ir bien sin que le llegue nada del recolector.
- **Que el latido lleve los motivos o los avisos.** Los daría a otra empresa sin necesidad. Para eso está el correo.
- **Un usuario más, solo para el latido.** La dirección vale menos que la clave del correo, y cada unidad solo recibe
  la suya.

## Compromiso

- **Quien ya es root puede con las dos cosas** si sabe que existen y va con cuidado: leer la dirección y latir él, o
  matar los procesos sin pararlos bien. Se le ponen más pasos, y cada uno puede fallarle.
- **Depende de otra empresa**, que ve la IP del servidor y cuándo late. Si se cae ella, no avisa.
- **Sus avisos tienen que llegar por un sitio que no dependa de este servidor**, y mejor por uno distinto del de los
  correos. La guía lo dice.
- **Un arranque largo** puede dar una falsa alarma. Se recomienda un periodo de 1 minuto y un margen de 5, y más margen
  si el servidor tarda.
- **Un correo en cada reinicio**, también en los de mantenimiento.

- **Actualizar puede cortar una pasada a medias.** El latido se calla hasta la siguiente: un minuto, o una
  hora si la cortada es la de `procesos`. Entonces el servicio de fuera da una falsa alarma. Es raro, porque esa pasada
  es corta.

## Comprobado antes de decidir

En el laboratorio, Debian 13 (systemd 257) y Ubuntu 26.04 (systemd 259), con unidades de prueba que no mandaban nada:

- La unidad se para antes que su temporizador con `stop`, `disable --now` y `mask --now`.
- Al reiniciar el servidor, todavía hay red, y systemd dice que es un reinicio.
- Un `restart`, que es lo que hace el paquete al actualizarse, se distingue de un `stop`.
- Sin proceso vivo no había clave al parar; con `sleep`, sí. Tras matarlo, vuelve solo.
- `atalaya-envio` puede leer de systemd cuándo acabó cada pasada y si fue bien.

## Comprobado en el laboratorio

Con el paquete instalado y un servidor de correo y otro HTTPS de prueba. Debian 13 y Ubuntu 26.04, en máquinas
virtuales:

| Qué se ha hecho | Qué ha pasado |
| --- | --- |
| `stop`, `disable --now` y `mask --now` de un temporizador; parar solo la guardia; pararlos todos | Un correo cada vez |
| Actualizar, reinstalar y `restart` de un temporizador | Ninguno |
| Reiniciar | «Se está reiniciando». Al volver, la guardia y el latido están en marcha |
| Apagar (Ubuntu) | «Se está apagando», con los avisos que esperaban |
| Reiniciar con el correo colgado (Debian) | 20 segundos, y sigue |
| `apt remove` (Debian) | El correo de parada |
| Matar la guardia con `kill -9` | Vuelve sola |
| Cambiar la clave del correo | `comprobar` lo dice, `probar-correo` lo arregla y el siguiente correo sale con la nueva |
| Latir | Una visita por minuto, sin cabeceras que digan qué servidor es |
| Parar un temporizador, hacer fallar el recolector, un aviso 61 minutos sin salir | Se calla, y vuelve solo al arreglarlo |

Debian 12 (systemd 252) y Ubuntu 24.04 (systemd 255), en contenedores con systemd: el correo de prueba, el latido, el
correo de parada y el de reinicio.

Ha servido para corregir cuatro cosas. `ExecStop=` no podía leer la clave. Actualizar el paquete paraba la guardia y
daba un aviso falso. Y dos que ya estaban antes: el recolector no arrancaba en un servidor sin sudo o sin SSH, y en
Debian 12 daba error si SSH no había escrito nunca nada.

Falta por comprobar un servicio externo real.
