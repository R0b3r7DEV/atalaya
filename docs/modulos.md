# Escribir un módulo

Atalaya se adapta a cada servidor de dos formas. **Primero, con la configuración**: rutas, umbrales, países,
destinatarios. Casi todo se resuelve así. **Si no basta, con un módulo**: una fuente nueva para un formato de registro
que Atalaya no conoce, una regla para algo que vigilar o una salida para otro canal de aviso.

Esta guía explica cómo escribir uno. Las razones están en el [ADR 0004](adr/0004-arquitectura.md), y los requisitos
de seguridad (R1 a R23), en el [ADR 0003](adr/0003-modelo-de-amenazas.md).

## Los tres tipos

| Tipo | Recibe | Devuelve | Función |
| --- | --- | --- | --- |
| Fuente | líneas de texto (ya cortadas a 4 KB) | `Evento`s | `leer(lineas, opciones, contexto)` |
| Regla | `Evento`s ya validados | `Aviso`s | `evaluar(eventos, opciones, contexto)` |
| Salida | un `Envio` ya redactado y la clave | los destinatarios rechazados | `enviar(envio, opciones, clave)` |

Cada módulo es un solo fichero de Python con cuatro nombres: `API` (la versión del contrato, hoy `1`), `NOMBRE` (el
del fichero, sin `.py`), `OPCIONES` y su función.

## Ejemplo: una regla

Avisar si alguien entra por SSH con un usuario que no está en una lista:

```python
# /etc/atalaya/modulos/reglas/solo_estos_usuarios.py
from atalaya.nucleo.config import Lista, Opcion, Texto
from atalaya.nucleo.contratos import API, Aviso, Gravedad

NOMBRE = "solo_estos_usuarios"
OPCIONES = {
    "permitidos": Opcion(Lista(Texto(32, r"[a-z_][a-z0-9_-]*")), "deploy", "Usuarios que pueden entrar por SSH."),
}


def evaluar(eventos, opciones, contexto):
    for evento in eventos:
        if evento.tipo == "ssh.entrada" and evento.datos["usuario"] not in opciones["permitidos"]:
            usuario = evento.datos["usuario"]
            yield Aviso(
                tipo="ssh.usuario_no_permitido",
                gravedad=Gravedad.CRITICO,
                titulo=f"Entrada por SSH de {usuario}, que no está en la lista",
                cuerpo=f"Hora: {evento.momento.isoformat(timespec='seconds')}",
                clave=f"ssh.usuario_no_permitido:{usuario}",
            )
```

Se activa en la configuración con su nombre:

```ini
# /etc/atalaya/conf.d/50-cliente.conf
[regla.solo_estos_usuarios]
permitidos = deploy, ana
```

`atalaya config` enseña si se ha cargado y con qué valores. Si algo falla, explica el qué.

## Dónde va y con qué permisos

```bash
sudo install -d -o root -g root -m 0755 /etc/atalaya/modulos/reglas
sudo install -o root -g root -m 0644 solo_estos_usuarios.py /etc/atalaya/modulos/reglas/
```

Atalaya solo carga un módulo de cliente si él y todas las carpetas que lo contienen son de root y nadie más puede
escribir en ellos (R11), y solo si se nombra en la configuración. No puede llamarse igual que uno de Atalaya.

**Un módulo es código que corre en tu servidor.** Una fuente o una regla corre con el usuario `atalaya`, sin red y sin
privilegios, pero puede leer lo que lee Atalaya. Una salida corre con el usuario `atalaya-envio`, **con red y con la
clave**. Instala solo módulos que hayas leído.

## Reglas para escribir uno

- **Funciones puras.** Una fuente no abre ficheros ni toca la red: recibe líneas y devuelve eventos. Lo que necesite
  del mundo (la hora, el país de una IP, si un usuario existe) lo pide al `contexto`. Así se prueba con texto, sin
  servidor.
- **Las fuentes leen por posición fija (R3).** Comparar el mensaje entero, anclado al principio y al final
  (`re.fullmatch`), y tomar la IP del final. Nunca buscar texto en cualquier parte de la línea: el atacante controla
  una parte.
- **Expresiones regulares sin repeticiones anidadas (R2).** Nada de `(a+)+` ni de `(.*)*`.
- **Ninguna IP en un `Evento` (R16).** Se convierte en país con `contexto.pais(ip)` y se olvida. Si se cuela una, el
  `Evento` no llega a crearse.
- **Los usuarios que no existen no se nombran (R8)**, a veces son contraseñas escritas en el campo equivocado.
- **Una opción para cada cosa que cambie de un servidor a otro**, con su tipo, su valor por defecto y su ayuda.
  Nada fijo en el código.

`Evento` y `Aviso` se validan al crearse: tipo de evento de la lista cerrada, fecha con zona horaria, texto limpio de
caracteres de control. Un módulo que intenta saltarse el contrato falla en ese momento, no en producción.

Los avisos URGENTE tienen un cupo diario por tipo (R7). Si un tipo junta cosas que no tienen que callarse entre ellas,
el `Aviso` puede llevar un `grupo`: el tipo y algo más, como `sistema.fichero:/etc/passwd`
([ADR 0017](adr/0017-cupo-de-avisos.md)). Un grupo que no empieza por el tipo del aviso no pasa el contrato.

Un aviso que dice cómo está algo (un servidor sin parches) y no algo que acaba de pasar, la regla lo da en cada
pasada. Con `repetir` (en segundos, hasta 30 días), no se vuelve a mandar en ese tiempo
([ADR 0018](adr/0018-sistema-al-dia.md)). Si la clave cambia, sí: que cambie cuando el problema vuelve a empezar.

Una regla solo recibe los eventos de la pasada en curso, pero el `contexto` le da también lo de antes
([ADR 0020](adr/0020-cadena-de-ataque.md)):

- `contexto.recientes`: los eventos de la última hora de las pasadas anteriores (entradas por SSH, cambios de la foto,
  sesiones, apt, fail2ban, lo que pasa en la web), de más viejo a más nuevo y ya validados por el contrato. Como mucho, 1000.
- `contexto.conectados`: las sesiones abiertas (usuario, servicio, clase y desde cuándo), sin IP. Una tupla vacía es
  «no hay nadie»; `None` es «no se sabe» (loginctl no ha funcionado): en ese caso, no supongas que no hay nadie.
- `contexto.arranque`: cuándo arrancó el servidor, o `None`.

- `contexto.usuarios_web`: los usuarios con los que corren los servicios web
  ([ADR 0023](adr/0023-acceso-por-la-web.md)). Vacío si no hay ninguno.

La regla no guarda estado propio: lo que necesite recordar, lo saca de ahí. Así una regla de cliente puede juntar
varias cosas (una shell bajo el servidor web y, después, un usuario nuevo) sin escribir nada.

## Escribir una salida

Una salida saca los avisos del servidor por otro canal ([ADR 0021](adr/0021-correo.md)). No los redacta: recibe un
`Envio` con el `asunto` y el `cuerpo` ya limpios, sin IPs y con los enlaces rotos.

- `enviar(envio, opciones, clave)` devuelve la lista de destinatarios que no se han aceptado, vacía si ha ido bien.
- Si no ha salido, lanza `NoEnviado` (de `atalaya.salidas.correo`) con **un texto fijo, sin la clave ni lo que conteste
  el otro lado**. Ese texto se enseña y se guarda. De cualquier otro error solo se enseña su tipo.
- Si lo que se rechaza es el texto, `NoEnviado(motivo, contenido=True)`: el envío lo repite en el momento sin él.
- No reintenta: de eso se ocupa el envío. Con un límite de tiempo en cada conexión.
- Siempre cifrada y con el certificado comprobado (R17).
- El destino sale de `opciones`, nunca del texto.
- Lo que sea de red se importa **dentro** de la función: el analizador carga el módulo para comprobar la configuración,
  y no puede tener nada de red cargado (R13).
- La clave es la de `/etc/atalaya/credenciales/correo`, se llame como se llame la salida. Solo puede haber una activa.

`src/atalaya/salidas/correo.py` sirve de ejemplo.

## Para que entre en Atalaya

Si el módulo sirve para más servidores, mejor aquí que en `/etc`: va en `src/atalaya/<tipo>/`, con sus pruebas en
`tests/<tipo>/`. Las **pruebas de contrato** (`tests/contrato/`) lo cubren solas: líneas hostiles de 4 KB, líneas
falsificadas, usuarios inexistentes, IPs, texto de los avisos y opciones. Si no las pasa, no cumple un requisito del
modelo de amenazas, aunque sus propias pruebas pasen.

Un tipo de evento nuevo (por ejemplo, `web.peticion`) es un cambio en `atalaya/nucleo/contratos.py`, con su PR.
