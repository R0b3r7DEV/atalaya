"""Lo que root necesita saber del envío, preguntado a un hijo que corre como atalaya-envio (ADR 0013, ADR 0021).

La configuración puede cargar una salida de un tercero, y el estado lo escribe quien habla con la red: root no abre
ninguno de los dos. La respuesta se valida entera, y si algo no cuadra no se cree nada.
Lo usan probar-correo, probar-latido, comprobar y simular.
"""

import json
import os
import pwd
import re
import stat
from dataclasses import dataclass, field

from atalaya.nucleo import hijo, mensajes
from atalaya.nucleo.config import ErrorConfiguracion
from atalaya.nucleo.texto import limpiar

from . import estado as estados
from . import latido, pasada

CLAVE = "/etc/atalaya/credenciales/correo"
DIRECCION = "/etc/atalaya/credenciales/latido"
ENVIO = "atalaya-envio"
UNIDAD = "atalaya-envio.service"
TIEMPO = 30
MAXIMO = 512 * 1024
_CAMPOS = {"errores", "salida", "para", "servidor", "estado", "latido"}
_NOMBRE = re.compile(r"[a-z][a-z0-9_]{0,39}")
_SERVIDOR = re.compile(r"[A-Za-z0-9.-]{1,64}")


@dataclass
class Respuesta:
    errores: "list[str]"
    salida: str          # el nombre de la salida activa; vacío si no hay
    para: "list[str]"    # los destinatarios, si la salida los tiene
    servidor: str
    estado: dict
    latido: dict = field(default_factory=lambda: dict(latido.VACIO))


def como_envio(carpeta: str, datos: str, dueno: int = 0, hasta: str = "/") -> bytes:
    respuesta = {"errores": [], "salida": "", "para": [], "servidor": "servidor",
                 "estado": estados.leer(os.path.join(datos, "envio")),
                 "latido": latido.leer(os.path.join(datos, "envio"))}
    try:
        respuesta["servidor"] = mensajes.nombre_servidor(pasada.leer_servidor(carpeta, dueno, hasta))
        activa = pasada.leer_config(carpeta, dueno, hasta)
        if activa is not None:
            modulo, opciones = activa
            respuesta["salida"] = modulo.nombre
            respuesta["para"] = [str(p) for p in opciones.get("para", ())][:20]
    except ErrorConfiguracion as error:
        respuesta["errores"] = [limpiar(e, 300) for e in error.errores[:20]]
    except Exception as error:  # noqa: BLE001 - una salida que no carga también es un error de la configuración
        respuesta["errores"] = [limpiar(f"{type(error).__name__}: {error}", 300)]
    return json.dumps(respuesta, ensure_ascii=True).encode("ascii")


def interpretar(datos: "bytes | None") -> "Respuesta | None":
    if datos is None:
        return None
    try:
        crudo = json.loads(datos)
        if not isinstance(crudo, dict) or set(crudo) != _CAMPOS:
            return None
        bien = (
            all(isinstance(crudo[c], list) and len(crudo[c]) <= 20 and all(isinstance(t, str) for t in crudo[c])
                for c in ("errores", "para"))
            and isinstance(crudo["salida"], str) and (crudo["salida"] == "" or _NOMBRE.fullmatch(crudo["salida"]))
            and isinstance(crudo["servidor"], str) and _SERVIDOR.fullmatch(crudo["servidor"])
            and estados.vale(crudo["estado"]) and latido.vale(crudo["latido"])
        )
    except (ValueError, TypeError, RecursionError):
        return None
    if not bien:
        return None
    crudo["errores"] = [limpiar(e, 300) for e in crudo["errores"]]
    crudo["para"] = [limpiar(p, 260) for p in crudo["para"]]
    crudo["estado"]["error"] = limpiar(crudo["estado"]["error"], estados.MAXIMO_ERROR)
    crudo["latido"].update(motivo=limpiar(crudo["latido"]["motivo"], latido.MAXIMO_TEXTO),
                           respuesta=limpiar(crudo["latido"]["respuesta"], 100))
    return Respuesta(**crudo)


def preguntar(carpeta: str, datos: str, grupos: "tuple[int, ...]") -> "Respuesta | None":
    """Como root. None si no existe el usuario del envío o si el hijo no contesta bien."""
    try:
        cuenta = pwd.getpwnam(ENVIO)
    except KeyError:
        return None
    return interpretar(hijo.como(cuenta.pw_uid, cuenta.pw_gid, lambda: como_envio(carpeta, datos), TIEMPO, MAXIMO,
                                 grupos))


def problema_de_clave(ruta: str = CLAVE, dueno: int = 0, que: str = "la clave del correo") -> str:
    """Qué le pasa al fichero de un secreto, con la orden que lo arregla, o vacío si está bien. No lo abre."""
    try:
        info = os.lstat(ruta)
    except FileNotFoundError:
        return f"Falta {que}. Ponla con: sudo install -m 0400 /dev/null {ruta} && sudoedit {ruta}"
    except OSError as error:
        return f"No se puede ver {ruta}: {limpiar(error.strerror or '', 100)}."
    if not stat.S_ISREG(info.st_mode):
        return f"{ruta} no es un fichero normal (o es un enlace): bórralo y vuelve a crearlo."
    if info.st_uid != dueno:
        return f"{ruta} tiene que ser de root: sudo chown root:root {ruta}"
    if info.st_mode & 0o077:
        return (f"{ruta} lo pueden leer o cambiar otros ({stat.S_IMODE(info.st_mode):04o}): sudo chmod 0400 {ruta}. "
                "Cámbiala también: puede haberla visto alguien.")
    if info.st_size == 0:
        return f"{que.capitalize()} está vacía. Escríbela, en una línea, con: sudoedit {ruta}"
    return ""
