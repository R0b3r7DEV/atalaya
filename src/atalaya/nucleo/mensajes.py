"""El formato de los mensajes que el analizador deja al envío (ADR 0007, ADR 0021).

El envío los trata como datos no fiables (R15): si el analizador cayera, podría escribir cualquier cosa. Por eso se
valida todo, y el título y el cuerpo vuelven a pasar por el contrato de Aviso, que los limpia y rechaza las IPs (R16).
"""

import json
import re
import socket
from dataclasses import dataclass
from datetime import datetime

from . import paises
from .contratos import Aviso, ContratoRoto, Gravedad, contiene_ip

VERSION = 1
CLASES = ("aviso", "parte", "semanal", "prueba")
MAXIMO = 64 * 1024
_CLAVES = {"version", "clase", "tipo", "gravedad", "titulo", "cuerpo", "momento", "servidor", "atribucion"}
_SERVIDOR = re.compile(r"[A-Za-z0-9.-]{1,64}")


class MensajeInvalido(ValueError):
    """No es un mensaje de Atalaya. El texto del error es fijo: nunca copia lo que había dentro."""


@dataclass(frozen=True)
class Mensaje:
    clase: str
    tipo: str
    gravedad: Gravedad
    titulo: str
    cuerpo: str
    momento: datetime
    servidor: str


def nombre_servidor(configurado: str) -> str:
    """El nombre que llevan los mensajes: el configurado o, si no hay, el de la máquina."""
    nombre = configurado or socket.gethostname()
    return nombre if _SERVIDOR.fullmatch(nombre) else "servidor"


def crear(aviso: Aviso, clase: str, momento: datetime, servidor: str) -> bytes:
    datos = {
        "version": VERSION,
        "clase": clase,
        "tipo": aviso.tipo,
        "gravedad": aviso.gravedad.value,
        "titulo": aviso.titulo,
        "cuerpo": aviso.cuerpo,
        "momento": momento.isoformat(timespec="seconds"),
        "servidor": servidor,
        "atribucion": paises.ATRIBUCION,  # CC BY 4.0 (ADR 0008); el envío pone la suya, no esta
    }
    return (json.dumps(datos, ensure_ascii=False, sort_keys=True, indent=1) + "\n").encode("utf-8")


def interpretar(datos: bytes) -> Mensaje:
    """Lanza MensajeInvalido con cualquier cosa que no sea exactamente un mensaje."""
    if len(datos) > MAXIMO:
        raise MensajeInvalido("es demasiado grande")
    try:
        crudo = json.loads(datos.decode("utf-8"))
    except (ValueError, RecursionError):  # UnicodeDecodeError y JSONDecodeError son ValueError
        raise MensajeInvalido("no es un JSON válido") from None
    if not isinstance(crudo, dict) or set(crudo) != _CLAVES:
        raise MensajeInvalido("no tiene los campos de un mensaje")
    version = crudo.pop("version")
    if type(version) is not int or version != VERSION or not all(isinstance(v, str) for v in crudo.values()):
        raise MensajeInvalido("tiene otra versión o campos de otro tipo")
    if crudo["clase"] not in CLASES or not _SERVIDOR.fullmatch(crudo["servidor"]):
        raise MensajeInvalido("la clase o el servidor no valen")
    try:
        momento = datetime.fromisoformat(crudo["momento"])
        aviso = Aviso(crudo["tipo"], Gravedad(crudo["gravedad"]), crudo["titulo"], crudo["cuerpo"], "envio")
    except (ValueError, ContratoRoto):
        raise MensajeInvalido("la hora, la gravedad o el texto no valen") from None
    if momento.tzinfo is None:
        raise MensajeInvalido("la hora no lleva zona horaria")
    servidor = "servidor" if contiene_ip(crudo["servidor"]) else crudo["servidor"]
    return Mensaje(crudo["clase"], aviso.tipo, aviso.gravedad, aviso.titulo, aviso.cuerpo, momento, servidor)
