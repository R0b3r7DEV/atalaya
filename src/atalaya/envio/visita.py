"""La visita del latido: pedir por HTTPS una dirección secreta de un servicio de fuera (ADR 0022).

No lleva nada del servidor. No sigue redirecciones ni usa proxy, y de la respuesta lee como mucho 1 KB. La dirección no
sale en ningún error: quien la tenga puede latir en lugar de este servidor.
"""

import http.client
import socket
import ssl
from urllib.parse import urlsplit

from atalaya.nucleo.texto import limpiar
from atalaya.salidas.correo import contexto_por_defecto

TIEMPO = 10       # segundos para cada paso
MAXIMO = 1024     # bytes que se leen de la respuesta
MAXIMO_DIRECCION = 500
# Healthchecks.io contesta 200 también cuando no apunta la visita: lo dice en el texto.
NO_APUNTADA = {"not found": "el servicio no conoce esa dirección: cópiala otra vez",
               "rate limited": "el servicio dice que las visitas son demasiado seguidas"}


class NoVisitado(Exception):
    """El servicio no ha apuntado el latido. El texto se puede enseñar: nunca lleva la dirección."""


def validar(direccion: str) -> None:
    motivo = "la dirección del latido no vale: tiene que ser https://, en una línea, tal como la da el servicio"
    if len(direccion) > MAXIMO_DIRECCION or not direccion.isascii() or not direccion.isprintable() or " " in direccion:
        raise NoVisitado(motivo)
    try:
        partes = urlsplit(direccion)
        bien = (partes.scheme == "https" and partes.hostname and partes.port != 0 and len(partes.path) > 1
                and "@" not in partes.netloc and "#" not in direccion)
    except ValueError:  # un puerto o unos corchetes que no valen
        bien = False
    if not bien:
        raise NoVisitado(motivo) from None


def _motivo(error: Exception) -> str:
    if isinstance(error, ssl.SSLError):
        return "el TLS con el servicio del latido ha fallado"
    if isinstance(error, socket.gaierror):
        return "no se encuentra el servicio del latido (DNS)"
    if isinstance(error, TimeoutError):
        return "el servicio del latido no contesta"
    return f"no se ha podido hablar con el servicio del latido ({type(error).__name__})"


def visitar(direccion: str, contexto: "ssl.SSLContext | None" = None) -> str:
    """La primera línea de lo que contesta. Lanza NoVisitado si no ha apuntado la visita."""
    validar(direccion)
    partes = urlsplit(direccion)
    pedido = partes.path + (f"?{partes.query}" if partes.query else "")
    conexion = None
    try:
        # La regla es por los Python que no comprobaban el certificado (antes del 3.4.3): el contexto va siempre puesto.
        # nosemgrep: python.lang.security.audit.httpsconnection-detected.httpsconnection-detected
        conexion = http.client.HTTPSConnection(partes.hostname, partes.port or 443, timeout=TIEMPO,
                                               context=contexto or contexto_por_defecto())
        conexion.request("GET", pedido, headers={"User-Agent": "atalaya", "Connection": "close"})
        respuesta = conexion.getresponse()
        estado, datos = respuesta.status, respuesta.read(MAXIMO)
    except (OSError, http.client.HTTPException, ValueError) as error:
        raise NoVisitado(_motivo(error)) from None
    finally:
        if conexion is not None:
            conexion.close()
    if not 200 <= estado < 300:
        raise NoVisitado(f"el servicio del latido ha contestado con el código {estado}") from None
    texto = datos.decode("utf-8", "replace")
    for senal, motivo in NO_APUNTADA.items():
        if senal in texto.lower():
            raise NoVisitado(motivo) from None
    for secreto in (direccion, pedido, partes.path.rstrip("/").rpartition("/")[2]):
        if secreto:
            texto = texto.replace(secreto, "…")
    return limpiar(texto.partition("\n")[0], 100)
