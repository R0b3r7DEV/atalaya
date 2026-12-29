"""Seguir un fichero de registro entre pasadas: dispositivo, inodo y posición (ADR 0005).

- La primera vez se empieza por el final: se avisa de lo que pasa desde que se vigila.
- Se lee hasta el último salto de línea; una línea a medias se deja para la siguiente pasada.
- Si cambia el inodo, el fichero ha rotado: se acaba el viejo en <ruta>.1 y se empieza el nuevo desde el principio.
- Si encoge, se ha vaciado (copytruncate): se empieza desde el principio.
Todo se abre con abrir_sin_enlaces (R12, capas 2 y 3).
"""

import os
from dataclasses import dataclass, field

from atalaya.nucleo.ficheros import FicheroInseguro, abrir_sin_enlaces

TROZO = 1024 * 1024


@dataclass(frozen=True)
class Posicion:
    dispositivo: int
    inodo: int
    posicion: int


@dataclass
class Leido:
    datos: bytes
    posicion: Posicion
    notas: list = field(default_factory=list)  # «primera vez», «rotado», «vaciado», «cortado», «perdido»


def _leer(fd: int, desde: int, maximo: int, hasta_el_final: bool) -> tuple[bytes, int]:
    """Lee desde «desde» como mucho «maximo» bytes. Devuelve (datos, posición nueva).

    Si no es hasta el final, corta en el último salto de línea. Una sola línea más larga que «maximo» se entrega
    entera igualmente, para no quedarse atascado en ella.
    """
    partes = []
    leidos = 0
    while leidos < maximo:
        trozo = os.pread(fd, min(TROZO, maximo - leidos), desde + leidos)
        if not trozo:
            break
        partes.append(trozo)
        leidos += len(trozo)
    datos = b"".join(partes)
    if not hasta_el_final and datos and not datos.endswith(b"\n"):
        corte = datos.rfind(b"\n")
        if corte >= 0:
            datos = datos[: corte + 1]
        elif len(datos) < maximo:
            datos = b""  # una línea a medias: se espera a que acabe
    return datos, desde + len(datos)


def leer_nuevo(ruta: str, previa: "Posicion | None", maximo: int) -> Leido:
    """Lo nuevo de «ruta» desde «previa». Lanza FicheroInseguro u OSError si no se puede abrir con seguridad."""
    fd = abrir_sin_enlaces(ruta)
    try:
        info = os.fstat(fd)
        if previa is None:
            return Leido(b"", Posicion(info.st_dev, info.st_ino, info.st_size), ["primera vez"])
        notas = []
        datos = b""
        desde = previa.posicion
        if (info.st_dev, info.st_ino) != (previa.dispositivo, previa.inodo):
            notas.append("rotado")
            datos = _acabar_rotado(ruta + ".1", previa, maximo, notas)
            desde = 0
        elif info.st_size < desde:
            notas.append("vaciado")
            desde = 0
        nuevos, posicion = _leer(fd, desde, maximo - len(datos), hasta_el_final=False)
        if os.fstat(fd).st_size > posicion:
            notas.append("cortado")  # queda más: se lee en la siguiente pasada
        return Leido(datos + nuevos, Posicion(info.st_dev, info.st_ino, posicion), notas)
    finally:
        os.close(fd)


def leer_final(ruta: str, maximo: int) -> "tuple[bytes, list[str]]":
    """Las últimas líneas enteras de «ruta», como mucho «maximo» bytes, sin seguir nada (`atalaya simular`).

    Se abre igual que en las pasadas (abrir_sin_enlaces). Si no cabe entero, la primera línea, a medias, se quita.
    """
    fd = abrir_sin_enlaces(ruta)
    try:
        tamano = os.fstat(fd).st_size
        desde = max(0, tamano - maximo)
        datos, _ = _leer(fd, desde, tamano - desde, hasta_el_final=False)
    finally:
        os.close(fd)
    notas = []
    if desde > 0:
        corte = datos.find(b"\n")
        datos = datos[corte + 1:] if corte >= 0 else b""
        notas.append("cortado")
    return datos, notas


def _acabar_rotado(ruta: str, previa: Posicion, maximo: int, notas: list) -> bytes:
    """Lo que faltaba del fichero viejo, si sigue en <ruta>.1 y es el mismo (mismo inodo)."""
    try:
        fd = abrir_sin_enlaces(ruta)
    except (OSError, FicheroInseguro):
        notas.append("perdido")
        return b""
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != (previa.dispositivo, previa.inodo):
            notas.append("perdido")
            return b""
        datos, _ = _leer(fd, previa.posicion, maximo, hasta_el_final=True)
        if datos and not datos.endswith(b"\n"):
            datos += b"\n"
        return datos
    finally:
        os.close(fd)
