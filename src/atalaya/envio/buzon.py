"""Leer y borrar los mensajes que esperan en salida/, sin fiarse de nada (R9, R15, ADR 0021).

En esa carpeta escribe el analizador, que es quien lee texto de los atacantes. Todo se abre desde el descriptor de la
carpeta y sin seguir enlaces, y lo comprobado es lo que se lee. Uno que no vale no para a los demás.
"""

import os
import re
import stat
from typing import Iterable

from atalaya.nucleo.mensajes import MAXIMO, Mensaje, MensajeInvalido, interpretar

MAXIMO_POR_PASADA = 220  # los 200 que deja el analizador y sitio para las pruebas, que son las más nuevas
_NOMBRE = re.compile(r"aviso-\d{8}T\d{6}-[0-9a-f]{16}\.json")


def _leer_uno(salida_fd: int, nombre: str, dueno: int) -> Mensaje:
    # O_NONBLOCK: una tubería con ese nombre no deja el envío colgado; fstat la rechaza después.
    fd = os.open(nombre, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY, dir_fd=salida_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != dueno or info.st_nlink != 1:
            raise MensajeInvalido("no es un fichero normal del analizador")
        datos = b""
        while len(datos) <= MAXIMO:
            trozo = os.read(fd, MAXIMO + 1 - len(datos))
            if not trozo:
                break
            datos += trozo
    finally:
        os.close(fd)
    return interpretar(datos)


def leer(salida_fd: int, dueno: int) -> "tuple[dict[str, Mensaje], list[str]]":
    """Los mensajes que valen, por nombre y del más viejo al más nuevo, y los nombres de los que no valen."""
    validos: "dict[str, Mensaje]" = {}
    malos: "list[str]" = []
    # Una carpeta con ese nombre ni se cuenta: no se puede quitar, y muchas taparían los avisos de verdad.
    with os.scandir(salida_fd) as entradas:
        nombres = sorted(e.name for e in entradas if _NOMBRE.fullmatch(e.name) and not e.is_dir(follow_symlinks=False))
    for nombre in nombres[:MAXIMO_POR_PASADA]:
        try:
            validos[nombre] = _leer_uno(salida_fd, nombre, dueno)
        except FileNotFoundError:
            continue
        except (OSError, MensajeInvalido):
            malos.append(nombre)
    return validos, malos


def borrar(salida_fd: int, nombres: Iterable[str]) -> None:
    """Quita los nombres de la carpeta (un enlace se quita, no se sigue). Lo que no se puede quitar, se queda."""
    for nombre in nombres:
        try:
            os.unlink(nombre, dir_fd=salida_fd)
        except OSError:
            continue
