"""Leer y escribir ficheros sin caer en enlaces simbólicos ni carreras (R9, R11).

Reglas que cumple todo este módulo:
- Nunca se abre por nombre un fichero que otro usuario pueda haber cambiado por un enlace: se abre con O_NOFOLLOW y
  se comprueba con fstat sobre el descriptor ya abierto, no con stat sobre la ruta (eso daría tiempo a cambiarlo).
- Se escribe en un temporal de la misma carpeta, se ponen los permisos con fchmod y se mueve con os.replace, que es
  atómico: quien lee ve el fichero viejo o el nuevo, nunca uno a medias.
"""

import errno
import os
import stat
import tempfile
from dataclasses import dataclass

MAXIMO_POR_DEFECTO = 64 * 1024 * 1024
_ESCRIBEN_OTROS = stat.S_IWGRP | stat.S_IWOTH


class FicheroInseguro(Exception):
    """El fichero no se puede usar sin riesgo: enlace, tipo raro, dueño o permisos que no tocan."""


@dataclass(frozen=True)
class Leido:
    datos: bytes
    cortado: bool  # True si el fichero era más grande que el máximo y solo se leyó el principio
    dueno: int
    modo: int


def leer_seguro(ruta: str, maximo: int = MAXIMO_POR_DEFECTO) -> Leido:
    """Lee como mucho «maximo» bytes de un fichero normal, sin seguir enlaces simbólicos.

    O_NONBLOCK evita quedarse colgado si alguien deja una tubería (FIFO) con ese nombre; fstat la rechaza después.
    """
    try:
        fd = os.open(ruta, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise FicheroInseguro(f"{ruta}: es un enlace simbólico") from None
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise FicheroInseguro(f"{ruta}: no es un fichero normal")
        partes = []
        quedan = maximo + 1
        while quedan > 0:
            trozo = os.read(fd, min(quedan, 1024 * 1024))
            if not trozo:
                break
            partes.append(trozo)
            quedan -= len(trozo)
        datos = b"".join(partes)
        return Leido(datos[:maximo], len(datos) > maximo, info.st_uid, stat.S_IMODE(info.st_mode))
    finally:
        os.close(fd)


def _comprobar(ruta: str, dueno: int, modo: int, dueno_esperado: int) -> None:
    if dueno != dueno_esperado:
        raise FicheroInseguro(
            f"{ruta}: es del usuario {dueno} y tiene que ser del {dueno_esperado} (root); arréglalo con chown"
        )
    if modo & _ESCRIBEN_OTROS:
        raise FicheroInseguro(
            f"{ruta}: otros usuarios pueden escribir en él (permisos {modo:04o}); arréglalo con chmod go-w"
        )


def leer_de_root(ruta: str, maximo: int = MAXIMO_POR_DEFECTO, dueno_esperado: int = 0, hasta: str = "/") -> Leido:
    """R11: lee un fichero de configuración o un módulo solo si él y todo su camino son de root y nadie más escribe.

    El dueño y los permisos del fichero se miran en el descriptor ya abierto (lo que se comprueba es lo que se lee).
    Las carpetas de arriba se miran con lstat: si otro puede escribir en una, puede cambiar lo de dentro.
    """
    leido = leer_seguro(ruta, maximo)
    _comprobar(ruta, leido.dueno, leido.modo, dueno_esperado)
    comprobar_carpetas(os.path.dirname(os.path.abspath(ruta)), dueno_esperado, hasta)
    return leido


def comprobar_carpetas(carpeta: str, dueno_esperado: int = 0, hasta: str = "/") -> None:
    """R11: la carpeta y todas las de encima son de «dueno_esperado», sin enlaces y sin que nadie más escriba.

    «hasta» es la última carpeta que se mira. En el servidor es siempre «/»; las pruebas lo usan para no subir a
    /tmp, que puede escribir cualquiera. No sale de la configuración: solo lo puede cambiar el código.
    """
    actual = os.path.abspath(carpeta)
    tope = os.path.abspath(hasta)
    while True:
        info = os.lstat(actual)
        if stat.S_ISLNK(info.st_mode):
            raise FicheroInseguro(f"{actual}: es un enlace simbólico (en el camino de {carpeta})")
        _comprobar(actual, info.st_uid, stat.S_IMODE(info.st_mode), dueno_esperado)
        padre = os.path.dirname(actual)
        if actual == tope or padre == actual:
            return
        actual = padre


def escribir_atomico(ruta: str, datos: bytes, modo: int = 0o640) -> None:
    """Escribe «datos» en «ruta» de golpe: temporal en la misma carpeta, fchmod, fsync y os.replace.

    La carpeta tiene que ser propia (que nadie más pueda escribir en ella). os.replace sustituye la entrada de la
    carpeta, así que un enlace simbólico que hubiera con ese nombre se reemplaza, no se sigue.
    """
    carpeta = os.path.dirname(os.path.abspath(ruta))
    fd, temporal = tempfile.mkstemp(dir=carpeta, prefix=".atalaya-")
    try:
        with os.fdopen(fd, "wb") as fichero:
            os.fchmod(fichero.fileno(), modo)
            fichero.write(datos)
            fichero.flush()
            os.fsync(fichero.fileno())
        os.replace(temporal, ruta)
    except BaseException:
        try:
            os.unlink(temporal)
        except FileNotFoundError:
            pass
        raise


_CARPETA = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# Para pasar por una carpeta basta con O_PATH: pide permiso de paso, no de lectura (/var/lib/atalaya es 0711).
_DE_PASO = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _partes(ruta: str) -> list[str]:
    if not ruta.startswith("/"):
        raise FicheroInseguro(f"{ruta}: tiene que ser una ruta absoluta")
    partes = [p for p in ruta.split("/") if p]
    if any(p in (".", "..") for p in partes):
        raise FicheroInseguro(f"{ruta}: no puede llevar «.» ni «..»")
    return partes


def _abrir_camino(partes: list[str], ruta: str, ultima: int = _DE_PASO) -> int:
    """Abre las carpetas una a una desde «/», sin seguir enlaces. Devuelve el descriptor de la última, abierta con
    las opciones «ultima»; las de antes, solo de paso."""
    fd = os.open("/", _DE_PASO if partes else ultima)
    try:
        for i, parte in enumerate(partes, 1):
            try:
                siguiente = os.open(parte, ultima if i == len(partes) else _DE_PASO, dir_fd=fd)
            except OSError as error:
                if error.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise FicheroInseguro(f"{ruta}: «{parte}» es un enlace simbólico o no es una carpeta") from None
                raise
            os.close(fd)
            fd = siguiente
        return fd
    except BaseException:
        os.close(fd)
        raise


def abrir_carpeta_sin_enlaces(ruta: str) -> int:
    """Capa 2 de R12 (ADR 0005): descriptor de la carpeta, sin haber seguido ningún enlace por el camino."""
    return _abrir_camino(_partes(ruta), ruta, _CARPETA)


def abrir_sin_enlaces(ruta: str) -> int:
    """Capas 2 y 3 de R12 (ADR 0005): abre un fichero normal sin seguir ningún enlace y con un solo nombre.

    - Carpeta a carpeta desde «/», con O_NOFOLLOW y dir_fd: lo comprobado es justo lo que se abre. Un enlace en
      cualquier punto hace fallar la apertura, así que no hace falta realpath (y no queda la carrera entre
      comprobar y abrir, CWE-367).
    - Un fichero con más de un nombre (st_nlink > 1) se rechaza: podría ser /etc/shadow con otro nombre.
    Devuelve el descriptor; quien llama lo cierra.
    """
    partes = _partes(ruta)
    if not partes:
        raise FicheroInseguro(f"{ruta}: no es un fichero")
    carpeta = _abrir_camino(partes[:-1], ruta)
    try:
        try:
            fd = os.open(
                partes[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY, dir_fd=carpeta
            )
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise FicheroInseguro(f"{ruta}: es un enlace simbólico") from None
            raise
    finally:
        os.close(carpeta)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise FicheroInseguro(f"{ruta}: no es un fichero normal")
        if info.st_nlink != 1:
            raise FicheroInseguro(f"{ruta}: tiene {info.st_nlink} nombres (enlace duro); no se vigila (R12)")
        return fd
    except BaseException:
        os.close(fd)
        raise
