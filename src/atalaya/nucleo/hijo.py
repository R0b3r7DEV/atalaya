"""Hacer algo con los permisos de otro usuario, en un proceso hijo que deja de ser root antes de abrir nada.

Lo usan la foto, para leer las claves de SSH de cada usuario (ADR 0006), y `atalaya comprobar`, para leer lo que es
del usuario atalaya (ADR 0013). Lo que el hijo consiga abrir, ese usuario ya lo podía leer: un enlace o una carrera
en una carpeta suya no le dan nada más (R12 por construcción).

Al cambiar de usuario, el núcleo marca al hijo como no volcable, así que ese usuario tampoco puede depurarlo para
cambiar su respuesta. Aun así, quien llama tiene que validar la respuesta entera. Si no llega a tiempo, el hijo se
mata.
"""

import os
import select
import signal
import time
from typing import Callable


def como(uid: int, gid: int, funcion: "Callable[[], bytes]", tiempo: float, maximo: int,
         grupos: "tuple[int, ...]" = ()) -> "bytes | None":
    """Lo que devuelve funcion() en un hijo con el uid y el gid dados, o None si falla o tarda.

    Sin grupos extra, salvo los de «grupos» (el de crontab para leer el crontab del usuario, ADR 0020). La
    respuesta se corta en «maximo» bytes; si el hijo manda más, la respuesta no vale.
    """
    lectura, escritura = os.pipe()
    try:
        pid = os.fork()
    except OSError:
        os.close(lectura)
        os.close(escritura)
        return None
    if pid == 0:  # pragma: no cover - corre en el hijo; las pruebas lo ven por su respuesta
        codigo = 1
        try:
            os.close(lectura)
            os.setgroups(list(grupos))
            os.setgid(gid)
            os.setuid(uid)
            if os.getuid() != uid or os.geteuid() != uid or (
                uid != 0 and set(os.getgroups()) - {gid} != set(grupos) - {gid}
            ):
                raise PermissionError("no se ha podido dejar de ser root")
            vista = memoryview(funcion()[: maximo + 1])
            while vista:
                vista = vista[os.write(escritura, vista):]
            codigo = 0
        finally:
            os._exit(codigo)
    os.close(escritura)
    try:
        datos: "bytes | None" = b""
        limite = time.monotonic() + tiempo
        while len(datos) <= maximo:
            quedan = limite - time.monotonic()
            if quedan <= 0 or not select.select([lectura], [], [], quedan)[0]:
                os.kill(pid, signal.SIGKILL)
                datos = None
                break
            trozo = os.read(lectura, 65536)
            if not trozo:
                break
            datos += trozo
    finally:
        os.close(lectura)
        codigo = esperar(pid)
    if datos is None or codigo != 0 or len(datos) > maximo:
        return None
    return datos


def esperar(pid: int) -> "int | None":
    """Recoge al hijo sin quedarse colgado si no termina (un proceso atascado en el disco no se puede matar)."""
    for _ in range(100):
        hecho, estado = os.waitpid(pid, os.WNOHANG)
        if hecho:
            return os.waitstatus_to_exitcode(estado)
        time.sleep(0.01)
    return None
