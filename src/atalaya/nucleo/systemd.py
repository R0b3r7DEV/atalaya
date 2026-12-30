"""Preguntar a systemd: cómo está una unidad y qué trabajos tiene en marcha (ADR 0013, ADR 0022). Solo lee.

Lo usan «comprobar», como root, y el latido y la guardia, como atalaya-envio. Lo que contesta se valida: solo se devuelve
lo que se ha pedido y con la forma que tiene que tener.
"""

import os
import re
import subprocess
from typing import Callable, Sequence

SYSTEMCTL = "/usr/bin/systemctl"
ENTORNO = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "SYSTEMD_PAGER": "",
           "SYSTEMD_COLORS": "0", "SYSTEMD_LOG_LEVEL": "warning"}
TIEMPO = 30            # segundos por programa lanzado
MAXIMO_SALIDA = 64 * 1024 * 1024
_VALOR = re.compile(r"[a-z0-9-]{1,40}")
_TRABAJO = re.compile(r"\s*\d+\s+([A-Za-z0-9@:._-]{1,255})\s+(start|stop|restart)\s+(?:waiting|running)\s*")


def ejecutar(argumentos: "list[str]") -> "bytes | None":
    """Salida de un programa de ruta fija, sin intérprete de órdenes; None si no está, falla o tarda."""
    if not os.path.isfile(argumentos[0]):
        return None
    try:
        hecho = subprocess.run(  # noqa: S603 - ruta fija y argumentos en lista, sin intérprete de órdenes
            argumentos, stdin=subprocess.DEVNULL, capture_output=True, env=ENTORNO, timeout=TIEMPO, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if hecho.returncode != 0 or len(hecho.stdout) > MAXIMO_SALIDA:
        return None
    return hecho.stdout


def propiedades(unidades: Sequence[str], nombres: Sequence[str],
                ejecutar: Callable = ejecutar) -> "dict[str, dict[str, str]] | None":
    """Las propiedades de cada unidad, por su nombre. None si systemd no contesta."""
    salida = ejecutar([SYSTEMCTL, "show", "--property=" + ",".join(("Id", *nombres)), "--", *unidades])
    if salida is None:
        return None
    todas = {}
    for bloque in salida.decode("ascii", "replace").split("\n\n"):
        pares = dict(linea.partition("=")[::2] for linea in bloque.splitlines())
        if pares.get("Id") in unidades:
            todas[pares["Id"]] = {n: pares[n] for n in nombres if _VALOR.fullmatch(pares.get(n, ""))}
    return todas


def trabajos(ejecutar: Callable = ejecutar) -> "dict[str, str] | None":
    """Lo que systemd está haciendo ahora: unidad -> start, stop o restart. None si no contesta."""
    salida = ejecutar([SYSTEMCTL, "list-jobs", "--no-legend", "--no-pager", "--plain"])
    if salida is None:
        return None
    lineas = (_TRABAJO.fullmatch(linea) for linea in salida.decode("ascii", "replace").splitlines())
    return {linea[1]: linea[2] for linea in lineas if linea}
