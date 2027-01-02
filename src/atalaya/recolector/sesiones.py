"""Quién está conectado, cuándo trabajó apt y cuándo arrancó el servidor (ADR 0020).

Las sesiones salen de `loginctl`, su interfaz pública: los ficheros de /run/systemd/sessions dicen «Do not parse».
De cada sesión solo se guardan el usuario, el servicio, la clase, el tipo y la hora de inicio. Nunca de dónde viene
(R16): se piden solo esas propiedades, y aun así lo que no tiene la forma esperada no pasa.
"""

import os
import re
import stat
import subprocess
from datetime import datetime

from .cortafuegos import ENTORNO
from .foto import USUARIO

LOGINCTL = "/usr/bin/loginctl"
DPKG_LOG = "/var/log/dpkg.log"
STAT = "/proc/stat"
MAXIMO = 100            # sesiones
MAXIMO_LOG = 64 * 1024  # del final de dpkg.log
TIEMPO = 10
PROPIEDADES = ("Name", "Service", "Class", "Type", "TimestampMonotonic")
_NUMERO = re.compile(r"\d{1,10}")
_PALABRA = re.compile(r"[a-z0-9_-]{1,32}")
_MONOTONICO = re.compile(r"\d{1,19}")
_DPKG = re.compile(rb"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \S")


def _ejecutar(ejecutar, orden: "list[str]") -> "str | None":
    try:
        hecho = ejecutar(orden, capture_output=True, text=True, errors="replace", timeout=TIEMPO,
                         env={**ENTORNO, "LC_ALL": "C", "LANG": "C"}, stdin=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if hecho.returncode != 0:
        return None
    return hecho.stdout[: 64 * 1024]


def _palabra(valor: str) -> str:
    return valor if _PALABRA.fullmatch(valor) else "otro"


def arranque(ruta: str = STAT) -> int:
    """btime de /proc/stat: cuándo arrancó el servidor, en segundos desde 1970. 0 si no se sabe."""
    try:
        with open(ruta, "rb") as fichero:
            for linea in fichero.read(1024 * 1024).splitlines():
                partes = linea.split()
                if len(partes) == 2 and partes[0] == b"btime" and _NUMERO.fullmatch(partes[1].decode("ascii")):
                    return int(partes[1])
    except (OSError, UnicodeDecodeError):
        pass
    return 0


def leer(loginctl: str = LOGINCTL, ejecutar=subprocess.run, proc_stat: str = STAT) -> "list[dict] | None":
    """Las sesiones abiertas, sin las de la clase «manager». None si loginctl no funciona."""
    salida = _ejecutar(ejecutar, [loginctl, "list-sessions", "--no-legend"])
    if salida is None:
        return None
    numeros = []
    for linea in salida.splitlines():
        partes = linea.split()
        if partes and _NUMERO.fullmatch(partes[0]) and partes[0] not in numeros:
            numeros.append(partes[0])
    inicio = arranque(proc_stat)
    lista = []
    for numero in numeros:
        if len(lista) >= MAXIMO:
            break
        orden = [loginctl, "show-session", numero]
        for propiedad in PROPIEDADES:
            orden += ["-p", propiedad]
        datos = _ejecutar(ejecutar, orden)
        if datos is None:
            continue  # la sesión se ha cerrado entre las dos órdenes
        valores = dict(linea.split("=", 1) for linea in datos.splitlines() if "=" in linea)
        usuario, clase = valores.get("Name", ""), _palabra(valores.get("Class", ""))
        if not re.fullmatch(USUARIO, usuario) or clase == "manager":
            continue
        monotonico = valores.get("TimestampMonotonic", "")
        segundos = int(monotonico) // 1_000_000 if _MONOTONICO.fullmatch(monotonico) else 0
        lista.append({"usuario": usuario, "servicio": _palabra(valores.get("Service", "")), "clase": clase,
                      "tipo": _palabra(valores.get("Type", "")), "desde": inicio + min(segundos, 10**9)})
    return sorted(lista, key=lambda s: (s["desde"], s["usuario"], s["servicio"]))


def apt_ultima(ruta: str = DPKG_LOG) -> int:
    """La hora (hora local del sistema, en segundos desde 1970) de la última línea de dpkg.log. 0 si no hay."""
    try:
        fd = os.open(ruta, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
    except OSError:
        return 0
    try:
        info = os.fstat(fd)
        # /var/log puede ser de un grupo (root:syslog en Ubuntu): solo vale un fichero de root que nadie más escriba.
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            return 0
        os.lseek(fd, max(0, info.st_size - MAXIMO_LOG), os.SEEK_SET)
        datos = os.read(fd, MAXIMO_LOG)
    except OSError:
        return 0
    finally:
        os.close(fd)
    for linea in reversed(datos.splitlines()):
        coincide = _DPKG.match(linea)
        if coincide:
            try:
                return int(datetime.strptime(coincide.group(1).decode("ascii"), "%Y-%m-%d %H:%M:%S").timestamp())
            except (ValueError, OverflowError):
                continue
    return 0


def hacer(loginctl: str = LOGINCTL, ejecutar=subprocess.run, proc_stat: str = STAT, dpkg_log: str = DPKG_LOG) -> dict:
    """Lo que va en el lote: {"lista": [...] o None, "apt": segundos, "arranque": segundos}."""
    return {"lista": leer(loginctl, ejecutar, proc_stat), "apt": apt_ultima(dpkg_log), "arranque": arranque(proc_stat)}
