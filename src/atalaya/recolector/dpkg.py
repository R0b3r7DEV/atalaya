"""Lo que dejó apt, según las huellas de dpkg, y si dpkg está trabajando ahora (ADR 0020).

dpkg guarda el MD5 de cada fichero que instala (/var/lib/dpkg/info/*.md5sums) y de cada fichero de configuración
(«Conffiles» en /var/lib/dpkg/status). Un fichero vigilado con el MD5 de su paquete es lo que dejó apt: no es un
fantasma. MD5 está roto para hacer dos ficheros que choquen, no para hacer uno con la huella de otro que ya existe.

/var/lib/dpkg/info ocupa decenas de MB: el índice de las rutas vigiladas se guarda en la carpeta del recolector y
solo se rehace cuando cambia /var/lib/dpkg/status. Todo lo de dpkg es de root: se lee sin seguir enlaces.
"""

import json
import os
import re
import stat

from atalaya.nucleo.ficheros import escribir_atomico

INFO = "/var/lib/dpkg/info"
STATUS = "/var/lib/dpkg/status"
PROC = "/proc"
FICHERO = "indice-dpkg.json"
PREFIJOS = ("/etc/", "/usr/lib/systemd/system/")  # lo que vigila la foto y puede venir de un paquete
MAXIMO_STATUS = 64 * 1024 * 1024
MAXIMO_INFO = 8 * 1024 * 1024  # por fichero de info
MAXIMO_INDICE = 16 * 1024 * 1024
_MD5 = re.compile(r"[0-9a-f]{32}")
_RUTA = re.compile(r"/[^\s]{1,4000}")
_PID = re.compile(r"\d{1,10}")


def _leer(ruta: str, maximo: int, carpeta_fd: "int | None" = None) -> "bytes | None":
    try:
        fd = os.open(ruta, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY, dir_fd=carpeta_fd)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        datos = b""
        while len(datos) <= maximo:
            trozo = os.read(fd, 1024 * 1024)
            if not trozo:
                return datos
            datos += trozo
        return None
    except OSError:
        return None
    finally:
        os.close(fd)


def _firma(status: str) -> "list[int] | None":
    try:
        info = os.stat(status, follow_symlinks=False)
    except OSError:
        return None
    return [info.st_mtime_ns, info.st_ino, info.st_size] if stat.S_ISREG(info.st_mode) else None


def _vigilada(ruta: str, prefijos: "tuple[str, ...]") -> bool:
    return ruta.startswith(prefijos) and "/../" not in ruta and _RUTA.fullmatch(ruta) is not None


def _hacer(info: str, status: str, prefijos: "tuple[str, ...]") -> "dict[str, str]":
    indice: dict[str, str] = {}
    try:
        info_fd = os.open(info, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        info_fd = None
    if info_fd is not None:
        try:
            nombres = sorted(os.listdir(info_fd))
            for nombre in (n for n in nombres if n.endswith(".list")):  # de un paquete, aunque no tenga MD5
                for linea in (_leer(nombre, MAXIMO_INFO, info_fd) or b"").decode("utf-8", "replace").splitlines():
                    if _vigilada(linea, prefijos):
                        indice.setdefault(linea, "")
            for nombre in (n for n in nombres if n.endswith(".md5sums")):
                for linea in (_leer(nombre, MAXIMO_INFO, info_fd) or b"").decode("utf-8", "replace").splitlines():
                    suma, _, ruta = linea.partition("  ")
                    ruta = "/" + ruta
                    if _MD5.fullmatch(suma) and _vigilada(ruta, prefijos):
                        indice[ruta] = suma
        finally:
            os.close(info_fd)
    en_conffiles = False
    for linea in (_leer(status, MAXIMO_STATUS) or b"").decode("utf-8", "replace").splitlines():
        if not linea.startswith(" "):
            en_conffiles = linea == "Conffiles:"
            continue
        if en_conffiles:
            partes = linea.split()
            if len(partes) == 2 and _MD5.fullmatch(partes[1]) and _vigilada(partes[0], prefijos):
                indice[partes[0]] = partes[1]
            elif len(partes) >= 2 and _vigilada(partes[0], prefijos):
                indice.pop(partes[0], None)  # obsoleto o raro: ya no se puede decir que sea del paquete
    return indice


def indice(carpeta: str, info: str = INFO, status: str = STATUS,
           prefijos: "tuple[str, ...]" = PREFIJOS) -> "dict[str, str]":
    """Ruta -> MD5 de su paquete («» si es de un paquete pero sin MD5, como un enlace). {} si no hay dpkg."""
    firma = _firma(status)
    if firma is None:
        return {}
    guardado = _leer(os.path.join(carpeta, FICHERO), MAXIMO_INDICE)
    try:
        crudo = json.loads(guardado) if guardado else None
        if (
            isinstance(crudo, dict) and crudo.get("firma") == firma and crudo.get("prefijos") == list(prefijos)
            and isinstance(crudo.get("rutas"), dict)
            and all(isinstance(k, str) and isinstance(v, str) for k, v in crudo["rutas"].items())
        ):
            return crudo["rutas"]
    except (ValueError, RecursionError):
        pass
    hecho = _hacer(info, status, prefijos)
    datos = json.dumps({"firma": firma, "prefijos": list(prefijos), "rutas": hecho}, sort_keys=True)
    escribir_atomico(os.path.join(carpeta, FICHERO), datos.encode("utf-8"), 0o600)
    return hecho


def sin_guardar(info: str = INFO, status: str = STATUS, prefijos: "tuple[str, ...]" = PREFIJOS) -> "dict[str, str]":
    """El índice sin caché: para `atalaya simular`, que no escribe nada."""
    return _hacer(info, status, prefijos)


def trabajando(proc: str = PROC) -> bool:
    """Hay un proceso llamado dpkg con el uid real y el efectivo de root.

    No se mira /proc/<pid>/exe: sin CAP_SYS_PTRACE no se puede leer en un proceso de root. Un usuario cualquiera puede
    llamar «dpkg» a un proceso suyo, pero no hacerlo de root.
    """
    try:
        pids = [n for n in os.listdir(proc) if _PID.fullmatch(n)]
    except OSError:
        return False
    for pid in pids:
        comm = _leer(f"{proc}/{pid}/comm", 64)
        if comm is None or comm.strip() != b"dpkg":
            continue
        for linea in (_leer(f"{proc}/{pid}/status", 64 * 1024) or b"").splitlines():
            partes = linea.split()
            if len(partes) >= 3 and partes[0] == b"Uid:" and partes[1] == b"0" and partes[2] == b"0":
                return True
    return False
