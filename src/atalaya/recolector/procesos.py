"""Servicios que siguen usando una librería o un programa que ya se ha actualizado (ADR 0018, «Servicios con
librerías viejas»).

Al poner un parche (glibc, OpenSSL…), apt cambia los ficheros, pero los programas que ya corrían siguen con la versión
vieja en memoria hasta que se reinician. El núcleo lo dice en /proc/<pid>/maps: la librería sale como «(deleted)».
Es lo que mira needrestart.

Lo lanza su propia unidad, atalaya-procesos, con un único permiso fuerte: CAP_SYS_PTRACE, que hace falta para leer
/proc/<pid>/maps de procesos de otros usuarios o con más permisos. Ese permiso dejaría leer también la memoria
(/proc/<pid>/mem) y el entorno (/proc/<pid>/environ): este código no los abre nunca. Solo lee, de cada proceso:

- maps: las rutas de los ficheros que tiene cargados. Solo cuentan las librerías (.so) de las carpetas del sistema.
- exe: el programa, por si es él el que se ha actualizado.
- cgroup: a qué servicio de systemd pertenece.

No interpreta nada más ni ejecuta nada. Las rutas de maps pueden traer cualquier nombre (un usuario puede crear y
cargar un fichero con el nombre que quiera): solo salen los nombres que pasan una lista cerrada de caracteres.
"""

import os
import re
from dataclasses import dataclass

from atalaya.nucleo.contratos import unidad_con_ip

PROC = "/proc"
CARPETAS = ("/usr/lib/", "/lib/", "/usr/lib64/", "/lib64/", "/usr/libexec/", "/usr/bin/", "/usr/sbin/", "/bin/",
            "/sbin/")
BORRADO = " (deleted)"
SERVICIO = re.compile(r"[A-Za-z0-9@._:\\-]{1,100}\.service")
FICHERO = re.compile(r"[A-Za-z0-9._+-]{1,100}")
MAXIMO_PROCESOS = 10000
MAXIMO_MAPS = 4 * 1024 * 1024
MAXIMO_SERVICIOS = 50
MAXIMO_FICHEROS = 10
# Lo que corre en un servidor web y lo que no (ADR 0023 y 0024): lo usan web.py y contenedores.py.
ARRANQUE = 10  # segundos: lo que arranca con una aplicación propia es suyo (npm deja un «sh -c» toda la vida)
TEMPORALES = ("/tmp/", "/var/tmp/", "/dev/shm/")
SERVIDOR = re.compile(r"nginx|apache2|httpd|php-fpm[0-9.]*|caddy|lighttpd|openresty|frankenphp")
SHELL = re.compile(r"sh|dash|bash|zsh|ksh|busybox|nc|nc\..*|ncat|socat|telnet|(?:python|perl|ruby)[0-9.]*")
INTERPRETE = re.compile(r"(?:python|perl|ruby)[0-9.]*")


@dataclass(frozen=True)
class Proceso:
    pid: int
    servicio: str
    ruta: str      # el programa, sin « (deleted)»
    borrado: bool
    uid: int
    padre: int
    inicio: int    # en tics desde que arrancó el servidor
    inicial: bool = False  # es el proceso 1 de un espacio de procesos propio (el principal de un contenedor)

    @property
    def nombre(self) -> str:
        return os.path.basename(self.ruta)


def _leer(ruta: str, maximo: int) -> str:
    fd = os.open(ruta, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        partes, total = [], 0
        while total < maximo:
            trozo = os.read(fd, min(65536, maximo - total))
            if not trozo:
                break
            partes.append(trozo)
            total += len(trozo)
        return b"".join(partes).decode("utf-8", "replace")
    finally:
        os.close(fd)


def _viejo(ruta: str, librerias: bool) -> "str | None":
    """El nombre del fichero si es una librería (o un programa) del sistema que ya no está; si no, None."""
    if not ruta.endswith(BORRADO):
        return None
    ruta = ruta[: -len(BORRADO)]
    if not ruta.startswith(CARPETAS) or (librerias and ".so" not in os.path.basename(ruta)):
        return None
    nombre = os.path.basename(ruta)
    return nombre if FICHERO.fullmatch(nombre) else None


def de_maps(texto: str) -> "set[str]":
    """Las librerías del sistema que ya no están, de un /proc/<pid>/maps."""
    viejas = set()
    for linea in texto.splitlines():
        campos = linea.split(None, 5)  # dirección permisos desplazamiento dispositivo inodo ruta
        if len(campos) == 6:
            nombre = _viejo(campos[5], librerias=True)
            if nombre:
                viejas.add(nombre)
    return viejas


def servicio(texto: str) -> "str | None":
    """El servicio de systemd de un /proc/<pid>/cgroup (cgroups v2: «0::/system.slice/nginx.service»)."""
    for linea in texto.splitlines():
        if not linea.startswith("0::/"):
            continue
        for trozo in reversed(linea[3:].split("/")):
            if SERVICIO.fullmatch(trozo):
                return trozo
    return None


def sin_ip(unidad: str) -> "str | None":
    """R16: una instancia con una IP («autossh@10.0.0.1.service») se queda en su plantilla. None si ni así."""
    if unidad_con_ip(unidad) and "@" in unidad:
        unidad = unidad.split("@", 1)[0] + "@.service"
    return None if unidad_con_ip(unidad) else unidad


def viejos(proc: str = PROC) -> "list[dict]":
    """[{«unidad»: servicio, «ficheros»: [nombres]}], ordenado. El proceso 1 (systemd) sale como «systemd».

    Los procesos que no son de un servicio (las sesiones de los usuarios) no cuentan: se arreglan al volver a entrar.
    """
    try:
        pids = [n for n in os.listdir(proc) if n.isdigit()][:MAXIMO_PROCESOS]
    except OSError:
        return []
    por_unidad: dict[str, set[str]] = {}
    for pid in pids:
        carpeta = os.path.join(proc, pid)
        try:
            ficheros = de_maps(_leer(os.path.join(carpeta, "maps"), MAXIMO_MAPS))
            try:
                programa = _viejo(os.readlink(os.path.join(carpeta, "exe")), librerias=False)
            except OSError:
                programa = None
            if programa:
                ficheros.add(programa)
            if not ficheros:
                continue
            unidad = "systemd" if pid == "1" else servicio(_leer(os.path.join(carpeta, "cgroup"), 64 * 1024))
        except OSError:
            continue  # el proceso ya ha acabado, o es un hilo del núcleo
        unidad = sin_ip(unidad) if unidad else None
        if unidad:
            por_unidad.setdefault(unidad, set()).update(ficheros)
    return [
        {"unidad": unidad, "ficheros": sorted(nombres)[:MAXIMO_FICHEROS]}
        for unidad, nombres in sorted(por_unidad.items())[:MAXIMO_SERVICIOS]
    ]
