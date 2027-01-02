"""Los volúmenes de Docker: qué contenedor usa cada uno, y abrir su carpeta (ADR 0024, parte 2).

Están en /var/lib/docker/volumes, cerrada para nobody. Root abre solo la carpeta del volumen, sin seguir enlaces, y se la
pasa ya abierta a la búsqueda que va como nobody (subidas.py). Nunca abre nada de lo que hay dentro: ahí escribe la web.

Qué volúmenes hay lo dice la configuración de cada contenedor, que solo escribe root. Nunca se habla con Docker.
"""

import json
import os
import re
from dataclasses import dataclass
from typing import Callable

from atalaya.nucleo.contratos import unidad_con_ip
from atalaya.nucleo.ficheros import FicheroInseguro, leer_seguro

from . import contenedores

VOLUMENES = "var/lib/docker/volumes"
MONTAJES = "proc/self/mountinfo"
MAXIMO = 50  # volúmenes que se miran
MAXIMO_CONTENEDORES = 1000  # también los parados, y hay quien no los borra nunca
MAXIMO_DESTINO = 1000
CARPETA = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
DESTINO = re.compile(r"/[^\x00-\x1f\x7f]*")
# Si el otro lado no responde, abrir uno de estos se queda esperando para siempre, y con él la foto del sistema.
EN_RED = re.compile(r"nfs[0-9]*|cifs|smb3?|smbfs|ceph|9p|afs|glusterfs|autofs|fuse(?:\..+)?")
_OCTAL = re.compile(r"\\([0-7]{3})")


@dataclass(frozen=True)
class Montaje:
    """Una carpeta de fuera que un contenedor ve dentro. tipo: volume (nombre) o bind (origen)."""

    tipo: str
    nombre: str
    origen: str
    destino: str
    driver: str
    contenedor: str
    en_marcha: bool


@dataclass(frozen=True)
class Volumen:
    nombre: str
    destinos: "tuple[str, ...]"
    contenedores: "tuple[str, ...]"


def _destino_valido(destino: str) -> bool:
    return (len(destino) <= MAXIMO_DESTINO and DESTINO.fullmatch(destino) is not None
            and ".." not in destino.split("/"))


def _del_contenedor(identidad: str, raiz: str) -> "list[Montaje]":
    try:
        ruta = os.path.join(raiz, contenedores.CARPETA, identidad, "config.v2.json")
        datos = json.loads(leer_seguro(ruta, contenedores.MAXIMO_CONFIG).datos)
        puntos = list(datos["MountPoints"].values())
    except (OSError, FicheroInseguro, ValueError, RecursionError, LookupError, TypeError, AttributeError):
        return []
    estado = datos.get("State")
    en_marcha = isinstance(estado, dict) and estado.get("Running") is True
    nombre = contenedores.nombre_de(datos, identidad)
    salida = []
    for punto in puntos:
        if not isinstance(punto, dict):
            continue
        campos = [punto.get(c, "") for c in ("Type", "Name", "Source", "Destination", "Driver")]
        if all(isinstance(campo, str) for campo in campos) and _destino_valido(campos[3]):
            salida.append(Montaje(*campos, nombre, en_marcha))
    return salida


def montajes(raiz: str = "/") -> "list[Montaje]":
    """Los de todos los contenedores, también los parados: lo que se dejó en su volumen sigue ahí al arrancar."""
    try:
        identidades = sorted(os.listdir(os.path.join(raiz, contenedores.CARPETA)))
    except OSError:
        return []
    return [m for identidad in identidades[:MAXIMO_CONTENEDORES] for m in _del_contenedor(identidad, raiz)]


def nombre_valido(nombre: str) -> bool:
    return contenedores.NOMBRE.fullmatch(nombre) is not None and not unidad_con_ip(nombre)


def de_docker(raiz: str = "/", importa: "Callable[[tuple[str, ...]], bool]" = lambda destinos: False) -> "list[Volumen]":
    """Los volúmenes locales que usa algún contenedor; primero, los que importan por dónde están montados, y los de los que
    están en marcha: si hay más de 50, los que se quedan fuera no son los de las webs.

    Cuenta el nombre y no «Source»: en un contenedor sin arrancar está vacío.
    """
    usos: "dict[str, list[Montaje]]" = {}
    for montaje in montajes(raiz):
        if montaje.tipo == "volume" and montaje.driver == "local" and nombre_valido(montaje.nombre):
            usos.setdefault(montaje.nombre, []).append(montaje)
    orden = sorted(usos, key=lambda nombre: (
        not importa(tuple(m.destino for m in usos[nombre])), not any(m.en_marcha for m in usos[nombre]), nombre))
    return [
        Volumen(nombre, tuple(sorted({m.destino for m in usos[nombre]})),
                tuple(sorted({m.contenedor for m in usos[nombre]})))
        for nombre in orden[:MAXIMO]
    ]


def ruta(volumen: Volumen) -> str:
    return f"/{VOLUMENES}/{volumen.nombre}/_data"


def _tipo(ruta_: str, montados: str) -> str:
    """El sistema de ficheros en el que está una ruta: el del montaje más cercano, y de dos iguales, el último."""
    cerca, tipo = -1, ""
    for linea in montados.splitlines():
        antes, separador, despues = linea.partition(" - ")
        campos = antes.split(" ")
        if not separador or len(campos) < 5:
            continue
        punto = _OCTAL.sub(lambda m: chr(int(m[1], 8)), campos[4]).rstrip("/")
        if (ruta_ == punto or ruta_.startswith(punto + "/")) and len(punto) >= cerca:
            cerca, tipo = len(punto), despues.split(" ")[0]
    return tipo


def _base(raiz: str) -> str:
    """Donde están los volúmenes. Aquí sí se siguen enlaces: muchos llevan /var/lib/docker a otro disco, y hasta aquí
    solo escribe root."""
    return os.path.realpath(os.path.join(raiz, VOLUMENES))


def en_red(volumen: Volumen, raiz: str = "/") -> bool:
    try:
        with open(os.path.join(raiz, MONTAJES), encoding="utf-8", errors="surrogateescape") as f:
            montados = f.read()
    except OSError:
        return False
    return EN_RED.fullmatch(_tipo(os.path.join(_base(raiz), volumen.nombre, "_data"), montados)) is not None


def abrir(volumen: Volumen, raiz: str = "/") -> "int | None":
    """El descriptor de la carpeta del volumen. None si no está, es un enlace o está en un disco de red."""
    if not nombre_valido(volumen.nombre) or en_red(volumen, raiz):
        return None
    try:
        actual = os.open(_base(raiz), CARPETA)
    except OSError:
        return None
    # La última, sin permiso para leerla (O_PATH): nobody la tiene que volver a abrir con el suyo.
    for parte, como in ((volumen.nombre, CARPETA), ("_data", CARPETA | os.O_PATH)):
        try:
            siguiente = os.open(parte, como, dir_fd=actual)
        except OSError:
            return None
        finally:
            os.close(actual)
        actual = siguiente
    return actual
