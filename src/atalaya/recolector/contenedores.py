"""Los contenedores de Docker, vistos desde fuera (ADR 0024).

Los procesos de un contenedor están en el /proc del servidor, y su cgroup dice de cuál son. Aquí se separa a quien ha
entrado por la web de lo que es normal, siguiendo la cadena de padres hasta salir del contenedor:

- lo que cuelga del proceso principal es la aplicación, o quien ha entrado por ella;
- lo que cuelga de otro que viene de fuera es «docker exec»: el administrador, o una comprobación de salud.

Un proceso que se queda sin padre pasa a colgar del principal: ni setsid ni nohup sirven para parecer «docker exec».

Nunca se habla con Docker. De él solo se lee el nombre de cada contenedor, en /var/lib/docker/containers, donde solo
escribe root.
"""

import json
import os
import re
from typing import Iterable

from atalaya.nucleo.contratos import contiene_ip
from atalaya.nucleo.ficheros import FicheroInseguro, leer_seguro

from .procesos import ARRANQUE, INTERPRETE, SERVIDOR, SHELL, TEMPORALES, Proceso

CARPETA = "var/lib/docker/containers"
NOMBRE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
MAXIMO = 200                  # contenedores de los que se lee el nombre
MAXIMO_CONFIG = 1024 * 1024
CORTO = 12                    # como enseña Docker un identificador
_IDENTIDAD = re.compile(r"[0-9a-f]{64}")
_AMBITO = re.compile(r"docker-([0-9a-f]{64})\.scope")


def identidad(cgroup: str) -> "str | None":
    """De qué contenedor de Docker es un proceso, según su /proc/<pid>/cgroup. None si no es de ninguno.

    Lo que cuelga de user.slice no cuenta: ahí un usuario puede crear grupos con el nombre que quiera.
    """
    for linea in cgroup.splitlines():
        if not linea.startswith("0::/"):
            continue
        trozos = linea[4:].split("/")
        if trozos[0] == "user.slice":
            return None
        for i, trozo in enumerate(trozos):  # el primero: uno dentro de otro es del de fuera
            ambito = _AMBITO.fullmatch(trozo)
            if ambito:
                return ambito[1]
            if trozo == "docker" and i + 1 < len(trozos) and _IDENTIDAD.fullmatch(trozos[i + 1]):
                return trozos[i + 1]
    return None


def _nombre(identidad: str, raiz: str) -> str:
    try:
        datos = json.loads(leer_seguro(os.path.join(raiz, CARPETA, identidad, "config.v2.json"), MAXIMO_CONFIG).datos)
        nombre = datos["Name"].removeprefix("/")
    except (OSError, FicheroInseguro, ValueError, RecursionError, LookupError, TypeError, AttributeError):
        return identidad[:CORTO]
    return nombre if NOMBRE.fullmatch(nombre) and not contiene_ip(nombre) else identidad[:CORTO]


def nombres(identidades: Iterable[str], raiz: str = "/") -> "dict[str, str]":
    """El nombre de cada contenedor; si no se puede leer o decir, el principio de su identificador."""
    return {uno: _nombre(uno, raiz) if i < MAXIMO else uno[:CORTO] for i, uno in enumerate(sorted(identidades))}


def _de_arriba(proceso: Proceso, suyos: "dict[int, Proceso]") -> "Proceso | None":
    """El proceso del contenedor del que cuelga, el que tiene su padre fuera. None si hay un bucle: entre que se lee un
    proceso y otro, un número se puede haber reutilizado."""
    vistos = set()
    while proceso.padre in suyos:
        if proceso.pid in vistos:
            return None
        vistos.add(proceso.pid)
        proceso = suyos[proceso.padre]
    return proceso


def juzgar(procesos: "list[Proceso]", propia: bool, vivos: "frozenset[int]") -> "tuple[bool, list[Proceso]]":
    """(si es una web, los procesos que hay que mirar) de un contenedor.

    propia: está en «contenedores», en la configuración. vivos: todos los procesos del servidor. Si el padre de uno no
    está entre ellos, ha acabado mientras se leía: no es «docker exec», y se mira.
    """
    suyos = {p.pid: p for p in procesos}
    de_fuera = [p for p in procesos if p.padre not in suyos and p.padre in vivos]
    if not de_fuera:
        return False, []
    principal = min(de_fuera, key=lambda p: (p.inicio, p.pid))
    ajenos = {p.pid for p in de_fuera if p is not principal}  # docker exec y las comprobaciones de salud
    dentro = []
    for proceso in procesos:
        arriba = _de_arriba(proceso, suyos)
        if proceso is not principal and (arriba is None or arriba.pid not in ajenos):
            dentro.append(proceso)
    servidores = [p.inicio for p in [principal, *dentro] if SERVIDOR.fullmatch(p.nombre)]
    conocido = bool(servidores)
    if not conocido and not propia:
        return False, []
    limite = principal.inicio + ARRANQUE * os.sysconf("SC_CLK_TCK")
    # gunicorn o supervisord renuevan sus procesos de Python: cuentan como suyos todos los de esa ruta. Junto a un
    # servidor conocido, solo si ya estaban cuando arrancó: quien entra por la web entra después.
    limite_interprete = min([limite, *servidores])
    interpretes = {p.ruta for p in [principal, *dentro]
                   if p.inicio <= limite_interprete and INTERPRETE.fullmatch(p.nombre)
                   and not p.ruta.startswith(TEMPORALES)}

    def es_suyo(proceso: Proceso) -> bool:
        if proceso.ruta in interpretes and not proceso.borrado:
            return True
        # Con un servidor conocido no hay tregua al arrancar: bastaría con esperar a que se reinicie el contenedor.
        return not conocido and proceso.inicio <= limite and bool(SHELL.fullmatch(proceso.nombre)) \
            and not proceso.borrado and not proceso.ruta.startswith(TEMPORALES)

    return True, [p for p in dentro if not es_suyo(p)]
