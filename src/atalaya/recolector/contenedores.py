"""Los contenedores de Docker, vistos desde fuera (ADR 0024).

Los procesos de un contenedor están en el /proc del servidor, y su cgroup dice de cuál son. Aquí se separa a quien ha
entrado por la web de lo que es normal, siguiendo la cadena de padres hasta salir del contenedor:

- lo que cuelga del proceso principal es la aplicación, o quien ha entrado por ella;
- lo que cuelga de otro que viene de fuera es «docker exec»: el administrador, o una comprobación de salud.

Un proceso que se queda sin padre pasa a colgar del principal: ni setsid ni nohup sirven para parecer «docker exec». Con
los procesos del servidor (--pid=host) no es así, y ahí se mira todo.

Nunca se habla con Docker. De él solo se lee el nombre de cada contenedor, en /var/lib/docker/containers, donde solo
escribe root.
"""

import json
import os
import re
from typing import Iterable

from atalaya.nucleo.contratos import unidad_con_ip
from atalaya.nucleo.ficheros import FicheroInseguro, leer_seguro

from .procesos import ARRANQUE, INTERPRETE, SERVIDOR, SHELL, TEMPORALES, Proceso

DE_DOCKER = "docker:"  # delante del nombre de un contenedor, donde iría el del servicio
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


def nombre_de(datos: object, identidad: str) -> str:
    """El nombre que da su configuración; si no se puede decir, el principio de su identificador."""
    nombre = datos.get("Name") if isinstance(datos, dict) else None
    if not isinstance(nombre, str):
        return identidad[:CORTO]
    nombre = nombre.removeprefix("/")
    # Con lo mismo que mira el analizador: un nombre que no aceptase tiraría el lote entero, con todas las webs.
    return nombre if NOMBRE.fullmatch(nombre) and not unidad_con_ip(DE_DOCKER + nombre) else identidad[:CORTO]


def _nombre(identidad: str, raiz: str) -> str:
    try:
        datos = json.loads(leer_seguro(os.path.join(raiz, CARPETA, identidad, "config.v2.json"), MAXIMO_CONFIG).datos)
    except (OSError, FicheroInseguro, ValueError, RecursionError):
        return identidad[:CORTO]
    return nombre_de(datos, identidad)


def nombres(identidades: Iterable[str], raiz: str = "/") -> "dict[str, str]":
    """El nombre de cada contenedor; si no se puede leer o decir, el principio de su identificador."""
    return {uno: _nombre(uno, raiz) if i < MAXIMO else uno[:CORTO] for i, uno in enumerate(sorted(identidades))}


def _de_arriba(suyos: "dict[int, Proceso]") -> "dict[int, int | None]":
    """De cada proceso del contenedor, aquel del que cuelga y que tiene su padre fuera. None si hay un bucle: entre que
    se lee un proceso y otro, un número se puede haber reutilizado.

    Cada uno se recorre una vez: dentro se pueden encadenar miles de procesos para que la pasada no acabe a tiempo.
    """
    arriba: "dict[int, int | None]" = {}
    for pid in suyos:
        camino: "dict[int, None]" = {}
        while pid not in arriba and pid not in camino and suyos[pid].padre in suyos:
            camino[pid] = None
            pid = suyos[pid].padre
        cual = arriba[pid] if pid in arriba else None if pid in camino else pid
        arriba[pid] = cual
        arriba.update(dict.fromkeys(camino, cual))
    return arriba


def _cuando_arranco(principal: Proceso, procesos: "list[Proceso]") -> "int | None":
    """Cuándo empezó a atender el servidor web conocido. None si no hay ninguno.

    Si el principal es el servidor, puede venir de un guion que acabó en «exec», y conserva la hora del guion: vale más
    la de su primer trabajador.
    """
    otros = [p.inicio for p in procesos if p is not principal and SERVIDOR.fullmatch(p.nombre)]
    if otros:
        return min(otros)
    return principal.inicio if SERVIDOR.fullmatch(principal.nombre) else None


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
    # docker exec y las comprobaciones de salud. Sin un espacio de procesos propio (--pid=host), lo que pierde a su padre
    # también cuelga de fuera: no se distinguen, y se mira todo.
    ajenos = {p.pid for p in de_fuera if p is not principal} if principal.inicial else set()
    arriba = _de_arriba(suyos)
    dentro = [p for p in procesos if p is not principal and arriba[p.pid] not in ajenos]
    servidor = _cuando_arranco(principal, dentro)
    if servidor is None and not propia:
        return False, []
    # Lo que arranca con el contenedor es de la aplicación. Junto a un servidor conocido, solo lo que ya estaba cuando
    # empezó a atender: quien entra por la web entra después. Si no, bastaría con esperar a que se reinicie.
    limite = principal.inicio + ARRANQUE * os.sysconf("SC_CLK_TCK")
    limite = limite if servidor is None else min(limite, servidor)
    # gunicorn o supervisord renuevan sus procesos de Python: cuentan como suyos todos los de esa ruta.
    interpretes = {p.ruta for p in [principal, *dentro] if p.inicio <= limite and INTERPRETE.fullmatch(p.nombre)
                   and not p.ruta.startswith(TEMPORALES)}

    def es_suyo(proceso: Proceso) -> bool:
        if proceso.ruta in interpretes and not proceso.borrado:
            return True
        return proceso.inicio <= limite and bool(SHELL.fullmatch(proceso.nombre)) \
            and not proceso.borrado and not proceso.ruta.startswith(TEMPORALES)

    return True, [p for p in dentro if not es_suyo(p)]
