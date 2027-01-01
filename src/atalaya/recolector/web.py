"""Qué corre dentro del servicio web y a qué se conecta su usuario (ADR 0023), también en un contenedor (ADR 0024).

Quien entra por un fallo de la web ejecuta órdenes dentro del servicio web, con su usuario. Cada proceso dice en
/proc/<pid>/cgroup a qué servicio pertenece, y un proceso no cambia de grupo sin ser root. Se buscan tres cosas:

- una shell, un intérprete o una herramienta de red (señal «shell»);
- un programa que corre desde una carpeta temporal («temporal») o que ya se ha borrado («borrado»);
- una conexión del usuario de la web a un puerto raro de internet.

Lo lanza atalaya-procesos. De cada proceso solo lee cgroup, exe, stat y status, y de uno por servicio, la tabla de
conexiones (net/tcp y net/tcp6) y cuál es su red (el enlace ns/net). Nunca abre cmdline, environ, mem ni fd: los argumentos pueden llevar contraseñas. Las
IPs se miran aquí para saber si son públicas y no salen de este fichero (R16).

El nombre de un programa lo elige el atacante: solo sale si pasa una lista cerrada de caracteres.
"""

import fnmatch
import ipaddress
import os
import pwd
import re
import sys
import time
from dataclasses import dataclass, replace
from typing import Callable, Iterable

from atalaya.nucleo import systemd
from atalaya.nucleo.contratos import contiene_ip, unidad_con_ip

from . import contenedores
from .ajustes import Web
from .procesos import (ARRANQUE, BORRADO, CARPETAS, INTERPRETE, PROC, SERVICIO, SERVIDOR, SHELL, TEMPORALES, Proceso,
                       _leer, sin_ip)

NADA = {"servicios": [], "usuarios": [], "procesos": [], "conexiones": []}
ESPERA = 10    # segundos entre las dos miradas
MAXIMO_PROCESOS = 50000
MAXIMO_RED = 4 * 1024 * 1024
MAXIMO = 20            # servicios, procesos y conexiones que salen
MAXIMO_USUARIOS = 200  # un hosting tiene uno por dominio
RARO = "(nombre raro)"
DE_DOCKER = contenedores.DE_DOCKER
DEL_SISTEMA = CARPETAS + ("/opt/", "/usr/local/")

_PROGRAMA = re.compile(r"/[A-Za-z0-9._+/-]{1,150}")
_USUARIO = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\$?")
_UID = re.compile(r"^Uid:\t\d+\t(\d+)\t", re.M)
_INICIAL = re.compile(r"^NSpid:\t[\d\t]+\t1$", re.M)  # su número en cada espacio, del de fuera al suyo
# Podman, Kubernetes, containerd con nerdctl y Docker sin root, que va en la sesión de su usuario.
_DE_OTRO = re.compile(r"/(?:libpod-|cri-containerd-|nerdctl-|docker-[0-9a-f]{64}\.scope|docker/[0-9a-f]{64})")
_ESTABLECIDA, _ESCUCHA = "01", "0A"


@dataclass(frozen=True)
class Conexion:
    uid: int
    puerto: int
    puntas: str  # para reconocerla en la segunda mirada; no sale de aquí
    contenedor: str = ""


def cuenta(uid: int) -> str:
    """El nombre de la cuenta, o «uid1234» si no tiene o es raro."""
    try:
        nombre = pwd.getpwuid(uid).pw_name
    except KeyError:
        nombre = ""
    return nombre if _USUARIO.fullmatch(nombre) and not contiene_ip(nombre) else f"uid{uid}"


def _servicio(cgroup: str) -> "str | None":
    """El servicio del sistema, o None si es de una sesión o de un contenedor (que van aparte)."""
    for linea in cgroup.splitlines():
        if linea.startswith("0::/"):
            trozos = linea[4:].split("/")
            if trozos[0] == "user.slice" or any(t.endswith(".scope") or t.startswith("libpod-") for t in trozos):
                return None
            return next((t for t in reversed(trozos) if SERVICIO.fullmatch(t)), None)
    return None


def contenedores_en_marcha(proc: str = PROC, raiz: str = "/") -> "tuple[list[str], bool]":
    """(los nombres de los de Docker, si hay de otra clase, que no se miran). Para «comprobar»."""
    de_docker, otros = set(), False
    for pid in (n for n in os.listdir(proc) if n.isdigit()):
        try:
            cgroup = _leer(os.path.join(proc, pid, "cgroup"), 64 * 1024)
        except OSError:
            continue
        cual = contenedores.identidad(cgroup)
        if cual:
            de_docker.add(cual)
        else:
            otros = otros or _DE_OTRO.search(cgroup) is not None
    return sorted(contenedores.nombres(de_docker, raiz).values()), otros


def decir(servicios: "list[str]") -> str:
    """«nginx.service, contenedor tienda»."""
    return ", ".join(f"contenedor {s.removeprefix(DE_DOCKER)}" if s.startswith(DE_DOCKER) else s for s in servicios)


def _proceso(proc: str, pid: str) -> "Proceso | None":
    """Un proceso de un servicio, o de un contenedor («docker:» y su identificador). None si no lo es, si ya ha acabado
    o si algo no se entiende."""
    base = os.path.join(proc, pid)
    try:
        cgroup = _leer(os.path.join(base, "cgroup"), 64 * 1024)
        # Primero el contenedor: dentro puede haber un systemd con sus propios servicios.
        contenedor = contenedores.identidad(cgroup)
        servicio = DE_DOCKER + contenedor if contenedor else _servicio(cgroup)
        if servicio is None:
            return None
        ruta = os.readlink(os.path.join(base, "exe"))
        # Detrás del nombre, que va entre paréntesis y puede llevar cualquier cosa: estado, padre… y el inicio (el 22).
        campos = _leer(os.path.join(base, "stat"), 4096).rpartition(")")[2].split()
        estado = _leer(os.path.join(base, "status"), 64 * 1024)
        uid = _UID.search(estado)
        if uid is None:
            return None
        return Proceso(int(pid), servicio, ruta.removesuffix(BORRADO), ruta.endswith(BORRADO), int(uid[1]),
                       int(campos[1]), int(campos[19]), _INICIAL.search(estado) is not None)
    except (OSError, ValueError, IndexError):
        return None


def _por_servicio(proc: str) -> "tuple[dict[str, list[Proceso]], dict[str, list[Proceso]], frozenset[int]]":
    """(los de cada servicio, los de cada contenedor, todos los números de proceso)."""
    servicios: "dict[str, list[Proceso]]" = {}
    de_docker: "dict[str, list[Proceso]]" = {}
    pids = sorted(int(n) for n in os.listdir(proc) if n.isdigit())[:MAXIMO_PROCESOS]
    for pid in pids:
        proceso = _proceso(proc, str(pid))
        if proceso and proceso.servicio.startswith(DE_DOCKER):
            de_docker.setdefault(proceso.servicio.removeprefix(DE_DOCKER), []).append(proceso)
        elif proceso:
            servicios.setdefault(proceso.servicio, []).append(proceso)
    return servicios, de_docker, frozenset(pids)


def _webs_en_docker(de_docker: "dict[str, list[Proceso]]", vivos: "frozenset[int]", patrones: "tuple[str, ...]",
                    raiz: str) -> "dict[str, tuple[list[Proceso], list[Proceso]]]":
    """Los contenedores que son una web: {«docker:<nombre>»: (todos sus procesos, los que hay que mirar)}."""
    nombres = contenedores.nombres(de_docker, raiz) if patrones else {}
    webs = {}
    for cual, procesos in de_docker.items():
        propia = any(fnmatch.fnmatchcase(nombres[cual], patron) for patron in patrones)
        es_web, otros = contenedores.juzgar(procesos, propia, vivos)
        if es_web:
            webs[cual] = (procesos, otros)
    nombres = nombres or contenedores.nombres(webs, raiz)
    return {DE_DOCKER + nombres[cual]: (procesos, [replace(p, servicio=DE_DOCKER + nombres[cual]) for p in otros])
            for cual, (procesos, otros) in webs.items()}


def _senal(proceso: Proceso) -> "str | None":
    if proceso.ruta.startswith(TEMPORALES):
        return "temporal"
    if proceso.borrado and not proceso.ruta.startswith(DEL_SISTEMA):
        return "borrado"
    return "shell" if SHELL.fullmatch(proceso.nombre) else None


def principales(servicios: "list[str]", ejecutar: Callable = systemd.ejecutar) -> "dict[str, int]":
    """El proceso principal de cada servicio, según systemd. 0 si no lo sabe (los de /etc/init.d)."""
    todas = systemd.propiedades(servicios, ["MainPID"], ejecutar)
    if todas is None:
        raise OSError("systemctl no contesta; no se sabe qué servicios son una web")
    return {s: int(p["MainPID"]) for s, p in todas.items() if p.get("MainPID", "").isdigit()}


def _suyos(procesos: "list[Proceso]", principal: "Proceso | None",
           propia: bool) -> "tuple[list[Proceso], list[Proceso]]":
    """(los del servidor web, los que hay que mirar). Sin los primeros, el servicio no es una web.

    Lo decide el proceso principal: así, cron.service no pasa a ser una web porque alguien lance un «nginx» desde su
    crontab, ni certbot.service por lanzar «nginx -t». Si systemd no sabe cuál es, el que cuelgue del proceso 1.
    """
    if any(SERVIDOR.fullmatch(p.nombre) for p in ([principal] if principal else procesos)
           if principal or p.padre == 1):
        # Se miran todos: el nombre lo elige quien lanza el programa, y uno en /tmp puede llamarse «nginx».
        return [p for p in procesos if SERVIDOR.fullmatch(p.nombre)], procesos
    if not propia:
        return [], []
    primero = principal or min(procesos, key=lambda p: (p.inicio, p.pid))
    limite = primero.inicio + ARRANQUE * os.sysconf("SC_CLK_TCK")
    # Si la aplicación arranca con un guion, su shell es solo esa: otra igual, después, sí cuenta. Un python o un ruby
    # sí renueva sus procesos (gunicorn, puma), y se disculpan todos los de su ruta.
    unica = SHELL.fullmatch(primero.nombre) and not INTERPRETE.fullmatch(primero.nombre)
    suyos = [p for p in procesos if p.pid == primero.pid or primero.inicio <= p.inicio <= limite
             or (p.ruta == primero.ruta and not unica)]
    return suyos, [p for p in procesos if p not in suyos]


# --- Conexiones ----------------------------------------------------------------------------------------------


def _punta(texto: str) -> "tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]":
    ip, _, puerto = texto.partition(":")
    if len(ip) not in (8, 32):
        raise ValueError("no es una dirección")
    crudo = b"".join(int(ip[i:i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(ip), 8))
    direccion = ipaddress.ip_address(crudo)
    return getattr(direccion, "ipv4_mapped", None) or direccion, int(puerto, 16)


def _raras(tablas: "list[str]", uids: "set[int] | None", normales: "frozenset[int]",
           contenedor: str = "") -> "set[Conexion]":
    """Las conexiones hacia fuera de esos usuarios (None: de todos), a una dirección pública y a un puerto que no es
    normal."""
    escuchan, candidatas = set(), []
    for tabla in tablas:
        for linea in tabla.splitlines()[1:]:
            campos = linea.split()
            try:
                local, remota, estado, uid = campos[1], campos[2], campos[3], int(campos[7])
                if estado == _ESCUCHA:
                    escuchan.add(int(local.partition(":")[2], 16))
                elif estado == _ESTABLECIDA and (uids is None or uid in uids):
                    puerto_local = int(local.partition(":")[2], 16)
                    direccion, puerto = _punta(remota)
                    if direccion.is_global and puerto not in normales:
                        candidatas.append((puerto_local, Conexion(uid, puerto, f"{local} {remota}", contenedor)))
            except (ValueError, IndexError):
                continue
    return {conexion for puerto_local, conexion in candidatas if puerto_local not in escuchan}


def _tablas(proc: str, procesos: "Iterable[Proceso]") -> "tuple[Proceso | None, list[str]]":
    """Las tablas de conexiones del primero que siga vivo, que son las de todos los de su red."""
    for proceso in procesos:
        try:
            return proceso, [_leer(os.path.join(proc, str(proceso.pid), "net", nombre), MAXIMO_RED)
                             for nombre in ("tcp", "tcp6")]
        except OSError:
            continue  # ha acabado: el siguiente
    return None, []


def _red(proc: str, pid: int) -> str:
    try:
        return os.readlink(os.path.join(proc, str(pid), "ns", "net"))
    except OSError:
        return ""


def _conexiones(proc: str, webs: "Iterable[list[Proceso]]", uids: "set[int]", normales: "frozenset[int]",
                en_docker: "dict[str, tuple[list[Proceso], list[Proceso]]]") -> "set[Conexion]":
    """De un proceso por servicio y por contenedor: cada uno puede tener su propia red."""
    todas: "set[Conexion]" = set()
    for procesos in webs if uids else ():
        todas |= _raras(_tablas(proc, procesos)[1], uids, normales)
    del_servidor = _red(proc, 1)
    for nombre, (procesos, _) in en_docker.items():
        proceso, tablas = _tablas(proc, procesos)
        if proceso is None:
            continue
        # Con su propia red, todo lo que hay es del contenedor. Con la del servidor (--network host), o si no se sabe,
        # se ve lo de todos: solo cuenta lo de sus usuarios.
        propia = _red(proc, proceso.pid) not in ("", del_servidor)
        suyos = None if propia else {p.uid for p in procesos if p.uid != 0 and _senal(p) is None}
        todas |= _raras(tablas, suyos, normales, nombre)
    return todas


# --- La pasada -----------------------------------------------------------------------------------------------


def _programa(proceso: Proceso) -> str:
    if proceso.ruta.startswith("/memfd:"):
        return "/memfd"  # nunca ha estado en el disco
    return proceso.ruta if _PROGRAMA.fullmatch(proceso.ruta) and not unidad_con_ip(proceso.ruta) else RARO


def _por_turnos(lista: list, grupo: Callable) -> list:
    """El primero de cada grupo, luego el segundo de cada uno…: muchos de un grupo no tapan a los de otro."""
    cuantos: dict = {}
    turnos = []
    for uno in lista:
        cuantos[grupo(uno)] = cuantos.get(grupo(uno), 0) + 1
        turnos.append(cuantos[grupo(uno)])
    return [uno for _, uno in sorted(zip(turnos, lista), key=lambda t: t[0])]  # sorted no cambia los empates


def _repartir(raros: "list[tuple[Proceso, str]]") -> "list[tuple[Proceso, str]]":
    """Hasta MAXIMO, por turnos: primero entre programas (25 perl que están en «ignorar» no tapan una shell) y después
    entre servicios y señales (muchas shells no tapan otra cosa)."""
    raros = sorted(raros, key=lambda r: (r[0].servicio, r[1], r[0].pid))
    raros = _por_turnos(raros, lambda r: (r[0].servicio, r[1], r[0].ruta))
    return _por_turnos(raros, lambda r: (r[0].servicio, r[1]))[:MAXIMO]


def mirar(web: Web, proc: str = PROC, esperar: "Callable[[float], None]" = time.sleep,
          nombre: "Callable[[int], str]" = cuenta,
          principales: "Callable[[list[str]], dict[str, int]]" = principales, raiz: str = "/") -> dict:
    """Los servicios web, sus usuarios y lo que no tendría que estar ahí. Si no se puede leer /proc, falla.

    Una web en un contenedor sale como «docker:<nombre>». Sus usuarios no están en «usuarios», que son los del servidor:
    el 1000 de dentro suele ser otra persona fuera, y un sudo suyo parecería de la web.

    Las shells y las conexiones se miran dos veces y solo cuenta lo que sigue: muchas webs lanzan «sh» un instante.
    """
    webs, usuarios, raros = {}, set(), []
    servicios, de_docker, vivos = _por_servicio(proc)
    posibles = {servicio: procesos for servicio, procesos in servicios.items()
                if servicio in web.servicios or any(SERVIDOR.fullmatch(p.nombre) for p in procesos)}
    pids = principales(sorted(posibles)) if posibles else {}
    for servicio, procesos in posibles.items():
        principal = next((p for p in procesos if p.pid == pids.get(servicio)), None)
        servidor, otros = _suyos(procesos, principal, servicio in web.servicios)
        if servidor:
            webs[servicio] = procesos
            usuarios |= {p.uid for p in servidor if p.uid != 0}
            raros += [(p, senal) for p in otros if (senal := _senal(p))]
    en_docker = _webs_en_docker(de_docker, vivos, web.contenedores, raiz)
    raros += [(p, senal) for _, otros in en_docker.values() for p in otros if (senal := _senal(p))]
    conexiones = _conexiones(proc, webs.values(), usuarios, web.puertos_normales, en_docker)
    if conexiones or any(senal == "shell" for _, senal in raros):
        esperar(ESPERA)
        raros = [(p, senal) for p, senal in raros if senal != "shell" or _sigue(proc, p)]
        if conexiones:
            conexiones &= _conexiones(proc, webs.values(), usuarios, web.puertos_normales, en_docker)
    return {
        "servicios": sorted({sin_ip(s) or RARO for s in webs})[:MAXIMO] + sorted(en_docker)[:MAXIMO],
        "usuarios": sorted({nombre(uid) for uid in usuarios})[:MAXIMO_USUARIOS],
        "procesos": [
            {"servicio": p.servicio if p.servicio in en_docker else sin_ip(p.servicio) or RARO,
             "usuario": f"uid{p.uid}" if p.servicio in en_docker else nombre(p.uid), "programa": _programa(p),
             "pid": p.pid, "senal": senal}
            for p, senal in _repartir(raros)
        ],
        "conexiones": [
            {"usuario": usuario, "puerto": puerto, **({"servicio": contenedor} if contenedor else {})}
            for contenedor, usuario, puerto in _por_turnos(sorted({
                (c.contenedor, f"uid{c.uid}" if c.contenedor else nombre(c.uid), c.puerto) for c in conexiones
            }), lambda c: c[0])[:MAXIMO]
        ],
    }


def _sigue(proc: str, antes: Proceso) -> bool:
    ahora = _proceso(proc, str(antes.pid))
    return ahora is not None and (ahora.inicio, ahora.ruta) == (antes.inicio, antes.ruta)
