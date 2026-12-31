"""Qué corre dentro del servicio web y a qué se conecta su usuario (ADR 0023).

Quien entra por un fallo de la web ejecuta órdenes dentro del servicio web, con su usuario. Cada proceso dice en
/proc/<pid>/cgroup a qué servicio pertenece, y un proceso no cambia de grupo sin ser root. Se buscan tres cosas:

- una shell, un intérprete o una herramienta de red (señal «shell»);
- un programa que corre desde una carpeta temporal («temporal») o que ya se ha borrado («borrado»);
- una conexión del usuario de la web a un puerto raro de internet.

Lo lanza atalaya-procesos. De cada proceso solo lee cgroup, exe, stat y status, y de uno por servicio, la tabla de
conexiones (net/tcp y net/tcp6). Nunca abre cmdline, environ, mem ni fd: los argumentos pueden llevar contraseñas. Las
IPs se miran aquí para saber si son públicas y no salen de este fichero (R16).

El nombre de un programa lo elige el atacante: solo sale si pasa una lista cerrada de caracteres.
"""

import ipaddress
import os
import pwd
import re
import sys
import time
from dataclasses import dataclass
from typing import Callable, Iterable

from atalaya.nucleo import systemd
from atalaya.nucleo.contratos import contiene_ip, unidad_con_ip

from .ajustes import Web
from .procesos import BORRADO, CARPETAS, PROC, SERVICIO, _leer, sin_ip

NADA = {"servicios": [], "usuarios": [], "procesos": [], "conexiones": []}
ESPERA = 10    # segundos entre las dos miradas
ARRANQUE = 10  # segundos: lo que arranca con una aplicación propia es suyo (npm deja un «sh -c» toda la vida)
MAXIMO_PROCESOS = 50000
MAXIMO_RED = 4 * 1024 * 1024
MAXIMO = 20            # servicios, procesos y conexiones que salen
MAXIMO_USUARIOS = 200  # un hosting tiene uno por dominio
RARO = "(nombre raro)"
TEMPORALES = ("/tmp/", "/var/tmp/", "/dev/shm/")
DEL_SISTEMA = CARPETAS + ("/opt/", "/usr/local/")

SERVIDOR = re.compile(r"nginx|apache2|httpd|php-fpm[0-9.]*|caddy|lighttpd|openresty|frankenphp")
SHELL = re.compile(r"sh|dash|bash|zsh|ksh|busybox|nc|nc\..*|ncat|socat|telnet|(?:python|perl|ruby)[0-9.]*")
_INTERPRETE = re.compile(r"(?:python|perl|ruby)[0-9.]*")
_PROGRAMA = re.compile(r"/[A-Za-z0-9._+/-]{1,150}")
_USUARIO = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\$?")
_UID = re.compile(r"^Uid:\t\d+\t(\d+)\t", re.M)
_CONTENEDOR = re.compile(r"/(?:docker-|docker/|libpod-|cri-containerd-)")
_ESTABLECIDA, _ESCUCHA = "01", "0A"


@dataclass(frozen=True)
class Proceso:
    pid: int
    servicio: str
    ruta: str      # el programa, sin « (deleted)»
    borrado: bool
    uid: int
    padre: int
    inicio: int    # en tics desde que arrancó el servidor

    @property
    def nombre(self) -> str:
        return os.path.basename(self.ruta)


@dataclass(frozen=True)
class Conexion:
    uid: int
    puerto: int
    puntas: str  # para reconocerla en la segunda mirada; no sale de aquí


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


def hay_contenedores(proc: str = PROC) -> bool:
    """Si hay algún contenedor en marcha: lo que corre dentro no se mira todavía, y «comprobar» lo dice."""
    for pid in (n for n in os.listdir(proc) if n.isdigit()):
        try:
            if _CONTENEDOR.search(_leer(os.path.join(proc, pid, "cgroup"), 64 * 1024)):
                return True
        except OSError:
            continue
    return False


def _proceso(proc: str, pid: str) -> "Proceso | None":
    """Un proceso de un servicio. None si no lo es, si ya ha acabado o si algo no se entiende."""
    base = os.path.join(proc, pid)
    try:
        servicio = _servicio(_leer(os.path.join(base, "cgroup"), 64 * 1024))
        if servicio is None:
            return None
        ruta = os.readlink(os.path.join(base, "exe"))
        # Detrás del nombre, que va entre paréntesis y puede llevar cualquier cosa: estado, padre… y el inicio (el 22).
        campos = _leer(os.path.join(base, "stat"), 4096).rpartition(")")[2].split()
        uid = _UID.search(_leer(os.path.join(base, "status"), 64 * 1024))
        if uid is None:
            return None
        return Proceso(int(pid), servicio, ruta.removesuffix(BORRADO), ruta.endswith(BORRADO), int(uid[1]),
                       int(campos[1]), int(campos[19]))
    except (OSError, ValueError, IndexError):
        return None


def _por_servicio(proc: str) -> "dict[str, list[Proceso]]":
    servicios: "dict[str, list[Proceso]]" = {}
    pids = sorted((n for n in os.listdir(proc) if n.isdigit()), key=int)[:MAXIMO_PROCESOS]
    for pid in pids:
        proceso = _proceso(proc, pid)
        if proceso:
            servicios.setdefault(proceso.servicio, []).append(proceso)
    return servicios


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
    unica = SHELL.fullmatch(primero.nombre) and not _INTERPRETE.fullmatch(primero.nombre)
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


def _raras(tablas: "list[str]", uids: "set[int]", normales: "frozenset[int]") -> "set[Conexion]":
    """Las conexiones hacia fuera de esos usuarios, a una dirección pública y a un puerto que no es normal."""
    escuchan, candidatas = set(), []
    for tabla in tablas:
        for linea in tabla.splitlines()[1:]:
            campos = linea.split()
            try:
                local, remota, estado, uid = campos[1], campos[2], campos[3], int(campos[7])
                if estado == _ESCUCHA:
                    escuchan.add(int(local.partition(":")[2], 16))
                elif estado == _ESTABLECIDA and uid in uids:
                    puerto_local = int(local.partition(":")[2], 16)
                    direccion, puerto = _punta(remota)
                    if direccion.is_global and puerto not in normales:
                        candidatas.append((puerto_local, Conexion(uid, puerto, f"{local} {remota}")))
            except (ValueError, IndexError):
                continue
    return {conexion for puerto_local, conexion in candidatas if puerto_local not in escuchan}


def _conexiones(proc: str, webs: "Iterable[list[Proceso]]", uids: "set[int]",
                normales: "frozenset[int]") -> "set[Conexion]":
    """De un proceso por servicio: cada servicio puede tener su propia red."""
    todas: "set[Conexion]" = set()
    if not uids:
        return todas
    for procesos in webs:
        for proceso in procesos:
            try:
                tablas = [_leer(os.path.join(proc, str(proceso.pid), "net", nombre), MAXIMO_RED)
                          for nombre in ("tcp", "tcp6")]
            except OSError:
                continue  # ha acabado: el siguiente del mismo servicio
            todas |= _raras(tablas, uids, normales)
            break
    return todas


# --- La pasada -----------------------------------------------------------------------------------------------


def _programa(proceso: Proceso) -> str:
    if proceso.ruta.startswith("/memfd:"):
        return "/memfd"  # nunca ha estado en el disco
    return proceso.ruta if _PROGRAMA.fullmatch(proceso.ruta) and not unidad_con_ip(proceso.ruta) else RARO


def _repartir(raros: "list[tuple[Proceso, str]]") -> "list[tuple[Proceso, str]]":
    """Hasta MAXIMO, por turnos: primero entre programas (25 perl que están en «ignorar» no tapan una shell) y después
    entre servicios y señales (muchas shells no tapan otra cosa)."""
    def por_turnos(lista, grupo):
        cuantos: dict = {}
        turnos = []
        for uno in lista:
            cuantos[grupo(uno)] = cuantos.get(grupo(uno), 0) + 1
            turnos.append(cuantos[grupo(uno)])
        return [uno for _, uno in sorted(zip(turnos, lista), key=lambda t: t[0])]  # sorted no cambia los empates

    raros = sorted(raros, key=lambda r: (r[0].servicio, r[1], r[0].pid))
    raros = por_turnos(raros, lambda r: (r[0].servicio, r[1], r[0].ruta))
    return por_turnos(raros, lambda r: (r[0].servicio, r[1]))[:MAXIMO]


def mirar(web: Web, proc: str = PROC, esperar: "Callable[[float], None]" = time.sleep,
          nombre: "Callable[[int], str]" = cuenta,
          principales: "Callable[[list[str]], dict[str, int]]" = principales) -> dict:
    """Los servicios web, sus usuarios y lo que no tendría que estar ahí. Si no se puede leer /proc, falla.

    Las shells y las conexiones se miran dos veces y solo cuenta lo que sigue: muchas webs lanzan «sh» un instante.
    """
    webs, usuarios, raros = {}, set(), []
    posibles = {servicio: procesos for servicio, procesos in _por_servicio(proc).items()
                if servicio in web.servicios or any(SERVIDOR.fullmatch(p.nombre) for p in procesos)}
    pids = principales(sorted(posibles)) if posibles else {}
    for servicio, procesos in posibles.items():
        principal = next((p for p in procesos if p.pid == pids.get(servicio)), None)
        servidor, otros = _suyos(procesos, principal, servicio in web.servicios)
        if servidor:
            webs[servicio] = procesos
            usuarios |= {p.uid for p in servidor if p.uid != 0}
            raros += [(p, senal) for p in otros if (senal := _senal(p))]
    conexiones = _conexiones(proc, webs.values(), usuarios, web.puertos_normales)
    if conexiones or any(senal == "shell" for _, senal in raros):
        esperar(ESPERA)
        raros = [(p, senal) for p, senal in raros if senal != "shell" or _sigue(proc, p)]
        if conexiones:
            conexiones &= _conexiones(proc, webs.values(), usuarios, web.puertos_normales)
    return {
        "servicios": sorted({sin_ip(s) or RARO for s in webs})[:MAXIMO],
        "usuarios": sorted({nombre(uid) for uid in usuarios})[:MAXIMO_USUARIOS],
        "procesos": [
            {"servicio": sin_ip(p.servicio) or RARO, "usuario": nombre(p.uid), "programa": _programa(p), "pid": p.pid,
             "senal": senal}
            for p, senal in _repartir(raros)
        ],
        "conexiones": [
            {"usuario": usuario, "puerto": puerto}
            for usuario, puerto in sorted({(nombre(c.uid), c.puerto) for c in conexiones})[:MAXIMO]
        ],
    }


def _sigue(proc: str, antes: Proceso) -> bool:
    ahora = _proceso(proc, str(antes.pid))
    return ahora is not None and (ahora.inicio, ahora.ruta) == (antes.inicio, antes.ruta)
