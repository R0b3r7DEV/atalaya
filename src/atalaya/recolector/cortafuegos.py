"""El cortafuegos en la foto del sistema (ADR 0006 y 0025): una huella por tabla de nftables y, aparte, lo de Docker.

Docker reescribe sus reglas en cada despliegue. Aquí se separan de las demás para que la huella de una tabla solo
cambie cuando la cambia una persona. Una regla es de Docker si encaja **entera** en una de las FORMAS, en la tabla y la
cadena donde Docker la pone, con una red de Docker que existe y una dirección de esa red que no es del propio servidor.
Ante la duda, es de una persona y avisa. DOCKER-USER, y el salto a ella, son siempre de una persona. También lo que se
adelante a ese salto: pasaría sin que lo miraran las reglas del dueño.

Las direcciones se miran y se olvidan: de las reglas de Docker salen una huella común y los puertos publicados.
"""

import fnmatch
import hashlib
import os
import re
import socket
import struct
import subprocess
from ipaddress import IPv4Address, IPv4Network

NFT = "/usr/sbin/nft"
RED = "/proc/net"
ENTORNO = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
MAXIMO_SALIDA = 16 * 1024 * 1024  # R6
MAXIMO_PUERTOS = 500  # con más, la tabla es de una persona: nadie esconde un puerto entre miles
TIEMPO_NFT = 30

INTERFAZ = re.compile(r"docker0|br-[0-9a-f]{12}")
BUCLE = IPv4Network("127.0.0.0/8")
NINGUNA = "docker reglas ninguna"

_FILTER, _NAT, _RAW = ("ip filter", "ip6 filter"), ("ip nat", "ip6 nat"), ("ip raw",)
TABLAS_DE_DOCKER = (*_FILTER, *_NAT, *_RAW, "ip6 raw")
_BR = rf'"(?P<puente>{INTERFAZ.pattern})"'
_MISMO = '"(?P=puente)"'
_IP = r"(?P<destino>[\d.]{7,15})"
_NET = r"(?P<red>[\d.]{7,15}/\d{1,2})"
_DPORT = r"(?:tcp|udp) dport \d{1,5}"  # sctp, no: el evento no sabría contarlo
_SALTO_DEL_DUENO = "counter jump DOCKER-USER"
_AISLAR = "DOCKER-ISOLATION-STAGE-1"
_AISLAR_2 = "DOCKER-ISOLATION-STAGE-2"

# Las condiciones del principio de una regla. Se tienen que cumplir todas, así que su orden da igual: el nft de Debian 12
# las escribe en otro. Aquí se ponen siempre en este.
_CONDICION = re.compile(r'(ip saddr|ip daddr|iifname|oifname) (?:!= )?(?:"[^" ]+"|[\d./]+) ', re.ASCII)
_ORDEN = ("ip saddr", "ip daddr", "iifname", "oifname")

# (tablas, cadenas, regla entera). Vistas en Docker 20, 26 y 29, con «userland-proxy» encendido y apagado.
FORMAS = tuple((tablas, cadenas, re.compile(regla, re.ASCII)) for tablas, cadenas, regla in (
    (_FILTER, ("FORWARD",), rf"counter jump (?:DOCKER-FORWARD|{_AISLAR})"),
    (_FILTER, ("DOCKER-FORWARD",), r"counter jump DOCKER-(?:CT|INTERNAL|BRIDGE)"),
    (_FILTER, ("FORWARD", "DOCKER-BRIDGE"), rf"oifname {_BR} counter jump DOCKER"),
    (_FILTER, ("FORWARD", "DOCKER-CT"), rf"oifname {_BR} ct state related,established counter accept"),
    (_FILTER, ("DOCKER-FORWARD",), rf"iifname {_BR} counter accept"),
    (_FILTER, ("FORWARD", "DOCKER-FORWARD"), rf"iifname {_BR} oifname (?:!= )?{_MISMO} counter accept"),
    (_FILTER, ("DOCKER",), rf"iifname != {_BR} oifname {_MISMO} counter drop"),
    (_FILTER, (_AISLAR,), rf"iifname {_BR} oifname != {_MISMO} counter jump {_AISLAR_2}"),
    (_FILTER, (_AISLAR_2,), rf"oifname {_BR} counter drop"),
    (_FILTER, (_AISLAR, _AISLAR_2), r"counter return"),
    (_FILTER, (_AISLAR, "DOCKER-INTERNAL"), rf"ip saddr != {_NET} oifname {_BR} counter drop"),
    (_FILTER, (_AISLAR, "DOCKER-INTERNAL"), rf"ip daddr != {_NET} iifname {_BR} counter drop"),
    (_FILTER, ("DOCKER",), rf"ip daddr {_IP} iifname != {_BR} oifname {_MISMO} {_DPORT} counter accept"),
    (_NAT, ("PREROUTING", "OUTPUT"),
     r"(?:ip daddr != 127\.0\.0\.0/8 |ip6 daddr != ::1 )?fib daddr type local counter jump DOCKER"),
    (_NAT, ("DOCKER",), rf"iifname {_BR} counter return"),
    (_NAT, ("POSTROUTING",), rf"ip saddr {_NET} oifname != {_BR} counter masquerade"),
    (_NAT, ("POSTROUTING",), rf"oifname {_BR} fib saddr type local counter masquerade"),
    (_NAT, ("POSTROUTING",), rf"ip saddr {_IP} ip daddr (?P=destino) {_DPORT} counter masquerade"),
    (_NAT, ("DOCKER",), rf"(?:ip daddr (?P<escucha>[\d.]{{7,15}}) )?(?:iifname != {_BR} )?"
                        rf"(?P<protocolo>tcp|udp) dport (?P<puerto>\d{{1,5}}) counter dnat to {_IP}:\d{{1,5}}"),
    (_RAW, ("PREROUTING",), rf"ip daddr {_IP} iifname != {_BR} counter drop"),
    (_RAW, ("PREROUTING",), rf'ip daddr 127\.0\.0\.1 iifname != "lo" {_DPORT} counter drop'),
))


def _nombre(texto: str) -> str:
    """Un nombre que no puede romper la línea, como en foto.py."""
    return re.sub(r"[^A-Za-z0-9._@+-]", "_", texto)[:100] or "_"


def _leer(ruta: str) -> str:
    """El texto, o nada si no se puede leer entero: cortado, faltarían direcciones sin que nadie lo supiera."""
    try:
        with open(ruta, "rb") as fichero:
            datos = fichero.read(MAXIMO_SALIDA + 1)
    except OSError:
        return ""
    return datos.decode("ascii", "replace") if len(datos) <= MAXIMO_SALIDA else ""


# --- Lo que hay en el servidor -------------------------------------------------------------------------------


def _direccion(hexadecimal: str) -> str:
    """Una dirección de /proc/net/route: el número de 32 bits, tal como está en la memoria de la máquina."""
    return socket.inet_ntoa(struct.pack("=I", int(hexadecimal, 16)))


def redes(proc_net: str = RED) -> "dict[str, IPv4Network]":
    """Las redes de Docker que existen: interfaz -> red. Si una interfaz tiene dos, no se sabe cuál es y no cuenta."""
    vistas: dict[str, set[IPv4Network]] = {}
    for linea in _leer(os.path.join(proc_net, "route")).splitlines()[1:]:
        campos = linea.split()
        if len(campos) < 8 or not INTERFAZ.fullmatch(campos[0]) or campos[2] != "00000000":  # con pasarela, no
            continue
        try:
            red = IPv4Network(f"{_direccion(campos[1])}/{_direccion(campos[7])}")
        except (ValueError, struct.error):
            continue
        if red.prefixlen:
            vistas.setdefault(campos[0], set()).add(red)
    return {interfaz: suyas.pop() for interfaz, suyas in vistas.items() if len(suyas) == 1}


def propias(proc_net: str = RED) -> "set[IPv4Network]":
    """Las direcciones del propio servidor, de fib_trie. Un reenvío a una de ellas no lleva a un contenedor.

    Casi siempre son de una en una (/32), pero un «ip route add local» hace suya una red entera."""
    encontradas, actual = set(), None
    for linea in _leer(os.path.join(proc_net, "fib_trie")).splitlines():
        texto = linea.strip()
        if texto.startswith("|-- "):
            actual = texto[4:]
        elif actual and (local := re.fullmatch(r"/(\d{1,2}) host LOCAL(?: .*)?", texto, re.ASCII)):
            try:
                encontradas.add(IPv4Network(f"{actual}/{local.group(1)}", strict=False))
            except ValueError:
                continue
    return encontradas


# --- De quién es cada regla ----------------------------------------------------------------------------------


def _es_propia(direccion: IPv4Address, del_servidor: "set[IPv4Network]") -> bool:
    return any(IPv4Network((direccion, largo), strict=False) in del_servidor for largo in range(32, 0, -1))


def _ordenada(regla: str) -> str:
    condiciones, fin = [], 0
    while encaja := _CONDICION.match(regla, fin):
        condiciones.append((_ORDEN.index(encaja.group(1)), encaja.group()))
        fin = encaja.end()
    return "".join(texto for _, texto in sorted(condiciones, key=lambda c: c[0])) + regla[fin:]


def de_docker(
    tabla: str, cadena: str, regla: str, suyas: "dict[str, IPv4Network]", del_servidor: "set[IPv4Network]",
) -> "re.Match | None":
    """La forma de Docker en la que encaja la regla, o None si es de una persona."""
    regla = _ordenada(regla)
    for tablas, cadenas, forma in FORMAS:
        encaja = forma.fullmatch(regla) if tabla in tablas and cadena in cadenas else None
        if encaja and _existe(encaja.groupdict(), suyas, del_servidor):
            return encaja
    return None


def _existe(partes: dict, suyas: "dict[str, IPv4Network]", del_servidor: "set[IPv4Network]") -> bool:
    """La red, la dirección y el puerto de la regla son de verdad y de Docker."""
    puente = partes.get("puente")
    candidatas = [suyas[puente]] if puente in suyas else [] if puente else list(suyas.values())
    if not candidatas:
        return False
    try:
        if partes.get("red") and IPv4Network(partes["red"]) not in candidatas:
            return False
        if partes.get("destino"):
            destino = IPv4Address(partes["destino"])
            if not any(destino in red for red in candidatas) or _es_propia(destino, del_servidor):
                return False
        if partes.get("escucha"):
            IPv4Address(partes["escucha"])
    except ValueError:
        return False
    return not partes.get("puerto") or 0 < int(partes["puerto"]) < 65536


def _puerto(partes: dict) -> "tuple[str, int, str] | None":
    if not partes.get("puerto"):
        return None
    local = partes.get("escucha") and IPv4Address(partes["escucha"]) in BUCLE
    return partes["protocolo"], int(partes["puerto"]), "local" if local else "red"


# --- La foto -------------------------------------------------------------------------------------------------


def _reglas(lineas: "list[str]"):
    """(indice, cadena, regla) de cada regla de una tabla. Lo que no está en una cadena no es una regla."""
    cadena = None
    for indice, linea in enumerate(lineas):
        cabecera = re.fullmatch(r"\tchain (\S+) \{", linea)
        if cabecera:
            cadena = cabecera.group(1)
        elif linea == "\t}":
            cadena = None
        elif cadena is not None and linea.startswith("\t\t"):
            yield indice, cadena, linea[2:]


def _las_de_docker(tabla: str, lineas: "list[str]", suyas, del_servidor):
    """(indice, cadena, regla, su forma) de las reglas de Docker de una tabla, si además están en su sitio."""
    reglas = list(_reglas(lineas))
    salto = next((i for i, cadena, regla in reglas if cadena == "FORWARD" and regla == _SALTO_DEL_DUENO), -1)
    ultima = {cadena: indice for indice, cadena, _ in reglas}
    for indice, cadena, regla in reglas:
        if (cadena == "FORWARD" and indice < salto) or (regla == "counter return" and indice != ultima[cadena]):
            continue  # se adelanta a las reglas del dueño, o sale de la cadena antes de aislar las redes
        encaja = de_docker(tabla, cadena, regla, suyas, del_servidor)
        if encaja:
            yield indice, cadena, regla, encaja


def _normal(lineas: "list[str]", quitar: "set[int]") -> str:
    """La tabla sin lo de Docker y con las cadenas por orden: al reiniciar, Docker las cambia de sitio.

    Una cadena vacía, o que solo acepta lo que pasa, no hace nada y no cuenta: Docker las pone y las quita.
    """
    fuera, cadenas, actual = [], [], None
    for indice, linea in enumerate(lineas):
        if indice in quitar or not linea or linea == "}":
            continue
        if re.fullmatch(r"\tchain \S+ \{", linea):
            actual = [linea]
            cadenas.append(actual)
        elif linea == "\t}" and actual is not None:
            actual = None
        else:
            (fuera if actual is None else actual).append(linea)
    con_algo = [
        cadena for cadena in cadenas
        if any(not re.fullmatch(r"\t\ttype .*; policy accept;", linea) for linea in cadena[1:])
    ]
    return "\n".join([*fuera, *("\n".join(cadena) for cadena in sorted(con_algo))])


def _tablas(texto: str, ignorar: "tuple[str, ...]") -> "dict[str, list[str]]":
    tablas: dict[str, list[str]] = {}
    actual = None
    for linea in texto.splitlines():
        cabecera = re.fullmatch(r"table (\S+) (\S+) \{", linea)
        if cabecera:
            actual = f"{_nombre(cabecera.group(1))} {_nombre(cabecera.group(2))}"
            if any(fnmatch.fnmatchcase(cabecera.group(2), patron) for patron in ignorar):
                actual = None
            else:
                tablas.setdefault(actual, [])
            continue
        if actual is not None:
            tablas[actual].append(linea)
        if linea == "}":
            actual = None
    return tablas


def separar(
    texto: str, ignorar: "tuple[str, ...]", suyas: "dict[str, IPv4Network]", del_servidor: "set[IPv4Network]",
) -> list[str]:
    """Las líneas de la foto: una huella por tabla, sin lo de Docker, y después lo de Docker."""
    tablas = _tablas(texto, ignorar)
    if not tablas:
        return ["nftables vacío", NINGUNA]
    quitar: dict[str, set[int]] = {}
    docker: "list[tuple[str, str, str]]" = []
    puertos: "set[tuple[str, int, str]]" = set()
    for tabla in TABLAS_DE_DOCKER if suyas else ():
        encontradas = list(_las_de_docker(tabla, tablas.get(tabla, []), suyas, del_servidor))
        publicados = {_puerto(encaja.groupdict()) for _, _, _, encaja in encontradas}
        publicados.discard(None)
        if len(publicados) <= MAXIMO_PUERTOS:
            quitar[tabla] = {indice for indice, _, _, _ in encontradas}
            docker.extend((tabla, cadena, regla) for _, cadena, regla, _ in encontradas)
            puertos |= publicados
    lineas = []
    for tabla, contenido in sorted(tablas.items()):
        de_siempre = not docker or tabla not in TABLAS_DE_DOCKER
        texto_tabla = "\n".join(contenido) if de_siempre else _normal(contenido, quitar.get(tabla, set()))
        lineas.append(f"nftables {tabla} {hashlib.sha256(texto_tabla.encode('utf-8')).hexdigest()}")
    if not docker:
        return [*lineas, NINGUNA]
    # Las cadenas, por orden; dentro de cada una, las reglas como están: la primera que encaja es la que decide.
    en_orden = "\n".join(" ".join(regla) for regla in sorted(docker, key=lambda r: r[:2]))
    lineas.append(f"docker reglas {hashlib.sha256(en_orden.encode('utf-8')).hexdigest()}")
    lineas.extend(f"docker puerto {protocolo} {puerto} {ambito}" for protocolo, puerto, ambito in sorted(puertos))
    return lineas


def nftables(ignorar: "tuple[str, ...]" = ("f2b-*",), nft: str = NFT, red: str = RED) -> list[str]:
    """Las tablas que coinciden con «ignorar» (fail2ban las cambia en cada baneo) no cuentan."""
    if not os.path.isfile(nft):
        return ["nftables ausente", NINGUNA]
    try:
        hecho = subprocess.run(  # noqa: S603 - ruta fija y argumentos fijos, sin intérprete de órdenes
            [nft, "-s", "list", "ruleset"], stdin=subprocess.DEVNULL, capture_output=True, env=ENTORNO,
            timeout=TIEMPO_NFT, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ["nftables error"]
    if hecho.returncode != 0:
        return ["nftables error"]
    if len(hecho.stdout) > MAXIMO_SALIDA:
        return ["nftables grande"]
    del_servidor = propias(red)
    suyas = redes(red) if del_servidor else {}  # sin saber cuáles son las propias, nada es de Docker
    return separar(hecho.stdout.decode("utf-8", "replace"), ignorar, suyas, del_servidor)
