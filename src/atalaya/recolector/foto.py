"""La foto del sistema (ADR 0006): lo que un atacante cambia para quedarse, en huellas.

La foto es un texto con una línea por cosa vigilada y siempre en el mismo orden, para que dos fotos del mismo
sistema sean iguales byte a byte. El analizador compara una con la anterior y avisa de lo que cambia.

- Ficheros de root (/etc/passwd, /etc/shadow, sudoers, sshd_config, cron…): solo su huella SHA-256, su dueño y sus
  permisos. Nunca su contenido: /etc/shadow sale como una huella, no como texto. La lista va en el código (R19).
- Usuarios y grupos con poder (sudo, admin, wheel): nombre, uid, gid y si tienen shell. No son secretos, y son
  cuentas que existen (R8).
- Claves de SSH (authorized_keys en la carpeta de cada usuario): se leen **con los permisos de ese usuario**, en un
  proceso hijo que deja de ser root antes de abrir nada. Un enlace o una carrera en su carpeta solo le dan lo que
  ese usuario ya podía leer (R12 por construcción).
- Puertos a la escucha, de /proc/net: protocolo, puerto y si escucha solo en local o en la red. Nunca la dirección
  (ninguna IP se guarda).
- nftables: una huella por tabla, sin contadores (nft -s) y sin las tablas que cambian solas (fail2ban).
"""

import errno
import fnmatch
import hashlib
import ipaddress
import os
import re
import select
import signal
import stat
import subprocess
import sys
import time

from atalaya.nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces, abrir_sin_enlaces

VERSION = 1
FICHEROS = (
    "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssh/sshd_config",
    "/etc/crontab", "/etc/ld.so.preload",
)
CARPETAS = ("/etc/sudoers.d", "/etc/ssh/sshd_config.d", "/etc/cron.d")
CLAVES = (".ssh/authorized_keys", ".ssh/authorized_keys2")  # los AuthorizedKeysFile por defecto de OpenSSH
GRUPOS = ("sudo", "admin", "wheel")
PASSWD = "/etc/passwd"
GROUP = "/etc/group"
RED = "/proc/net"
NFT = "/usr/sbin/nft"
ENTORNO = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}

MAXIMO_FICHERO = 16 * 1024 * 1024  # R6
MAXIMO_EN_CARPETA = 200
MAXIMO_USUARIOS = 2000
MAXIMO_RESPUESTA = 64 * 1024
TIEMPO_CLAVES = 5  # segundos por usuario: una carpeta montada con FUSE no puede colgar al recolector
TIEMPO_NFT = 30

USUARIO = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\$?")
NUMERO = re.compile(r"\d{1,10}")
HUELLA = re.compile(r"[0-9a-f]{64} \d{1,10} [0-7]{4}")
ESTADOS = ("ausente", "inseguro", "sin-acceso", "grande", "error")


def _nombre(texto: str) -> str:
    """Un nombre que no puede romper la línea: sin espacios, saltos ni caracteres raros, y corto."""
    return re.sub(r"[^A-Za-z0-9._@+-]", "_", texto)[:100] or "_"


def _huella_fd(fd: int) -> str:
    """«sha256 dueño permisos» del fichero ya abierto, o «grande» si pasa del máximo."""
    info = os.fstat(fd)
    suma = hashlib.sha256()
    leidos = 0
    while True:
        trozo = os.read(fd, 1024 * 1024)
        if not trozo:
            break
        leidos += len(trozo)
        if leidos > MAXIMO_FICHERO:
            return "grande"
        suma.update(trozo)
    return f"{suma.hexdigest()} {info.st_uid} {stat.S_IMODE(info.st_mode):04o}"


def _leer_fd(fd: int) -> "bytes | None":
    partes, leidos = [], 0
    while True:
        trozo = os.read(fd, 1024 * 1024)
        if not trozo:
            return b"".join(partes)
        leidos += len(trozo)
        if leidos > MAXIMO_FICHERO:
            return None
        partes.append(trozo)


def _abrir(ruta: str) -> "tuple[int | None, str]":
    """Abre sin seguir enlaces (capas 2 y 3 de R12). Devuelve el descriptor o el estado que va en la foto."""
    try:
        return abrir_sin_enlaces(ruta), ""
    except FileNotFoundError:
        return None, "ausente"
    except FicheroInseguro:
        return None, "inseguro"
    except PermissionError:
        return None, "sin-acceso"
    except OSError:
        return None, "error"


def huella(ruta: str) -> str:
    fd, estado = _abrir(ruta)
    if fd is None:
        return estado
    try:
        return _huella_fd(fd)
    except OSError:
        return "error"
    finally:
        os.close(fd)


def _contenido(ruta: str) -> "tuple[bytes, str]":
    """Contenido y huella de un fichero de root que hay que interpretar (passwd, group). Vacío si no se puede."""
    fd, estado = _abrir(ruta)
    if fd is None:
        return b"", estado
    try:
        info = os.fstat(fd)
        datos = _leer_fd(fd)
    except OSError:
        return b"", "error"
    finally:
        os.close(fd)
    if datos is None:
        return b"", "grande"
    return datos, f"{hashlib.sha256(datos).hexdigest()} {info.st_uid} {stat.S_IMODE(info.st_mode):04o}"


def _carpeta(ruta: str) -> list[str]:
    """Una línea por fichero de la carpeta, abierto con dir_fd y sin seguir enlaces."""
    try:
        fd = abrir_carpeta_sin_enlaces(ruta)
    except FileNotFoundError:
        return [f"carpeta {ruta} ausente"]
    except (FicheroInseguro, OSError):
        return [f"carpeta {ruta} inseguro"]
    try:
        info = os.fstat(fd)
        lineas = [f"carpeta {ruta} {info.st_uid} {stat.S_IMODE(info.st_mode):04o}"]
        nombres = sorted(os.listdir(fd))
        if len(nombres) > MAXIMO_EN_CARPETA:
            lineas.append(f"carpeta {ruta} demasiados {len(nombres)}")
            nombres = nombres[:MAXIMO_EN_CARPETA]
        for nombre in nombres:
            lineas.append(f"huella {ruta}/{_nombre(nombre)} {_en_carpeta(fd, nombre)}")
        return lineas
    finally:
        os.close(fd)


def _en_carpeta(carpeta_fd: int, nombre: str) -> str:
    try:
        fd = os.open(nombre, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY,
                     dir_fd=carpeta_fd)
    except OSError as error:
        return "inseguro" if error.errno == errno.ELOOP else "error"
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return "inseguro"
        return _huella_fd(fd)
    except OSError:
        return "error"
    finally:
        os.close(fd)


# --- Usuarios, grupos y claves -------------------------------------------------------------------------------


def usuarios(datos: bytes) -> "tuple[list[tuple[str, int, int, str, str]], int]":
    """(nombre, uid, gid, carpeta, shell) de cada línea válida de /etc/passwd, y cuántas no lo eran."""
    validos, raros = [], 0
    for linea in datos.decode("utf-8", "replace").splitlines():
        if not linea or linea.startswith("#"):
            continue
        partes = linea.split(":")
        if len(partes) != 7 or not USUARIO.fullmatch(partes[0]) or not all(
            NUMERO.fullmatch(p) for p in partes[2:4]
        ):
            raros += 1
            continue
        validos.append((partes[0], int(partes[2]), int(partes[3]), partes[5], partes[6]))
        if len(validos) >= MAXIMO_USUARIOS:
            break
    return validos, raros


def _con_shell(shell: str) -> bool:
    return os.path.basename(shell) not in ("nologin", "false")  # vacío es /bin/sh: tiene shell


def _grupos(datos: bytes, lista: list) -> list[str]:
    lineas = []
    for linea in datos.decode("utf-8", "replace").splitlines():
        partes = linea.split(":")
        if len(partes) != 4 or partes[0] not in GRUPOS or not NUMERO.fullmatch(partes[2]):
            continue
        miembros = {m for m in partes[3].split(",") if USUARIO.fullmatch(m)}
        miembros |= {nombre for nombre, _, gid, _, _ in lista if gid == int(partes[2])}  # grupo principal
        lineas.append(f"grupo {partes[0]} {partes[2]}")
        lineas.extend(f"grupo {partes[0]} {partes[2]} {m}" for m in sorted(miembros))
    return lineas


def huella_clave(ruta: str) -> str:
    """En el hijo, ya sin ser root: la huella de un authorized_keys, o su estado."""
    return huella(ruta)


def como_usuario(uid: int, gid: int, rutas: "list[str]", leer=huella_clave, tiempo: float = TIEMPO_CLAVES) -> list[str]:
    """Calcula leer(ruta) para cada ruta en un proceso hijo con el uid y el gid del usuario y sin grupos extra.

    El hijo deja de ser root antes de abrir nada: lo que consiga abrir, el usuario ya lo podía leer. Al cambiar de
    usuario, el núcleo lo marca como no volcable, así que ese usuario tampoco puede depurarlo para cambiar su
    respuesta. Aun así la respuesta se valida entera, y si no llega a tiempo el hijo se mata.
    """
    lectura, escritura = os.pipe()
    try:
        pid = os.fork()
    except OSError:
        os.close(lectura)
        os.close(escritura)
        return ["error"] * len(rutas)
    if pid == 0:  # pragma: no cover - corre en el hijo; las pruebas lo ven por su respuesta
        codigo = 1
        try:
            os.close(lectura)
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            if os.getuid() != uid or os.geteuid() != uid or (uid != 0 and os.getgroups() not in ([], [gid])):
                raise PermissionError("no se ha podido dejar de ser root")
            respuesta = "\n".join(leer(ruta) for ruta in rutas).encode("ascii", "replace")[:MAXIMO_RESPUESTA]
            vista = memoryview(respuesta)
            while vista:
                vista = vista[os.write(escritura, vista):]
            codigo = 0
        finally:
            os._exit(codigo)
    os.close(escritura)
    try:
        datos, limite = b"", time.monotonic() + tiempo
        while len(datos) <= MAXIMO_RESPUESTA:
            quedan = limite - time.monotonic()
            if quedan <= 0 or not select.select([lectura], [], [], quedan)[0]:
                os.kill(pid, signal.SIGKILL)
                datos = None
                break
            trozo = os.read(lectura, 65536)
            if not trozo:
                break
            datos += trozo
    finally:
        os.close(lectura)
        codigo = _esperar(pid)
    respuesta = datos.decode("ascii", "replace").split("\n") if datos is not None and codigo == 0 else []
    if len(respuesta) != len(rutas) or not all(HUELLA.fullmatch(r) or r in ESTADOS for r in respuesta):
        return ["error"] * len(rutas)
    return respuesta


def _esperar(pid: int) -> "int | None":
    """Recoge al hijo sin quedarse colgado si no termina (un proceso atascado en el disco no se puede matar)."""
    for _ in range(100):
        hecho, estado = os.waitpid(pid, os.WNOHANG)
        if hecho:
            return os.waitstatus_to_exitcode(estado)
        time.sleep(0.01)
    return None


def _claves(lista: list, leer=huella_clave, tiempo: float = TIEMPO_CLAVES) -> list[str]:
    lineas = []
    for nombre, uid, gid, carpeta, _ in lista:
        partes = [p for p in carpeta.split("/") if p]
        if not carpeta.startswith("/") or any(p in (".", "..") for p in partes):
            continue
        try:  # solo para no lanzar un proceso por cada usuario del sistema sin carpeta
            if not stat.S_ISDIR(os.lstat(carpeta).st_mode):
                continue
        except OSError:
            continue
        rutas = ["/" + "/".join(partes + clave.split("/")) for clave in CLAVES]
        for clave, estado in zip(CLAVES, como_usuario(uid, gid, rutas, leer, tiempo)):
            if estado != "ausente":
                lineas.append(f"clave {nombre} {os.path.basename(clave)} {estado}")
    return lineas


# --- Puertos y nftables --------------------------------------------------------------------------------------


def _es_local(hexadecimal: str) -> bool:
    """La dirección de /proc/net es local (127.0.0.0/8, ::1 o ::ffff:127.x). Se mira y se olvida: no se guarda."""
    crudo = bytes.fromhex(hexadecimal)
    if sys.byteorder == "little":  # el núcleo la escribe en palabras de 32 bits en el orden de la máquina
        crudo = b"".join(crudo[i:i + 4][::-1] for i in range(0, len(crudo), 4))
    direccion = ipaddress.ip_address(crudo)
    if isinstance(direccion, ipaddress.IPv6Address) and direccion.ipv4_mapped:
        direccion = direccion.ipv4_mapped
    return direccion.is_loopback


def puertos(red: str = RED) -> list[str]:
    encontrados = set()
    for fichero, protocolo in (("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")):
        try:
            fd = os.open(os.path.join(red, fichero), os.O_RDONLY | os.O_CLOEXEC)
        except FileNotFoundError:
            continue  # sin IPv6
        except OSError:
            encontrados.add(f"puertos {protocolo} error")
            continue
        try:
            datos = _leer_fd(fd) or b""
        finally:
            os.close(fd)
        for linea in datos.decode("ascii", "replace").splitlines()[1:]:
            campos = linea.split()
            if len(campos) < 4:
                continue
            direccion, _, puerto = campos[1].rpartition(":")
            if not re.fullmatch(r"[0-9A-F]{4}", puerto) or not re.fullmatch(r"[0-9A-F]{8}|[0-9A-F]{32}", direccion):
                continue
            if protocolo == "tcp" and campos[3] != "0A":  # LISTEN
                continue
            if protocolo == "udp" and (campos[3] != "07" or not campos[2].endswith(":0000")):  # sin conectar
                continue
            ambito = "local" if _es_local(direccion) else "red"
            encontrados.add(f"puerto {protocolo} {int(puerto, 16)} {ambito}")
    def orden(linea: str) -> tuple:
        campos = linea.split()
        return (campos[1], int(campos[2]) if campos[2].isdigit() else -1, linea)

    return sorted(encontrados, key=orden)


def nftables(ignorar: "tuple[str, ...]" = ("f2b-*",), nft: str = NFT) -> list[str]:
    """Una huella por tabla. Las tablas que coinciden con «ignorar» (fail2ban las cambia en cada baneo) no cuentan."""
    if not os.path.isfile(nft):
        return ["nftables ausente"]
    try:
        hecho = subprocess.run(  # noqa: S603 - ruta fija y argumentos fijos, sin intérprete de órdenes
            [nft, "-s", "list", "ruleset"], stdin=subprocess.DEVNULL, capture_output=True, env=ENTORNO,
            timeout=TIEMPO_NFT, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ["nftables error"]
    if hecho.returncode != 0:
        return ["nftables error"]
    if len(hecho.stdout) > MAXIMO_FICHERO:
        return ["nftables grande"]
    tablas: dict[str, list[str]] = {}
    actual = None
    for linea in hecho.stdout.decode("utf-8", "replace").splitlines():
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
    if not tablas:
        return ["nftables vacío"]
    return [
        f"nftables {nombre} {hashlib.sha256(chr(10).join(lineas).encode('utf-8')).hexdigest()}"
        for nombre, lineas in sorted(tablas.items())
    ]


# --- La foto entera ------------------------------------------------------------------------------------------


def hacer(
    ignorar_tablas: "tuple[str, ...]" = ("f2b-*",),
    ficheros: "tuple[str, ...]" = FICHEROS,
    carpetas: "tuple[str, ...]" = CARPETAS,
    passwd: str = PASSWD,
    group: str = GROUP,
    red: str = RED,
    nft: str = NFT,
) -> bytes:
    """La foto del sistema como texto. Los parámetros solo los cambian las pruebas, nunca la configuración (R19)."""
    lineas = [f"foto {VERSION}"]
    datos_passwd, estado_passwd = _contenido(passwd)
    datos_group, estado_group = _contenido(group)
    for ruta in ficheros:
        estado = estado_passwd if ruta == passwd else estado_group if ruta == group else huella(ruta)
        lineas.append(f"huella {ruta} {estado}")
    for ruta in carpetas:
        lineas.extend(_carpeta(ruta))
    lista, raros = usuarios(datos_passwd)
    for nombre, uid, gid, _, shell in lista:
        lineas.append(f"usuario {nombre} {uid} {gid} {'shell' if _con_shell(shell) else 'sin-shell'}")
    if raros:
        lineas.append(f"usuarios raros {raros}")
    lineas.extend(_grupos(datos_group, lista))
    lineas.extend(_claves(lista))
    lineas.extend(puertos(red))
    lineas.extend(nftables(ignorar_tablas, nft))
    return ("\n".join(lineas) + "\n").encode("utf-8")
