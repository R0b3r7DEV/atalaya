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

Desde la versión 2 (ADR 0020), la foto va por sitios: «mira base» (todo lo anterior), «mira cron», «mira systemd»,
«mira entrar» (lo que se ejecuta al entrar alguien) y «mira puertas» (puertas traseras del sistema). Un sitio que el
analizador no tenía en la foto anterior es el punto de partida: no avisa. Los ficheros de la carpeta de cada usuario
(su .bashrc, sus unidades de systemd) y su crontab se leen como ese usuario, igual que las claves.
"""

import errno
import fnmatch
import grp
import hashlib
import ipaddress
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass

from atalaya.nucleo import hijo
from atalaya.nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces, abrir_sin_enlaces

VERSION = 2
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
MAXIMO_ARBOL = 2000  # entradas de un árbol de unidades de systemd
MAXIMO_UNIDADES_CASA = 200  # de las suyas, en la carpeta de cada usuario: si hay más, se dice («grande»)
MAXIMO_CASA = 512 * 1024  # respuesta del hijo con los ficheros de la carpeta de un usuario
# Los ficheros de la carpeta de cada usuario que se ejecutan al entrar, y sus unidades de systemd (ADR 0020).
DE_LA_CASA = (".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout")
UNIDADES_DE_LA_CASA = ".config/systemd/user"
_BAJAR = (".wants", ".requires", ".upholds", ".d")  # en los árboles de systemd solo se baja a estas carpetas, un nivel


@dataclass(frozen=True)
class Sitios:
    """Los sitios para quedarse que mira la foto 2, además de los de siempre (ADR 0020). Vacío: no se mira."""

    cron: "tuple[str, ...]" = ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly")
    crontabs: str = "/var/spool/cron/crontabs"
    atjobs: str = "/var/spool/cron/atjobs"
    systemd: "tuple[str, ...]" = ("/etc/systemd/system", "/usr/lib/systemd/system", "/usr/local/lib/systemd/system",
                                  "/etc/systemd/user")
    entrar_ficheros: "tuple[str, ...]" = ("/etc/profile", "/etc/bash.bashrc", "/etc/environment")
    entrar_carpetas: "tuple[str, ...]" = ("/etc/profile.d", "/etc/update-motd.d")
    puertas_ficheros: "tuple[str, ...]" = ("/etc/rc.local",)
    puertas_carpetas: "tuple[str, ...]" = ("/etc/pam.d", "/etc/udev/rules.d", "/etc/modules-load.d",
                                           "/etc/ld.so.conf.d", "/etc/modprobe.d", "/etc/apt/apt.conf.d",
                                           "/etc/init.d", "/etc/systemd/system-generators",
                                           "/usr/local/lib/systemd/system-generators")
    grupo_crontab: str = "crontab"
    casas: bool = True  # los ficheros de la carpeta de cada usuario
    # Carpetas en las que lo que coincide con su paquete ni siquiera va en la foto: son cientos y cambian con cada
    # actualización. Solo sale lo que no es de ningún paquete o no coincide con lo que instaló apt.
    de_paquetes: "tuple[str, ...]" = ("/usr/lib/systemd/system",)


SITIOS = Sitios()
NINGUNO = Sitios((), "", "", (), (), (), (), (), "", False, ())  # para las pruebas


def _nombre(texto: str) -> str:
    """Un nombre que no puede romper la línea: sin espacios, saltos ni caracteres raros, y corto."""
    return re.sub(r"[^A-Za-z0-9._@+-]", "_", texto)[:100] or "_"


def _destino(texto: str) -> str:
    """El destino de un enlace, como el nombre pero con «/»."""
    return re.sub(r"[^A-Za-z0-9._@+/-]", "_", texto)[:300] or "_"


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
        if error.errno in (errno.EACCES, errno.EPERM):
            return "sin-acceso"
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


def _arbol(fd: int, maximo: int = MAXIMO_ARBOL, bajar: bool = True) -> "tuple[list[tuple[str, str]], int]":
    """(nombre relativo, estado) de cada fichero de la carpeta ya abierta, y cuántas entradas había en total.

    Los enlaces no se siguen: su estado es «enlace <destino>». Solo se baja, un nivel, a las carpetas *.wants,
    *.requires y *.d (las de systemd). Todo con dir_fd y O_NOFOLLOW.
    """
    salida: "list[tuple[str, str]]" = []
    total = 0
    pendientes: "list[tuple[int, str, bool]]" = [(fd, "", bajar)]
    abiertas = []
    try:
        while pendientes:
            carpeta_fd, prefijo, puede_bajar = pendientes.pop(0)
            for nombre in sorted(os.listdir(carpeta_fd)):
                total += 1
                if len(salida) >= maximo:
                    continue
                relativo = prefijo + _nombre(nombre)
                try:
                    info = os.stat(nombre, dir_fd=carpeta_fd, follow_symlinks=False)
                except OSError:
                    salida.append((relativo, "error"))
                    continue
                if stat.S_ISLNK(info.st_mode):
                    try:
                        salida.append((relativo, "enlace " + _destino(os.readlink(nombre, dir_fd=carpeta_fd))))
                    except OSError:
                        salida.append((relativo, "error"))
                elif stat.S_ISDIR(info.st_mode):
                    if puede_bajar and nombre.endswith(_BAJAR):
                        try:
                            dentro = os.open(nombre, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                             dir_fd=carpeta_fd)
                        except OSError:
                            salida.append((relativo, "inseguro"))
                            continue
                        abiertas.append(dentro)
                        pendientes.append((dentro, relativo + "/", False))
                else:
                    salida.append((relativo, _en_carpeta(carpeta_fd, nombre)))
    finally:
        for dentro in abiertas:
            os.close(dentro)
    return sorted(salida), total


def _arbol_de_root(ruta: str) -> list[str]:
    """Las líneas de un árbol de unidades de systemd de root (/etc/systemd/system, /usr/lib/systemd/system)."""
    try:
        fd = abrir_carpeta_sin_enlaces(ruta)
    except FileNotFoundError:
        return [f"carpeta {ruta} ausente"]
    except (FicheroInseguro, OSError):
        return [f"carpeta {ruta} inseguro"]
    try:
        info = os.fstat(fd)
        lineas = [f"carpeta {ruta} {info.st_uid} {stat.S_IMODE(info.st_mode):04o}"]
        entradas, total = _arbol(fd)
    finally:
        os.close(fd)
    if total > MAXIMO_ARBOL:
        lineas.append(f"carpeta {ruta} demasiados {total}")
    for relativo, estado in entradas:
        if estado.startswith("enlace "):
            lineas.append(f"enlace {ruta}/{relativo} {estado[7:]}")
        else:
            lineas.append(f"huella {ruta}/{relativo} {estado}")
    return lineas


def _atjobs(ruta: str) -> list[str]:
    """Los trabajos de at, sin abrir ninguno: una huella del dueño, el tamaño, la fecha y el inodo (ADR 0020)."""
    if not ruta:
        return []
    try:
        fd = abrir_carpeta_sin_enlaces(ruta)
    except FileNotFoundError:
        return []
    except (FicheroInseguro, OSError):
        return [f"carpeta {ruta} inseguro"]
    lineas = []
    try:
        nombres = sorted(n for n in os.listdir(fd) if n != ".SEQ")  # .SEQ es el contador de at
        if len(nombres) > MAXIMO_EN_CARPETA:
            lineas.append(f"carpeta {ruta} demasiados {len(nombres)}")
        for nombre in nombres[:MAXIMO_EN_CARPETA]:
            try:
                info = os.stat(nombre, dir_fd=fd, follow_symlinks=False)
            except OSError:
                lineas.append(f"huella {ruta}/{_nombre(nombre)} error")
                continue
            meta = f"{info.st_uid} {info.st_size} {info.st_mtime_ns} {info.st_ino}".encode("ascii")
            lineas.append(f"huella {ruta}/{_nombre(nombre)} {hashlib.sha256(meta).hexdigest()} {info.st_uid} "
                          f"{stat.S_IMODE(info.st_mode):04o}")
    finally:
        os.close(fd)
    return lineas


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
    """Calcula leer(ruta) para cada ruta en un proceso hijo con el uid y el gid del usuario (nucleo/hijo.py).

    La respuesta se valida entera: una línea por ruta, y cada una, una huella o uno de los estados.
    """
    datos = hijo.como(
        uid, gid, lambda: "\n".join(leer(ruta) for ruta in rutas).encode("ascii", "replace"), tiempo,
        MAXIMO_RESPUESTA,
    )
    respuesta = datos.decode("ascii", "replace").split("\n") if datos is not None else []
    if len(respuesta) != len(rutas) or not all(HUELLA.fullmatch(r) or r in ESTADOS for r in respuesta):
        return ["error"] * len(rutas)
    return respuesta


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


def _carpetas_validas(lista: list) -> "list[tuple[str, int, int, str]]":
    """(nombre, uid, gid, carpeta) de los usuarios con una carpeta que existe (sin «.» ni «..» en la ruta)."""
    validas = []
    for nombre, uid, gid, carpeta, _ in lista:
        partes = [p for p in carpeta.split("/") if p]
        if not carpeta.startswith("/") or any(p in (".", "..") for p in partes):
            continue
        try:  # solo para no lanzar un proceso por cada usuario del sistema sin carpeta
            if not stat.S_ISDIR(os.lstat(carpeta).st_mode):
                continue
        except OSError:
            continue
        validas.append((nombre, uid, gid, "/" + "/".join(partes)))
    return validas


def _leer_casa(carpeta: str) -> bytes:
    """En el hijo, ya como el usuario: «relativo estado» de sus ficheros de entrar y de sus unidades de systemd."""
    lineas = []
    for relativo in DE_LA_CASA:
        estado = huella(f"{carpeta}/{relativo}")
        if estado != "ausente":
            lineas.append(f"{relativo} {estado}")
    try:
        fd = abrir_carpeta_sin_enlaces(f"{carpeta}/{UNIDADES_DE_LA_CASA}")
    except FileNotFoundError:
        fd = None
    except (FicheroInseguro, OSError):
        fd = None
        lineas.append(f"{UNIDADES_DE_LA_CASA} inseguro")
    if fd is not None:
        try:
            entradas, total = _arbol(fd, MAXIMO_UNIDADES_CASA)
        finally:
            os.close(fd)
        lineas.extend(f"{UNIDADES_DE_LA_CASA}/{relativo} {estado}" for relativo, estado in entradas)
        if total > MAXIMO_UNIDADES_CASA:
            lineas.append(f"{UNIDADES_DE_LA_CASA} grande")
    return "\n".join(lineas).encode("ascii", "replace")


_RELATIVO = re.compile(rf"({'|'.join(re.escape(r) for r in DE_LA_CASA)}|{re.escape(UNIDADES_DE_LA_CASA)}"
                       r"(?:/[A-Za-z0-9._@+-]{1,100}){0,2})")
_ESTADO_CASA = re.compile(rf"{HUELLA.pattern}|{'|'.join(ESTADOS)}|enlace [A-Za-z0-9._@+/-]{{1,300}}")


def _casas(lista: list, leer=_leer_casa, tiempo: float = TIEMPO_CLAVES) -> "tuple[list[str], list[str]]":
    """Las líneas «entrar» y «systemd» de los ficheros de la carpeta de cada usuario, leídos como ese usuario.

    Si el hijo no contesta (el usuario lo puede parar: tiene su uid) o contesta algo raro, va «~usuario/* error»: nadie
    puede sacar su carpeta de la foto sin que se note."""
    entrar, systemd = [], []
    for nombre, uid, gid, carpeta in _carpetas_validas(lista):
        datos = hijo.como(uid, gid, lambda: leer(carpeta), tiempo, MAXIMO_CASA)
        if datos is None:
            entrar.append(f"huella ~{nombre}/* error")
            continue
        propias_entrar, propias_systemd = [], []
        for linea in datos.decode("ascii", "replace").split("\n"):
            if not linea:
                continue
            relativo, _, estado = linea.partition(" ")
            if not _RELATIVO.fullmatch(relativo) or ".." in relativo.split("/") or not _ESTADO_CASA.fullmatch(estado):
                # una línea rara: no se cree nada de este usuario
                propias_entrar, propias_systemd = [f"huella ~{nombre}/* error"], []
                break
            ruta = f"~{nombre}/{relativo}"
            if estado.startswith("enlace "):
                propias_systemd.append(f"enlace {ruta} {estado[7:]}")
            elif relativo.startswith(UNIDADES_DE_LA_CASA):
                propias_systemd.append(f"huella {ruta} {estado}")
            else:
                propias_entrar.append(f"huella {ruta} {estado}")
        entrar.extend(propias_entrar)
        systemd.extend(propias_systemd)
    return entrar, systemd


def _crontabs(lista: list, carpeta: str, grupo: "int | None", tiempo: float = TIEMPO_CLAVES) -> list[str]:
    """El crontab de cada usuario, leído por un hijo como ese usuario con el grupo crontab (ADR 0020).

    Root solo lista la carpeta: es 1730 root:crontab, y el grupo crontab puede escribir en ella.
    """
    if not carpeta or grupo is None:
        return []
    try:
        fd = abrir_carpeta_sin_enlaces(carpeta)
    except FileNotFoundError:
        return []
    except (FicheroInseguro, OSError):
        return [f"carpeta {carpeta} inseguro"]
    lineas = []
    try:
        nombres = set(os.listdir(fd))
        for nombre, uid, gid, _, _ in lista:
            if nombre not in nombres:
                continue
            # El hijo hereda el descriptor de la carpeta y abre su fichero desde él: con el grupo crontab puede
            # entrar en ella (x), pero no leerla (r), así que no podría abrirla por su ruta.
            datos = hijo.como(uid, gid, lambda: _en_carpeta(fd, nombre).encode("ascii", "replace"), tiempo,
                              MAXIMO_RESPUESTA, grupos=(grupo,))
            estado = datos.decode("ascii", "replace") if datos is not None else "error"
            if HUELLA.fullmatch(estado):
                if estado.split(" ")[1] != str(uid):
                    estado = "inseguro"  # un crontab que no es suyo
            elif estado not in ESTADOS:
                estado = "error"
            lineas.append(f"huella ~{nombre}/crontab {estado}")
    finally:
        os.close(fd)
    return lineas


def _md5(ruta: str) -> "str | None":
    fd, _ = _abrir(ruta)
    if fd is None:
        return None
    try:
        suma = hashlib.md5(usedforsecurity=False)
        leidos = 0
        while True:
            trozo = os.read(fd, 1024 * 1024)
            if not trozo:
                return suma.hexdigest()
            leidos += len(trozo)
            if leidos > MAXIMO_FICHERO:
                return None
            suma.update(trozo)
    except OSError:
        return None
    finally:
        os.close(fd)


def _seguro(estado: str) -> bool:
    """«sha256 dueño permisos» de un fichero de root que nadie más puede escribir, sin setuid ni setgid. Solo así el
    contenido del paquete basta para decir que es «lo de apt»: unos permisos peligrosos no los pone apt."""
    _, dueno, modo = estado.split(" ")
    return dueno == "0" and not int(modo, 8) & 0o6022


def _con_apt(lineas: "list[str]", apt: "dict[str, str]", de_paquetes: "tuple[str, ...]") -> list[str]:
    """Marca con « apt» lo que coincide con la huella de su paquete en dpkg, y quita los ficheros de las carpetas de
    paquetes que coinciden (ADR 0020). Solo se calcula el MD5 de lo que es de algún paquete."""
    carpetas = tuple(c.rstrip("/") + "/" for c in de_paquetes)
    salida = []
    for linea in lineas:
        partes = linea.split(" ", 2)
        if len(partes) == 3 and partes[1] in apt:
            # Los enlaces no se quitan nunca: dpkg no guarda su destino, y reapuntar un alias es una forma de quedarse.
            ruta = partes[1]
            en_carpeta = ruta.startswith(carpetas)
            if (partes[0] == "huella" and HUELLA.fullmatch(partes[2]) and _seguro(partes[2]) and apt[ruta]
                    and _md5(ruta) == apt[ruta]):
                if en_carpeta:
                    continue
                linea += " apt"
        salida.append(linea)
    return salida


def _gid(nombre: str) -> "int | None":
    if not nombre:
        return None
    try:
        return grp.getgrnam(nombre).gr_gid
    except KeyError:
        return None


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
    sitios: Sitios = SITIOS,
    apt: "dict[str, str] | None" = None,
) -> bytes:
    """La foto del sistema como texto. Los parámetros solo los cambian las pruebas, nunca la configuración (R19)."""
    lineas = [f"foto {VERSION}", "mira base"]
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
    entrar_casas, systemd_casas = _casas(lista) if sitios.casas else ([], [])
    lineas.append("mira cron")
    for ruta in sitios.cron:
        lineas.extend(_carpeta(ruta))
    lineas.extend(_crontabs(lista, sitios.crontabs, _gid(sitios.grupo_crontab)))
    lineas.extend(_atjobs(sitios.atjobs))
    lineas.append("mira systemd")
    for ruta in sitios.systemd:
        # Sin el índice de dpkg no se sabe qué es de un paquete: mejor no mirarla que dar cientos de unidades nuevas.
        lineas.extend(_arbol_de_root(ruta) if apt or ruta not in sitios.de_paquetes else
                      [f"carpeta {ruta} sin-indice"])
    lineas.extend(systemd_casas)
    lineas.append("mira entrar")
    lineas.extend(f"huella {ruta} {huella(ruta)}" for ruta in sitios.entrar_ficheros)
    for ruta in sitios.entrar_carpetas:
        lineas.extend(_carpeta(ruta))
    lineas.extend(entrar_casas)
    lineas.append("mira puertas")
    lineas.extend(f"huella {ruta} {huella(ruta)}" for ruta in sitios.puertas_ficheros)
    for ruta in sitios.puertas_carpetas:
        lineas.extend(_carpeta(ruta))
    if apt:
        lineas = _con_apt(lineas, apt, sitios.de_paquetes)
    return ("\n".join(lineas) + "\n").encode("utf-8")
