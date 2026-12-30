"""Si el servidor está al día (ADR 0018): parches de seguridad, lista de apt, actualizaciones automáticas, reinicio y
fin del soporte.

Lo lanza la parte «sistema» del recolector, una vez cada hora. Todo es solo lectura:

- apt-get -s (simula, no instala ni bloquea) y apt-config, como nobody, con ruta y argumentos fijos, sin intérprete
  de órdenes, con el entorno vacío, tiempo máximo y salida máxima. Sin red: la unidad no deja conectar a nada.
- Ficheros de root en carpetas de root, abiertos sin seguir enlaces y leídos con un máximo: las cabeceras de las
  listas de apt, la tabla de fin de soporte y os-release. De /boot, /run y los temporizadores, solo nombres y fechas.

Cada dato es independiente. Si uno no se puede saber, vale None y se apunta un problema; los demás siguen.
"""

import csv
import io
import os
import re
import subprocess
from datetime import timezone
from email.utils import parsedate_to_datetime

from atalaya.nucleo.ficheros import FicheroInseguro, abrir_sin_enlaces

APT_GET = "/usr/bin/apt-get"
APT_CONFIG = "/usr/bin/apt-config"
UNATTENDED = "/usr/bin/unattended-upgrade"
LISTAS = "/var/lib/apt/lists"
BOOT = "/boot"
REINICIO = "/run/reboot-required"
TEMPORIZADOR = "/etc/systemd/system/apt-daily-upgrade.timer"
TEMPORIZADOR_ACTIVO = "/etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer"
OS_RELEASE = ("/usr/lib/os-release", "/etc/os-release")  # /etc/os-release suele ser un enlace al primero
DISTRO_INFO = "/usr/share/distro-info"
# En Debian, el soporte acaba con el LTS; en Ubuntu, con el de la versión de servidor (sin ESM, que es de pago).
FIN_SOPORTE = {"debian": ("eol-lts", "eol"), "ubuntu": ("eol-server", "eol")}

ENTORNO = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
NADIE = 65534
TIEMPO = 120
MAXIMO_SALIDA = 4 * 1024 * 1024
MAXIMO_CABECERA = 16 * 1024
MAXIMO_LISTAS = 500
MAXIMO_FICHERO = 1024 * 1024

# «Inst paquete [versión] (versión Origen:Versión/suite, Origen:Versión/suite [arquitectura])»
INST = re.compile(r"Inst \S+ (?:\[[^\]]*\] )?\(\S+ ([^)\[]*)")
NUCLEO = re.compile(r"[A-Za-z0-9.+~_-]{1,64}")
FECHA = re.compile(r"\d{4}-\d{2}-\d{2}")


def _nadie() -> "tuple[int, int]":
    try:
        import pwd
        entrada = pwd.getpwnam("nobody")
        return entrada.pw_uid, entrada.pw_gid
    except (ImportError, KeyError):
        return NADIE, NADIE


def ejecutar(argumentos: "list[str]") -> "str | None":
    """Lanza un programa de apt como nobody. La salida, o None si falla, tarda demasiado o es demasiado grande."""
    if not os.path.isfile(argumentos[0]):
        return None
    uid, gid = _nadie()
    cambio = {"user": uid, "group": gid, "extra_groups": []} if os.geteuid() == 0 else {}
    try:
        hecho = subprocess.run(  # noqa: S603 - ruta fija y argumentos fijos, sin intérprete de órdenes
            argumentos, stdin=subprocess.DEVNULL, capture_output=True, env=ENTORNO, timeout=TIEMPO, check=False,
            cwd="/", **cambio,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if hecho.returncode != 0 or len(hecho.stdout) > MAXIMO_SALIDA:
        return None
    return hecho.stdout.decode("utf-8", "replace")


# --- Pendientes ----------------------------------------------------------------------------------------------


def contar(salida: str) -> "tuple[int, int]":
    """(de seguridad, otras) en la salida de apt-get -s dist-upgrade. De seguridad: alguna suite acaba en -security."""
    seguridad = otras = 0
    for linea in salida.splitlines():
        encontrado = INST.match(linea)
        if not encontrado:
            continue
        suites = [origen.strip().rpartition("/")[2] for origen in encontrado.group(1).split(",")]
        if any(suite.endswith("-security") for suite in suites):
            seguridad += 1
        else:
            otras += 1
    return seguridad, otras


def pendientes(ejecutar=ejecutar) -> "tuple[int, int] | None":
    salida = ejecutar([APT_GET, "-s", "-qq", "-o", "Debug::NoLocking=1", "dist-upgrade"])
    return None if salida is None else contar(salida)


# --- La lista de seguridad -----------------------------------------------------------------------------------


def _leer(ruta: str, maximo: int) -> bytes:
    fd = abrir_sin_enlaces(ruta)
    try:
        return os.read(fd, maximo)
    finally:
        os.close(fd)


def cabecera(datos: bytes) -> "dict[str, str]":
    """Los campos del principio de un Release o InRelease, hasta la primera línea que no es «Campo: valor»."""
    campos = {}
    for linea in datos.decode("utf-8", "replace").splitlines():
        if linea.startswith("-----BEGIN") or linea.startswith("Hash:") or not linea.strip():
            continue
        campo, dos_puntos, valor = linea.partition(":")
        if not dos_puntos or linea[:1].isspace() or not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", campo):
            break
        campos[campo] = valor.strip()
    return campos


def lista_seguridad(carpeta: str = LISTAS) -> "int | None":
    """Cuándo publicó la distribución la lista de seguridad más nueva que tiene el servidor (segundos desde 1970),
    según el campo Date, que va firmado. -1 si no hay ninguna fuente de seguridad; None si no se puede leer."""
    try:
        nombres = sorted(n for n in os.listdir(carpeta) if n.endswith(("_InRelease", "_Release")))
    except OSError:
        return None
    mas_nueva = -1
    for nombre in nombres[:MAXIMO_LISTAS]:
        try:
            campos = cabecera(_leer(os.path.join(carpeta, nombre), MAXIMO_CABECERA))
        except (OSError, FicheroInseguro):
            continue
        suites = (campos.get("Suite", ""), campos.get("Codename", ""))
        if not any(suite.endswith("-security") for suite in suites):
            continue
        try:
            fecha = parsedate_to_datetime(campos.get("Date", ""))
        except (TypeError, ValueError, IndexError):
            continue
        if fecha.tzinfo is None:
            fecha = fecha.replace(tzinfo=timezone.utc)
        mas_nueva = max(mas_nueva, int(fecha.timestamp()))
    return mas_nueva


# --- Actualizaciones automáticas -----------------------------------------------------------------------------


def automaticas(ejecutar=ejecutar, unattended: str = UNATTENDED, temporizador: str = TEMPORIZADOR,
                activo: str = TEMPORIZADOR_ACTIVO) -> "str | None":
    """«activas», «apagadas» o «sin-instalar» (unattended-upgrades no está). None si no se puede saber."""
    if not os.path.isfile(unattended):
        return "sin-instalar"
    salida = ejecutar([APT_CONFIG, "dump", "APT::Periodic::Unattended-Upgrade"])
    if salida is None:
        return None
    valor = re.search(r'^APT::Periodic::Unattended-Upgrade "([^"]*)";$', salida, re.MULTILINE)
    if valor is None or valor.group(1) in ("", "0"):
        return "apagadas"
    try:
        enmascarado = os.path.islink(temporizador) and os.readlink(temporizador) == "/dev/null"
    except OSError:
        enmascarado = False
    if enmascarado or not os.path.lexists(activo):
        return "apagadas"
    return "activas"


# --- Reinicio ------------------------------------------------------------------------------------------------


def _orden(caracter: str) -> int:
    if caracter == "~":
        return -1
    if not caracter or caracter in "0123456789":
        return 0
    if caracter.isascii() and caracter.isalpha():
        return ord(caracter)
    return ord(caracter) + 256


def _comparar_parte(a: str, b: str) -> int:
    """La comparación de dpkg (verrevcmp) de una parte de la versión: trozos de texto y de números, alternados."""
    while a or b:
        while (a and a[0] not in "0123456789") or (b and b[0] not in "0123456789"):
            diferencia = _orden(a[:1]) - _orden(b[:1])
            if diferencia:
                return diferencia
            a, b = a[1:], b[1:]
        numero_a = re.match(r"\d*", a).group(0)
        numero_b = re.match(r"\d*", b).group(0)
        diferencia = int(numero_a or 0) - int(numero_b or 0)
        if diferencia:
            return diferencia
        a, b = a[len(numero_a):], b[len(numero_b):]
    return 0


def comparar_versiones(a: str, b: str) -> int:
    """Como dpkg --compare-versions: negativo si a es más vieja que b, 0 si son iguales, positivo si es más nueva."""
    def partes(version: str) -> "tuple[int, str, str]":
        epoca, dos_puntos, resto = version.partition(":")
        if not dos_puntos or not epoca.isdigit():
            epoca, resto = "0", version
        original, guion, revision = resto.rpartition("-")
        return (int(epoca), original, revision) if guion else (int(epoca), resto, "")

    epoca_a, original_a, revision_a = partes(a)
    epoca_b, original_b, revision_b = partes(b)
    if epoca_a != epoca_b:
        return epoca_a - epoca_b
    return _comparar_parte(original_a, original_b) or _comparar_parte(revision_a, revision_b)


def separar_nucleo(nombre: str) -> "tuple[str, str]":
    """(versión, tipo) de un núcleo: «7.0.0-56-generic» da («7.0.0-56», «generic»), y
    «6.12.122+deb13-cloud-arm64», («6.12.122+deb13», «cloud-arm64»). El tipo: los trozos del final con una letra
    delante."""
    trozos = nombre.split("-")
    corte = len(trozos)
    while corte > 1 and trozos[corte - 1][:1].isalpha():
        corte -= 1
    return "-".join(trozos[:corte]), "-".join(trozos[corte:])


def reinicio(boot: str = BOOT, corriendo: "str | None" = None, aviso: str = REINICIO) -> "tuple[str, int | None]":
    """(núcleo más nuevo sin usar o «», desde cuándo hace falta reiniciar o None si no hace falta)."""
    corriendo = corriendo or os.uname().release
    version, tipo = separar_nucleo(corriendo)
    nuevo, desde = "", None
    try:
        nombres = os.listdir(boot)
    except OSError:
        nombres = []
    for nombre in nombres:
        if not nombre.startswith("vmlinuz-"):
            continue
        instalado = nombre[len("vmlinuz-"):]
        version_instalado, tipo_instalado = separar_nucleo(instalado)
        if not NUCLEO.fullmatch(instalado) or tipo_instalado != tipo:
            continue
        if comparar_versiones(version_instalado, version) > 0 and (
            not nuevo or comparar_versiones(version_instalado, separar_nucleo(nuevo)[0]) > 0
        ):
            try:
                nuevo, desde = instalado, int(os.stat(os.path.join(boot, nombre), follow_symlinks=False).st_mtime)
            except OSError:
                continue
    try:
        fichero = int(os.stat(aviso, follow_symlinks=False).st_mtime)
        desde = fichero if desde is None else min(desde, fichero)
    except OSError:
        pass
    return nuevo, desde


# --- Fin del soporte -----------------------------------------------------------------------------------------


def sistema(rutas: "tuple[str, ...]" = OS_RELEASE) -> "dict[str, str]":
    """ID, VERSION_CODENAME y PRETTY_NAME de os-release (el primero que se pueda leer sin seguir enlaces)."""
    for ruta in rutas:
        try:
            datos = _leer(ruta, 64 * 1024).decode("utf-8", "replace")
        except (OSError, FicheroInseguro):
            continue
        campos = {}
        for linea in datos.splitlines():
            clave, igual, valor = linea.partition("=")
            if igual and clave in ("ID", "VERSION_CODENAME", "PRETTY_NAME"):
                campos[clave] = valor.strip().strip('"').strip("'")
        return campos
    return {}


def fin_soporte(identificador: str, serie: str, carpeta: str = DISTRO_INFO) -> "str | None":
    """La fecha (AAAA-MM-DD) en que acaba el soporte de esa versión, según distro-info-data. None si no se sabe."""
    if identificador not in FIN_SOPORTE or not re.fullmatch(r"[a-z]{1,30}", serie):
        return None
    try:
        datos = _leer(os.path.join(carpeta, f"{identificador}.csv"), MAXIMO_FICHERO).decode("utf-8", "replace")
    except (OSError, FicheroInseguro):
        return None
    for fila in csv.DictReader(io.StringIO(datos)):
        if fila.get("series") != serie:
            continue
        for columna in FIN_SOPORTE[identificador]:
            fecha = (fila.get(columna) or "").strip()
            if FECHA.fullmatch(fecha):
                return fecha
        return None
    return None


# --- Todo junto ----------------------------------------------------------------------------------------------


def hacer(ejecutar=ejecutar) -> "tuple[dict, list[str]]":
    """Lo que se sabe de las actualizaciones, y los problemas de lo que no se ha podido saber."""
    problemas = []
    contadas = pendientes(ejecutar)
    if contadas is None:
        problemas.append("actualizaciones: apt-get -s no ha funcionado; no se sabe cuántas hay pendientes")
    lista = lista_seguridad()
    if lista is None:
        problemas.append(f"actualizaciones: no se puede leer {LISTAS}")
    modo = automaticas(ejecutar)
    if modo is None:
        problemas.append("actualizaciones: apt-config no ha funcionado")
    nuevo, desde = reinicio()
    datos_sistema = sistema()
    fin = fin_soporte(datos_sistema.get("ID", ""), datos_sistema.get("VERSION_CODENAME", ""))
    return {
        "seguridad": None if contadas is None else contadas[0],
        "otras": None if contadas is None else contadas[1],
        "lista": lista,
        "automaticas": modo,
        "nucleo": nuevo,
        "reinicio": desde,
        "sistema": datos_sistema.get("PRETTY_NAME", "")[:80],
        "soporte": fin,
    }, problemas
