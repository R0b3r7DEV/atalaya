"""Leer y borrar los lotes que deja el recolector en la carpeta compartida (ADR 0005, ADR 0007).

Los lotes los escribe root, pero se leen como si no: cada carpeta y cada fichero se abren con dir_fd y O_NOFOLLOW, se
comprueba que son lo que dicen ser y el manifiesto se valida entero. Lo que no encaja hace inválido el lote entero.
"""

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import datetime

from atalaya.nucleo import subidas
from atalaya.nucleo.contratos import contiene_ip, unidad_con_ip

NOMBRE_LOTE = re.compile(r"lote-\d{8}T\d{6}-[0-9a-f]{16}")
NOMBRE = re.compile(r"[a-z][a-z0-9_]{0,39}")
VERSION = 1
MAXIMO_LOTES = 30          # por pasada; los demás, en la siguiente
MAXIMO_LOTE = 64 * 1024 * 1024
MAXIMO_MANIFIESTO = 1024 * 1024
MAXIMO_FOTO = 8 * 1024 * 1024
MAXIMO_DISCOS = 20
MAXIMO_ENTRADAS = 100
MAXIMO_TEXTOS = 100        # notas por entrada y problemas por lote
_LEER = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY


class LoteInvalido(Exception):
    """El lote no tiene la forma que escribe el recolector."""


@dataclass
class Lote:
    nombre: str
    momento: datetime
    entradas: "dict[str, tuple[str, bytes, list[str]]]" = field(default_factory=dict)  # fuente, datos, notas
    foto: "bytes | None" = None
    medidas: "dict | None" = None  # validadas: carga, nucleos y discos (ADR 0011)
    servicios: "list | None" = None  # validados: los que siguen con librerías viejas (ADR 0018)
    sesiones: "dict | None" = None  # validadas: quién está conectado, apt y el arranque (ADR 0020)
    web: "dict | None" = None  # validado: los servicios web y lo que no tendría que estar dentro (ADR 0023)
    subidas: "dict | None" = None  # validado: los programas de las carpetas de subidas (ADR 0023)
    problemas: "list[str]" = field(default_factory=list)


def nombres(entrada_fd: int) -> list[str]:
    """Los lotes que hay, por orden (el nombre empieza por la hora). Lo que no tiene nombre de lote no se mira."""
    return sorted(n for n in os.listdir(entrada_fd) if NOMBRE_LOTE.fullmatch(n))


def _leer(carpeta_fd: int, nombre: str, maximo: int) -> bytes:
    try:
        fd = os.open(nombre, _LEER, dir_fd=carpeta_fd)
    except OSError as error:
        raise LoteInvalido(f"no se puede abrir {nombre} ({error.strerror})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise LoteInvalido(f"{nombre} no es un fichero normal")
        partes, leidos = [], 0
        while True:
            trozo = os.read(fd, min(1024 * 1024, maximo + 1 - leidos))
            if not trozo:
                return b"".join(partes)
            leidos += len(trozo)
            partes.append(trozo)
            if leidos > maximo:
                raise LoteInvalido(f"{nombre} es más grande de lo que dice el manifiesto")
    finally:
        os.close(fd)


def _textos(valor: object, que: str) -> list[str]:
    if not isinstance(valor, list) or len(valor) > MAXIMO_TEXTOS or not all(
        isinstance(t, str) and len(t) <= 500 for t in valor
    ):
        raise LoteInvalido(f"{que}: tiene que ser una lista corta de textos")
    return list(valor)


def _numero(valor: object, minimo: float, maximo: float) -> bool:
    return type(valor) in (int, float) and minimo <= valor <= maximo  # type() y no isinstance: True no es un número


AUTOMATICAS = ("activas", "apagadas", "sin-instalar")
NUCLEO = re.compile(r"[A-Za-z0-9.+~_-]{0,64}")
SISTEMA = re.compile(r"[A-Za-z0-9 .,()/+_-]{0,80}")
FECHA = re.compile(r"\d{4}-\d{2}-\d{2}")
MAXIMO_MOMENTO = 2 ** 40


def _entero(valor: object, minimo: int, maximo: int, nulo: bool = True) -> bool:
    return (nulo and valor is None) or (type(valor) is int and minimo <= valor <= maximo)


def _actualizaciones(crudo: object) -> dict:
    """Si el servidor está al día (ADR 0018), con su forma exacta. None: ese dato no se ha podido saber."""
    claves = {"seguridad", "otras", "lista", "automaticas", "nucleo", "reinicio", "sistema", "soporte"}
    if not isinstance(crudo, dict) or set(crudo) != claves:
        raise LoteInvalido("lote.json: actualizaciones no válidas")
    texto = lambda valor, patron: isinstance(valor, str) and patron.fullmatch(valor) is not None  # noqa: E731
    if not (
        _entero(crudo["seguridad"], 0, 1_000_000) and _entero(crudo["otras"], 0, 1_000_000)
        and _entero(crudo["lista"], -1, MAXIMO_MOMENTO) and _entero(crudo["reinicio"], 0, MAXIMO_MOMENTO)
        and (crudo["automaticas"] is None or crudo["automaticas"] in AUTOMATICAS)
        and texto(crudo["nucleo"], NUCLEO) and texto(crudo["sistema"], SISTEMA)
        and (crudo["soporte"] is None or texto(crudo["soporte"], FECHA))
        and not contiene_ip(crudo["sistema"]) and not contiene_ip(crudo["nucleo"])
    ):
        raise LoteInvalido("lote.json: actualizaciones con un dato no válido")
    return dict(crudo)


QUE_SIN_VIGILAR = frozenset({"programa", "pip", "npm", "wordpress", "composer", "npm_proyecto", "python", "docker"})
RUTA_SIN_VIGILAR = re.compile(r"/[^\x00-\x1f\x7f]{0,199}|\(ruta con una IP\)")
CONTENEDOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}|\(ruta con una IP\)")
TEXTO_SIN_VIGILAR = re.compile(r"[^\x00-\x1f\x7f]*")
MAXIMO_SIN_VIGILAR = 100


def _sin_vigilar(crudo: object) -> dict:
    """El software que apt no actualiza (ADR 0019), con su forma exacta. Nada con una IP (R16)."""
    if (
        not isinstance(crudo, dict) or set(crudo) != {"cosas", "cuantas"} or not isinstance(crudo["cosas"], list)
        or not _entero(crudo["cuantas"], 0, 1_000_000, nulo=False)
        or not len(crudo["cosas"]) <= min(crudo["cuantas"], MAXIMO_SIN_VIGILAR)
    ):
        raise LoteInvalido("lote.json: software sin vigilar no válido")
    for cosa in crudo["cosas"]:
        if not isinstance(cosa, dict) or set(cosa) != {"que", "ruta", "version", "detalle"}:
            raise LoteInvalido("lote.json: software sin vigilar con una cosa no válida")
        que, ruta, version, detalle = cosa["que"], cosa["ruta"], cosa["version"], cosa["detalle"]
        patron = CONTENEDOR if que == "docker" else RUTA_SIN_VIGILAR
        if (
            que not in QUE_SIN_VIGILAR or not all(isinstance(v, str) for v in (ruta, version, detalle))
            or not patron.fullmatch(ruta) or len(version) > 40 or len(detalle) > 200
            or not TEXTO_SIN_VIGILAR.fullmatch(version) or not TEXTO_SIN_VIGILAR.fullmatch(detalle)
            or any(unidad_con_ip(v) for v in (ruta, version, detalle))
        ):
            raise LoteInvalido("lote.json: software sin vigilar con una cosa no válida")
    return {"cosas": [dict(c) for c in crudo["cosas"]], "cuantas": crudo["cuantas"]}


UNIDAD = re.compile(r"(systemd|[A-Za-z0-9@._:\\-]{1,100}\.service)")
FICHERO = re.compile(r"[A-Za-z0-9._+-]{1,100}")
MAXIMO_SERVICIOS = 50


def _servicios(crudo: object) -> list:
    """Los servicios que siguen con librerías viejas (ADR 0018), con su forma exacta."""
    if not isinstance(crudo, list) or len(crudo) > MAXIMO_SERVICIOS:
        raise LoteInvalido("lote.json: servicios no válidos")
    limpios = []
    for servicio in crudo:
        if (
            not isinstance(servicio, dict) or set(servicio) != {"unidad", "ficheros"}
            or not isinstance(servicio["unidad"], str) or not UNIDAD.fullmatch(servicio["unidad"])
            or not isinstance(servicio["ficheros"], list) or not 1 <= len(servicio["ficheros"]) <= 10
            or not all(isinstance(f, str) and FICHERO.fullmatch(f) for f in servicio["ficheros"])
            or unidad_con_ip(servicio["unidad"]) or any(contiene_ip(f) for f in servicio["ficheros"])
        ):
            raise LoteInvalido("lote.json: un servicio no válido")
        limpios.append({"unidad": servicio["unidad"], "ficheros": list(servicio["ficheros"])})
    return limpios


_USUARIO = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\$?")
_PALABRA = re.compile(r"[a-z0-9_-]{1,32}")
MAXIMO_SESIONES = 100


def _segundos(valor: object) -> bool:
    return type(valor) is int and 0 <= valor < 253402128000  # el año 9999: más allá, datetime falla


def _sesiones(crudo: object) -> dict:
    """Quién está conectado (ADR 0020), con su forma exacta: lo que no la tenga invalida el lote entero."""
    if not isinstance(crudo, dict) or set(crudo) != {"lista", "apt", "arranque"}:
        raise LoteInvalido("lote.json: sesiones no válidas")
    if not _segundos(crudo["apt"]) or not _segundos(crudo["arranque"]):
        raise LoteInvalido("lote.json: sesiones con una hora no válida")
    lista = crudo["lista"]
    if lista is None:
        return {"lista": None, "apt": crudo["apt"], "arranque": crudo["arranque"]}
    if not isinstance(lista, list) or len(lista) > MAXIMO_SESIONES:
        raise LoteInvalido("lote.json: sesiones no válidas")
    limpias = []
    for sesion in lista:
        if (
            not isinstance(sesion, dict) or set(sesion) != {"usuario", "servicio", "clase", "tipo", "desde"}
            or not isinstance(sesion["usuario"], str) or not _USUARIO.fullmatch(sesion["usuario"])
            or not all(isinstance(sesion[c], str) and _PALABRA.fullmatch(sesion[c]) for c in ("servicio", "clase",
                                                                                              "tipo"))
            or not _segundos(sesion["desde"])
        ):
            raise LoteInvalido("lote.json: una sesión no válida")
        limpias.append(dict(sesion))
    return {"lista": limpias, "apt": crudo["apt"], "arranque": crudo["arranque"]}


_DE_DOCKER = re.compile(r"docker:[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")  # un contenedor (ADR 0024)
_UID = re.compile(r"uid[0-9]{1,10}")
RARO = "(nombre raro)"  # lo que pone el recolector cuando un nombre no pasa su lista de caracteres
PROGRAMA = re.compile(r"/[A-Za-z0-9._+/-]{1,150}")
SENALES = ("shell", "temporal", "borrado")
TOPES_WEB = {"servicios": 40, "usuarios": 200, "procesos": 20, "conexiones": 20}


def _es_servicio(valor: object) -> bool:
    return isinstance(valor, str) and (
        valor == RARO or (valor != "systemd" and UNIDAD.fullmatch(valor) is not None and not unidad_con_ip(valor)))


def _es_contenedor(valor: object) -> bool:
    return isinstance(valor, str) and _DE_DOCKER.fullmatch(valor) is not None and not unidad_con_ip(valor)


def _es_usuario(valor: object) -> bool:
    return isinstance(valor, str) and _USUARIO.fullmatch(valor) is not None and not contiene_ip(valor)


def _es_programa(valor: object) -> bool:
    return isinstance(valor, str) and (
        valor == RARO or (PROGRAMA.fullmatch(valor) is not None and not unidad_con_ip(valor)))


def _entre(valor: object, minimo: int, maximo: int) -> bool:
    return type(valor) is int and minimo <= valor <= maximo


def _es_de(servicio: object, usuario: object) -> bool:
    """Un servicio con una cuenta del servidor, o un contenedor con el número de las suyas: nunca mezclados."""
    if _es_contenedor(servicio):
        return isinstance(usuario, str) and _UID.fullmatch(usuario) is not None
    return _es_servicio(servicio) and _es_usuario(usuario)


def _web(crudo: object) -> dict:
    """Lo que hay dentro del servicio web (ADR 0023), con su forma exacta: los nombres los elige el atacante."""
    if not isinstance(crudo, dict) or set(crudo) != set(TOPES_WEB) or not all(
        isinstance(crudo[clave], list) and len(crudo[clave]) <= tope for clave, tope in TOPES_WEB.items()
    ):
        raise LoteInvalido("lote.json: web no válida")
    en_docker = [s for s in crudo["servicios"] if _es_contenedor(s)]
    bien = (
        len(en_docker) <= 20 and len(crudo["servicios"]) - len(en_docker) <= 20
        and all(_es_servicio(s) or _es_contenedor(s) for s in crudo["servicios"])
        and all(_es_usuario(u) for u in crudo["usuarios"])
        and all(
            isinstance(p, dict) and set(p) == {"servicio", "usuario", "programa", "pid", "senal"}
            and _es_de(p["servicio"], p["usuario"]) and _es_programa(p["programa"])
            and _entre(p["pid"], 1, 2**31) and p["senal"] in SENALES
            for p in crudo["procesos"]
        )
        and all(
            isinstance(c, dict) and (
                set(c) == {"usuario", "puerto"} and _es_usuario(c["usuario"])
                or set(c) == {"servicio", "usuario", "puerto"} and _es_contenedor(c["servicio"])
                and _es_de(c["servicio"], c["usuario"])
            ) and _entre(c["puerto"], 1, 65535)
            for c in crudo["conexiones"]
        )
    )
    if not bien:
        raise LoteInvalido("lote.json: web con algo no válido")
    return {"servicios": list(crudo["servicios"]), "usuarios": list(crudo["usuarios"]),
            "procesos": [dict(p) for p in crudo["procesos"]], "conexiones": [dict(c) for c in crudo["conexiones"]]}


def _subidas(crudo: object) -> dict:
    """Los programas de las carpetas de subidas (ADR 0023), con su forma exacta."""
    ajustes = crudo.get("ajustes") if isinstance(crudo, dict) else None
    if not isinstance(ajustes, str) or not re.fullmatch(r"[0-9a-f]{16}", ajustes) or not subidas.valido(
        {clave: valor for clave, valor in crudo.items() if clave not in ("ajustes", "volumenes")}
    ) or ("volumenes" in crudo and not subidas.volumenes_validos(crudo["volumenes"])):
        raise LoteInvalido("lote.json: subidas no válidas")
    return dict(crudo)


def _medidas(crudo: object) -> dict:
    """Las medidas del lote, con su forma exacta. Lo que no la tenga invalida el lote entero (como la foto)."""
    base = {"carga", "nucleos", "discos"}
    if not isinstance(crudo, dict) or not base <= set(crudo) <= base | {"actualizaciones", "sin_vigilar"}:
        raise LoteInvalido("lote.json: medidas no válidas")
    carga, nucleos, discos = crudo["carga"], crudo["nucleos"], crudo["discos"]
    if not (isinstance(carga, list) and len(carga) == 3 and all(_numero(c, 0, 1_000_000) for c in carga)):
        raise LoteInvalido("lote.json: medidas con una carga no válida")
    if type(nucleos) is not int or not 1 <= nucleos <= 100_000:
        raise LoteInvalido("lote.json: medidas con un número de núcleos no válido")
    if not isinstance(discos, list) or len(discos) > MAXIMO_DISCOS:
        raise LoteInvalido("lote.json: medidas con discos no válidos")
    limpios = []
    for disco in discos:
        if (
            not isinstance(disco, dict) or not {"punto", "uso"} <= set(disco) <= {"punto", "uso", "inodos"}
            or not isinstance(disco["punto"], str) or not 0 < len(disco["punto"]) <= 200
            or type(disco["uso"]) is not int or not 0 <= disco["uso"] <= 100
            or ("inodos" in disco and (type(disco["inodos"]) is not int or not 0 <= disco["inodos"] <= 100))
        ):
            raise LoteInvalido("lote.json: medidas con un disco no válido")
        limpios.append(dict(disco))
    medidas = {"carga": [float(c) for c in carga], "nucleos": nucleos, "discos": limpios}
    if "actualizaciones" in crudo:
        medidas["actualizaciones"] = _actualizaciones(crudo["actualizaciones"])
    if "sin_vigilar" in crudo:
        medidas["sin_vigilar"] = _sin_vigilar(crudo["sin_vigilar"])
    return medidas


def leer(entrada_fd: int, nombre: str, dueno: int = 0) -> Lote:
    if not NOMBRE_LOTE.fullmatch(nombre):
        raise LoteInvalido("nombre de lote raro")
    try:
        carpeta = os.open(nombre, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=entrada_fd)
    except OSError as error:
        raise LoteInvalido(f"no se puede abrir ({error.strerror})") from None
    try:
        if os.fstat(carpeta).st_uid != dueno:
            raise LoteInvalido("no lo ha creado el recolector (no es de root)")
        try:
            manifiesto = json.loads(_leer(carpeta, "lote.json", MAXIMO_MANIFIESTO))
        except (ValueError, RecursionError):
            raise LoteInvalido("lote.json no es JSON válido") from None
        if not isinstance(manifiesto, dict) or manifiesto.get("version") != VERSION:
            raise LoteInvalido("lote.json no es de la versión 1")
        try:
            momento = datetime.fromisoformat(manifiesto["momento"])
        except (KeyError, TypeError, ValueError):
            raise LoteInvalido("lote.json: momento no válido") from None
        if momento.tzinfo is None:
            raise LoteInvalido("lote.json: momento sin zona horaria")
        lote = Lote(nombre, momento, problemas=_textos(manifiesto.get("problemas", []), "problemas"))
        entradas = manifiesto.get("entradas")
        if not isinstance(entradas, dict) or len(entradas) > MAXIMO_ENTRADAS:
            raise LoteInvalido("lote.json: entradas no válidas")
        total = 0
        for entrada, info in entradas.items():
            if not NOMBRE.fullmatch(entrada) or not isinstance(info, dict):
                raise LoteInvalido("lote.json: entrada con nombre raro")
            fuente, tamano = info.get("fuente"), info.get("bytes")
            if not isinstance(fuente, str) or not NOMBRE.fullmatch(fuente):
                raise LoteInvalido(f"lote.json: {entrada} sin fuente válida")
            if type(tamano) is not int or tamano < 0:
                raise LoteInvalido(f"lote.json: {entrada} sin tamaño válido")
            total += tamano
            if total > MAXIMO_LOTE:
                raise LoteInvalido("el lote pasa de 64 MB")
            datos = _leer(carpeta, entrada + ".log", tamano)
            if len(datos) != tamano:
                raise LoteInvalido(f"{entrada}.log no tiene el tamaño del manifiesto")
            lote.entradas[entrada] = (fuente, datos, _textos(info.get("notas", []), f"{entrada}: notas"))
        if "foto" in manifiesto:
            info = manifiesto["foto"]
            if (
                not isinstance(info, dict) or type(info.get("bytes")) is not int
                or not 0 <= info["bytes"] <= MAXIMO_FOTO or not isinstance(info.get("huella"), str)
            ):
                raise LoteInvalido("lote.json: foto no válida")
            foto = _leer(carpeta, "foto.txt", info["bytes"])
            if len(foto) != info["bytes"] or hashlib.sha256(foto).hexdigest() != info["huella"]:
                raise LoteInvalido("foto.txt no coincide con su huella")
            lote.foto = foto
        if "medidas" in manifiesto:
            lote.medidas = _medidas(manifiesto["medidas"])
        if "servicios" in manifiesto:
            lote.servicios = _servicios(manifiesto["servicios"])
        if "sesiones" in manifiesto:
            lote.sesiones = _sesiones(manifiesto["sesiones"])
        if "web" in manifiesto:
            lote.web = _web(manifiesto["web"])
        if "subidas" in manifiesto:
            lote.subidas = _subidas(manifiesto["subidas"])
        return lote
    finally:
        os.close(carpeta)


def borrar(entrada_fd: int, nombre: str) -> bool:
    """Borra un lote ya contado. False si no se pudo entero (se intentará en la siguiente pasada)."""
    try:
        carpeta = os.open(nombre, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=entrada_fd)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        for dentro in os.listdir(carpeta):
            try:
                os.unlink(dentro, dir_fd=carpeta)
            except OSError:
                return False
    finally:
        os.close(carpeta)
    try:
        os.rmdir(nombre, dir_fd=entrada_fd)
    except OSError:
        return False
    return True
