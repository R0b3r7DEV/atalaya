"""Una pasada del recolector (ADR 0005): lee lo nuevo de cada entrada y lo deja en un lote.

La posición de cada fichero solo se guarda después de mover el lote a la carpeta compartida. Si algo falla antes,
la siguiente pasada vuelve a leer lo mismo: no se pierde nada.
"""

import json
import os
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone

from atalaya.nucleo import entradas
from atalaya.nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces, comprobar_carpetas, escribir_atomico
from atalaya.nucleo.texto import limpiar

from . import ajustes, journald, lote, seguir

CARPETA_CONFIG = "/etc/atalaya"
CARPETA_DATOS = "/var/lib/atalaya"
MAXIMO_ENTRADA = 20 * 1024 * 1024  # R6
MAXIMO_LOTE = 64 * 1024 * 1024
MAXIMO_ESTADO = 1024 * 1024
ESTADO = "estado.json"


@dataclass
class Resumen:
    lote: "str | None" = None
    bytes: int = 0
    atrasado: bool = False  # hay demasiados lotes sin leer: no se ha recogido nada
    problemas: list = field(default_factory=list)


def _valida(valor: object) -> bool:
    """Una entrada del estado tiene la forma de su tipo (fichero o journald)."""
    if not isinstance(valor, dict):
        return False
    numero = lambda clave: type(valor.get(clave)) is int and valor[clave] >= 0  # noqa: E731
    if valor.get("tipo") == "fichero":
        return isinstance(valor.get("ruta"), str) and all(numero(c) for c in ("dispositivo", "inodo", "posicion"))
    if valor.get("tipo") == "journald":
        return isinstance(valor.get("unidad"), str) and numero("inicio")
    return False


def _leer_estado(recogida_fd: int) -> "tuple[dict[str, dict], list[str]]":
    """El estado de la pasada anterior, por entrada. Si está roto, se empieza de cero."""
    try:
        fd = os.open(ESTADO, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=recogida_fd)
    except FileNotFoundError:
        return {}, []
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return {}, ["el estado del recolector no es un fichero normal; se empieza de cero"]
        datos = os.read(fd, MAXIMO_ESTADO + 1)
    finally:
        os.close(fd)
    try:
        crudo = json.loads(datos) if len(datos) <= MAXIMO_ESTADO else None
        entradas_ = crudo["entradas"]
        if not isinstance(entradas_, dict) or not all(_valida(v) for v in entradas_.values()):
            raise ValueError("estado")
        return dict(entradas_), []
    except (TypeError, KeyError, ValueError, RecursionError):
        return {}, ["el estado del recolector estaba roto; se empieza de cero (desde el final de cada entrada)"]


def _guardar_estado(recogida: str, estado: "dict[str, dict]") -> None:
    datos = {"version": 1, "entradas": dict(sorted(estado.items()))}
    escribir_atomico(os.path.join(recogida, ESTADO), (json.dumps(datos, indent=1) + "\n").encode("utf-8"), 0o600)


def pasada(
    grupo: int,
    carpeta_config: str = CARPETA_CONFIG,
    datos: str = CARPETA_DATOS,
    momento: "datetime | None" = None,
    dueno: int = 0,
    hasta: str = "/",
    permitidas: "tuple[str, ...]" = entradas.PERMITIDAS,
    journalctl: str = journald.JOURNALCTL,
) -> Resumen:
    """Lanza ErrorConfiguracion si la configuración no vale y FicheroInseguro si las carpetas no son seguras."""
    momento = momento or datetime.now(timezone.utc).astimezone()
    lista = ajustes.leer(carpeta_config, dueno, hasta, permitidas)
    recogida = os.path.join(datos, "recogida")
    comprobar_carpetas(recogida, dueno, hasta)  # la carpeta propia: de root y nadie más escribe (R10)
    recogida_fd = abrir_carpeta_sin_enlaces(recogida)
    try:
        compartida_fd = lote.comprobar_compartida(os.path.join(datos, "entrada"), dueno, grupo)
        try:
            return _pasada(lista, recogida, recogida_fd, compartida_fd, grupo, momento, journalctl)
        finally:
            os.close(compartida_fd)
    finally:
        os.close(recogida_fd)


def _pasada(lista, recogida, recogida_fd, compartida_fd, grupo, momento, journalctl) -> Resumen:
    resumen = Resumen()
    if lote.pendientes(compartida_fd) >= lote.MAXIMO_PENDIENTES:
        resumen.atrasado = True  # no se avanza: los registros esperan en su sitio (ADR 0005)
        return resumen
    anterior, resumen.problemas = _leer_estado(recogida_fd)
    nuevo: dict[str, dict] = {}
    cursores = []  # cursores de journald que se hacen buenos después del lote
    partes = []
    for entrada in lista:
        previa = anterior.get(entrada.nombre)
        maximo = min(MAXIMO_ENTRADA, MAXIMO_LOTE - resumen.bytes)
        if maximo <= 0:
            if previa:
                nuevo[entrada.nombre] = previa  # no cabe en este lote: en la siguiente pasada
            continue
        if entrada.tipo == "fichero":
            resultado = _fichero(entrada, previa, maximo, resumen)
        else:
            resultado = _journald(entrada, previa, maximo, resumen, recogida, momento, journalctl, cursores)
        if resultado is None:
            if previa:
                nuevo[entrada.nombre] = previa
            continue
        estado, datos, notas = resultado
        nuevo[entrada.nombre] = estado
        if datos or set(notas) - {"primera vez", "cortado"}:
            partes.append((entrada.nombre, entrada.fuente, datos, notas))
            resumen.bytes += len(datos)
    if partes or resumen.problemas:
        resumen.lote = lote.escribir(recogida_fd, compartida_fd, grupo, momento, partes, resumen.problemas)
    # Después del lote: si algo falla antes, se vuelve a leer lo mismo.
    for nuevo_cursor, cursor in cursores:
        os.replace(nuevo_cursor, cursor)
    _guardar_estado(recogida, nuevo)
    return resumen


def _fichero(entrada, previa, maximo, resumen):
    posicion = None
    if previa and previa["tipo"] == "fichero" and previa["ruta"] == entrada.ruta:  # si cambia la ruta, como nueva
        posicion = seguir.Posicion(previa["dispositivo"], previa["inodo"], previa["posicion"])
    try:
        leido = seguir.leer_nuevo(entrada.ruta, posicion, maximo)
    except (OSError, FicheroInseguro) as error:
        resumen.problemas.append(limpiar(f"{entrada.nombre}: {error}", 300))
        return None
    p = leido.posicion
    estado = {"tipo": "fichero", "ruta": entrada.ruta, "dispositivo": p.dispositivo, "inodo": p.inodo,
              "posicion": p.posicion}
    return estado, leido.datos, leido.notas


def _journald(entrada, previa, maximo, resumen, recogida, momento, journalctl, cursores):
    cursor = os.path.join(recogida, f"cursor-{entrada.nombre}")
    inicio = None
    if previa and previa["tipo"] == "journald" and previa["unidad"] == entrada.unidad:
        inicio = previa["inicio"]
    else:
        try:
            os.unlink(cursor)  # otra unidad con el mismo nombre de entrada: su cursor no vale
        except FileNotFoundError:
            pass
    try:
        leido = journald.leer_nuevo(entrada.unidad, cursor, inicio, maximo, journalctl)
    except (OSError, FicheroInseguro) as error:
        resumen.problemas.append(limpiar(f"{entrada.nombre}: {error}", 300))
        return None
    if leido.error:
        resumen.problemas.append(limpiar(f"{entrada.nombre}: {leido.error}", 300))
        return None
    if os.path.lexists(cursor + ".nuevo"):
        cursores.append((cursor + ".nuevo", cursor))
    estado = {"tipo": "journald", "unidad": entrada.unidad, "inicio": inicio or int(momento.timestamp())}
    return estado, leido.datos, leido.notas
