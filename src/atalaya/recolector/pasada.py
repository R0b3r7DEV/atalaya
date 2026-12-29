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

from . import ajustes, lote, seguir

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


def _leer_estado(recogida_fd: int) -> "tuple[dict[str, tuple[str, seguir.Posicion]], list[str]]":
    """El estado de la pasada anterior: por entrada, su ruta y su posición. Si está roto, se empieza de cero."""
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
        estado = {}
        for nombre, valor in crudo["entradas"].items():
            numeros = (valor["dispositivo"], valor["inodo"], valor["posicion"])
            if not isinstance(valor["ruta"], str) or not all(type(n) is int and n >= 0 for n in numeros):
                raise ValueError(nombre)
            estado[nombre] = (valor["ruta"], seguir.Posicion(*numeros))
        return estado, []
    except (TypeError, KeyError, ValueError, AttributeError):
        return {}, ["el estado del recolector estaba roto; se empieza de cero (desde el final de cada fichero)"]


def _guardar_estado(recogida: str, estado: "dict[str, tuple[str, seguir.Posicion]]") -> None:
    datos = {
        "version": 1,
        "entradas": {
            nombre: {"ruta": ruta, "dispositivo": p.dispositivo, "inodo": p.inodo, "posicion": p.posicion}
            for nombre, (ruta, p) in sorted(estado.items())
        },
    }
    escribir_atomico(os.path.join(recogida, ESTADO), (json.dumps(datos, indent=1) + "\n").encode("utf-8"), 0o600)


def pasada(
    grupo: int,
    carpeta_config: str = CARPETA_CONFIG,
    datos: str = CARPETA_DATOS,
    momento: "datetime | None" = None,
    dueno: int = 0,
    hasta: str = "/",
    permitidas: "tuple[str, ...]" = entradas.PERMITIDAS,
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
            return _pasada(lista, recogida, recogida_fd, compartida_fd, grupo, momento)
        finally:
            os.close(compartida_fd)
    finally:
        os.close(recogida_fd)


def _pasada(lista, recogida, recogida_fd, compartida_fd, grupo, momento) -> Resumen:
    resumen = Resumen()
    if lote.pendientes(compartida_fd) >= lote.MAXIMO_PENDIENTES:
        resumen.atrasado = True  # no se avanza: los registros esperan en su sitio (ADR 0005)
        return resumen
    anterior, resumen.problemas = _leer_estado(recogida_fd)
    nuevo: dict[str, tuple[str, seguir.Posicion]] = {}
    partes = []
    for entrada in lista:
        if entrada.tipo != "fichero":
            resumen.problemas.append(f"{entrada.nombre}: las entradas de journald llegan en la siguiente versión")
            continue
        previa = anterior.get(entrada.nombre)
        posicion = previa[1] if previa and previa[0] == entrada.ruta else None  # si cambia la ruta, como nueva
        maximo = min(MAXIMO_ENTRADA, MAXIMO_LOTE - resumen.bytes)
        if maximo <= 0:
            if previa:
                nuevo[entrada.nombre] = previa  # no cabe en este lote: en la siguiente pasada
            continue
        try:
            leido = seguir.leer_nuevo(entrada.ruta, posicion, maximo)
        except (OSError, FicheroInseguro) as error:
            resumen.problemas.append(limpiar(f"{entrada.nombre}: {error}", 300))
            if previa:
                nuevo[entrada.nombre] = previa
            continue
        nuevo[entrada.nombre] = (entrada.ruta, leido.posicion)
        if leido.datos or set(leido.notas) - {"primera vez", "cortado"}:
            partes.append((entrada.nombre, entrada.fuente, leido.datos, leido.notas))
            resumen.bytes += len(leido.datos)
    if partes or resumen.problemas:
        resumen.lote = lote.escribir(recogida_fd, compartida_fd, grupo, momento, partes, resumen.problemas)
    _guardar_estado(recogida, nuevo)  # después del lote: si algo falla antes, se vuelve a leer
    return resumen
