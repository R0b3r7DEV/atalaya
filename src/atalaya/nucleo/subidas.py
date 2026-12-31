"""La forma de lo que se encuentra en las carpetas de subidas (ADR 0023, señal 5).

Está aquí porque la comprueban los dos lados: root, al recibirla del proceso de nobody, y el analizador, al leer el
lote. Los nombres los elige el atacante.
"""

import re

from .contratos import unidad_con_ip
from .texto import limpiar

QUE = frozenset({"php", "htaccess", "ini", "enlace"})  # enlace: uno que no lleva a un fichero normal
# Por qué no se ha podido mirar un sitio. tope: era demasiado; codigo: es de una aplicación conocida, no de subidas.
MOTIVOS = frozenset({"permiso", "enlace", "no-existe", "tope", "codigo"})
MAXIMO_FICHEROS = 1000
MAXIMO_ENLACES = 200
MAXIMO_NOMBRADAS = 500
MAXIMO_POR_MOTIVO = 20
MAXIMO_SIN_VER = MAXIMO_POR_MOTIVO * len(MOTIVOS) * 2  # dentro y fuera de las subidas
MAXIMO_RUTA = 200
HUELLA = re.compile(r"(?:[0-9a-f]{16})?")
RUTA = re.compile(r"/[^\x00-\x1f\x7f]*|\(ruta rara, inodo [0-9]{1,20}\)")


def se_puede_decir(ruta: str) -> bool:
    return len(ruta) <= MAXIMO_RUTA and limpiar(ruta, MAXIMO_RUTA) == ruta and not unidad_con_ip(ruta)


def ruta_valida(ruta: object) -> bool:
    return isinstance(ruta, str) and RUTA.fullmatch(ruta) is not None and se_puede_decir(ruta)


def _entero(valor: object, minimo: int, maximo: int) -> bool:
    return type(valor) is int and minimo <= valor <= maximo


def _numero(valor: object) -> int:
    return valor if type(valor) is int else -1


def _fichero_valido(fichero: object) -> bool:
    return (
        isinstance(fichero, dict) and set(fichero) == {"ruta", "que", "huella", "cambio"}
        and ruta_valida(fichero["ruta"]) and isinstance(fichero["que"], str) and fichero["que"] in QUE
        and isinstance(fichero["huella"], str) and HUELLA.fullmatch(fichero["huella"]) is not None
        and _entero(fichero["cambio"], 0, 2 ** 40)
    )


def _sin_ver_valido(nota: object) -> bool:
    return (isinstance(nota, dict) and set(nota) == {"ruta", "motivo"} and ruta_valida(nota["ruta"])
            and isinstance(nota["motivo"], str) and nota["motivo"] in MOTIVOS)


def valido(crudo: object) -> bool:
    """La forma exacta de lo que devuelve buscar()."""
    return (
        isinstance(crudo, dict)
        and set(crudo) == {"carpetas", "cuantas_carpetas", "ficheros", "cuantos", "cuantos_enlaces", "parcial", "sin_ver"}
        and all(isinstance(crudo[c], list) for c in ("carpetas", "ficheros", "sin_ver"))
        and len(crudo["carpetas"]) <= MAXIMO_NOMBRADAS and all(map(ruta_valida, crudo["carpetas"]))
        and _entero(crudo["cuantas_carpetas"], len(crudo["carpetas"]), 1_000_000)
        and all(map(_fichero_valido, crudo["ficheros"]))
        and sum(f["que"] == "enlace" for f in crudo["ficheros"]) <= min(MAXIMO_ENLACES,
                                                                       _numero(crudo["cuantos_enlaces"]))
        and sum(f["que"] != "enlace" for f in crudo["ficheros"]) <= min(MAXIMO_FICHEROS, _numero(crudo["cuantos"]))
        and all(_entero(crudo[c], 0, 1_000_000_000) for c in ("cuantos", "cuantos_enlaces"))
        and type(crudo["parcial"]) is bool
        and len(crudo["sin_ver"]) <= MAXIMO_SIN_VER and all(map(_sin_ver_valido, crudo["sin_ver"]))
    )
