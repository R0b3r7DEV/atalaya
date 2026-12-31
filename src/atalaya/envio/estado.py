"""Lo que recuerda el envío entre pasadas, en envio/estado.json (ADR 0021). Ni la clave ni nada de los avisos."""

import copy
import json
import os
import re

from atalaya.nucleo.ficheros import FicheroInseguro, escribir_atomico, leer_seguro
from atalaya.nucleo.texto import limpiar

FICHERO = "estado.json"
MAXIMO = 256 * 1024
MAXIMO_LISTA = 1000
MAXIMO_ERROR = 300
MAXIMO_NUMERO = 2**33  # segundos hasta el año 2242: cualquiera se puede enseñar como fecha
_NOMBRE = re.compile(r"aviso-\d{8}T\d{6}-[0-9a-f]{16}\.json")
VACIO = {
    "empezado": False,   # ya ha pasado la primera vez (la del resumen de lo viejo)
    "mandados": [],      # mensajes que el servidor ya aceptó y que todavía están en salida/
    "correos": [],       # cuándo salieron los de la última hora, para el freno
    "fallos": 0,         # seguidos
    "proximo": 0,        # hasta cuándo no se reintenta
    "ultimo": 0,         # el último que salió
    "error": "",         # el último problema; vacío si el último correo salió bien
    "pruebas": [],       # las últimas pruebas que salieron, para que probar-correo lo sepa
    "intentos": [],      # cuándo se intentaron las pruebas de la última hora, para su tope
    "descartados": 0,    # mensajes que no valían, para contarlos en el siguiente correo
    "despedidas": [],    # cuándo salieron las de la última hora, para su tope (ADR 0022)
}


def vale(valor: object) -> bool:
    if not isinstance(valor, dict) or set(valor) != set(VACIO):
        return False
    if any(type(valor[clave]) is not type(defecto) for clave, defecto in VACIO.items()):
        return False
    numeros = [valor[c] for c in ("fallos", "proximo", "ultimo", "descartados")]
    return (
        len(valor["mandados"]) <= MAXIMO_LISTA and len(valor["correos"]) <= MAXIMO_LISTA
        and len(valor["intentos"]) <= MAXIMO_LISTA and len(valor["despedidas"]) <= MAXIMO_LISTA
        and len(valor["pruebas"]) <= MAXIMO_LISTA
        and all(isinstance(n, str) and _NOMBRE.fullmatch(n) for n in (*valor["mandados"], *valor["pruebas"]))
        and all(type(n) is int and 0 <= n < MAXIMO_NUMERO for n in (*numeros, *valor["correos"], *valor["intentos"],
                                                                         *valor["despedidas"]))
    )


def leer(carpeta: str) -> dict:
    """El estado guardado. Si está roto se empieza de cero, pero sin repetir el resumen de la primera vez."""
    try:
        valor = json.loads(leer_seguro(os.path.join(carpeta, FICHERO), MAXIMO).datos)
    except FileNotFoundError:
        return copy.deepcopy(VACIO)
    except (OSError, FicheroInseguro, ValueError, RecursionError):
        valor = None
    if isinstance(valor, dict):  # lo que guardó una versión anterior no se pierde por no tener lo nuevo
        valor = {**copy.deepcopy(VACIO), **valor}
    if not vale(valor):
        return {**copy.deepcopy(VACIO), "empezado": True}
    valor["error"] = limpiar(valor["error"], MAXIMO_ERROR)
    return valor


def guardar(carpeta: str, estado: dict) -> None:
    escribir_atomico(os.path.join(carpeta, FICHERO), (json.dumps(estado, indent=1) + "\n").encode("ascii"), 0o600)
