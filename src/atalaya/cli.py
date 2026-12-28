"""La orden «atalaya». Por ahora: version y config.

Las demás (recoger, analizar, enviar, simular) llegan con los hitos H1 y H2.
"""

import argparse
import os
import sys

from . import VERSION
from .nucleo import config, esquema
from .nucleo.modulos import CARPETA_EXTERNOS
from .nucleo.texto import limpiar

CARPETA = "/etc/atalaya"


def _mostrar(valor: object) -> str:
    if isinstance(valor, bool):
        return "sí" if valor else "no"
    if isinstance(valor, tuple):
        return ", ".join(str(v) for v in valor)
    return str(valor)


def orden_config(carpeta: str, salida=sys.stdout) -> int:
    """Enseña la configuración final y de dónde sale cada valor; si hay errores, los enseña todos y devuelve 2."""
    modulos = CARPETA_EXTERNOS if carpeta == CARPETA else os.path.join(carpeta, "modulos")
    capas = config.leer_capas(config.ficheros_de(carpeta))
    try:
        final = config.validar(capas, esquema.crear(modulos))
    except config.ErrorConfiguracion as error:
        print(f"La configuración de {carpeta} tiene {len(error.errores)} error(es):", file=salida)
        for linea in error.errores:
            print("  - " + limpiar(linea, 400), file=salida)  # R5: puede llevar texto de los ficheros
        return 2
    for seccion, valores in final.secciones.items():
        print(f"[{seccion}]", file=salida)
        for clave, valor in valores.items():
            print(f"{clave} = {limpiar(_mostrar(valor.valor), 300)}    # {limpiar(valor.origen, 300)}", file=salida)
        print(file=salida)
    return 0


def main(argumentos: "list[str] | None" = None) -> int:
    lector = argparse.ArgumentParser(prog="atalaya", description="Vigilante de ataques para Debian y Ubuntu.")
    ordenes = lector.add_subparsers(dest="orden", required=True)
    ordenes.add_parser("version", help="enseña la versión")
    orden = ordenes.add_parser("config", help="enseña la configuración final y de dónde sale cada valor")
    orden.add_argument("--carpeta", default=CARPETA, help=f"carpeta de la configuración (por defecto, {CARPETA})")
    args = lector.parse_args(argumentos)
    if args.orden == "version":
        print(f"atalaya {VERSION}")
        return 0
    return orden_config(args.carpeta)
