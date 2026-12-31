"""Qué se puede configurar: la sección general, las entradas y una sección por regla y por salida (ADR 0004).

  [atalaya]                 opciones generales
  [foto]                    la foto del sistema que hace el recolector (ADR 0006)
  [medidas]                 la carga, los discos y si el servidor está al día (ADR 0011, 0018 y 0019)
  [web]                     qué servicios web se vigilan por dentro (ADR 0023)
  [entrada.<nombre>]        qué lee el recolector (tipo fichero o journald) y con qué fuente se interpreta
  [regla.<nombre>]          activa = sí/no y las opciones de esa regla
  [salida.<nombre>]         activa = sí/no y las opciones de esa salida

El nombre de una regla o una salida es el de su módulo. El de una entrada lo elige quien configura.
"""

import re
from typing import Mapping

from . import entradas, modulos
from .config import Booleano, Capas, Esquema, Opcion, SeccionInvalida
from .entradas import FOTO, GENERAL, MEDIDAS, NOMBRE, WEB

ACTIVA = {"activa": Opcion(Booleano(), "sí", "Si es «no», la regla o la salida no se usa.")}


def _juntar(seccion: str, *partes: Mapping[str, Opcion]) -> dict[str, Opcion]:
    juntas: dict[str, Opcion] = {}
    for parte in partes:
        for clave, opcion in parte.items():
            if clave in juntas:
                raise SeccionInvalida(f"el módulo usa la opción «{clave}», que ya es de Atalaya")
            juntas[clave] = opcion
    return juntas


def crear(carpeta_modulos: str = modulos.CARPETA_EXTERNOS, dueno: int = 0, hasta: str = "/") -> Esquema:
    def buscar(tipo: str, nombre: str) -> modulos.Modulo:
        try:
            return modulos.buscar(tipo, nombre, carpeta_modulos, dueno, hasta)
        except modulos.ModuloInvalido as error:
            raise SeccionInvalida(str(error)) from None

    def variables(seccion: str, crudo: Mapping[str, str]) -> "Mapping[str, Opcion] | None":
        prefijo, _, nombre = seccion.partition(".")
        if not re.fullmatch(NOMBRE, nombre):
            return None
        if prefijo == "entrada":
            fuente = crudo.get("fuente", "")
            extra = buscar("fuentes", fuente).opciones if re.fullmatch(NOMBRE, fuente) else {}
            return _juntar(seccion, entradas.propias(crudo.get("tipo")), extra)
        if prefijo == "regla":
            return _juntar(seccion, ACTIVA, buscar("reglas", nombre).opciones)
        if prefijo == "salida":
            return _juntar(seccion, ACTIVA, buscar("salidas", nombre).opciones)
        return None

    return Esquema({"atalaya": GENERAL, "foto": FOTO, "medidas": MEDIDAS, "web": WEB}, variables)


def solo_envio(capas: Capas) -> Capas:
    """Lo que mira el envío: [atalaya] y las salidas (ADR 0021). El resto lo comprueba el analizador en cada pasada;
    aquí solo serviría para cargar código de terceros en el proceso que tiene la clave (R19)."""
    def toca(seccion: str) -> bool:
        return seccion == "atalaya" or seccion.startswith("salida.")

    return Capas({s: v for s, v in capas.valores.items() if toca(s)},
                 {s: v for s, v in capas.secciones.items() if toca(s)}, list(capas.errores))


def crear_envio(carpeta_modulos: str = modulos.CARPETA_EXTERNOS, dueno: int = 0, hasta: str = "/") -> Esquema:
    """El esquema de «solo_envio»."""
    entero = crear(carpeta_modulos, dueno, hasta)
    return Esquema({"atalaya": GENERAL}, lambda seccion, crudo: (
        entero.variables(seccion, crudo) if seccion.startswith("salida.") else None))
