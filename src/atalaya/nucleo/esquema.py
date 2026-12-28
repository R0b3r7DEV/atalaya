"""Qué se puede configurar: la sección general, las entradas y una sección por regla y por salida (ADR 0004).

  [atalaya]                 opciones generales
  [entrada.<nombre>]        qué lee el recolector (tipo fichero o journald) y con qué fuente se interpreta
  [regla.<nombre>]          activa = sí/no y las opciones de esa regla
  [salida.<nombre>]         activa = sí/no y las opciones de esa salida

El nombre de una regla o una salida es el de su módulo. El de una entrada lo elige quien configura.
"""

import re
from typing import Mapping

from . import modulos
from .config import OBLIGATORIA, Booleano, Elegir, Esquema, Opcion, Ruta, SeccionInvalida, Texto

NOMBRE = r"[a-z][a-z0-9_]{0,39}"

GENERAL: Mapping[str, Opcion] = {
    "servidor": Opcion(
        Texto(64, r"[A-Za-z0-9.-]{0,64}"), "", "Nombre del servidor en los avisos; vacío para usar el del sistema."
    ),
}

ENTRADA_COMUN: Mapping[str, Opcion] = {
    "tipo": Opcion(Elegir(("fichero", "journald")), OBLIGATORIA, "De dónde se leen las líneas."),
    "fuente": Opcion(Texto(40, NOMBRE), OBLIGATORIA, "Módulo de fuentes que interpreta las líneas."),
}
ENTRADA_FICHERO = {"ruta": Opcion(Ruta(), OBLIGATORIA, "Fichero de registro (se sigue su rotación).")}
ENTRADA_JOURNALD = {
    "unidad": Opcion(Texto(100, r"[A-Za-z0-9@._-]+\.service"), OBLIGATORIA, "Unidad de systemd, p. ej. ssh.service.")
}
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
            tipo = crudo.get("tipo")
            propias = ENTRADA_FICHERO if tipo == "fichero" else ENTRADA_JOURNALD if tipo == "journald" else {}
            fuente = crudo.get("fuente", "")
            extra = buscar("fuentes", fuente).opciones if re.fullmatch(NOMBRE, fuente) else {}
            return _juntar(seccion, ENTRADA_COMUN, propias, extra)
        if prefijo == "regla":
            return _juntar(seccion, ACTIVA, buscar("reglas", nombre).opciones)
        if prefijo == "salida":
            return _juntar(seccion, ACTIVA, buscar("salidas", nombre).opciones)
        return None

    return Esquema({"atalaya": GENERAL}, variables)
