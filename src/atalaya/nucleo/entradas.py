"""Opciones de la sección general y de las entradas ([entrada.<nombre>]).

Están aparte de esquema.py porque el recolector las necesita y no puede importar el esquema, que carga módulos
(R19, ADR 0005). Este fichero solo importa config.
"""

import re
from typing import Mapping

from .config import OBLIGATORIA, Elegir, Esquema, Opcion, Ruta, Texto

NOMBRE = r"[a-z][a-z0-9_]{0,39}"
PERMITIDAS = ("/var/log",)  # capa 1 de R12 (ADR 0005); ampliarla para un cliente, con su propio ADR
CLAVES_RECOLECTOR = frozenset({"tipo", "fuente", "ruta", "unidad"})

GENERAL: Mapping[str, Opcion] = {
    "servidor": Opcion(
        Texto(64, r"[A-Za-z0-9.-]{0,64}"), "", "Nombre del servidor en los avisos; vacío para usar el del sistema."
    ),
}

COMUN: Mapping[str, Opcion] = {
    "tipo": Opcion(Elegir(("fichero", "journald")), OBLIGATORIA, "De dónde se leen las líneas."),
    "fuente": Opcion(Texto(40, NOMBRE), OBLIGATORIA, "Módulo de fuentes que interpreta las líneas."),
}
JOURNALD: Mapping[str, Opcion] = {
    "unidad": Opcion(Texto(100, r"[A-Za-z0-9@._-]+\.service"), OBLIGATORIA, "Unidad de systemd, p. ej. ssh.service.")
}


def fichero(permitidas: "tuple[str, ...]" = PERMITIDAS) -> Mapping[str, Opcion]:
    """Opciones de una entrada de tipo fichero. «permitidas» solo lo cambian las pruebas, nunca la configuración."""
    ayuda = "Fichero de registro dentro de /var/log (se sigue su rotación)."
    return {"ruta": Opcion(Ruta(permitidas), OBLIGATORIA, ayuda)}


def propias(tipo: "str | None", permitidas: "tuple[str, ...]" = PERMITIDAS) -> Mapping[str, Opcion]:
    """Las opciones de una entrada según su tipo, sin las de su fuente."""
    if tipo == "fichero":
        return {**COMUN, **fichero(permitidas)}
    if tipo == "journald":
        return {**COMUN, **JOURNALD}
    return dict(COMUN)


def esquema_recolector(permitidas: "tuple[str, ...]" = PERMITIDAS) -> Esquema:
    """Lo que valida el recolector: solo las entradas y solo sus claves (las demás se quitan antes, ADR 0005)."""
    def variables(seccion: str, crudo: Mapping[str, str]) -> "Mapping[str, Opcion] | None":
        prefijo, _, nombre = seccion.partition(".")
        if prefijo != "entrada" or not re.fullmatch(NOMBRE, nombre):
            return None
        return propias(crudo.get("tipo"), permitidas)

    return Esquema({}, variables)
