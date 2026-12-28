"""Cargador de módulos: fuentes, reglas y salidas (ADR 0004, R11, R19).

- Los del proyecto vienen en el paquete (atalaya.fuentes, atalaya.reglas, atalaya.salidas).
- Los de cada cliente van en /etc/atalaya/modulos/<tipo>/<nombre>.py. Solo se cargan si se piden por su nombre y
  pasan R11: el fichero y su carpeta son de root y nadie más puede escribirlos.
- Un módulo externo se lee una sola vez con leer_de_root y se compila desde esos bytes. Así lo que se comprueba es
  justo lo que se ejecuta, y no se usa nunca un .pyc que alguien haya podido dejar en __pycache__.
- Nada de sys.path, pip ni entry points.
"""

import importlib
import os
import pkgutil
import re
import types
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from . import contratos
from .config import Opcion
from .ficheros import FicheroInseguro, leer_de_root

CARPETA_EXTERNOS = "/etc/atalaya/modulos"
FUNCION = {"fuentes": "leer", "reglas": "evaluar", "salidas": "enviar"}
_NOMBRE = re.compile(r"[a-z][a-z0-9_]{0,39}")
MAXIMO_MODULO = 512 * 1024


class ModuloInvalido(Exception):
    """El módulo no se puede cargar: no cumple el contrato o no es seguro."""


@dataclass(frozen=True)
class Modulo:
    tipo: str          # fuentes, reglas o salidas
    nombre: str
    opciones: Mapping[str, Opcion]
    funcion: Callable[..., Any]
    origen: str        # «integrado» o la ruta del fichero


def validar(codigo: types.ModuleType, tipo: str, nombre: str, origen: str) -> Modulo:
    """Comprueba que un módulo tiene lo que pide el contrato. El error dice qué le falta."""
    if tipo not in FUNCION:
        raise ModuloInvalido(f"{origen}: tipo de módulo desconocido: {tipo}")
    api = getattr(codigo, "API", None)
    if api != contratos.API:
        raise ModuloInvalido(f"{origen}: es para la API {api!r} y Atalaya usa la {contratos.API}")
    if getattr(codigo, "NOMBRE", None) != nombre:
        raise ModuloInvalido(f"{origen}: NOMBRE tiene que ser {nombre!r}, como el fichero")
    opciones = getattr(codigo, "OPCIONES", None)
    if not isinstance(opciones, Mapping) or not all(
        isinstance(clave, str) and _NOMBRE.fullmatch(clave) and isinstance(op, Opcion) for clave, op in opciones.items()
    ):
        raise ModuloInvalido(f"{origen}: OPCIONES tiene que ser un diccionario de nombre a Opcion")
    funcion = getattr(codigo, FUNCION[tipo], None)
    if not callable(funcion):
        raise ModuloInvalido(f"{origen}: le falta la función {FUNCION[tipo]}()")
    return Modulo(tipo, nombre, dict(opciones), funcion, origen)


def integrados(tipo: str) -> dict[str, Modulo]:
    """Todos los módulos de ese tipo que vienen con Atalaya."""
    if tipo not in FUNCION:
        raise ModuloInvalido(f"tipo de módulo desconocido: {tipo}")
    # El nombre sale de FUNCION (fuentes, reglas o salidas), no de la configuración.
    paquete = importlib.import_module(f"atalaya.{tipo}")  # nosemgrep: python.lang.security.audit.non-literal-import.non-literal-import
    modulos = {}
    for info in pkgutil.iter_modules(paquete.__path__):
        if info.ispkg or info.name.startswith("_"):
            continue
        # info.name es un fichero del propio paquete, instalado por root; se comprueba con _NOMBRE.
        if not _NOMBRE.fullmatch(info.name):
            raise ModuloInvalido(f"atalaya.{tipo}.{info.name}: nombre de módulo no válido")
        codigo = importlib.import_module(f"atalaya.{tipo}.{info.name}")  # nosemgrep: python.lang.security.audit.non-literal-import.non-literal-import
        modulos[info.name] = validar(codigo, tipo, info.name, "integrado")
    return modulos


def externo(tipo: str, nombre: str, carpeta: str = CARPETA_EXTERNOS, dueno: int = 0, hasta: str = "/") -> Modulo:
    """Carga /etc/atalaya/modulos/<tipo>/<nombre>.py, solo si pasa R11."""
    if tipo not in FUNCION:
        raise ModuloInvalido(f"tipo de módulo desconocido: {tipo}")
    if not _NOMBRE.fullmatch(nombre):
        raise ModuloInvalido(f"nombre de módulo no válido: {nombre!r} (minúsculas, números y _)")
    ruta = os.path.join(carpeta, tipo, nombre + ".py")
    try:
        leido = leer_de_root(ruta, MAXIMO_MODULO, dueno, hasta)
    except FileNotFoundError:
        raise ModuloInvalido(f"no existe el módulo {nombre!r}: ni viene con Atalaya ni está en {ruta}") from None
    except (OSError, FicheroInseguro) as error:
        raise ModuloInvalido(f"{error}") from None
    if leido.cortado:
        raise ModuloInvalido(f"{ruta}: pasa de {MAXIMO_MODULO} bytes")
    codigo = types.ModuleType(f"atalaya_externo.{tipo}.{nombre}")
    codigo.__file__ = ruta
    try:
        compilado = compile(leido.datos, ruta, "exec", dont_inherit=True)
        # Es el propósito del cargador: código de root, comprobado con R11 y leído una sola vez.
        exec(compilado, codigo.__dict__)  # noqa: S102  # nosemgrep: python.lang.security.audit.exec-detected.exec-detected
    except Exception as error:
        raise ModuloInvalido(f"{ruta}: falla al cargarlo: {type(error).__name__}: {error}") from None
    return validar(codigo, tipo, nombre, ruta)


def buscar(tipo: str, nombre: str, carpeta: str = CARPETA_EXTERNOS, dueno: int = 0, hasta: str = "/") -> Modulo:
    """El integrado con ese nombre o, si no hay, el externo. Un externo no puede tapar a uno integrado."""
    propios = integrados(tipo)
    if nombre in propios:
        ruta = os.path.join(carpeta, tipo, nombre + ".py")
        if os.path.lexists(ruta):
            raise ModuloInvalido(f"{ruta}: se llama igual que un módulo de Atalaya; cámbiale el nombre")
        return propios[nombre]
    return externo(tipo, nombre, carpeta, dueno, hasta)
