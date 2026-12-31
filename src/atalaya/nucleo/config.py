"""Configuración por capas, validada entera al arrancar (ADR 0004, R11, R12, R21).

Capas, cada una encima de la anterior: los valores por defecto del código, /etc/atalaya/atalaya.conf y
/etc/atalaya/conf.d/*.conf por orden alfabético. De cada valor se guarda de dónde sale (fichero y línea), para que
«atalaya config» lo pueda enseñar y cada error diga dónde está.
"""

import configparser
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from .ficheros import FicheroInseguro, leer_de_root

MAXIMO_FICHERO = 1024 * 1024

# R12: rutas que nunca se pueden vigilar, ni dándolas en la configuración. Secretos, carpetas de las personas y
# sistemas de ficheros virtuales. La lista está en el código: la configuración no la puede cambiar.
RUTAS_PROHIBIDAS = (
    "/home", "/root", "/proc", "/sys", "/dev", "/run/credentials", "/etc/atalaya/credenciales",
    "/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-", "/etc/ssh/ssh_host_",
)


class SeccionInvalida(ValueError):
    """El esquema no puede dar las opciones de una sección (por ejemplo, su módulo no se puede cargar)."""


class ErrorConfiguracion(Exception):
    """Uno o varios errores de configuración. Se juntan todos para arreglarlos de una vez."""

    def __init__(self, errores: Sequence[str]):
        self.errores = list(errores)
        super().__init__("\n".join(self.errores))


# --- Tipos de opción -------------------------------------------------------------------------------------------


class Tipo:
    descripcion = "valor"

    def convertir(self, texto: str) -> Any:  # pragma: no cover - lo implementa cada tipo
        raise NotImplementedError


@dataclass(frozen=True)
class Texto(Tipo):
    maximo: int = 200
    patron: str | None = None
    ejemplo: str = ""  # lo que enseña el error, si el patrón no se entiende a simple vista
    descripcion = "texto"

    def convertir(self, texto: str) -> str:
        if len(texto) > self.maximo:
            raise ValueError(f"pasa de {self.maximo} caracteres")
        if any(ord(c) < 32 or ord(c) == 127 for c in texto):
            raise ValueError("lleva caracteres de control")
        if self.patron and not re.fullmatch(self.patron, texto):
            pista = f"por ejemplo, {self.ejemplo}" if self.ejemplo else self.patron
            raise ValueError(f"no tiene el formato esperado ({pista})")
        return texto


@dataclass(frozen=True)
class Entero(Tipo):
    minimo: int
    maximo: int
    descripcion = "número entero"

    def convertir(self, texto: str) -> int:
        if not re.fullmatch(r"-?\d{1,12}", texto):
            raise ValueError("no es un número entero")
        valor = int(texto)
        if not self.minimo <= valor <= self.maximo:
            raise ValueError(f"tiene que estar entre {self.minimo} y {self.maximo}")
        return valor


_UNIDADES = {"s": 1, "m": 60, "h": 3600, "d": 86400}


@dataclass(frozen=True)
class Duracion(Tipo):
    """Segundos. Se escribe «90s», «10m», «2h» o «1d»."""

    minimo: int
    maximo: int
    descripcion = "duración (90s, 10m, 2h, 1d)"

    def convertir(self, texto: str) -> int:
        coincide = re.fullmatch(r"(\d{1,7})([smhd])", texto)
        if not coincide:
            raise ValueError("no es una duración; se escribe como 90s, 10m, 2h o 1d")
        segundos = int(coincide.group(1)) * _UNIDADES[coincide.group(2)]
        if not self.minimo <= segundos <= self.maximo:
            raise ValueError(f"tiene que estar entre {self.minimo} y {self.maximo} segundos")
        return segundos


@dataclass(frozen=True)
class Booleano(Tipo):
    descripcion = "sí o no"

    def convertir(self, texto: str) -> bool:
        valor = texto.lower()
        if valor in ("sí", "si", "yes", "true", "1"):
            return True
        if valor in ("no", "false", "0"):
            return False
        raise ValueError("tiene que ser «sí» o «no»")


@dataclass(frozen=True)
class Elegir(Tipo):
    opciones: tuple[str, ...]

    @property
    def descripcion(self) -> str:  # type: ignore[override]
        return "una de: " + ", ".join(self.opciones)

    def convertir(self, texto: str) -> str:
        if texto not in self.opciones:
            raise ValueError("tiene que ser una de: " + ", ".join(self.opciones))
        return texto


@dataclass(frozen=True)
class Ruta(Tipo):
    """Ruta absoluta, sin «..», fuera de las prohibidas (R12).

    Con «permitidas», además tiene que estar dentro de una de esas carpetas (capa 1 de R12, ADR 0005): una lista de
    permitidas no necesita conocer las variantes de ataque para frenarlas.
    """

    permitidas: tuple[str, ...] = ()
    descripcion = "ruta absoluta"

    def convertir(self, texto: str) -> str:
        if not texto.startswith("/"):
            raise ValueError("tiene que ser una ruta absoluta (empezar por /)")
        if any(c in texto for c in "\0\n\r") or len(texto) > 4096:
            raise ValueError("no es una ruta válida")
        partes = texto.split("/")
        if ".." in partes or "." in partes:
            raise ValueError("no puede llevar «.» ni «..»")
        # normpath deja «//» al principio (POSIX lo permite): sin juntarlas, «//etc/shadow» se saltaría la lista.
        normal = "/" + os.path.normpath(texto).lstrip("/")
        prohibida = prohibida_en(normal)
        if prohibida:
            raise ValueError(f"no se puede vigilar nada en {prohibida} (secretos o datos personales, R12)")
        if self.permitidas and not permitida_en(normal, self.permitidas):
            raise ValueError("solo se puede vigilar dentro de " + ", ".join(self.permitidas) + " (R12, ADR 0005)")
        return normal


@dataclass(frozen=True)
class CarpetaWeb(Tipo):
    """Carpeta donde una web guarda lo que le suben (ADR 0023).

    Es lo único de la configuración que puede estar en /home: hay webs en /home/ana/web. No la abre root, sino un
    proceso como nobody, que solo ve lo que ya puede ver cualquiera, y de ahí solo salen nombres (R12).
    """

    descripcion = "ruta absoluta de una carpeta"

    def convertir(self, texto: str) -> str:
        if not texto.startswith("/"):
            raise ValueError("tiene que ser una ruta absoluta (empezar por /)")
        if any(ord(c) < 32 or ord(c) == 127 for c in texto):
            raise ValueError("no es una ruta válida")
        if len(texto) > 200:
            raise ValueError("pasa de 200 caracteres")
        if "*" in texto:
            raise ValueError("no puede llevar *: pon cada carpeta por su ruta")
        partes = [p for p in texto.split("/") if p]
        if ".." in partes or "." in partes:
            raise ValueError("no puede llevar «.» ni «..»")
        if len(partes) < 2:
            raise ValueError("no puede ser el disco ni una carpeta principal entera")
        normal = "/" + "/".join(partes)
        prohibida = next((c for c in ("/etc", "/run", *RUTAS_PROHIBIDAS) if c != "/home"
                          and (normal == c or normal.startswith(c + "/"))), None)
        if prohibida:
            raise ValueError(f"no se puede vigilar nada en {prohibida} (R12)")
        if partes[0] == "home" and len(partes) < 3:
            raise ValueError("no puede ser una carpeta personal entera: pon la de la web (/home/ana/web)")
        if partes[0] == "home" and any(p.startswith(".") for p in partes):
            raise ValueError("no puede estar en una carpeta oculta de /home (R12)")
        return normal


def permitida_en(ruta: str, permitidas: "tuple[str, ...]") -> bool:
    """Capa 1 de R12: «ruta» (absoluta y normalizada) está dentro de una de las carpetas permitidas."""
    return any(ruta.startswith(carpeta.rstrip("/") + "/") for carpeta in permitidas)


def prohibida_en(ruta: str) -> "str | None":
    """R12: la ruta prohibida en la que cae «ruta» (ya absoluta y normalizada), o None.

    El recolector la vuelve a aplicar a la ruta real (con los enlaces resueltos) al abrir el fichero, para que un
    enlace simbólico en el camino no la salte.
    """
    for prohibida in RUTAS_PROHIBIDAS:
        if prohibida.endswith("_"):
            choca = ruta.startswith(prohibida)
        else:
            choca = ruta == prohibida or ruta.startswith(prohibida + "/")
        if choca:
            return prohibida
    return None


@dataclass(frozen=True)
class Lista(Tipo):
    """Varios valores separados por comas."""

    elemento: Tipo
    maximo: int = 50

    @property
    def descripcion(self) -> str:  # type: ignore[override]
        return f"lista de {self.elemento.descripcion}, separados por comas"

    def convertir(self, texto: str) -> tuple:
        valores = [v.strip() for v in texto.split(",") if v.strip()]
        if len(valores) > self.maximo:
            raise ValueError(f"pasa de {self.maximo} valores")
        convertidos = []
        for valor in valores:
            try:
                convertidos.append(self.elemento.convertir(valor))
            except ValueError as error:
                raise ValueError(f"«{valor}» {error}") from None
        return tuple(convertidos)


OBLIGATORIA = object()


@dataclass(frozen=True)
class Opcion:
    tipo: Tipo
    por_defecto: Any = OBLIGATORIA  # texto, como se escribiría en el fichero; OBLIGATORIA si no tiene
    ayuda: str = ""


# --- Lectura y validación ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Valor:
    valor: Any
    origen: str  # «por defecto» o «fichero:línea»


@dataclass(frozen=True)
class Esquema:
    """Qué secciones y claves existen.

    fijas: secciones que existen siempre, aunque no se escriban. variables: dado el nombre de una sección y sus
    valores en texto, devuelve sus opciones, o None si esa sección no existe.
    """

    fijas: Mapping[str, Mapping[str, Opcion]]
    variables: Callable[[str, Mapping[str, str]], "Mapping[str, Opcion] | None"]


def ficheros_de(carpeta: str) -> list[str]:
    """atalaya.conf y después conf.d/*.conf por orden alfabético. Los que empiezan por «.» no cuentan.

    Que no existan no es un error; que no se puedan ver, sí: si no, se usarían los valores por defecto sin decirlo (R21).
    """
    principal, extra = os.path.join(carpeta, "atalaya.conf"), os.path.join(carpeta, "conf.d")
    rutas: "list[str]" = []
    try:
        os.lstat(principal)
        rutas.append(principal)
    except FileNotFoundError:
        pass
    except OSError as error:
        raise _sin_ver(carpeta, error) from None
    try:
        nombres = sorted(os.listdir(extra))
    except FileNotFoundError:
        nombres = []
    except OSError as error:
        raise _sin_ver(extra, error) from None
    return rutas + [os.path.join(extra, n) for n in nombres if n.endswith(".conf") and not n.startswith(".")]


def _sin_ver(carpeta: str, error: OSError) -> ErrorConfiguracion:
    pista = " Solo la leen root y los usuarios de Atalaya: usa sudo." if isinstance(error, PermissionError) else ""
    return ErrorConfiguracion([f"{carpeta}: no se puede leer ({error.strerror}).{pista}"])


def _lineas_de(texto: str) -> dict[tuple[str, str], int]:
    """Línea en la que está cada (sección, clave), y cada sección con la clave "". configparser no lo guarda."""
    lineas: dict[tuple[str, str], int] = {}
    seccion = ""
    for numero, linea in enumerate(texto.splitlines(), start=1):
        if coincide := re.match(r"\s*\[([^\]]+)\]", linea):
            seccion = coincide.group(1).strip()
            lineas.setdefault((seccion, ""), numero)
        elif coincide := re.match(r"([^\s#;=:][^=:]*?)\s*[=:]", linea):
            lineas.setdefault((seccion, coincide.group(1).strip().lower()), numero)
    return lineas


@dataclass
class Capas:
    """Lo leído de los ficheros, aún en texto: valores[sección][clave] = (texto, origen)."""

    valores: dict = field(default_factory=dict)
    secciones: dict = field(default_factory=dict)  # sección -> dónde aparece por primera vez
    errores: list = field(default_factory=list)


def leer_capas(rutas: Sequence[str], dueno: int = 0, hasta: str = "/") -> Capas:
    """Lee los ficheros en orden y junta sus valores en texto, con su origen."""
    capas = Capas()
    crudo, errores = capas.valores, capas.errores
    for ruta in rutas:
        try:
            leido = leer_de_root(ruta, MAXIMO_FICHERO, dueno, hasta)  # R11
        except (OSError, FicheroInseguro) as error:
            errores.append(str(error))
            continue
        if leido.cortado:
            errores.append(f"{ruta}: pasa de {MAXIMO_FICHERO} bytes")
            continue
        try:
            texto = leido.datos.decode("utf-8")
        except UnicodeDecodeError:
            errores.append(f"{ruta}: no está en UTF-8")
            continue
        lector = configparser.ConfigParser(
            interpolation=None, strict=True, empty_lines_in_values=False, default_section="\0sin-defecto"
        )
        try:
            lector.read_string(texto, source=ruta)
        except configparser.Error as error:
            errores.append(" ".join(str(error).split()))
            continue
        lineas = _lineas_de(texto)
        for seccion in lector.sections():
            crudo.setdefault(seccion, {})  # una sección vacía también cuenta: si no existe, es un error (R21)
            capas.secciones.setdefault(seccion, f"{ruta}:{lineas.get((seccion, ''), '?')}")
            for clave, valor in lector.items(seccion, raw=True):
                origen = f"{ruta}:{lineas.get((seccion, clave), '?')}"
                crudo[seccion][clave] = (valor, origen)
    return capas


class Config:
    def __init__(self, secciones: Mapping[str, Mapping[str, Valor]]):
        self.secciones = {nombre: dict(valores) for nombre, valores in secciones.items()}

    def __getitem__(self, seccion: str) -> dict[str, Any]:
        return {clave: v.valor for clave, v in self.secciones[seccion].items()}

    def con_prefijo(self, prefijo: str) -> dict[str, dict[str, Any]]:
        """Las secciones «prefijo.nombre», por nombre: con_prefijo("regla") da {"ssh_entrada": {...}}."""
        return {
            nombre.split(".", 1)[1]: self[nombre]
            for nombre in sorted(self.secciones)
            if nombre.startswith(prefijo + ".")
        }


def validar(capas: Capas, esquema: Esquema) -> Config:
    """R21: convierte y comprueba todo. Si algo falla, ErrorConfiguracion con todos los errores (también los de
    lectura que traiga «capas»)."""
    crudo = capas.valores
    errores: list[str] = list(capas.errores)
    secciones: dict[str, dict[str, Valor]] = {}
    nombres = list(esquema.fijas) + sorted(s for s in crudo if s not in esquema.fijas)
    for seccion in nombres:
        valores = crudo.get(seccion, {})
        primero = capas.secciones.get(seccion, "?")
        if seccion in esquema.fijas:
            opciones = esquema.fijas[seccion]
        else:
            try:
                opciones = esquema.variables(seccion, {clave: texto for clave, (texto, _) in valores.items()})
            except SeccionInvalida as error:
                errores.append(f"{primero}: [{seccion}] {error}")
                continue
        if opciones is None:
            errores.append(f"{primero}: sección desconocida [{seccion}]")
            continue
        resultado: dict[str, Valor] = {}
        for clave, (texto, origen) in valores.items():
            if clave not in opciones:
                errores.append(f"{origen}: [{seccion}] no tiene la opción «{clave}»")
                continue
            try:
                resultado[clave] = Valor(opciones[clave].tipo.convertir(texto), origen)
            except ValueError as error:
                errores.append(f"{origen}: [{seccion}] {clave} = {texto!r}: {error}")
        for clave, opcion in opciones.items():
            if clave in resultado or clave in valores:
                continue
            if opcion.por_defecto is OBLIGATORIA:
                errores.append(f"[{seccion}] falta la opción obligatoria «{clave}»")
                continue
            try:
                resultado[clave] = Valor(opcion.tipo.convertir(opcion.por_defecto), "por defecto")
            except ValueError as error:  # un fallo del módulo, no de quien configura
                errores.append(f"[{seccion}] {clave}: el valor por defecto no vale: {error}")
        secciones[seccion] = resultado
    if errores:
        raise ErrorConfiguracion(errores)
    return Config(secciones)
