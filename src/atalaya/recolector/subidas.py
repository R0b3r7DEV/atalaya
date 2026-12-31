"""Programas en las carpetas de subidas de una web (ADR 0023, señal 5).

En esas carpetas van fotos y documentos. Un .php ahí es lo que deja quien aprovecha un fallo de la web para volver
cuando quiera. También cuentan los ficheros que cambian qué se ejecuta: .htaccess (Apache) y .user.ini (php-fpm).

La búsqueda (buscar) la hace un proceso aparte como nobody, igual que sin_vigilar.py: en esas carpetas escribe la web, y
quien la controle puede dejar ficheros hechos para engañar al que los lee. Nunca se sigue un enlace. De ahí solo salen
nombres, fechas y huellas; nunca el contenido.

El atacante elige los nombres. Uno raro no se salta: se dice «(nombre raro, inodo N)», para poder encontrarlo.
"""

import hashlib
import heapq
import json
import os
import re
import stat
import sys
import time
from collections import deque
from typing import Callable

from atalaya.nucleo.contratos import unidad_con_ip
from atalaya.nucleo.texto import limpiar
from atalaya.recolector import sin_vigilar

RAICES = ("/var/www", "/srv")
SIEMPRE = frozenset({"uploads", "upload"})
SI_NO_ES_CODIGO = frozenset({"files", "media"})  # Nextcloud, Drupal y Elementor tienen código en carpetas así
CODIGO = frozenset({"plugins", "themes", "wp-includes", "wp-admin", "core", "apps", "modules", "src", "tests"})
NO_BUSCAR = frozenset({"node_modules", "vendor", ".git"})
PROFUNDIDAD = 6        # hasta dónde se buscan las carpetas de subidas
HONDURA = 40           # hasta dónde se baja dentro de una
MAXIMO_CARPETAS = 20000
TIEMPO = 60
TIEMPO_HIJO = 90
MAXIMO_FICHEROS = 1000
MAXIMO_BYTES = 400 * 1024  # lo que pesan los ficheros en el lote (su tope es 1 MB)
MAXIMO_SALIDA = 512 * 1024
MAXIMO_NOMBRADAS = 50
MAXIMO_SIN_VER = 10
MAXIMO_RUTA = 200
MAXIMO_INDEX = 1024
MAXIMO_HTACCESS = 64 * 1024
ORDEN = [sys.executable, "-I", "-m", "atalaya.recolector.subidas"]
QUE = frozenset({"php", "htaccess", "ini"})
MOTIVOS = frozenset({"permiso", "enlace", "no-existe"})
FALLO = "subidas de la web: la búsqueda como nobody no ha funcionado"

PHP = re.compile(r"\.(?:php[0-9]*|phtml|pht|phar)$", re.IGNORECASE)
HUELLA = re.compile(r"(?:[0-9a-f]{16})?")
RUTA = re.compile(r"/[^\x00-\x1f\x7f]*|\(ruta rara, inodo [0-9]{1,20}\)")
# Lo que puede llevar un .htaccess sin que nada nuevo se ejecute. Lista cerrada: cualquier otra línea lo hace contar.
INOFENSIVA = re.compile(
    rb"(?:#.*"
    rb"|(?:deny|allow|order|satisfy|require)\s.*"
    rb"|options(?:\s+(?:-[a-z]+|none))+"
    rb"|</?(?:ifmodule|ifversion|files|filesmatch)\b[^<>]*>"
    rb"|php_flag\s+engine\s+off"
    rb"|sethandler\s+(?:none|default-handler|drupal_security_do_not_remove_[a-z0-9_]+)"
    rb")?", re.IGNORECASE,
)
CARPETA = sin_vigilar.CARPETA
FICHERO = sin_vigilar.FICHERO


# --- Qué cuenta ----------------------------------------------------------------------------------------------


def _solo_comentarios(datos: bytes) -> bool:
    """Un index.php que no hace nada: vacío, o «<?php» y comentarios. Ante la duda, no lo es."""
    resto = datos.strip()
    if not resto:
        return True
    if resto[:5].lower() != b"<?php" or (len(resto) > 5 and not resto[5:6].isspace()):
        return False
    resto = resto[5:].lstrip()
    while resto:
        if resto.startswith(b"?>"):
            return not resto[2:].strip()
        if resto.startswith(b"/*"):
            _, cierre, resto = resto[2:].partition(b"*/")
            if not cierre:
                return False
        elif resto.startswith(b"//") or (resto.startswith(b"#") and not resto.startswith(b"#[")):
            fin = re.search(rb"[\r\n]|\?>", resto)  # «?>» cierra un comentario de una línea
            resto = resto[fin.start():] if fin else b""
        else:
            return False
        resto = resto.lstrip()
    return True


def _solo_protege(datos: bytes) -> bool:
    """La línea va sin espacios a los lados: con «\\s*» en la expresión, una de 64 KB de espacios la haría eterna."""
    lineas = [linea.strip() for linea in datos.split(b"\n")]
    return all(not linea.endswith(b"\\") and INOFENSIVA.fullmatch(linea) for linea in lineas)


def _leer(carpeta: int, nombre: str, maximo: int) -> "bytes | None":
    """El fichero, o None si no es normal, no se puede leer o pasa de «maximo»."""
    try:
        fd = os.open(nombre, FICHERO, dir_fd=carpeta)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        datos = b""
        while len(datos) <= maximo:
            trozo = os.read(fd, maximo + 1 - len(datos))
            if not trozo:
                return datos
            datos += trozo
        return None
    except OSError:
        return None
    finally:
        os.close(fd)


def _cual(carpeta: int, nombre: str, datos: os.stat_result) -> "tuple[str, str] | None":
    """(qué es, huella) si el fichero cuenta; None si no."""
    if PHP.search(nombre):
        if nombre.lower() == "index.php":
            contenido = _leer(carpeta, nombre, MAXIMO_INDEX)
            if contenido is not None and _solo_comentarios(contenido):
                return None
        return "php", ""
    contenido = _leer(carpeta, nombre, MAXIMO_HTACCESS)
    que = "ini" if nombre.lower() == ".user.ini" else "htaccess"
    if que == "htaccess" and contenido is not None and _solo_protege(contenido):
        return None
    # Si no se puede leer, el tamaño y la fecha dicen si ha cambiado.
    crudo = contenido if contenido is not None else f"{datos.st_size}:{datos.st_mtime_ns}:{datos.st_ino}".encode()
    return que, hashlib.sha256(crudo).hexdigest()[:16]


def _interesa(nombre: str) -> bool:
    return PHP.search(nombre) is not None or nombre.lower() in (".htaccess", ".user.ini")


def _cambio(datos: os.stat_result) -> int:
    """Cuándo cambió. El ctime lo pone el núcleo: quien controla la web no lo puede falsear, como sí el mtime."""
    return max(int(datos.st_ctime), 0)


# --- Nombres -------------------------------------------------------------------------------------------------


def _se_puede_decir(ruta: str) -> bool:
    return len(ruta) <= MAXIMO_RUTA and limpiar(ruta, MAXIMO_RUTA) == ruta and not unidad_con_ip(ruta)


def _decir(partes: "tuple[str, ...]", inodo: int) -> str:
    """La ruta, o algo que la sustituya sin confundirla con otra: por el inodo se puede encontrar (find -inum)."""
    ruta = "/" + "/".join(partes)
    if _se_puede_decir(ruta):
        return ruta
    sin_nombre = "/" + "/".join((*partes[:-1], f"(nombre raro, inodo {inodo})"))
    return sin_nombre if _se_puede_decir(sin_nombre) else f"(ruta rara, inodo {inodo})"


# --- Buscar --------------------------------------------------------------------------------------------------


class _Busqueda:
    def __init__(self, raiz: str, reloj: "Callable[[], float]") -> None:
        self.raiz = raiz
        self.reloj = reloj
        self.fin = reloj() + TIEMPO
        self.abiertas = 0
        self.parcial = False
        self.cuantos = 0
        self.sin_ver: "list[dict]" = []
        self.mejores: "list[tuple[int, str, str, str]]" = []  # montículo: los de cambio más reciente
        self.vistas: "set[tuple[int, int]]" = set()

    def no_se_ve(self, partes: "tuple[str, ...]", motivo: str, inodo: int = 0) -> None:
        if motivo == "permiso":
            self.parcial = True
        nota = {"ruta": _decir(partes, inodo), "motivo": motivo}
        if len(self.sin_ver) < MAXIMO_SIN_VER and nota not in self.sin_ver:
            self.sin_ver.append(nota)

    def abrir(self, partes: "tuple[str, ...]", seguidas: int = 0) -> "int | None":
        """Abre una carpeta paso a paso, sin seguir enlaces salvo en las «seguidas» primeras (son de root)."""
        try:
            actual = os.open(os.path.join(self.raiz, *partes[:seguidas]), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError as error:
            self._apuntar(partes, error)
            return None
        for parte in partes[seguidas:]:
            try:
                siguiente = os.open(parte, CARPETA, dir_fd=actual)
            except OSError as error:
                self._apuntar(partes, error, self._es_enlace(actual, parte))
                return None
            finally:
                os.close(actual)
            actual = siguiente
        return actual

    @staticmethod
    def _es_enlace(carpeta: int, nombre: str) -> bool:
        try:
            return stat.S_ISLNK(os.stat(nombre, dir_fd=carpeta, follow_symlinks=False).st_mode)
        except OSError:
            return False

    def _apuntar(self, partes: "tuple[str, ...]", error: OSError, enlace: bool = False) -> None:
        if enlace:
            self.no_se_ve(partes, "enlace")
        elif isinstance(error, PermissionError):
            self.no_se_ve(partes, "permiso")
        elif isinstance(error, (FileNotFoundError, NotADirectoryError)):
            self.no_se_ve(partes, "no-existe")
        else:
            self.parcial = True

    def cabe(self, maximo: int) -> bool:
        if self.abiertas >= maximo or self.reloj() >= self.fin:
            self.parcial = True
            return False
        return True

    def encontrar(self, base: "tuple[str, ...]") -> "list[tuple[str, ...]]":
        """Las carpetas de subidas bajo una raíz. Gasta como mucho la mitad de las carpetas que se pueden abrir."""
        encontradas, cola = [], deque([base])
        while cola:
            partes = cola.popleft()
            if not self.cabe(MAXIMO_CARPETAS // 2):
                break
            fd = self.abrir(partes, len(base))
            if fd is None:
                continue
            self.abiertas += 1
            codigo = any(p.lower() in CODIGO for p in partes[len(base):])
            try:
                with os.scandir(fd) as lista:
                    entradas = sorted((e.name, e.is_symlink(), e.inode()) for e in lista
                                      if e.is_symlink() or e.is_dir(follow_symlinks=False))
            except OSError:
                self.parcial = True
                continue
            finally:
                os.close(fd)
            for nombre, enlace, inodo in entradas:
                bajo = nombre.lower()
                de_subidas = bajo in SIEMPRE or (bajo in SI_NO_ES_CODIGO and not codigo)
                if enlace:
                    if de_subidas:
                        self.no_se_ve((*partes, nombre), "enlace", inodo)
                elif de_subidas:
                    encontradas.append((*partes, nombre))
                elif bajo not in NO_BUSCAR and len(partes) - len(base) < PROFUNDIDAD - 1:
                    cola.append((*partes, nombre))
        return encontradas

    def recorrer(self, carpetas: "list[tuple[tuple[str, ...], int]]") -> None:
        """Cada carpeta entera, por turnos: una enorme no deja sin mirar a las demás."""
        turnos = deque((deque([partes]), seguidas, len(partes)) for partes, seguidas in carpetas)
        while turnos:
            cola, seguidas, base = turnos.popleft()
            if not self.cabe(MAXIMO_CARPETAS):
                return
            # A una sola carpeta con millones de fotos, solo su parte del tiempo que queda.
            ahora = self.reloj()
            hasta = ahora + max((self.fin - ahora) / (len(turnos) + 1), 1)
            partes = cola.popleft()
            for nombre in self.mirar(partes, seguidas, hasta):
                if len(partes) - base < HONDURA:
                    cola.append((*partes, nombre))
                else:
                    self.parcial = True
            if cola:
                turnos.append((cola, seguidas, base))

    def mirar(self, partes: "tuple[str, ...]", seguidas: int, hasta: float) -> "list[str]":
        """Apunta los ficheros de una carpeta que cuentan, y devuelve sus subcarpetas."""
        fd = self.abrir(partes, seguidas)
        if fd is None:
            return []
        self.abiertas += 1
        dentro: "list[str]" = []
        try:
            propia = os.fstat(fd)
            if (propia.st_dev, propia.st_ino) in self.vistas:
                return []
            self.vistas.add((propia.st_dev, propia.st_ino))
            with os.scandir(fd) as lista:
                for numero, entrada in enumerate(lista):
                    if numero % 1000 == 999 and self.reloj() >= hasta:
                        self.parcial = True
                        break
                    if entrada.is_dir(follow_symlinks=False):
                        dentro.append(entrada.name)
                    elif _interesa(entrada.name):
                        self.fichero(fd, partes, entrada)
        except OSError:
            self.parcial = True
        finally:
            os.close(fd)
        return sorted(dentro)

    def fichero(self, carpeta: int, partes: "tuple[str, ...]", entrada: os.DirEntry) -> None:
        try:
            datos = entrada.stat(follow_symlinks=False)
        except OSError:
            return  # lo han borrado mientras tanto
        if not (stat.S_ISREG(datos.st_mode) or stat.S_ISLNK(datos.st_mode)):
            return
        cual = _cual(carpeta, entrada.name, datos)
        if cual is None:
            return
        self.cuantos += 1
        nuevo = (_cambio(datos), _decir((*partes, entrada.name), datos.st_ino), *cual)
        if len(self.mejores) < MAXIMO_FICHEROS:
            heapq.heappush(self.mejores, nuevo)
        else:
            heapq.heappushpop(self.mejores, nuevo)

    def lista(self) -> "list[dict]":
        ficheros, bytes_ = [], 0
        for cambio, ruta, que, huella in sorted(self.mejores, reverse=True):
            bytes_ += len(ruta.encode("utf-8")) + 100
            if bytes_ > MAXIMO_BYTES:
                break
            ficheros.append({"ruta": ruta, "que": que, "huella": huella, "cambio": cambio})
        if len(ficheros) < self.cuantos:
            self.parcial = True
        return ficheros


def _partes(ruta: str) -> "tuple[str, ...]":
    return tuple(p for p in ruta.split("/") if p)


def buscar(raiz: str, extra: "tuple[str, ...]" = (), reloj: "Callable[[], float]" = time.monotonic) -> dict:
    """Los ficheros que cuentan en las carpetas de subidas, los más nuevos primero. Se lanza como nobody."""
    busqueda = _Busqueda(raiz, reloj)
    carpetas: "list[tuple[tuple[str, ...], int]]" = [(_partes(ruta), 0) for ruta in extra]
    for base in map(_partes, RAICES):
        if os.path.isdir(os.path.join(raiz, *base)):
            carpetas += [(partes, len(base)) for partes in busqueda.encontrar(base)]
    abiertas = []
    for partes, seguidas in carpetas:
        fd = busqueda.abrir(partes, seguidas)
        if fd is not None:
            abiertas.append((partes, seguidas, os.fstat(fd).st_ino))
            os.close(fd)
    busqueda.recorrer([(partes, seguidas) for partes, seguidas, _ in abiertas])
    ficheros = busqueda.lista()
    nombres = list(dict.fromkeys(_decir(partes, inodo) for partes, _, inodo in abiertas))
    return {
        "carpetas": nombres[:MAXIMO_NOMBRADAS], "cuantas_carpetas": len(nombres), "ficheros": ficheros,
        "cuantos": busqueda.cuantos, "parcial": busqueda.parcial, "sin_ver": busqueda.sin_ver,
    }


# --- El lado de root -----------------------------------------------------------------------------------------


def lanzar_hijo(extra: "tuple[str, ...]") -> "bytes | None":
    return sin_vigilar.lanzar_hijo([*ORDEN, *extra], TIEMPO_HIJO, MAXIMO_SALIDA)


def ruta_valida(ruta: object) -> bool:
    return isinstance(ruta, str) and RUTA.fullmatch(ruta) is not None and _se_puede_decir(ruta)


def _entero(valor: object, minimo: int, maximo: int) -> bool:
    return type(valor) is int and minimo <= valor <= maximo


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
    """La forma exacta de lo que devuelve buscar(). También la comprueba el analizador."""
    return (
        isinstance(crudo, dict)
        and set(crudo) == {"carpetas", "cuantas_carpetas", "ficheros", "cuantos", "parcial", "sin_ver"}
        and all(isinstance(crudo[c], list) for c in ("carpetas", "ficheros", "sin_ver"))
        and len(crudo["carpetas"]) <= MAXIMO_NOMBRADAS and all(map(ruta_valida, crudo["carpetas"]))
        and _entero(crudo["cuantas_carpetas"], len(crudo["carpetas"]), 1_000_000)
        and len(crudo["ficheros"]) <= MAXIMO_FICHEROS and all(map(_fichero_valido, crudo["ficheros"]))
        and _entero(crudo["cuantos"], len(crudo["ficheros"]), 1_000_000_000)
        and type(crudo["parcial"]) is bool
        and len(crudo["sin_ver"]) <= MAXIMO_SIN_VER and all(map(_sin_ver_valido, crudo["sin_ver"]))
    )


def hacer(extra: "tuple[str, ...]", lanzar=lanzar_hijo) -> "tuple[dict | None, list[str]]":
    """Lo que va al lote, y los problemas. None si la búsqueda ha fallado o no tiene la forma: no se sabe qué hay."""
    crudo = lanzar(extra)
    try:
        datos = json.loads(crudo) if crudo is not None else None
    except (ValueError, RecursionError):
        datos = None
    return (datos, []) if valido(datos) else (None, [FALLO])


if __name__ == "__main__":
    sys.stdout.buffer.write(json.dumps(buscar("/", tuple(sys.argv[1:])), ensure_ascii=False).encode("utf-8"))
