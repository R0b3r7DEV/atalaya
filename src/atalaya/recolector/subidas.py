"""Programas en las carpetas de subidas de una web (ADR 0023, señal 5).

En esas carpetas van fotos y documentos. Un .php ahí es lo que deja quien aprovecha un fallo de la web para volver
cuando quiera. También cuentan los ficheros que cambian qué se ejecuta: .htaccess (Apache) y .user.ini (php-fpm).

La búsqueda (buscar) la hace un proceso aparte como nobody, igual que sin_vigilar.py: en esas carpetas escribe la web, y
quien la controle puede dejar ficheros hechos para engañar al que los lee. Nunca se sigue un enlace: uno que no lleve a
un fichero normal se dice, porque por él la web llega a programas que están en otro sitio. De ahí solo salen nombres,
fechas y huellas; nunca el contenido.

Lo que no se ha podido mirar también se dice (sin_ver), con su motivo: si no, bastaría con esconderse ahí.

En los volúmenes de Docker (ADR 0024) nobody no puede entrar por su ruta: root le da la carpeta ya abierta, y la búsqueda
parte de ahí. Nunca usa «..»: con él se llega a otro volumen si se sabe cómo se llama.

El atacante elige los nombres. Uno raro no se salta: se dice «(nombre raro, inodo N)», para poder encontrarlo.
"""

import fnmatch
import hashlib
import heapq
import json
import os
import re
import resource
import stat
import sys
import time
from collections import Counter, deque
from typing import Callable

from atalaya.nucleo.subidas import (
    MAXIMO_CERRADAS, MAXIMO_CONTENEDORES, MAXIMO_ENLACES, MAXIMO_FICHEROS, MAXIMO_NOMBRADAS, MAXIMO_POR_MOTIVO,
    VOLUMEN, se_puede_decir, valido,
)
from atalaya.recolector import sin_vigilar, volumenes as de_volumenes

RAICES = ("/var/www", "/srv")
# Nextcloud, Drupal, Moodle, MediaWiki y otras tienen código en carpetas que se llaman igual: no cuentan si están dentro
# de una de las de la derecha. «uploads» cuenta siempre, y «upload» también en un plugin: muchos fallos suben ahí.
_LIBRERIAS = frozenset({"core", "src", "tests", "lib", "libraries", "includes", "inc"})
SUBIDAS = {
    "uploads": frozenset(),
    "upload": _LIBRERIAS,
    "files": _LIBRERIAS | {"plugins", "themes", "wp-includes", "wp-admin", "apps", "modules", "code"},
}
SUBIDAS["media"] = SUBIDAS["files"]
# Las que las tienen en la raíz: (lo que hay en la raíz, en qué subcarpeta está el código; "" es en todas).
APLICACIONES = (
    (frozenset({"version.php", "lib", "mod", "repository"}), ""),  # Moodle
    (frozenset({"viewtopic.php", "ucp.php", "phpbb"}), "phpbb"),   # phpBB
)
# Lo que nobody no puede mirar en un volumen solo se dice si está donde va una web, o si son subidas: los de las bases de
# datos están siempre cerrados.
DE_UNA_WEB = re.compile(r"/(?:var/www|srv|usr/share/nginx|app)(?:/.*)?", re.DOTALL)
# Dentro de un contenedor, las aplicaciones se ponen también en sitios que fuera son del sistema: «/usr/src/app» no es el
# código de una aplicación por llamarse «src», ni «/media/copia» unas subidas.
_DEL_SISTEMA = (("usr", "src"), ("usr", "lib"), ("usr", "local", "lib"), ("var", "lib"), ("src",), ("media",))
_SENAS = frozenset().union(*(senas for senas, _ in APLICACIONES))
NO_BUSCAR = frozenset({"node_modules", "vendor", ".git"})
PROFUNDIDAD = 6        # hasta dónde se buscan las carpetas de subidas
HONDURA = 40           # hasta dónde se baja dentro de una
MAXIMO_BUSCAR = 50000      # carpetas que se abren en cada raíz para encontrar las de subidas
MAXIMO_CARPETAS = 150000   # y las que se abren dentro de ellas
MAXIMO_PENDIENTES = 100000  # los nombres que esperan su turno: es lo que gasta memoria
MEMORIA = 180 * 1024 * 1024  # si pasa de aquí falla este proceso, y no la unidad entera con la foto (MemoryMax=256M)
TIEMPO = 60
TIEMPO_BUSCAR = 15         # en cada raíz
TIEMPO_HIJO = 90
MAXIMO_BYTES = 400 * 1024  # lo que pesan los ficheros en el lote (su tope es 1 MB)
MAXIMO_BYTES_CARPETAS = 100 * 1024
MAXIMO_SALIDA = 800 * 1024
MAXIMO_INDEX = 4096
MAXIMO_HTACCESS = 64 * 1024
ORDEN = [sys.executable, "-I", "-m", "atalaya.recolector.subidas"]
FALLO = "subidas de la web: la búsqueda como nobody no ha funcionado"

PHP = re.compile(r"\.(?:php[0-9]*|phtml|pht|phar)$", re.IGNORECASE)
# Lo que puede llevar un .htaccess sin que nada nuevo se ejecute. Lista cerrada: cualquier otra línea lo hace contar.
INOFENSIVA = re.compile(
    rb"(?:#.*"
    rb"|(?:deny|allow|order|satisfy|require)\s.*"
    rb"|options(?:\s+(?:-[a-z]+|none))+"
    rb"|</?(?:ifmodule|ifversion|files|filesmatch)\b[^<>]*>"
    rb"|php_flag\s+engine\s+(?:off|0)"
    rb"|remove(?:handler|type)(?:\s+\.?[a-z0-9]+)+"
    rb"|header\s+set\s+x-robots-tag\s+\"[a-z, ]*\""
    rb"|sethandler\s+(?:none|default-handler|drupal_security_do_not_remove_[a-z0-9_]+)"
    rb")?", re.IGNORECASE,
)
# Los bytes de control, menos tabulador y salto de línea. Con uno detrás (\v, \f), «<?php» no abre nada y PHP lo imprime:
# lo que venga después puede no ser lo que parece. Un fichero que lleve alguno siempre cuenta.
DE_CONTROL = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Lo que puede hacer un index.php puesto solo para que no se liste la carpeta: decir que no existe o que no se guarde,
# volver a la carpeta de arriba, o acabar. Formas exactas y textos fijos: nada que salga de quien lo visita, ni otra
# función.
_CABECERA = r"(?:(?:Status:|HTTP/[0-9.]+|Expires:|Cache-Control:|Pragma:) [A-Za-z0-9 ,:=/-]*|Location: [./]+)"
_PROTOCOLO = r"\$_SERVER\s*\[\s*'SERVER_PROTOCOL'\s*\]\s*\.\s*' 40[0-9] [A-Za-z ]+'"
_FECHA = r"""(['"])Last-Modified: \1\s*\.\s*gmdate\s*\(\s*(['"])D, d M Y H:i:s\2\s*\)\s*\.\s*(['"]) GMT\3"""
_ACABAR = r"(?:exit|die)\s*(?:\(\s*\))?"
SIN_EFECTO = re.compile((
    r"(?:header\s*\(\s*(?:" + _PROTOCOLO + "|" + _FECHA + f"|'{_CABECERA}'" + f'|"{_CABECERA}"' + ")"
    r"\s*(?:,\s*(?:true|false)\s*)?\)"
    r"|http_response_code\s*\(\s*40[0-9]\s*\)"
    r"|defined\s*\(\s*'[A-Z_]+'\s*\)\s*(?:\|\||or)\s*" + _ACABAR +
    "|" + _ACABAR + r")\s*;"
).encode())
HASTA_VOLUMEN = 6  # /var/lib/docker/volumes/<nombre>/_data
CARPETA = sin_vigilar.CARPETA
FICHERO = sin_vigilar.FICHERO


# --- Qué cuenta ----------------------------------------------------------------------------------------------


def _es_de_subidas(nombre: str, encima: "set[str]") -> bool:
    """Si una carpeta es de subidas, por su nombre y los de encima, en minúsculas."""
    return nombre in SUBIDAS and not encima & SUBIDAS[nombre]


def _dentro_del_contenedor(destino: str) -> "list[str]":
    partes = [p.lower() for p in destino.split("/") if p]
    for sistema in _DEL_SISTEMA:
        # «/media» a secas sí son unas subidas.
        if tuple(partes[:len(sistema)]) == sistema and (len(partes) > len(sistema) or sistema != ("media",)):
            return partes[len(sistema):]
    return partes


def es_de_subidas(destino: str) -> bool:
    """Si un volumen montado ahí está en unas subidas: dentro de él no habrá ninguna carpeta con ese nombre."""
    partes = _dentro_del_contenedor(destino)
    return any(_es_de_subidas(parte, set(partes[:i])) for i, parte in enumerate(partes))


def _no_hace_nada(datos: bytes) -> bool:
    """Un index.php que no hace nada: vacío, o «<?php», comentarios y SIN_EFECTO. Ante la duda, no lo es."""
    if DE_CONTROL.search(datos) or datos.count(b"<?") > 1:
        return False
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
            nada = SIN_EFECTO.match(resto)
            if nada is None:
                return False
            resto = resto[nada.end():]
        resto = resto.lstrip()
    return True


def _solo_protege(datos: bytes) -> bool:
    """La línea va sin espacios a los lados: con «\\s*» en la expresión, una de 64 KB de espacios la haría eterna."""
    lineas = [linea.strip() for linea in datos.split(b"\n")]
    if DE_CONTROL.search(datos):
        return False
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
            if contenido is not None and _no_hace_nada(contenido):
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


IMITA = re.compile(r"\((?:nombre raro|ruta rara), inodo")  # un nombre así llevaría a mirar otro fichero


def _decir(partes: "tuple[str, ...]", inodo: int) -> str:
    """La ruta, o algo que la sustituya sin confundirla con otra: por el inodo se puede encontrar (find -inum)."""
    ruta = "/" + "/".join(partes)
    if se_puede_decir(ruta) and not IMITA.search(ruta):
        return ruta
    encima = "/" + "/".join(partes[:-1])
    sin_nombre = f"{encima.rstrip('/')}/(nombre raro, inodo {inodo})"
    if se_puede_decir(sin_nombre) and not IMITA.search(encima):
        return sin_nombre
    volumen = "/" + "/".join(partes[:HASTA_VOLUMEN])
    if VOLUMEN.fullmatch(volumen):  # al menos, en cuál está: así se sabe de qué contenedor es
        return f"{volumen}/(nombre raro, inodo {inodo})"
    return f"(ruta rara, inodo {inodo})"


# --- Buscar --------------------------------------------------------------------------------------------------


class _Busqueda:
    def __init__(self, raiz: str, reloj: "Callable[[], float]", ignorar: "tuple[str, ...]" = (),
                 volumenes: "tuple[dict, ...]" = ()) -> None:
        self.raiz = raiz
        self.volumenes = {_partes(volumen["ruta"]): volumen for volumen in volumenes}
        self.ignorar = ignorar
        self.reloj = reloj
        self.fin = reloj() + TIEMPO
        self.dentro = False  # ya se está mirando dentro de las carpetas de subidas
        self.parcial = False
        self.cuantos = 0
        self.cuantos_enlaces = 0
        self.sin_ver: "list[dict]" = []
        self.por_motivo: "Counter[tuple[str, object]]" = Counter()
        self.mejores: "list[tuple[int, str, str, str]]" = []  # montículo: los de cambio más reciente
        self.enlaces: "list[tuple[int, str, str, str]]" = []  # aparte: mil enlaces no pueden tapar un .php
        self.vistas: "set[tuple[int, int]]" = set()

    # --- Lo que no se puede mirar

    def no_se_ve(self, partes: "tuple[str, ...]", motivo: str, inodo: int = 0) -> None:
        """Cada motivo tiene su sitio, dentro y fuera de las subidas: mil enlaces no tapan una carpeta cerrada."""
        nota = {"ruta": _decir(partes, inodo), "motivo": motivo}
        cual = motivo, self.dentro
        if motivo == "cerrada":  # por volumen: los de diez bases de datos no tapan el de la web
            cual = motivo, partes[:HASTA_VOLUMEN]
            if sum(n for (otro, _), n in self.por_motivo.items() if otro == motivo) >= MAXIMO_CERRADAS:
                return
        if self.por_motivo[cual] < MAXIMO_POR_MOTIVO and nota not in self.sin_ver:
            self.por_motivo[cual] += 1
            self.sin_ver.append(nota)

    def a_medias(self, partes: "tuple[str, ...]", inodo: int = 0) -> None:
        self.parcial = True
        self.no_se_ve(partes, "tope", inodo)

    def _apuntar(self, partes: "tuple[str, ...]", error: OSError, encima: "int | None" = None) -> None:
        """Por qué no se ha podido abrir una carpeta; «encima» es la que la contiene, si se ha podido abrir."""
        inodo, enlace = 0, False
        if encima is not None:
            try:
                datos = os.stat(partes[-1], dir_fd=encima, follow_symlinks=False)
                inodo, enlace = datos.st_ino, stat.S_ISLNK(datos.st_mode)
            except OSError:
                pass
        if enlace:
            self.no_se_ve(partes, "enlace", inodo)
        elif isinstance(error, PermissionError):
            volumen = self.volumenes.get(partes[:HASTA_VOLUMEN])
            de_la_web = self.dentro or volumen is None or volumen["web"]
            self.no_se_ve(partes, "permiso" if de_la_web else "cerrada", inodo)
        elif isinstance(error, (FileNotFoundError, NotADirectoryError)):
            self.no_se_ve(partes, "no-existe", inodo)
        else:
            self.a_medias(partes, inodo)

    def abrir(self, partes: "tuple[str, ...]", seguidas: int = 0) -> "int | None":
        """Abre una carpeta paso a paso, sin seguir enlaces salvo en las «seguidas» primeras (son de root)."""
        volumen = self.volumenes.get(partes[:HASTA_VOLUMEN])
        try:
            if volumen is not None:
                seguidas = HASTA_VOLUMEN
                actual = os.open(".", CARPETA, dir_fd=volumen["fd"])  # otra vez: con el permiso de nobody, no el de root
            else:
                actual = os.open(os.path.join(self.raiz, *partes[:seguidas]), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError as error:
            self._apuntar(partes[:seguidas], error)
            return None
        if volumen is None and VOLUMEN.match("/" + "/".join(partes)):
            # De la configuración, en un volumen que ahora no usa nadie. No es que alguien haya cerrado la carpeta.
            os.close(actual)
            self.no_se_ve(partes, "no-existe")
            return None
        for hasta, parte in enumerate(partes[seguidas:], seguidas + 1):
            try:
                siguiente = os.open(parte, CARPETA, dir_fd=actual)
            except OSError as error:
                existe = not isinstance(error, FileNotFoundError)
                self._apuntar(partes[:hasta] if existe else partes, error, actual if existe else None)
                return None
            finally:
                os.close(actual)
            actual = siguiente
        return actual

    # --- Encontrar las carpetas de subidas

    def encontrar(self, *bases: "tuple[str, ...]") -> "list[tuple[str, ...]]":
        """Las carpetas de subidas bajo una raíz, o en los volúmenes de Docker, que van todos juntos. Por turnos entre las
        webs (las carpetas de la raíz, o los volúmenes): una con miles de carpetas, puestas para eso o no, no deja sin
        encontrar las de las demás."""
        encontradas: "list[tuple[str, ...]]" = []
        hasta, abiertas, pendientes = min(self.fin, self.reloj() + TIEMPO_BUSCAR), 0, len(bases)
        turnos = deque((base, deque([(base, False)]), base) for base in bases)
        while turnos:
            web, cola, base = turnos.popleft()
            if abiertas >= MAXIMO_BUSCAR or self.reloj() >= hasta:
                for a_medias in (web, *(otra for otra, _, _ in turnos)):
                    self.a_medias(a_medias)
                break
            (partes, es_codigo), abiertas, pendientes = cola.popleft(), abiertas + 1, pendientes - 1
            for nombre, es_codigo_dentro in self.carpetas_de(partes, base, es_codigo, encontradas, hasta):
                # Una sola web puede ocupar la mitad de lo que se guarda en memoria; el resto es para las demás.
                if pendientes >= MAXIMO_PENDIENTES or len(cola) >= MAXIMO_PENDIENTES // 2:
                    self.a_medias(web)
                    break
                pendientes += 1
                if partes == base and base not in self.volumenes:
                    turnos.append(((*base, nombre), deque([((*base, nombre), es_codigo_dentro)]), base))
                else:
                    cola.append(((*partes, nombre), es_codigo_dentro))
            if cola:
                turnos.append((web, cola, base))
        return encontradas

    def carpetas_de(self, partes: "tuple[str, ...]", base: "tuple[str, ...]", es_codigo: bool,
                    encontradas: "list[tuple[str, ...]]", hasta: float) -> "list[tuple[str, bool]]":
        """Las subcarpetas en las que seguir buscando, y si son el código de una aplicación conocida. Las de subidas van
        a «encontradas»."""
        fd = self.abrir(partes, len(base))
        if fd is None:
            return []
        senas, entradas = set(), []
        try:
            with os.scandir(fd) as lista:
                for numero, e in enumerate(lista):
                    if len(entradas) >= MAXIMO_PENDIENTES or (numero % 1000 == 999 and self.reloj() >= hasta):
                        self.a_medias(partes)
                        break
                    if e.name in _SENAS:
                        senas.add(e.name)
                    if e.is_symlink() or e.is_dir(follow_symlinks=False):
                        entradas.append((e.name, e.is_symlink(), e.inode()))
        except OSError:
            self.a_medias(partes)
            return []
        finally:
            os.close(fd)
        # /srv/apps/tienda es una web, no el código de una.
        encima = {p.lower() for p in partes[len(base) + (base == ("srv",)):]}
        if base in self.volumenes:
            encima.update(self.volumenes[base]["encima"])
        codigo_en = [donde for necesita, donde in APLICACIONES if necesita <= senas]
        seguir = []
        for nombre, enlace, inodo in sorted(entradas):
            bajo, hija = nombre.lower(), (*partes, nombre)
            suyo = es_codigo or any(donde in ("", nombre) for donde in codigo_en)
            if _es_de_subidas(bajo, encima):
                if suyo and bajo != "uploads":
                    self.no_se_ve(hija, "codigo", inodo)
                elif enlace:
                    self.no_se_ve(hija, "enlace", inodo)
                    continue
                else:
                    encontradas.append(hija)
                    continue
            if not enlace and bajo not in NO_BUSCAR and len(partes) - len(base) < PROFUNDIDAD - 1:
                seguir.append((nombre, suyo))
        return seguir

    # --- Mirar dentro

    def recorrer(self, carpetas: "list[tuple[tuple[str, ...], int]]") -> None:
        """Cada carpeta entera, por turnos: una enorme no deja sin mirar a las demás."""
        abiertas, pendientes = 0, len(carpetas)
        turnos = deque((deque([partes]), seguidas, partes) for partes, seguidas in carpetas)
        while turnos:
            cola, seguidas, base = turnos.popleft()
            ahora = self.reloj()
            if abiertas >= MAXIMO_CARPETAS or ahora >= self.fin:
                for a_medias in (base, *(otra for _, _, otra in turnos)):
                    self.a_medias(a_medias)
                return
            # A una sola carpeta con millones de fotos, solo su parte del tiempo que queda.
            hasta = ahora + max((self.fin - ahora) / (len(turnos) + 1), 1)
            partes, abiertas, pendientes = cola.popleft(), abiertas + 1, pendientes - 1
            caben = max(min(MAXIMO_PENDIENTES - pendientes, MAXIMO_PENDIENTES // 2 - len(cola)), 0)
            if len(partes) - len(base) >= HONDURA:
                caben = 0
            dentro, entera = self.mirar(partes, seguidas, hasta, caben)
            if not entera:
                self.a_medias(base)
            pendientes += len(dentro)
            cola.extend((*partes, nombre) for nombre in dentro)
            if cola:
                turnos.append((cola, seguidas, base))

    def mirar(self, partes: "tuple[str, ...]", seguidas: int, hasta: float, caben: int) -> "tuple[list[str], bool]":
        """Apunta lo que cuenta en una carpeta. Devuelve sus subcarpetas, como mucho «caben», y si se ha visto entera."""
        fd = self.abrir(partes, seguidas)
        if fd is None:
            return [], True
        dentro: "list[str]" = []
        entera = True
        try:
            propia = os.fstat(fd)
            if (propia.st_dev, propia.st_ino) in self.vistas:
                return [], True
            self.vistas.add((propia.st_dev, propia.st_ino))
            with os.scandir(fd) as lista:
                for numero, entrada in enumerate(lista):
                    if numero % 1000 == 999 and self.reloj() >= hasta:
                        entera = False
                        break
                    if entrada.is_dir(follow_symlinks=False):
                        if len(dentro) < caben:
                            dentro.append(entrada.name)
                        else:
                            entera = False
                    elif _interesa(entrada.name) or entrada.is_symlink():
                        self.fichero(fd, partes, entrada, propia)
        except OSError:
            entera = False
        finally:
            os.close(fd)
        return sorted(dentro), entera

    def fichero(self, carpeta: int, partes: "tuple[str, ...]", entrada: os.DirEntry,
                de_la_carpeta: os.stat_result) -> None:
        interesa = _interesa(entrada.name)
        ruta = "/" + "/".join((*partes, entrada.name))
        if any(fnmatch.fnmatchcase(ruta, patron) for patron in self.ignorar):
            return  # antes de contar: si no, lo ignorado podría dejar fuera a lo demás
        try:
            datos = entrada.stat(follow_symlinks=False)
        except FileNotFoundError:
            return  # lo han borrado mientras tanto
        except OSError:
            # La carpeta solo deja ver los nombres (0744), pero la web sí entra. Cuenta, con la fecha de la carpeta.
            datos = de_la_carpeta
        if interesa and (datos is de_la_carpeta or stat.S_ISREG(datos.st_mode) or stat.S_ISLNK(datos.st_mode)):
            cual = _cual(carpeta, entrada.name, datos)
            lista, maximo = self.mejores, MAXIMO_FICHEROS
        elif not interesa and self.lleva_a_otro_sitio(carpeta, entrada.name):
            cual = ("enlace", self.destino(carpeta, entrada.name))
            lista, maximo = self.enlaces, MAXIMO_ENLACES
        else:
            return
        if cual is None:
            return
        self.cuantos += interesa
        self.cuantos_enlaces += not interesa
        nuevo = (_cambio(datos), _decir((*partes, entrada.name), entrada.inode()), *cual)
        if len(lista) < maximo:
            heapq.heappush(lista, nuevo)
        else:
            heapq.heappushpop(lista, nuevo)

    @staticmethod
    def lleva_a_otro_sitio(carpeta: int, nombre: str) -> bool:
        """Un enlace que no lleva a un fichero normal, o no se sabe: el /tmp de la web puede no ser el de Atalaya."""
        try:
            return not stat.S_ISREG(os.stat(nombre, dir_fd=carpeta).st_mode)
        except OSError:
            return True

    @staticmethod
    def destino(carpeta: int, nombre: str) -> str:
        try:
            return hashlib.sha256(os.fsencode(os.readlink(nombre, dir_fd=carpeta))).hexdigest()[:16]
        except OSError:
            return ""

    def lista(self) -> "list[dict]":
        ficheros, bytes_ = [], 0
        for cambio, ruta, que, huella in [*sorted(self.mejores, reverse=True), *sorted(self.enlaces, reverse=True)]:
            bytes_ += len(ruta.encode("utf-8")) + 100
            if bytes_ > MAXIMO_BYTES:
                break
            ficheros.append({"ruta": ruta, "que": que, "huella": huella, "cambio": cambio})
        if sum(f["que"] != "enlace" for f in ficheros) < self.cuantos:
            self.parcial = True
        return ficheros


def _partes(ruta: str) -> "tuple[str, ...]":
    return tuple(p for p in ruta.split("/") if p)


def buscar(raiz: str, extra: "tuple[str, ...]" = (), reloj: "Callable[[], float]" = time.monotonic,
           ignorar: "tuple[str, ...]" = (), volumenes: "tuple[dict, ...]" = ()) -> dict:
    """Los ficheros que cuentan en las carpetas de subidas, los más nuevos primero. Se lanza como nobody."""
    busqueda = _Busqueda(raiz, reloj, ignorar, volumenes)
    carpetas: "list[tuple[tuple[str, ...], int]]" = [(_partes(ruta), 0) for ruta in extra]
    for base in map(_partes, RAICES):
        if os.path.isdir(os.path.join(raiz, *base)):
            carpetas += [(partes, len(base)) for partes in busqueda.encontrar(base)]
    carpetas += [(partes, 0) for partes, volumen in busqueda.volumenes.items() if volumen["entero"]]
    carpetas += [(partes, 0) for partes in busqueda.encontrar(
        *(partes for partes, volumen in busqueda.volumenes.items() if not volumen["entero"]))]
    busqueda.dentro = True
    abiertas = []
    for partes, seguidas in carpetas:
        fd = busqueda.abrir(partes, seguidas)
        if fd is not None:
            abiertas.append((partes, seguidas, os.fstat(fd).st_ino))
            os.close(fd)
    busqueda.recorrer([(partes, seguidas) for partes, seguidas, _ in abiertas])
    ficheros = busqueda.lista()
    nombres = list(dict.fromkeys(_decir(partes, inodo) for partes, _, inodo in abiertas))
    caben, bytes_ = [], 0
    for nombre in nombres[:MAXIMO_NOMBRADAS]:
        bytes_ += len(nombre.encode("utf-8"))
        if bytes_ > MAXIMO_BYTES_CARPETAS:
            break
        caben.append(nombre)
    return {
        "carpetas": caben, "cuantas_carpetas": len(nombres), "ficheros": ficheros,
        "cuantos": busqueda.cuantos, "cuantos_enlaces": busqueda.cuantos_enlaces, "parcial": busqueda.parcial,
        "sin_ver": busqueda.sin_ver,
    }


# --- El lado de root -----------------------------------------------------------------------------------------


def huella_ajustes(extra: "tuple[str, ...]", ignorar: "tuple[str, ...]") -> str:
    """Si cambia qué se mira, lo que aparezca por eso no es nuevo: con esto lo sabe el analizador."""
    return hashlib.sha256(json.dumps([sorted(extra), sorted(ignorar)]).encode("utf-8")).hexdigest()[:16]


def lanzar_hijo(extra: "tuple[str, ...]", ignorar: "tuple[str, ...]",
                volumenes: "tuple[dict, ...]" = ()) -> "bytes | None":
    de_docker = ["--volumenes", json.dumps(volumenes)] if volumenes else []
    return sin_vigilar.lanzar_hijo([*ORDEN, *extra, "--ignorar", *ignorar, *de_docker], TIEMPO_HIJO, MAXIMO_SALIDA,
                                   tuple(volumen["fd"] for volumen in volumenes))


def _para_el_hijo(volumen: "de_volumenes.Volumen", fd: int) -> dict:
    """entero: todo él son subidas. web: si no se puede mirar, hay que decirlo. encima: las carpetas de dentro del
    contenedor en las que está, si son las mismas para todos los que lo usan."""
    partes = [set(_dentro_del_contenedor(destino)) for destino in volumen.destinos]
    # Una copia de seguridad puede montar la web entera en una carpeta que se llame «files»: no es todo subidas.
    la_web = any(DE_UNA_WEB.fullmatch(destino) and not es_de_subidas(destino) for destino in volumen.destinos)
    return {"fd": fd, "ruta": de_volumenes.ruta(volumen),
            "entero": not la_web and any(map(es_de_subidas, volumen.destinos)),
            "web": any(map(DE_UNA_WEB.fullmatch, volumen.destinos)),
            "encima": sorted(set.intersection(*partes))}


def _modo(para_el_hijo: dict) -> str:
    como = json.dumps([para_el_hijo["entero"], para_el_hijo["encima"]])
    return hashlib.sha256(como.encode("utf-8")).hexdigest()[:8]


def _importa(destinos: "tuple[str, ...]") -> bool:
    return any(DE_UNA_WEB.fullmatch(destino) or es_de_subidas(destino) for destino in destinos)


def hacer(extra: "tuple[str, ...]", ignorar: "tuple[str, ...]" = (),
          lanzar=lanzar_hijo, raiz: str = "/") -> "tuple[dict | None, list[str]]":
    """Lo que va al lote, y los problemas. None si la búsqueda ha fallado o no tiene la forma: no se sabe qué hay."""
    abiertos, para_el_hijo = [], []
    try:
        for volumen in de_volumenes.de_docker(raiz, _importa):
            fd = de_volumenes.abrir(volumen, raiz)
            if fd is not None:
                abiertos.append(volumen)
                para_el_hijo.append(_para_el_hijo(volumen, fd))
        crudo = lanzar(extra, ignorar, tuple(para_el_hijo)) if para_el_hijo else lanzar(extra, ignorar)
    finally:
        for volumen in para_el_hijo:
            os.close(volumen["fd"])
    try:
        datos = json.loads(crudo) if crudo is not None else None
    except (ValueError, RecursionError):
        datos = None
    if not valido(datos):
        return None, [FALLO]
    if abiertos:  # de qué contenedor es cada uno lo dice root: el hijo lee cosas del atacante
        datos["volumenes"] = [
            {"ruta": de_volumenes.ruta(v), "contenedores": list(v.contenedores[:MAXIMO_CONTENEDORES]), "modo": _modo(suyo)}
            for v, suyo in zip(abiertos, para_el_hijo)
        ]
    return datos, []


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (MEMORIA, MEMORIA))
    corte = sys.argv.index("--ignorar")
    fin = sys.argv.index("--volumenes") if "--volumenes" in sys.argv else len(sys.argv)
    leido = buscar("/", tuple(sys.argv[1:corte]), ignorar=tuple(sys.argv[corte + 1:fin]),
                   volumenes=tuple(json.loads(sys.argv[fin + 1])) if fin < len(sys.argv) else ())
    sys.stdout.buffer.write(json.dumps(leido, ensure_ascii=False).encode("utf-8"))
