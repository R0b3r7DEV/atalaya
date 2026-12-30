"""Software que apt no actualiza: dónde está y qué versión tiene (ADR 0019).

La búsqueda (buscar) la hace un proceso aparte como nobody: /var/www y /srv suelen ser de www-data, y un atacante que
haya entrado por la web puede dejar ahí ficheros hechos para engañar al que los lee. Root nunca abre nada en una
carpeta así; nobody solo puede leer lo que ya es de todos.

Se recorre con descriptores de carpeta y O_NOFOLLOW en cada paso: nunca se sigue un enlace por debajo de las raíces.
Solo se abren los ficheros que dicen la versión (nunca wp-config.php ni .env), y de cada uno, solo el principio.
"""

import json
import os
import re
import stat
import sys

RAICES_WEB = ("var/www", "srv")
MAXIMO_FICHERO = 64 * 1024
MAXIMO_JSON = 4 * 1024 * 1024
MAXIMO_CARPETAS = 20000
PROFUNDIDAD = 4
NO_BAJAR = frozenset({"node_modules", "vendor", ".git", "uploads"})
MAXIMO_DETALLE = 200

VERSION_WP = re.compile(rb"\$wp_version\s*=\s*'([^'\n]{1,40})'")
VERSION_CABECERA = re.compile(rb"^[ \t/*#@]*Version:[ \t]*(\S{1,40})", re.MULTILINE | re.IGNORECASE)
VERSION_PYVENV = re.compile(rb"^version(?:_info)?\s*=\s*(\S{1,40})", re.MULTILINE)

CARPETA = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FICHERO = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class Cortada(Exception):
    """Se ha llegado al máximo de carpetas."""


class _Busqueda:
    def __init__(self, raiz: str) -> None:
        self.raiz = raiz
        self.carpetas = 0
        self.cosas: list[dict] = []
        self.dpkg: "set[str] | None" = None

    # --- Lectura sin enlaces --------------------------------------------------------------------------------

    def raiz_fd(self, relativa: str) -> "int | None":
        """Una raíz (/opt, /var/www…): son de root, y se sigue el enlace si lo es (otro disco)."""
        try:
            return os.open(os.path.join(self.raiz, relativa), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError:
            return None

    @staticmethod
    def abrir_carpeta(fd: int, partes: "tuple[str, ...]") -> "int | None":
        actual = fd
        try:
            for parte in partes:
                siguiente = os.open(parte, CARPETA, dir_fd=actual)
                if actual != fd:
                    os.close(actual)
                actual = siguiente
        except OSError:
            if actual != fd:
                os.close(actual)
            return None
        return os.dup(actual) if actual == fd else actual

    def leer(self, fd: int, partes: "tuple[str, ...]", maximo: int = MAXIMO_FICHERO) -> "bytes | None":
        carpeta = self.abrir_carpeta(fd, partes[:-1])
        if carpeta is None:
            return None
        try:
            fichero = os.open(partes[-1], FICHERO, dir_fd=carpeta)
        except OSError:
            return None
        finally:
            os.close(carpeta)
        try:
            if not stat.S_ISREG(os.fstat(fichero).st_mode):
                return None
            trozos, falta = [], maximo
            while falta > 0:
                trozo = os.read(fichero, min(falta, 65536))
                if not trozo:
                    break
                trozos.append(trozo)
                falta -= len(trozo)
            return b"".join(trozos)
        except OSError:
            return None
        finally:
            os.close(fichero)

    def entradas(self, fd: int, partes: "tuple[str, ...]" = ()) -> "list[tuple[str, bool]]":
        """(nombre, es carpeta) de una carpeta, sin enlaces y sin nombres que no sean UTF-8. Cuenta para el máximo."""
        carpeta = self.abrir_carpeta(fd, partes)
        if carpeta is None:
            return []
        self.carpetas += 1
        if self.carpetas > MAXIMO_CARPETAS:
            os.close(carpeta)
            raise Cortada
        try:
            with os.scandir(carpeta) as lista:
                salida = []
                for entrada in lista:
                    try:
                        entrada.name.encode("utf-8")
                    except UnicodeEncodeError:
                        continue
                    salida.append((entrada.name, entrada.is_dir(follow_symlinks=False)))
            return sorted(salida)
        except OSError:
            return []
        finally:
            os.close(carpeta)

    def es_de_dpkg(self, ruta: str) -> bool:
        if self.dpkg is None:
            self.dpkg = set()
            fd = self.raiz_fd("var/lib/dpkg/info")
            if fd is not None:
                try:
                    for nombre, es_carpeta in self.entradas(fd):
                        if not es_carpeta and nombre.endswith(".list"):
                            datos = self.leer(fd, (nombre,), MAXIMO_JSON) or b""
                            self.dpkg.update(datos.decode("utf-8", "replace").splitlines())
                finally:
                    os.close(fd)
        return ruta in self.dpkg

    def anadir(self, que: str, ruta: str, version: str = "", detalle: str = "") -> None:
        self.cosas.append({"que": que, "ruta": ruta, "version": version, "detalle": detalle})

    # --- Sitios fijos ---------------------------------------------------------------------------------------

    def programas(self) -> None:
        fd = self.raiz_fd("opt")
        if fd is not None:
            try:
                for nombre, _ in self.entradas(fd):
                    if not self.es_de_dpkg(f"/opt/{nombre}"):
                        self.anadir("programa", f"/opt/{nombre}")
            finally:
                os.close(fd)
        for carpeta in ("usr/local/bin", "usr/local/sbin"):
            fd = self.raiz_fd(carpeta)
            if fd is None:
                continue
            try:
                nombres = [n for n, _ in self.entradas(fd) if not self.es_de_dpkg(f"/{carpeta}/{n}")]
            finally:
                os.close(fd)
            if nombres:
                self.anadir("programa", f"/{carpeta}", detalle=unir(nombres))

    def pip(self) -> None:
        fd = self.raiz_fd("usr/local/lib")
        if fd is None:
            return
        try:
            for nombre, es_carpeta in self.entradas(fd):
                if es_carpeta and nombre.startswith("python3"):
                    paquetes = self.dist_info(fd, (nombre, "dist-packages"))
                    if paquetes:
                        self.anadir("pip", f"/usr/local/lib/{nombre}/dist-packages",
                                    detalle=paquetes_texto(paquetes))
        finally:
            os.close(fd)

    def dist_info(self, fd: int, partes: "tuple[str, ...]") -> "list[str]":
        paquetes = []
        for nombre, es_carpeta in self.entradas(fd, partes):
            for final in (".dist-info", ".egg-info"):
                if nombre.endswith(final):
                    paquete, _, version = nombre[: -len(final)].partition("-")
                    paquetes.append(f"{paquete} {version.split('-')[0]}".strip())
        return paquetes

    def npm(self) -> None:
        fd = self.raiz_fd("usr/local/lib/node_modules")
        if fd is None:
            return
        try:
            paquetes = []
            for nombre, es_carpeta in self.entradas(fd):
                if not es_carpeta or nombre.startswith("."):
                    continue
                if nombre.startswith("@"):
                    for interior, es_otra in self.entradas(fd, (nombre,)):
                        if es_otra:
                            paquetes.append(self.paquete_npm(fd, (nombre, interior), f"{nombre}/{interior}"))
                else:
                    paquetes.append(self.paquete_npm(fd, (nombre,), nombre))
        finally:
            os.close(fd)
        if paquetes:
            self.anadir("npm", "/usr/local/lib/node_modules", detalle=paquetes_texto(paquetes))

    def paquete_npm(self, fd: int, partes: "tuple[str, ...]", nombre: str) -> str:
        datos = _json(self.leer(fd, (*partes, "package.json")))
        version = datos.get("version") if isinstance(datos, dict) else None
        return f"{nombre} {version}" if isinstance(version, str) else nombre

    # --- Webs y proyectos -----------------------------------------------------------------------------------

    def webs(self) -> None:
        for raiz in RAICES_WEB:
            fd = self.raiz_fd(raiz)
            if fd is None:
                continue
            try:
                self.recorrer(fd, (), "/" + raiz, 0)
            finally:
                os.close(fd)

    def recorrer(self, fd: int, partes: "tuple[str, ...]", ruta: str, nivel: int) -> None:
        lista = self.entradas(fd, partes)
        nombres = {nombre for nombre, _ in lista}
        if "wp-includes" in nombres:
            self.wordpress(fd, partes, ruta)
            return
        if "pyvenv.cfg" in nombres:
            self.entorno(fd, partes, ruta)
            return
        if "vendor" in nombres:
            datos = _json(self.leer(fd, (*partes, "vendor", "composer", "installed.json"), MAXIMO_JSON))
            lista_composer = datos.get("packages") if isinstance(datos, dict) else datos
            if isinstance(lista_composer, list):
                self.anadir("composer", ruta, detalle=cuantos(len(lista_composer)))
        if "package-lock.json" in nombres:
            datos = _json(self.leer(fd, (*partes, "package-lock.json"), MAXIMO_JSON))
            if isinstance(datos, dict):
                paquetes = datos.get("packages")
                if isinstance(paquetes, dict):
                    self.anadir("npm_proyecto", ruta, detalle=cuantos(len([k for k in paquetes if k])))
                elif isinstance(datos.get("dependencies"), dict):
                    self.anadir("npm_proyecto", ruta, detalle=cuantos(len(datos["dependencies"])))
        if nivel >= PROFUNDIDAD:
            return
        for nombre, es_carpeta in lista:
            if es_carpeta and nombre not in NO_BAJAR:
                self.recorrer(fd, (*partes, nombre), f"{ruta}/{nombre}", nivel + 1)

    def wordpress(self, fd: int, partes: "tuple[str, ...]", ruta: str) -> None:
        version = _primera(VERSION_WP, self.leer(fd, (*partes, "wp-includes", "version.php")))
        trozos = []
        for carpeta, fichero, palabra in (("plugins", None, "plugins"), ("themes", "style.css", "temas")):
            encontrados = []
            for nombre, es_carpeta in self.entradas(fd, (*partes, "wp-content", carpeta)):
                if not es_carpeta:
                    continue
                datos = self.leer(fd, (*partes, "wp-content", carpeta, nombre, fichero or f"{nombre}.php"), 8192)
                cual = _primera(VERSION_CABECERA, datos)
                encontrados.append(f"{nombre} {cual}" if cual else nombre)
            if encontrados:
                trozos.append(f"{palabra}: {unir(encontrados, 95)}")
        self.anadir("wordpress", ruta, version, "; ".join(trozos))

    def entorno(self, fd: int, partes: "tuple[str, ...]", ruta: str) -> None:
        version = _primera(VERSION_PYVENV, self.leer(fd, (*partes, "pyvenv.cfg")))
        paquetes = []
        for nombre, es_carpeta in self.entradas(fd, (*partes, "lib")):
            if es_carpeta and nombre.startswith("python"):
                paquetes += self.dist_info(fd, (*partes, "lib", nombre, "site-packages"))
        self.anadir("python", ruta, version, cuantos(len(paquetes)))


def _json(datos: "bytes | None") -> object:
    if not datos:
        return None
    try:
        return json.loads(datos)
    except (ValueError, RecursionError):
        return None


def _primera(patron: "re.Pattern[bytes]", datos: "bytes | None") -> str:
    encontrado = patron.search(datos or b"")
    return encontrado.group(1).decode("utf-8", "replace") if encontrado else ""


def unir(nombres: "list[str]", maximo: int = MAXIMO_DETALLE) -> str:
    """Los nombres separados por comas, sin pasar de «maximo» (los que no caben, como «y N más»)."""
    for numero in range(len(nombres), 0, -1):
        texto = ", ".join(nombres[:numero]) + (f" y {len(nombres) - numero} más" if numero < len(nombres) else "")
        if len(texto) <= maximo:
            return texto
    return f"{len(nombres)}"


def cuantos(numero: int) -> str:
    return "1 paquete" if numero == 1 else f"{numero} paquetes"


def paquetes_texto(paquetes: "list[str]") -> str:
    inicio = cuantos(len(paquetes)) + ": "
    return inicio + unir(paquetes, MAXIMO_DETALLE - len(inicio))


def buscar(raiz: str = "/") -> "tuple[list[dict], list[str]]":
    """Lo que hay fuera de apt en los sitios típicos, por (que, ruta); y los problemas."""
    busqueda, problemas = _Busqueda(raiz), []
    try:
        for parte in (busqueda.programas, busqueda.pip, busqueda.npm, busqueda.webs):
            parte()
    except Cortada:
        problemas.append(f"software sin vigilar: búsqueda cortada a las {MAXIMO_CARPETAS} carpetas")
    return sorted(busqueda.cosas, key=lambda c: (c["que"], c["ruta"])), problemas


def salida(raiz: str = "/") -> str:
    cosas, problemas = buscar(raiz)
    return json.dumps({"cosas": cosas, "problemas": problemas}, ensure_ascii=True)


if __name__ == "__main__":
    sys.stdout.write(salida())
