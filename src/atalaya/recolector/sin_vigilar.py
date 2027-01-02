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
import subprocess
import sys

from atalaya.nucleo.contratos import unidad_con_ip
from atalaya.nucleo.texto import limpiar

RAICES_WEB = ("var/www", "srv")
MAXIMO_FICHERO = 64 * 1024
MAXIMO_JSON = 4 * 1024 * 1024
MAXIMO_CARPETAS = 20000
PROFUNDIDAD = 4
NO_BAJAR = frozenset({"node_modules", "vendor", ".git", "uploads"})
MAXIMO_DETALLE = 200
MAXIMO_COSAS = 100
MAXIMO_SALIDA = 256 * 1024
TIEMPO = 120
ORDEN = [sys.executable, "-I", "-m", "atalaya.recolector.sin_vigilar"]
QUE = frozenset({"programa", "pip", "npm", "wordpress", "composer", "npm_proyecto", "python", "docker"})
RUTA = re.compile(r"/[^\x00-\x1f\x7f]{0,199}")
CONTENEDOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
IMAGEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,180}")
# Lo más importante primero: lo que tiene la web delante. Así es lo que sale en el título y lo que cabe si hay mucho.
PRIORIDAD = {"wordpress": 0, "docker": 1, "composer": 2, "npm_proyecto": 3, "python": 4, "programa": 5, "pip": 6,
             "npm": 7}
FALLO_HIJO = "software sin vigilar: la búsqueda como nobody no ha funcionado"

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
        self.cosas.append({"que": que, "ruta": limpiar(ruta, 200), "version": limpiar(version, 40), "detalle": detalle})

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
                nombres = [t for n, _ in self.entradas(fd) if not self.es_de_dpkg(f"/{carpeta}/{n}")
                           for t in [trozo(n)] if t]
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
                    texto = trozo(paquete, version.split("-")[0])
                    if texto:
                        paquetes.append(texto)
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
            paquetes = [p for p in paquetes if p]
        finally:
            os.close(fd)
        if paquetes:
            self.anadir("npm", "/usr/local/lib/node_modules", detalle=paquetes_texto(paquetes))

    def paquete_npm(self, fd: int, partes: "tuple[str, ...]", nombre: str) -> "str | None":
        datos = _json(self.leer(fd, (*partes, "package.json")))
        version = datos.get("version") if isinstance(datos, dict) else None
        return trozo(nombre, version if isinstance(version, str) else "")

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
                texto = trozo(nombre, _primera(VERSION_CABECERA, datos))
                if texto:
                    encontrados.append(texto)
            if encontrados:  # cada lista con su parte: juntas no pasan de MAXIMO_DETALLE
                trozos.append(f"{palabra}: {unir(encontrados, 90)}")
        self.anadir("wordpress", ruta, version, "; ".join(trozos))

    def entorno(self, fd: int, partes: "tuple[str, ...]", ruta: str) -> None:
        version = _primera(VERSION_PYVENV, self.leer(fd, (*partes, "pyvenv.cfg")))
        paquetes = []
        for nombre, es_carpeta in self.entradas(fd, (*partes, "lib")):
            if es_carpeta and nombre.startswith("python"):
                paquetes += self.dist_info(fd, (*partes, "lib", nombre, "site-packages"))
        self.anadir("python", ruta, version, cuantos(len(paquetes)))


def trozo(nombre: str, version: str = "") -> "str | None":
    """«nombre versión» para un detalle, limpio: un nombre o una versión raros no tiran la cosa entera. Si lleva algo
    con forma de IP (R16, como la versión 6.5.0.1), sin la versión; si aun así, nada."""
    texto = limpiar(f"{nombre} {version}", 80)
    if unidad_con_ip(texto):
        texto = limpiar(nombre, 80)
    return texto if texto and not unidad_con_ip(texto) else None


def _orden(cosa: dict) -> tuple:
    return PRIORIDAD.get(cosa["que"], 99), cosa["ruta"]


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
    return sorted(busqueda.cosas, key=_orden), problemas


# --- Como root ----------------------------------------------------------------------------------------------


def lanzar_hijo(orden: "list[str] | None" = None, tiempo: float = TIEMPO, maximo: int = MAXIMO_SALIDA,
                descriptores: "tuple[int, ...]" = ()) -> "bytes | None":
    """Lanza una búsqueda como nobody, sin entorno y desde /. Su salida, o None si falla, tarda o habla de más.
    También la usa subidas.py (ADR 0023). «descriptores» son los únicos que hereda, además de los tres de siempre."""
    from atalaya.recolector import actualizaciones

    orden = orden or ORDEN
    cambio = {}
    if os.geteuid() == 0:
        uid, gid = actualizaciones._nadie()
        cambio = {"user": uid, "group": gid, "extra_groups": []}
    try:
        hecho = subprocess.run(  # noqa: S603 - orden fija, sin intérprete de órdenes
            orden, stdin=subprocess.DEVNULL, capture_output=True, env=actualizaciones.ENTORNO, timeout=tiempo,
            check=False, cwd="/", pass_fds=descriptores, **cambio,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if hecho.returncode != 0 or len(hecho.stdout) > maximo:
        return None
    return hecho.stdout


def docker(raiz: str = "/") -> "list[dict]":
    """Los contenedores de Docker. /var/lib/docker es de root y nadie más puede escribir en él."""
    busqueda = _Busqueda(raiz)
    fd = busqueda.raiz_fd("var/lib/docker/containers")
    if fd is None:
        return []
    cosas = []
    try:
        for ident, es_carpeta in busqueda.entradas(fd):
            if not es_carpeta:
                continue
            datos = _json(busqueda.leer(fd, (ident, "config.v2.json"), 1024 * 1024))
            if not isinstance(datos, dict) or not isinstance(datos.get("Name"), str):
                continue
            nombre = datos["Name"].lstrip("/")
            if not CONTENEDOR.fullmatch(nombre):
                continue
            estado = datos.get("State")
            if isinstance(estado, dict) and estado.get("Running") is False:
                continue  # parado: los de nombre al azar (docker run sin --name) avisarían cada vez
            configuracion = datos.get("Config")
            imagen = configuracion.get("Image") if isinstance(configuracion, dict) else None
            detalle = f"imagen {imagen}" if isinstance(imagen, str) and IMAGEN.fullmatch(imagen) else ""
            cosas.append({"que": "docker", "ruta": nombre, "version": "", "detalle": detalle})
    finally:
        os.close(fd)
    return sorted(cosas, key=lambda c: c["ruta"])


def _texto(valor: object, maximo: int) -> bool:
    return isinstance(valor, str) and len(valor) <= maximo and limpiar(valor, maximo) == valor


def _forma(cosa: object) -> "dict | None":
    """La cosa con su forma exacta, o None. R16: lo que lleve una IP se cambia."""
    if (not isinstance(cosa, dict) or set(cosa) != {"que", "ruta", "version", "detalle"}
            or not isinstance(cosa["que"], str) or cosa["que"] not in QUE):
        return None
    ruta, version, detalle = cosa["ruta"], cosa["version"], cosa["detalle"]
    patron = CONTENEDOR if cosa["que"] == "docker" else RUTA
    if not (isinstance(ruta, str) and patron.fullmatch(ruta) and _texto(ruta, 200)):
        return None
    if not _texto(version, 40) or not _texto(detalle, MAXIMO_DETALLE):
        return None
    return {
        "que": cosa["que"],
        "ruta": "(ruta con una IP)" if unidad_con_ip(ruta) else ruta,
        "version": "(con forma de IP)" if unidad_con_ip(version) else version,
        "detalle": "(con una IP)" if unidad_con_ip(detalle) else detalle,
    }


def validar(cosas: object) -> "tuple[list[dict], int]":
    """Las cosas válidas (como mucho 100) y cuántas se han descartado por no tener la forma."""
    if not isinstance(cosas, list):
        return [], 1
    validas = [f for f in (_forma(c) for c in cosas) if f is not None]
    return validas[:MAXIMO_COSAS], len(cosas) - len(validas)


def hacer(lanzar=lanzar_hijo, raiz: str = "/") -> "tuple[dict | None, list[str]]":
    """Lo que va al lote: {«cosas»: como mucho 100, lo más importante primero; «cuantas»: todas}, y los problemas.

    None si la búsqueda como nobody ha fallado: no se sabe qué hay, y el analizador conserva lo que sabía (si no,
    al día siguiente todo parecería nuevo).
    """
    problemas: list[str] = []
    crudo = _json(lanzar())
    if (
        not isinstance(crudo, dict) or not isinstance(crudo.get("cosas"), list)
        or type(crudo.get("cuantas")) is not int or not len(crudo["cosas"]) <= crudo["cuantas"] <= 1_000_000
    ):
        return None, [FALLO_HIJO]
    if isinstance(crudo.get("problemas"), list):
        problemas += [limpiar(p, 300) for p in crudo["problemas"] if isinstance(p, str)][:5]
    contenedores = docker(raiz)
    todas = list(crudo["cosas"]) + contenedores
    validas = [f for f in (_forma(c) for c in todas) if f is not None]
    descartadas = len(todas) - len(validas)
    if descartadas:
        problemas.append(f"software sin vigilar: {descartadas} cosa{'s' if descartadas > 1 else ''} "
                         f"descartada{'s' if descartadas > 1 else ''} (forma no válida)")
    validas.sort(key=_orden)
    cuantas = crudo["cuantas"] + len(contenedores) - descartadas
    return {"cosas": validas[:MAXIMO_COSAS], "cuantas": max(cuantas, len(validas[:MAXIMO_COSAS]))}, problemas


def salida(raiz: str = "/") -> str:
    """Lo que el hijo devuelve a root: como mucho 100 cosas, lo más importante primero, y cuántas hay."""
    cosas, problemas = buscar(raiz)
    return json.dumps({"cosas": cosas[:MAXIMO_COSAS], "cuantas": len(cosas), "problemas": problemas},
                      ensure_ascii=True)


if __name__ == "__main__":
    sys.stdout.write(salida())
