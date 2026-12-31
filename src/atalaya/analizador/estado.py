"""El estado del analizador (ADR 0007): agregados por día, la última foto y el freno de los avisos. Nunca una IP.

Lo escribe y lo lee solo el analizador, en su carpeta (0700). Aun así se valida al leerlo: si está roto, se empieza
de cero y se avisa, en vez de fallar en cada pasada.
"""

import copy
import json
import os
import stat

from atalaya.nucleo.ficheros import escribir_atomico

VERSION = 1
FICHERO = "estado.json"
MAXIMO = 8 * 1024 * 1024
DIAS = 15
MAXIMO_USUARIOS = 300   # cuentas distintas por día (R6); las demás, en «otros»
MAXIMO_ENTRADAS = 50
MAXIMO_JAULAS = 100     # jaulas de fail2ban distintas por día; las demás, en «otras»
MAXIMO_DISCOS = 50      # puntos de montaje por día (el uso más alto de cada uno)
MAXIMO_PUERTOS = 200    # puertos distintos de nftables por día; los demás, en «otros» (R6)
MAXIMO_AVISOS = 200
MAXIMO_PROBLEMAS = 50
MAXIMO_REPETIDOS = 500
MAXIMO_SIN_VIGILAR = 20  # cosas sin vigilar que se guardan para el parte del día
MAXIMO_GRUPOS = 300     # grupos de cupo distintos por día (R6); los demás cuentan en el de su tipo

VACIO = {
    "version": VERSION,
    "dias": {},
    "foto": None,             # texto de la última foto (sin IPs ni contenido de ficheros, ADR 0006)
    "ultima_foto": None,      # segundos desde 1970 del lote que la trajo
    "latido_avisado": None,   # ultima_foto de la que ya se avisó que faltaba la siguiente
    "recientes": {},          # clave de aviso -> cuándo se mandó (freno de repetidos)
    "repetidos": {},          # clave de aviso -> veces que se ha repetido sin mandarse
    "recordados": {},         # clave de aviso con su «repetir» -> hasta cuándo no se vuelve a mandar (ADR 0018)
    "procesados": [],         # lotes ya contados que quizá no se pudieron borrar
    "parte": "",              # fecha del último parte dejado
    "semanal": "",            # semana ISO («2026-S52») del último informe semanal dejado
    "seguridad_desde": None,  # desde cuándo hay parches de seguridad sin instalar (ADR 0018)
    "servicios_desde": None,  # desde cuándo hay servicios con librerías viejas (ADR 0018)
    "sin_vigilar": {},          # «que:ruta» del software que apt no actualiza -> desde cuándo (ADR 0019)
    "sin_vigilar_marca": None,  # cuándo apareció la última cosa nueva; None si no hay nada
    "eventos_recientes": [],    # los de la última hora que ven todas las reglas (ADR 0020, analizador/recientes.py)
    "sesiones": {},             # las últimas sesiones que llegaron: {"lista": [...] o None}; {} si nunca (ADR 0020)
    "apt_ultima": 0,            # la última vez que trabajó apt, según dpkg.log
    # Lo último que llegó de la web (ADR 0023): servicios, procesos, conexiones y usuarios -> cuándo se vieron.
    "web": {},
    "subidas": {},              # los programas que había en las carpetas de subidas (analizador/subidas.py)
    "arranque": 0,              # cuándo arrancó el servidor; 0 si no se sabe
}
DIA = {
    "pasadas": 0, "lotes": 0, "fotos": 0, "eventos": {}, "ssh_fallos": 0, "inexistentes": 0, "usuarios": {},
    "entradas": [], "paises": {}, "avisos": [], "enviados": {}, "en_parte": {}, "frenados": {}, "repetidos": 0,
    "vigila_desde_hoy": [],  # sitios de la foto que se empiezan a mirar ese día (ADR 0020)
    "urgentes": {},  # URGENTE mandados por grupo de cupo (ADR 0017); los CRITICO no cuentan
    "sin_enviar": 0, "problemas": [], "descartes": 0, "sin_paises": 0, "baneos": {}, "paises_baneos": {},
    "paquetes": {}, "paises_paquetes": {}, "carga_max": 0, "discos": {},
    "actualizaciones": {},  # lo último que se supo de si el servidor está al día (ADR 0018)
    "servicios_viejos": {},  # y de los servicios con librerías viejas
    "sin_vigilar": {},  # la última búsqueda del día: cuantas y una lista corta (ADR 0019); {} si no se buscó
    "subidas": {},  # lo último de las carpetas de subidas y cuántos ficheros nuevos hubo ese día (ADR 0023)
    # Por entrada de la configuración: lotes, bytes y eventos. Para que «atalaya comprobar» diga cuál no da nada.
    "entrada_lotes": {}, "entrada_bytes": {}, "entrada_eventos": {},
}


def _tipos_bien(valor: dict, modelo: dict) -> bool:
    return isinstance(valor, dict) and all(
        clave not in valor or isinstance(valor[clave], type(defecto))  # None solo vale si es el valor por defecto
        or (defecto is None and isinstance(valor[clave], (int, str)))
        for clave, defecto in modelo.items()
    )


def leer(carpeta_fd: int) -> "tuple[dict, list[str]]":
    try:
        fd = os.open(FICHERO, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=carpeta_fd)
    except FileNotFoundError:
        return copy.deepcopy(VACIO), []
    try:
        datos = os.read(fd, MAXIMO + 1) if stat.S_ISREG(os.fstat(fd).st_mode) else b""
    finally:
        os.close(fd)
    try:
        crudo = json.loads(datos) if 0 < len(datos) <= MAXIMO else None
        if not _tipos_bien(crudo, VACIO) or crudo.get("version") != VERSION:
            raise ValueError("estado")
        estado = {**copy.deepcopy(VACIO), **{k: v for k, v in crudo.items() if k in VACIO}}
        for fecha, dia in estado["dias"].items():
            if not isinstance(fecha, str) or not _tipos_bien(dia, DIA):
                raise ValueError("estado")
            estado["dias"][fecha] = {**copy.deepcopy(DIA), **{k: v for k, v in dia.items() if k in DIA}}
        return estado, []
    except (ValueError, TypeError, RecursionError, AttributeError):
        return copy.deepcopy(VACIO), ["el estado del analizador estaba roto; se empieza de cero"]


def guardar(carpeta: str, estado: dict) -> None:
    texto = json.dumps(estado, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    escribir_atomico(os.path.join(carpeta, FICHERO), texto.encode("utf-8"), 0o600)


def dia(estado: dict, fecha: str) -> dict:
    return estado["dias"].setdefault(fecha, copy.deepcopy(DIA))


def sumar(contador: dict, clave: str, n: int = 1) -> None:
    contador[clave] = contador.get(clave, 0) + n


def podar(estado: dict, ahora: int, repetir: int, lotes_presentes: "set[str]") -> None:
    for fecha in sorted(estado["dias"])[:-DIAS]:
        del estado["dias"][fecha]
    estado["recientes"] = {k: v for k, v in estado["recientes"].items() if 0 <= ahora - v < repetir}
    recordados = {k: v for k, v in estado["recordados"].items() if isinstance(v, int) and ahora < v}
    estado["recordados"] = dict(sorted(recordados.items(), key=lambda x: -x[1])[:MAXIMO_REPETIDOS])  # R6
    if len(estado["repetidos"]) > MAXIMO_REPETIDOS:  # R6: las claves que más se repiten
        mayores = sorted(estado["repetidos"].items(), key=lambda x: -x[1])[:MAXIMO_REPETIDOS]
        estado["repetidos"] = dict(mayores)
    estado["procesados"] = sorted(set(estado["procesados"]) & lotes_presentes)
