"""Avisa del software que apt no actualiza: WordPress, pip, npm, Composer, Docker, /opt… (ADR 0019).

Un solo mensaje con todo, cuando aparece algo nuevo (lo nuevo va marcado), y un recordatorio cada «repetir_dias»
mientras quede algo. La clave es el «desde» más nuevo de lo que no se ignora: lo ignorado (un contenedor con nombre
al azar) no hace que se vuelva a mandar, y si desaparece lo más nuevo, la clave vuelve a una ya mandada. Que cambie
una versión o que desaparezca algo no avisa. Va como urgente, con su propio grupo de cupo: no gasta el de los ataques.
Atalaya no tiene red, así que no sabe si una versión tiene fallos: solo dice qué hay, dónde, y quién lo tiene que
actualizar.
"""

import fnmatch
from typing import Iterable, Iterator

from atalaya.nucleo.config import Entero, Lista, Opcion, Texto
from atalaya.nucleo.contratos import API, Aviso, Contexto, Evento, Gravedad  # noqa: F401 - API es del contrato
from atalaya.nucleo.texto import limpiar

NOMBRE = "sin_vigilar"
OPCIONES = {
    "ignorar": Opcion(
        Lista(Texto(200)), "",
        "Rutas, o docker:<nombre> para un contenedor, que ya se vigilan por su cuenta. Admite * (como /var/www/*).",
    ),
    "repetir_dias": Opcion(Entero(1, 30), "30", "Cada cuántos días se recuerda mientras siga ahí."),
}
TIPO = "sistema.sin_vigilar"
RESUMEN = "sistema.sin_vigilar_resumen"
MAXIMO_LINEAS = 30
COMO = {
    "wordpress": "Desde su panel, o con wp core update y wp plugin update --all.",
    "pip": "sudo pip install -U con cada paquete.",
    "npm": "sudo npm update -g.",
    "composer": "composer update en su carpeta.",
    "npm_proyecto": "npm update en su carpeta.",
    "python": "pip install -U dentro del entorno.",
    "docker": "docker pull de la imagen y volver a crear el contenedor.",
    "programa": "Con el instalador de quien lo hizo.",
}
FINAL = ("Atalaya no sabe si estas versiones tienen fallos: no tiene red. Se ha mirado en /opt, /usr/local, /var/www, "
         "/srv y Docker.")


def _paquetes(detalle: str) -> str:
    """«12 paquetes» del principio del detalle («12 paquetes: a 1, b 2…»)."""
    cuantos = detalle.split(":", 1)[0]
    return cuantos if cuantos.split(" ")[0].isdigit() else "paquetes"


def describir(datos) -> str:
    """Cómo se nombra una cosa en el aviso y en el parte: «WordPress 6.4.2 en /var/www/blog»."""
    que, ruta = str(datos.get("que", "")), str(datos.get("ruta", ""))
    version, detalle = str(datos.get("version", "")), str(datos.get("detalle", ""))
    con_version = (lambda nombre: f"{nombre} {version}" if version else nombre)
    if que == "wordpress":
        return f"{con_version('WordPress')} en {ruta}"
    if que in ("pip", "npm"):
        return f"{_paquetes(detalle)} de {que}"
    if que == "composer":
        return f"un proyecto de Composer en {ruta}"
    if que == "npm_proyecto":
        return f"un proyecto de npm en {ruta}"
    if que == "python":
        return f"{con_version('un entorno de Python')} en {ruta}"
    if que == "docker":
        return f"el contenedor {ruta}"
    return ruta


def _unir(textos: "list[str]", total: int, maximo: int) -> str:
    for numero in range(len(textos), 0, -1):
        resto = total - numero
        texto = ", ".join(textos[:numero]) + (f" y {resto} más" if resto > 0 else "")
        if len(texto) <= maximo:
            return texto
    return ""


def resumen_corto(lista: "list[dict]", cuantas: int, maximo: int = 250) -> str:
    """Para el parte: «WordPress 6.4.2 en /var/www/blog, 12 paquetes de pip y 3 más», o «nada fuera de apt»."""
    if cuantas <= 0:
        return "nada fuera de apt"
    return _unir([describir(c) for c in lista], max(cuantas, len(lista)), maximo) or f"{cuantas} cosas"


def _ignorada(datos, patrones: "tuple[str, ...]") -> bool:
    ruta = str(datos.get("ruta", ""))
    nombre = f"docker:{ruta}" if datos.get("que") == "docker" else ruta
    return any(fnmatch.fnmatchcase(nombre, patron) for patron in patrones)


def evaluar(eventos: Iterable[Evento], opciones: dict, contexto: Contexto) -> Iterator[Aviso]:
    resumen, cosas = None, []
    for evento in eventos:  # solo cuenta la última búsqueda
        if evento.tipo == RESUMEN:
            resumen, cosas = evento, []
        elif evento.tipo == TIPO and resumen is not None:
            cosas.append(evento.datos)
    if resumen is None or not resumen.datos.get("marca"):
        return
    vistas = [c for c in cosas if not _ignorada(c, tuple(opciones["ignorar"]))]
    if not vistas:
        return
    total = len(vistas) + max(0, int(resumen.datos.get("cuantas", 0)) - len(cosas))  # las que no cupieron en el lote
    titulo = "Hay software que apt no actualiza: " + describir(vistas[0])
    if total > 1:
        titulo += f" y {total - 1} más"
    if len(titulo) > 120:
        titulo = f"Hay {total} programa{'s' if total > 1 else ''} que apt no actualiza"
    lineas = [f"Hora: {resumen.momento.isoformat(timespec='seconds')}"]
    for datos in vistas[:MAXIMO_LINEAS]:
        detalle = str(datos.get("detalle", ""))
        if datos.get("que") in ("pip", "npm") and ": " in detalle:
            detalle = detalle.split(": ", 1)[1]  # el número ya va en el nombre
        linea = "- " + describir(datos) + (" (nuevo)" if datos.get("nuevo") else "")
        linea += (f": {detalle}." if detalle else ".") + " " + COMO.get(str(datos.get("que")), "")
        lineas.append(limpiar(linea, 300))
    if total > MAXIMO_LINEAS:
        lineas.append(f"Y {total - MAXIMO_LINEAS} más (atalaya simular las lista todas).")
    lineas.append(FINAL)
    yield Aviso(
        tipo=TIPO, gravedad=Gravedad.URGENTE, titulo=titulo, cuerpo="\n".join(lineas),
        clave=f"{TIPO}:{max(str(c.get('desde', '')) for c in vistas)}", grupo=TIPO,
        repetir=opciones["repetir_dias"] * 86400,
    )
