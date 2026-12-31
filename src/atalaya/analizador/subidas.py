"""Qué hay de nuevo en las carpetas de subidas (ADR 0023, señal 5).

El recolector manda la lista entera cuando cambia; aquí se compara con la anterior. La primera es el punto de partida:
lo que ya hubiera sale en el parte, no como aviso.

A veces la búsqueda no lo ve todo: se corta por tiempo o por tamaño, hay carpetas sin permiso, o cambia la configuración.
Entonces algo viejo puede aparecer por primera vez. Para no llamarlo nuevo se mira cuándo cambió, que es una fecha que
pone el núcleo y quien controla la web no puede falsear.
"""

from datetime import datetime

from atalaya.nucleo.contratos import ContratoRoto, Evento

from . import estado as estados

MAXIMO_EVENTOS = 20   # los demás van en «cuantos»
MAXIMO_VISTOS = 5000
MAXIMO_EN_PARTE = 3   # carpetas sin permiso que se nombran en el parte
FUENTE = "subidas"


def _guardado(estado: dict) -> "dict | None":
    """Lo de la búsqueda anterior, o None si no hay o no tiene su forma: se empieza de nuevo."""
    antes = estado["subidas"]
    bien = (
        isinstance(antes, dict) and isinstance(antes.get("vistos"), dict) and type(antes.get("momento")) is int
        and isinstance(antes.get("ajustes"), str) and type(antes.get("parcial")) is bool
        and all(isinstance(antes.get(c), list) for c in ("carpetas", "sin_permiso"))
    )
    return antes if bien else None


def _evento(momento: datetime, ruta: str, que: str, cambio: str, cuando: int, cuantos: int) -> Evento:
    cuando = min(cuando, int(momento.timestamp()))  # una fecha del futuro es de un reloj mal puesto
    hora = datetime.fromtimestamp(cuando, momento.tzinfo).strftime("%Y-%m-%dT%H:%M:%S")
    return Evento("web.fichero", momento, FUENTE,
                  {"ruta": ruta, "que": que, "cambio": cambio, "cuando": hora, "cuantos": cuantos})


def comparar(nuevo: dict, estado: dict, momento: datetime) -> "list[Evento]":
    """Los eventos de una lista ya validada, los más nuevos primero. Guarda la lista y el resumen del día en «estado»."""
    antes, ahora = _guardado(estado), int(momento.timestamp())
    sin_permiso = [n["ruta"] for n in nuevo["sin_ver"] if n["motivo"] == "permiso"]
    vistos = {f["ruta"]: f["huella"] for f in nuevo["ficheros"]}
    cambios: "list[tuple[str, str, str, int]]" = []
    if antes is not None:
        incompleta = bool(nuevo["parcial"] or antes["parcial"] or sin_permiso or antes["sin_permiso"]
                          or nuevo["ajustes"] != antes["ajustes"])
        for f in nuevo["ficheros"]:
            conocida = antes["vistos"].get(f["ruta"])
            # Un .php que ya estaba y cambia no cuenta: las cachés se reescriben solas (ADR 0023).
            if conocida is not None and (f["que"] == "php" or conocida == f["huella"]):
                continue
            if incompleta and f["cambio"] < antes["momento"]:
                continue
            cambios.append((f["ruta"], f["que"], "nuevo" if conocida is None else "cambiado", f["cambio"]))
        cambios += [(ruta, "carpeta", "sin-permiso", ahora) for ruta in _escondidas(sin_permiso, antes, nuevo)]
        if nuevo["parcial"]:  # lo que no ha salido puede seguir ahí
            for ruta, huella in antes["vistos"].items():
                if len(vistos) >= MAXIMO_VISTOS:
                    break
                vistos.setdefault(ruta, huella)
    estado["subidas"] = {"vistos": vistos, "momento": ahora, "ajustes": nuevo["ajustes"], "parcial": nuevo["parcial"],
                         "carpetas": list(nuevo["carpetas"]), "sin_permiso": sin_permiso}
    if antes is not None and isinstance(antes.get("callados"), list):
        estado["subidas"]["callados"] = antes["callados"]
    _apuntar_dia(nuevo, sin_permiso, len(cambios), estado, momento)
    return [_evento(momento, *cambio, len(cambios)) for cambio in cambios[:MAXIMO_EVENTOS]]


def _escondidas(sin_permiso: "list[str]", antes: dict, nuevo: dict) -> "list[str]":
    """Carpetas de las subidas que ya no se pueden mirar. Solo si antes se podía con todas: hay webs que las crean
    siempre así, y entonces no dice nada. Quien esconde la suya con mkdir en 0700 es el único que lo hace."""
    if antes["sin_permiso"] or nuevo["ajustes"] != antes["ajustes"]:
        return []
    conocidas = tuple(str(c) for c in antes["carpetas"])
    return [r for r in sin_permiso if r in conocidas or r.startswith(tuple(c + "/" for c in conocidas))]


def _apuntar_dia(nuevo: dict, sin_permiso: "list[str]", cuantos: int, estado: dict, momento: datetime) -> None:
    dia = estados.dia(estado, momento.date().isoformat())
    previos = dia["subidas"].get("nuevos", 0)
    dia["subidas"] = {
        "carpetas": nuevo["cuantas_carpetas"], "ficheros": nuevo["cuantos"], "parcial": nuevo["parcial"],
        "nuevos": (previos if type(previos) is int else 0) + cuantos, "sin_ver": sin_permiso[:MAXIMO_EN_PARTE],
    }


def callar(estado: dict, eventos: "list[Evento]") -> None:
    """Guarda los eventos cuyo aviso no ha salido (la salida estaba llena), para la pasada siguiente."""
    if eventos and isinstance(estado["subidas"], dict):
        estado["subidas"]["callados"] = [[e.momento.isoformat(), dict(e.datos)] for e in eventos[:MAXIMO_EVENTOS]]


def vuelven(estado: dict) -> "list[Evento]":
    guardados = estado["subidas"].pop("callados", None) if isinstance(estado["subidas"], dict) else None
    eventos = []
    for guardado in guardados if isinstance(guardados, list) else ():
        try:
            momento, datos = guardado
            eventos.append(Evento("web.fichero", datetime.fromisoformat(momento), FUENTE, datos))
        except (TypeError, ValueError, ContratoRoto):
            continue  # un estado tocado no para la pasada
    return eventos
