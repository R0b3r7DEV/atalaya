"""Qué hay de nuevo en las carpetas de subidas (ADR 0023, señal 5).

El recolector manda la lista entera cuando cambia; aquí se compara con la anterior. La primera es el punto de partida:
lo que ya hubiera sale en el parte, no como aviso.

Algo viejo puede aparecer por primera vez: porque la búsqueda anterior no llegó a ese sitio, no tenía permiso o ha
cambiado la configuración. Solo entonces, y solo para ese sitio, se perdona (_no_es_nuevo). En una carpeta que se veía
entera, lo que no estaba es nuevo aunque su fecha sea vieja: «mv» no cambia la de lo que lleva dentro.

Un volumen de Docker va y viene con sus contenedores (ADR 0024). Lo que hay en uno que no se conocía es su punto de
partida: no avisa. Uno que falta (docker compose down) se recuerda 30 días con sus ficheros: si vuelve con uno más, avisa.
"""

from collections import Counter
from datetime import datetime

from atalaya.nucleo.contratos import MAXIMO_CAMPO, ContratoRoto, Evento
from atalaya.nucleo.subidas import VOLUMEN

from . import estado as estados

MAXIMO_EVENTOS = 20   # los demás van en «cuantos»
MAXIMO_NOTAS = 5      # avisos de sitios que no se pueden mirar, además de los ficheros
MAXIMO_VISTOS = 5000
MAXIMO_CARPETAS = 1000
RECORDAR_TOPES = 7 * 86400  # una carpeta que unas veces se mira entera y otras no avisa una vez a la semana
CERRADAS = ("permiso", "cerrada")
CAMBIO = {"permiso": "sin-permiso", "cerrada": "sin-permiso", "enlace": "enlace", "tope": "demasiadas", "codigo": "codigo"}
MAXIMO_VOLUMENES = 200
RECORDAR_VOLUMENES = 30 * 86400
MAXIMO_CONTENEDORES = 3  # los que se dicen en un aviso
MAXIMO_EN_PARTE = 3   # carpetas sin permiso que se nombran en el parte
FUENTE = "subidas"


def _guardado(estado: dict) -> "dict | None":
    """Lo de la búsqueda anterior, o None si no hay o no tiene su forma: se empieza de nuevo."""
    antes = estado["subidas"]
    bien = (
        isinstance(antes, dict) and isinstance(antes.get("vistos"), dict) and type(antes.get("momento")) is int
        and isinstance(antes.get("ajustes"), str) and all(type(antes.get(c)) is bool for c in ("incompleta", "enlaces_incompletos"))
        and isinstance(antes.get("carpetas"), list) and all(isinstance(c, str) for c in antes["carpetas"])
        and isinstance(antes.get("notas"), list)
        and all(isinstance(n, list) and len(n) == 2 and all(isinstance(x, str) for x in n) for n in antes["notas"])
        and isinstance(antes.get("topes"), dict) and all(type(t) is int for t in antes["topes"].values())
        and isinstance(antes.get("volumenes", {}), dict)  # las versiones sin Docker no lo guardaban
        and all(isinstance(v, list) and [type(x) for x in v] == [int, str] for v in antes.get("volumenes", {}).values())
    )
    return antes if bien else None


def _bajo(ruta: str, carpeta: str) -> bool:
    return ruta == carpeta or ruta.startswith(carpeta.rstrip("/") + "/")


def _volumen(ruta: str) -> str:
    """El volumen de Docker en el que está una ruta, o nada."""
    encontrado = VOLUMEN.match(ruta)
    return encontrado[0] if encontrado and _bajo(ruta, encontrado[0]) else ""


def nombres(contenedores: "list[str]") -> str:
    """Tres como mucho, y enteros: la mitad de un nombre sería el de otro."""
    juntos = ""
    for nombre in contenedores[:MAXIMO_CONTENEDORES]:
        mas = f"{juntos},{nombre}" if juntos else nombre
        juntos = mas if len(mas) <= MAXIMO_CAMPO else juntos
    return juntos


def _volumenes(antes: "dict | None", nuevo: dict, ahora: int) -> "dict[str, list]":
    """Los que se recuerdan, cuándo se vio cada uno y cómo se miraba: los de ahora, y los que faltan desde hace poco."""
    vistos = {v["ruta"]: [ahora, v["modo"]] for v in nuevo.get("volumenes", ())}
    previos = (antes or {}).get("volumenes", {})
    for ruta in sorted(previos, key=previos.__getitem__, reverse=True):
        if len(vistos) < MAXIMO_VOLUMENES and ruta not in vistos and 0 <= ahora - previos[ruta][0] < RECORDAR_VOLUMENES:
            vistos[ruta] = previos[ruta]
    return vistos


def _evento(momento: datetime, usan: "dict[str, str]", ruta: str, que: str, cambio: str, cuando: int,
            cuantos: int) -> Evento:
    cuando = min(cuando, int(momento.timestamp()))  # una fecha del futuro es de un reloj mal puesto
    hora = datetime.fromtimestamp(cuando, momento.tzinfo).strftime("%Y-%m-%dT%H:%M:%S")
    de_docker = {"contenedores": usan[_volumen(ruta)]} if _volumen(ruta) in usan else {}
    return Evento("web.fichero", momento, FUENTE,
                  {"ruta": ruta, "que": que, "cambio": cambio, "cuando": hora, "cuantos": cuantos, **de_docker})


def comparar(nuevo: dict, estado: dict, momento: datetime) -> "list[Evento]":
    """Los eventos de una lista ya validada: los ficheros más nuevos, y después lo que ya no se puede mirar. Guarda la
    lista y el resumen del día en «estado»."""
    antes, ahora = _guardado(estado), int(momento.timestamp())
    notas = [[n["ruta"], n["motivo"]] for n in nuevo["sin_ver"]]
    vistos = {f["ruta"]: f["huella"] for f in nuevo["ficheros"]}
    carpetas, topes = list(nuevo["carpetas"]), {}
    usan = {v["ruta"]: nombres(v["contenedores"]) for v in nuevo.get("volumenes", ())}
    recordados = _volumenes(antes, nuevo, ahora)
    sin_conocer = usan.keys() - (antes or {}).get("volumenes", {}).keys()
    faltan = recordados.keys() - usan.keys()
    notas_de_los_que_faltan: "list[list[str]]" = []
    # Los enlaces, aparte de los ficheros: mil no pueden dejar fuera un .php.
    ficheros: "list[tuple[str, str, str, int]]" = []
    otros: "list[tuple[str, str, str, int]]" = []
    if antes is not None:
        for f in nuevo["ficheros"]:
            conocida = antes["vistos"].get(f["ruta"])
            # Un .php que ya estaba y cambia no cuenta: las cachés se reescriben solas (ADR 0023).
            if conocida is not None and (f["que"] == "php" or conocida == f["huella"]):
                continue
            if conocida is None and (_volumen(f["ruta"]) in sin_conocer or _no_es_nuevo(f, antes, nuevo["ajustes"], recordados)):
                continue
            cambio = (f["ruta"], f["que"], "nuevo" if conocida is None else "cambiado", f["cambio"])
            (otros if f["que"] == "enlace" else ficheros).append(cambio)
        topes = {ruta: cuando for ruta, cuando in antes["topes"].items() if 0 <= ahora - cuando < RECORDAR_TOPES}
        if nuevo["ajustes"] == antes["ajustes"]:
            otros = [(ruta, "carpeta", CAMBIO[motivo], ahora) for ruta, motivo in notas
                     if _volumen(ruta) not in sin_conocer and _ha_dejado_de_verse(ruta, motivo, antes, topes)] + otros
        olvidados = antes.get("volumenes", {}).keys() - recordados.keys()
        for ruta, huella in antes["vistos"].items():
            if len(vistos) >= MAXIMO_VISTOS:
                break
            # Lo que no ha salido puede seguir ahí: en una búsqueda a medias, o en un volumen que falta.
            if _volumen(ruta) in faltan or (nuevo["parcial"] and _volumen(ruta) not in olvidados):
                vistos.setdefault(ruta, huella)
        cortadas = nuevo["parcial"] or nuevo["cuantas_carpetas"] > len(carpetas)
        carpetas = list(dict.fromkeys([*carpetas, *(
            c for c in antes["carpetas"] if _volumen(c) in faltan or (cortadas and _volumen(c) not in olvidados)
        )]))[:MAXIMO_CARPETAS]
        notas_de_los_que_faltan = [nota for nota in antes["notas"] if _volumen(nota[0]) in faltan][:MAXIMO_CARPETAS]
    topes.update({ruta: ahora for ruta, motivo in notas if motivo == "tope"})
    enlaces = sum(f["que"] == "enlace" for f in nuevo["ficheros"])
    estado["subidas"] = {"vistos": vistos, "momento": ahora, "ajustes": nuevo["ajustes"], "carpetas": carpetas,
                         # Si algo no cabía y falta un volumen, lo que no cabía puede ser suyo: se sabrá al volver.
                         "incompleta": len(nuevo["ficheros"]) - enlaces < nuevo["cuantos"]
                         or (bool(faltan) and antes["incompleta"]),
                         "enlaces_incompletos": enlaces < nuevo["cuantos_enlaces"]
                         or (bool(faltan) and antes["enlaces_incompletos"]),
                         "notas": notas + notas_de_los_que_faltan, "topes": topes, "volumenes": recordados}
    if antes is not None and isinstance(antes.get("callados"), list):
        estado["subidas"]["callados"] = antes["callados"]
    ya_estaban = Counter(_volumen(f["ruta"]).split("/")[-2] for f in nuevo["ficheros"]
                         if f["que"] != "enlace" and _volumen(f["ruta"]) in sin_conocer)
    _apuntar_dia(nuevo, [r for r, motivo in notas if motivo == "permiso"], len(ficheros), ya_estaban, estado, momento)
    return [
        *(_evento(momento, usan, *cambio, len(ficheros)) for cambio in ficheros[:MAXIMO_EVENTOS]),
        *(_evento(momento, usan, *cambio, len(otros)) for cambio in otros[:MAXIMO_NOTAS]),
    ]


def _no_es_nuevo(fichero: dict, antes: dict, ajustes: str, volumenes: "dict[str, list]") -> bool:
    """Si algo que no se conocía pudo estar ahí sin que se viera."""
    ruta = fichero["ruta"]
    # En un volumen que ha faltado, viejo es de antes de la última vez que se vio.
    volumen = _volumen(ruta)
    visto, modo = antes.get("volumenes", {}).get(volumen, (antes["momento"], ""))
    es_viejo = fichero["cambio"] < visto
    # Alguien le ha dado permiso a Atalaya. Con «chmod -R» todo cambia de fecha, así que la fecha no dice nada.
    if any(motivo in CERRADAS and _bajo(ruta, nota) for nota, motivo in antes["notas"]):
        return True
    # Otro contenedor lo monta en otro sitio, y ahora se mira de otra forma: lo que ya estaba no se había visto.
    if es_viejo and modo and volumenes.get(volumen, (0, modo))[1] != modo:
        return True
    vigilada = any(_bajo(ruta, carpeta) for carpeta in antes["carpetas"])
    if ajustes != antes["ajustes"]:
        return es_viejo or not vigilada
    no_cabian = antes["enlaces_incompletos" if fichero["que"] == "enlace" else "incompleta"]
    a_medias = any(motivo == "tope" and _bajo(ruta, nota) for nota, motivo in antes["notas"])
    return es_viejo and (no_cabian or a_medias)


def _ha_dejado_de_verse(ruta: str, motivo: str, antes: dict, topes: dict) -> bool:
    """Si es una forma nueva de esconder algo en un sitio que hasta ahora se miraba."""
    if motivo not in CAMBIO or [ruta, motivo] in antes["notas"]:
        return False
    if motivo == "tope":
        return ruta not in topes
    if any(_bajo(carpeta, ruta) for carpeta in antes["carpetas"]):  # la carpeta vigilada, o una de encima
        return True
    # Dentro de una vigilada. Hay webs que las crean siempre sin permiso para los demás: si ya las había, no dice nada.
    return motivo == "permiso" and any(
        _bajo(ruta, carpeta) and not any(m == "permiso" and _bajo(nota, carpeta) for nota, m in antes["notas"])
        for carpeta in antes["carpetas"]
    )


def _apuntar_dia(nuevo: dict, sin_permiso: "list[str]", cuantos: int, ya_estaban: "dict[str, int]", estado: dict,
                 momento: datetime) -> None:
    dia = estados.dia(estado, momento.date().isoformat())
    previos, antes = dia["subidas"].get("nuevos", 0), dia["subidas"].get("ya_estaban")
    de_volumenes = {**(antes if isinstance(antes, dict) else {}), **ya_estaban}
    dia["subidas"] = {
        "carpetas": nuevo["cuantas_carpetas"], "ficheros": nuevo["cuantos"], "parcial": nuevo["parcial"],
        "nuevos": (previos if type(previos) is int else 0) + cuantos, "sin_ver": sin_permiso[:MAXIMO_EN_PARTE],
    }
    if de_volumenes:  # los ficheros de los volúmenes que se han visto hoy por primera vez
        dia["subidas"]["ya_estaban"] = dict(list(de_volumenes.items())[:MAXIMO_VOLUMENES])


def callar(estado: dict, eventos: "list[Evento]") -> None:
    """Guarda los eventos cuyo aviso no ha salido (la salida estaba llena), para la pasada siguiente."""
    if eventos and isinstance(estado["subidas"], dict):
        guardar = eventos[:MAXIMO_EVENTOS + MAXIMO_NOTAS]
        estado["subidas"]["callados"] = [[e.momento.isoformat(), dict(e.datos)] for e in guardar]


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
