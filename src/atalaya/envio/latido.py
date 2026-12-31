"""El latido: una visita por minuto a un servicio de fuera, solo si Atalaya vigila de verdad (ADR 0022).

Si algo falla se calla, y entonces avisa el servicio. Por qué se ha callado queda en envio/latido.json, para «comprobar»
y «probar-latido». La dirección no se guarda ni se enseña.
"""

import copy
import json
import os
import time
from datetime import datetime, timezone
from typing import Callable

from atalaya.nucleo import systemd
from atalaya.nucleo.config import ErrorConfiguracion
from atalaya.nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces, escribir_atomico, leer_seguro
from atalaya.nucleo.texto import limpiar

from . import buzon, visita
from . import estado as estados
from . import pasada as envio

FICHERO = "latido.json"
MAXIMO = 4096
MAXIMO_TEXTO = 300
# Segundos sin acabar una pasada para darla por parada. «procesos» pasa cada hora; las demás, cada minuto.
LIMITES = {"recoger": 600, "sistema": 600, "procesos": 7200, "analizar": 600}
CORREO_PARADO = 3600
CORTADA = "la visita se cortó a medias, sin respuesta del servicio"
PROPIEDADES = ("ActiveState", "Result", "ActiveEnterTimestampMonotonic", "InactiveExitTimestampMonotonic",
               "ExecMainExitTimestampMonotonic")
VACIO = {
    "ultimo": 0,       # el último que el servicio apuntó
    "motivo": "",      # por qué no se ha latido esta vez; vacío si sí
    "respuesta": "",   # lo que contestó el servicio
    "intento": 0,      # la última vez que se ha mirado, se haya latido o no
    "fallidas": [],    # partes cuya última pasada acabó mal
}


def vale(valor: object) -> bool:
    return (
        isinstance(valor, dict) and set(valor) == set(VACIO)
        and all(type(valor[clave]) is type(defecto) for clave, defecto in VACIO.items())
        and all(0 <= valor[c] < estados.MAXIMO_NUMERO for c in ("ultimo", "intento"))
        and len(valor["fallidas"]) <= len(LIMITES) and all(isinstance(f, str) and f in LIMITES for f in valor["fallidas"])
    )


def leer(carpeta: str) -> dict:
    try:
        valor = json.loads(leer_seguro(os.path.join(carpeta, FICHERO), MAXIMO).datos)
    except (OSError, FicheroInseguro, ValueError, RecursionError):
        valor = None
    if not vale(valor):
        return copy.deepcopy(VACIO)
    return {**valor, "motivo": limpiar(valor["motivo"], MAXIMO_TEXTO), "respuesta": limpiar(valor["respuesta"], 100)}


def guardar(carpeta: str, estado: dict) -> None:
    escribir_atomico(os.path.join(carpeta, FICHERO), (json.dumps(estado, indent=1) + "\n").encode("ascii"), 0o600)


def _apuntar(carpeta: str, estado: dict) -> None:
    try:
        guardar(carpeta, estado)
    except OSError:
        pass  # sin sitio en el disco se late igual: el latido no depende de poder apuntarlo


def preguntar() -> "dict[str, dict[str, str]] | None":
    return systemd.propiedades([f"atalaya-{parte}.{tipo}" for parte in LIMITES for tipo in ("timer", "service")],
                               PROPIEDADES)


def _numero(propiedades: dict, nombre: str) -> int:
    valor = propiedades.get(nombre, "")
    return int(valor) if valor.isdecimal() else 0


def _de_una(parte: str, propiedades: dict, reloj: int, fallida: bool) -> "tuple[str, bool]":
    """Qué le pasa a una parte, y si su última pasada acabó mal. Los tiempos, en microsegundos desde el arranque."""
    temporizador = propiedades.get(f"atalaya-{parte}.timer", {})
    servicio = propiedades.get(f"atalaya-{parte}.service", {})
    if temporizador.get("ActiveState") != "active":
        return f"atalaya-{parte}.timer está parado", fallida
    if not {"ActiveState", "Result", "ExecMainExitTimestampMonotonic"} <= set(servicio):
        return f"systemd no dice cómo está atalaya-{parte}", fallida
    acabo = _numero(servicio, "ExecMainExitTimestampMonotonic")
    en_marcha = servicio["ActiveState"] in ("activating", "active", "deactivating")
    # Mientras corre, systemd dice «success» aunque la anterior fallara: vale lo apuntado.
    if not en_marcha:
        fallida = servicio["Result"] != "success"
    if fallida:
        return f"la última pasada de atalaya-{parte} falló", True
    desde = _numero(servicio, "InactiveExitTimestampMonotonic") if en_marcha else max(
        acabo, _numero(temporizador, "ActiveEnterTimestampMonotonic"))
    if reloj - desde > LIMITES[parte] * 1_000_000:
        return f"atalaya-{parte} lleva más de {LIMITES[parte] // 60} minutos sin acabar una pasada", False
    return "", False


def problemas(propiedades: "dict | None", reloj: int, fallidas: "set[str]") -> "tuple[list[str], set[str]]":
    """Lo que va mal, y las partes cuya última pasada acabó mal."""
    if propiedades is None:
        return ["systemd no contesta"], fallidas
    motivos, mal = [], set()
    for parte in LIMITES:
        motivo, fallida = _de_una(parte, propiedades, reloj, parte in fallidas)
        if motivo:
            motivos.append(motivo)
        if fallida:
            mal.add(parte)
    return motivos, mal


def correo_parado(salida_fd: int, ahora: float) -> bool:
    """Si hay un mensaje esperando desde hace más de una hora. Solo mira nombres y fechas."""
    for nombre in os.listdir(salida_fd):
        if not buzon.NOMBRE.fullmatch(nombre):
            continue
        try:
            if ahora - os.stat(nombre, dir_fd=salida_fd, follow_symlinks=False).st_mtime > CORREO_PARADO:
                return True
        except OSError:
            continue  # lo acaba de mandar el envío
    return False


def _del_correo(carpeta_config: str, datos: str, ahora: float, dueno: int, hasta: str) -> "list[str]":
    try:
        if envio.leer_config(carpeta_config, dueno, hasta) is None:
            return []
        fd = abrir_carpeta_sin_enlaces(os.path.join(datos, "salida"))
    except ErrorConfiguracion:
        return ["la configuración tiene errores: sudo atalaya config"]
    except (OSError, FicheroInseguro):
        return ["no se puede mirar si el correo sale"]
    except Exception as error:  # noqa: BLE001 - una salida de un tercero que no carga
        return [f"la salida configurada no carga ({type(error).__name__})"]
    try:
        return ["hay avisos que llevan más de una hora sin salir por correo"] if correo_parado(fd, ahora) else []
    finally:
        os.close(fd)


def pasada(carpeta_config: str, datos: str, direccion: str, *, ahora: "datetime | None" = None,
           reloj: "int | None" = None, preguntar: Callable = preguntar, visitar: Callable = visita.visitar,
           dueno_config: int = 0, hasta: str = "/") -> "tuple[bool, str]":
    """Si ha latido, y lo que contestó el servicio o por qué no."""
    segundos = int((ahora or datetime.now(timezone.utc)).timestamp())
    if reloj is None:
        reloj = time.clock_gettime_ns(time.CLOCK_MONOTONIC) // 1000
    propia = os.path.join(datos, "envio")
    estado = leer(propia)
    motivos, fallidas = problemas(preguntar(), reloj, set(estado["fallidas"]))
    motivos += _del_correo(carpeta_config, datos, segundos, dueno_config, hasta)
    respuesta = ""
    if not motivos:
        # Antes de visitar: si systemd corta la pasada, el motivo ya está.
        _apuntar(propia, {**estado, "motivo": CORTADA, "respuesta": "", "fallidas": sorted(fallidas), "intento": segundos})
        try:
            respuesta = visitar(direccion)
        except visita.NoVisitado as error:
            motivos = [str(error)]
        except Exception as error:  # noqa: BLE001 - su texto podría llevar la dirección
            motivos = [f"la visita ha fallado ({type(error).__name__})"]
    motivo = limpiar("; ".join(motivos), MAXIMO_TEXTO)
    estado.update(motivo=motivo, respuesta=respuesta, fallidas=sorted(fallidas), intento=segundos)
    if not motivo:
        estado["ultimo"] = segundos
    _apuntar(propia, estado)
    return not motivo, motivo or respuesta
