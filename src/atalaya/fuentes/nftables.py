"""Paquetes que apunta nftables (regla «log prefix "atalaya: "»), leídos del journal del núcleo (ADR 0010).

Atalaya no toca el cortafuegos (R20): la regla la pone el administrador, y solo cuenta lo que él decida apuntar.
Cada registro es un mensaje del núcleo como este (en una entrada journald con «unidad = kernel»):

    atalaya: IN=enp0s1 OUT= MAC=… SRC=198.51.100.9 DST=… LEN=60 … PROTO=TCP SPT=52816 DPT=23 WINDOW=64240 … SYN

Cómo evita los registros falsificados (R3): solo cuenta un registro si journald dice que viene del núcleo
(_TRANSPORT=kernel) con la facility 0 (kern). Lo que un programa escribe en /dev/kmsg, aunque sea root y ponga
«<0>», llega con la facility 1: el núcleo no deja usar la 0 desde fuera (probado en el laboratorio). Del paquete,
el atacante solo elige números (puertos, longitudes); los nombres de los campos los pone el núcleo. Se leen como
«CLAVE=valor» separados por espacios, sin expresiones regulares que puedan atascarse (R2).

La IP de origen no sale de la fuente: el evento solo lleva el país (R16). La de destino es la del servidor y no se
mira. Solo cuentan los paquetes que entran (IN= con una interfaz): los que salen tienen de origen el servidor.
"""

import json
import re
from datetime import datetime, timezone
from typing import Iterable, Iterator

from atalaya.nucleo.config import Opcion, Texto
from atalaya.nucleo.contratos import API, Contexto, Evento  # noqa: F401 - API es parte del contrato

from ._comun import pais

NOMBRE = "nftables"
OPCIONES = {
    "prefijo": Opcion(
        Texto(40, r"[A-Za-z0-9_.:-]{1,40}"), "atalaya:",
        "El «log prefix» de la regla de nftables, sin el espacio del final; solo cuentan los paquetes con él.",
    ),
}

_MICROSEGUNDOS = re.compile(r"\d{1,20}")
_PROTOCOLO = re.compile(r"[A-Za-z0-9]{1,10}")
_CON_PUERTO = ("tcp", "udp", "udplite", "sctp", "dccp")
MAXIMO_CAMPOS = 60
_USADOS = frozenset({"IN", "SRC", "PROTO", "DPT"})


def _campos(texto: str) -> "dict[str, str] | None":
    """«CLAVE=valor» separados por espacios. None si algo no tiene esa forma o hay demasiados."""
    campos: dict[str, str] = {}
    trozos = texto.split(" ", MAXIMO_CAMPOS)
    if len(trozos) > MAXIMO_CAMPOS:
        return None
    for trozo in trozos:
        clave, igual, valor = trozo.partition("=")
        if not igual:
            continue  # banderas sueltas: DF, SYN, ACK…
        if not (clave.isascii() and clave.isupper() and len(clave) <= 10):
            return None
        if clave in campos:
            # El núcleo repite alguno (LEN, en UDP: el del paquete IP y el de UDP). Los que se usan, nunca.
            if clave in _USADOS:
                return None
            continue
        campos[clave] = valor
    return campos


def _puerto(texto: "str | None") -> "int | None":
    if texto is None or not texto.isascii() or not texto.isdigit() or len(texto) > 5:
        return None
    numero = int(texto)
    return numero if 0 <= numero <= 65535 else None


def leer(lineas: Iterable[str], opciones: dict, contexto: Contexto) -> Iterator[Evento]:
    zona = contexto.ahora().tzinfo
    prefijo = opciones.get("prefijo", OPCIONES["prefijo"].por_defecto)
    for linea in lineas:
        try:
            registro = json.loads(linea)
        except (ValueError, RecursionError):
            continue
        if not isinstance(registro, dict):
            continue
        mensaje, tiempo = registro.get("MESSAGE"), registro.get("__REALTIME_TIMESTAMP")
        if (
            registro.get("_TRANSPORT") != "kernel"
            or registro.get("SYSLOG_FACILITY") != "0"
            or not isinstance(mensaje, str)
            or not mensaje.startswith(prefijo)
            or not isinstance(tiempo, str)
            or not _MICROSEGUNDOS.fullmatch(tiempo)
        ):
            continue
        resto = mensaje[len(prefijo):].strip(" ")
        if not resto.startswith("IN="):  # el núcleo siempre empieza por IN=; así «atalaya:x» no es «atalaya:»
            continue
        campos = _campos(resto)
        if campos is None or not campos.get("IN") or "SRC" not in campos:
            continue
        protocolo = campos.get("PROTO", "")
        if not _PROTOCOLO.fullmatch(protocolo):
            continue
        protocolo = protocolo.lower()
        datos: dict[str, "str | int"] = {"protocolo": protocolo}
        if protocolo in _CON_PUERTO:
            puerto = _puerto(campos.get("DPT"))
            if puerto is None:
                continue
            datos["puerto"] = puerto
        codigo = pais(campos["SRC"], contexto)
        if codigo is None:
            continue
        try:
            momento = datetime.fromtimestamp(int(tiempo) / 1_000_000, tz=timezone.utc).astimezone(zona)
        except (OverflowError, OSError, ValueError):
            continue
        yield Evento("nftables.paquete", momento, NOMBRE, datos, codigo)
