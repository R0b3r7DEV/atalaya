"""fail2ban en su registro, /var/log/fail2ban.log (lo que traen Debian y Ubuntu): baneos, arranques y paradas.

Formato de cada línea (el de fail2ban.conf, igual en Debian 13 y Ubuntu 26.04):

    2026-12-29 09:58:10,248 fail2ban.actions        [584]: NOTICE  [sshd] Ban 203.0.113.7

La fecha va en hora local, sin zona: se le pone la zona de ahora.

Cómo evita las líneas falsificadas (R3): el fichero solo lo escribe fail2ban, que corre como root. Lo que viene del
atacante (la IP, y con loglevel DEBUG trozos de las líneas que fail2ban ha leído) va siempre en medio de una línea,
detrás de la cabecera que pone fail2ban. Por eso se comparan enteros, anclados al principio y al final, la cabecera
(fecha, el registrador fail2ban.actions, fail2ban.jail o fail2ban.server, el pid y el nivel) y el mensaje. La IP
tiene que ser una IP de verdad y no sale de la fuente: el evento solo lleva el país (R16).
"""

import re
from datetime import datetime
from typing import Iterable, Iterator

from atalaya.nucleo.contratos import API, Contexto, Evento  # noqa: F401 - API es parte del contrato

from ._comun import pais

NOMBRE = "fail2ban"
OPCIONES: dict = {}

JAULA = r"[A-Za-z0-9_.@-]{1,64}"
_LINEA = re.compile(
    r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d{3} fail2ban\.(actions|jail|server) {0,24}\[\d{1,10}\]: "
    r"(NOTICE|INFO) {1,4}(\S.{0,1023})"
)
_BANEO = re.compile(rf"\[({JAULA})\] (Ban|Restore Ban) (\S{{1,45}})")
_JAULA = re.compile(rf"Jail '({JAULA})' (started|stopped)")
_ARRANCA = re.compile(r"Starting Fail2ban v\d{1,3}(?:\.\d{1,4}){0,4}")
_PARA = "Exiting Fail2ban"
_CAMBIOS = {"started": "arranca", "stopped": "para"}


def _evento(registrador: str, nivel: str, mensaje: str, momento: datetime, contexto: Contexto) -> "Evento | None":
    if registrador == "actions" and nivel == "NOTICE":
        if coincide := _BANEO.fullmatch(mensaje):
            jaula, accion, ip = coincide.groups()
            codigo = pais(ip, contexto)
            if codigo is not None:
                restaurado = 1 if accion == "Restore Ban" else 0
                return Evento("fail2ban.baneo", momento, NOMBRE, {"jaula": jaula, "restaurado": restaurado}, codigo)
    elif registrador == "jail" and nivel == "INFO":
        if coincide := _JAULA.fullmatch(mensaje):
            jaula, cambio = coincide.groups()
            return Evento("fail2ban.estado", momento, NOMBRE, {"jaula": jaula, "cambio": _CAMBIOS[cambio]})
    elif registrador == "server" and nivel == "INFO":
        if _ARRANCA.fullmatch(mensaje):
            return Evento("fail2ban.estado", momento, NOMBRE, {"cambio": "arranca"})
        if mensaje == _PARA:
            return Evento("fail2ban.estado", momento, NOMBRE, {"cambio": "para"})
    return None


def leer(lineas: Iterable[str], opciones: dict, contexto: Contexto) -> Iterator[Evento]:
    zona = contexto.ahora().tzinfo
    for linea in lineas:
        coincide = _LINEA.fullmatch(linea)
        if coincide is None:
            continue
        fecha, registrador, nivel, mensaje = coincide.groups()
        try:
            momento = datetime.strptime(fecha, "%Y-%m-%d %H:%M:%S").replace(tzinfo=zona)
        except ValueError:
            continue
        evento = _evento(registrador, nivel, mensaje, momento, contexto)
        if evento is not None:
            yield evento
