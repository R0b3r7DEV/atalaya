"""SSH en journald: las líneas JSON que saca «journalctl --output=json» (Debian sin rsyslog, y cualquier sistema).

Cómo evita los registros falsificados (R3): solo cuenta un registro si lo dicen los campos que pone journald y que
el proceso que escribe no puede cambiar (los que empiezan por «_»): _COMM es sshd o sshd-session y _UID es 0. Un
usuario que mande al journal un mensaje que imita a sshd («logger», sd_journal_send) tiene otro _COMM u otro _UID.
El mensaje se interpreta en _ssh.py, comparado entero.

json.loads de una línea de 4 KB no puede tardar (no usa expresiones regulares), pero sí puede pasarse de recursión
con «[[[[…»: se captura y la línea se descarta.
"""

import json
import re
from datetime import datetime, timezone
from typing import Iterable, Iterator

from atalaya.nucleo.contratos import API, Contexto, Evento  # noqa: F401 - API es parte del contrato

from . import _ssh

NOMBRE = "ssh_journald"
OPCIONES: dict = {}

_PROGRAMAS = ("sshd", "sshd-session")
_UNIDAD = re.compile(r"[A-Za-z0-9@._-]{1,100}\.service")
_MICROSEGUNDOS = re.compile(r"\d{1,20}")


def leer(lineas: Iterable[str], opciones: dict, contexto: Contexto) -> Iterator[Evento]:
    zona = contexto.ahora().tzinfo
    for linea in lineas:
        try:
            registro = json.loads(linea)
        except (ValueError, RecursionError):
            continue
        if not isinstance(registro, dict):
            continue
        mensaje = registro.get("MESSAGE")
        unidad = registro.get("_SYSTEMD_UNIT")
        tiempo = registro.get("__REALTIME_TIMESTAMP")
        if (
            registro.get("_COMM") not in _PROGRAMAS
            or registro.get("_UID") != "0"
            or not isinstance(mensaje, str)  # si no es texto válido, journalctl lo da como lista de bytes
            or not isinstance(unidad, str)
            or not _UNIDAD.fullmatch(unidad)
            or not isinstance(tiempo, str)
            or not _MICROSEGUNDOS.fullmatch(tiempo)
        ):
            continue
        try:
            momento = datetime.fromtimestamp(int(tiempo) / 1_000_000, tz=timezone.utc).astimezone(zona)
        except (OverflowError, OSError, ValueError):
            continue
        yield from _ssh.eventos(mensaje, momento, NOMBRE, contexto)
