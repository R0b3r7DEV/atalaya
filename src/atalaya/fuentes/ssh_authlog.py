"""SSH en /var/log/auth.log (rsyslog): entradas con éxito e intentos fallidos.

Formatos de fecha: el de rsyslog moderno (2026-12-28T10:00:00.123456+01:00, Debian 12+ y Ubuntu 24.04+) y el
tradicional (Dec 28 10:00:00), que no lleva año ni zona.

Cómo evita las líneas falsificadas (R3): el programa va en una posición fija («sshd[pid]:» o, desde OpenSSH 9.8,
«sshd-session[pid]:»). El mensaje se interpreta en _ssh.py, comparado entero.
"""

import re
from datetime import datetime, timedelta
from typing import Iterable, Iterator

from atalaya.nucleo.contratos import API, Contexto, Evento  # noqa: F401 - API es parte del contrato

from . import _ssh

NOMBRE = "ssh_authlog"
OPCIONES: dict = {}

_MESES = {m: i for i, m in enumerate(("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec").split(), start=1)}
_CABECERA = r" \S{1,255} (?:sshd|sshd-session)\[\d{1,10}\]: "
_MODERNA = re.compile(
    r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|[+-]\d\d:\d\d)" + _CABECERA + r"(.*)"
)
_TRADICIONAL = re.compile(r"([A-Z][a-z]{2}) ([ \d]\d) (\d\d:\d\d:\d\d)" + _CABECERA + r"(.*)")


def _momento(linea: str, contexto: Contexto) -> "tuple[datetime, str] | None":
    if coincide := _MODERNA.fullmatch(linea):
        fecha, fraccion, zona, mensaje = coincide.groups()
        fraccion = (fraccion or "")[:7]  # Python 3.11 solo admite microsegundos
        zona = "+00:00" if zona == "Z" else zona
        try:
            return datetime.fromisoformat(fecha + fraccion + zona), mensaje
        except ValueError:
            return None
    if coincide := _TRADICIONAL.fullmatch(linea):
        mes, dia, hora, mensaje = coincide.groups()
        if mes not in _MESES:
            return None
        ahora = contexto.ahora()
        try:
            momento = datetime.strptime(f"{ahora.year}-{_MESES[mes]:02d}-{int(dia):02d} {hora}", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
        momento = momento.replace(tzinfo=ahora.tzinfo)
        if momento > ahora + timedelta(days=1):  # una línea de diciembre leída en enero es del año anterior
            momento = momento.replace(year=ahora.year - 1)
        return momento, mensaje
    return None


def leer(lineas: Iterable[str], opciones: dict, contexto: Contexto) -> Iterator[Evento]:
    for linea in lineas:
        resultado = _momento(linea, contexto)
        if resultado is None:
            continue
        momento, mensaje = resultado
        yield from _ssh.eventos(mensaje, momento, NOMBRE, contexto)
