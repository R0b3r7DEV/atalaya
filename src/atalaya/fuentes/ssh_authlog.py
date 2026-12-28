"""SSH en /var/log/auth.log (rsyslog): entradas con éxito e intentos fallidos.

Formatos de fecha: el de rsyslog moderno (2026-12-28T10:00:00.123456+01:00, Debian 12+ y Ubuntu 24.04+) y el
tradicional (Dec 28 10:00:00), que no lleva año ni zona.

Cómo evita las líneas falsificadas (R3): el programa va en una posición fija («sshd[pid]:» o, desde OpenSSH 9.8,
«sshd-session[pid]:») y el mensaje se compara entero, anclado al principio y al final. Lo que escribe el atacante
(el usuario) va en medio, y la IP se toma del final: un usuario como «x from 1.2.3.4 port 1 ssh2» no cambia la IP.
"""

import ipaddress
import re
from datetime import datetime, timedelta
from typing import Iterable, Iterator

from atalaya.nucleo.contratos import API, Contexto, Evento  # noqa: F401 - API es parte del contrato

NOMBRE = "ssh_authlog"
OPCIONES: dict = {}

_MESES = {m: i for i, m in enumerate(("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec").split(), start=1)}
_CABECERA = r" \S{1,255} (?:sshd|sshd-session)\[\d{1,10}\]: "
_MODERNA = re.compile(
    r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|[+-]\d\d:\d\d)" + _CABECERA + r"(.*)"
)
_TRADICIONAL = re.compile(r"([A-Z][a-z]{2}) ([ \d]\d) (\d\d:\d\d:\d\d)" + _CABECERA + r"(.*)")

_FIN = r" from (\S{1,45}) port \d{1,5}"
_ACEPTADA = re.compile(
    r"Accepted (publickey|password|keyboard-interactive/pam|hostbased|gssapi-with-mic) for (\S{1,64})"
    + _FIN
    + r" ssh2(?:: [A-Z0-9-]{2,20} (SHA256:[A-Za-z0-9+/]{43}))?"
)
_FALLO = re.compile(r"Failed (password|publickey|keyboard-interactive/pam|none) for (\S{1,64})" + _FIN + r" ssh2")
_INVALIDO = re.compile(r"Invalid user .{0,1024}" + _FIN)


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


def _pais(ip: str, contexto: Contexto) -> "str | None":
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    return contexto.pais(ip)  # la IP se queda aquí: el Evento solo lleva el país (R16)


def leer(lineas: Iterable[str], opciones: dict, contexto: Contexto) -> Iterator[Evento]:
    for linea in lineas:
        resultado = _momento(linea, contexto)
        if resultado is None:
            continue
        momento, mensaje = resultado
        if coincide := _ACEPTADA.fullmatch(mensaje):
            metodo, usuario, ip, clave = coincide.groups()
            pais = _pais(ip, contexto)
            if pais is not None:
                datos = {"usuario": usuario, "metodo": metodo}
                if clave:
                    datos["clave"] = clave
                yield Evento("ssh.entrada", momento, NOMBRE, datos, pais)
        elif coincide := _FALLO.fullmatch(mensaje):
            metodo, usuario, ip = coincide.groups()
            pais = _pais(ip, contexto)
            if pais is not None and contexto.usuario_existe(usuario):
                yield Evento("ssh.fallo", momento, NOMBRE, {"usuario": usuario, "existe": 1, "metodo": metodo}, pais)
            # «Failed … for invalid user …» no se cuenta aquí: ya se contó en su línea «Invalid user».
        elif coincide := _INVALIDO.fullmatch(mensaje):
            pais = _pais(coincide.group(1), contexto)
            if pais is not None:
                # R8: el nombre no se guarda. A veces es una contraseña escrita en el campo equivocado.
                yield Evento("ssh.fallo", momento, NOMBRE, {"existe": 0, "metodo": "usuario"}, pais)
