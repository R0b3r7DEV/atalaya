"""Mensajes de sshd, comunes a las fuentes de SSH (ssh_authlog y ssh_journald).

No es un módulo (empieza por «_»: el cargador no lo carga). Recibe solo el mensaje, sin la cabecera: cada fuente se
encarga de comprobar antes, por posición fija o por los campos de journald, que la línea es de sshd (R3).

Cómo evita las líneas falsificadas (R3): el mensaje se compara entero, anclado al principio y al final. Lo que
escribe el atacante (el usuario) va en medio, y la IP se toma del final: un usuario como «x from 1.2.3.4 port 1
ssh2» no cambia la IP.
"""

import ipaddress
import re
from datetime import datetime
from typing import Iterator

from atalaya.nucleo.contratos import Contexto, Evento

_FIN = r" from (\S{1,45}) port \d{1,5}"
_ACEPTADA = re.compile(
    r"Accepted (publickey|password|keyboard-interactive/pam|hostbased|gssapi-with-mic) for (\S{1,64})"
    + _FIN
    + r" ssh2(?:: [A-Z0-9-]{2,20} (SHA256:[A-Za-z0-9+/]{43}))?"
)
_FALLO = re.compile(r"Failed (password|publickey|keyboard-interactive/pam|none) for (\S{1,64})" + _FIN + r" ssh2")
_INVALIDO = re.compile(r"Invalid user .{0,1024}" + _FIN)


def _pais(ip: str, contexto: Contexto) -> "str | None":
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    return contexto.pais(ip)  # la IP se queda aquí: el Evento solo lleva el país (R16)


def eventos(mensaje: str, momento: datetime, fuente: str, contexto: Contexto) -> Iterator[Evento]:
    """Los eventos de un mensaje de sshd (como mucho uno)."""
    if coincide := _ACEPTADA.fullmatch(mensaje):
        metodo, usuario, ip, clave = coincide.groups()
        pais = _pais(ip, contexto)
        if pais is not None:
            datos = {"usuario": usuario, "metodo": metodo}
            if clave:
                datos["clave"] = clave
            yield Evento("ssh.entrada", momento, fuente, datos, pais)
    elif coincide := _FALLO.fullmatch(mensaje):
        metodo, usuario, ip = coincide.groups()
        pais = _pais(ip, contexto)
        if pais is not None and contexto.usuario_existe(usuario):
            yield Evento("ssh.fallo", momento, fuente, {"usuario": usuario, "existe": 1, "metodo": metodo}, pais)
        # «Failed … for invalid user …» no se cuenta aquí: ya se contó en su mensaje «Invalid user».
    elif coincide := _INVALIDO.fullmatch(mensaje):
        pais = _pais(coincide.group(1), contexto)
        if pais is not None:
            # R8: el nombre no se guarda. A veces es una contraseña escrita en el campo equivocado.
            yield Evento("ssh.fallo", momento, fuente, {"existe": 0, "metodo": "usuario"}, pais)
