"""Los intentos fallidos de sudo y su, del journal (ADR 0023). Quien entra por la web los prueba para llegar a root.

Cómo evita los registros falsificados (R3): _COMM no basta, porque cualquiera puede lanzar un programa suyo con el
nombre «sudo». Por eso el _UID, que lo pone el núcleo, tiene que ser el del usuario del que habla el mensaje (o 0). Así
una cuenta solo puede mentir sobre ella misma, nunca acusar a otra. Las copias que van a la salida del programa
(_TRANSPORT=stdout) y las líneas de PAM no cuentan: serían el mismo intento dos veces.

Del mensaje solo sale el usuario. La orden que quería lanzar puede llevar contraseñas y se queda aquí.

Lo que no se ve: «sudo -n» y sudo-rs, el sudo de Ubuntu 26.04, no apuntan los intentos fallidos. su sí, en todos.
"""

import json
import re
from datetime import datetime, timezone
from typing import Iterable, Iterator

from atalaya.nucleo.contratos import API, Contexto, Evento  # noqa: F401 - API es parte del contrato

NOMBRE = "sudo_journald"
OPCIONES: dict = {}

_USUARIO = r"([a-z_][a-z0-9_.-]{0,31}\$?)"
_MENSAJES = {
    "sudo": re.compile(
        rf" {{0,32}}{_USUARIO} : (?:user NOT in sudoers|command not allowed|\d{{1,3}} incorrect password attempts?)"
        r" ; [A-Z]{1,20}=.*", re.S),
    "su": re.compile(rf"FAILED SU \(to [^\s()]{{1,64}}\) {_USUARIO} on [^\s()]{{1,64}}"),
}
_NUMERO = re.compile(r"\d{1,10}")
_MICROSEGUNDOS = re.compile(r"\d{1,20}")


def leer(lineas: Iterable[str], opciones: dict, contexto: Contexto) -> Iterator[Evento]:
    zona = contexto.ahora().tzinfo
    for linea in lineas:
        try:
            registro = json.loads(linea)
        except (ValueError, RecursionError):
            continue
        if not isinstance(registro, dict) or registro.get("_TRANSPORT") != "syslog":
            continue
        programa, mensaje = registro.get("_COMM"), registro.get("MESSAGE")
        uid, tiempo = registro.get("_UID"), registro.get("__REALTIME_TIMESTAMP")
        if (
            not isinstance(programa, str) or programa not in _MENSAJES
            or not isinstance(mensaje, str)  # si no es texto válido, journalctl lo da como lista de bytes
            or not isinstance(uid, str) or not _NUMERO.fullmatch(uid)
            or not isinstance(tiempo, str) or not _MICROSEGUNDOS.fullmatch(tiempo)
        ):
            continue
        fallo = _MENSAJES[programa].fullmatch(mensaje)
        if not fallo or not contexto.usuario_existe(fallo[1]):  # R8
            continue
        if int(uid) not in (0, contexto.uid_de(fallo[1])):
            continue
        try:
            momento = datetime.fromtimestamp(int(tiempo) / 1_000_000, tz=timezone.utc).astimezone(zona)
        except (OverflowError, OSError, ValueError):
            continue
        yield Evento("sudo.fallo", momento, NOMBRE, {"usuario": fallo[1], "programa": programa})
