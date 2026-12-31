"""Recoger de journald con journalctl, sin interpretar los mensajes (R1, ADR 0005).

- Ruta fija, argumentos en lista y sin intérprete de órdenes. Cada opción va como «--opción=valor», así un valor
  nunca se toma por otra opción. La única excepción son los filtros de FILTROS, que son fijos, del código, y no salen
  de la configuración.
- «unidad = kernel» no es una unidad: son los mensajes del núcleo (los que apunta nftables con «log», ADR 0010).
  «unidad = sudo» tampoco: es lo que apuntan sudo y su, los lance quien los lance (ADR 0023).
- Entorno mínimo, sin heredar nada: sin paginador, sin colores, con un límite de tiempo.
- El cursor se guarda después del lote, como la posición de los ficheros: journalctl escribe en una copia
  (<cursor>.nuevo) y la pasada la hace buena con os.replace cuando el lote ya está en la carpeta compartida.
- La primera vez, «--lines=1» solo para dejar el cursor al final (empezar por el final, como con los ficheros).
- Si no hay cursor pero ya hubo una primera vez, se sigue desde ella con «--since». journalctl no lo admite junto a
  «--cursor-file», así que el cursor sale de la última línea. Es la única que se abre, solo para leer __CURSOR, que
  pone journald, y solo vale si tiene su forma.
- R6: lo que pasa del límite se cuenta y se descarta, pero journalctl termina y el cursor avanza: no se atasca.
"""

import json
import os
import re
import selectors
import subprocess
import time
from dataclasses import dataclass, field

from atalaya.nucleo.ficheros import escribir_atomico, leer_seguro
from atalaya.nucleo.texto import limpiar

JOURNALCTL = "/usr/bin/journalctl"
# __REALTIME_TIMESTAMP y __CURSOR salen siempre.
CAMPOS = "MESSAGE,_COMM,_UID,_PID,_SYSTEMD_UNIT,_TRANSPORT,SYSLOG_FACILITY"
NUCLEO = "kernel"                    # el valor de «unidad» para los mensajes del núcleo
FILTRO_NUCLEO = "_TRANSPORT=kernel"  # fijo: lo que escribe un programa en /dev/kmsg también va, y lo separa la fuente
# Dos valores del mismo campo: journalctl da los registros que tienen uno u otro.
FILTROS = {NUCLEO: (FILTRO_NUCLEO,), "sudo": ("_COMM=sudo", "_COMM=su")}
TIEMPO_MAXIMO = 60
_FORMA_CURSOR = re.compile(r"[a-z0-9][a-z0-9=;]{0,299}")
ENTORNO = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TZ": "UTC",
    "SYSTEMD_PAGER": "",
    "SYSTEMD_COLORS": "0",
    "SYSTEMD_LOG_LEVEL": "warning",
}


@dataclass
class Leido:
    datos: bytes
    notas: list = field(default_factory=list)
    error: "str | None" = None  # si no es None, no se guarda el cursor nuevo


def _cursor(ruta: str) -> "bytes | None":
    try:
        return leer_seguro(ruta, 4096).datos
    except FileNotFoundError:
        return None


def leer_nuevo(
    unidad: str, cursor: str, inicio: "int | None", maximo: int, journalctl: str = JOURNALCTL
) -> Leido:
    """Lo nuevo de la unidad desde el cursor. journalctl deja el cursor nuevo en <cursor>.nuevo.

    inicio: segundos desde 1970 de la primera pasada; si se ha perdido el cursor, se sigue desde ahí sin perder nada.
    """
    nuevo = cursor + ".nuevo"
    previo = _cursor(cursor)
    try:
        os.unlink(nuevo)
    except FileNotFoundError:
        pass
    if previo is None and inicio is not None:
        return _sin_cursor(unidad, nuevo, inicio, maximo, journalctl)
    argumentos = [
        journalctl, "--no-pager", "--quiet", "--output=json", f"--output-fields={CAMPOS}",
        *FILTROS.get(unidad, (f"--unit={unidad}",)), f"--cursor-file={nuevo}",
    ]
    notas = []
    if previo is not None:
        escribir_atomico(nuevo, previo, 0o600)
    else:
        argumentos.append("--lines=1")
        notas.append("primera vez")
    datos, descartados, error = _ejecutar(argumentos, maximo)
    if error:
        return Leido(b"", notas, error)
    if previo is None:
        datos = b""  # solo servía para dejar el cursor al final
    if descartados:
        notas.append(f"descartados {descartados} bytes")
    return Leido(datos, notas)


def _sin_cursor(unidad: str, nuevo: str, inicio: int, maximo: int, journalctl: str) -> Leido:
    """Desde la primera pasada, cuando no hay cursor: en la primera no había nada (nadie había usado sudo) o se ha
    perdido. journalctl no admite --since con --cursor-file (systemd 257), así que el cursor sale de la última línea."""
    leido = leer_desde(unidad, inicio, maximo, journalctl)
    if leido.error:
        return Leido(b"", ["sin cursor"], leido.error)
    if not leido.datos:
        return Leido(b"", leido.notas)  # sin nota: un lote vacío cada minuto no sirve de nada
    try:
        cursor = json.loads(leido.datos.splitlines()[-1])["__CURSOR"]
        if not isinstance(cursor, str) or not _FORMA_CURSOR.fullmatch(cursor):
            raise ValueError("cursor")
    except (ValueError, KeyError, TypeError, RecursionError):
        return Leido(b"", ["sin cursor"], "la última línea no trae un cursor que valga")
    escribir_atomico(nuevo, cursor.encode("ascii") + b"\n", 0o600)
    # Lo que no cabía no se pierde: el cursor es el de la última línea que sí.
    return Leido(leido.datos, ["sin cursor", *(["cortado"] if leido.notas else [])])


def leer_desde(unidad: str, desde: int, maximo: int, journalctl: str = JOURNALCTL) -> Leido:
    """Lo de la unidad desde «desde» (segundos desde 1970), sin cursor: no deja nada escrito (`atalaya simular`)."""
    argumentos = [
        journalctl, "--no-pager", "--quiet", "--output=json", f"--output-fields={CAMPOS}",
        *FILTROS.get(unidad, (f"--unit={unidad}",)), f"--since=@{int(desde)}",
    ]
    datos, descartados, error = _ejecutar(argumentos, maximo)
    if error:
        return Leido(b"", [], error)
    return Leido(datos, [f"descartados {descartados} bytes"] if descartados else [])


def _ejecutar(argumentos: list, maximo: int) -> "tuple[bytes, int, str | None]":
    """Lanza journalctl y lee su salida con límite de bytes y de tiempo. Devuelve (datos, descartados, error)."""
    proceso = subprocess.Popen(  # noqa: S603 - ruta fija y argumentos en lista, sin intérprete de órdenes
        argumentos, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=ENTORNO, cwd="/", close_fds=True,
    )
    datos = bytearray()
    errores = bytearray()
    descartados = 0
    limite = time.monotonic() + TIEMPO_MAXIMO
    with selectors.DefaultSelector() as selector:
        selector.register(proceso.stdout, selectors.EVENT_READ)
        selector.register(proceso.stderr, selectors.EVENT_READ)
        try:
            while selector.get_map():
                queda = limite - time.monotonic()
                if queda <= 0:
                    proceso.kill()
                    proceso.wait()
                    return b"", 0, f"journalctl tardó más de {TIEMPO_MAXIMO} s"
                for clave, _ in selector.select(queda):
                    trozo = os.read(clave.fd, 65536)
                    if not trozo:
                        selector.unregister(clave.fileobj)
                    elif clave.fileobj is proceso.stdout:
                        cabe = max(maximo - len(datos), 0)
                        datos += trozo[:cabe]
                        descartados += len(trozo) - min(len(trozo), cabe)
                    elif len(errores) < 2048:
                        errores += trozo[: 2048 - len(errores)]
            codigo = proceso.wait(timeout=10)
        finally:
            if proceso.poll() is None:
                proceso.kill()
                proceso.wait()
            proceso.stdout.close()
            proceso.stderr.close()
    if codigo == 1 and not datos and not descartados and not errores:
        return b"", 0, None  # systemd 252 (Debian 12): con --cursor-file y ninguna entrada sale con 1, sin decir nada
    if codigo != 0:
        texto = limpiar(errores.decode("utf-8", errors="replace"), 300)
        return b"", 0, f"journalctl terminó con el código {codigo}: {texto}"
    if descartados and not datos.endswith(b"\n"):
        corte = datos.rfind(b"\n")
        descartados += len(datos) - (corte + 1)
        del datos[corte + 1 :]
    return bytes(datos), descartados, None
