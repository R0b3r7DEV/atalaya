"""`atalaya paises`: descarga la base de países de DB-IP Lite y construye el índice del analizador (ADR 0008).

Es la única orden que sale a internet, aparte del envío. Corre como el usuario atalaya, una vez al mes y en su propia
unidad de systemd (H2), y solo puede escribir en su carpeta. El analizador, que no tiene red, solo lee el índice.

- La dirección es fija, del código (no de la configuración): https://download.db-ip.com/free/... del mes, o la del
  mes anterior si la de este todavía no ha salido.
- Solo HTTPS, con el certificado comprobado contra los del sistema, y ninguna redirección que no sea HTTPS.
- Límites en todo: 100 MB descargados, 1 GB descomprimidos (una bomba de gzip no llena la memoria) y 5 minutos.
- La base se valida entera (formato de cada línea, rangos ordenados y sin solaparse, más de 100 000) antes de
  sustituir a la anterior. Si algo falla, se sigue con la que había.
"""

import gzip
import io
import ipaddress
import os
import re
import ssl
import struct
import sys
import time
import urllib.error
import urllib.request
from array import array
from datetime import date, timedelta

from .nucleo import paises
from .nucleo.ficheros import escribir_atomico

DIRECCION = "https://download.db-ip.com/free/dbip-country-lite-{mes}.csv.gz"
AL_DIA = 20 * 86400  # una base más nueva que esto no se baja otra vez (el temporizador también salta al arrancar)
MAXIMO_DESCARGA = 100 * 1024 * 1024
MAXIMO_DESCOMPRIMIDO = 1024 * 1024 * 1024
MINIMO_RANGOS = 100_000
TIEMPO = 300
_LINEA = re.compile(r"([0-9a-f.:]{2,39}),([0-9a-f.:]{2,39}),([A-Z]{2})")


class BaseInvalida(Exception):
    """La base descargada no tiene la forma esperada: no se usa."""


class _SoloHttps(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        if not newurl.startswith("https://"):
            raise urllib.error.URLError(f"redirección a algo que no es HTTPS: {newurl[:80]}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def descargar(direccion: str, maximo: int = MAXIMO_DESCARGA) -> bytes:
    if not direccion.startswith("https://"):
        raise ValueError("solo HTTPS")
    abridor = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _SoloHttps()
    )
    peticion = urllib.request.Request(direccion, headers={"User-Agent": "atalaya"})
    # La dirección sale de DIRECCION, en el código, y solo con https:// (comprobado arriba).
    with abridor.open(peticion, timeout=TIEMPO) as respuesta:
        partes, leidos = [], 0
        while True:
            trozo = respuesta.read(1024 * 1024)
            if not trozo:
                return b"".join(partes)
            leidos += len(trozo)
            if leidos > maximo:
                raise BaseInvalida(f"la descarga pasa de {maximo // (1024 * 1024)} MB")
            partes.append(trozo)


def _clave(texto: str) -> "tuple[int, int]":
    direccion = ipaddress.ip_address(texto)
    return direccion.version, int(direccion)


def construir(comprimido: bytes, maximo: int = MAXIMO_DESCOMPRIMIDO, minimo: int = MINIMO_RANGOS) -> bytes:
    """Del CSV comprimido de DB-IP («inicio,fin,país» por línea) al índice de la versión 1. Lanza BaseInvalida."""
    # Por columnas y en arrays, no en tuplas: con 600 000 rangos, las tuplas de Python pasarían de 100 MB.
    v4 = [array("I"), array("I"), array("H")]                            # inicio, fin, código
    v6 = [array("Q"), array("Q"), array("Q"), array("Q"), array("H")]    # inicio alto, bajo, fin alto, bajo, código
    ultimo = {4: -1, 6: -1}
    codigos: dict[str, int] = {}
    mascara = (1 << 64) - 1
    leidos = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(comprimido)) as fichero:
            for numero, crudo in enumerate(fichero, 1):
                leidos += len(crudo)
                if leidos > maximo:
                    raise BaseInvalida("descomprimida pasa de 1 GB")
                linea = crudo.decode("ascii", "replace").rstrip("\n")
                coincide = _LINEA.fullmatch(linea)
                if not coincide:
                    raise BaseInvalida(f"la línea {numero} no tiene la forma «inicio,fin,país»")
                try:
                    inicio, fin = _clave(coincide.group(1)), _clave(coincide.group(2))
                except ValueError:
                    raise BaseInvalida(f"la línea {numero} no tiene direcciones válidas") from None
                if inicio[0] != fin[0] or inicio[1] > fin[1]:
                    raise BaseInvalida(f"la línea {numero} tiene un rango imposible")
                familia = inicio[0]
                if inicio[1] <= ultimo[familia]:
                    raise BaseInvalida(f"la línea {numero} no está ordenada o se solapa con la anterior")
                ultimo[familia] = fin[1]
                codigo = coincide.group(3) if coincide.group(3) in paises.NOMBRES else paises.DESCONOCIDO
                indice = codigos.setdefault(codigo, len(codigos))
                if familia == 4:
                    for columna, valor in zip(v4, (inicio[1], fin[1], indice)):
                        columna.append(valor)
                else:
                    valores = (inicio[1] >> 64, inicio[1] & mascara, fin[1] >> 64, fin[1] & mascara, indice)
                    for columna, valor in zip(v6, valores):
                        columna.append(valor)
    except (OSError, EOFError, gzip.BadGzipFile):
        raise BaseInvalida("no es un gzip válido") from None
    rangos = len(v4[0]) + len(v6[0])
    if rangos < minimo:
        raise BaseInvalida(f"solo tiene {rangos} rangos; se esperan más de {minimo}")
    for columna in v4 + v6:
        if columna.itemsize != paises.TAMANOS[columna.typecode]:  # pragma: no cover - en Linux de 64 bits, sí
            raise BaseInvalida("esta máquina no tiene enteros del tamaño que usa el índice")
        if sys.byteorder == "big":  # pragma: no cover - las máquinas de la ADR 0001 son little endian
            columna.byteswap()
    cabecera = paises.CABECERA + struct.pack("<IIH", len(v4[0]), len(v6[0]), len(codigos))
    return b"".join([cabecera, "".join(codigos).encode("ascii"), *(columna.tobytes() for columna in v4 + v6)])


def meses(hoy: date) -> list[str]:
    """El mes de hoy y el anterior (la base del mes sale unos días después de empezar)."""
    anterior = hoy.replace(day=1) - timedelta(days=1)
    return [hoy.strftime("%Y-%m"), anterior.strftime("%Y-%m")]


def al_dia(carpeta: str, ahora: "float | None" = None) -> bool:
    """Si ya hay un índice que vale y tiene menos de 20 días: entonces no hace falta bajar otro."""
    ahora = time.time() if ahora is None else ahora
    try:
        edad = ahora - os.stat(os.path.join(carpeta, paises.FICHERO), follow_symlinks=False).st_mtime
    except OSError:
        return False
    return 0 <= edad < AL_DIA and paises.leer(carpeta) is not None


def actualizar(carpeta: str, hoy: "date | None" = None, descargar=descargar) -> "tuple[str, int]":
    """Descarga, valida y deja el índice en «carpeta». Devuelve (mes, rangos). Lanza BaseInvalida u OSError."""
    errores = []
    for mes in meses(hoy or date.today()):
        try:
            comprimido = descargar(DIRECCION.format(mes=mes))
        except (urllib.error.URLError, OSError, BaseInvalida, ValueError) as error:
            if isinstance(error, urllib.error.HTTPError):
                error.close()  # lleva dentro la respuesta del servidor, con su conexión abierta
            errores.append(f"{mes}: {getattr(error, 'reason', error)}")
            continue
        indice = construir(comprimido, MAXIMO_DESCOMPRIMIDO, MINIMO_RANGOS)
        escribir_atomico(os.path.join(carpeta, paises.FICHERO), indice, 0o644)
        return mes, paises.desde_bytes(indice).rangos
    raise BaseInvalida("no se ha podido descargar la base de este mes ni la del anterior (" + "; ".join(errores) + ")")
