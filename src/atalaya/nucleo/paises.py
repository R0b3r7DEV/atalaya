"""El país de una IP, en local y sin red (R16, ADR 0008).

El analizador no tiene red: lee un índice binario que deja `atalaya paises` a partir de la base gratuita DB-IP Lite
(CC BY 4.0). La IP se busca en memoria y solo sale de aquí el código del país.

Formato del índice (versión 1, enteros en little endian):

  CABECERA (16 bytes) | n4, n6 (uint32) | nc (uint16) | nc códigos de 2 letras ASCII
  IPv4: n4 inicios (uint32) | n4 finales (uint32) | n4 índices de código (uint16)
  IPv6: n6 inicios (2 × uint64: alto y bajo) | n6 finales (igual) | n6 índices de código (uint16)

Los rangos van ordenados y sin solaparse; lo comprueba quien construye el índice (descarga_paises.py).
"""

import ipaddress
import os
import stat
import struct
import sys
from array import array
from dataclasses import dataclass

from .paises_es import NOMBRES

CABECERA = b"ATALAYA-PAIS-v1\n"
FICHERO = "paises.idx"
DESCONOCIDO = "ZZ"
ATRIBUCION = "Datos de país: DB-IP (db-ip.com), CC BY 4.0."
MAXIMO = 64 * 1024 * 1024
_CUENTAS = struct.Struct("<IIH")


class IndiceInvalido(ValueError):
    """El índice no tiene la forma de la versión 1."""


TAMANOS = {"I": 4, "Q": 8, "H": 2}


def _array(tipo: str, datos: bytes) -> array:
    valores = array(tipo)
    if valores.itemsize != TAMANOS[tipo]:  # pragma: no cover - en Linux de 64 bits siempre coinciden
        raise IndiceInvalido("esta máquina no tiene enteros del tamaño que usa el índice")
    valores.frombytes(datos)
    if sys.byteorder == "big":  # pragma: no cover - las máquinas de la ADR 0001 son little endian
        valores.byteswap()
    return valores


@dataclass
class Indice:
    codigos: list
    v4_inicio: array
    v4_fin: array
    v4_codigo: array
    v6_inicio_alto: array
    v6_inicio_bajo: array
    v6_fin_alto: array
    v6_fin_bajo: array
    v6_codigo: array

    @property
    def rangos(self) -> int:
        return len(self.v4_inicio) + len(self.v6_inicio_alto)

    def pais(self, ip: str) -> str:
        """Código ISO del país, o ZZ si no es una IP o no está en la base. Nunca lanza."""
        try:
            direccion = ipaddress.ip_address(str(ip).strip("[]").split("%", 1)[0])
        except ValueError:
            return DESCONOCIDO
        if direccion.version == 6 and direccion.ipv4_mapped:
            direccion = direccion.ipv4_mapped
        valor = int(direccion)
        if direccion.version == 4:
            i = _ultimo_menor_o_igual(lambda k: self.v4_inicio[k], len(self.v4_inicio), valor)
            if i >= 0 and valor <= self.v4_fin[i]:
                return self._codigo(self.v4_codigo[i])
            return DESCONOCIDO
        inicio = lambda k: (self.v6_inicio_alto[k] << 64) | self.v6_inicio_bajo[k]  # noqa: E731
        i = _ultimo_menor_o_igual(inicio, len(self.v6_inicio_alto), valor)
        if i >= 0 and valor <= (self.v6_fin_alto[i] << 64) | self.v6_fin_bajo[i]:
            return self._codigo(self.v6_codigo[i])
        return DESCONOCIDO

    def _codigo(self, indice: int) -> str:
        return self.codigos[indice] if indice < len(self.codigos) else DESCONOCIDO


def _ultimo_menor_o_igual(valor_en, n: int, buscado: int) -> int:
    """Búsqueda binaria: el último k con valor_en(k) <= buscado, o -1."""
    bajo, alto = 0, n
    while bajo < alto:
        medio = (bajo + alto) // 2
        if valor_en(medio) <= buscado:
            bajo = medio + 1
        else:
            alto = medio
    return bajo - 1


def desde_bytes(datos: bytes) -> Indice:
    if not datos.startswith(CABECERA) or len(datos) < len(CABECERA) + _CUENTAS.size:
        raise IndiceInvalido("no es un índice de países de la versión 1")
    n4, n6, nc = _CUENTAS.unpack_from(datos, len(CABECERA))
    posicion = len(CABECERA) + _CUENTAS.size
    esperado = posicion + 2 * nc + n4 * (4 + 4 + 2) + n6 * (16 + 16 + 2)
    if len(datos) != esperado:
        raise IndiceInvalido("el índice no tiene el tamaño que dice su cabecera")
    codigos = []
    for _ in range(nc):
        codigo = datos[posicion:posicion + 2].decode("ascii", "replace")
        codigos.append(codigo if codigo in NOMBRES else DESCONOCIDO)
        posicion += 2

    def tomar(tipo: str, cuantos: int, tamano: int) -> array:
        nonlocal posicion
        trozo = datos[posicion:posicion + cuantos * tamano]
        posicion += cuantos * tamano
        return _array(tipo, trozo)

    return Indice(
        codigos, tomar("I", n4, 4), tomar("I", n4, 4), tomar("H", n4, 2),
        tomar("Q", n6, 8), tomar("Q", n6, 8), tomar("Q", n6, 8), tomar("Q", n6, 8), tomar("H", n6, 2),
    )


def leer(carpeta: str) -> "Indice | None":
    """El índice de la carpeta, o None si no está o no vale (los avisos dirán ZZ y el parte lo contará)."""
    try:
        fd = os.open(os.path.join(carpeta, FICHERO), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        partes, leidos = [], 0
        while True:
            trozo = os.read(fd, 4 * 1024 * 1024)
            if not trozo:
                break
            leidos += len(trozo)
            if leidos > MAXIMO:
                return None
            partes.append(trozo)
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        return desde_bytes(b"".join(partes))
    except IndiceInvalido:
        return None


def nombre(codigo: str) -> str:
    """Nombre del país en español; «un país desconocido» si no se sabe."""
    if not codigo or codigo == DESCONOCIDO:
        return "un país desconocido"
    return NOMBRES.get(codigo, "un país desconocido")
