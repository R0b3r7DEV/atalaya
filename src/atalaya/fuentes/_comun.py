"""Piezas comunes a las fuentes. No es un módulo (empieza por «_»: el cargador no lo carga)."""

import ipaddress

from atalaya.nucleo.contratos import Contexto


def pais(ip: str, contexto: Contexto) -> "str | None":
    """El país de una IP, o None si no es una IP. La IP se queda en la fuente: el Evento solo lleva el país (R16)."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    return contexto.pais(ip)
