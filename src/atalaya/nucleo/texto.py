"""Texto que viene del atacante: cortarlo y limpiarlo antes de analizarlo o enseñarlo (R2, R4, R5).

Ninguna pieza muestra, guarda ni manda texto que no haya pasado por limpiar().
"""

import re
import unicodedata

# R2: ninguna línea se analiza entera si pasa de aquí. Las líneas reales de sshd o nginx caben de sobra.
MAXIMO_LINEA = 4096

# Caracteres invisibles que cambian cómo se ve el texto: los de dirección (los de «Trojan Source»), los de anchura
# cero y la marca de orden de bytes. No son de control (categoría Cc), pero engañan igual al que lee.
_INVISIBLES = frozenset(
    "\u061c\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2066\u2067\u2068\u2069\ufeff"
)


def cortar_linea(linea: bytes, maximo: int = MAXIMO_LINEA) -> str:
    """Convierte una línea en bruto en texto de como mucho «maximo» bytes, sin fallar con bytes inválidos."""
    return linea[:maximo].decode("utf-8", errors="replace")


def _visible(caracter: str) -> bool:
    if caracter in _INVISIBLES:
        return False
    # Cc: control (incluye ESC, \r, \n, DEL y los C1); Cs: sustitutos sueltos, que no son texto.
    return unicodedata.category(caracter) not in ("Cc", "Cs")


def limpiar(texto: str, maximo: int = 200) -> str:
    """Texto seguro para un correo, un registro o una terminal (R4, R5).

    Quita los caracteres de control y los invisibles, junta los espacios y corta a «maximo» caracteres, con «…» si
    sobraba. Los saltos de línea también se quitan: un campo nunca puede parecer dos líneas.
    """
    limpio = "".join(c if _visible(c) else " " for c in texto)
    limpio = re.sub(r"\s+", " ", limpio).strip()
    if len(limpio) > maximo:
        return limpio[: max(maximo - 1, 0)] + "…"
    return limpio
