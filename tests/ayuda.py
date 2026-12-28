"""Piezas comunes de las pruebas: un contexto falso y carpetas temporales seguras."""

import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from atalaya.nucleo.contratos import Contexto

MADRID = timezone(timedelta(hours=1))  # fija: los contenedores no siempre traen tzdata
AHORA = datetime(2026, 12, 28, 12, 0, 0, tzinfo=MADRID)
USUARIOS = {"root", "lab", "ana"}
PAISES = {"203.0.113.7": "ES", "198.51.100.9": "CN", "2001:db8::5": "DE"}


def contexto(ahora: datetime = AHORA) -> Contexto:
    return Contexto(
        ahora=lambda: ahora,
        pais=lambda ip: PAISES.get(ip, "ZZ"),
        usuario_existe=lambda nombre: nombre in USUARIOS,
        nombre_pais=lambda codigo: {"ES": "España", "CN": "China", "DE": "Alemania"}.get(codigo, codigo),
    )


class ConCarpeta(unittest.TestCase):
    """Cada prueba tiene una carpeta propia (0700). R11 se comprueba hasta ella, no hasta /tmp."""

    def setUp(self) -> None:
        self.carpeta = tempfile.mkdtemp(prefix="atalaya-prueba-")
        os.chmod(self.carpeta, 0o755)
        self.yo = os.getuid()
        self.addCleanup(shutil.rmtree, self.carpeta, ignore_errors=True)

    def escribir(self, relativa: str, texto: str, modo: int = 0o644) -> str:
        ruta = os.path.join(self.carpeta, relativa)
        os.makedirs(os.path.dirname(ruta), mode=0o755, exist_ok=True)
        with open(ruta, "w", encoding="utf-8") as fichero:
            fichero.write(texto)
        os.chmod(ruta, modo)
        return ruta
