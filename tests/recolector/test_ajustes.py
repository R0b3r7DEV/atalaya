"""La sección [web] que lee el recolector (ADR 0023). No carga ningún módulo para validarla (R19)."""

import os

from atalaya.nucleo.config import ErrorConfiguracion
from atalaya.recolector import ajustes
from tests.ayuda import ConCarpeta
from tests.nucleo.test_config import PUERTOS


class Web(ConCarpeta):
    def leer(self, texto=""):
        self.escribir("conf/atalaya.conf", texto)
        return ajustes.leer_todo(os.path.join(self.carpeta, "conf"), self.yo, self.carpeta).web

    def test_por_defecto(self):
        self.assertEqual(self.leer(), ajustes.Web(True, (), frozenset(PUERTOS)))
        self.assertEqual(ajustes.Web(), self.leer())

    def test_configurada(self):
        self.assertEqual(self.leer("[web]\nactiva = no\nservicios = app.service\npuertos_normales = 443, 443, 8443\n"),
                         ajustes.Web(False, ("app.service",), frozenset({443, 8443})))

    def test_lista_de_puertos_vacia(self):
        self.assertEqual(self.leer("[web]\npuertos_normales =\n").puertos_normales, frozenset())

    def test_r21_errores_con_su_linea(self):
        for raro in ("servicios = ../x", "puertos_normales = 70000", "otra = 1"):
            with self.subTest(raro=raro), self.assertRaisesRegex(ErrorConfiguracion, "atalaya.conf:2"):
                self.leer(f"[web]\n{raro}\n")

    def test_r19_las_opciones_de_la_regla_no_las_mira(self):
        self.assertEqual(self.leer("[regla.acceso_web]\nlo_que_sea = 1\n"), ajustes.Web())
