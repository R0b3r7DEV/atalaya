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
                         ajustes.Web(False, ("app.service",), frozenset({443, 8443}), subidas=False))

    def test_subidas(self):
        leida = self.leer("[web]\nsubidas = no\nsubidas_cada = 1h\ncarpetas_subidas = /home/ana/web/fotos, /srv/a b\n")
        self.assertEqual((leida.subidas, leida.subidas_cada, leida.carpetas_subidas),
                         (False, 3600, ("/home/ana/web/fotos", "/srv/a b")))
        self.assertEqual((self.leer().subidas, self.leer().subidas_cada, self.leer().carpetas_subidas), (True, 900, ()))

    def test_subidas_ignorar(self):
        self.assertEqual(self.leer("[web]\nsubidas_ignorar = /srv/d/files/php/twig/*, /srv/a b/x.php\n").subidas_ignorar,
                         ("/srv/d/files/php/twig/*", "/srv/a b/x.php"))

    def test_contenedores(self):
        self.assertEqual(self.leer().contenedores, ())
        self.assertEqual(self.leer("[web]\ncontenedores = tienda, api-*, *_web.1\n").contenedores,
                         ("tienda", "api-*", "*_web.1"))
        for malo in ("a b", "-tienda", "/tienda", "tienda:1", "a" * 129, ", ".join(f"c{n}" for n in range(21))):
            with self.subTest(malo=malo[:20]), self.assertRaises(ErrorConfiguracion):
                self.leer(f"[web]\ncontenedores = {malo}\n")

    def test_sin_mirar_la_web_tampoco_las_subidas(self):
        self.assertFalse(self.leer("[web]\nactiva = no\n").subidas)

    def test_lista_de_puertos_vacia(self):
        self.assertEqual(self.leer("[web]\npuertos_normales =\n").puertos_normales, frozenset())

    def test_r21_errores_con_su_linea(self):
        for raro in ("servicios = ../x", "puertos_normales = 70000", "otra = 1"):
            with self.subTest(raro=raro), self.assertRaisesRegex(ErrorConfiguracion, "atalaya.conf:2"):
                self.leer(f"[web]\n{raro}\n")

    def test_r19_las_opciones_de_la_regla_no_las_mira(self):
        self.assertEqual(self.leer("[regla.acceso_web]\nlo_que_sea = 1\n"), ajustes.Web())
