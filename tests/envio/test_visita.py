import os
import shutil
import ssl
import tempfile
import time
import unittest
from unittest import mock

from atalaya.envio import visita
from tests.envio.https_falso import HttpsFalso
from tests.salidas.smtp_falso import certificados

SECRETO = "direccion-de-mentira"


class Validar(unittest.TestCase):
    def test_buenas(self):
        for direccion in (f"https://hc-ping.com/{SECRETO}", f"https://latidos.ejemplo.org:8443/ping/{SECRETO}?rid=1"):
            visita.validar(direccion)

    def test_malas(self):
        for direccion in ("", "hola", f"http://hc-ping.com/{SECRETO}", f"https:///{SECRETO}", "https://hc-ping.com",
                          "https://hc-ping.com/", f"https://yo:clave@hc-ping.com/{SECRETO}", f"https://a.org/{SECRETO}#x",
                          f"https://a.org/{SECRETO}\r\nX: 1", f"https://a.org/{SECRETO} b", f"https://a.org/ñ{SECRETO}",
                          f"https://a.org:99999/{SECRETO}", f"https://a.org:x/{SECRETO}", f"https://[::1/{SECRETO}",
                          f"file:///{SECRETO}", "https://a.org/" + "x" * 500):
            with self.subTest(direccion=direccion), self.assertRaises(visita.NoVisitado) as caso:
                visita.validar(direccion)
            self.assertNotIn(SECRETO, str(caso.exception))


class Visitar(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.carpeta = tempfile.mkdtemp(prefix="atalaya-prueba-")
        cls.addClassCleanup(shutil.rmtree, cls.carpeta, ignore_errors=True)
        certificados(cls.carpeta)

    def servicio(self, **opciones) -> HttpsFalso:
        servicio = HttpsFalso(self.carpeta, **opciones)
        self.addCleanup(servicio.cerrar)
        return servicio

    def visitar(self, servicio: HttpsFalso) -> str:
        contexto = ssl.create_default_context(cafile=os.path.join(self.carpeta, "ca.pem"))
        return visita.visitar(f"https://localhost:{servicio.puerto}/{SECRETO}", contexto)

    def falla(self, servicio: HttpsFalso) -> str:
        with self.assertRaises(visita.NoVisitado) as caso:
            self.visitar(servicio)
        error = caso.exception
        self.assertNotIn(SECRETO, str(error))
        self.assertIsNone(error.__cause__)
        self.assertTrue(error.__suppress_context__)
        return str(error)

    def test_bien_y_sin_datos(self):
        servicio = self.servicio()
        with mock.patch.dict(os.environ, {"https_proxy": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1"}):
            self.assertEqual(self.visitar(servicio), "OK")
        ((orden, ruta, cabeceras),) = servicio.visitas
        self.assertEqual((orden, ruta), ("GET", "/" + SECRETO))
        self.assertEqual(set(cabeceras) - {"Host", "Accept-Encoding", "Connection"}, {"User-Agent"})
        self.assertEqual(cabeceras["User-Agent"], "atalaya")

    def test_un_200_que_no_vale(self):
        """Healthchecks.io contesta 200 también con una dirección que no existe."""
        self.assertIn("no conoce esa dirección", self.falla(self.servicio(cuerpo=b"OK (not found)")))
        self.assertIn("demasiado seguidas", self.falla(self.servicio(cuerpo=b"OK (rate limited)")))

    def test_otros_codigos(self):
        for estado in (404, 500):
            with self.subTest(estado=estado):
                self.assertIn(str(estado), self.falla(self.servicio(estado=estado)))

    def test_no_sigue_redirecciones(self):
        otro = self.servicio()
        servicio = self.servicio(estado=301, cabeceras={"Location": f"https://localhost:{otro.puerto}/{SECRETO}"})
        self.assertIn("301", self.falla(servicio))
        self.assertEqual((len(servicio.visitas), otro.visitas), (1, []))

    def test_una_respuesta_enorme(self):
        servicio = self.servicio(cuerpo=b"O" * 50_000_000)
        self.assertEqual(self.visitar(servicio), "O" * 99 + "…")
        self.assertLess(servicio.escritos, 50_000_000)

    def test_la_respuesta_se_limpia(self):
        servicio = self.servicio(cuerpo=f"hola\x1b[31m /{SECRETO} <- \n otra línea".encode())
        texto = self.visitar(servicio)
        self.assertNotIn(SECRETO, texto)
        self.assertNotIn("\x1b", texto)
        self.assertNotIn("otra", texto)
        self.assertEqual(self.visitar(self.servicio(cuerpo=b"\xff\xfe")), "\ufffd\ufffd")
        self.assertEqual(self.visitar(self.servicio(cuerpo=b"")), "")

    def test_no_contesta(self):
        with mock.patch.object(visita, "TIEMPO", 0.3):
            antes = time.monotonic()
            self.assertIn("no contesta", self.falla(self.servicio(callado=True)))
            self.assertLess(time.monotonic() - antes, 3)

    def test_certificados_que_no_valen(self):
        for certificado in ("de_otra", "otro_nombre"):
            with self.subTest(certificado=certificado):
                servicio = self.servicio(certificado=certificado)
                self.assertIn("TLS", self.falla(servicio))
                self.assertEqual(servicio.visitas, [])

    def test_nadie_escucha(self):
        servicio = self.servicio()
        servicio.cerrar()
        self.falla(servicio)


if __name__ == "__main__":
    unittest.main()
