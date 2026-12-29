import io
import unittest

from atalaya import cli
from tests.ayuda import ConCarpeta


class OrdenConfig(ConCarpeta):
    """En el servidor, la orden comprueba R11 hasta /. Aquí se prueba la salida con la carpeta de la prueba."""

    def ejecutar(self):
        from atalaya.nucleo import config, esquema

        salida = io.StringIO()
        original = config.leer_capas
        config.leer_capas = lambda rutas: original(rutas, self.yo, self.carpeta)
        crear = esquema.crear
        esquema.crear = lambda carpeta: crear(carpeta, self.yo, self.carpeta)
        try:
            codigo = cli.orden_config(self.carpeta, salida)
        finally:
            config.leer_capas = original
            esquema.crear = crear
        return codigo, salida.getvalue()

    def test_enseña_cada_valor_con_su_origen(self):
        self.escribir("conf.d/10-cliente.conf", "[regla.ssh_entrada]\npaises_esperados = ES, PT\n")
        codigo, texto = self.ejecutar()
        self.assertEqual(codigo, 0)
        self.assertIn("paises_esperados = ES, PT    # ", texto)
        self.assertIn("10-cliente.conf:2", texto)
        self.assertIn("activa = sí    # por defecto", texto)

    def test_la_seccion_de_la_foto(self):
        self.escribir("conf.d/20-foto.conf", "[foto]\nignorar_tablas = f2b-*, crowdsec*\n")
        codigo, texto = self.ejecutar()
        self.assertEqual(codigo, 0)
        self.assertIn("[foto]", texto)
        self.assertIn("ignorar_tablas = f2b-*, crowdsec*    # ", texto)
        self.assertIn("cada = ", texto)

    def test_con_errores_devuelve_2_y_los_limpia(self):
        self.escribir("atalaya.conf", "[atalaya]\nservidor = mal\x1b[2J\n")
        codigo, texto = self.ejecutar()
        self.assertEqual(codigo, 2)
        self.assertNotIn("\x1b", texto)
        self.assertIn("1 error(es)", texto)


class OrdenVersion(unittest.TestCase):
    def test_version(self):
        salida = io.StringIO()
        import contextlib
        with contextlib.redirect_stdout(salida):
            self.assertEqual(cli.main(["version"]), 0)
        self.assertTrue(salida.getvalue().startswith("atalaya "))


if __name__ == "__main__":
    unittest.main()
