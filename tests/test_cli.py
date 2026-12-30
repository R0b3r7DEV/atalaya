import io
import unittest
from unittest import mock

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

    def test_sin_permiso_lo_dice_y_no_se_rompe(self):
        with mock.patch("os.lstat", side_effect=PermissionError(13, "Permission denied")):
            codigo, texto = self.ejecutar()
        self.assertEqual(codigo, 2)
        self.assertIn("usa sudo", texto)


class OrdenVersion(unittest.TestCase):
    def test_version(self):
        salida = io.StringIO()
        import contextlib
        with contextlib.redirect_stdout(salida):
            self.assertEqual(cli.main(["version"]), 0)
        self.assertTrue(salida.getvalue().startswith("atalaya "))


class OrdenEnviar(ConCarpeta):
    def ejecutar(self, clave: "str | None", **resultado):
        import contextlib
        import os
        from unittest import mock

        from atalaya.envio import pasada

        entorno = {}
        if clave is not None:
            self.escribir("cred/correo", clave, 0o400)
            entorno["CREDENTIALS_DIRECTORY"] = os.path.join(self.carpeta, "cred")
        salida = io.StringIO()
        with mock.patch.dict(os.environ, entorno, clear=True), contextlib.redirect_stdout(salida), \
                mock.patch.object(pasada, "pasada", return_value=pasada.Resumen(**resultado)) as falsa:
            codigo = cli.main(["enviar"])
        return codigo, salida.getvalue(), falsa

    def test_con_clave(self):
        codigo, texto, falsa = self.ejecutar("s3cr3t0 con espacios\n", correos=1, avisos=3)
        self.assertEqual((codigo, falsa.call_args.args[2]), (0, "s3cr3t0 con espacios"))
        self.assertIn("1 correos con 3 mensajes; esperan 0.", texto)
        self.assertNotIn("s3cr3t0", texto)

    def test_con_problemas(self):
        codigo, texto, _ = self.ejecutar("x", esperan=2, problemas=["el servidor de correo no contesta"])
        self.assertEqual(codigo, 1)
        self.assertIn("  - el servidor de correo no contesta", texto)

    def test_sin_clave_o_con_una_que_no_vale(self):
        for clave in (None, "", "\n", "dos\nlineas\n", "eñe", "x" * 2000):
            with self.subTest(clave=clave):
                codigo, texto, falsa = self.ejecutar(clave)
                self.assertEqual((codigo, falsa.called), (2, False))
                self.assertIn("/etc/atalaya/credenciales/correo", texto)
                if clave:
                    self.assertNotIn(clave.strip() or "\0", texto)
            import shutil
            shutil.rmtree(f"{self.carpeta}/cred", ignore_errors=True)


class OrdenDespedir(ConCarpeta):
    """ADR 0022: al parar una unidad, systemd no pone CREDENTIALS_DIRECTORY; la carpeta llega como argumento (%d)."""

    def ejecutar(self, clave: "str | None", **resultado):
        import contextlib
        import os
        from unittest import mock

        from atalaya.envio import guardia, pasada

        carpeta = os.path.join(self.carpeta, "cred")
        if clave is not None:
            self.escribir("cred/correo", clave, 0o400)
        salida = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(salida), \
                mock.patch.object(guardia, "despedir", return_value=pasada.Resumen(**resultado)) as falsa:
            codigo = cli.main(["despedir", "--credencial", carpeta])
        return codigo, salida.getvalue(), falsa

    def test_con_clave(self):
        codigo, texto, falsa = self.ejecutar("s3cr3t0\n", correos=1)
        self.assertEqual((codigo, falsa.call_args.args), (0, ("/etc/atalaya", "/var/lib/atalaya", "s3cr3t0")))
        self.assertNotIn("s3cr3t0", texto)

    def test_con_problemas_y_sin_clave(self):
        self.assertEqual(self.ejecutar("x", problemas=["no contesta"])[0], 1)
        import shutil
        shutil.rmtree(f"{self.carpeta}/cred")
        codigo, texto, falsa = self.ejecutar(None)
        self.assertEqual((codigo, falsa.called), (2, False))
        self.assertIn("/etc/atalaya/credenciales/correo", texto)


class OrdenLatir(ConCarpeta):
    def ejecutar(self, direccion: "str | None", resultado=(True, "OK")):
        import contextlib
        import os
        from unittest import mock

        from atalaya.envio import latido

        entorno = {}
        if direccion is not None:
            self.escribir("cred/latido", direccion, 0o400)
            entorno["CREDENTIALS_DIRECTORY"] = os.path.join(self.carpeta, "cred")
        salida = io.StringIO()
        with mock.patch.dict(os.environ, entorno, clear=True), contextlib.redirect_stdout(salida), \
                mock.patch.object(latido, "pasada", return_value=resultado) as falsa:
            codigo = cli.main(["latir"])
        return codigo, salida.getvalue(), falsa

    def test_late(self):
        codigo, texto, falsa = self.ejecutar("https://ejemplo.org/secreto\n")
        self.assertEqual((codigo, falsa.call_args.args[2]), (0, "https://ejemplo.org/secreto"))
        self.assertIn("Latido apuntado: OK", texto)
        self.assertNotIn("secreto", texto)

    def test_no_late(self):
        codigo, texto, _ = self.ejecutar("https://ejemplo.org/secreto", (False, "systemd no contesta"))
        self.assertEqual(codigo, 1)
        self.assertIn("No se ha latido: systemd no contesta", texto)

    def test_sin_direccion(self):
        codigo, texto, falsa = self.ejecutar(None)
        self.assertEqual((codigo, falsa.called), (2, False))
        self.assertIn("/etc/atalaya/credenciales/latido", texto)


if __name__ == "__main__":
    unittest.main()
