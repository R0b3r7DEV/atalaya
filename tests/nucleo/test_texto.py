import unittest

from atalaya.nucleo.texto import MAXIMO_LINEA, cortar_linea, limpiar


class Limpiar(unittest.TestCase):
    def test_quita_escapes_de_terminal_y_saltos_de_linea(self):
        self.assertEqual(limpiar("hola\x1b[31m rojo\r\nAccepted"), "hola [31m rojo Accepted")

    def test_quita_los_caracteres_de_direccion_y_de_anchura_cero(self):
        # «Trojan Source»: U+202E da la vuelta al texto que se ve.
        self.assertEqual(limpiar("admin\u202etxt.exe\u200b"), "admin txt.exe")

    def test_quita_los_de_control_c1_y_del(self):
        self.assertEqual(limpiar("a\x85b\x7fc\x9bd"), "a b c d")

    def test_corta_con_puntos_suspensivos(self):
        self.assertEqual(limpiar("x" * 50, 10), "x" * 9 + "…")
        self.assertEqual(len(limpiar("y" * 5000)), 200)

    def test_deja_el_texto_normal(self):
        self.assertEqual(limpiar("Entrada de lab desde España"), "Entrada de lab desde España")


class CortarLinea(unittest.TestCase):
    def test_corta_y_no_falla_con_bytes_invalidos(self):
        texto = cortar_linea(b"\xff\xfe" + b"a" * 10000)
        self.assertLessEqual(len(texto.encode("utf-8")), MAXIMO_LINEA + 6)
        self.assertTrue(texto.startswith("\ufffd"))
