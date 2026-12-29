import os
import unittest

from atalaya.recolector.seguir import leer_nuevo
from tests.ayuda import ConCarpeta


class Seguir(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.ruta = self.escribir("auth.log", "vieja 1\nvieja 2\n")

    def añadir(self, texto: str, ruta: "str | None" = None) -> None:
        with open(ruta or self.ruta, "a", encoding="utf-8") as fichero:
            fichero.write(texto)

    def test_la_primera_vez_empieza_por_el_final(self):
        leido = leer_nuevo(self.ruta, None, 1000)
        self.assertEqual(leido.datos, b"")
        self.assertEqual(leido.notas, ["primera vez"])
        self.añadir("nueva\n")
        self.assertEqual(leer_nuevo(self.ruta, leido.posicion, 1000).datos, b"nueva\n")

    def test_una_linea_a_medias_espera(self):
        posicion = leer_nuevo(self.ruta, None, 1000).posicion
        self.añadir("completa\nmedia")
        leido = leer_nuevo(self.ruta, posicion, 1000)
        self.assertEqual(leido.datos, b"completa\n")
        self.añadir(" linea\n")
        self.assertEqual(leer_nuevo(self.ruta, leido.posicion, 1000).datos, b"media linea\n")

    def test_rotacion_acaba_el_viejo_y_empieza_el_nuevo(self):
        posicion = leer_nuevo(self.ruta, None, 1000).posicion
        self.añadir("antes de rotar\n")
        os.rename(self.ruta, self.ruta + ".1")  # lo que hace logrotate con delaycompress
        self.escribir("auth.log", "despues de rotar\n")
        leido = leer_nuevo(self.ruta, posicion, 1000)
        self.assertEqual(leido.datos, b"antes de rotar\ndespues de rotar\n")
        self.assertIn("rotado", leido.notas)

    def test_rotacion_sin_el_viejo_lo_dice(self):
        # Se mueve a otro nombre (no a .1) en vez de borrarlo: borrado, el sistema podría dar su mismo inodo al
        # nuevo, y eso se vería como un vaciado (que también se lee bien, desde el principio).
        posicion = leer_nuevo(self.ruta, None, 1000).posicion
        os.rename(self.ruta, self.ruta + ".viejo")
        self.escribir("auth.log", "nuevo\n")
        leido = leer_nuevo(self.ruta, posicion, 1000)
        self.assertEqual(leido.datos, b"nuevo\n")
        self.assertEqual(leido.notas, ["rotado", "perdido"])

    def test_si_el_viejo_rotado_es_un_enlace_no_se_sigue(self):
        posicion = leer_nuevo(self.ruta, None, 1000).posicion
        secreto = self.escribir("secreto", "no\n")
        os.rename(self.ruta, self.ruta + ".viejo")
        os.symlink(secreto, self.ruta + ".1")
        self.escribir("auth.log", "nuevo\n")
        leido = leer_nuevo(self.ruta, posicion, 1000)
        self.assertEqual(leido.datos, b"nuevo\n")
        self.assertIn("perdido", leido.notas)

    def test_vaciado_empieza_desde_el_principio(self):
        posicion = leer_nuevo(self.ruta, None, 1000).posicion
        with open(self.ruta, "w", encoding="utf-8") as fichero:  # copytruncate
            fichero.write("tras vaciar\n")
        leido = leer_nuevo(self.ruta, posicion, 1000)
        self.assertEqual(leido.datos, b"tras vaciar\n")
        self.assertIn("vaciado", leido.notas)

    def test_r6_limite_por_pasada_sin_perder_nada(self):
        posicion = leer_nuevo(self.ruta, None, 1000).posicion
        self.añadir("".join(f"linea {i:03d}\n" for i in range(100)))  # 10 bytes por línea
        juntos = b""
        for _ in range(20):
            leido = leer_nuevo(self.ruta, posicion, 95)
            juntos += leido.datos
            posicion = leido.posicion
            if "cortado" not in leido.notas:
                break
        self.assertEqual(juntos, "".join(f"linea {i:03d}\n" for i in range(100)).encode())

    def test_una_linea_enorme_no_atasca(self):
        posicion = leer_nuevo(self.ruta, None, 1000).posicion
        self.añadir("x" * 500 + "\n")
        leido = leer_nuevo(self.ruta, posicion, 100)
        self.assertEqual(len(leido.datos), 100)
        self.assertGreater(leido.posicion.posicion, posicion.posicion)


if __name__ == "__main__":
    unittest.main()
