import os
import re
import unittest

from atalaya.analizador import parte

TEMPORIZADOR = os.path.join(os.path.dirname(__file__), "..", "..", "systemd", "atalaya-analizar.timer")


class Salud(unittest.TestCase):
    def test_las_pasadas_que_espera_el_parte_son_las_del_temporizador(self):
        # R23: si no van a la par, el parte dice «funcionando» con Atalaya parada medio día.
        with open(TEMPORIZADOR, encoding="utf-8") as fichero:
            texto = fichero.read()
        cada = 60 * int(re.search(r"OnUnitInactiveSec=(\d+)min", texto)[1])
        margen = int(re.search(r"AccuracySec=(\d+)s", texto)[1])
        self.assertIn("cada minuto", texto)
        limite = parte.PASADAS_DIA * 0.9
        self.assertGreater(86400 / (cada + margen + 5), limite)  # un servidor lento no da una falsa alarma
        self.assertLess((86400 - 3 * 3600) / cada, limite)       # y tres horas parada se ven


if __name__ == "__main__":
    unittest.main()
