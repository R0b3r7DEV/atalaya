import unittest

from atalaya.envio import guardia

G = "atalaya-guardia.service"
RECOGER, ANALIZAR = "atalaya-recoger.timer", "atalaya-analizar.timer"


class Motivo(unittest.TestCase):
    CASOS = (
        ({"reboot.target": "start", G: "stop", RECOGER: "stop"}, ("reinicio", ())),
        ({"kexec.target": "start", G: "stop"}, ("reinicio", ())),
        ({"soft-reboot.target": "start", G: "stop"}, ("reinicio", ())),
        ({"poweroff.target": "start", G: "stop"}, ("apagado", ())),
        ({"halt.target": "start", G: "stop"}, ("apagado", ())),
        ({G: "stop", RECOGER: "stop"}, ("parada", ("recoger",))),
        ({G: "stop", ANALIZAR: "stop", RECOGER: "stop"}, ("parada", ("recoger", "analizar"))),
        ({G: "restart", RECOGER: "restart"}, ("", ())),  # actualizar el paquete
        ({G: "restart"}, ("", ())),  # coger una clave nueva
        ({G: "restart", RECOGER: "restart", ANALIZAR: "stop"}, ("parada", ("analizar",))),
        ({G: "stop"}, ("parada", ())),  # han parado solo la guardia
        ({G: "stop", RECOGER: "restart"}, ("parada", ())),
        ({"reboot.target": "stop", G: "stop"}, ("parada", ())),
        # Si no se sabe, se dice: mejor un correo de más que callarse.
        ({}, ("parada", ())),
        (None, ("parada", ())),
    )

    def test_cada_caso(self):
        for trabajos, esperado in self.CASOS:
            with self.subTest(trabajos=trabajos):
                self.assertEqual(guardia.motivo(trabajos), esperado)
