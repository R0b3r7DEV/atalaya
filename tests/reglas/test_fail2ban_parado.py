import unittest
from datetime import timedelta

from atalaya.nucleo.contratos import Evento, Gravedad
from atalaya.reglas import fail2ban_parado
from tests.ayuda import AHORA, contexto


def estado(cambio, jaula=None, segundos=0):
    datos = {"cambio": cambio} if jaula is None else {"jaula": jaula, "cambio": cambio}
    return Evento("fail2ban.estado", AHORA + timedelta(seconds=segundos), "fail2ban", datos)


def avisos(eventos, ignorar=()):
    return list(fail2ban_parado.evaluar(eventos, {"ignorar_jaulas": list(ignorar)}, contexto()))


class Fail2banParado(unittest.TestCase):
    def test_parado_avisa_una_sola_vez(self):
        (aviso,) = avisos([estado("para", "sshd"), estado("para", "nginx"), estado("para")])
        self.assertEqual((aviso.tipo, aviso.gravedad, aviso.titulo), ("fail2ban.parado", Gravedad.URGENTE,
                                                                      "fail2ban se ha parado"))

    def test_un_reinicio_no_avisa(self):
        self.assertEqual(avisos([estado("para", "sshd"), estado("para"), estado("arranca"),
                                 estado("arranca", "sshd")]), [])

    def test_una_jaula_parada_avisa_salvo_si_se_ignora(self):
        (aviso,) = avisos([estado("para", "sshd"), estado("para", "nginx"), estado("arranca", "nginx")])
        self.assertEqual(aviso.titulo, "La jaula sshd de fail2ban se ha parado")
        self.assertIn("vuelve a arrancarlo: fail2ban-client reload.", aviso.cuerpo)
        self.assertEqual(avisos([estado("para", "sshd")], ignorar=["sshd"]), [])

    def test_los_baneos_no_avisan(self):
        baneo = Evento("fail2ban.baneo", AHORA, "fail2ban", {"jaula": "sshd", "restaurado": 0}, "CN")
        self.assertEqual(avisos([baneo]), [])
