import os
import unittest
from datetime import datetime

from atalaya.fuentes import fail2ban
from tests.ayuda import MADRID, contexto

DATOS = os.path.join(os.path.dirname(os.path.dirname(__file__)), "datos", "fail2ban.txt")
CABECERA = "2026-12-29 10:00:00,000 fail2ban.actions        [1]: NOTICE  "


def leer(lineas):
    return list(fail2ban.leer(lineas, {}, contexto()))


def resumen(eventos):
    return [(e.tipo, dict(e.datos), e.pais) for e in eventos]


class Fail2ban(unittest.TestCase):
    def test_reconoce_las_lineas_reales(self):
        with open(DATOS, encoding="utf-8") as fichero:
            eventos = leer(fichero.read().splitlines())
        self.assertEqual(resumen(eventos), [
            ("fail2ban.estado", {"cambio": "arranca"}, "ZZ"),
            ("fail2ban.estado", {"jaula": "sshd", "cambio": "arranca"}, "ZZ"),
            ("fail2ban.baneo", {"jaula": "sshd", "restaurado": 0}, "CN"),
            ("fail2ban.baneo", {"jaula": "nginx-http-auth", "restaurado": 0}, "DE"),
            ("fail2ban.estado", {"jaula": "sshd", "cambio": "para"}, "ZZ"),
            ("fail2ban.estado", {"cambio": "para"}, "ZZ"),
            ("fail2ban.estado", {"cambio": "arranca"}, "ZZ"),
            ("fail2ban.estado", {"jaula": "sshd", "cambio": "arranca"}, "ZZ"),
            ("fail2ban.baneo", {"jaula": "sshd", "restaurado": 1}, "CN"),
            ("fail2ban.baneo", {"jaula": "sshd", "restaurado": 0}, "ES"),
        ])
        self.assertEqual(eventos[2].momento, datetime(2026, 12, 29, 9, 58, 10, tzinfo=MADRID))

    def test_r16_la_ip_no_sale_y_tiene_que_ser_una_ip(self):
        self.assertEqual(leer([CABECERA + "[sshd] Ban servidor.ejemplo"]), [])
        self.assertEqual(leer([CABECERA + "[sshd] Ban 203.0.113.7 extra"]), [])
        self.assertEqual(leer([CABECERA + "[sshd] Ban 999.1.1.1"]), [])
        (evento,) = leer([CABECERA + "[sshd] Ban 203.0.113.7"])
        self.assertNotIn("203.0.113.7", repr(evento))

    def test_r3_lo_del_atacante_en_medio_de_una_linea_no_cuenta(self):
        falsas = [
            # Con loglevel DEBUG, fail2ban copia en su línea trozos de lo que ha leído: van detrás de su cabecera.
            "2026-12-29 10:00:00,000 fail2ban.filter         [1]: DEBUG   Processing line: x "
            + CABECERA + "[sshd] Ban 203.0.113.7",
            "2026-12-29 10:00:00,000 fail2ban.filter         [1]: INFO    [sshd] Found 198.51.100.9 - "
            "Exiting Fail2ban",
            "2026-12-29 10:00:00,000 fail2ban.filter         [1]: INFO    Jail 'sshd' stopped",
            "2026-12-29 10:00:00,000 fail2ban.actions        [1]: INFO    [sshd] Ban 203.0.113.7",
            "2026-12-29 10:00:00,000 fail2ban.server         [1]: NOTICE  Exiting Fail2ban",
            "2026-12-29 10:00:00,000 fail2ban.server         [1]: INFO    Exiting Fail2ban now",
            "x 2026-12-29 10:00:00,000 fail2ban.server         [1]: INFO    Exiting Fail2ban",
            "2026-12-29 10:00:00,000 fail2ban.jail           [1]: INFO    Jail 'ss hd' stopped",
            "2026-12-29 10:00:00,000 fail2ban.jail           [1]: INFO    Jail 'sshd' stopped\n"
            "2026-12-29 10:00:00,000 fail2ban.server         [1]: INFO    Exiting Fail2ban",
        ]
        for linea in falsas:
            with self.subTest(linea=linea[:90]):
                self.assertEqual(leer([linea]), [])

    def test_fechas_imposibles_se_descartan(self):
        self.assertEqual(leer(["2026-02-30 10:00:00,000 fail2ban.server         [1]: INFO    Exiting Fail2ban"]), [])

    def test_registrador_largo_sin_espacios(self):
        linea = "2026-12-29 10:00:00,000 fail2ban.actions[1]: NOTICE  [sshd] Ban 203.0.113.7"
        self.assertEqual(len(leer([linea])), 1)
