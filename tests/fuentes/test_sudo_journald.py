import json
import unittest

from atalaya.fuentes import sudo_journald
from tests.ayuda import contexto

# Registros reales del laboratorio (Debian 13, sudo 1.9 y util-linux).
SUDO = {
    "__REALTIME_TIMESTAMP": "1798455600000000", "_COMM": "sudo", "_UID": "33", "_PID": "1234", "_TRANSPORT": "syslog",
    "MESSAGE": "www-data : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id",
}
SU = {**SUDO, "_COMM": "su", "MESSAGE": "FAILED SU (to root) www-data on none"}


def leer(*registros):
    return list(sudo_journald.leer([json.dumps(r) for r in registros], {}, contexto()))


class SudoJournald(unittest.TestCase):
    def datos(self, registro):
        return [dict(e.datos) for e in leer(registro)]

    def test_los_intentos_fallidos(self):
        fallo = [{"usuario": "www-data", "programa": "sudo"}]
        for mensaje in (
            SUDO["MESSAGE"],
            "www-data : command not allowed ; PWD=/ ; USER=root ; COMMAND=list",
            "www-data : command not allowed ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/a ; b",
            "www-data : 1 incorrect password attempt ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
            "www-data : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
            "  www-data : user NOT in sudoers ; PWD=/a\nb ; USER=root ; COMMAND=x",
        ):
            with self.subTest(mensaje=mensaje):
                self.assertEqual(self.datos({**SUDO, "MESSAGE": mensaje}), fallo)
        self.assertEqual(self.datos(SU), [{"usuario": "www-data", "programa": "su"}])
        [evento] = leer(SU)
        self.assertEqual((evento.tipo, evento.pais, evento.momento.utcoffset().total_seconds()), ("sudo.fallo", "ZZ", 3600))

    def test_lo_que_no_es_un_fallo(self):
        for registro in (
            {**SUDO, "MESSAGE": "www-data : PWD=/ ; USER=root ; COMMAND=/usr/bin/id"},
            {**SUDO, "MESSAGE": "www-data : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo x : user NOT in sudoers ; "},
            {**SUDO, "MESSAGE": "pam_unix(sudo:auth): authentication failure; logname= uid=33 euid=0 tty= "
                                "ruser=www-data rhost=  user=www-data"},
            {**SU, "MESSAGE": "(to root) www-data on none"},
            {**SU, "MESSAGE": "FAILED SU (to root) www-data on none y más"},
            {**SU, "MESSAGE": "FAILED SU (to x) ana on y) www-data on none"},
            {**SU, "MESSAGE": SUDO["MESSAGE"]}, {**SUDO, "MESSAGE": SU["MESSAGE"]},
        ):
            with self.subTest(mensaje=registro["MESSAGE"]):
                self.assertEqual(leer(registro), [])

    def test_r3_solo_cuenta_si_lo_dicen_los_campos_de_journald(self):
        for cambio in ({"_COMM": "logger"}, {"_COMM": None}, {"_COMM": ["sudo"]}, {"_TRANSPORT": "stdout"},
                       {"_TRANSPORT": "journal"}, {"_UID": "1000"}, {"_UID": None}, {"_UID": 33},
                       {"__REALTIME_TIMESTAMP": "ayer"}, {"__REALTIME_TIMESTAMP": "9" * 20}, {"MESSAGE": [65, 66]}):
            with self.subTest(cambio=cambio):
                self.assertEqual(leer({**SUDO, **cambio}), [])

    def test_nadie_puede_acusar_a_otra_cuenta(self):
        """Un programa llamado «sudo» imita el mensaje, pero el _UID lo pone el núcleo."""
        self.assertEqual(leer({**SUDO, "_UID": "1001"}), [])
        self.assertEqual(len(leer({**SUDO, "_UID": "0"})), 1)  # root sí: hay versiones que apuntan ya como root

    def test_r8_un_usuario_que_no_existe(self):
        self.assertEqual(leer({**SUDO, "MESSAGE": SUDO["MESSAGE"].replace("www-data", "zz_secreto")}), [])

    def test_la_orden_no_sale(self):
        [evento] = leer({**SUDO, "MESSAGE": "www-data : command not allowed ; PWD=/ ; USER=root ; "
                                            "COMMAND=/bin/x --clave=secreta 203.0.113.7"})
        self.assertNotIn("secreta", repr(evento))
        self.assertNotIn("203.0.113.7", repr(evento))

    def test_lineas_que_no_son_json(self):
        lineas = ["no es json", "[1, 2]", "[" * 4096, '"texto"', ""]
        self.assertEqual(list(sudo_journald.leer(lineas, {}, contexto())), [])


if __name__ == "__main__":
    unittest.main()
