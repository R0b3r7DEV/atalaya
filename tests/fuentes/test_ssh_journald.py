import json
import unittest

from atalaya.fuentes import ssh_journald
from tests.ayuda import contexto

# Un registro real de lab-debian (Debian 13, systemd 257, OpenSSH 10), con la IP cambiada por una de documentación.
REAL = {
    "__CURSOR": "s=146de7e9ff5f447898660149ce209a18;i=c7d;b=b412e21c854f41fd99308bad0b8a349b;m=6c308c;t=663bf8450a076",
    "__REALTIME_TIMESTAMP": "1798455600000000",
    "__MONOTONIC_TIMESTAMP": "7090316",
    "_BOOT_ID": "b412e21c854f41fd99308bad0b8a349b",
    "_COMM": "sshd-session",
    "_UID": "0",
    "_PID": "1234",
    "_SYSTEMD_UNIT": "ssh.service",
    "MESSAGE": "Accepted publickey for lab from 203.0.113.7 port 50122 ssh2: ED25519 "
    "SHA256:0bt+twb/dK5eE5V/yl0yGJONX95aj85r3DiZJ5s1O6M",
}


def leer(*registros):
    return list(ssh_journald.leer([json.dumps(r) for r in registros], {}, contexto()))


class SshJournald(unittest.TestCase):
    def test_un_registro_real(self):
        [evento] = leer(REAL)
        self.assertEqual(evento.tipo, "ssh.entrada")
        self.assertEqual(evento.datos["usuario"], "lab")
        self.assertEqual(evento.pais, "ES")
        self.assertEqual(evento.momento.utcoffset().total_seconds(), 3600)  # en la zona del contexto

    def test_r3_solo_cuenta_si_lo_dicen_los_campos_de_journald(self):
        for cambio in ({"_COMM": "logger"}, {"_UID": "1000"}, {"_COMM": None}, {"_SYSTEMD_UNIT": "x"},
                       {"__REALTIME_TIMESTAMP": "ayer"}, {"MESSAGE": [65, 66]}):
            with self.subTest(cambio=cambio):
                self.assertEqual(leer({**REAL, **cambio}), [])

    def test_r8_usuario_inexistente(self):
        [evento] = leer({**REAL, "MESSAGE": "Invalid user zz_secreto from 198.51.100.9 port 4"})
        self.assertEqual(dict(evento.datos), {"existe": 0, "metodo": "usuario"})

    def test_lineas_que_no_son_json(self):
        lineas = ["no es json", "[1, 2]", "[" * 4096, '"texto"', ""]
        self.assertEqual(list(ssh_journald.leer(lineas, {}, contexto())), [])


if __name__ == "__main__":
    unittest.main()
