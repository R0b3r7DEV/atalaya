import os
import unittest
from datetime import datetime

from atalaya.fuentes import ssh_authlog
from tests.ayuda import AHORA, MADRID, contexto

DATOS = os.path.join(os.path.dirname(os.path.dirname(__file__)), "datos", "ssh_authlog.txt")


def leer(lineas, ahora=AHORA):
    return list(ssh_authlog.leer(lineas, {}, contexto(ahora)))


class SshAuthlog(unittest.TestCase):
    def setUp(self):
        with open(DATOS, encoding="utf-8") as fichero:
            self.eventos = leer(fichero.read().splitlines())

    def test_reconoce_las_lineas_reales(self):
        tipos = [e.tipo for e in self.eventos]
        self.assertEqual(tipos, ["ssh.entrada", "ssh.fallo", "ssh.fallo", "ssh.entrada", "ssh.entrada"])

    def test_entrada_con_clave_y_pais(self):
        entrada = self.eventos[0]
        self.assertEqual(dict(entrada.datos), {
            "usuario": "lab", "metodo": "publickey", "clave": "SHA256:q8HdYz2v0Xk4m1sJt9bQ0aYcR3uWnE6fL5pK7gT2hVw",
        })
        self.assertEqual(entrada.pais, "ES")
        self.assertEqual(entrada.momento, datetime(2026, 12, 28, 11, 58, 1, 123456, tzinfo=MADRID))

    def test_r8_el_usuario_inexistente_no_se_guarda_y_no_se_cuenta_dos_veces(self):
        invalido = self.eventos[1]
        self.assertEqual(dict(invalido.datos), {"existe": 0, "metodo": "usuario"})
        self.assertEqual(invalido.pais, "CN")
        self.assertEqual(dict(self.eventos[2].datos), {"usuario": "root", "existe": 1, "metodo": "password"})

    def test_ipv6_y_fecha_en_utc(self):
        self.assertEqual(self.eventos[3].pais, "DE")
        self.assertEqual(self.eventos[3].momento.utcoffset().total_seconds(), 0)

    def test_fecha_tradicional_sin_año(self):
        self.assertEqual(self.eventos[4].momento, datetime(2026, 12, 28, 11, 59, 40, tzinfo=MADRID))
        # Una línea de diciembre leída el 2 de enero es del año anterior.
        enero = AHORA.replace(year=2027, month=1, day=2)
        evento = leer(["Dec 31 23:59:00 h sshd[1]: Accepted publickey for lab from 203.0.113.7 port 1 ssh2"], enero)
        self.assertEqual(evento[0].momento.year, 2026)

    def test_r3_un_usuario_que_imita_otra_linea_no_cambia_la_ip(self):
        linea = ("2026-12-28T12:00:00+01:00 h sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2"
                 " from 198.51.100.9 port 2 ssh2")
        self.assertEqual(leer([linea]), [])  # el usuario «root from …» no existe y la IP real es la última
        linea = ("2026-12-28T12:00:00+01:00 h sshd[1]: Invalid user x from 203.0.113.7 port 1"
                 " from 198.51.100.9 port 2")
        self.assertEqual(leer([linea])[0].pais, "CN")

    def test_r3_otros_programas_no_cuentan(self):
        for programa in ("sshdx[1]", "evil sshd[1]", "sshd[1]:x", "CRON[1]"):
            linea = f"2026-12-28T12:00:00+01:00 h {programa}: Accepted publickey for root from 203.0.113.7 port 1 ssh2"
            with self.subTest(programa=programa):
                self.assertEqual(leer([linea]), [])

    def test_ignora_ips_que_no_lo_son(self):
        linea = "2026-12-28T12:00:00+01:00 h sshd[1]: Accepted publickey for lab from 999.1.1.1 port 1 ssh2"
        self.assertEqual(leer([linea]), [])


if __name__ == "__main__":
    unittest.main()
