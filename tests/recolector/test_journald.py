import json
import os
import shutil
import stat
import sys
import unittest
from unittest import mock

from atalaya.recolector import journald, lote, pasada
from tests.ayuda import AHORA, ConCarpeta

FALSO = os.path.join(os.path.dirname(__file__), "journalctl_falso.py")


def registro(mensaje: str, comm: str = "sshd-session", cursor: object = "0") -> str:
    return json.dumps({"__CURSOR": cursor, "MESSAGE": mensaje, "_COMM": comm, "_UID": "0", "_SYSTEMD_UNIT": "ssh.service",
                       "__REALTIME_TIMESTAMP": "1798455600000000"})


class ConJournalctl(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.bin = os.path.join(self.carpeta, "bin")
        os.makedirs(self.bin)
        self.journalctl = os.path.join(self.bin, "journalctl")
        with open(FALSO, encoding="utf-8") as fuente, open(self.journalctl, "w", encoding="utf-8") as destino:
            destino.write(f"#!{sys.executable} -I\n" + fuente.read())
        os.chmod(self.journalctl, 0o755)
        self.registros([])

    def registros(self, mensajes: list[str]) -> None:
        with open(os.path.join(self.bin, "registros.txt"), "w", encoding="utf-8") as fichero:
            for numero, mensaje in enumerate(mensajes, start=1):
                fichero.write(f"{numero}\t{registro(mensaje, cursor=str(numero))}\n")

    def llamadas(self) -> list[str]:
        with open(os.path.join(self.bin, "llamadas.txt"), encoding="utf-8") as fichero:
            return fichero.read().splitlines()


class LeerNuevo(ConJournalctl):
    def leer(self, inicio=None, maximo=10_000):
        cursor = os.path.join(self.carpeta, "cursor")
        return journald.leer_nuevo("ssh.service", cursor, inicio, maximo, self.journalctl)

    def test_la_primera_vez_solo_deja_el_cursor_al_final(self):
        self.registros(["viejo 1", "viejo 2"])
        leido = self.leer()
        self.assertEqual((leido.datos, leido.notas, leido.error), (b"", ["primera vez"], None))
        self.assertIn("--lines=1", self.llamadas()[0])

    def test_argumentos_siempre_como_opcion_igual_valor(self):
        self.leer()
        llamada = self.llamadas()[0].split()
        self.assertIn("--unit=ssh.service", llamada)
        self.assertTrue(all(a.startswith("--") for a in llamada))

    def test_los_mensajes_del_nucleo_con_un_filtro_fijo(self):
        cursor = os.path.join(self.carpeta, "cursor")
        journald.leer_nuevo("kernel", cursor, None, 10_000, self.journalctl)
        llamada = self.llamadas()[0].split()
        self.assertIn("_TRANSPORT=kernel", llamada)
        self.assertFalse(any(a.startswith("--unit") for a in llamada))
        self.assertTrue(all(a.startswith("--") for a in llamada if a != journald.FILTRO_NUCLEO))
        self.assertIn("_TRANSPORT,SYSLOG_FACILITY", journald.CAMPOS)

    def test_sudo_y_su_con_un_filtro_fijo(self):
        cursor = os.path.join(self.carpeta, "cursor")
        journald.leer_nuevo("sudo", cursor, None, 10_000, self.journalctl)
        journald.leer_desde("sudo", 1798455000, 10_000, self.journalctl)
        for llamada in (linea.split() for linea in self.llamadas()):
            self.assertEqual([a for a in llamada if not a.startswith("--")], ["_COMM=sudo", "_COMM=su"])
            self.assertFalse(any(a.startswith("--unit") for a in llamada))

    def test_sin_cursor_pero_con_inicio_sigue_desde_ahi(self):
        self.registros(["a", "b"])
        leido = self.leer(inicio=1798455000)
        self.assertEqual(leido.datos.count(b"\n"), 2)
        self.assertIn("--since=@1798455000", self.llamadas()[0])

    def test_si_la_primera_vez_no_habia_nada(self):
        """Un servidor en el que nadie ha usado sudo todavía: sin cursor en las siguientes pasadas, y sin fallar."""
        cursor = os.path.join(self.carpeta, "cursor")
        self.assertEqual(self.leer().error, None)
        self.assertFalse(os.path.exists(cursor + ".nuevo"))
        leido = self.leer(inicio=1798455000)
        self.assertEqual((leido.datos, leido.notas, leido.error), (b"", [], None))  # sin nota: no hace falta un lote
        self.registros(["a", "b"])
        self.assertEqual(self.leer(inicio=1798455000).datos.count(b"\n"), 2)
        with open(cursor + ".nuevo") as fichero:
            self.assertEqual(fichero.read(), "2\n")  # el de la última línea leída
        os.replace(cursor + ".nuevo", cursor)
        self.registros(["a", "b", "c"])
        self.assertEqual(self.leer(inicio=1798455000).datos.count(b"\n"), 1)

    def test_sin_cursor_y_mas_de_lo_que_cabe_sigue_por_donde_iba(self):
        self.registros([f"linea {n}" for n in range(1, 10)])
        una = len(registro("linea 1", cursor="1")) + 1
        leido = self.leer(inicio=1798455000, maximo=una * 3 + 5)
        self.assertEqual((leido.datos.count(b"\n"), leido.notas), (3, ["sin cursor", "cortado"]))
        with open(os.path.join(self.carpeta, "cursor.nuevo")) as fichero:
            self.assertEqual(fichero.read(), "3\n")

    def test_un_cursor_raro_no_se_guarda(self):
        for raro in (None, 3, "a\nb", "-x", "", "x" * 400):
            with open(os.path.join(self.bin, "registros.txt"), "w", encoding="utf-8") as fichero:
                fichero.write(f"1\t{registro('a', cursor=raro)}\n")
            with self.subTest(raro=raro):
                self.assertIn("cursor", self.leer(inicio=1798455000).error)
                self.assertFalse(os.path.exists(os.path.join(self.carpeta, "cursor.nuevo")))

    def test_el_cursor_nuevo_va_aparte_hasta_que_se_hace_bueno(self):
        self.registros(["a"])
        self.leer()
        cursor = os.path.join(self.carpeta, "cursor")
        os.replace(cursor + ".nuevo", cursor)
        self.registros(["a", "b", "c"])
        leido = self.leer()
        self.assertEqual(leido.datos.count(b"\n"), 2)
        with open(cursor) as fichero:
            self.assertEqual(fichero.read(), "1")  # el bueno no cambia hasta que la pasada lo diga
        with open(cursor + ".nuevo") as fichero:
            self.assertEqual(fichero.read(), "3")

    def test_r6_lo_que_no_cabe_se_cuenta_y_se_descarta_por_lineas_enteras(self):
        self.registros(["x"])
        self.leer(inicio=None)
        os.replace(os.path.join(self.carpeta, "cursor.nuevo"), os.path.join(self.carpeta, "cursor"))
        self.registros(["x"] + [f"linea {i}" for i in range(100)])
        leido = self.leer(maximo=1000)
        self.assertTrue(leido.datos.endswith(b"\n"))
        self.assertLessEqual(len(leido.datos), 1000)
        self.assertTrue(any(n.startswith("descartados") for n in leido.notas))

    def test_un_error_se_explica_limpio_y_no_da_datos(self):
        with open(os.path.join(self.bin, "codigo"), "w") as fichero:
            fichero.write("3")
        leido = self.leer()
        self.assertIn("código 3", leido.error)
        self.assertNotIn("\x1b", leido.error)
        self.assertEqual(leido.datos, b"")

    def test_debian_12_sin_ninguna_entrada_no_es_un_error(self):
        """systemd 252: con --cursor-file y nada que dar sale con 1, sin escribir nada (un servidor sin SSH)."""
        open(os.path.join(self.bin, "systemd252"), "w").close()
        for inicio in (None, 1798455000):
            with self.subTest(inicio=inicio):
                leido = self.leer(inicio=inicio)
                self.assertEqual((leido.datos, leido.error), (b"", None))

    def test_un_codigo_1_con_explicacion_si_es_un_error(self):
        with open(os.path.join(self.bin, "codigo"), "w") as fichero:
            fichero.write("1")
        self.assertIn("código 1", self.leer().error)

    def test_si_tarda_demasiado_se_corta(self):
        open(os.path.join(self.bin, "lento"), "w").close()
        with mock.patch.object(journald, "TIEMPO_MAXIMO", 1):
            leido = self.leer()
        self.assertIn("tardó", leido.error)

    def test_el_entorno_no_se_hereda(self):
        self.assertNotIn("HOME", journald.ENTORNO)
        self.assertEqual(journald.ENTORNO["SYSTEMD_PAGER"], "")


class PasadaConJournald(ConJournalctl):
    def setUp(self) -> None:
        super().setUp()
        conf = "[entrada.ssh]\ntipo = journald\nfuente = ssh_journald\nunidad = ssh.service\n"
        self.escribir("conf/atalaya.conf", conf)
        self.datos = os.path.join(self.carpeta, "datos")
        os.makedirs(os.path.join(self.datos, "recogida"), mode=0o700)
        os.chmod(os.path.join(self.datos, "recogida"), 0o700)
        self.compartida = os.path.join(self.datos, "entrada")
        os.makedirs(self.compartida)
        os.chmod(self.compartida, 0o2770)

    def pasar(self):
        return pasada.pasada(os.getgid(), os.path.join(self.carpeta, "conf"), self.datos, AHORA, self.yo,
                             self.carpeta, (os.path.join(self.carpeta, "log"),), self.journalctl, None,
                             hacer_medidas=None,
                             hacer_subidas=None)

    def contenido(self, resumen) -> bytes:
        with open(os.path.join(self.compartida, resumen.lote, "ssh.log"), "rb") as fichero:
            return fichero.read()

    def test_primera_pasada_y_despues_lo_nuevo(self):
        self.registros(["viejo"])
        self.assertIsNone(self.pasar().lote)
        self.registros(["viejo", "Invalid user x from 198.51.100.9 port 4"])
        self.assertIn(b"Invalid user x", self.contenido(self.pasar()))
        self.assertIsNone(self.pasar().lote)

    def test_si_falla_el_lote_el_cursor_no_avanza(self):
        self.registros(["viejo"])
        self.pasar()
        self.registros(["viejo", "importante"])
        with mock.patch.object(lote, "escribir", side_effect=OSError("disco lleno")):
            with self.assertRaises(OSError):
                self.pasar()
        self.assertIn(b"importante", self.contenido(self.pasar()))

    def test_debian_12_lo_primero_que_llega_a_un_diario_vacio_no_se_pierde(self):
        open(os.path.join(self.bin, "systemd252"), "w").close()
        self.assertEqual(self.pasar().problemas, [])
        self.registros(["Invalid user x from 198.51.100.9 port 4"])
        self.assertIn(b"Invalid user x", self.contenido(self.pasar()))

    def test_un_error_de_journalctl_es_un_problema_en_el_lote(self):
        self.pasar()
        with open(os.path.join(self.bin, "codigo"), "w") as fichero:
            fichero.write("1")
        resumen = self.pasar()
        self.assertIn("journalctl terminó con el código 1", resumen.problemas[0])

    def test_el_cursor_queda_en_la_carpeta_propia_sin_copias(self):
        self.registros(["a"])
        self.pasar()
        recogida = os.path.join(self.datos, "recogida")
        self.assertEqual(sorted(os.listdir(recogida)), ["cursor-ssh", "estado.json"])
        self.assertEqual(stat.S_IMODE(os.stat(recogida).st_mode), 0o700)

    def test_sin_journalctl_es_un_problema(self):
        shutil.rmtree(self.bin)
        self.assertIn("No such file", self.pasar().problemas[0])


if __name__ == "__main__":
    unittest.main()
