import os
import unittest

from atalaya.recolector import actualizaciones as a
from tests.ayuda import ConCarpeta

DATOS = os.path.join(os.path.dirname(os.path.dirname(__file__)), "datos", "apt")
INRELEASE = """-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

Origin: Debian
Label: Debian-Security
Suite: {suite}
Codename: {codigo}
Date: {fecha}
Valid-Until: Mon, 04 Jan 2027 01:13:00 UTC
Description: Debian x Security Updates
SHA256:
 0123 456 main/binary-arm64/Packages
"""


def leer_datos(nombre: str) -> str:
    with open(os.path.join(DATOS, nombre), encoding="utf-8") as fichero:
        return fichero.read()


class Contar(unittest.TestCase):
    def test_lineas_reales_de_debian_y_ubuntu(self):
        # Debian: «Debian-Security:12/oldstable-security»; Ubuntu: varias suites, una de ellas -security.
        self.assertEqual(a.contar(leer_datos("debian-12.txt")), (1, 5))
        self.assertEqual(a.contar(leer_datos("ubuntu-24.04.txt")), (5, 2))

    def test_paquete_nuevo_y_lineas_que_no_son_inst(self):
        salida = (
            "NOTE: This is only a simulation!\n"
            "Inst linux-image-6.12.130+deb13-arm64 (6.12.130-1 Debian-Security:13/stable-security [arm64])\n"
            "Conf linux-image-6.12.130+deb13-arm64 (6.12.130-1 Debian-Security:13/stable-security [arm64])\n"
            "Inst rara\n"
        )
        self.assertEqual(a.contar(salida), (1, 0))

    def test_pendientes_usa_apt_get_simulando(self):
        llamadas = []

        def ejecutar(argumentos):
            llamadas.append(argumentos)
            return leer_datos("debian-12.txt")

        self.assertEqual(a.pendientes(ejecutar), (1, 5))
        self.assertEqual(llamadas, [[a.APT_GET, "-s", "-qq", "-o", "Debug::NoLocking=1", "dist-upgrade"]])
        self.assertIsNone(a.pendientes(lambda argumentos: None))


class Lista(ConCarpeta):
    def lista(self, nombre: str, suite: str, fecha: str) -> None:
        self.escribir(f"listas/{nombre}", INRELEASE.format(suite=suite, codigo=suite, fecha=fecha))

    def test_la_fecha_firmada_de_la_lista_de_seguridad_mas_nueva(self):
        self.lista("deb_dists_trixie_InRelease", "stable", "Mon, 28 Dec 2026 09:00:00 UTC")
        self.lista("sec_dists_trixie-security_InRelease", "stable-security", "Mon, 28 Dec 2026 01:13:00 UTC")
        self.lista("ubu_dists_noble-security_InRelease", "noble-security", "Sun, 27 Dec 2026  9:43:53 UTC")
        self.lista("otro_Packages", "x-security", "Tue, 29 Dec 2026 00:00:00 UTC")  # no es un Release
        carpeta = os.path.join(self.carpeta, "listas")
        self.assertEqual(a.lista_seguridad(carpeta), 1798420380)  # 2026-12-28 01:13:00 UTC

    def test_sin_fuente_de_seguridad_o_sin_carpeta(self):
        self.lista("deb_dists_trixie_InRelease", "stable", "Mon, 28 Dec 2026 09:00:00 UTC")
        self.assertEqual(a.lista_seguridad(os.path.join(self.carpeta, "listas")), -1)
        self.assertIsNone(a.lista_seguridad(os.path.join(self.carpeta, "no")))

    def test_un_enlace_o_una_fecha_rara_no_cuentan(self):
        self.lista("bien_InRelease", "stable", "Mon, 28 Dec 2026 09:00:00 UTC")
        self.lista("rara_dists_x-security_InRelease", "x-security", "ayer")
        destino = self.escribir("fuera.txt", INRELEASE.format(suite="y-security", codigo="y", fecha="Mon, 28 Dec "
                                                              "2026 09:00:00 UTC"))
        os.symlink(destino, os.path.join(self.carpeta, "listas", "enlace_InRelease"))
        self.assertEqual(a.lista_seguridad(os.path.join(self.carpeta, "listas")), -1)

    def test_cabecera(self):
        campos = a.cabecera(INRELEASE.format(suite="s", codigo="c", fecha="hoy").encode())
        self.assertEqual((campos["Suite"], campos["Date"]), ("s", "hoy"))
        self.assertNotIn("SHA256", {k for k, v in campos.items() if v})  # la lista de ficheros no entra


class Automaticas(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.unattended = self.escribir("bin/unattended-upgrade", "")
        self.temporizador = os.path.join(self.carpeta, "apt-daily-upgrade.timer")
        self.activo = os.path.join(self.carpeta, "timers.target.wants", "apt-daily-upgrade.timer")
        os.makedirs(os.path.dirname(self.activo))
        os.symlink("/lib/systemd/system/apt-daily-upgrade.timer", self.activo)

    def modo(self, valor: "str | None" = '"1"'):
        salida = None if valor is None else f"APT::Periodic::Unattended-Upgrade {valor};\n"
        return a.automaticas(lambda argumentos: salida, self.unattended, self.temporizador, self.activo)

    def test_activas_apagadas_y_sin_instalar(self):
        self.assertEqual(self.modo(), "activas")
        self.assertEqual(self.modo('"0"'), "apagadas")
        self.assertIsNone(self.modo(None))
        os.remove(self.activo)
        self.assertEqual(self.modo(), "apagadas")  # sin el temporizador activado no se ponen solas
        os.symlink("/dev/null", self.temporizador)
        self.assertEqual(self.modo(), "apagadas")
        os.remove(self.unattended)
        self.assertEqual(self.modo(), "sin-instalar")

    def test_temporizador_enmascarado(self):
        os.symlink("/dev/null", self.temporizador)
        self.assertEqual(self.modo(), "apagadas")


class Versiones(unittest.TestCase):
    def test_como_dpkg(self):
        casos = [  # (a, b, signo de a - b), sacados de las pruebas de dpkg
            ("1.0", "1.0", 0), ("1.0", "1.1", -1), ("1.10", "1.9", 1), ("1:1.0", "2.0", 1),
            ("1.0~rc1", "1.0", -1), ("1.0", "1.0+deb1", -1), ("1.0-1", "1.0-2", -1), ("1.0a", "1.0", 1),
            ("2.36-9+deb12u10", "2.36-9+deb12u9", 1), ("7.0.0-56", "7.0.0-48", 1),
            ("6.12.122+deb13", "6.12.43+deb13", 1),
            ("1.0.0", "1.0", 1), ("1.0-0", "1.0", 0),
        ]
        for primera, segunda, signo in casos:
            with self.subTest(a=primera, b=segunda):
                resultado = a.comparar_versiones(primera, segunda)
                self.assertEqual((resultado > 0) - (resultado < 0), signo)

    def test_separar_nucleo(self):
        self.assertEqual(a.separar_nucleo("7.0.0-56-generic"), ("7.0.0-56", "generic"))
        self.assertEqual(a.separar_nucleo("6.12.122+deb13-cloud-arm64"), ("6.12.122+deb13", "cloud-arm64"))
        self.assertEqual(a.separar_nucleo("6.8.0-1012-aws"), ("6.8.0-1012", "aws"))


class Reinicio(ConCarpeta):
    def nucleo(self, nombre: str, momento: int) -> None:
        ruta = self.escribir(f"boot/vmlinuz-{nombre}", "")
        os.utime(ruta, (momento, momento))

    def test_un_nucleo_mas_nuevo_del_mismo_tipo(self):
        self.nucleo("7.0.0-48-generic", 1000)
        self.nucleo("7.0.0-56-generic", 2000)
        self.nucleo("7.0.0-60-lowlatency", 3000)  # de otro tipo: no cuenta
        self.escribir("boot/config-7.0.0-99-generic", "")
        boot, aviso = os.path.join(self.carpeta, "boot"), os.path.join(self.carpeta, "reboot-required")
        self.assertEqual(a.reinicio(boot, "7.0.0-56-generic", aviso), ("", None))
        self.assertEqual(a.reinicio(boot, "7.0.0-48-generic", aviso), ("7.0.0-56-generic", 2000))
        ruta = self.escribir("reboot-required", "*** System restart required ***\n")
        os.utime(ruta, (1500, 1500))
        self.assertEqual(a.reinicio(boot, "7.0.0-48-generic", aviso), ("7.0.0-56-generic", 1500))
        self.assertEqual(a.reinicio(boot, "7.0.0-56-generic", aviso), ("", 1500))


class Soporte(ConCarpeta):
    def test_fin_del_soporte_de_debian_y_ubuntu(self):
        self.escribir("info/debian.csv", "version,codename,series,created,release,eol,eol-lts,eol-elts\n"
                                         "12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-06-10,2028-06-30,2033-06-30\n"
                                         "14,Forky,forky,2025-08-09\n")
        self.escribir("info/ubuntu.csv", "version,codename,series,created,release,eol,eol-server,eol-esm\n"
                                         "24.04 LTS,Noble Numbat,noble,2023-10-26,2024-04-25,2029-05-31,2029-05-31,"
                                         "2034-04-25\n")
        carpeta = os.path.join(self.carpeta, "info")
        self.assertEqual(a.fin_soporte("debian", "bookworm", carpeta), "2028-06-30")  # el del LTS
        self.assertEqual(a.fin_soporte("ubuntu", "noble", carpeta), "2029-05-31")     # sin ESM
        self.assertIsNone(a.fin_soporte("debian", "forky", carpeta))  # aún sin fecha
        self.assertIsNone(a.fin_soporte("debian", "sid", carpeta))
        self.assertIsNone(a.fin_soporte("arch", "x", carpeta))
        self.assertIsNone(a.fin_soporte("debian", "../../x", carpeta))

    def test_os_release_sin_seguir_enlaces(self):
        real = self.escribir("usr/os-release", 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\n'
                                               "VERSION_CODENAME=trixie\nHOME_URL=x\n")
        enlace = os.path.join(self.carpeta, "os-release")
        os.symlink(real, enlace)
        self.assertEqual(a.sistema((enlace, real)), {"PRETTY_NAME": "Debian GNU/Linux 13 (trixie)", "ID": "debian",
                                                     "VERSION_CODENAME": "trixie"})
        self.assertEqual(a.sistema((enlace,)), {})


class Hacer(unittest.TestCase):
    def test_si_apt_falla_es_un_problema_y_lo_demas_sigue(self):
        datos, problemas = a.hacer(lambda argumentos: None)
        self.assertIsNone(datos["seguridad"])
        self.assertTrue(any("apt-get -s" in problema for problema in problemas))
        self.assertEqual(set(datos), {"seguridad", "otras", "lista", "automaticas", "nucleo", "reinicio", "sistema",
                                      "soporte"})


if __name__ == "__main__":
    unittest.main()
