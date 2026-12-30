import os
import stat
import unittest
from pathlib import Path

from atalaya.nucleo import hijo
from atalaya.nucleo.ficheros import (
    FicheroInseguro, abrir_carpeta_sin_enlaces, abrir_sin_enlaces, comprobar_carpetas, escribir_atomico, leer_de_root,
    leer_seguro,
)
from tests.ayuda import ConCarpeta


class LeerSeguro(ConCarpeta):
    def test_lee_un_fichero_normal(self):
        ruta = self.escribir("a.txt", "hola")
        leido = leer_seguro(ruta)
        self.assertEqual(leido.datos, b"hola")
        self.assertFalse(leido.cortado)

    def test_no_sigue_enlaces_simbolicos(self):
        objetivo = self.escribir("secreto", "no")
        enlace = os.path.join(self.carpeta, "enlace")
        os.symlink(objetivo, enlace)
        with self.assertRaisesRegex(FicheroInseguro, "enlace simbólico"):
            leer_seguro(enlace)

    def test_no_se_queda_colgado_con_una_tuberia(self):
        tuberia = os.path.join(self.carpeta, "fifo")
        os.mkfifo(tuberia)
        with self.assertRaisesRegex(FicheroInseguro, "no es un fichero normal"):
            leer_seguro(tuberia)

    def test_rechaza_carpetas_y_dispositivos(self):
        with self.assertRaises(FicheroInseguro):
            leer_seguro(self.carpeta)
        with self.assertRaises(FicheroInseguro):
            leer_seguro("/dev/null")

    def test_corta_en_el_maximo(self):
        ruta = self.escribir("grande", "x" * 1000)
        leido = leer_seguro(ruta, maximo=100)
        self.assertEqual(len(leido.datos), 100)
        self.assertTrue(leido.cortado)


class LeerDeRoot(ConCarpeta):
    def test_acepta_lo_que_es_del_dueno_y_nadie_mas_escribe(self):
        ruta = self.escribir("conf/atalaya.conf", "[atalaya]\n")
        self.assertEqual(leer_de_root(ruta, dueno_esperado=self.yo, hasta=self.carpeta).datos, b"[atalaya]\n")

    def test_rechaza_un_fichero_que_otros_pueden_escribir(self):
        ruta = self.escribir("conf/atalaya.conf", "", modo=0o666)
        with self.assertRaisesRegex(FicheroInseguro, "chmod go-w"):
            leer_de_root(ruta, dueno_esperado=self.yo, hasta=self.carpeta)

    def test_rechaza_si_una_carpeta_de_arriba_la_pueden_escribir_otros(self):
        ruta = self.escribir("conf/modulos/a.py", "")
        os.chmod(os.path.join(self.carpeta, "conf"), 0o777)
        with self.assertRaisesRegex(FicheroInseguro, "conf: otros usuarios"):
            leer_de_root(ruta, dueno_esperado=self.yo, hasta=self.carpeta)

    def test_rechaza_otro_dueno(self):
        ruta = self.escribir("conf/atalaya.conf", "")
        with self.assertRaisesRegex(FicheroInseguro, "chown"):
            leer_de_root(ruta, dueno_esperado=self.yo + 1, hasta=self.carpeta)

    def test_rechaza_un_enlace_en_el_camino(self):
        self.escribir("real/atalaya.conf", "")
        os.symlink(os.path.join(self.carpeta, "real"), os.path.join(self.carpeta, "conf"))
        with self.assertRaises(FicheroInseguro):
            comprobar_carpetas(os.path.join(self.carpeta, "conf"), self.yo, self.carpeta)

    def test_en_el_servidor_mira_hasta_la_raiz(self):
        # Sin «hasta», sube hasta / y la carpeta temporal está dentro de /tmp, que escribe cualquiera.
        ruta = self.escribir("conf/atalaya.conf", "")
        if stat.S_IMODE(os.stat(os.path.dirname(self.carpeta)).st_mode) & 0o022:
            with self.assertRaises(FicheroInseguro):
                leer_de_root(ruta, dueno_esperado=self.yo)


class AbrirSinEnlaces(ConCarpeta):
    @unittest.skipUnless(os.geteuid() == 0, "hace falta root (en la CI, dentro del contenedor)")
    def test_atraviesa_una_carpeta_que_no_puede_listar(self):
        # ADR 0021: /var/lib/atalaya es 0711. Se puede pasar por ella, pero no leerla.
        dentro = os.path.join(self.carpeta, "dentro")
        os.mkdir(dentro)
        os.chmod(dentro, 0o755)
        Path(dentro, "f").write_bytes(b"hola")
        os.chmod(self.carpeta, 0o711)

        def leer() -> bytes:
            os.listdir(abrir_carpeta_sin_enlaces(dentro))
            return os.read(abrir_sin_enlaces(os.path.join(dentro, "f")), 10)

        self.assertEqual(hijo.como(54321, 54321, leer, 5, 100), b"hola")
        # Leerla a ella sigue sin poder.
        self.assertIsNone(hijo.como(54321, 54321, lambda: str(abrir_carpeta_sin_enlaces(self.carpeta)).encode(), 5, 100))

    def test_un_enlace_en_medio_del_camino_no_vale(self):
        os.makedirs(os.path.join(self.carpeta, "a", "b"))
        Path(self.carpeta, "a", "b", "f").write_bytes(b"x")
        os.symlink("a", os.path.join(self.carpeta, "enlace"))
        for abrir, ruta in ((abrir_carpeta_sin_enlaces, "enlace"), (abrir_carpeta_sin_enlaces, "enlace/b"),
                            (abrir_sin_enlaces, "enlace/b/f")):
            with self.subTest(ruta=ruta), self.assertRaises(FicheroInseguro):
                abrir(os.path.join(self.carpeta, ruta))

    def test_la_raiz(self):
        fd = abrir_carpeta_sin_enlaces("/")
        self.addCleanup(os.close, fd)
        self.assertIn("etc", os.listdir(fd))


class EscribirAtomico(ConCarpeta):
    def test_escribe_con_los_permisos_pedidos(self):
        ruta = os.path.join(self.carpeta, "estado.json")
        escribir_atomico(ruta, b"{}", 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(ruta).st_mode), 0o600)
        self.assertEqual(Path(ruta).read_bytes(), b"{}")

    def test_sustituye_un_enlace_simbolico_sin_seguirlo(self):
        victima = self.escribir("victima", "intacto")
        ruta = os.path.join(self.carpeta, "estado.json")
        os.symlink(victima, ruta)
        escribir_atomico(ruta, b"nuevo")
        self.assertFalse(os.path.islink(ruta))
        self.assertEqual(Path(victima).read_text(), "intacto")

    def test_no_deja_temporales(self):
        escribir_atomico(os.path.join(self.carpeta, "a"), b"1")
        self.assertEqual(os.listdir(self.carpeta), ["a"])


if __name__ == "__main__":
    unittest.main()
