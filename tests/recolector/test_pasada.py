import json
import os
import stat
import unittest
from unittest import mock

from atalaya.nucleo.config import ErrorConfiguracion
from atalaya.nucleo.ficheros import FicheroInseguro
from atalaya.recolector import lote, pasada
from tests.ayuda import AHORA, ConCarpeta


class Pasada(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.grupo = os.getgid()
        self.registro = self.escribir("log/auth.log", "vieja\n")
        self.configurar(f"[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = {self.registro}\n")
        self.datos = os.path.join(self.carpeta, "datos")
        os.makedirs(os.path.join(self.datos, "recogida"), mode=0o700)
        os.chmod(os.path.join(self.datos, "recogida"), 0o700)
        self.compartida = os.path.join(self.datos, "entrada")
        os.makedirs(self.compartida)
        os.chmod(self.compartida, 0o2770)

    def configurar(self, texto: str) -> None:
        self.escribir("conf/atalaya.conf", texto)

    def pasar(self):
        return pasada.pasada(
            self.grupo, os.path.join(self.carpeta, "conf"), self.datos, AHORA, self.yo, self.carpeta,
            (os.path.join(self.carpeta, "log"),),
        )

    def añadir(self, texto: str) -> None:
        with open(self.registro, "a", encoding="utf-8") as fichero:
            fichero.write(texto)

    def lotes(self) -> list[str]:
        return sorted(n for n in os.listdir(self.compartida) if n.startswith("lote-"))

    def test_primera_pasada_sin_lote_y_despues_lo_nuevo(self):
        self.assertIsNone(self.pasar().lote)
        self.añadir("nueva 1\nnueva 2\n")
        resumen = self.pasar()
        self.assertEqual(self.lotes(), [resumen.lote])
        carpeta = os.path.join(self.compartida, resumen.lote)
        with open(os.path.join(carpeta, "ssh.log"), "rb") as fichero:
            self.assertEqual(fichero.read(), b"nueva 1\nnueva 2\n")
        with open(os.path.join(carpeta, "lote.json"), encoding="utf-8") as fichero:
            manifiesto = json.load(fichero)
        esperado = {"fuente": "ssh_authlog", "bytes": 16, "lineas": 2, "notas": []}
        self.assertEqual(manifiesto["entradas"]["ssh"], esperado)
        self.assertIsNone(self.pasar().lote)  # sin nada nuevo, ningún lote

    def test_permisos_del_lote_y_nada_a_medias_en_la_carpeta_propia(self):
        self.pasar()
        self.añadir("x\n")
        carpeta = os.path.join(self.compartida, self.pasar().lote)
        self.assertEqual(stat.S_IMODE(os.stat(carpeta).st_mode), 0o770)
        for nombre in ("ssh.log", "lote.json"):
            info = os.stat(os.path.join(carpeta, nombre))
            self.assertEqual((stat.S_IMODE(info.st_mode), info.st_gid), (0o640, self.grupo))
        self.assertEqual(os.listdir(os.path.join(self.datos, "recogida")), ["estado.json"])

    def test_si_falla_el_lote_no_se_pierde_nada(self):
        self.pasar()
        self.añadir("importante\n")
        with mock.patch.object(lote, "escribir", side_effect=OSError("disco lleno")):
            with self.assertRaises(OSError):
                self.pasar()
        resumen = self.pasar()
        with open(os.path.join(self.compartida, resumen.lote, "ssh.log"), "rb") as fichero:
            self.assertEqual(fichero.read(), b"importante\n")

    def test_con_demasiados_lotes_espera_sin_avanzar(self):
        self.pasar()
        for i in range(lote.MAXIMO_PENDIENTES):
            os.mkdir(os.path.join(self.compartida, f"lote-{i:02d}"))
        self.añadir("espera\n")
        self.assertTrue(self.pasar().atrasado)
        os.rmdir(os.path.join(self.compartida, "lote-00"))
        resumen = self.pasar()
        with open(os.path.join(self.compartida, resumen.lote, "ssh.log"), "rb") as fichero:
            self.assertEqual(fichero.read(), b"espera\n")

    def test_un_registro_cambiado_por_un_enlace_es_un_problema_en_el_lote(self):
        self.pasar()
        secreto = self.escribir("secreto", "no\n")
        os.unlink(self.registro)
        os.symlink(secreto, self.registro)
        resumen = self.pasar()
        self.assertEqual(len(resumen.problemas), 1)
        self.assertIn("enlace simbólico", resumen.problemas[0])
        with open(os.path.join(self.compartida, resumen.lote, "lote.json"), encoding="utf-8") as fichero:
            self.assertEqual(json.load(fichero)["problemas"], resumen.problemas)

    def test_journald_aun_no(self):
        self.configurar("[entrada.ssh]\ntipo = journald\nfuente = ssh_journald\nunidad = ssh.service\n")
        self.assertIn("journald", self.pasar().problemas[0])

    def test_la_configuracion_ajena_al_recolector_no_carga_modulos(self):
        # Una regla que no existe: el recolector no la mira (es cosa del analizador), y no carga ningún módulo.
        self.configurar(f"[entrada.ssh]\ntipo = fichero\nfuente = no_existe\nruta = {self.registro}\nraro = 1\n"
                        "[regla.no_existe]\n[salida.tampoco]\n")
        self.assertEqual(self.pasar().problemas, [])

    def test_r12_capa_1_fuera_de_las_permitidas(self):
        fuera = self.escribir("otra/x.log", "")
        self.configurar(f"[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = {fuera}\n")
        with self.assertRaisesRegex(ErrorConfiguracion, "solo se puede vigilar dentro"):
            self.pasar()

    def test_r10_carpetas_inseguras(self):
        os.chmod(self.compartida, 0o2777)
        with self.assertRaisesRegex(FicheroInseguro, "sin escritura para otros"):
            self.pasar()
        os.chmod(self.compartida, 0o2770)
        os.chmod(os.path.join(self.datos, "recogida"), 0o770)
        with self.assertRaisesRegex(FicheroInseguro, "chmod go-w"):
            self.pasar()

    def test_estado_roto_empieza_de_cero(self):
        self.pasar()
        with open(os.path.join(self.datos, "recogida", "estado.json"), "w", encoding="utf-8") as fichero:
            fichero.write('{"entradas": {"ssh": {"ruta": 1}}}')
        resumen = self.pasar()
        self.assertIn("estado del recolector estaba roto", resumen.problemas[0])


if __name__ == "__main__":
    unittest.main()
