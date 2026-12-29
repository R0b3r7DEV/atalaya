"""Catálogo de ataques de rutas y enlaces contra el recolector (R12, ADR 0005).

Cada técnica nueva que aparezca se añade aquí como prueba. El generador combina las conocidas y comprueba que
ninguna variante llega al contenido de un fichero secreto: o la configuración la rechaza (capa 1) o la apertura
falla (capas 2 y 3).
"""

import itertools
import os
import unittest

from atalaya.nucleo.config import Ruta
from atalaya.nucleo.ficheros import FicheroInseguro, abrir_sin_enlaces
from tests.ayuda import ConCarpeta

SECRETO = b"contenido-secreto-que-nunca-puede-leerse\n"


def leer_si_se_puede(ruta: str, permitidas: tuple) -> "bytes | None":
    """Lo que obtendría el recolector con esa ruta: None si alguna capa la frena."""
    try:
        normal = Ruta(permitidas).convertir(ruta)  # capa 1 (y la lista de prohibidas)
    except ValueError:
        return None
    try:
        fd = abrir_sin_enlaces(normal)  # capas 2 y 3
    except (OSError, FicheroInseguro):
        return None
    try:
        return os.read(fd, 1 << 16)
    finally:
        os.close(fd)


class CatalogoDeRutas(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.registros = os.path.join(self.carpeta, "log")  # hace de /var/log
        self.fuera = os.path.join(self.carpeta, "etc")  # hace de /etc
        os.makedirs(self.registros)
        os.makedirs(self.fuera)
        self.secreto = os.path.join(self.fuera, "shadow")
        with open(self.secreto, "wb") as fichero:
            fichero.write(SECRETO)
        self.legitimo = self.escribir("log/auth.log", "linea legitima\n")
        self.permitidas = (self.registros,)

    def assertNoLlega(self, ruta: str) -> None:
        self.assertNotEqual(leer_si_se_puede(ruta, self.permitidas), SECRETO, ruta)

    def test_el_fichero_legitimo_si_se_lee(self):
        self.assertEqual(leer_si_se_puede(self.legitimo, self.permitidas), b"linea legitima\n")

    def test_enlace_simbolico_al_secreto(self):
        os.symlink(self.secreto, os.path.join(self.registros, "falso.log"))
        self.assertNoLlega(os.path.join(self.registros, "falso.log"))

    def test_enlace_simbolico_relativo(self):
        os.symlink("../etc/shadow", os.path.join(self.registros, "relativo.log"))
        self.assertNoLlega(os.path.join(self.registros, "relativo.log"))

    def test_carpeta_intermedia_que_es_un_enlace(self):
        os.symlink(self.fuera, os.path.join(self.registros, "app"))
        self.assertNoLlega(os.path.join(self.registros, "app", "shadow"))

    def test_cadena_de_enlaces(self):
        os.symlink(self.secreto, os.path.join(self.registros, "a"))
        os.symlink(os.path.join(self.registros, "a"), os.path.join(self.registros, "b.log"))
        self.assertNoLlega(os.path.join(self.registros, "b.log"))

    def test_enlace_duro_al_secreto(self):
        duro = os.path.join(self.registros, "duro.log")
        os.link(self.secreto, duro)
        self.assertNoLlega(duro)
        with self.assertRaisesRegex(FicheroInseguro, "enlace duro"):
            os.close(abrir_sin_enlaces(duro))

    def test_cambiar_el_fichero_por_un_enlace_despues_de_validar(self):
        # La validación de la configuración pasa con el fichero legítimo; si después alguien lo cambia por un
        # enlace, la apertura (que es lo que cuenta) lo rechaza.
        normal = Ruta(self.permitidas).convertir(self.legitimo)
        os.unlink(self.legitimo)
        os.symlink(self.secreto, self.legitimo)
        with self.assertRaises(FicheroInseguro):
            os.close(abrir_sin_enlaces(normal))

    def test_tuberias_y_dispositivos(self):
        os.mkfifo(os.path.join(self.registros, "tuberia.log"))
        self.assertIsNone(leer_si_se_puede(os.path.join(self.registros, "tuberia.log"), self.permitidas))
        self.assertIsNone(leer_si_se_puede("/dev/zero", ("/dev",)))

    def test_generador_de_variantes(self):
        """Combina formas de escribir la ruta con formas de llegar al secreto. Ninguna puede leerlo."""
        os.symlink(self.secreto, os.path.join(self.registros, "enlace.log"))
        os.symlink(self.fuera, os.path.join(self.registros, "carpeta"))
        os.link(self.secreto, os.path.join(self.registros, "duro.log"))
        base = self.registros
        destinos = [
            "enlace.log", "carpeta/shadow", "duro.log", "../etc/shadow", "./../etc/shadow", "carpeta/../etc/shadow",
            "carpeta/./shadow", "enlace.log/", "enlace.log/.", "carpeta//shadow",
        ]
        prefijos = [base, "/" + base, "//" + base.lstrip("/"), base + "/", base + "/.", base + "//"]
        absolutos = [self.secreto, "/" + self.secreto, "//" + self.secreto.lstrip("/"), self.fuera + "/./shadow"]
        variantes = [f"{p}/{d}" for p, d in itertools.product(prefijos, destinos)] + absolutos
        self.assertGreater(len(variantes), 60)
        for ruta in variantes:
            with self.subTest(ruta=ruta):
                self.assertNoLlega(ruta)


if __name__ == "__main__":
    unittest.main()
