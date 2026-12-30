import os
import unittest

from atalaya.envio import buzon
from atalaya.nucleo import mensajes
from atalaya.nucleo.contratos import Aviso, Gravedad
from atalaya.nucleo.ficheros import abrir_carpeta_sin_enlaces
from tests.ayuda import AHORA, ConCarpeta

AVISO = Aviso("cadena.ataque", Gravedad.CRITICO, "Posible ataque en marcha", "cuerpo", "c")
DATOS = mensajes.crear(AVISO, "aviso", AHORA, "web-1")


def nombre(n: int) -> str:
    return f"aviso-20261230T1100{n:02}-{n:016x}.json"


class Buzon(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.carpeta = os.path.realpath(self.carpeta)
        self.salida = os.path.join(self.carpeta, "salida")
        os.mkdir(self.salida)
        self.fd = abrir_carpeta_sin_enlaces(self.salida)
        self.addCleanup(os.close, self.fd)

    def poner(self, n: int, datos: bytes = DATOS) -> str:
        with open(os.path.join(self.salida, nombre(n)), "wb") as fichero:
            fichero.write(datos)
        return nombre(n)

    def test_uno_hostil_no_para_a_los_demas(self):
        fuera = self.escribir("fuera.json", DATOS.decode())
        bueno, ultimo = self.poner(10), self.poner(30)
        os.symlink(fuera, os.path.join(self.salida, nombre(11)))
        os.link(self.escribir("otro.json", DATOS.decode()), os.path.join(self.salida, nombre(12)))
        os.mkfifo(os.path.join(self.salida, nombre(13)))
        os.mkdir(os.path.join(self.salida, nombre(14)))
        self.poner(15, b" " * (mensajes.MAXIMO + 1))
        self.poner(16, b"{no es json")
        hostiles = [nombre(n) for n in (11, 12, 13, 15, 16)]  # la carpeta ni se mira
        if os.geteuid() == 0:
            self.poner(17)
            os.chown(os.path.join(self.salida, nombre(17)), 1000, 1000)
            hostiles.append(nombre(17))
        validos, malos = buzon.leer(self.fd, os.getuid())
        self.assertEqual(list(validos), [bueno, ultimo])
        self.assertEqual(validos[bueno].titulo, AVISO.titulo)
        self.assertEqual(sorted(malos), hostiles)

        buzon.borrar(self.fd, malos)
        self.assertEqual(sorted(os.listdir(self.salida)), sorted([bueno, nombre(14), ultimo]))  # la carpeta se queda
        with open(fuera, encoding="utf-8") as fichero:
            self.assertEqual(fichero.read(), DATOS.decode())  # borrar el enlace no toca a dónde apunta

    def test_muchas_carpetas_no_tapan_los_avisos(self):
        for n in range(300):
            os.mkdir(os.path.join(self.salida, f"aviso-20200101T000000-{n:016x}.json"))
        bueno = self.poner(10)
        self.assertEqual((list(buzon.leer(self.fd, os.getuid())[0]), buzon.leer(self.fd, os.getuid())[1]), ([bueno], []))

    def test_lo_que_no_es_un_aviso_ni_se_mira(self):
        self.escribir("salida/notas.txt", "x")
        self.escribir("salida/.aviso-20261230T110001-0000000000000001.json", "x")
        self.escribir("salida/aviso-20261230T110001-0000000000000001.json.bak", "x")
        self.assertEqual(buzon.leer(self.fd, os.getuid()), ({}, []))

    def test_como_mucho_los_primeros(self):
        for n in range(buzon.MAXIMO_POR_PASADA + 5):
            with open(os.path.join(self.salida, f"aviso-20261230T110000-{n:016x}.json"), "wb") as fichero:
                fichero.write(DATOS)
        validos, _ = buzon.leer(self.fd, os.getuid())
        self.assertEqual(len(validos), buzon.MAXIMO_POR_PASADA)
        self.assertEqual(next(iter(validos)), f"aviso-20261230T110000-{0:016x}.json")

    def test_borrar_uno_que_ya_no_esta(self):
        buzon.borrar(self.fd, [nombre(1), self.poner(2)])
        self.assertEqual(os.listdir(self.salida), [])


if __name__ == "__main__":
    unittest.main()
