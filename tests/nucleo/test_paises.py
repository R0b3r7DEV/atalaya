import gzip
import ipaddress
import os
import time
import unittest
import urllib.error
from datetime import date

from atalaya import descarga_paises
from atalaya.nucleo import paises
from tests.ayuda import ConCarpeta

CSV = """1.0.0.0,1.0.0.255,AU
1.0.1.0,1.0.3.255,CN
8.8.8.0,8.8.8.255,US
203.0.113.0,203.0.113.255,ES
255.255.255.0,255.255.255.255,QQ
2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,DE
2a00:1450::,2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff,IE
"""


def comprimir(texto: str) -> bytes:
    return gzip.compress(texto.encode("ascii"))


def indice(texto: str = CSV) -> paises.Indice:
    return paises.desde_bytes(descarga_paises.construir(comprimir(texto), minimo=1))


class Buscar(unittest.TestCase):
    def test_ipv4_ipv6_y_mapeadas(self):
        i = indice()
        casos = {
            "1.0.0.0": "AU", "1.0.0.255": "AU", "1.0.1.0": "CN", "1.0.3.255": "CN", "8.8.8.8": "US",
            "203.0.113.7": "ES", "::ffff:203.0.113.7": "ES", "2001:db8::5": "DE", "[2001:db8::5]": "DE",
            "2a00:1450:4003::1": "IE", "fe80::1%eth0": "ZZ",
            "1.0.4.0": "ZZ", "0.0.0.1": "ZZ", "9.9.9.9": "ZZ", "2001:db9::1": "ZZ", "::1": "ZZ",
            "255.255.255.255": "ZZ",  # código que no es un país: ZZ
            "no es una ip": "ZZ", "": "ZZ", "1.2.3.4.5": "ZZ", "x" * 5000: "ZZ",
        }
        for ip, codigo in casos.items():
            with self.subTest(ip=ip[:40]):
                self.assertEqual(i.pais(ip), codigo)
        self.assertEqual(i.rangos, 7)

    def test_nombres_en_espanol(self):
        self.assertEqual(paises.nombre("ES"), "España")
        self.assertEqual(paises.nombre("ZZ"), "un país desconocido")
        self.assertEqual(paises.nombre("QQ"), "un país desconocido")

    def test_rapido_con_muchos_rangos(self):
        lineas = [f"{ipaddress.IPv4Address(i * 256)},{ipaddress.IPv4Address(i * 256 + 255)},ES" for i in range(1, 60001)]
        lineas += [f"2001:{i:x}::,2001:{i:x}:ffff:ffff:ffff:ffff:ffff:ffff,DE" for i in range(1, 40001)]
        datos = descarga_paises.construir(comprimir("\n".join(lineas) + "\n"))
        i = paises.desde_bytes(datos)
        inicio = time.perf_counter()
        for n in range(2000):
            i.pais(str(ipaddress.IPv4Address(n * 7919 % (60000 * 256))))
            i.pais(f"2001:{n % 40000 + 1:x}::1")
        self.assertLess(time.perf_counter() - inicio, 1)
        self.assertEqual(i.pais("0.1.0.5"), "ES")
        self.assertEqual(i.pais("2001:9c40::1"), "DE")


class Construir(unittest.TestCase):
    def rechaza(self, texto: str, **opciones):
        with self.assertRaises(descarga_paises.BaseInvalida):
            descarga_paises.construir(comprimir(texto), **{"minimo": 1, **opciones})

    def test_bases_que_no_valen(self):
        for texto in (
            "1.0.1.0,1.0.3.255,CN\n1.0.0.0,1.0.0.255,AU\n",   # sin ordenar
            "1.0.0.0,1.0.1.255,AU\n1.0.1.0,1.0.3.255,CN\n",   # se solapan
            "1.0.0.5,1.0.0.1,AU\n",                           # al revés
            "1.0.0.0,2001:db8::,AU\n",                        # dos familias
            "1.0.0.0,1.0.0.255,au\n",                         # código en minúsculas
            '"1.0.0.0","1.0.0.255","AU"\n',                   # otro formato
            "1.0.0.0,1.0.0.255,AU,extra\n",
            "999.0.0.0,999.0.0.255,AU\n",
            "<html>error</html>\n",
        ):
            with self.subTest(texto=texto):
                self.rechaza(texto)

    def test_pocos_rangos_gzip_roto_y_bomba(self):
        self.rechaza(CSV, minimo=100)
        with self.assertRaises(descarga_paises.BaseInvalida):
            descarga_paises.construir(b"no es gzip", minimo=1)
        self.rechaza(CSV * 1, maximo=50)  # descomprimida pasa del máximo


class Leer(ConCarpeta):
    def test_leer_y_lo_que_no_vale(self):
        datos = descarga_paises.construir(comprimir(CSV), minimo=1)
        self.assertIsNone(paises.leer(self.carpeta))
        self.escribir("paises.idx", "")
        with open(os.path.join(self.carpeta, "paises.idx"), "wb") as fichero:
            fichero.write(datos)
        self.assertEqual(paises.leer(self.carpeta).pais("8.8.8.8"), "US")
        for roto in (datos[:-1], b"OTRA-COSA" + datos[9:], datos + b"x"):
            with open(os.path.join(self.carpeta, "paises.idx"), "wb") as fichero:
                fichero.write(roto)
            self.assertIsNone(paises.leer(self.carpeta))

    def test_un_enlace_no_se_sigue(self):
        os.makedirs(os.path.join(self.carpeta, "otra"))
        with open(os.path.join(self.carpeta, "otra", "paises.idx"), "wb") as fichero:
            fichero.write(descarga_paises.construir(comprimir(CSV), minimo=1))
        os.makedirs(os.path.join(self.carpeta, "aqui"))
        os.symlink(os.path.join(self.carpeta, "otra", "paises.idx"), os.path.join(self.carpeta, "aqui", "paises.idx"))
        self.assertIsNone(paises.leer(os.path.join(self.carpeta, "aqui")))


class Actualizar(ConCarpeta):
    def test_si_no_esta_la_del_mes_usa_la_anterior(self):
        pedidas = []

        def descargar(direccion):
            pedidas.append(direccion)
            if "2027-01" in direccion:
                raise urllib.error.HTTPError(direccion, 404, "Not Found", {}, None)
            return comprimir(CSV)

        original = descarga_paises.MINIMO_RANGOS
        descarga_paises.MINIMO_RANGOS = 1
        try:
            mes, rangos = descarga_paises.actualizar(self.carpeta, date(2027, 1, 2), descargar)
        finally:
            descarga_paises.MINIMO_RANGOS = original
        self.assertEqual((mes, rangos), ("2026-12", 7))
        self.assertEqual(pedidas, [
            "https://download.db-ip.com/free/dbip-country-lite-2027-01.csv.gz",
            "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz",
        ])
        self.assertEqual(os.stat(os.path.join(self.carpeta, "paises.idx")).st_mode & 0o777, 0o644)

    def test_una_base_mala_no_sustituye_a_la_buena(self):
        with open(os.path.join(self.carpeta, "paises.idx"), "wb") as fichero:
            fichero.write(descarga_paises.construir(comprimir(CSV), minimo=1))
        with self.assertRaises(descarga_paises.BaseInvalida):
            descarga_paises.actualizar(self.carpeta, date(2027, 1, 2), lambda d: comprimir("basura\n"))
        self.assertEqual(paises.leer(self.carpeta).pais("8.8.8.8"), "US")
        with self.assertRaises(descarga_paises.BaseInvalida):
            descarga_paises.actualizar(self.carpeta, date(2027, 1, 2), lambda d: (_ for _ in ()).throw(OSError("red")))

    def test_solo_https(self):
        with self.assertRaises(ValueError):
            descarga_paises.descargar("http://download.db-ip.com/free/x.csv.gz")
        manejador = descarga_paises._SoloHttps()
        with self.assertRaises(urllib.error.URLError):
            manejador.redirect_request(None, None, 302, "Found", {}, "http://ejemplo.org/x")

    def test_al_dia_solo_con_un_indice_bueno_y_reciente(self):
        self.assertFalse(descarga_paises.al_dia(self.carpeta))  # no hay
        original = descarga_paises.MINIMO_RANGOS
        descarga_paises.MINIMO_RANGOS = 1
        try:
            descarga_paises.actualizar(self.carpeta, date(2027, 1, 2), lambda direccion: comprimir(CSV))
        finally:
            descarga_paises.MINIMO_RANGOS = original
        ahora = os.stat(os.path.join(self.carpeta, paises.FICHERO)).st_mtime
        self.assertTrue(descarga_paises.al_dia(self.carpeta, ahora + 86400))
        self.assertFalse(descarga_paises.al_dia(self.carpeta, ahora + 21 * 86400))  # vieja
        with open(os.path.join(self.carpeta, paises.FICHERO), "r+b") as fichero:
            fichero.write(b"roto")
        self.assertFalse(descarga_paises.al_dia(self.carpeta, ahora))  # no vale

    def test_meses(self):
        self.assertEqual(descarga_paises.meses(date(2027, 1, 2)), ["2027-01", "2026-12"])
        self.assertEqual(descarga_paises.meses(date(2027, 3, 31)), ["2027-03", "2027-02"])


if __name__ == "__main__":
    unittest.main()
