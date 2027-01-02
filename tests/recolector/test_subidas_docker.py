"""La búsqueda en los volúmenes de Docker: la hace nobody, con las carpetas que root le da abiertas (ADR 0024)."""

import json
import os
import sys
import unittest
from unittest import mock

from atalaya.nucleo import subidas as forma
from atalaya.recolector import subidas, volumenes
from tests.recolector.test_volumenes import A, B, C, ConDocker, montaje

WEB = "/var/www/html"
DATOS = "/var/lib/docker/volumes/{}/_data"
# Como ORDEN, pero sin el paquete instalado: la búsqueda de verdad, como nobody.
COMO_NADIE = [sys.executable, "-c", (
    f"import runpy, sys; sys.path.insert(0, {os.path.abspath('src')!r}); "
    "runpy.run_module('atalaya.recolector.subidas', run_name='__main__')"
)]


@unittest.skipUnless(os.geteuid() == 0, "hace falta root para pasar a nobody")
class EnVolumenes(ConDocker):
    def setUp(self):
        super().setUp()
        parche = mock.patch.object(subidas, "ORDEN", COMO_NADIE)
        parche.start()
        self.addCleanup(parche.stop)

    def poner(self, nombre, relativa, texto="<?php system($_GET['c']);"):
        """Un fichero dentro de un volumen, con los permisos de una web: todos pueden leer."""
        datos = os.path.join(self.carpeta, "var/lib/docker/volumes", nombre, "_data")
        ruta = os.path.join(datos, relativa)
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        for carpeta, _, _ in os.walk(datos):
            os.chmod(carpeta, 0o755)
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(texto)
        os.chmod(ruta, 0o644)
        return ruta

    def hacer(self, **otros):
        datos, problemas = subidas.hacer((), (), raiz=self.carpeta, **otros)
        self.assertEqual(problemas, [])
        return datos

    def rutas(self):
        return [f["ruta"] for f in self.hacer()["ficheros"]]

    def test_php_en_un_volumen(self):
        self.contenedor(A, "tienda", montaje("html", WEB))
        self.poner("html", "wp-content/uploads/2027/x.php")
        self.poner("html", "wp-login.php")
        datos = self.hacer()
        self.assertEqual([f["ruta"] for f in datos["ficheros"]],
                         [DATOS.format("html") + "/wp-content/uploads/2027/x.php"])
        self.assertEqual(datos["carpetas"], [DATOS.format("html") + "/wp-content/uploads"])
        self.assertEqual([(v["ruta"], v["contenedores"]) for v in datos["volumenes"]],
                         [(DATOS.format("html"), ["tienda"])])

    def test_volumen_montado_en_uploads(self):
        self.contenedor(A, "tienda", montaje("fotos", WEB + "/wp-content/uploads"))
        self.poner("fotos", "2027/x.php")
        self.assertEqual(self.rutas(), [DATOS.format("fotos") + "/2027/x.php"])

    def test_el_codigo_de_una_aplicacion_no_cuenta(self):
        self.contenedor(A, "nube", montaje("apps", WEB + "/apps"), montaje("html", WEB))
        self.poner("apps", "visor/files/x.php")
        self.poner("html", "core/files/x.php")
        self.assertEqual(self.rutas(), [])

    def test_si_para_otro_contenedor_no_es_codigo_cuenta(self):
        self.contenedor(A, "nube", montaje("apps", WEB + "/apps"))
        self.contenedor(B, "otra", montaje("apps", "/datos"))
        self.poner("apps", "visor/files/x.php")
        self.assertEqual(self.rutas(), [DATOS.format("apps") + "/visor/files/x.php"])

    def test_de_un_volumen_con_muchos_contenedores_se_dicen_diez(self):
        for n in range(12):
            self.contenedor(f"{n:064x}", f"c{n:02}", montaje("html", WEB))
        self.volumen("html")
        datos = self.hacer()
        self.assertEqual(len(datos["volumenes"][0]["contenedores"]), 10)
        self.assertTrue(forma.volumenes_validos(datos["volumenes"]))

    def test_base_de_datos_cerrada_no_molesta(self):
        self.contenedor(A, "base", montaje("datos", "/var/lib/postgresql/data"))
        os.chmod(self.volumen("datos"), 0o700)
        self.assertEqual(self.hacer()["sin_ver"], [{"ruta": DATOS.format("datos"), "motivo": "cerrada"}])

    def test_las_cerradas_de_las_bases_de_datos_no_quitan_sitio(self):
        self.contenedor(A, "base", montaje("a", "/var/lib/mysql"), montaje("b", "/var/lib/mysql2"))
        for volumen in ("a", "b"):
            for n in range(30):
                self.poner(volumen, f"{n:02}/x.txt")
            for n in range(30):
                os.chmod(os.path.join(self.carpeta, "var/lib/docker/volumes", volumen, "_data", f"{n:02}"), 0o700)
        notas = [n["ruta"] for n in self.hacer()["sin_ver"]]
        self.assertEqual([sum(DATOS.format(v) in n for n in notas) for v in ("a", "b")], [20, 20])

    def test_las_carpetas_del_sistema_no_son_el_codigo_de_una_aplicacion(self):
        for destino, ruta in (("/usr/src/app", "media/x.php"), ("/usr/src/app/media", "x.php"),
                              ("/var/lib/miweb", "files/x.php"), ("/src", "upload/x.php")):
            with self.subTest(destino=destino):
                self.contenedor(A, "una", montaje("v", destino))
                self.poner("v", ruta)
                self.assertEqual(self.rutas(), [f"{DATOS.format('v')}/{ruta}"])
                os.remove(os.path.join(self.carpeta, "var/lib/docker/volumes/v/_data", ruta))
        self.contenedor(A, "una", montaje("v", "/media"))
        self.poner("v", "x.php")
        self.assertEqual(self.rutas(), [DATOS.format("v") + "/x.php"])
        self.contenedor(A, "una", montaje("v", "/app/core/files"))
        self.poner("v", "x.php")
        self.assertEqual(self.rutas(), [])

    def test_otro_contenedor_con_la_web_en_una_ruta_de_subidas(self):
        """Una copia de seguridad monta la web en /media/tienda: la web entera no son subidas."""
        for copia in ("/media/tienda", "/copias/files"):
            self.contenedor(A, "tienda", montaje("html", WEB))
            self.contenedor(B, "copia", montaje("html", copia))
            self.poner("html", "wp-includes/x.php")
            self.poner("html", "uploads/y.php")
            with self.subTest(copia=copia):
                self.assertEqual(self.rutas(), [DATOS.format("html") + "/uploads/y.php"])

    def test_como_se_mira_cada_uno(self):
        self.contenedor(A, "tienda", montaje("html", "/web"))
        self.volumen("html")
        antes = self.hacer()["volumenes"][0]["modo"]
        self.assertEqual(self.hacer()["volumenes"][0]["modo"], antes)
        self.contenedor(B, "otro", montaje("html", "/copias/files"))
        self.assertNotEqual(self.hacer()["volumenes"][0]["modo"], antes)

    def test_base_de_datos_cerrada_por_dentro_no_molesta(self):
        self.contenedor(A, "base", montaje("datos", "/var/lib/mysql"))
        for cerrada in ("sys", "uploads"):
            self.poner("datos", cerrada + "/x.txt")
        for cerrada in ("sys", "uploads"):
            os.chmod(os.path.join(self.carpeta, "var/lib/docker/volumes/datos/_data", cerrada), 0o700)
        # Una carpeta de subidas cerrada sí se dice, esté donde esté.
        notas = sorted(self.hacer()["sin_ver"], key=lambda n: n["motivo"], reverse=True)
        self.assertEqual(notas, [{"ruta": DATOS.format("datos") + "/uploads", "motivo": "permiso"},
                                                  {"ruta": DATOS.format("datos") + "/sys", "motivo": "cerrada"}])

    def test_web_cerrada_si_se_dice(self):
        for identidad, nombre, destino in ((A, "a", WEB), (B, "b", "/app/public"), (C, "c", "/datos/uploads")):
            self.contenedor(identidad, "c" + nombre, montaje(nombre, destino))
            os.chmod(self.volumen(nombre), 0o700)
        self.assertEqual(self.hacer()["sin_ver"],
                         [{"ruta": DATOS.format(n), "motivo": "permiso"} for n in ("a", "b", "c")])

    def test_enlace_que_sale_del_volumen(self):
        self.contenedor(A, "tienda", montaje("html", WEB))
        os.symlink("/etc", self.poner("html", "uploads/a.txt").replace("a.txt", "fuera"))
        os.symlink("../../../otro/_data", os.path.join(self.carpeta, "var/lib/docker/volumes/html/_data/media"))
        self.poner("otro", "x.php")
        datos = self.hacer()
        self.assertEqual([(f["ruta"], f["que"]) for f in datos["ficheros"]],
                         [(DATOS.format("html") + "/uploads/fuera", "enlace")])
        self.assertEqual(datos["sin_ver"], [{"ruta": DATOS.format("html") + "/media", "motivo": "enlace"}])

    def test_nombre_raro_dice_en_que_volumen_esta(self):
        self.contenedor(A, "tienda", montaje("html", WEB))
        self.poner("html", "uploads/192.0.2.7/x.php")
        [ruta] = self.rutas()
        self.assertRegex(ruta, "^" + DATOS.format("html") + r"/\(nombre raro, inodo \d+\)$")

    def test_una_carpeta_de_la_configuracion_dentro_de_un_volumen(self):
        self.contenedor(A, "tienda", montaje("html", WEB))
        self.poner("html", "fotos/x.php")
        suya = DATOS.format("html") + "/fotos"
        datos, _ = subidas.hacer((suya,), (), raiz=self.carpeta)
        self.assertEqual([f["ruta"] for f in datos["ficheros"]], [suya + "/x.php"])
        # Con el contenedor borrado no se puede mirar, pero no es que alguien la haya cerrado: no tiene que avisar.
        os.remove(os.path.join(self.carpeta, f"var/lib/docker/containers/{A}/config.v2.json"))
        os.chmod(os.path.join(self.carpeta, "var/lib/docker"), 0o710)
        self.assertEqual(subidas.buscar(self.carpeta, (suya,))["sin_ver"], [{"ruta": suya, "motivo": "no-existe"}])

    def test_lo_ignorado_con_la_ruta_de_fuera(self):
        self.contenedor(A, "tienda", montaje("html", WEB))
        self.poner("html", "uploads/cache/x.php")
        datos, _ = subidas.hacer((), (DATOS.format("html") + "/uploads/cache/*",), raiz=self.carpeta)
        self.assertEqual(datos["ficheros"], [])

    def test_el_hijo_solo_hereda_los_suyos(self):
        self.contenedor(A, "tienda", montaje("html", WEB))
        self.volumen("html")
        secreto = os.open(self.escribir("secreto", "x"), os.O_RDONLY)
        self.addCleanup(os.close, secreto)
        orden = [sys.executable, "-c", "import os, sys; print(sorted(map(int, os.listdir('/proc/self/fd'))))"]
        vistos = []
        with mock.patch.object(subidas, "ORDEN", orden):
            subidas.hacer((), (), lambda *a: vistos.append((a[2], subidas.lanzar_hijo(*a))), raiz=self.carpeta)
        abiertos, salida = vistos[0]
        # Los tres de siempre, el del volumen y el que abre listdir.
        self.assertEqual(len(json.loads(salida)), 5)
        self.assertIn(abiertos[0]["fd"], json.loads(salida))

    def test_descriptores_cerrados_tambien_si_falla(self):
        self.contenedor(A, "tienda", montaje("html", WEB), montaje("b", "/b"))
        self.volumen("html"), self.volumen("b")

        def falla(*argumentos):
            raise OSError("roto")

        antes = len(os.listdir("/proc/self/fd"))
        with self.assertRaises(OSError):
            subidas.hacer((), (), falla, raiz=self.carpeta)
        self.assertEqual(subidas.hacer((), (), lambda *_: None, raiz=self.carpeta), (None, [subidas.FALLO]))
        self.assertEqual(len(os.listdir("/proc/self/fd")), antes)

    def test_sin_volumenes_todo_igual(self):
        vistos = []
        subidas.hacer((), (), lambda *a: vistos.append(a), raiz=self.carpeta)
        self.assertEqual(vistos, [((), ())])
        self.assertNotIn("volumenes", self.hacer())

    def test_el_hijo_no_dice_de_quien_es(self):
        self.contenedor(A, "tienda", montaje("html", WEB))
        self.volumen("html")
        crudo = {"carpetas": [], "cuantas_carpetas": 0, "cuantos": 0, "cuantos_enlaces": 0, "parcial": False,
                 "sin_ver": [], "ficheros": []}
        mentira = {**crudo, "volumenes": [{"ruta": DATOS.format("html"), "contenedores": ["otra"], "modo": "0" * 8}]}
        self.assertIsNone(subidas.hacer((), (), lambda *_: json.dumps(mentira).encode(), raiz=self.carpeta)[0])


class UnaVuelta(ConDocker):
    def buscar(self, cuantos, reloj=None, maximo=subidas.MAXIMO_BUSCAR):
        abiertos = []
        for n in range(cuantos):
            for m in range(20):
                os.makedirs(os.path.join(self.carpeta, "var/lib/docker/volumes", f"v{n:02}", "_data", str(m)))
            volumen = volumenes.Volumen(f"v{n:02}", (WEB,), ("c",))
            fd = volumenes.abrir(volumen, self.carpeta)
            self.addCleanup(os.close, fd)
            abiertos.append({"fd": fd, "ruta": volumenes.ruta(volumen), "entero": False, "web": True, "encima": []})
        with mock.patch.object(subidas, "MAXIMO_BUSCAR", maximo):
            return subidas.buscar(self.carpeta, volumenes=tuple(abiertos), **({"reloj": reloj} if reloj else {}))

    def test_el_tope_es_de_todos_y_por_turnos(self):
        # 5 volúmenes de 20 carpetas: con 30 no se acaba ninguno, pero a todos les ha tocado.
        datos = self.buscar(5, maximo=30)
        self.assertTrue(datos["parcial"])
        self.assertEqual([n["ruta"] for n in datos["sin_ver"]], [DATOS.format(f"v{n:02}") for n in range(5)])

    def test_el_tiempo_es_de_todos(self):
        ahora = [0.0]

        def reloj():
            ahora[0] += 1
            return ahora[0]

        self.buscar(10, reloj)
        self.assertLess(ahora[0], subidas.TIEMPO + 20)


class Forma(unittest.TestCase):
    BIEN = [{"ruta": DATOS.format("html"), "contenedores": ["tienda", "php"], "modo": "0" * 8}]

    def test_vale(self):
        self.assertTrue(forma.volumenes_validos(self.BIEN))
        self.assertTrue(forma.volumenes_validos(self.BIEN * 50))

    def test_no_vale(self):
        uno = self.BIEN[0]
        for malo in (None, {}, [], [3], self.BIEN * 51, [{**uno, "x": 1}], [{"ruta": uno["ruta"]}],
                     [{**uno, "ruta": "/etc"}], [{**uno, "ruta": DATOS.format("../x")}], [{**uno, "ruta": 3}],
                     [{**uno, "ruta": DATOS.format("a_192.0.2.7")}], [{**uno, "ruta": uno["ruta"] + "/x"}],
                     [{**uno, "contenedores": []}], [{**uno, "contenedores": ["a b"]}], [{**uno, "contenedores": "a"}],
                     [{**uno, "contenedores": ["web-192.0.2.7"]}], [{**uno, "contenedores": ["a"] * 11}],
                     [{**uno, "contenedores": [3]}], [{**uno, "modo": "x"}], [{**uno, "modo": 3}]):
            with self.subTest(malo=str(malo)[:80]):
                self.assertFalse(forma.volumenes_validos(malo))
