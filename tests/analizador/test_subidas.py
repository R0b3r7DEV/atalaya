"""Qué fichero de las subidas es nuevo (ADR 0023, señal 5)."""

import copy
import json
import unittest
from datetime import timedelta

from atalaya.analizador import estado as estados
from atalaya.analizador import subidas
from tests.ayuda import AHORA

VIEJO = int((AHORA - timedelta(days=300)).timestamp())
CARPETA = "/var/www/blog/wp-content/uploads"


class Base(unittest.TestCase):
    def setUp(self):
        self.estado = copy.deepcopy(estados.VACIO)

    def mirar(self, minutos, *ficheros, sin_ver=(), **cambios):
        """Cada fichero: un nombre (viejo), o (nombre, minutos en que cambió, qué, huella)."""
        lista = []
        for f in ficheros:
            nombre, cuando, que, huella = (*f, *(None, "php", "")[len(f) - 1:]) if isinstance(f, tuple) else (
                f, None, "php", "")
            cambio = VIEJO if cuando is None else int((AHORA + timedelta(minutes=cuando)).timestamp())
            lista.append({"ruta": f"{CARPETA}/{nombre}", "que": que, "huella": huella, "cambio": cambio})
        nombres = [f["ruta"] for f in lista if f["que"] != "enlace"]
        crudo = {"carpetas": [CARPETA], "cuantas_carpetas": 1, "ficheros": lista, "cuantos": len(nombres),
                 "cuantos_enlaces": len(lista) - len(nombres),
                 "parcial": False, "ajustes": "0" * 16, **cambios,
                 "sin_ver": [{"ruta": r, "motivo": m} for r, m in sin_ver]}
        eventos = subidas.comparar(crudo, self.estado, AHORA + timedelta(minutes=minutos))
        json.dumps(self.estado)
        self.eventos = eventos
        return [(e.datos["ruta"].rsplit("/", 1)[1], e.datos["cambio"]) for e in eventos]


TOPE = [(CARPETA, "tope")]
OTRA = "/srv/otra/uploads"


class Nuevo(Base):
    def test_punto_de_partida_y_uno_nuevo(self):
        self.assertEqual(self.mirar(0, "a.php", ("b.php", 0)), [])
        self.assertEqual(self.mirar(15, "a.php", "b.php"), [])
        self.assertEqual(self.mirar(30, ("x.php", 20), "a.php", "b.php"), [("x.php", "nuevo")])
        self.assertEqual(self.eventos[0].tipo, "web.fichero")
        self.assertEqual(self.eventos[0].datos, {
            "ruta": f"{CARPETA}/x.php", "que": "php", "cambio": "nuevo", "cuantos": 1,
            "cuando": (AHORA + timedelta(minutes=20)).isoformat(timespec="seconds")[:19]})
        self.assertEqual(self.mirar(45, ("x.php", 20), "a.php", "b.php"), [])

    def test_uno_con_la_fecha_vieja_tambien_es_nuevo(self):
        self.mirar(0)
        self.assertEqual(self.mirar(15, "x.php"), [("x.php", "nuevo")])

    def test_borrado_y_vuelto_a_subir(self):
        self.mirar(0, "a.php")
        self.mirar(15)
        self.assertEqual(self.mirar(30, ("a.php", 20)), [("a.php", "nuevo")])

    def test_un_htaccess_que_cambia_y_un_php_que_cambia(self):
        self.mirar(0, (".htaccess", None, "htaccess", "a" * 16), ("a.php", 0), (".user.ini", None, "ini", "a" * 16))
        self.assertEqual(self.mirar(15, (".htaccess", 10, "htaccess", "b" * 16), ("a.php", 10),
                                    (".user.ini", 10, "ini", "c" * 16)),
                         [(".htaccess", "cambiado"), (".user.ini", "cambiado")])

    def test_muchos(self):
        self.mirar(0)
        self.assertEqual(len(self.mirar(15, *((f"{n}.php", 5) for n in range(1000)))), 20)
        self.assertEqual({e.datos["cuantos"] for e in self.eventos}, {1000})
        self.assertEqual(self.mirar(30, *((f"{n}.php", 5) for n in range(1000))), [])

    def test_fecha_imposible(self):
        self.mirar(0)
        self.assertEqual(self.mirar(15, ("x.php", 10 ** 8)), [("x.php", "nuevo")])
        self.assertEqual(self.eventos[0].datos["cuando"],
                         (AHORA + timedelta(minutes=15)).isoformat(timespec="seconds")[:19])


class ALoQueNoLlega(Base):
    def test_tras_una_busqueda_cortada_lo_viejo_no_es_nuevo(self):
        self.mirar(0, "a.php", parcial=True, sin_ver=TOPE)
        self.assertEqual(self.mirar(15, "a.php", "viejo.php", ("x.php", 10)), [("x.php", "nuevo")])
        self.assertEqual(self.mirar(30, "a.php", "viejo.php", ("x.php", 10)), [])

    def test_con_mas_ficheros_de_los_que_caben_lo_viejo_no_es_nuevo(self):
        self.mirar(0, "a.php", parcial=True, cuantos=2000)
        self.assertEqual(self.mirar(15, "a.php", "viejo.php", ("x.php", 10)), [("x.php", "nuevo")])

    def test_cortada_en_otro_sitio(self):
        """«mv» de una carpeta ya preparada no cambia la fecha de lo que lleva dentro."""
        self.mirar(0, "a.php", parcial=True, sin_ver=[(OTRA, "tope"), ("/srv/copias", "permiso")])
        self.assertEqual(self.mirar(15, "a.php", "preparado.php"), [("preparado.php", "nuevo")])

    def test_una_cortada_no_olvida_lo_que_no_ha_visto(self):
        self.mirar(0, "a.php", "cache.php")
        self.assertEqual(self.mirar(15, "a.php", parcial=True), [])
        self.assertEqual(self.mirar(30, "a.php", ("cache.php", 25)), [])  # ya se conocía, aunque se reescriba

    def test_con_carpetas_sin_permiso_tambien_avisa_y_no_guarda_lo_borrado(self):
        privada = [("/srv/copias", "permiso")]
        self.mirar(0, "a.php", sin_ver=privada)
        self.assertEqual(self.mirar(15, ("x.php", 5), sin_ver=privada), [("x.php", "nuevo")])
        self.assertEqual(self.mirar(30, ("a.php", 20), ("x.php", 5), sin_ver=privada), [("a.php", "nuevo")])

    def test_al_dar_permiso_lo_viejo_no_es_nuevo(self):
        """Al hacer «chmod -R», como sugiere «comprobar», todo lo de dentro cambia de fecha."""
        self.mirar(0, sin_ver=[(CARPETA + "/p", "permiso")])
        self.assertEqual(self.mirar(15, ("p/viejo.php", 10), ("x.php", 5)), [("x.php", "nuevo")])

    def test_otras_carpetas_en_la_configuracion(self):
        self.mirar(0)
        self.assertEqual(self.mirar(15, "viejo.php", ("x.php", 5), ajustes="1" * 16), [("x.php", "nuevo")])

    def test_una_carpeta_que_se_anade_es_punto_de_partida(self):
        """Lo último mandado puede tener casi un día: la fecha sola no basta."""
        self.mirar(0, carpetas=["/srv/a/uploads"])
        self.assertEqual(self.mirar(1200, ("x.php", 600), ajustes="1" * 16), [])
        self.assertEqual(self.mirar(1215, ("x.php", 600), ("y.php", 1210), ajustes="1" * 16), [("y.php", "nuevo")])

    def test_no_crece_sin_fin(self):
        self.mirar(0)
        for vuelta in range(8):
            self.mirar(15 * vuelta + 15, *((f"{vuelta}-{n}.php", 15 * vuelta) for n in range(1000)), parcial=True)
        self.assertEqual(len(self.estado["subidas"]["vistos"]), 5000)
        self.assertIn(f"{CARPETA}/7-0.php", self.estado["subidas"]["vistos"])


class DejaDeVerse(Base):
    def test_una_carpeta_que_se_esconde(self):
        self.mirar(0, "a.php")
        escondida = [(CARPETA + "/2026/x", "permiso"), ("/srv/copias", "permiso"), (CARPETA + "/y", "enlace")]
        self.assertEqual(self.mirar(15, "a.php", sin_ver=escondida), [("x", "sin-permiso")])
        self.assertEqual(self.eventos[0].datos["que"], "carpeta")
        self.assertEqual(self.mirar(30, "a.php", sin_ver=escondida), [])

    def test_la_carpeta_entera(self):
        self.mirar(0)
        self.assertEqual(self.mirar(15, sin_ver=[(CARPETA, "permiso")], carpetas=[], cuantas_carpetas=0),
                         [("uploads", "sin-permiso")])

    def test_una_cerrada_en_otro_sitio_no_lo_apaga(self):
        fuera = [("/var/www/s/z", "permiso")]
        self.mirar(0, sin_ver=fuera)
        self.assertEqual(self.mirar(15, sin_ver=[*fuera, (CARPETA + "/h", "permiso")]), [("h", "sin-permiso")])

    def test_se_cierra_una_carpeta_de_encima(self):
        self.mirar(0)
        self.assertEqual(self.mirar(15, sin_ver=[("/var/www/blog", "permiso")], carpetas=[], cuantas_carpetas=0),
                         [("blog", "sin-permiso")])

    def test_la_carpeta_vigilada_pasa_a_ser_otra_cosa(self):
        for motivo, cambio in (("enlace", "enlace"), ("codigo", "codigo")):
            self.setUp()
            self.mirar(0, sin_ver=[("/srv/x/files", motivo)])
            ahora = [("/srv/x/files", motivo), (CARPETA, motivo), ("/srv/nueva/files", motivo)]
            self.assertEqual(self.mirar(15, sin_ver=ahora, carpetas=[], cuantas_carpetas=0), [("uploads", cambio)])

    def test_deja_de_llegar_a_todo(self):
        self.mirar(0)
        self.assertEqual(self.mirar(15, parcial=True, sin_ver=TOPE), [("uploads", "demasiadas")])
        self.assertEqual(self.mirar(30), [])
        self.assertEqual(self.mirar(45, parcial=True, sin_ver=TOPE), [])  # una que va y viene no avisa cada vez
        dias = 24 * 60
        self.assertEqual(self.mirar(9 * dias), [])
        self.assertEqual(self.mirar(9 * dias + 15, parcial=True, sin_ver=TOPE), [("uploads", "demasiadas")])

    def test_carpetas_que_no_caben_en_la_lista_no_se_olvidan(self):
        self.mirar(0)
        self.mirar(15, carpetas=[OTRA], cuantas_carpetas=2)
        self.assertEqual(self.mirar(30, sin_ver=[(CARPETA, "enlace")], carpetas=[OTRA]), [("uploads", "enlace")])

    def test_un_enlace_dentro_de_las_subidas(self):
        self.mirar(0, ("viejo", 0, "enlace", "a" * 16))
        self.assertEqual(self.mirar(15, ("viejo", 0, "enlace", "a" * 16), ("h", 10, "enlace", "b" * 16),
                                    ("movido", -50, "enlace", "c" * 16)), [("h", "nuevo"), ("movido", "nuevo")])
        self.assertEqual(self.mirar(30, ("viejo", 20, "enlace", "d" * 16), ("h", 10, "enlace", "b" * 16)),
                         [("viejo", "cambiado")])

    def test_un_enlace_que_antes_no_cabia_en_la_lista(self):
        self.mirar(0, ("viejo", 0, "enlace", "a" * 16), cuantos_enlaces=300)
        self.assertEqual(self.mirar(15, ("no-cabia", -50, "enlace", "c" * 16), ("h", 10, "enlace", "b" * 16),
                                    ("viejo.php", -50)), [("viejo.php", "nuevo"), ("h", "nuevo")])

    def test_los_enlaces_no_tapan_un_php(self):
        self.mirar(0)
        enlaces = [(f"e{n}", 10, "enlace", "a" * 16) for n in range(100)]
        self.assertEqual(self.mirar(15, *enlaces, ("x.php", 5))[0], ("x.php", "nuevo"))
        self.assertEqual(self.eventos[0].datos["cuantos"], 1)
        self.assertEqual(self.eventos[1].datos["cuantos"], 100)
        self.assertLessEqual(len(self.eventos), 25)

    def test_donde_ya_habia_carpetas_asi_no_avisa(self):
        self.mirar(0, sin_ver=[(CARPETA + "/2025", "permiso")])
        self.assertEqual(self.mirar(15, sin_ver=[(CARPETA + "/2025", "permiso"), (CARPETA + "/2026", "permiso")]), [])


class Estado(Base):
    def test_un_estado_tocado_es_empezar_de_nuevo(self):
        for roto in ({"vistos": 3}, {"vistos": {}, "momento": "x"}, {"vistos": {"a": 1}, "momento": 1, "ajustes": 3}):
            self.estado["subidas"] = roto
            with self.subTest(roto=roto):
                self.assertEqual(self.mirar(0, ("x.php", 0)), [])
                self.assertEqual(self.mirar(15, ("x.php", 0), ("y.php", 5)), [("y.php", "nuevo")])

    def test_callados_tocados(self):
        for roto in (3, [1], [["x", {}]], [[AHORA.isoformat(), {"ruta": "/a/192.0.2.7"}]]):
            self.estado["subidas"] = {"callados": roto}
            self.assertEqual(subidas.vuelven(self.estado), [])

    def test_el_resumen_del_dia(self):
        self.mirar(0, "a.php", sin_ver=[("/srv/copias", "permiso")])
        self.mirar(15, "a.php", ("x.php", 5), sin_ver=[("/srv/copias", "permiso")])
        self.mirar(30, "a.php", ("x.php", 5), ("y.php", 20), sin_ver=[("/srv/copias", "permiso")])
        dia = self.estado["dias"][AHORA.date().isoformat()]
        self.assertEqual(dia["subidas"], {"carpetas": 1, "ficheros": 3, "nuevos": 2, "parcial": False,
                                          "sin_ver": ["/srv/copias"]})
