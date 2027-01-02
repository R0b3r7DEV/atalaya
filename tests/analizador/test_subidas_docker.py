"""Qué fichero es nuevo en un volumen de Docker, y qué volumen es nuevo (ADR 0024, parte 2)."""

import copy
import json
import unittest
from datetime import timedelta

from atalaya.analizador import estado as estados
from atalaya.analizador import subidas
from tests.ayuda import AHORA

VIEJO = int((AHORA - timedelta(days=300)).timestamp())
SERVIDOR = "/var/www/blog/uploads"
DIA = 24 * 60


def datos_de(nombre):
    return f"/var/lib/docker/volumes/{nombre}/_data"


class Volumenes(unittest.TestCase):
    def setUp(self):
        self.estado = copy.deepcopy(estados.VACIO)

    def mirar(self, minutos, volumenes, servidor=(), sin_ver=(), modo="0" * 8, **cambios):
        """volumenes: {nombre: ficheros}; cada fichero es su nombre, o (nombre, minuto en que cambió)."""
        lista, carpetas = [], [SERVIDOR] * bool(servidor)
        for base, nombres in [(SERVIDOR, servidor), *((datos_de(v) + "/uploads", n) for v, n in volumenes.items())]:
            for f in nombres:
                nombre, cuando = f if isinstance(f, tuple) else (f, None)
                cambio = VIEJO if cuando is None else int((AHORA + timedelta(minutes=cuando)).timestamp())
                lista.append({"ruta": f"{base}/{nombre}", "que": "php", "huella": "", "cambio": cambio})
        carpetas += [datos_de(v) + "/uploads" for v in volumenes]
        crudo = {"carpetas": carpetas, "cuantas_carpetas": len(carpetas), "ficheros": lista, "cuantos": len(lista),
                 "cuantos_enlaces": 0, "parcial": False, "ajustes": "0" * 16, **cambios,
                 "sin_ver": [{"ruta": r, "motivo": m} for r, m in sin_ver]}
        if volumenes:
            crudo["volumenes"] = [{"ruta": datos_de(v), "contenedores": [f"de-{v}"], "modo": modo} for v in volumenes]
        self.eventos = subidas.comparar(crudo, self.estado, AHORA + timedelta(minutes=minutos))
        json.dumps(self.estado)
        return [e.datos["ruta"].rsplit("/", 1)[1] for e in self.eventos]

    def dia(self):
        return self.estado["dias"][AHORA.date().isoformat()]["subidas"]

    def test_primera_vez_de_un_volumen(self):
        self.mirar(0, {}, servidor=["a.php"])
        self.assertEqual(self.mirar(15, {"web": ["x.php", ("y.php", 10)]}, servidor=["a.php"]), [])
        self.assertEqual(self.dia()["ya_estaban"], {"web": 2})
        self.assertEqual(self.dia()["nuevos"], 0)

    def test_la_primera_vez_de_todo_no_se_cuenta_por_volumenes(self):
        self.mirar(0, {"web": ["x.php"], "fotos": []})
        self.assertEqual(self.dia()["ya_estaban"], {"web": 1})

    def test_segunda_vez_avisa(self):
        self.mirar(0, {"web": ["a.php"]})
        self.assertEqual(self.mirar(15, {"web": ["a.php", ("x.php", 10)]}), ["x.php"])
        self.assertEqual(self.eventos[0].datos["contenedores"], "de-web")
        self.assertEqual(self.mirar(30, {"web": ["a.php", ("x.php", 10)]}), [])
        self.assertEqual(self.dia()["ya_estaban"], {"web": 1})

    def test_anonimo_recreado_no_avisa(self):
        self.mirar(0, {"a" * 64: ["x.php"]})
        self.assertEqual(self.mirar(15, {"b" * 64: [("x.php", 14)]}), [])

    def test_down_y_up_con_un_php_nuevo(self):
        self.mirar(0, {"web": ["a.php"]})
        self.assertEqual(self.mirar(15, {}), [])
        self.assertEqual(self.mirar(30, {}), [])
        self.assertEqual(self.mirar(45, {"web": ["a.php", ("x.php", 20)]}), ["x.php"])

    def test_down_y_up_sin_cambios(self):
        self.mirar(0, {"web": ["a.php"]}, sin_ver=[(datos_de("web") + "/uploads/priv", "permiso")])
        self.mirar(15, {})
        self.assertEqual(
            self.mirar(30, {"web": ["a.php"]}, sin_ver=[(datos_de("web") + "/uploads/priv", "permiso")]), [])

    def test_cerrar_lo_que_se_vigilaba_avisa_aunque_no_parezca_una_web(self):
        for cerrada in ("", "/uploads"):
            self.setUp()
            self.mirar(0, {"web": ["a.php"]})
            with self.subTest(cerrada=cerrada):
                sin = {"carpetas": [], "cuantas_carpetas": 0, "sin_ver": [(datos_de("web") + cerrada, "cerrada")]}
                self.mirar(15, {"web": []}, **sin)
                self.assertEqual([(e.datos["ruta"], e.datos["cambio"]) for e in self.eventos],
                                 [(datos_de("web") + cerrada, "sin-permiso")])
                self.assertEqual(self.mirar(30, {"web": []}, **sin), [])

    def test_las_cerradas_de_siempre_no_avisan_ni_al_abrirse(self):
        self.mirar(0, {"db": []}, carpetas=[], cuantas_carpetas=0)
        cerrada = {"carpetas": [], "cuantas_carpetas": 0, "sin_ver": [(datos_de("db") + "/sys", "cerrada")]}
        self.assertEqual(self.mirar(15, {"db": []}, **cerrada), [])
        self.assertEqual(self.dia()["sin_ver"], [])
        self.setUp()
        self.mirar(0, {"db": []}, carpetas=[], cuantas_carpetas=0, sin_ver=[(datos_de("db"), "cerrada")])
        self.assertEqual(self.mirar(15, {"db": ["x.php"]}), [])

    def test_si_cambia_como_se_mira_lo_viejo_no_es_nuevo(self):
        self.mirar(0, {"web": ["a.php"]})
        self.assertEqual(self.mirar(15, {"web": ["a.php", "viejo.php", ("x.php", 10)]}, modo="1" * 8), ["x.php"])
        self.assertEqual(self.mirar(30, {"web": ["a.php", "viejo.php", ("x.php", 10), "c.php"]}, modo="1" * 8), ["c.php"])

    def test_al_volver_una_carpeta_escondida_avisa(self):
        self.mirar(0, {"web": ["a.php"]})
        self.mirar(15, {})
        self.assertEqual(self.mirar(30, {"web": []}, carpetas=[], cuantas_carpetas=0,
                                    sin_ver=[(datos_de("web") + "/uploads", "permiso")]), ["uploads"])
        self.assertEqual(self.eventos[0].datos["contenedores"], "de-web")

    def test_al_volver_uno_que_no_cabia_no_avisa(self):
        self.mirar(0, {"web": ["a.php"]}, cuantos=5)  # había más, y no cabían
        self.mirar(15, {})
        self.assertEqual(self.mirar(30, {"web": ["a.php", "b.php"]}), [])
        # Ya se ha visto entero: desde aquí, lo que no estaba es nuevo, aunque su fecha sea vieja.
        self.assertEqual(self.mirar(45, {"web": ["a.php", "b.php", "c.php"]}), ["c.php"])

    def test_lo_que_cambia_mientras_falta_no_es_viejo(self):
        self.mirar(0, {"web": ["a.php"]}, cuantos=5)
        self.mirar(15, {})
        self.mirar(30, {})
        self.assertEqual(self.mirar(45, {"web": ["a.php", ("x.php", 20)]}), ["x.php"])

    def test_a_los_30_dias_se_olvida(self):
        self.mirar(0, {"web": ["a.php"], "otra": ["b.php"]})
        for n in range(1, 30):
            self.mirar(n * DIA, {"otra": ["b.php"]})
        self.assertIn(datos_de("web"), self.estado["subidas"]["volumenes"])
        self.mirar(30 * DIA, {"otra": ["b.php"]}, parcial=True)  # ni aunque la búsqueda se quede a medias
        self.assertNotIn("/web/", json.dumps(self.estado["subidas"]))
        self.assertEqual(self.mirar(31 * DIA, {"web": ["x.php"], "otra": ["b.php"]}), [])

    def test_muchos_volumenes_no_crecen_sin_fin(self):
        for n in range(6):
            self.mirar(n, {f"v{n}-{m}": ["x.php"] for m in range(50)})
        guardado = self.estado["subidas"]
        self.assertEqual(len(guardado["volumenes"]), 200)
        self.assertEqual(len(guardado["vistos"]), 200)
        self.assertIn(datos_de("v5-0"), guardado["volumenes"])
        self.assertNotIn(datos_de("v0-0"), guardado["volumenes"])

    def test_estado_anterior_a_esta_version(self):
        self.mirar(0, {}, servidor=["a.php"])
        del self.estado["subidas"]["volumenes"]
        self.assertEqual(self.mirar(15, {"web": ["x.php"]}, servidor=["a.php", "b.php"]), ["b.php"])

    def test_lo_del_servidor_no_cambia(self):
        self.mirar(0, {"web": []}, servidor=["a.php"])
        self.assertEqual(self.mirar(15, {}, servidor=["a.php", "x.php"]), ["x.php"])
        self.assertNotIn("contenedores", self.eventos[0].datos)
        self.mirar(30, {}, servidor=["a.php"])  # lo borran: no se recuerda
        self.assertEqual(self.mirar(45, {}, servidor=["a.php", "x.php"]), ["x.php"])

    def test_demasiadas_carpetas_en_un_volumen_nuevo_no_avisa(self):
        self.mirar(0, {})
        self.assertEqual(self.mirar(15, {"web": []}, sin_ver=[(datos_de("web"), "tope")], parcial=True), [])
        self.assertEqual(self.mirar(30, {"web": [], "b": []}, sin_ver=[(datos_de("b") + "/media", "enlace")]), [])

    def con_enlaces(self, minutos, cuantos, *enlaces, volumenes=("web",)):
        ficheros = [{"ruta": f"{datos_de('web')}/uploads/{e}", "que": "enlace", "huella": "", "cambio": VIEJO}
                    for e in enlaces]
        return self.mirar(minutos, {v: [] for v in volumenes}, ficheros=ficheros, cuantos_enlaces=cuantos)

    def test_los_enlaces_que_no_cabian_y_los_que_ya_estaban(self):
        self.con_enlaces(0, 5, "a")
        self.assertNotIn("ya_estaban", self.dia())  # un enlace no es un fichero que pueda ejecutar código
        self.con_enlaces(15, 0, volumenes=())
        self.assertEqual(self.con_enlaces(30, 2, "a", "b"), [])
        self.assertEqual(self.con_enlaces(45, 3, "a", "b", "c"), ["c"])

    def test_el_volumen_de_una_ruta(self):
        for ruta, volumen in ((datos_de("a") + "/x", datos_de("a")), (datos_de("a"), datos_de("a")),
                              (datos_de("a") + "s/x", ""), ("/srv" + datos_de("a"), ""), ("(ruta rara, inodo 5)", "")):
            with self.subTest(ruta=ruta):
                self.assertEqual(subidas._volumen(ruta), volumen)

    def test_callado_vuelve_con_su_contenedor(self):
        self.mirar(0, {"web": []})
        self.mirar(15, {"web": ["x.php"]})
        subidas.callar(self.estado, self.eventos)
        [evento] = subidas.vuelven(json.loads(json.dumps(self.estado)))
        self.assertEqual(evento.datos["contenedores"], "de-web")

    def test_los_contenedores_que_caben_enteros(self):
        largos = ["c" * 128, "d" * 128, "e"]
        self.assertEqual(subidas.nombres(["a", "b", "c", "d"]), "a,b,c")
        self.assertEqual(subidas.nombres(largos), "c" * 128 + ",e")

    def test_un_estado_tocado(self):
        for roto in (3, {"a": "x"}, {datos_de("web"): 1}, {datos_de("web"): [True, ""]}, {datos_de("web"): [1]}, [1]):
            self.mirar(0, {"web": ["a.php"]})
            self.estado["subidas"]["volumenes"] = roto
            with self.subTest(roto=roto):
                self.assertEqual(self.mirar(15, {"web": ["a.php", "x.php"]}), [])
                self.assertEqual(self.mirar(30, {"web": ["a.php", "x.php", "y.php"]}), ["y.php"])
