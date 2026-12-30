import json
import os
import unittest

from atalaya.envio import consulta, estado, latido, prueba
from atalaya.nucleo import mensajes
from atalaya.nucleo.ficheros import FicheroInseguro
from tests.ayuda import AHORA, ConCarpeta
from tests.envio.test_pasada import CORREO

COMO_ROOT = unittest.skipUnless(os.geteuid() == 0, "hace falta root (en la CI, dentro del contenedor)")
OTRO = 54321


class Consulta(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.carpeta = os.path.realpath(self.carpeta)
        self.conf = os.path.join(self.carpeta, "conf")
        self.datos = os.path.join(self.carpeta, "datos")
        os.makedirs(os.path.join(self.datos, "envio"), 0o700)

    def preguntar(self) -> "consulta.Respuesta | None":
        return consulta.interpretar(consulta.como_envio(self.conf, self.datos, self.yo, self.carpeta))

    def test_dice_a_quien_va_y_como_esta(self):
        self.escribir("conf/atalaya.conf", CORREO + "\n[atalaya]\nservidor = web-1\n")
        estado.guardar(os.path.join(self.datos, "envio"), {**estado.VACIO, "ultimo": 1234, "error": "algo\x1b[2J"})
        respuesta = self.preguntar()
        self.assertEqual((respuesta.errores, respuesta.salida, respuesta.para, respuesta.servidor),
                         ([], "correo", ["yo@ejemplo.org"], "web-1"))
        self.assertEqual((respuesta.estado["ultimo"], respuesta.latido), (1234, latido.VACIO))
        self.assertNotIn("\x1b", respuesta.estado["error"])

    def test_sin_seccion_y_con_errores(self):
        self.escribir("conf/atalaya.conf", "[atalaya]\n")
        self.assertEqual((self.preguntar().salida, self.preguntar().errores), ("", []))
        self.escribir("conf/atalaya.conf", CORREO.replace(":465", ":25"))
        respuesta = self.preguntar()
        self.assertEqual((respuesta.salida, len(respuesta.errores)), ("", 1))

    def test_la_respuesta_del_hijo_se_valida(self):
        self.escribir("conf/atalaya.conf", CORREO)
        buena = json.loads(consulta.como_envio(self.conf, self.datos, self.yo, self.carpeta))
        self.assertIsNotNone(consulta.interpretar(json.dumps(buena).encode()))
        for cambio in ({"extra": 1}, {"errores": "x"}, {"errores": [1]}, {"salida": "../x"}, {"para": [1]},
                       {"para": ["a"] * 50}, {"servidor": "a b"}, {"estado": {}},
                       {"estado": {**buena["estado"], "ultimo": True}}, {"estado": {**buena["estado"], "fallos": -1}},
                       {"latido": {}}, {"latido": {**buena["latido"], "ultimo": "x"}}):
            with self.subTest(cambio=cambio):
                self.assertIsNone(consulta.interpretar(json.dumps({**buena, **cambio}).encode()))
        for mala in (None, b"", b"[]", b"{", b"\xff", b"[" * 100_000):
            self.assertIsNone(consulta.interpretar(mala))
        limpia = consulta.interpretar(json.dumps({**buena, "para": ["a\x1b[2J@b"], "errores": ["\x1bx"]}).encode())
        self.assertNotIn("\x1b", limpia.para[0] + limpia.errores[0])


class Clave(ConCarpeta):
    def problema(self, ruta: str = "correo") -> str:
        return consulta.problema_de_clave(os.path.join(self.carpeta, ruta), self.yo)

    def test_solo_vale_un_fichero_del_dueno_que_nadie_mas_lee(self):
        self.assertIn("sudo install -m 0400 /dev/null", self.problema())
        ruta = self.escribir("correo", "", 0o400)
        self.assertIn("vacía", self.problema())
        os.chmod(ruta, 0o600)
        self.escribir("correo", "clave\n", 0o600)
        self.assertEqual(self.problema(), "")
        os.chmod(ruta, 0o400)
        self.assertEqual(self.problema(), "")
        for modo in (0o440, 0o404, 0o420):
            os.chmod(ruta, modo)
            self.assertIn("chmod 0400", self.problema())
        os.symlink(ruta, os.path.join(self.carpeta, "enlace"))
        self.assertIn("no es un fichero", self.problema("enlace"))
        self.assertIn("Falta la dirección del latido",
                      consulta.problema_de_clave(os.path.join(self.carpeta, "x"), self.yo, "la dirección del latido"))
        self.assertIn("tiene que ser de root", consulta.problema_de_clave(ruta, self.yo + 1))


class Probar(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.datos = os.path.realpath(self.carpeta)
        for nombre, modo in (("recogida", 0o700), ("salida", 0o770), ("envio", 0o700)):
            os.mkdir(os.path.join(self.datos, nombre), modo)
        self.clave = self.escribir("correo", "clave\n", 0o400)
        self.respuesta = consulta.Respuesta([], "correo", ["yo@ejemplo.org"], "web-1", dict(estado.VACIO))
        self.veces = 0
        self.renovadas: "list[int]" = []
        self.sale: "bool | None" = True   # None: la unidad no recoge el mensaje
        self.error = ""
        self.visto: "mensajes.Mensaje | None" = None

    def lanzar(self) -> None:
        """Lo que haría la unidad: recoger el mensaje y apuntar en el estado si ha salido."""
        self.veces += 1
        nombres = os.listdir(os.path.join(self.datos, "salida"))
        if self.sale is None or not nombres:
            return
        ruta = os.path.join(self.datos, "salida", nombres[0])
        with open(ruta, "rb") as fichero:
            self.visto = mensajes.interpretar(fichero.read())
        os.unlink(ruta)
        self.respuesta.estado.update(pruebas=nombres if self.sale else [], error=self.error)

    def probar(self, **cambios) -> "tuple[str, int]":
        opciones = {"lanzar": self.lanzar, "preguntar": lambda: self.respuesta, "clave": self.clave, "dueno": self.yo,
                    "dueno_mensajes": self.yo, "ahora": AHORA, "pausa": 0,
                    "renovar": lambda: self.renovadas.append(1), **cambios}
        lineas, codigo = prueba.probar(self.datos, **opciones)
        return "\n".join(lineas), codigo

    def test_sin_clave_dice_como_ponerla(self):
        texto, codigo = self.probar(clave=consulta.CLAVE)
        self.assertEqual((codigo, self.veces), (2, 0))
        self.assertIn("sudo install -m 0400 /dev/null /etc/atalaya/credenciales/correo", texto)

    def test_sin_seccion_o_con_errores_no_sigue(self):
        self.respuesta = consulta.Respuesta([], "", [], "web-1", dict(estado.VACIO))
        texto, codigo = self.probar()
        self.assertEqual((codigo, self.veces), (2, 0))
        self.assertIn("[salida.correo]", texto)
        self.respuesta = consulta.Respuesta(["el puerto no vale"], "", [], "web-1", dict(estado.VACIO))
        texto, codigo = self.probar()
        self.assertEqual((codigo, self.veces), (2, 0))
        self.assertIn("el puerto no vale", texto)
        self.assertEqual(self.probar(preguntar=lambda: None)[1], 2)

    def test_dice_si_ha_salido_y_si_no(self):
        texto, codigo = self.probar()
        self.assertEqual(codigo, 0)
        self.assertIn("Ha salido", texto)
        self.assertIn("yo@ejemplo.org", texto)
        self.assertIn("no deseado", texto)
        self.assertEqual((self.visto.clase, self.visto.tipo, self.visto.servidor), ("prueba", "atalaya.prueba", "web-1"))
        self.sale, self.error = False, "el servidor de correo no acepta el usuario o la clave"
        texto, codigo = self.probar()
        self.assertEqual(codigo, 1)
        self.assertEqual(len(self.renovadas), 1)  # la guardia coge la clave nueva solo si se sabe que vale
        self.assertNotIn("Ha salido", texto)
        self.assertIn(self.error, texto)

    def test_sale_pero_un_destinatario_no_vale(self):
        self.error = "el servidor de correo no acepta a otro@ejemplo.org"
        texto, codigo = self.probar()
        self.assertEqual(codigo, 1)
        self.assertIn("Ha salido", texto)
        self.assertIn(self.error, texto)

    def test_si_la_unidad_no_lo_recoge_reintenta_y_lo_quita(self):
        self.sale = None
        texto, codigo = self.probar()
        self.assertEqual((codigo, self.veces), (1, prueba.INTENTOS))
        self.assertIn("journalctl -u atalaya-envio.service", texto)
        for carpeta in ("salida", "recogida"):
            self.assertEqual(os.listdir(os.path.join(self.datos, carpeta)), [])

    def test_con_la_cola_llena_tambien_se_puede_probar(self):
        # Es justo cuando hace falta: el correo lleva horas caído y se acaba de arreglar la clave.
        for n in range(200):
            self.escribir(f"salida/aviso-20261228T110000-{n:016x}.json", "x")
        self.sale = None
        vistos = []
        self.probar(lanzar=lambda: vistos.append(len(os.listdir(os.path.join(self.datos, "salida")))))
        self.assertEqual(vistos[0], 201)

    def test_un_enlace_en_salida_no_engana_a_root(self):
        fuera = os.path.join(self.datos, "fuera")
        os.mkdir(fuera)
        os.rmdir(os.path.join(self.datos, "salida"))
        os.symlink(fuera, os.path.join(self.datos, "salida"))
        with self.assertRaises(FicheroInseguro):
            self.probar()
        self.assertEqual((os.listdir(fuera), self.veces), ([], 0))

    @COMO_ROOT
    def test_el_mensaje_queda_del_analizador(self):
        os.chown(os.path.join(self.datos, "salida"), OTRO, OTRO)
        duenos = []

        def mirar() -> None:
            for entrada in os.scandir(os.path.join(self.datos, "salida")):
                duenos.append((entrada.stat().st_uid, entrada.stat().st_mode & 0o777))

        self.probar(lanzar=mirar, dueno_mensajes=OTRO)
        self.assertEqual(duenos[0], (OTRO, 0o644))


class ProbarLatido(ConCarpeta):
    AHORA = 1_800_000_000

    def setUp(self) -> None:
        super().setUp()
        self.direccion = self.escribir("latido", "https://ejemplo.org/secreto\n", 0o400)
        self.respuesta = consulta.Respuesta([], "", [], "web-1", dict(estado.VACIO), dict(latido.VACIO))
        self.resultado: "dict | None" = {"respuesta": "OK", "ultimo": self.AHORA}
        self.arrancados = 0

    def lanzar(self) -> None:
        if self.resultado is not None:
            self.respuesta.latido.update(intento=self.AHORA, **self.resultado)

    def arrancar(self) -> None:
        self.arrancados += 1

    def probar(self, **cambios) -> "tuple[str, int]":
        opciones = {"preguntar": lambda: self.respuesta, "lanzar": self.lanzar, "arrancar": self.arrancar,
                    "direccion": self.direccion, "dueno": self.yo, "ahora": self.AHORA, **cambios}
        lineas, codigo = prueba.probar_latido(**opciones)
        texto = "\n".join(lineas)
        self.assertNotIn("secreto", texto)
        return texto, codigo

    def test_bien(self):
        texto, codigo = self.probar()
        self.assertEqual((codigo, self.arrancados), (0, 1))
        self.assertIn("OK", texto)

    def test_sin_direccion(self):
        texto, codigo = self.probar(direccion=os.path.join(self.carpeta, "no"))
        self.assertEqual((codigo, self.arrancados), (2, 0))
        self.assertIn("Falta la dirección del latido", texto)

    def test_no_late_y_dice_por_que(self):
        for motivo in ("el servicio no conoce esa dirección: cópiala otra vez", "la última pasada de atalaya-recoger falló"):
            self.resultado = {"motivo": motivo}
            texto, codigo = self.probar()
            self.assertEqual((codigo, self.arrancados), (1, 0))
            self.assertIn(motivo, texto)

    def test_la_unidad_no_ha_llegado_a_correr(self):
        self.resultado = None
        self.respuesta.latido.update(intento=self.AHORA - 60, ultimo=self.AHORA - 60)
        texto, codigo = self.probar()
        self.assertEqual(codigo, 1)
        self.assertIn("journalctl -u atalaya-latido.service", texto)

    def test_no_se_puede_preguntar(self):
        self.assertEqual(self.probar(preguntar=lambda: None)[1], 1)
