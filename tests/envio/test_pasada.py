import json
import os
import unittest
from datetime import timedelta
from unittest import mock

from atalaya.envio import buzon, estado, pasada
from atalaya.nucleo import mensajes
from atalaya.nucleo.contratos import Aviso, Gravedad
from atalaya.salidas.correo import NoEnviado
from tests.ayuda import AHORA, ConCarpeta

CORREO = """[salida.correo]
servidor = smtp.ejemplo.org:465
usuario = avisos@ejemplo.org
de = avisos@ejemplo.org
para = yo@ejemplo.org
"""


class Pasada(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.carpeta = os.path.realpath(self.carpeta)
        self.datos = os.path.join(self.carpeta, "datos")
        for nombre in ("", "salida", "envio"):
            os.mkdir(os.path.join(self.datos, nombre), 0o755 if nombre != "envio" else 0o700)
        self.escribir("conf/atalaya.conf", CORREO)
        self.n = 0
        self.mandados: list = []
        self.fallo: "Exception | None" = None
        self.rechazados: "list[str]" = []

    def dejar(self, titulo: str = "Usuario nuevo: x", clase: str = "aviso", cuando=AHORA, datos: "bytes | None" = None):
        self.n += 1
        aviso = Aviso("sistema.usuario", Gravedad.CRITICO, titulo, "cuerpo", "c")
        nombre = f"aviso-{cuando.strftime('%Y%m%dT%H%M%S')}-{self.n:016x}.json"
        with open(os.path.join(self.datos, "salida", nombre), "wb") as fichero:
            fichero.write(mensajes.crear(aviso, clase, cuando, "web-1") if datos is None else datos)

    def enviar(self, envio, opciones, clave):
        self.assertEqual((clave, opciones["para"]), ("s3cr3t0", ("yo@ejemplo.org",)))
        if self.fallo:
            raise self.fallo
        self.mandados.append(envio)
        return self.rechazados

    def pasar(self, minuto: float = 0) -> pasada.Resumen:
        return pasada.pasada(os.path.join(self.carpeta, "conf"), self.datos, "s3cr3t0",
                             ahora=AHORA + timedelta(minutes=minuto), dueno_config=self.yo, hasta=self.carpeta,
                             dueno_mensajes=self.yo, enviar=self.enviar)

    def esperan(self) -> int:
        return len(os.listdir(os.path.join(self.datos, "salida")))

    def guardado(self) -> dict:
        with open(os.path.join(self.datos, "envio", "estado.json"), encoding="utf-8") as fichero:
            return json.load(fichero)

    def test_sale_y_se_borra(self):
        self.dejar()
        self.dejar()
        resumen = self.pasar()
        self.assertEqual((resumen.correos, resumen.avisos, resumen.esperan, resumen.problemas), (1, 2, 0, []))
        self.assertEqual((len(self.mandados), self.esperan()), (1, 0))
        self.assertEqual(self.guardado()["ultimo"], int(AHORA.timestamp()))
        self.assertEqual(os.stat(os.path.join(self.datos, "envio", "estado.json")).st_mode & 0o777, 0o600)

    def test_apunta_que_pruebas_han_salido(self):
        self.dejar(clase="prueba")
        nombre = os.listdir(os.path.join(self.datos, "salida"))
        self.pasar()
        self.assertEqual(self.guardado()["pruebas"], nombre)
        self.fallo = NoEnviado("no")
        self.dejar(clase="prueba")
        self.pasar(1)
        self.assertEqual(self.guardado()["pruebas"], nombre)  # la segunda no ha salido

    def test_una_prueba_se_ve_aunque_la_cola_este_llena(self):
        for _ in range(200):
            self.dejar()
        self.dejar(clase="prueba", cuando=AHORA + timedelta(minutes=1))
        self.pasar(2)
        self.assertEqual(len(self.guardado()["pruebas"]), 1)

    def test_se_borra_solo_lo_aceptado(self):
        self.dejar()
        self.fallo = NoEnviado("el servidor de correo no contesta")
        resumen = self.pasar()
        self.assertEqual((resumen.correos, resumen.esperan, self.esperan()), (0, 1, 1))
        self.assertEqual(resumen.problemas, ["el servidor de correo no contesta"])
        self.assertEqual((self.guardado()["fallos"], self.guardado()["error"]), (1, "el servidor de correo no contesta"))

    def test_reintentos(self):
        self.dejar()
        self.fallo = NoEnviado("no")
        intentos = [m for m in range(5 * 60) if self.pasar(m).problemas]
        self.assertEqual(intentos, [0, 2, 6, 14, 30, 62, 122, 182, 242])
        self.fallo = None
        self.pasar(302)
        self.assertEqual((len(self.mandados), self.guardado()["fallos"], self.guardado()["error"]), (1, 0, ""))

    def test_un_fallo_cualquiera_no_ensena_nada(self):
        self.dejar()
        self.fallo = RuntimeError("clave s3cr3t0")
        self.assertEqual(self.pasar().problemas, ["la salida correo ha fallado (RuntimeError)"])
        self.assertNotIn("s3cr3t0", json.dumps(self.guardado()))

    def test_si_se_corta_antes_de_borrar_no_se_repite(self):
        self.dejar()
        with mock.patch.object(buzon, "borrar"):
            self.pasar()
        self.assertEqual(self.esperan(), 1)
        self.pasar(1)
        self.assertEqual((len(self.mandados), self.esperan(), self.guardado()["mandados"]), (1, 0, []))

    def test_freno(self):
        for m in range(10):
            self.dejar()
            self.pasar(m)
        self.assertEqual(len(self.mandados), 10)
        salen = []
        for m in range(10, 40):
            self.dejar(f"Aviso {m}")
            if self.pasar(m).correos:
                salen.append(m)
        self.assertEqual(salen, [24, 39])  # uno cada 15 minutos, con todo lo que esperaba
        self.assertEqual((self.esperan(), len(self.mandados[-1].nombres)), (0, 15))

    def test_primera_vez(self):
        for _ in range(150):
            self.dejar(cuando=AHORA - timedelta(days=2))
        self.dejar()
        self.dejar()
        self.assertEqual(self.pasar().correos, 2)
        self.assertEqual([len(e.nombres) for e in self.mandados], [150, 2])
        self.assertIn("Lo que esperaba", self.mandados[0].asunto)
        self.dejar(cuando=AHORA - timedelta(days=2))  # tras días sin correo, un aviso viejo va entero
        self.pasar(1)
        self.assertNotIn("Lo que esperaba", self.mandados[2].asunto)

    def test_la_prueba_no_espera(self):
        self.dejar()
        self.fallo = NoEnviado("no")
        for m in (0, 2, 6, 14, 30):
            self.pasar(m)
        self.dejar("Prueba", clase="prueba")
        self.assertEqual(self.pasar(31).problemas, ["no"])
        self.assertEqual(self.esperan(), 1)  # una prueba que no sale no se queda esperando
        self.fallo = None
        self.dejar("Prueba", clase="prueba")
        self.pasar(32)
        self.assertEqual(len(self.mandados), 2)  # ya funciona: detrás de la prueba sale lo que esperaba
        self.assertIn("prueba", self.mandados[0].asunto)

    def test_sin_seccion_de_correo(self):
        self.escribir("conf/atalaya.conf", "")
        self.dejar()
        resumen = self.pasar()
        self.assertEqual((resumen.correos, self.esperan()), (0, 1))
        self.assertEqual(resumen.problemas, [])
        self.escribir("conf/atalaya.conf", CORREO + "activa = no\n")
        self.pasar()
        self.assertEqual((self.mandados, self.esperan()), ([], 1))

    def test_los_que_no_valen_se_cuentan_en_el_siguiente(self):
        self.dejar(datos=b"{")
        self.assertEqual((self.pasar().correos, self.esperan(), self.guardado()["descartados"]), (0, 0, 1))
        self.dejar()
        self.pasar(1)
        self.assertIn("1 mensaje con un formato que no vale", self.mandados[0].cuerpo)
        self.assertEqual(self.guardado()["descartados"], 0)

    def test_un_destinatario_rechazado_se_apunta(self):
        self.dejar()
        self.rechazados = ["mal@ejemplo.org"]
        self.assertEqual(self.pasar().problemas, ["el servidor de correo no acepta a mal@ejemplo.org"])
        self.assertEqual((self.esperan(), self.guardado()["fallos"]), (0, 0))

    def test_estado_roto_o_hostil(self):
        for texto in ("{", "[]", '{"fallos": "x"}', json.dumps({**estado.VACIO, "proximo": 2**60}),
                      json.dumps({**estado.VACIO, "fallos": 10**9}), json.dumps({**estado.VACIO, "correos": ["a"]})):
            with self.subTest(texto=texto):
                self.escribir("datos/envio/estado.json", texto, 0o600)
                self.dejar()
                antes = len(self.mandados)
                self.pasar()
                self.assertEqual(len(self.mandados), antes + 1)

    def test_el_reloj_vuelve_atras(self):
        self.dejar()
        self.fallo = NoEnviado("no")
        self.pasar(60 * 24 * 30)
        self.fallo = None
        self.assertEqual(self.pasar(0).correos, 1)

    def test_carpetas_inseguras(self):
        os.chmod(os.path.join(self.datos, "envio"), 0o755)
        with self.assertRaises(pasada.FicheroInseguro):
            self.pasar()


if __name__ == "__main__":
    unittest.main()
