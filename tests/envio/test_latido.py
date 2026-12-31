import errno
import json
import os
import unittest
from unittest import mock

from atalaya.envio import latido
from atalaya.envio.visita import NoVisitado
from tests.ayuda import AHORA
from tests.envio.test_pasada import ConEnvio

SECRETO = "https://hc-ping.com/direccion-de-mentira"
MIN = 60 * 1_000_000
RELOJ = 1000 * MIN  # microsegundos desde que arrancó el servidor
PARTES = ("recoger", "sistema", "procesos", "analizar")


def todo_bien() -> dict:
    props = {}
    for parte in PARTES:
        props[f"atalaya-{parte}.timer"] = {"ActiveState": "active", "ActiveEnterTimestampMonotonic": "1000"}
        props[f"atalaya-{parte}.service"] = {
            "ActiveState": "inactive", "Result": "success", "InactiveExitTimestampMonotonic": str(RELOJ - MIN),
            "ExecMainExitTimestampMonotonic": str(RELOJ - MIN // 2)}
    return props


class Problemas(unittest.TestCase):
    def mirar(self, props, fallidas=(), ahora=RELOJ):
        return latido.problemas(props, ahora, set(fallidas))

    def con(self, parte="recoger", timer=None, **servicio):
        props = todo_bien()
        props[f"atalaya-{parte}.service"].update(servicio)
        props[f"atalaya-{parte}.timer"].update(timer or {})
        return props

    def test_todo_bien(self):
        self.assertEqual(self.mirar(todo_bien()), ([], set()))

    def test_temporizador_parado(self):
        for estado in ("inactive", "failed"):
            motivos, _ = self.mirar(self.con("analizar", timer={"ActiveState": estado}))
            self.assertEqual(motivos, ["atalaya-analizar.timer está parado"])

    def test_la_ultima_pasada_fallo(self):
        motivos, fallidas = self.mirar(self.con("sistema", Result="exit-code", ActiveState="failed"))
        self.assertEqual((motivos, fallidas), (["la última pasada de atalaya-sistema falló"], {"sistema"}))

    def test_en_marcha_no_tapa_un_fallo(self):
        """Mientras corre, systemd ya no dice que la anterior falló: hay que acordarse."""
        marcha = self.con(ActiveState="activating", ExecMainExitTimestampMonotonic="0")
        self.assertEqual(self.mirar(marcha), ([], set()))
        motivos, fallidas = self.mirar(marcha, {"recoger"})
        self.assertEqual((len(motivos), fallidas), (1, {"recoger"}))
        self.assertEqual(self.mirar(todo_bien(), {"recoger"}), ([], set()))  # ha vuelto a acabar bien

    def test_limites(self):
        for parte, minutos in (("recoger", 10), ("sistema", 10), ("analizar", 10), ("procesos", 120)):
            for de_mas, mal in ((0, 0), (1, 1)):
                hace = str(RELOJ - minutos * MIN - de_mas)
                with self.subTest(parte=parte, de_mas=de_mas):
                    acabada = self.con(parte, ExecMainExitTimestampMonotonic=hace)
                    self.assertEqual(len(self.mirar(acabada)[0]), mal)
                    colgada = self.con(parte, ActiveState="activating", ExecMainExitTimestampMonotonic="0",
                                       InactiveExitTimestampMonotonic=hace)
                    self.assertEqual(len(self.mirar(colgada)[0]), mal)
                    nunca = self.con(parte, ExecMainExitTimestampMonotonic="0", InactiveExitTimestampMonotonic="0",
                                     timer={"ActiveEnterTimestampMonotonic": hace})
                    self.assertEqual(len(self.mirar(nunca)[0]), mal)

    def test_un_temporizador_recien_vuelto_a_arrancar(self):
        """Tras tenerlo parado un rato, su última pasada es vieja, pero le toca enseguida."""
        props = self.con(ExecMainExitTimestampMonotonic=str(RELOJ - 60 * MIN),
                         timer={"ActiveEnterTimestampMonotonic": str(RELOJ - MIN)})
        self.assertEqual(self.mirar(props), ([], set()))

    def test_systemd_no_contesta_o_le_falta_algo(self):
        self.assertEqual(self.mirar(None, {"recoger"}), (["systemd no contesta"], {"recoger"}))
        for falta in ("atalaya-recoger.timer", "atalaya-recoger.service"):
            props = todo_bien()
            del props[falta]
            self.assertEqual(len(self.mirar(props)[0]), 1)
        for clave in ("ActiveState", "Result", "ExecMainExitTimestampMonotonic"):
            props = todo_bien()
            del props["atalaya-recoger.service"][clave]
            self.assertEqual(len(self.mirar(props)[0]), 1, clave)


class Latir(ConEnvio):
    def setUp(self) -> None:
        super().setUp()
        self.visitas: "list[str]" = []
        self.fallo: "Exception | None" = None
        self.props = todo_bien()

    def visitar(self, direccion: str) -> str:
        self.visitas.append(direccion)
        if self.fallo:
            raise self.fallo
        return "OK"

    def latir(self):
        return latido.pasada(os.path.join(self.carpeta, "conf"), self.datos, SECRETO, ahora=AHORA, reloj=RELOJ,
                             preguntar=lambda: self.props, visitar=self.visitar, dueno_config=self.yo, hasta=self.carpeta)

    def apuntado(self) -> dict:
        with open(os.path.join(self.datos, "envio", "latido.json"), encoding="utf-8") as fichero:
            texto = fichero.read()
        self.assertNotIn(SECRETO[-20:], texto)
        return json.loads(texto)

    def envejecer(self, minutos: float) -> None:
        carpeta = os.path.join(self.datos, "salida")
        cuando = AHORA.timestamp() - minutos * 60
        for nombre in os.listdir(carpeta):
            os.utime(os.path.join(carpeta, nombre), (cuando, cuando), follow_symlinks=False)

    def test_late(self):
        self.assertEqual(self.latir(), (True, "OK"))
        self.assertEqual(self.visitas, [SECRETO])
        self.assertEqual(self.apuntado(), {"ultimo": int(AHORA.timestamp()), "motivo": "", "respuesta": "OK",
                                           "fallidas": [], "intento": int(AHORA.timestamp())})
        self.assertEqual(os.stat(os.path.join(self.datos, "envio", "latido.json")).st_mode & 0o777, 0o600)

    def test_con_problemas_ni_se_conecta(self):
        self.props["atalaya-recoger.service"]["Result"] = "exit-code"
        bien, motivo = self.latir()
        self.assertEqual((bien, self.visitas), (False, []))
        self.assertIn("atalaya-recoger", motivo)
        self.assertEqual((self.apuntado()["motivo"], self.apuntado()["fallidas"]), (motivo, ["recoger"]))
        self.props["atalaya-recoger.service"].update(Result="success", ActiveState="activating",
                                                     ExecMainExitTimestampMonotonic="0")
        self.assertFalse(self.latir()[0])
        self.props = todo_bien()
        self.assertTrue(self.latir()[0])

    def test_el_servicio_no_lo_apunta(self):
        self.latir()
        antes = self.apuntado()["ultimo"]
        self.fallo = NoVisitado("el servicio del latido no contesta")
        self.assertEqual(self.latir(), (False, "el servicio del latido no contesta"))
        self.assertEqual((self.apuntado()["ultimo"], self.apuntado()["respuesta"]), (antes, ""))

    def test_si_la_cortan_a_medias_queda_apuntado(self):
        self.latir()
        antes = self.apuntado()["ultimo"]
        self.fallo = KeyboardInterrupt()  # como cuando systemd mata la pasada: no llega a guardar nada después
        with self.assertRaises(KeyboardInterrupt):
            self.latir()
        self.assertEqual(self.apuntado(), {"ultimo": antes, "motivo": "la visita se cortó a medias, sin respuesta del "
                                           "servicio", "respuesta": "", "fallidas": [],
                                           "intento": int(AHORA.timestamp())})

    def test_un_error_que_no_se_espera_no_ensena_nada(self):
        self.fallo = RuntimeError(SECRETO)
        self.assertEqual(self.latir(), (False, "la visita ha fallado (RuntimeError)"))

    def test_el_correo_lleva_una_hora_sin_salir(self):
        self.dejar()
        self.envejecer(59)
        self.assertTrue(self.latir()[0])
        self.envejecer(61)
        bien, motivo = self.latir()
        self.assertFalse(bien)
        self.assertIn("correo", motivo)
        self.escribir("conf/atalaya.conf", "")  # sin correo configurado, que esperen es lo normal
        self.assertTrue(self.latir()[0])

    def test_lo_que_no_es_un_aviso_no_cuenta(self):
        os.symlink("/no/existe", os.path.join(self.datos, "salida", "otro"))
        self.envejecer(600)
        self.assertTrue(self.latir()[0])

    def test_configuracion_con_errores(self):
        self.escribir("conf/atalaya.conf", "[salida.correo]\nservidor = x\n")
        self.assertFalse(self.latir()[0])
        self.assertEqual(self.visitas, [])

    def test_disco_lleno(self):
        with mock.patch.object(latido, "guardar", side_effect=OSError(errno.ENOSPC, "lleno")):
            self.assertEqual(self.latir(), (True, "OK"))

    def test_estado_roto(self):
        for texto in ("", "[]", '{"ultimo": "x"}', "[" * 5000,
                      json.dumps({**latido.VACIO, "fallidas": ["../x"]}), json.dumps({**latido.VACIO, "ultimo": -1}), json.dumps({**latido.VACIO, "intento": 2**40})):
            self.escribir("datos/envio/latido.json", texto, 0o600)
            self.assertEqual(latido.leer(os.path.join(self.datos, "envio")), latido.VACIO)


if __name__ == "__main__":
    unittest.main()
