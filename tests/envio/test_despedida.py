import fcntl
import json
import os
import time
import unittest
from datetime import timedelta
from unittest import mock

from atalaya.envio import estado, guardia, pasada, redactar
from atalaya.salidas.correo import NoEnviado
from tests.ayuda import AHORA
from tests.envio.test_pasada import CORREO, ConEnvio

G = guardia.UNIDAD
PARADA = {G: "stop", "atalaya-recoger.timer": "stop"}
REINICIO = {G: "stop", "reboot.target": "start"}
APAGADO = {G: "stop", "poweroff.target": "start"}
ACTUALIZAR = {G: "restart", "atalaya-recoger.timer": "restart"}


class Texto(unittest.TestCase):
    def test_asuntos(self):
        for motivo, asunto in (("parada", "[Atalaya] Están parando Atalaya en web-1"),
                               ("reinicio", "[Atalaya] web-1 se está reiniciando"),
                               ("apagado", "[Atalaya] web-1 se está apagando")):
            with self.subTest(motivo=motivo):
                envio = redactar.despedida(motivo, (), "web-1", AHORA)
                self.assertEqual((envio.asunto, envio.nombres, envio.sin_texto), (asunto, (), ""))
                self.assertIn(AHORA.strftime("%d/%m/%Y %H:%M"), envio.cuerpo)

    def test_la_parada_dice_que_y_como_arreglarlo(self):
        cuerpo = redactar.despedida("parada", ("recoger", "analizar"), "web-1", AHORA).cuerpo
        self.assertIn("atalaya-recoger.timer y atalaya-analizar.timer", cuerpo)  # se tiene que poder copiar
        self.assertIn("sudo systemctl start atalaya-recoger.timer atalaya-analizar.timer", cuerpo)
        self.assertIn("Si no has sido tú", cuerpo)

    def test_solo_la_guardia(self):
        cuerpo = redactar.despedida("parada", (), "web-1", AHORA).cuerpo
        self.assertIn("atalaya-guardia.service", cuerpo)
        self.assertIn("sudo systemctl start atalaya-guardia.service", cuerpo)


class Despedir(ConEnvio):
    def despedir(self, trabajos=PARADA, minuto: float = 0) -> pasada.Resumen:
        return guardia.despedir(os.path.join(self.carpeta, "conf"), self.datos, "s3cr3t0",
                                ahora=AHORA + timedelta(minutes=minuto), trabajos=lambda: trabajos,
                                dueno_config=self.yo, hasta=self.carpeta, dueno_mensajes=self.yo, enviar=self.enviar)

    def asuntos(self) -> "list[str]":
        return [e.asunto for e in self.mandados]

    def test_primero_la_despedida_y_luego_lo_que_esperaba(self):
        self.dejar()
        self.dejar()
        resumen = self.despedir()
        self.assertEqual((resumen.correos, resumen.avisos, resumen.esperan, resumen.problemas), (2, 2, 0, []))
        self.assertEqual(self.asuntos()[0], "[Atalaya] Están parando Atalaya en " + pasada.mensajes.nombre_servidor(""))
        self.assertIn("cambio de usuarios", self.asuntos()[1])
        self.assertEqual(self.esperan(), 0)

    def test_ni_el_freno_ni_la_espera_la_paran(self):
        self.dejar()
        ahora = int(AHORA.timestamp())
        estado.guardar(os.path.join(self.datos, "envio"),
                       {**estado.VACIO, "correos": [ahora - 1] * 10, "proximo": ahora + 1800, "fallos": 5})
        self.despedir()
        self.assertEqual((len(self.mandados), self.esperan()), (2, 0))

    def test_tope(self):
        for _ in range(10):
            self.despedir()
        self.dejar()
        resumen = self.despedir(minuto=1)
        self.assertEqual((len(self.mandados), self.esperan()), (11, 0))  # el aviso sí sale
        self.assertIn("como mucho, 10 por hora", resumen.problemas[0])
        self.despedir(minuto=61)
        self.assertEqual(len(self.mandados), 12)

    def test_reinicio_sin_aviso(self):
        self.escribir("conf/atalaya.conf", "[atalaya]\navisar_reinicio = no\n" + CORREO)
        self.dejar()
        self.despedir(REINICIO)
        self.despedir(APAGADO)
        self.assertEqual(len(self.mandados), 1)
        self.assertIn("cambio de usuarios", self.asuntos()[0])
        self.despedir(PARADA)
        self.assertIn("Están parando", self.asuntos()[1])

    def test_actualizar_no_manda_nada(self):
        self.dejar()
        self.despedir(ACTUALIZAR)
        self.assertEqual((self.mandados, self.esperan()), ([], 1))

    def test_si_falla_no_toca_los_reintentos(self):
        self.dejar()
        self.fallo = NoEnviado("el servidor de correo no contesta")
        resumen = self.despedir()
        self.assertEqual(resumen.problemas, ["el servidor de correo no contesta"])  # un intento, no dos
        self.assertEqual((self.guardado()["fallos"], self.guardado()["proximo"], self.esperan()), (0, 0, 1))
        self.fallo = None
        self.pasar(1)
        self.assertEqual(self.esperan(), 0)

    def test_si_el_proveedor_rechaza_el_texto_no_se_rompe(self):
        self.fallo = NoEnviado("no le gusta", contenido=True)
        self.assertEqual(self.despedir().problemas, ["no le gusta"])

    def test_sale_aunque_el_analizador_cierre_la_carpeta_de_los_avisos(self):
        """«salida» es del usuario atalaya: si alguien lo controla, no puede callar el correo de parada."""
        salida = os.path.join(self.datos, "salida")
        self.dejar()
        os.rename(salida, salida + "-aparte")
        os.symlink(salida + "-aparte", salida)  # tampoco se abre; con chmod, a root no le afectaría la prueba
        resumen = self.despedir()
        self.assertEqual(len(self.mandados), 1)
        self.assertIn("Están parando", self.asuntos()[0])
        self.assertIn("no se han podido leer los avisos que esperaban", resumen.problemas[0])
        with self.assertRaises((OSError, pasada.FicheroInseguro)):
            self.pasar()

    def test_sin_correo_configurado(self):
        self.escribir("conf/atalaya.conf", "")
        self.assertEqual(self.despedir().correos, 0)

    def coger_el_cerrojo(self):
        fd = os.open(os.path.join(self.datos, "envio", "cerrojo"), os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)

    def test_cerrojo_el_envio_lo_deja_para_luego(self):
        self.dejar()
        self.coger_el_cerrojo()
        resumen = self.pasar()
        self.assertEqual((resumen.correos, resumen.problemas, self.esperan()), (0, [], 1))

    def test_cerrojo_la_despedida_sale_igual(self):
        self.dejar()
        self.coger_el_cerrojo()
        with mock.patch.object(guardia, "ESPERA", 0.3):
            antes = time.monotonic()
            self.despedir()
        self.assertGreaterEqual(time.monotonic() - antes, 0.3)
        self.assertEqual((len(self.mandados), self.esperan()), (1, 1))  # los avisos los lleva quien tiene el cerrojo

    def test_el_cerrojo_no_sigue_enlaces(self):
        fuera = self.escribir("fuera", "x")
        os.symlink(fuera, os.path.join(self.datos, "envio", "cerrojo"))
        with self.assertRaises(OSError):
            self.pasar()

    def test_estado_del_adr_0021(self):
        viejo = {c: v for c, v in estado.VACIO.items() if c != "despedidas"}
        nombre = "aviso-20261230T100000-0000000000000001.json"
        self.escribir("datos/envio/estado.json", json.dumps({**viejo, "mandados": [nombre], "ultimo": 5}), 0o600)
        leido = estado.leer(os.path.join(self.datos, "envio"))
        self.assertEqual((leido["mandados"], leido["ultimo"], leido["despedidas"]), ([nombre], 5, []))


if __name__ == "__main__":
    unittest.main()
