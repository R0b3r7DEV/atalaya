import os
import re
import unittest
from datetime import timedelta

import atalaya
from atalaya.envio import redactar
from atalaya.nucleo import paises
from atalaya.nucleo.contratos import TIPOS_EVENTO, Gravedad
from atalaya.nucleo.mensajes import Mensaje
from tests.ayuda import AHORA

CUERPO = "Esto es el cuerpo."


def mensaje(titulo: str = "Ha aparecido /etc/x", tipo: str = "sistema.fichero", gravedad=Gravedad.CRITICO,
            horas: int = 0, clase: str = "aviso", cuerpo: str = CUERPO) -> Mensaje:
    return Mensaje(clase, tipo, gravedad, titulo, cuerpo, AHORA + timedelta(hours=horas), "web-1")


URGENTE_10H = mensaje("Puerto nuevo: tcp/8080", "sistema.puerto", Gravedad.URGENTE, 10)
CRITICO_10H = mensaje("Ha aparecido /etc/cron.d/x", horas=10)
CADENA_11H = mensaje("Posible ataque en marcha", "cadena.ataque", horas=11)


class Redactar(unittest.TestCase):
    def uno(self, mensajes, descartados: int = 0) -> redactar.Envio:
        (envio,) = redactar.redactar(mensajes, descartados)
        return envio

    def test_asunto_y_orden(self):
        envio = self.uno({"a": URGENTE_10H, "b": CADENA_11H, "c": CRITICO_10H})
        self.assertEqual(envio.asunto, "[Atalaya] CRÍTICO en web-1: cadena de ataque (y 2 avisos más)")
        # La cadena, primero: sus pasos son anteriores, pero lo que hay que leer es el conjunto.
        donde = [envio.cuerpo.index(m.titulo) for m in (CADENA_11H, CRITICO_10H, URGENTE_10H)]
        self.assertEqual(donde, sorted(donde))
        self.assertEqual(sorted(envio.nombres), ["a", "b", "c"])

    def test_cuantos_mas(self):
        self.assertEqual(self.uno({"a": URGENTE_10H}).asunto, "[Atalaya] URGENTE en web-1: cambio de puertos")
        self.assertTrue(self.uno({"a": URGENTE_10H, "b": URGENTE_10H}).asunto.endswith("(y 1 aviso más)"))

    def test_nada_del_atacante_en_el_asunto(self):
        self.assertNotIn("COMPRA", self.uno({"a": mensaje("Ha aparecido /tmp/COMPRA-YA")}).asunto)
        self.assertEqual(self.uno({"a": mensaje(tipo="cliente.raro")}).asunto, "[Atalaya] CRÍTICO en web-1: aviso")

    def test_los_enlaces_no_se_pueden_pinchar(self):
        malo = "/tmp/hTTps://malo.example/WWW.malo.example"
        envio = self.uno({"a": mensaje(f"Ha aparecido {malo}", cuerpo=malo)})
        self.assertNotIn("://", envio.cuerpo)
        self.assertNotIn("www.", envio.cuerpo.lower())
        self.assertIn("malo[.]example", envio.cuerpo)  # se sigue leyendo
        for malo in ("evil.com/login", "x@evil.com", "mailto:x@evil.com", "a.evil.xn--p1ai", "evil.рф"):
            with self.subTest(malo=malo):
                cuerpo = self.uno({"a": mensaje(f"Ha aparecido /tmp/{malo}", cuerpo=malo)}).cuerpo
                self.assertNotIn(malo, cuerpo)
        for bueno in ("systemctl status ssh.service", "/etc/cron.d/x", "~/.bashrc", "/var/www/index.php", "Debian 13.1",
                      "/etc/fail2ban/jail.local"):
            with self.subTest(bueno=bueno):
                self.assertIn(bueno, self.uno({"a": mensaje(cuerpo=bueno)}).cuerpo)

    def test_la_atribucion_una_sola_vez(self):
        envio = self.uno({"a": mensaje(clase="parte", cuerpo="Todo bien.\n" + paises.ATRIBUCION)})
        self.assertEqual(envio.cuerpo.count("DB-IP"), 1)

    def test_muchos(self):
        envio = self.uno({f"n{i:03}": mensaje(f"Título {i}.", horas=i) for i in range(200)}, 3)
        self.assertEqual(envio.cuerpo.count(CUERPO), 20)
        self.assertEqual(sum(f"Título {i}." in envio.cuerpo for i in range(200)), 200)
        self.assertIn("3 mensajes con un formato que no vale", envio.cuerpo)
        self.assertTrue(envio.cuerpo.rstrip().endswith(paises.ATRIBUCION))
        self.assertEqual(len(envio.nombres), 200)

    def test_el_parte_y_los_demas_van_aparte(self):
        envios = redactar.redactar({
            "a": mensaje(clase="parte", tipo="atalaya.parte", gravedad=Gravedad.PARTE), "b": CRITICO_10H,
            "c": mensaje(clase="semanal", tipo="atalaya.semanal", gravedad=Gravedad.PARTE),
            "d": mensaje(clase="prueba", tipo="atalaya.prueba", gravedad=Gravedad.PARTE),
        }, 0)
        self.assertEqual([e.asunto for e in envios], [
            "[Atalaya] Correo de prueba de web-1", "[Atalaya] CRÍTICO en web-1: fichero vigilado",
            "[Atalaya] Parte diario de web-1", "[Atalaya] Informe semanal de web-1"])
        self.assertEqual([e.nombres for e in envios], [("d",), ("b",), ("a",), ("c",)])

    def test_sin_mensajes_no_hay_correo(self):
        self.assertEqual(redactar.redactar({}, 5), [])

    def test_resumen_de_la_primera_vez(self):
        viejos = {f"n{i}": mensaje(f"Puerto {i}", "sistema.puerto", Gravedad.URGENTE) for i in range(3)}
        viejos["c"] = CRITICO_10H
        viejos["p"] = mensaje("Parte del día", "atalaya.parte", Gravedad.PARTE, clase="parte")
        envio = redactar.resumen(viejos)
        self.assertEqual(envio.asunto, "[Atalaya] Lo que esperaba en web-1: 5 mensajes")
        self.assertIn("- 3 de cambio de puertos", envio.cuerpo)
        self.assertIn(CRITICO_10H.titulo, envio.cuerpo)
        self.assertNotIn("Puerto 1", envio.cuerpo)
        self.assertEqual(len(envio.nombres), 5)
        solo = redactar.resumen({"c": CRITICO_10H})
        self.assertTrue(solo.asunto.endswith(": 1 mensaje"))
        self.assertIn("había 1 mensaje de hace", solo.cuerpo)

    def test_una_orden_con_un_dominio_en_la_ruta_se_explica(self):
        for cuerpo, sale in (("- Mira: sudo stat -- /var/www/ejemplo.com/uploads/x.phtml", True), ("- Mira: sudo stat -- /srv/a/x.php", False), ("ejemplo.com", False)):
            texto = redactar._cuerpo([cuerpo])
            self.assertEqual("quítales los corchetes" in texto, sale)
            self.assertNotIn("x[.]ph", texto)

    def test_todos_los_tipos_tienen_nombre(self):
        raiz = os.path.dirname(atalaya.__file__)
        tipos = set()
        for carpeta in ("reglas", "analizador"):
            for fichero in os.listdir(os.path.join(raiz, carpeta)):
                if fichero.endswith(".py"):
                    with open(os.path.join(raiz, carpeta, fichero), encoding="utf-8") as abierto:
                        tipos |= set(re.findall(r'"((?:' + "|".join(redactar.FAMILIAS) + r')\.[a-z_]+)"', abierto.read()))
        solo_eventos = {t for t in TIPOS_EVENTO if t not in redactar.NOMBRES}
        self.assertEqual(tipos - set(redactar.NOMBRES) - solo_eventos, set())
        self.assertLessEqual(solo_eventos, {"ssh.fallo", "fail2ban.baneo", "fail2ban.estado", "nftables.paquete",
                                       "sistema.apt", "sistema.sesion", "sistema.sin_vigilar_resumen",
                                       "sudo.fallo", "web.proceso"})


if __name__ == "__main__":
    unittest.main()
