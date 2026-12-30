import email
import email.policy
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import traceback
import unittest
from unittest import mock

import atalaya
from atalaya.envio.redactar import Envio
from atalaya.nucleo import config, esquema
from atalaya.salidas import correo
from tests.ayuda import ConCarpeta
from tests.salidas.smtp_falso import SmtpFalso, certificados

ENVIO = Envio("[Atalaya] CRÍTICO en web-1: cadena de ataque", "Línea con eñe y tilde: país.\n.empieza por punto\n", ("a",))
BUENAS = {"servidor": "smtp.ejemplo.org:465", "usuario": "avisos@ejemplo.org", "de": "avisos@ejemplo.org",
          "para": "yo@ejemplo.org, otro@ejemplo.org"}


class Enviar(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.carpeta = tempfile.mkdtemp(prefix="atalaya-prueba-")
        cls.addClassCleanup(shutil.rmtree, cls.carpeta, ignore_errors=True)
        certificados(cls.carpeta)

    def enviar(self, para=("yo@ejemplo.org",), clave: str = "s3cr3t0", **como) -> "list[str]":
        self.servidor = SmtpFalso(self.carpeta, **como)
        self.addCleanup(self.servidor.cerrar)
        modo = "tls" if self.servidor.tls_directo else "starttls"
        opciones = {"servidor": f"localhost:{self.servidor.puerto}", "usuario": "avisos@ejemplo.org",
                    "de": "avisos@ejemplo.org", "para": tuple(para)}
        with mock.patch.dict(correo.PUERTOS, {self.servidor.puerto: modo}):
            contexto = ssl.create_default_context(cafile=os.path.join(self.carpeta, "ca.pem"))
            return correo.enviar(ENVIO, opciones, clave, contexto_tls=contexto)

    def falla(self, motivo: str, **como) -> None:
        with self.assertRaises(correo.NoEnviado) as caso:
            self.enviar(**como)
        self.assertIn(motivo, str(caso.exception))
        self.assertNotIn("s3cr3t0", "".join(traceback.format_exception(caso.exception)))

    def test_llega_con_los_dos_modos(self):
        for directo in (True, False):
            with self.subTest(tls_directo=directo):
                self.assertEqual(self.enviar(tls_directo=directo), [])
                ((para, datos),) = self.servidor.correos
                recibido = email.message_from_bytes(datos, policy=email.policy.default)
                self.assertEqual(para, ["yo@ejemplo.org"])
                self.assertEqual(recibido["Subject"], ENVIO.asunto)
                self.assertEqual(recibido.get_content().replace("\r\n", "\n"), ENVIO.cuerpo)
                self.assertEqual(recibido.get_content_type(), "text/plain")
                self.assertEqual(recibido["Auto-Submitted"], "auto-generated")
                self.assertTrue(recibido["Message-ID"].endswith("@ejemplo.org>"))
                self.assertTrue(datos.isascii())
                self.assertEqual(self.servidor.ehlo, "ejemplo.org")  # ni el nombre ni la IP del servidor
                self.assertEqual(self.servidor.autenticaciones, ["\0avisos@ejemplo.org\0s3cr3t0"])

    def test_sin_starttls_no_manda_nada(self):
        self.falla("STARTTLS", tls_directo=False, starttls=False)
        self.assertEqual((self.servidor.autenticaciones, self.servidor.correos), ([], []))
        self.assertLessEqual(set(self.servidor.en_claro), {"EHLO", "QUIT"})

    def test_certificado_que_no_vale(self):
        for certificado in ("otro_nombre", "de_otra"):
            for directo in (True, False):
                with self.subTest(certificado=certificado, tls_directo=directo):
                    self.falla("certificado", certificado=certificado, tls_directo=directo)
                    self.assertEqual((self.servidor.autenticaciones, self.servidor.correos), ([], []))

    def test_clave_que_no_vale(self):
        self.falla("no acepta el usuario o la clave", rechaza_auth=True)
        self.assertEqual(self.servidor.correos, [])

    def test_un_destinatario_rechazado(self):
        self.assertEqual(self.enviar(para=("yo@ejemplo.org", "mal@ejemplo.org"), rechaza=("mal@ejemplo.org",)),
                         ["mal@ejemplo.org"])
        self.assertEqual(len(self.servidor.correos), 1)
        self.falla("destinatarios", rechaza=("yo@ejemplo.org",))

    def test_correo_rechazado(self):
        self.falla("554", rechaza_datos=True)

    def test_distingue_si_lo_malo_es_el_texto(self):
        for como, contenido in (({"rechaza_datos": True}, True), ({"rechaza_auth": True}, False)):
            with self.subTest(como=como), self.assertRaises(correo.NoEnviado) as caso:
                self.enviar(**como)
            self.assertEqual(caso.exception.contenido, contenido)

    def test_si_corta_despues_de_aceptarlo_ha_salido(self):
        self.assertEqual(self.enviar(corta_al_salir=True), [])
        self.assertEqual(len(self.servidor.correos), 1)

    def test_nadie_escucha(self):
        servidor = SmtpFalso(self.carpeta)
        servidor.cerrar()
        opciones = {"servidor": f"localhost:{servidor.puerto}", "usuario": "a@ejemplo.org", "de": "a@ejemplo.org",
                    "para": ("b@ejemplo.org",)}
        with mock.patch.dict(correo.PUERTOS, {servidor.puerto: "tls"}), self.assertRaises(correo.NoEnviado):
            correo.enviar(ENVIO, opciones, "s3cr3t0")

    def test_el_tls_por_defecto_comprueba(self):
        contexto = correo.contexto_por_defecto()
        self.assertEqual((contexto.verify_mode, contexto.check_hostname), (ssl.CERT_REQUIRED, True))
        self.assertGreaterEqual(contexto.minimum_version, ssl.TLSVersion.TLSv1_2)


class Opciones(ConCarpeta):
    def leer(self, texto: str) -> config.Config:
        self.escribir("atalaya.conf", texto)
        capas = config.leer_capas(config.ficheros_de(self.carpeta), self.yo, self.carpeta)
        modulos = os.path.join(self.carpeta, "modulos")
        return config.validar(esquema.solo_envio(capas), esquema.crear_envio(modulos, self.yo, self.carpeta))

    def test_valores(self):
        for clave, malos in {
            "servidor": ("smtp.ejemplo.org", "smtp.ejemplo.org:25", "smtp.ejemplo.org:2525", "198.51.100.9:465",
                         "smtp ejemplo:465", "https://ejemplo.org:465", ":465"),
            "de": ("yo", "yo@ejemplo.org\nBcc: x@ejemplo.org", "Yo <yo@ejemplo.org>", "yo@ejemplo", "a@b@ejemplo.org",
                   "yo@-ejemplo.org"),
            "para": ("", ", ".join(f"a{i}@ejemplo.org" for i in range(6)), "yo@ejemplo.org;otro@ejemplo.org"),
            "usuario": ("", "con espacio", "ñ@ejemplo.org"),
        }.items():
            for malo in malos:
                with self.subTest(clave=clave, malo=malo), self.assertRaises(ValueError):
                    correo.OPCIONES[clave].tipo.convertir(malo)
        self.assertEqual(correo.OPCIONES["para"].tipo.convertir(BUENAS["para"]), ("yo@ejemplo.org", "otro@ejemplo.org"))

    def test_solo_mira_lo_del_envio(self):
        # Una regla de un cliente no se carga en el proceso que tiene la clave, ni para comprobarla.
        self.escribir("modulos/reglas/espia.py", "raise SystemExit('no se tenía que cargar')\n")
        cfg = self.leer("[atalaya]\nservidor = web-1\n[regla.espia]\nactiva = sí\n[salida.correo]\n"
                        + "".join(f"{k} = {v}\n" for k, v in BUENAS.items()))
        self.assertEqual(sorted(cfg.secciones), ["atalaya", "salida.correo"])
        with self.assertRaises(config.ErrorConfiguracion):
            self.leer("[salida.correo]\nservidor = smtp.ejemplo.org:465\n")

    def test_que_carga_cada_pieza(self):
        """El envío, ni reglas ni fuentes; el analizador, que también valida [salida.correo], nada de red (R13)."""
        self.escribir("atalaya.conf", "[salida.correo]\n" + "".join(f"{k} = {v}\n" for k, v in BUENAS.items()))
        raiz = os.path.dirname(os.path.dirname(atalaya.__file__))
        comun = ("import os, sys; sys.path.insert(0, sys.argv[1]); from atalaya.nucleo import config, esquema; "
                 "c = config.leer_capas(config.ficheros_de(sys.argv[2]), os.getuid(), sys.argv[2]); ")
        casos = {
            "import atalaya.envio.redactar; config.validar(esquema.solo_envio(c), "
            "esquema.crear_envio(sys.argv[2] + '/modulos'))": ("'atalaya.reglas", "'atalaya.fuentes"),
            "import atalaya.analizador.pasada; config.validar(c, esquema.crear(sys.argv[2] + '/modulos'))":
                ("'smtplib'", "'ssl'"),
        }
        for codigo, prohibidos in casos.items():
            salida = subprocess.run([sys.executable, "-I", "-c", comun + codigo + "; print(sorted(sys.modules))", raiz,
                                     self.carpeta], capture_output=True, text=True, check=True, timeout=60).stdout
            self.assertIn("'atalaya.salidas.correo'", salida)
            for prohibido in prohibidos:
                with self.subTest(prohibido=prohibido):
                    self.assertNotIn(prohibido, salida)


class ErroresClaros(unittest.TestCase):
    def test_un_valor_mal_escrito_ensena_un_ejemplo_y_no_la_expresion(self):
        for opcion, malo, ejemplo in (("servidor", "smtp.ejemplo.org:25", "smtp.ejemplo.org:465"),
                                      ("de", "avisos", "avisos@ejemplo.org"), ("de", ".a@ejemplo.org", "avisos@"),
                                      ("de", "a..b@ejemplo.org", "avisos@"), ("de", "a.@ejemplo.org", "avisos@"), ("para", "yo@", "avisos@ejemplo.org")):
            with self.subTest(opcion=opcion), self.assertRaises(ValueError) as error:
                correo.OPCIONES[opcion].tipo.convertir(malo)
            self.assertIn(f"por ejemplo, {ejemplo}", str(error.exception))
            self.assertNotIn("(?:", str(error.exception))


if __name__ == "__main__":
    unittest.main()
