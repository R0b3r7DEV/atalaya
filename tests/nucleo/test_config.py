import os
import unittest

from atalaya.nucleo import config, esquema, hijo
from atalaya.nucleo.config import CarpetaWeb, Duracion, Entero, ErrorConfiguracion, Lista, Ruta, Texto
from tests.ayuda import ConCarpeta

PUERTOS = (25, 53, 80, 110, 143, 443, 465, 587, 853, 993, 995, 1433, 3306, 5432, 6379, 11211, 27017)


class Tipos(unittest.TestCase):
    def test_duracion(self):
        self.assertEqual(Duracion(1, 86400).convertir("10m"), 600)
        with self.assertRaises(ValueError):
            Duracion(1, 86400).convertir("10 minutos")
        with self.assertRaises(ValueError):
            Duracion(1, 60).convertir("2h")

    def test_entero_con_rango(self):
        self.assertEqual(Entero(1, 100).convertir("20"), 20)
        for malo in ("0", "101", "2e3", " 5", "1_000"):
            with self.subTest(malo=malo), self.assertRaises(ValueError):
                Entero(1, 100).convertir(malo)

    def test_r12_rutas_prohibidas(self):
        for prohibida in ("/home/ana/.bash_history", "/root/x", "/etc/shadow", "/etc/ssh/ssh_host_ed25519_key",
                          "/proc/1/environ", "/var/log/../../etc/shadow", "var/log/auth.log",
                          "//etc/shadow", "//root/x", "///home/ana", "/etc//shadow", "/etc/./shadow"):
            with self.subTest(ruta=prohibida), self.assertRaises(ValueError):
                Ruta().convertir(prohibida)
        self.assertEqual(Ruta().convertir("/var/log/auth.log"), "/var/log/auth.log")
        self.assertEqual(Ruta().convertir("/homeless/x"), "/homeless/x")
        self.assertEqual(Ruta().convertir("//var//log/auth.log"), "/var/log/auth.log")

    def test_r12_carpetas_de_subidas(self):
        for vale, queda in (("/home/ana/web/fotos", "/home/ana/web/fotos"), ("/srv/tienda/", "/srv/tienda"),
                            ("//srv//mis fotos", "/srv/mis fotos"), ("/opt/app/subidas", "/opt/app/subidas")):
            with self.subTest(vale=vale):
                self.assertEqual(CarpetaWeb().convertir(vale), queda)
        for malo, por_que in (
            ("/", "entera"), ("/srv", "entera"), ("/srv/", "entera"), ("fotos", "absoluta"), ("/srv/../etc", "«..»"),
            ("/srv/*/fotos", "[*]"), ("/srv/fo\tos", "válida"), ("/srv/" + "a" * 200, "200"),
            ("/etc/apache2", "R12"), ("/root/web", "R12"), ("/proc/1/cwd", "R12"), ("/run/user/1000", "R12"),
            ("/home/ana", "personal"), ("/home/ana/.ssh/x", "ocult"), ("/etc/shadow", "R12"),
        ):
            with self.subTest(malo=malo[:30]), self.assertRaisesRegex(ValueError, por_que):
                CarpetaWeb().convertir(malo)

    def test_texto_sin_caracteres_de_control(self):
        with self.assertRaises(ValueError):
            Texto().convertir("a\x1bb")

    def test_lista(self):
        self.assertEqual(Lista(Texto(2, r"[A-Z]{2}")).convertir("ES, PT,"), ("ES", "PT"))
        with self.assertRaisesRegex(ValueError, "«es»"):
            Lista(Texto(2, r"[A-Z]{2}")).convertir("ES, es")


class Capas(ConCarpeta):
    def cargar(self):
        capas = config.leer_capas(config.ficheros_de(self.carpeta), self.yo, self.carpeta)
        return config.validar(capas, esquema.crear(self.carpeta + "/modulos", self.yo, self.carpeta))

    def test_sin_ficheros_salen_los_valores_por_defecto(self):
        final = self.cargar()
        self.assertEqual(final["atalaya"], {
            "servidor": "", "hora_parte": 8, "avisos_por_tipo": 10, "repetir_tras": 3600, "informe_semanal": True,
            "avisar_reinicio": True,
        })
        self.assertEqual(final.secciones["atalaya"]["servidor"].origen, "por defecto")

    def test_conf_d_va_encima_y_por_orden_con_su_origen(self):
        self.escribir("atalaya.conf", "[regla.ssh_entrada]\nmetodos_esperados = publickey\n")
        self.escribir("conf.d/20-cliente.conf", "# del cliente\n[regla.ssh_entrada]\npaises_esperados = ES, PT\n")
        self.escribir("conf.d/10-base.conf", "[regla.ssh_entrada]\npaises_esperados = FR\n")
        self.escribir("conf.d/.oculto.conf", "[esto no se lee\n")
        final = self.cargar()
        regla = final.secciones["regla.ssh_entrada"]
        self.assertEqual(regla["paises_esperados"].valor, ("ES", "PT"))
        self.assertTrue(regla["paises_esperados"].origen.endswith("conf.d/20-cliente.conf:3"))
        self.assertEqual(regla["activa"].origen, "por defecto")
        self.assertEqual(final.con_prefijo("regla")["ssh_entrada"]["metodos_esperados"], ("publickey",))

    def test_r21_junta_todos_los_errores_con_fichero_y_linea(self):
        texto = "[atalaya]\nservidr = x\n\n[regla.ssh_entrada]\nactiva = quizá\n\n[cosa]\na = 1\n"
        self.escribir("atalaya.conf", texto)
        with self.assertRaises(ErrorConfiguracion) as error:
            self.cargar()
        texto = "\n".join(error.exception.errores)
        self.assertEqual(len(error.exception.errores), 3, texto)
        self.assertIn("atalaya.conf:2: [atalaya] no tiene la opción «servidr»", texto)
        self.assertIn("atalaya.conf:5: [regla.ssh_entrada] activa = 'quizá'", texto)
        self.assertIn("atalaya.conf:7: sección desconocida [cosa]", texto)

    def test_r21_una_regla_que_no_existe(self):
        self.escribir("atalaya.conf", "[regla.no_existe]\n")
        with self.assertRaisesRegex(ErrorConfiguracion, r"atalaya.conf:1: \[regla.no_existe\] no existe el módulo"):
            self.cargar()

    def test_entrada_segun_su_tipo(self):
        self.escribir("atalaya.conf", "[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = /var/log/auth.log\n")
        self.assertEqual(self.cargar()["entrada.ssh"]["ruta"], "/var/log/auth.log")
        self.escribir("atalaya.conf", "[entrada.ssh]\ntipo = journald\nfuente = ssh_authlog\n")
        with self.assertRaisesRegex(ErrorConfiguracion, "falta la opción obligatoria «unidad»"):
            self.cargar()

    def test_mensajes_del_nucleo_con_su_prefijo(self):
        self.escribir("atalaya.conf", "[entrada.nf]\ntipo = journald\nfuente = nftables\nunidad = kernel\n"
                                      "prefijo = vigia:\n")
        final = self.cargar()["entrada.nf"]
        self.assertEqual((final["unidad"], final["prefijo"]), ("kernel", "vigia:"))
        for unidad, prefijo in (("kernelx", "atalaya:"), ("kernel", "con espacio"), ("kernel", "a;b")):
            self.escribir("atalaya.conf", f"[entrada.nf]\ntipo = journald\nfuente = nftables\nunidad = {unidad}\n"
                                          f"prefijo = {prefijo}\n")
            with self.subTest(unidad=unidad, prefijo=prefijo), self.assertRaisesRegex(ErrorConfiguracion, "formato"):
                self.cargar()

    def test_medidas(self):
        self.escribir("atalaya.conf", "[medidas]\ncada = 10m\n")
        self.assertEqual(self.cargar()["medidas"], {
            "activa": True, "cada": 600, "actualizaciones": True, "actualizaciones_cada": 3600,
            "sin_vigilar": True, "sin_vigilar_cada": 86400,
        })
        for raro in ("cada = 30s", "cada = 2h", "sin_vigilar_cada = 10m", "sin_vigilar_cada = 8d"):
            self.escribir("atalaya.conf", f"[medidas]\n{raro}\n")
            with self.subTest(raro=raro), self.assertRaises(ErrorConfiguracion):
                self.cargar()

    def test_web(self):
        subidas = {"subidas": True, "subidas_cada": 900, "carpetas_subidas": (), "subidas_ignorar": ()}
        self.assertEqual(self.cargar()["web"],
                         {"activa": True, "servicios": (), "contenedores": (), "puertos_normales": PUERTOS, **subidas})
        self.escribir("atalaya.conf", "[web]\nservicios = app.service, node@1.service\npuertos_normales = 443, 8443\n")
        self.assertEqual(self.cargar()["web"], {
            "activa": True, "servicios": ("app.service", "node@1.service"), "contenedores": (),
            "puertos_normales": (443, 8443),
            **subidas,
        })

    def test_web_con_valores_que_no_valen(self):
        for raro in ("servicios = ../x", "servicios = app", "servicios = a/b.service", "puertos_normales = 0",
                     "puertos_normales = 65536", "puertos_normales = abc", "activa = quizá", "ignorar = a:b",
                     "subidas = quizá", "subidas_cada = 1m", "subidas_cada = 2d", "carpetas_subidas = /srv/a, /etc",
                     "subidas_ignorar = cache/*", "subidas_ignorar = *", "subidas_ignorar = /*", "subidas_ignorar = /srv/*",
                     "carpetas_subidas = " + ", ".join(f"/srv/a{n}" for n in range(21)),
                     "servicios = " + ", ".join(f"a{n}.service" for n in range(21)),
                     "puertos_normales = " + ", ".join(str(n) for n in range(1, 102))):
            self.escribir("atalaya.conf", f"[web]\n{raro}\n")
            with self.subTest(raro=raro[:40]), self.assertRaisesRegex(ErrorConfiguracion, "atalaya.conf:2"):
                self.cargar()

    def test_el_envio_no_mira_la_web(self):
        self.escribir("atalaya.conf", "[web]\notra = 1\n")
        capas = esquema.solo_envio(config.leer_capas(config.ficheros_de(self.carpeta), self.yo, self.carpeta))
        final = config.validar(capas, esquema.crear_envio(self.carpeta + "/modulos", self.yo, self.carpeta))
        self.assertNotIn("web", final.secciones)

    def test_entrada_de_sudo(self):
        self.escribir("atalaya.conf", "[entrada.sudo]\ntipo = journald\nfuente = ssh_journald\nunidad = sudo\n")
        self.assertEqual(self.cargar()["entrada.sudo"]["unidad"], "sudo")

    def test_r12_desde_la_configuracion(self):
        self.escribir("atalaya.conf", "[entrada.x]\ntipo = fichero\nfuente = ssh_authlog\nruta = /root/.bash_history\n")
        with self.assertRaisesRegex(ErrorConfiguracion, "R12"):
            self.cargar()

    def test_clave_repetida_es_un_error(self):
        self.escribir("atalaya.conf", "[atalaya]\nservidor = a\nservidor = b\n")
        with self.assertRaisesRegex(ErrorConfiguracion, "already exists|ya existe|line 3"):
            self.cargar()

    @unittest.skipUnless(os.geteuid() == 0, "hace falta root (en la CI, dentro del contenedor)")
    def test_sin_permiso_es_un_error_y_no_los_valores_por_defecto(self):
        self.escribir("etc/conf.d/x.conf", "")

        def mirar() -> bytes:
            try:
                return repr(config.ficheros_de(etc)).encode()
            except config.ErrorConfiguracion as error:
                return error.errores[0].encode()

        etc = os.path.join(self.carpeta, "etc")
        self.assertIn(b"x.conf", hijo.como(54321, 54321, mirar, 5, 1000))
        for cerrada in (os.path.join(etc, "conf.d"), etc):
            os.chmod(cerrada, 0o700)
            self.assertIn(b"sudo", hijo.como(54321, 54321, mirar, 5, 1000))
            os.chmod(cerrada, 0o755)
        self.assertEqual(config.ficheros_de(os.path.join(self.carpeta, "no-existe")), [])

    def test_r11_un_fichero_que_otros_pueden_escribir(self):
        self.escribir("conf.d/10-x.conf", "[atalaya]\n", modo=0o666)
        with self.assertRaisesRegex(ErrorConfiguracion, "chmod go-w"):
            self.cargar()


if __name__ == "__main__":
    unittest.main()
