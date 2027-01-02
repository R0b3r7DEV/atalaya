"""La búsqueda de programas en las carpetas de subidas (ADR 0023, señal 5)."""

import json
import os
import sys
import time
import unittest
from unittest import mock

from atalaya.recolector import subidas
from tests.ayuda import ConCarpeta

SUBIDAS = "var/www/blog/wp-content/uploads"
HTACCESS_DRUPAL = """# Deny all requests from Apache 2.4+.
<IfModule mod_authz_core.c>
  Require all denied
</IfModule>
<IfModule !mod_authz_core.c>
  Deny from all
</IfModule>
Options -Indexes -ExecCGI -Includes -MultiViews
SetHandler Drupal_Security_Do_Not_Remove_See_SA_2006_006
<Files *>
  SetHandler Drupal_Security_Do_Not_Remove_See_SA_2013_003
</Files>
<IfModule mod_php.c>
  php_flag engine off
</IfModule>
"""
INDEX_WPFORMS = """<?php
header( $_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );
header( 'Status: 404 Not Found' );
"""
INDEX_PRESTASHOP = """<?php
/**
 * """ + "Licencia. " * 150 + """
 */
header('Expires: Mon, 26 Jul 1997 05:00:00 GMT');
header('Last-Modified: ' . gmdate('D, d M Y H:i:s') . ' GMT');
header("Cache-Control: no-store, no-cache, must-revalidate");
header('Cache-Control: post-check=0, pre-check=0', false);
header('Pragma: no-cache');
header('Location: ../');
exit;
"""
HTACCESS_WPFORMS = """
# BEGIN WPForms
<Files *>
  SetHandler none
  SetHandler default-handler
  RemoveHandler .cgi .php .php3 .phtml .pl .py
  RemoveType .cgi .php .php3 .phtml .pl .py
</Files>
<IfModule mod_php8.c>
  php_flag engine off
</IfModule>
<IfModule headers_module>
  Header set X-Robots-Tag "noindex"
</IfModule>
# END WPForms"""


class Base(ConCarpeta):
    def crear(self, relativa, texto="<?php system($_GET['c']);", modo=0o644):
        return self.escribir(relativa, texto, modo)

    def buscar(self, *extra, **otros):
        return subidas.buscar(self.carpeta, extra, **otros)

    def rutas(self, *extra):
        return sorted(f["ruta"] for f in self.buscar(*extra)["ficheros"])


class Que(Base):
    def test_sin_nada(self):
        self.assertEqual(self.buscar(), {"carpetas": [], "cuantas_carpetas": 0, "ficheros": [], "cuantos": 0, "cuantos_enlaces": 0,
                                         "parcial": False, "sin_ver": []})

    def test_un_php(self):
        ruta = self.crear(f"{SUBIDAS}/2026/12/foto.php")
        self.assertEqual(self.buscar(), {
            "carpetas": [f"/{SUBIDAS}"], "cuantas_carpetas": 1, "cuantos": 1, "cuantos_enlaces": 0,
            "parcial": False, "sin_ver": [], "ficheros": [{"ruta": f"/{SUBIDAS}/2026/12/foto.php", "que": "php", "huella": "",
                          "cambio": int(os.stat(ruta).st_ctime)}],
        })

    def test_extensiones(self):
        cuentan = ("a.php", "a.PHP", "a.php5", "a.php8", "a.phtml", "a.pht", "a.phar", ".php", ".user.ini", ".User.INI")
        no = ("a.jpg", "a.php.jpg", "a.phps", "a.txt", "php", "aphp", "user.ini", "a.html")
        for nombre in cuentan + no:
            self.crear(f"{SUBIDAS}/{nombre.lower() == nombre and 'm' or 'M'}/{nombre}")
        self.assertEqual(sorted(os.path.basename(r) for r in self.rutas()), sorted(cuentan))

    def test_que_carpetas(self):
        si = ("srv/tienda/pub/media", "var/www/d/sites/default/files", "var/www/p/upload", "var/www/Uploads",
              "var/www/blog/wp-content/plugins/x/uploads", "var/www/blog/wp-content/plugins/x/upload", "srv/apps/t/media",
              "srv/src/t/files", "var/www/phpbb/files", "var/www/lib/uploads")
        no = ("var/www/nube/apps/files", "var/www/d/core/modules/media", "var/www/blog/wp-content/plugins/x/files",
              "var/www/blog/wp-content/themes/t/media", "var/www/a/node_modules/x/uploads", "var/www/a/vendor/x/uploads",
              "var/www/a/.git/uploads", "var/www/nube/lib/public/Files", "var/www/wiki/includes/upload", "srv/a/core/upload",
              "var/www/pma/libraries/classes/Plugins/Import/Upload", "srv/m/app/code/Magento/Media", "var/www/a/b/c/d/e/f/uploads", "var/www/blog/fotos", "opt/a/uploads")
        for carpeta in si + no:
            self.crear(f"{carpeta}/x.php")
        self.assertEqual(self.rutas(), sorted(f"/{c}/x.php" for c in si))
        self.assertEqual(self.buscar()["cuantas_carpetas"], len(si))

    def test_aplicaciones_con_codigo_en_carpetas_asi(self):
        for nombre in ("version.php", "lib/x", "mod/x", "repository/upload/lib.php", "files/index.php", "media/x.php",
                       "a/uploads/x.php"):
            self.crear(f"var/www/aula/{nombre}")
        for nombre in ("viewtopic.php", "ucp.php", "phpbb/files/x.php", "files/x.php"):
            self.crear(f"var/www/foro/{nombre}")
        leido = self.buscar()
        self.assertEqual(sorted(leido["carpetas"]), ["/var/www/aula/a/uploads", "/var/www/foro/files"])
        self.assertEqual({(n["ruta"], n["motivo"]) for n in leido["sin_ver"]}, {
            (f"/var/www/{r}", "codigo") for r in ("aula/files", "aula/media", "aula/repository/upload", "foro/phpbb/files")})

    def test_dentro_de_las_subidas_se_mira_todo(self):
        for donde in ("vendor", "plugins/files", ".oculta", "a/b/c/d/e/f/g/h"):
            self.crear(f"{SUBIDAS}/{donde}/x.php")
        self.assertEqual(len(self.rutas()), 4)
        self.assertEqual(self.buscar()["cuantas_carpetas"], 1)

    def test_carpetas_de_la_configuracion(self):
        self.crear("home/ana/web/fotos/x.php")
        self.crear(f"{SUBIDAS}/2026/x.php")
        extra = ("/home/ana/web/fotos", f"/{SUBIDAS}/2026", "/srv/no-existe")
        leido = self.buscar(*extra)
        self.assertEqual(sorted(f["ruta"] for f in leido["ficheros"]),
                         ["/home/ana/web/fotos/x.php", f"/{SUBIDAS}/2026/x.php"])  # el de dentro, una sola vez
        self.assertEqual(leido["sin_ver"], [{"ruta": "/srv/no-existe", "motivo": "no-existe"}])
        self.assertFalse(leido["parcial"])


class Inocentes(Base):
    def test_index_sin_codigo(self):
        for texto in ("", "\n", "<?php", "<?php\n// Silence is golden.\n", "<?php\n# nada\n/* ni\naquí ?> */\n?>\n",
                      "<?PHP // x ?>\n", INDEX_WPFORMS, "<?php\nhttp_response_code(403);\nexit;", "<?php die();",
                      "<?php header('HTTP/1.0 403 Forbidden'); exit();", "<?php defined( 'ABSPATH' ) || exit; // x",
                      INDEX_PRESTASHOP, "<?php header('Location: ../'); exit;"):
            with self.subTest(texto=texto):
                self.crear(f"{SUBIDAS}/index.php", texto)
                self.assertEqual(self.rutas(), [])

    def test_index_con_algo(self):
        for texto in ("<?php system(1);", "<?php // x ?><?php system(1);", "<?php\n// x\nsystem(1);", "<?= `id` ?>",
                      "<?php /* sin cerrar", "<?php // x\rsystem(1);", "<?php #[A] fn() => 1;", "hola", "<?phpx",
                      "<?php header($_GET['a']);", "<?php header('X: ' . `id`);", "<?php exit(system('id'));",
                      "<?php header( \"${system('id')} 404 Not Found\" );", "<?php header('Location: //malo.example');",
                      "<?php exit; system(1);", "<?php defined('A') || system(1);", "<?php http_response_code(200)&&f();",
                      "<?php\x0b//<?php system(1);", "<?php\x0c/*<?php system(1); /* */", "<?php // <?php system(1);",
                      "<?php //\x00\n", "\x0b<?php", 'header("Expires: $x");', '<?php header("Expires: {$_GET[1]}");',
                      "<?php header('Location: /x');", "<?php\n//" + "a" * 5000):
            with self.subTest(texto=texto[:30]):
                self.crear(f"{SUBIDAS}/index.php", texto)
                self.assertEqual(len(self.rutas()), 1)

    def test_otro_nombre_vacio_cuenta(self):
        self.crear(f"{SUBIDAS}/a.php", "")
        self.assertEqual(len(self.rutas()), 1)

    def test_htaccess_que_solo_protege(self):
        for texto in ("deny from all", "Options -Indexes\ndeny from all\n", HTACCESS_DRUPAL, HTACCESS_WPFORMS, "", "# nada\r\n\r\n",
                      "php_flag engine 0", "Order deny,allow\nDeny from all\nSatisfy All\nRequire all denied",
                      '<FilesMatch "\\.(php|phtml)$">\n  Require all denied\n</FilesMatch>'):
            with self.subTest(texto=texto[:30]):
                self.crear(f"{SUBIDAS}/.htaccess", texto)
                self.assertEqual(self.rutas(), [])

    def test_htaccess_que_cambia_lo_que_se_ejecuta(self):
        for texto in ("AddType application/x-httpd-php .jpg", "deny from all\nAddHandler php-script .png",
                      "Options +ExecCGI", "Options -Indexes +ExecCGI", "Options All", "SetHandler application/x-httpd-php",
                      "SetHa\\\nndler x", "# x \\\nAddType a .b", "php_flag engine on", "# a\x00b", "Header set Content-Type text/html", "RemoveHandler .php +x",
                      "Header set X-Robots-Tag \"a\" \"expr=%{x}\"", "AddHandler x .php", "php_value auto_prepend_file x.jpg",
                      "RewriteRule .* - [H=application/x-httpd-php]", "<If true>", "#" + "a" * 70000,
                      "Deny from all\\\n"):
            with self.subTest(texto=texto[:30]):
                self.crear(f"{SUBIDAS}/.htaccess", texto)
                leido = self.buscar()["ficheros"]
                self.assertEqual([f["que"] for f in leido], ["htaccess"])
                self.assertRegex(leido[0]["huella"], r"^[0-9a-f]{16}$")

    def test_un_fichero_hecho_para_que_tarde(self):
        lleno = 60000
        for texto in (" " * lleno + "x", "options" + " " * lleno + "x", "options " + "-a " * (lleno // 3) + "+",
                      "<files " + "a" * lleno, "php_flag" + " " * lleno + "x", "deny" + " " * lleno):
            self.crear(f"{SUBIDAS}/.htaccess", texto)
            antes = time.process_time()
            self.buscar()
            with self.subTest(texto=texto[:12]):
                self.assertLess(time.process_time() - antes, 0.5)

    def test_la_huella_cambia_con_el_contenido(self):
        self.crear(f"{SUBIDAS}/.user.ini", "auto_prepend_file=a.jpg")
        antes = self.buscar()["ficheros"][0]
        self.crear(f"{SUBIDAS}/.user.ini", "auto_prepend_file=b.jpg")
        self.assertEqual(antes["que"], "ini")
        self.assertNotEqual(self.buscar()["ficheros"][0]["huella"], antes["huella"])


class NombresRaros(Base):
    def test_ninguno_se_escapa_ni_se_confunde(self):
        carpeta = os.fsencode(os.path.dirname(self.crear(f"{SUBIDAS}/normal.php")))
        raros = [b"\xff.php", b"a\nb.php", "a\u202eb.php".encode(), b"192.0.2.7.php", b"192.0.2.8.php", b"a  b.php",
                 b"a" * 251 + b".php"]
        for nombre in raros:
            with open(os.path.join(carpeta, nombre), "w", encoding="utf-8") as fichero:
                fichero.write("<?php 1;")
        rutas = self.rutas()
        self.assertEqual((len(rutas), len(set(rutas))), (8, 8))
        for ruta in rutas[:7]:
            self.assertRegex(ruta, rf"^/{SUBIDAS}/\(nombre raro, inodo \d+\)$")
        self.assertNotIn("192.0.2", json.dumps(self.buscar()))

    def test_un_nombre_que_imita_a_uno_raro(self):
        for carpeta in ("(nombre raro, inodo 5)", "(ruta rara, inodo 5)"):
            self.crear(f"{SUBIDAS}/{carpeta}/x.php")
            self.crear(f"{SUBIDAS}/{carpeta}.php")
        self.assertNotIn("inodo 5)", json.dumps(self.buscar()))
        self.assertEqual(self.buscar()["cuantos"], 4)

    def test_carpeta_con_una_ip(self):
        self.crear(f"{SUBIDAS}/192.0.2.7/x.php")
        self.crear("srv/192.0.2.9/uploads/x.php")
        leido = self.buscar()
        self.assertNotIn("192.0.2", json.dumps(leido))
        for fichero in leido["ficheros"]:
            self.assertRegex(fichero["ruta"], r"^\(ruta rara, inodo \d+\)$")
        self.assertEqual(leido["cuantas_carpetas"], 2)

    def test_enlaces_tuberias_y_carpetas_con_nombre_de_php(self):
        self.crear("etc/secreto/x.php")
        carpeta = os.path.join(self.carpeta, SUBIDAS)
        os.makedirs(carpeta + "/carpeta.php")
        os.symlink("foto.jpg", carpeta + "/enlace.php")
        os.symlink(self.carpeta + "/etc/secreto", carpeta + "/fuera")
        os.symlink("/dev/zero", carpeta + "/index.php")
        os.symlink("/dev/zero", carpeta + "/.htaccess")
        os.mkfifo(carpeta + "/.user.ini")
        os.mkfifo(carpeta + "/tuberia.php")
        leido = self.buscar()
        self.assertEqual(sorted((os.path.basename(f["ruta"]), f["que"]) for f in leido["ficheros"]), [
            (".htaccess", "htaccess"), ("enlace.php", "php"), ("fuera", "enlace"), ("index.php", "php")])
        self.assertEqual(leido["cuantos"], 3)  # el enlace a una carpeta no es un fichero que ejecute código

    def test_enlaces_dentro_de_las_subidas(self):
        """Por un enlace a una carpeta se llega a un programa que no está en las subidas."""
        carpeta = os.path.dirname(self.crear(f"{SUBIDAS}/foto.jpg", "x"))
        os.symlink("foto.jpg", carpeta + "/otra.jpg")
        os.symlink("no-existe", carpeta + "/roto")  # Atalaya tiene su propio /tmp: puede existir para la web
        os.symlink(self.carpeta, carpeta + "/fuera")
        primera = self.buscar()["ficheros"]
        self.assertEqual({(os.path.basename(f["ruta"]), f["que"]) for f in primera}, {("roto", "enlace"), ("fuera", "enlace")})
        os.unlink(carpeta + "/fuera")
        os.symlink("/etc", carpeta + "/fuera")
        self.assertNotEqual({f["huella"] for f in primera}, {f["huella"] for f in self.buscar()["ficheros"]})
        leido = self.buscar(ignorar=(f"/{SUBIDAS}/*",))
        self.assertEqual(leido["ficheros"], [])

    def test_mil_enlaces_no_tapan_un_php(self):
        carpeta = os.path.dirname(self.crear(f"{SUBIDAS}/x.php"))
        for n in range(30):
            os.symlink("/etc", f"{carpeta}/{n}")
        with mock.patch.object(subidas, "MAXIMO_ENLACES", 5):
            leido = self.buscar()
        self.assertEqual((leido["ficheros"][0]["que"], len(leido["ficheros"]), leido["cuantos"], leido["cuantos_enlaces"],
                          leido["parcial"]), ("php", 6, 1, 30, False))

    def test_subidas_que_son_un_enlace(self):
        self.crear("srv/datos/x.php")
        os.makedirs(os.path.join(self.carpeta, "var/www/blog"))
        os.symlink("/srv/datos", os.path.join(self.carpeta, "var/www/blog/uploads"))
        leido = self.buscar()
        self.assertEqual((leido["ficheros"], leido["sin_ver"], leido["parcial"]),
                         ([], [{"ruta": "/var/www/blog/uploads", "motivo": "enlace"}], False))


class Topes(Base):
    def test_ignorar(self):
        """Lo ignorado no gasta sitio: mil ficheros de una caché no tapan otro."""
        for n in range(5):
            self.crear(f"{SUBIDAS}/cache/a/{n}.php")
        self.crear(f"{SUBIDAS}/x.php")
        with mock.patch.object(subidas, "MAXIMO_FICHEROS", 2):
            leido = self.buscar(ignorar=(f"/{SUBIDAS}/cache/*", "/srv/otra/*"))
        self.assertEqual(([f["ruta"] for f in leido["ficheros"]], leido["cuantos"], leido["parcial"]),
                         ([f"/{SUBIDAS}/x.php"], 1, False))

    def test_muchos_ficheros_y_el_nuevo_sale(self):
        for n in range(60):
            self.crear(f"{SUBIDAS}/{n}.php", "")
        with mock.patch.object(subidas, "MAXIMO_FICHEROS", 20), \
                mock.patch.object(subidas, "_cambio", lambda datos: 2000 if datos.st_size else 1000):
            self.crear(f"{SUBIDAS}/nuevo.php")
            leido = self.buscar()
        self.assertEqual((len(leido["ficheros"]), leido["cuantos"], leido["parcial"]), (20, 61, True))
        self.assertEqual(leido["ficheros"][0]["ruta"], f"/{SUBIDAS}/nuevo.php")

    def test_cabe_aunque_los_nombres_pesen(self):
        for n in range(30):
            self.crear(f"{SUBIDAS}/{'😀' * 50}{n}.php")
        with mock.patch.object(subidas, "MAXIMO_BYTES", 4000):
            leido = self.buscar()
        self.assertLess(len(json.dumps(leido["ficheros"], ensure_ascii=False).encode()), 6000)
        self.assertEqual((leido["cuantos"], leido["parcial"]), (30, True))

    def test_una_carpeta_enorme_no_tapa_a_las_demas(self):
        for n in range(50):
            os.makedirs(os.path.join(self.carpeta, "var/www/a/uploads", str(n)))
        self.crear("var/www/z/uploads/2026/x.php")
        with mock.patch.object(subidas, "MAXIMO_CARPETAS", 20):
            leido = self.buscar()
        self.assertEqual([f["ruta"] for f in leido["ficheros"]], ["/var/www/z/uploads/2026/x.php"])
        self.assertTrue(leido["parcial"])

    def test_mucho_codigo_no_deja_sin_mirar_las_subidas(self):
        for n in range(50):
            os.makedirs(os.path.join(self.carpeta, "var/www/a", str(n)))
        self.crear("var/www/a/uploads/2026/x.php")
        self.crear("var/www/b/uploads/x.php")
        self.crear("srv/c/uploads/x.php")
        with mock.patch.object(subidas, "MAXIMO_BUSCAR", 30):
            leido = self.buscar()
        self.assertEqual((len(leido["ficheros"]), leido["parcial"]), (3, True))
        self.assertEqual(leido["sin_ver"], [{"ruta": "/var/www/a", "motivo": "tope"}])

    def test_lo_que_se_guarda_en_memoria_tiene_tope(self):
        for n in range(50):
            os.makedirs(os.path.join(self.carpeta, "var/www/a/uploads", str(n)))
        self.crear("var/www/a/uploads/x.php")
        self.crear("var/www/z/uploads/1/x.php")
        with mock.patch.object(subidas, "MAXIMO_PENDIENTES", 20):
            leido = self.buscar()
        self.assertEqual(len(leido["ficheros"]), 2)
        self.assertEqual(leido["sin_ver"], [{"ruta": "/var/www/a/uploads", "motivo": "tope"}])

    def test_un_motivo_no_tapa_a_otro(self):
        for n in range(30):
            os.makedirs(os.path.join(self.carpeta, "var/www", f"a{n}"))
            os.symlink("/etc", os.path.join(self.carpeta, "var/www", f"a{n}", "files"))
        self.crear(f"{SUBIDAS}/{'a/' * 60}x.php")
        leido = self.buscar()
        self.assertIn({"ruta": f"/{SUBIDAS}", "motivo": "tope"}, leido["sin_ver"])
        self.assertEqual(len(leido["sin_ver"]), 21)

    def test_carpetas_que_pesan(self):
        for n in range(30):
            os.makedirs(os.path.join(self.carpeta, "srv", f"{'😀' * 40}{n}", "uploads"))
        with mock.patch.object(subidas, "MAXIMO_BYTES_CARPETAS", 2000):
            leido = self.buscar()
        self.assertLess(len(leido["carpetas"]), 15)
        self.assertEqual(leido["cuantas_carpetas"], 30)

    def test_tiempo(self):
        self.crear(f"{SUBIDAS}/a/x.php")
        horas = iter(range(0, 100000, 30))
        self.assertTrue(self.buscar(reloj=lambda: next(horas))["parcial"])

    def test_demasiado_hondo(self):
        self.crear(f"{SUBIDAS}/{'a/' * 60}x.php")
        self.assertTrue(self.buscar()["parcial"])

    @unittest.skipUnless(os.geteuid() == 0, "hay que ser root para dejar de serlo")
    def test_como_nobody_lo_que_no_puede_ver(self):
        self.crear(f"{SUBIDAS}/privada/x.php")
        self.crear(f"{SUBIDAS}/se-lista/y.php")  # se ven los nombres, pero nada más: la web sí puede ejecutarlo
        os.chmod(os.path.join(self.carpeta, SUBIDAS, "se-lista"), 0o744)
        self.crear(f"{SUBIDAS}/a  b/x.php")
        os.chmod(os.path.join(self.carpeta, SUBIDAS, "a  b"), 0o700)
        rara = os.stat(os.path.join(self.carpeta, SUBIDAS, "a  b")).st_ino
        self.crear(f"{SUBIDAS}/a.php")
        self.crear(f"{SUBIDAS}/.htaccess", "deny from all", 0o600)
        os.chmod(os.path.join(self.carpeta, SUBIDAS, "privada"), 0o700)
        lee, escribe = os.pipe()
        hijo = os.fork()
        if hijo == 0:
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)
            os.write(escribe, json.dumps(self.buscar()).encode())
            os._exit(0)
        os.waitpid(hijo, 0)
        leido = json.loads(os.read(lee, 65536))
        os.close(lee)
        os.close(escribe)
        self.assertEqual(sorted(f["ruta"] for f in leido["ficheros"]), [f"/{SUBIDAS}/.htaccess", f"/{SUBIDAS}/a.php", f"/{SUBIDAS}/se-lista/y.php"])
        self.assertGreater(min(f["cambio"] for f in leido["ficheros"]), 0)
        self.assertEqual(leido["sin_ver"], [
            {"ruta": f"/{SUBIDAS}/(nombre raro, inodo {rara})", "motivo": "permiso"},
            {"ruta": f"/{SUBIDAS}/privada", "motivo": "permiso"}])
        self.assertFalse(leido["parcial"])


BIEN = {"carpetas": ["/srv/a/uploads"], "cuantas_carpetas": 1, "cuantos": 1, "cuantos_enlaces": 0, "parcial": False, "sin_ver": [],
        "ficheros": [{"ruta": "/srv/a/uploads/x.php", "que": "php", "huella": "", "cambio": 1700000000}]}


class Hacer(unittest.TestCase):
    def hacer(self, crudo):
        return subidas.hacer((), (), lambda *_: crudo if crudo is None else json.dumps(crudo).encode())

    def test_bien(self):
        self.assertEqual(self.hacer(BIEN), (BIEN, []))

    def test_le_llegan_las_carpetas(self):
        vistas = []
        subidas.hacer(("/srv/a b",), ("/srv/c/*",), lambda *argumentos: vistas.append(argumentos))
        self.assertEqual(vistas, [(("/srv/a b",), ("/srv/c/*",))])

    def test_lo_que_no_vale_no_pasa(self):
        fichero = BIEN["ficheros"][0]
        for malo in (None, [], {}, {**BIEN, "otra": 1}, {**BIEN, "cuantos": 0}, {**BIEN, "cuantos": True},
                     {**BIEN, "cuantos_enlaces": -1}, {**BIEN, "ficheros": [{**fichero, "que": "enlace"}]},
                     {**BIEN, "parcial": 1}, {**BIEN, "ficheros": [fichero] * 1001, "cuantos": 1001},
                     {**BIEN, "carpetas": ["/a"] * 501, "cuantas_carpetas": 501}, {**BIEN, "carpetas": ["relativa"]},
                     {**BIEN, "sin_ver": [{"ruta": "/a", "motivo": "otro"}]},
                     *({**BIEN, "ficheros": [{**fichero, **cambio}]} for cambio in (
                         {"ruta": "/srv/192.0.2.7/x.php"}, {"ruta": "/srv/a\nb.php"}, {"ruta": "/" + "a" * 200},
                         {"ruta": 1}, {"que": "exe"}, {"que": []}, {"huella": "zz"}, {"cambio": -1}, {"cambio": "1"},
                         {"otra": 1}))):
            with self.subTest(malo=str(malo)[:60]):
                datos, problemas = self.hacer(malo)
                self.assertIsNone(datos)
                self.assertEqual(problemas, [subidas.FALLO])

    def test_el_proceso_de_verdad(self):
        with mock.patch.object(subidas, "ORDEN", [sys.executable, "-c", "import sys; print(sys.argv[1:])"]):
            self.assertEqual(subidas.lanzar_hijo(("/srv/a b", "/srv/c"), ("/srv/d/*",)),
                             b"['/srv/a b', '/srv/c', '--ignorar', '/srv/d/*']\n")
        with mock.patch.object(subidas, "ORDEN", [sys.executable, "-c", "print('a' * 2000000)"]):
            self.assertIsNone(subidas.lanzar_hijo((), ()))
        with mock.patch.object(subidas, "ORDEN", [sys.executable, "-c", "import time; time.sleep(9)"]), \
                mock.patch.object(subidas, "TIEMPO_HIJO", 0.2):
            self.assertIsNone(subidas.lanzar_hijo((), ()))


class DestinoDeUnVolumen(unittest.TestCase):
    def test_de_subidas(self):
        for destino in ("/var/www/html/wp-content/uploads", "/var/www/html/wp-content/uploads/2027", "/app/Uploads",
                        "/media", "/srv/tienda/files", "/app/plugins/x/uploads"):
            with self.subTest(destino=destino):
                self.assertTrue(subidas.es_de_subidas(destino))

    def test_no_de_subidas(self):
        for destino in ("/var/www/html", "/app/core/files", "/var/lib/mysql", "/app/src/media", "/", "/app/uploads2"):
            with self.subTest(destino=destino):
                self.assertFalse(subidas.es_de_subidas(destino))

