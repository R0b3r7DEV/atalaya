import json
import os
import sys
import unittest
from unittest import mock

from atalaya.recolector import sin_vigilar
from tests.ayuda import ConCarpeta

VERSION_WP = "<?php\n/**\n * WordPress\n */\n$wp_version = '6.4.2';\n$wp_db_version = 56657;\n"


class Buscar(ConCarpeta):
    def carpeta_(self, relativa: str) -> str:
        ruta = os.path.join(self.carpeta, relativa)
        os.makedirs(ruta, mode=0o755, exist_ok=True)
        return ruta

    def buscar(self):
        return sin_vigilar.buscar(self.carpeta)

    def test_sin_nada(self):
        self.assertEqual(self.buscar(), ([], []))

    def test_programas_que_no_son_de_dpkg(self):
        self.carpeta_("opt/miapp")
        self.carpeta_("opt/google/chrome")
        self.escribir("var/lib/dpkg/info/google-chrome-stable.list", "/.\n/opt\n/opt/google\n/opt/google/chrome\n")
        self.escribir("usr/local/bin/herramienta", "#!/bin/sh\n", 0o755)
        self.escribir("usr/local/bin/otra", "#!/bin/sh\n", 0o755)
        cosas, problemas = self.buscar()
        self.assertEqual(problemas, [])
        self.assertEqual(cosas, [
            {"que": "programa", "ruta": "/opt/miapp", "version": "", "detalle": ""},
            {"que": "programa", "ruta": "/usr/local/bin", "version": "", "detalle": "herramienta, otra"},
        ])

    def test_pip_y_npm_del_sistema(self):
        self.carpeta_("usr/local/lib/python3.13/dist-packages/requests-2.31.0.dist-info")
        self.carpeta_("usr/local/lib/python3.13/dist-packages/requests")
        self.escribir("usr/local/lib/node_modules/@grupo/cosa/package.json",
                      json.dumps({"name": "@grupo/cosa", "version": "1.2.3"}))
        cosas, _ = self.buscar()
        self.assertEqual(cosas, [
            {"que": "pip", "ruta": "/usr/local/lib/python3.13/dist-packages", "version": "",
             "detalle": "1 paquete: requests 2.31.0"},
            {"que": "npm", "ruta": "/usr/local/lib/node_modules", "version": "",
             "detalle": "1 paquete: @grupo/cosa 1.2.3"},
        ])

    def test_wordpress_con_plugins_y_temas(self):
        self.escribir("var/www/blog/wp-includes/version.php", VERSION_WP)
        self.escribir("var/www/blog/wp-content/plugins/akismet/akismet.php",
                      "<?php\n/*\nPlugin Name: Akismet\nVersion: 5.3\n*/\n")
        self.escribir("var/www/blog/wp-content/plugins/hello.php", "<?php\n/* Version: 1.7.2 */\n")
        self.escribir("var/www/blog/wp-content/themes/t/style.css", "/*\nTheme Name: T\nVersion: 1.0\n*/\n")
        cosas, _ = self.buscar()
        self.assertEqual(cosas, [{"que": "wordpress", "ruta": "/var/www/blog", "version": "6.4.2",
                                  "detalle": "plugins: akismet 5.3; temas: t 1.0"}])

    def test_proyectos(self):
        self.escribir("srv/api/vendor/composer/installed.json",
                      json.dumps({"packages": [{"name": "a/b", "version": "1"}, {"name": "c/d", "version": "2"}]}))
        paquetes = {"": {}, "node_modules/a": {}, "node_modules/b": {}, "node_modules/c": {}}
        self.escribir("srv/web/package-lock.json", json.dumps({"lockfileVersion": 3, "packages": paquetes}))
        self.escribir("srv/bot/venv/pyvenv.cfg", "home = /usr/bin\nversion = 3.11.2\n")
        self.carpeta_("srv/bot/venv/lib/python3.11/site-packages/flask-3.0.0.dist-info")
        cosas, _ = self.buscar()
        self.assertEqual(cosas, [
            {"que": "composer", "ruta": "/srv/api", "version": "", "detalle": "2 paquetes"},
            {"que": "npm_proyecto", "ruta": "/srv/web", "version": "", "detalle": "3 paquetes"},
            {"que": "python", "ruta": "/srv/bot/venv", "version": "3.11.2", "detalle": "1 paquete"},
        ])

    def test_nunca_abre_contrasenas_ni_sigue_enlaces(self):
        self.escribir("var/www/blog/wp-includes/version.php", VERSION_WP)
        self.escribir("var/www/blog/wp-config.php", "<?php define('DB_PASSWORD', 'x');\n")
        self.escribir("var/www/blog/.env", "SECRETO=x\n")
        self.escribir("fuera/wp-includes/version.php", VERSION_WP)
        os.symlink(os.path.join(self.carpeta, "fuera"), os.path.join(self.carpeta, "var/www/otro"))
        os.symlink("bucle", os.path.join(self.carpeta, "var/www/bucle"))
        abiertos = []
        original = os.open

        def apuntar(ruta, *argumentos, **opciones):
            abiertos.append(os.path.basename(str(ruta)))
            return original(ruta, *argumentos, **opciones)

        with mock.patch.object(sin_vigilar.os, "open", side_effect=apuntar):
            cosas, problemas = self.buscar()
        self.assertEqual([c["ruta"] for c in cosas], ["/var/www/blog"])
        self.assertEqual(problemas, [])
        for nombre in ("wp-config.php", ".env", "otro", "bucle"):
            self.assertNotIn(nombre, abiertos)

    def test_limites(self):
        self.escribir("var/www/grande/wp-includes/version.php", VERSION_WP + "x" * (1024 * 1024))
        self.escribir("var/www/1/2/3/4/wp-includes/version.php", VERSION_WP)
        self.escribir("var/www/1/2/3/4/5/wp-includes/version.php", VERSION_WP)
        self.escribir("var/www/a/node_modules/x/package-lock.json", "{}")
        self.escribir("var/www/a/vendor/x/package-lock.json", "{}")
        cosas, problemas = self.buscar()
        self.assertEqual([(c["ruta"], c["version"]) for c in cosas],
                         [("/var/www/1/2/3/4", "6.4.2"), ("/var/www/grande", "6.4.2")])
        self.assertEqual(problemas, [])
        for numero in range(10):
            self.carpeta_(f"srv/c{numero}")
        with mock.patch.object(sin_vigilar, "MAXIMO_CARPETAS", 5):
            _, problemas = self.buscar()
        self.assertEqual(problemas, ["software sin vigilar: búsqueda cortada a las 5 carpetas"])

    def test_lo_que_no_se_entiende_se_salta(self):
        self.escribir("usr/local/lib/node_modules/roto/package.json", "no es json")
        self.escribir("srv/web/package-lock.json", "[1, 2")
        self.escribir("var/www/blog/wp-includes/version.php", "<?php\n// sin versión\n")
        os.makedirs(os.path.join(self.carpeta.encode(), b"opt", b"\xff\xfe"))
        cosas, problemas = self.buscar()
        self.assertEqual(problemas, [])
        self.assertEqual(cosas, [
            {"que": "wordpress", "ruta": "/var/www/blog", "version": "", "detalle": ""},
            {"que": "npm", "ruta": "/usr/local/lib/node_modules", "version": "", "detalle": "1 paquete: roto"},
        ])

    def test_un_wordpress_con_muchos_plugins_y_temas_sigue_saliendo(self):
        self.escribir("var/www/blog/wp-includes/version.php", VERSION_WP)
        plugin, tema = "p" * 88, "t" * 87  # con la versión, 95 cada uno: el máximo de cada lista
        self.escribir(f"var/www/blog/wp-content/plugins/{plugin}/{plugin}.php", "<?php\n/* Version: 5.3.10 */\n")
        self.escribir(f"var/www/blog/wp-content/themes/{tema}/style.css", "/* Version: 13.4.2 */\n")
        datos, _ = sin_vigilar.hacer(lambda: sin_vigilar.salida(self.carpeta).encode(), self.carpeta)
        (wordpress,) = datos["cosas"]
        self.assertLessEqual(len(wordpress["detalle"]), 200)
        self.assertTrue(wordpress["detalle"].startswith("plugins: "), wordpress["detalle"])
        self.assertIn("; temas: ", wordpress["detalle"])

    def test_un_plugin_raro_no_tira_el_wordpress(self):
        self.escribir("var/www/blog/wp-includes/version.php", VERSION_WP)
        self.escribir("var/www/blog/wp-content/plugins/mi  plugin/mi  plugin.php",
                      "<?php\n/* Version: 1\x1b[31m */\n")
        self.carpeta_("var/www/blog/wp-content/plugins/a\x01")
        self.escribir("var/www/blog/wp-content/plugins/litespeed-cache/litespeed-cache.php",
                      "<?php\n/* Version: 6.5.0.1 */\n")
        self.escribir("var/www/blog/wp-content/plugins/akismet/akismet.php", "<?php\n/* Version: 5.3 */\n")
        datos, problemas = sin_vigilar.hacer(lambda: sin_vigilar.salida(self.carpeta).encode(), self.carpeta)
        self.assertEqual(problemas, [])
        (wordpress,) = datos["cosas"]
        self.assertEqual(wordpress["detalle"], "plugins: a, akismet 5.3, litespeed-cache, mi plugin 1 [31m")

    def test_lo_mas_importante_primero_y_el_hijo_manda_cien(self):
        self.escribir("var/www/blog/wp-includes/version.php", VERSION_WP)
        for numero in range(120):
            self.carpeta_(f"opt/a{numero:03}")
        salida = json.loads(sin_vigilar.salida(self.carpeta))
        self.assertEqual((len(salida["cosas"]), salida["cuantas"]), (100, 121))
        self.assertEqual(salida["cosas"][0]["que"], "wordpress")
        datos, _ = sin_vigilar.hacer(lambda: json.dumps(salida).encode(), self.carpeta)
        self.assertEqual((datos["cosas"][0]["que"], len(datos["cosas"]), datos["cuantas"]), ("wordpress", 100, 121))

    def test_como_programa_escribe_json(self):
        self.carpeta_("opt/miapp")
        salida = sin_vigilar.salida(self.carpeta)
        self.assertEqual(json.loads(salida)["cosas"][0]["ruta"], "/opt/miapp")


def cosa(**cambios):
    base = {"que": "pip", "ruta": "/usr/local/lib/python3.13/dist-packages", "version": "", "detalle": "1 paquete: x 1"}
    return {**base, **cambios}


class Validar(unittest.TestCase):
    def test_valida_la_forma(self):
        buenas = [cosa(), cosa(que="docker", ruta="web", detalle="imagen nginx:1.25")]
        malas = [
            "no", cosa(que="raro"), {**cosa(), "x": 1}, {k: v for k, v in cosa().items() if k != "version"},
            cosa(ruta="relativa"), cosa(ruta="/a\nb"), cosa(detalle="a\x1bb"), cosa(version="v" * 41),
            cosa(detalle="d" * 201), cosa(ruta=7), cosa(que="docker", ruta="/web"),
        ]
        self.assertEqual(sin_vigilar.validar(buenas + malas), (buenas, len(malas)))
        self.assertEqual(sin_vigilar.validar("no es una lista"), ([], 1))
        validas, descartadas = sin_vigilar.validar([cosa(ruta=f"/opt/a{n}") for n in range(150)])
        self.assertEqual((len(validas), descartadas), (100, 0))

    def test_una_ruta_con_ip(self):
        (limpia,), _ = sin_vigilar.validar([cosa(ruta="/var/www/10.0.0.1", detalle="en 192.0.2.7", version="1.2.3.4")])
        self.assertEqual(limpia, {"que": "pip", "ruta": "(ruta con una IP)", "version": "(con forma de IP)",
                                  "detalle": "(con una IP)"})


class Docker(ConCarpeta):
    def contenedor(self, ident: str, datos: dict) -> None:
        self.escribir(f"var/lib/docker/containers/{ident}/config.v2.json", json.dumps(datos))

    def test_docker(self):
        self.contenedor("a1", {"Name": "/web", "Config": {"Image": "nginx:1.25"}, "State": {"Running": True}})
        self.contenedor("b2", {"Name": "/viejo", "Config": {"Image": "redis:6"}, "State": {"Running": False}})
        self.contenedor("c3", {"Name": "/raro", "Config": {"Image": "imagen con espacios"}})
        self.escribir("var/lib/docker/containers/d4/config.v2.json", "no es json")
        self.assertEqual(sin_vigilar.docker(self.carpeta), [
            {"que": "docker", "ruta": "raro", "version": "", "detalle": ""},
            {"que": "docker", "ruta": "web", "version": "", "detalle": "imagen nginx:1.25"},
        ])

    def test_sin_docker(self):
        self.assertEqual(sin_vigilar.docker(self.carpeta), [])
        self.assertEqual(sin_vigilar.hacer(lambda: b'{"cosas": [], "cuantas": 0, "problemas": []}', self.carpeta),
                         ({"cosas": [], "cuantas": 0}, []))

    def test_el_hijo_falla_o_miente(self):
        self.contenedor("a1", {"Name": "/web", "Config": {"Image": "nginx:1.25"}, "State": {"Running": True}})
        self.assertEqual(sin_vigilar.hacer(lambda: None, self.carpeta), (
            None, ["software sin vigilar: la búsqueda como nobody no ha funcionado"]))
        self.assertEqual(sin_vigilar.hacer(lambda: b"no es json", self.carpeta)[1],
                         ["software sin vigilar: la búsqueda como nobody no ha funcionado"])
        mil = json.dumps({"cosas": [cosa(ruta=f"/opt/a{n:04}") for n in range(1000)] + [cosa(que="x")],
                          "cuantas": 1001, "problemas": ["uno", 7, "z" * 500]}).encode()
        datos, problemas = sin_vigilar.hacer(lambda: mil, self.carpeta)
        self.assertEqual((len(datos["cosas"]), datos["cuantas"]), (100, 1001))  # y el contenedor web
        self.assertEqual(datos["cosas"][0]["que"], "docker")
        self.assertEqual(problemas, [
            "uno", "z" * 299 + "…", "software sin vigilar: 1 cosa descartada (forma no válida)"])

    def test_hacer_junta_las_dos_partes(self):
        self.escribir("var/lib/docker/containers/a1/config.v2.json",
                      json.dumps({"Name": "/web", "Config": {"Image": "nginx:1.25"}, "State": {"Running": True}}))
        datos, problemas = sin_vigilar.hacer(
            lambda: json.dumps({"cosas": [cosa()], "cuantas": 1, "problemas": []}).encode(), self.carpeta)
        self.assertEqual(([c["que"] for c in datos["cosas"]], datos["cuantas"], problemas), (["docker", "pip"], 2, []))


class Hijo(unittest.TestCase):
    def test_baja_a_nobody(self):
        salida = sin_vigilar.lanzar_hijo([sys.executable, "-I", "-c", "import os; print(os.getuid(), os.getgroups())"])
        if os.geteuid() == 0:
            import pwd
            self.assertEqual(salida, f"{pwd.getpwnam('nobody').pw_uid} []\n".encode())
        else:
            self.assertEqual(salida, f"{os.getuid()} {os.getgroups()}\n".encode())

    def test_falla_o_habla_de_mas(self):
        self.assertIsNone(sin_vigilar.lanzar_hijo([sys.executable, "-I", "-c", "raise SystemExit(1)"]))
        self.assertIsNone(sin_vigilar.lanzar_hijo([sys.executable, "-I", "-c", "print('x' * 300000)"]))
        self.assertIsNone(sin_vigilar.lanzar_hijo(["/no/existe"]))


if __name__ == "__main__":
    unittest.main()
