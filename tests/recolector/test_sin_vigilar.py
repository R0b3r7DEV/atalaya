import json
import os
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
            {"que": "npm", "ruta": "/usr/local/lib/node_modules", "version": "",
             "detalle": "1 paquete: @grupo/cosa 1.2.3"},
            {"que": "pip", "ruta": "/usr/local/lib/python3.13/dist-packages", "version": "",
             "detalle": "1 paquete: requests 2.31.0"},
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
            {"que": "npm", "ruta": "/usr/local/lib/node_modules", "version": "", "detalle": "1 paquete: roto"},
            {"que": "wordpress", "ruta": "/var/www/blog", "version": "", "detalle": ""},
        ])

    def test_como_programa_escribe_json(self):
        self.carpeta_("opt/miapp")
        salida = sin_vigilar.salida(self.carpeta)
        self.assertEqual(json.loads(salida)["cosas"][0]["ruta"], "/opt/miapp")


if __name__ == "__main__":
    import unittest
    unittest.main()
