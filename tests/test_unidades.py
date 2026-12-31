"""Lo que «systemd-analyze verify» no ve: una ruta que falta en el servidor impide arrancar la unidad (226/NAMESPACE)."""

import glob
import os
import re
import unittest

CARPETA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "systemd")
# Existen siempre: las crea el sistema base o el propio paquete.
SEGURAS = {"/etc/shadow", "/etc/gshadow", "/var/log", "/var/lib/atalaya", "/var/lib/atalaya/salida",
           "/var/lib/atalaya/envio", "/var/lib/atalaya/paises", "/var/lib/atalaya/recogida", "/var/lib/atalaya/entrada",
           "/var/lib/dpkg"}
OPCION = re.compile(r"^(?:Inaccessible|Bind|BindReadOnly|ReadOnly|ReadWrite)Paths=(.*)$", re.M)


class Rutas(unittest.TestCase):
    def test_una_ruta_que_puede_faltar_es_opcional(self):
        """Debian no instala sudo si se pone contraseña de root, y puede no haber servidor de SSH."""
        unidades = glob.glob(os.path.join(CARPETA, "*.service"))
        self.assertTrue(unidades)
        for unidad in unidades:
            with open(unidad, encoding="utf-8") as fichero:
                rutas = [r for linea in OPCION.findall(fichero.read()) for r in linea.split()]
            obligatorias = {r.partition(":")[0] for r in rutas if not r.startswith("-")}
            with self.subTest(unidad=os.path.basename(unidad)):
                self.assertEqual(obligatorias - SEGURAS, set())

    def test_la_guardia_se_para_antes_que_la_red(self):
        """Un After= a un target que nadie ha pedido no ordena nada al apagar: network.target sí está siempre."""
        with open(os.path.join(CARPETA, "atalaya-guardia.service"), encoding="utf-8") as fichero:
            texto = fichero.read()
        despues = {u for linea in re.findall(r"^After=(.*)$", texto, re.M) for u in linea.split()}
        self.assertLessEqual({"network.target", "nss-lookup.target", "dbus.service"}, despues)
        self.assertNotRegex(texto, r"(?m)^(Wants|Requires)=.*network-online")  # retrasaría el arranque


if __name__ == "__main__":
    unittest.main()
