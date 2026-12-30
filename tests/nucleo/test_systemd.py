import unittest

from atalaya.nucleo import systemd

# Tal como lo enseña systemctl. El orden de las propiedades cambia de una versión a otra (257 y 259).
DEBIAN_13 = b"""Result=success
ExecMainExitTimestampMonotonic=611716153
Id=atalaya-recoger.service
ActiveState=inactive

Id=atalaya-recoger.timer
ActiveState=active
"""
UBUNTU_26 = b"""ActiveState=inactive
Id=atalaya-recoger.service
Result=success
ExecMainExitTimestampMonotonic=611716153

ActiveState=active
Id=atalaya-recoger.timer
"""
UNIDADES = ("atalaya-recoger.service", "atalaya-recoger.timer")
NOMBRES = ("ActiveState", "Result", "ExecMainExitTimestampMonotonic")


class Propiedades(unittest.TestCase):
    def test_en_cualquier_orden(self):
        for salida in (DEBIAN_13, UBUNTU_26):
            with self.subTest(salida=salida):
                self.assertEqual(systemd.propiedades(UNIDADES, NOMBRES, lambda a: salida), {
                    "atalaya-recoger.service": {"ActiveState": "inactive", "Result": "success",
                                                "ExecMainExitTimestampMonotonic": "611716153"},
                    "atalaya-recoger.timer": {"ActiveState": "active"},
                })

    def test_lo_que_pregunta(self):
        pedidos = []
        systemd.propiedades(UNIDADES, NOMBRES, pedidos.append)
        self.assertEqual(pedidos, [["/usr/bin/systemctl", "show",
                                    "--property=Id,ActiveState,Result,ExecMainExitTimestampMonotonic", "--", *UNIDADES]])

    def test_no_se_cree_lo_que_no_ha_pedido(self):
        raro = b"Id=otra.service\nActiveState=active\n\nId=atalaya-recoger.timer\nActiveState=$(rm -rf /)\nOtra=1\n\nx\n"
        self.assertEqual(systemd.propiedades(UNIDADES, NOMBRES, lambda a: raro), {"atalaya-recoger.timer": {}})

    def test_sin_respuesta(self):
        self.assertIsNone(systemd.propiedades(UNIDADES, NOMBRES, lambda a: None))


class Trabajos(unittest.TestCase):
    def test_columnas_con_relleno(self):
        salida = (b"1967 systemd-reboot.service                               start waiting\n"
                  b" 1966 reboot.target                                       start waiting\n"
                  b"217368 atalaya-recoger.timer restart waiting\n"
                  b"217471 atalaya-guardia.service stop  running\n")
        self.assertEqual(systemd.trabajos(lambda a: salida), {
            "systemd-reboot.service": "start", "reboot.target": "start", "atalaya-recoger.timer": "restart",
            "atalaya-guardia.service": "stop"})

    def test_lineas_que_no_son_un_trabajo(self):
        salida = b"No jobs running.\n\n12 a.service\n13 b;rm.service stop running\nx c.service stop running\n\xff\xfe\n"
        self.assertEqual(systemd.trabajos(lambda a: salida), {})

    def test_sin_respuesta(self):
        self.assertIsNone(systemd.trabajos(lambda a: None))


class Ejecutar(unittest.TestCase):
    def test_un_programa_que_no_esta_o_falla(self):
        self.assertIsNone(systemd.ejecutar(["/no/existe"]))
        self.assertIsNone(systemd.ejecutar(["/bin/false"]))
        self.assertEqual(systemd.ejecutar(["/bin/echo", "hola"]), b"hola\n")
