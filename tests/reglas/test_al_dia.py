import unittest

from atalaya.nucleo.contratos import Evento, Gravedad
from atalaya.reglas import al_dia
from tests.ayuda import AHORA, contexto

OPCIONES = {
    "dias_seguridad": 2, "dias_lista": 7, "dias_reinicio": 7, "automaticas": True, "dias_soporte": 90,
    "dias_servicios": 1,
}
BIEN = {
    "seguridad": 0, "otras": 4, "lista_dias": 0, "automaticas": "activas", "sistema": "Debian GNU/Linux 13 (trixie)",
    "soporte": "2030-06-30", "soporte_dias": 1280,
}


def avisos(opciones=OPCIONES, **datos):
    evento = Evento("sistema.actualizaciones", AHORA, "medidas", {**BIEN, **datos})
    return list(al_dia.evaluar([evento], opciones, contexto()))


class AlDia(unittest.TestCase):
    def test_un_servidor_al_dia_no_avisa(self):
        self.assertEqual(avisos(), [])
        self.assertEqual(list(al_dia.evaluar([], OPCIONES, contexto())), [])

    def test_parches_de_seguridad_con_dias_de_margen(self):
        self.assertEqual(avisos(seguridad=3, seguridad_dias=1, seguridad_desde="2026-12-27"), [])
        (aviso,) = avisos(seguridad=3, seguridad_dias=5, seguridad_desde="2026-12-23")
        self.assertEqual(aviso.titulo, "Hay 3 actualizaciones de seguridad sin instalar desde hace 5 días")
        self.assertIs(aviso.gravedad, Gravedad.URGENTE)
        self.assertIn("sudo apt update && sudo apt upgrade", aviso.cuerpo)
        self.assertIn("no las están poniendo", aviso.cuerpo)  # automáticas activas que no funcionan
        self.assertEqual(aviso.clave, "sistema.actualizaciones:seguridad:2026-12-23")  # otra vez que falten, otra
        self.assertEqual((aviso.grupo, aviso.repetir), ("sistema.actualizaciones:seguridad", 7 * 86400))
        (aviso,) = avisos(seguridad=1, seguridad_dias=1, seguridad_desde="2026-12-27", automaticas="activas",
                          opciones={**OPCIONES, "dias_seguridad": 1})
        self.assertTrue(aviso.titulo.startswith("Hay 1 actualización de seguridad sin instalar desde hace 1 día"))

    def test_lista_vieja_o_sin_fuente_de_seguridad(self):
        self.assertEqual(avisos(lista_dias=6), [])
        (aviso,) = avisos(lista_dias=9)
        self.assertEqual(aviso.titulo, "El servidor no descarga la lista de parches de seguridad desde hace 9 días")
        (aviso,) = avisos(lista_dias=-1)
        self.assertEqual(aviso.titulo, "El servidor no tiene ninguna fuente de parches de seguridad")

    def test_automaticas_apagadas_y_su_opcion(self):
        (aviso,) = avisos(automaticas="sin-instalar")
        self.assertEqual(aviso.titulo, "Las actualizaciones automáticas de seguridad están apagadas")
        self.assertIn("dpkg-reconfigure -plow unattended-upgrades", aviso.cuerpo)
        self.assertEqual(avisos({**OPCIONES, "automaticas": False}, automaticas="apagadas"), [])
        (aviso,) = avisos(automaticas="sin-instalar", seguridad=2, seguridad_dias=3, seguridad_desde="2026-12-25")[:1]
        self.assertIn("se pongan solos", aviso.cuerpo)  # con los parches pendientes, cómo activarlas

    def test_reinicio(self):
        self.assertEqual(avisos(reinicio_dias=6, nucleo="6.12.130+deb13-arm64"), [])
        (aviso,) = avisos(reinicio_dias=8, nucleo="6.12.130+deb13-arm64")
        self.assertEqual(aviso.titulo, "Hace falta reiniciar: el núcleo 6.12.130+deb13-arm64 lleva 8 días instalado "
                                       "sin usarse")
        (aviso,) = avisos(reinicio_dias=8)
        self.assertEqual(aviso.titulo, "Hace falta reiniciar el servidor desde hace 8 días")

    def test_fin_del_soporte(self):
        (aviso,) = avisos(sistema="Debian GNU/Linux 12 (bookworm)", soporte="2028-06-30", soporte_dias=80)
        self.assertEqual(aviso.titulo, "Debian GNU/Linux 12 (bookworm) se queda sin soporte el 2028-06-30 "
                                       "(dentro de 80 días)")
        (aviso,) = avisos(sistema="Ubuntu 20.04.6 LTS", soporte="2025-05-31", soporte_dias=-576)
        self.assertEqual(aviso.titulo, "Ubuntu 20.04.6 LTS no tiene soporte desde el 2025-05-31")

    def test_cada_problema_con_su_cupo_y_solo_el_ultimo_evento(self):
        lista = avisos(seguridad=9, seguridad_dias=30, seguridad_desde="2026-11-28", lista_dias=30,
                       automaticas="apagadas", reinicio_dias=30, soporte_dias=-1)
        self.assertEqual(len({aviso.grupo for aviso in lista}), 5)
        viejo = Evento("sistema.actualizaciones", AHORA, "medidas", {**BIEN, "lista_dias": 30})
        nuevo = Evento("sistema.actualizaciones", AHORA, "medidas", BIEN)
        self.assertEqual(list(al_dia.evaluar([viejo, nuevo], OPCIONES, contexto())), [])


def servicios(opciones=OPCIONES, **datos):
    evento = Evento("sistema.servicios_viejos", AHORA, "medidas", datos)
    return list(al_dia.evaluar([evento], opciones, contexto()))


class Servicios(unittest.TestCase):
    def test_ninguno_o_con_un_dia_de_margen(self):
        self.assertEqual(servicios(cuantos=0), [])
        self.assertEqual(servicios(cuantos=1, servicios="nginx.service", ficheros="libc.so.6", dias=0,
                                   desde="2026-12-28"), [])

    def test_uno_y_la_orden_para_reiniciarlo(self):
        (aviso,) = servicios(cuantos=1, servicios="nginx.service", ficheros="libc.so.6", dias=1, desde="2026-12-27")
        self.assertEqual(aviso.titulo, "nginx.service sigue usando una versión vieja de libc.so.6 tras actualizar")
        self.assertIn("sudo systemctl restart nginx.service", aviso.cuerpo)
        self.assertEqual((aviso.clave, aviso.repetir), ("sistema.actualizaciones:servicios:2026-12-27", 7 * 86400))

    def test_una_plantilla_con_todas_sus_instancias(self):
        (aviso,) = servicios(cuantos=2, servicios="autossh@.service, getty@tty1.service", ficheros="libc.so.6",
                             dias=1, desde="2026-12-27")
        self.assertIn("sudo systemctl restart 'autossh@*.service' getty@tty1.service", aviso.cuerpo)

    def test_si_esta_systemd_o_no_caben_mejor_reiniciar(self):
        for nombres in ("systemd, nginx.service", "a.service, b.service y 3 más", "raro\\x2d.service"):
            with self.subTest(servicios=nombres):
                (aviso,) = servicios(cuantos=3, servicios=nombres, ficheros="libc.so.6", dias=2, desde="2026-12-26")
                self.assertIn("sudo reboot", aviso.cuerpo)
                self.assertNotIn("systemctl restart", aviso.cuerpo)


if __name__ == "__main__":
    unittest.main()
