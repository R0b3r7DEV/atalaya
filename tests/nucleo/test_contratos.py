import unittest
from datetime import datetime

from atalaya.nucleo.contratos import Aviso, ContratoRoto, Evento, Gravedad, contiene_ip, unidad_con_ip
from tests.ayuda import AHORA


class ContieneIp(unittest.TestCase):
    def test_encuentra_ipv4_e_ipv6(self):
        for texto in ("203.0.113.7", "desde 10.0.0.1:22", "2001:db8::5", "::1", "fe80::1%eth0", "::ffff:192.0.2.1",
                      "x 2001:0db8:0000:0000:0000:0000:0000:0001 y"):
            with self.subTest(texto=texto):
                self.assertTrue(contiene_ip(texto))

    def test_en_nombres_de_unidades(self):
        for unidad in ("10.0.0.1.service", "autossh@10.0.0.1.service", "tunel@a-192.0.2.7.lan.service",
                       "vpn@fe80\\x3a\\x3a1.service", "wg@2001\\x3adb8\\x3a\\x3a5.service"):
            with self.subTest(unidad=unidad):
                self.assertTrue(unidad_con_ip(unidad))
        for unidad in ("nginx.service", "getty@tty1.service", "php8.4-fpm.service", "systemd-fsck@dev-sda1.service",
                       "autossh@.service", "systemd"):
            with self.subTest(unidad=unidad):
                self.assertFalse(unidad_con_ip(unidad))

    def test_no_confunde_horas_versiones_ni_huellas(self):
        for texto in ("12:00:00", "OpenSSH_10.0", "SHA256:abcDEF0123456789", "999.1.1.1", "puerto 22", "1.2.3"):
            with self.subTest(texto=texto):
                self.assertFalse(contiene_ip(texto))


class EventoValida(unittest.TestCase):
    def test_un_evento_normal(self):
        evento = Evento("ssh.entrada", AHORA, "prueba", {"usuario": "lab", "metodo": "publickey"}, "ES")
        self.assertEqual(evento.datos["usuario"], "lab")

    def test_r16_no_se_puede_crear_con_una_ip(self):
        with self.assertRaisesRegex(ContratoRoto, "R16"):
            Evento("ssh.entrada", AHORA, "prueba", {"usuario": "x from 203.0.113.7"})

    def test_tipo_y_campos_cerrados(self):
        with self.assertRaisesRegex(ContratoRoto, "desconocido"):
            Evento("ssh.inventado", AHORA, "prueba")
        with self.assertRaisesRegex(ContratoRoto, "no es de este tipo"):
            Evento("ssh.entrada", AHORA, "prueba", {"ip": "x"})

    def test_fecha_con_zona_y_pais_de_dos_letras(self):
        with self.assertRaisesRegex(ContratoRoto, "zona horaria"):
            Evento("ssh.entrada", datetime(2026, 1, 1), "prueba")
        with self.assertRaisesRegex(ContratoRoto, "dos letras"):
            Evento("ssh.entrada", AHORA, "prueba", pais="es")

    def test_limpia_el_texto_y_no_deja_cambiar_los_datos(self):
        evento = Evento("ssh.entrada", AHORA, "prueba", {"usuario": "lab\x1b[2J\nroot"})
        self.assertEqual(evento.datos["usuario"], "lab [2J root")
        with self.assertRaises(TypeError):
            evento.datos["usuario"] = "otro"  # type: ignore[index]


class AvisoValida(unittest.TestCase):
    def test_limpia_cada_linea_del_cuerpo(self):
        aviso = Aviso("ssh.entrada", Gravedad.CRITICO, "Título\x07", "uno\x1b[0m\ndos", "c")
        self.assertEqual(aviso.titulo, "Título")
        self.assertEqual(aviso.cuerpo, "uno [0m\ndos")

    def test_r16_tampoco_en_un_aviso(self):
        with self.assertRaisesRegex(ContratoRoto, "R16"):
            Aviso("ssh.entrada", Gravedad.URGENTE, "t", "desde 198.51.100.9", "c")

    def test_tipo_con_formato(self):
        with self.assertRaises(ContratoRoto):
            Aviso("SSH", Gravedad.URGENTE, "t", "c", "c")

    def test_repetir(self):
        self.assertEqual(Aviso("sistema.puerto", Gravedad.URGENTE, "t", "c", "c").repetir, 0)
        self.assertEqual(Aviso("sistema.puerto", Gravedad.URGENTE, "t", "c", "c", repetir=86400).repetir, 86400)
        for malo in (-1, 31 * 86400, True, "1"):
            with self.subTest(repetir=malo), self.assertRaises(ContratoRoto):
                Aviso("sistema.puerto", Gravedad.URGENTE, "t", "c", "c", repetir=malo)

    def test_grupo_de_cupo(self):
        self.assertEqual(Aviso("sistema.puerto", Gravedad.URGENTE, "t", "c", "c").grupo, "sistema.puerto")
        aviso = Aviso("sistema.fichero", Gravedad.URGENTE, "t", "c", "c", "sistema.fichero:/etc/passwd")
        self.assertEqual(aviso.grupo, "sistema.fichero:/etc/passwd")
        for grupo in ("sistema.puerto", "sistema.ficheros", "sistema.fichero\x00:x"):
            with self.subTest(grupo=grupo), self.assertRaises(ContratoRoto):
                Aviso("sistema.fichero", Gravedad.URGENTE, "t", "c", "c", grupo)  # no gasta el cupo de otro tipo


if __name__ == "__main__":
    unittest.main()


class Recientes(unittest.TestCase):
    """ADR 0020: los tipos que se guardan como eventos recientes y lo que el contexto da a las reglas."""

    def test_los_recientes_son_tipos_que_existen(self):
        from atalaya.nucleo.contratos import RECIENTES, TIPOS_EVENTO
        self.assertLessEqual(RECIENTES, set(TIPOS_EVENTO))
        self.assertIn("ssh.entrada", RECIENTES)
        self.assertNotIn("ssh.fallo", RECIENTES)
        self.assertNotIn("nftables.paquete", RECIENTES)

    def test_tipos_nuevos(self):
        Evento("sistema.sesion", AHORA, "sesiones",
               {"usuario": "lab", "servicio": "sshd", "clase": "user", "cambio": "abierta",
                "desde": "2026-12-28T11:58:01"})
        Evento("sistema.apt", AHORA, "sesiones", {"ultima": "2026-12-28T03:10:00"})
        Evento("sistema.fichero", AHORA, "foto", {"ruta": "/etc/pam.d/sshd", "cambio": "cambiado", "apt": 1})

    def test_el_contexto_trae_recientes_vacios_y_conectados_sin_saber(self):
        from tests.ayuda import contexto
        hecho = contexto()
        self.assertEqual(hecho.recientes, ())
        self.assertIsNone(hecho.conectados)
        self.assertIsNone(hecho.arranque)


class IpAlCortar(unittest.TestCase):
    """Una IP que solo aparece al cortar un texto largo no tumba el aviso: se tapa (R16)."""

    def test_se_tapa_la_ip_que_crea_el_corte(self):
        titulo = "a" * 112 + "1.2.3.4567.service"  # cortado a 120 acabaría en «1.2.3.4…»
        self.assertFalse(contiene_ip(titulo))
        aviso = Aviso("sistema.fichero", Gravedad.CRITICO, titulo, "c", "c")
        self.assertFalse(contiene_ip(aviso.titulo))
        self.assertTrue(aviso.titulo.startswith("a" * 100))

    def test_una_ip_de_verdad_sigue_sin_pasar(self):
        for titulo in ("desde 198.51.100.9", "desde 198.51.100.9 " + "a" * 200):
            with self.subTest(titulo=titulo), self.assertRaises(ContratoRoto):
                Aviso("sistema.fichero", Gravedad.CRITICO, titulo, "c", "c")
