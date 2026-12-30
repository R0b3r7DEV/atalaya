import json
import unittest

from atalaya.nucleo import mensajes
from atalaya.nucleo.contratos import Aviso, Gravedad
from tests.ayuda import AHORA

AVISO = Aviso("cadena.ataque", Gravedad.CRITICO, "Posible ataque en marcha", "Primera línea\n- 11:03 Usuario nuevo", "c")


class Mensajes(unittest.TestCase):
    def bueno(self) -> dict:
        return json.loads(mensajes.crear(AVISO, "aviso", AHORA, "web-1"))

    def test_ida_y_vuelta(self):
        m = mensajes.interpretar(mensajes.crear(AVISO, "aviso", AHORA, "web-1"))
        self.assertEqual((m.clase, m.tipo, m.gravedad, m.titulo, m.cuerpo, m.momento, m.servidor),
                         ("aviso", "cadena.ataque", Gravedad.CRITICO, AVISO.titulo, AVISO.cuerpo, AHORA, "web-1"))

    def test_lo_que_no_vale(self):
        bueno = self.bueno()
        malos = [{**bueno, "version": 2}, {**bueno, "version": True}, {**bueno, "clase": "otra"},
                 {**bueno, "clase": []}, {**bueno, "extra": 1}, {**bueno, "titulo": 5}, {**bueno, "tipo": "Raro"},
                 {**bueno, "titulo": "desde 198.51.100.9"}, {**bueno, "cuerpo": "desde 2001:db8::5"},
                 {**bueno, "servidor": "web\r\nBcc: x@ejemplo.org"}, {**bueno, "servidor": ""},
                 {**bueno, "momento": "ayer"}, {**bueno, "momento": "2026-12-30T10:00:00"}, {**bueno, "momento": 5},
                 {**bueno, "gravedad": "x"}, {**bueno, "gravedad": None}, {**bueno, "atribucion": 1},
                 {k: v for k, v in bueno.items() if k != "cuerpo"}, [], None]
        for malo in malos:
            with self.subTest(malo=malo), self.assertRaises(mensajes.MensajeInvalido):
                mensajes.interpretar(json.dumps(malo).encode())
        for crudo in (b"", b"\xff", b"[" * 60000, b" " * mensajes.MAXIMO + b"1", b'{"version": ' + b"9" * 5000 + b"}"):
            with self.subTest(crudo=crudo[:20]), self.assertRaises(mensajes.MensajeInvalido):
                mensajes.interpretar(crudo)

    def test_el_error_no_copia_el_contenido(self):
        with self.assertRaises(mensajes.MensajeInvalido) as caso:
            mensajes.interpretar(json.dumps({**self.bueno(), "tipo": "MALO malo"}).encode())
        self.assertNotIn("MALO", str(caso.exception))
        self.assertIsNone(caso.exception.__cause__)

    def test_un_servidor_con_nombre_de_ip_no_pierde_el_aviso(self):
        m = mensajes.interpretar(mensajes.crear(AVISO, "aviso", AHORA, "198.51.100.9"))
        self.assertEqual(m.servidor, "servidor")  # R16: la IP no sale, pero el aviso sí


if __name__ == "__main__":
    unittest.main()
