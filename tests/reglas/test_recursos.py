import unittest

from atalaya.nucleo.contratos import Evento, Gravedad
from atalaya.reglas import recursos
from tests.ayuda import AHORA, contexto

OPCIONES = {"umbral_disco": 90, "umbral_inodos": 90, "umbral_carga": 200}


def disco(punto="/", uso=50, inodos=None):
    datos = {"punto": punto, "uso": uso} | ({"inodos": inodos} if inodos is not None else {})
    return Evento("recursos.disco", AHORA, "medidas", datos)


def avisos(eventos):
    return list(recursos.evaluar(eventos, OPCIONES, contexto()))


class Recursos(unittest.TestCase):
    def test_disco_lleno_y_sin_inodos(self):
        titulos = [a.titulo for a in avisos([disco(uso=95, inodos=97), disco("/var", uso=89, inodos=10)])]
        self.assertEqual(titulos, ["El disco / está al 95 %", "El disco / tiene el 97 % de los inodos usados"])

    def test_solo_cuenta_la_ultima_medida_de_la_pasada(self):
        self.assertEqual(avisos([disco(uso=95), disco(uso=80)]), [])
        self.assertEqual(len(avisos([disco(uso=80), disco(uso=95)])), 1)

    def test_carga_de_15_minutos(self):
        alta = Evento("recursos.carga", AHORA, "medidas", {"carga": 350, "nucleos": 2})
        (aviso,) = avisos([alta])
        self.assertEqual((aviso.titulo, aviso.gravedad, aviso.clave),
                         ("La CPU lleva 15 minutos al 350 %", Gravedad.URGENTE, "recursos.carga"))
        self.assertEqual(avisos([Evento("recursos.carga", AHORA, "medidas", {"carga": 199, "nucleos": 2})]), [])

    def test_la_orden_que_propone_no_lleva_el_nombre_del_disco(self):
        # El nombre puede venir de la etiqueta de un USB: no puede acabar en una orden para copiar y pegar.
        (aviso,) = avisos([disco("/media/x; rm -rf ~", uso=99)])
        self.assertNotIn("rm -rf", aviso.cuerpo)
