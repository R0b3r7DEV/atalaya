import unittest

from atalaya.nucleo.contratos import Evento, Gravedad
from atalaya.reglas import ssh_entrada
from tests.ayuda import AHORA, contexto

OPCIONES = {"metodos_esperados": ("publickey",), "paises_esperados": ()}


def entrada(metodo="publickey", pais="ES", usuario="lab"):
    return Evento("ssh.entrada", AHORA, "prueba", {"usuario": usuario, "metodo": metodo}, pais)


def evaluar(eventos, **opciones):
    return list(ssh_entrada.evaluar(eventos, {**OPCIONES, **opciones}, contexto()))


class SshEntrada(unittest.TestCase):
    def test_la_entrada_de_siempre_solo_va_al_parte(self):
        [aviso] = evaluar([entrada()])
        self.assertEqual(aviso.gravedad, Gravedad.PARTE)
        self.assertEqual(aviso.titulo, "Entrada por SSH de lab desde España")

    def test_con_contraseña_es_critico(self):
        [aviso] = evaluar([entrada(metodo="password")])
        self.assertEqual(aviso.gravedad, Gravedad.CRITICO)
        self.assertIn("«password» no es de los esperados", aviso.cuerpo)

    def test_desde_un_pais_no_esperado_es_critico(self):
        [aviso] = evaluar([entrada(pais="CN")], paises_esperados=("ES", "PT"))
        self.assertEqual(aviso.gravedad, Gravedad.CRITICO)
        self.assertIn("China no es de los países esperados", aviso.cuerpo)

    def test_sin_paises_esperados_vale_cualquiera(self):
        self.assertEqual(evaluar([entrada(pais="CN")])[0].gravedad, Gravedad.PARTE)

    def test_solo_mira_las_entradas(self):
        fallo = Evento("ssh.fallo", AHORA, "prueba", {"existe": 0, "metodo": "usuario"}, "CN")
        self.assertEqual(evaluar([fallo]), [])

    def test_la_clave_agrupa_por_usuario_metodo_y_pais(self):
        a, b = evaluar([entrada(), entrada(pais="CN")])
        self.assertNotEqual(a.clave, b.clave)


if __name__ == "__main__":
    unittest.main()
