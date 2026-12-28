import os
import unittest

from atalaya.nucleo import modulos
from atalaya.nucleo.modulos import ModuloInvalido
from tests.ayuda import ConCarpeta

BUENO = '''
from atalaya.nucleo.config import Entero, Opcion
API = 1
NOMBRE = "de_cliente"
OPCIONES = {"limite": Opcion(Entero(1, 10), "3")}
def evaluar(eventos, opciones, contexto):
    return iter(())
'''


class Cargador(ConCarpeta):
    def cargar(self, nombre="de_cliente", tipo="reglas"):
        return modulos.buscar(tipo, nombre, os.path.join(self.carpeta, "modulos"), self.yo, self.carpeta)

    def test_integrados(self):
        self.assertIn("ssh_authlog", modulos.integrados("fuentes"))
        self.assertIn("ssh_entrada", modulos.integrados("reglas"))

    def test_tipo_desconocido(self):
        for tipo in ("nucleo", "../fuentes", "os"):
            with self.subTest(tipo=tipo), self.assertRaises(ModuloInvalido):
                modulos.integrados(tipo)

    def test_carga_un_modulo_de_cliente(self):
        self.escribir("modulos/reglas/de_cliente.py", BUENO)
        modulo = self.cargar()
        self.assertEqual(modulo.nombre, "de_cliente")
        self.assertIn("limite", modulo.opciones)

    def test_no_usa_pycache(self):
        # Aunque haya un .pyc con otro contenido, se compila desde el fuente que se ha comprobado.
        self.escribir("modulos/reglas/de_cliente.py", BUENO)
        self.escribir("modulos/reglas/__pycache__/de_cliente.cpython-311.pyc", "basura")
        self.assertEqual(self.cargar().nombre, "de_cliente")

    def test_r11_otros_pueden_escribirlo(self):
        self.escribir("modulos/reglas/de_cliente.py", BUENO, modo=0o664)
        with self.assertRaisesRegex(ModuloInvalido, "chmod go-w"):
            self.cargar()

    def test_otra_api_o_otro_nombre(self):
        self.escribir("modulos/reglas/de_cliente.py", BUENO.replace("API = 1", "API = 2"))
        with self.assertRaisesRegex(ModuloInvalido, "API 2"):
            self.cargar()
        self.escribir("modulos/reglas/de_cliente.py", BUENO.replace('"de_cliente"', '"otro"'))
        with self.assertRaisesRegex(ModuloInvalido, "NOMBRE"):
            self.cargar()

    def test_le_falta_la_funcion(self):
        self.escribir("modulos/fuentes/de_cliente.py", BUENO)
        with self.assertRaisesRegex(ModuloInvalido, "leer"):
            self.cargar(tipo="fuentes")

    def test_no_puede_tapar_a_uno_integrado(self):
        self.escribir("modulos/reglas/ssh_entrada.py", BUENO.replace("de_cliente", "ssh_entrada"))
        with self.assertRaisesRegex(ModuloInvalido, "se llama igual"):
            self.cargar("ssh_entrada")

    def test_nombres_raros(self):
        for nombre in ("../x", "X", "a-b", "a" * 41):
            with self.subTest(nombre=nombre), self.assertRaises(ModuloInvalido):
                self.cargar(nombre)

    def test_un_error_al_cargar_se_explica(self):
        self.escribir("modulos/reglas/de_cliente.py", "raise RuntimeError('roto')\n")
        with self.assertRaisesRegex(ModuloInvalido, "RuntimeError: roto"):
            self.cargar()


if __name__ == "__main__":
    unittest.main()
