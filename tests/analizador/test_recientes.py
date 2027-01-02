import unittest
from datetime import timedelta

from atalaya.analizador import recientes
from atalaya.nucleo.contratos import Evento
from tests.ayuda import AHORA


def entrada(minutos_antes: int = 1, usuario: str = "lab") -> Evento:
    return Evento("ssh.entrada", AHORA - timedelta(minutes=minutos_antes), "ssh_authlog",
                  {"usuario": usuario, "metodo": "publickey"}, "ES")


class Recientes(unittest.TestCase):
    def test_guarda_solo_los_tipos_que_importan(self):
        estado = {"eventos_recientes": []}
        fallo = Evento("ssh.fallo", AHORA, "ssh_authlog", {"existe": 0, "metodo": "password"}, "CN")
        recientes.guardar(estado, (), [fallo, entrada()], AHORA)
        self.assertEqual([e.tipo for e in recientes.cargar(estado, AHORA)], ["ssh.entrada"])

    def test_olvida_lo_de_hace_mas_de_una_hora(self):
        estado = {"eventos_recientes": []}
        recientes.guardar(estado, (), [entrada(61), entrada(60), entrada(5)], AHORA)
        cargados = recientes.cargar(estado, AHORA)
        self.assertEqual([e.momento for e in cargados], [AHORA - timedelta(minutes=60), AHORA - timedelta(minutes=5)])
        self.assertEqual(recientes.cargar(estado, AHORA + timedelta(minutes=10))[-1].momento,
                         AHORA - timedelta(minutes=5))
        self.assertEqual(len(recientes.cargar(estado, AHORA + timedelta(minutes=10))), 1)

    def test_nunca_guarda_mas_de_mil(self):
        estado = {"eventos_recientes": []}
        muchos = [Evento("ssh.entrada", AHORA - timedelta(seconds=i), "ssh_authlog", {"usuario": f"u{i}"})
                  for i in range(1500)]
        recientes.guardar(estado, (), muchos, AHORA)
        self.assertEqual(len(estado["eventos_recientes"]), recientes.MAXIMO)
        cargados = recientes.cargar(estado, AHORA)
        self.assertEqual(len(cargados), 1000)
        self.assertEqual(cargados[-1].datos["usuario"], "u0")      # los más nuevos
        self.assertEqual(cargados[0].datos["usuario"], "u999")

    def test_publicar_puertos_con_docker_no_echa_las_entradas(self):
        estado = {"eventos_recientes": []}
        muchos = [Evento("sistema.docker", AHORA - timedelta(seconds=i % 50), "foto",
                         {"que": "puerto", "protocolo": "tcp", "puerto": i + 1, "ambito": "red", "cambio": "publicado"})
                  for i in range(1500)]
        recientes.guardar(estado, (), [entrada(5), *muchos], AHORA)
        tipos = [e.tipo for e in recientes.cargar(estado, AHORA)]
        self.assertEqual((tipos.count("ssh.entrada"), tipos.count("sistema.docker")), (1, recientes.MAXIMO_DE_UNO))

    def test_un_estado_tocado_no_mete_nada_raro(self):
        bueno = ["ssh.entrada", (AHORA - timedelta(minutes=2)).isoformat(), "ssh_authlog", {"usuario": "lab"}, "ES"]
        estado = {"eventos_recientes": [
            bueno,
            ["ssh.entrada", AHORA.isoformat(), "ssh_authlog", {"usuario": "de 203.0.113.7"}, "ES"],  # una IP (R16)
            ["x.y", AHORA.isoformat(), "f", {}, "ES"],
            ["ssh.entrada", AHORA.isoformat(), "f", {"puerto": 22}, "ES"],  # campo de otro tipo
            ["ssh.entrada", "ayer", "f", {}, "ES"],
            ["ssh.entrada", "2026-12-28T11:00:00", "f", {}, "ES"],  # sin zona horaria
            ["ssh.fallo", AHORA.isoformat(), "f", {}, "ES"],         # válido, pero no es de los recientes
            ["ssh.entrada", (AHORA + timedelta(hours=2)).isoformat(), "f", {}, "ES"],  # del futuro
            ["ssh.entrada", AHORA.isoformat(), "f"],
            ["ssh.entrada", AHORA.isoformat(), "f", {"usuario": "lab"}, "es"],
            7, None, "texto", {"a": 1},
        ]}
        cargados = recientes.cargar(estado, AHORA)
        self.assertEqual(len(cargados), 1)
        self.assertEqual(cargados[0].datos["usuario"], "lab")
        self.assertEqual(recientes.cargar({"eventos_recientes": "no es una lista"}, AHORA), ())
        self.assertEqual(recientes.cargar({}, AHORA), ())

    def test_ida_y_vuelta_igual(self):
        estado = {"eventos_recientes": []}
        evento = entrada(3)
        recientes.guardar(estado, (), [evento], AHORA)
        self.assertEqual(recientes.cargar(estado, AHORA), (evento,))
        previos = recientes.cargar(estado, AHORA)
        otro = entrada(1, "ana")
        recientes.guardar(estado, previos, [otro], AHORA)
        self.assertEqual(recientes.cargar(estado, AHORA), (evento, otro))


class NadieLosLlena(unittest.TestCase):
    def test_un_usuario_no_echa_las_entradas_de_los_demas(self):
        entrada = Evento("ssh.entrada", AHORA - timedelta(minutes=30), "ssh", {"usuario": "deploy"})
        ruido = [Evento("sistema.fichero", AHORA, "foto",
                        {"ruta": f"~ana/.config/systemd/user/{i}.service", "cambio": "aparecido"}) for i in range(1500)]
        guardado: dict = {}
        recientes.guardar(guardado, (entrada,), ruido, AHORA)
        self.assertLessEqual(len(guardado["eventos_recientes"]), 101)
        self.assertIn("ssh.entrada", [e[0] for e in guardado["eventos_recientes"]])
