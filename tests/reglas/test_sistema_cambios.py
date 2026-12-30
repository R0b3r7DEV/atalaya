import unittest

from atalaya.nucleo.contratos import Evento, Gravedad
from atalaya.reglas import sistema_cambios
from tests.ayuda import AHORA, contexto

OPCIONES = {"ignorar_ficheros": (), "puertos_locales": False}


def avisos(tipo: str, opciones=OPCIONES, **datos):
    return list(sistema_cambios.evaluar([Evento(tipo, AHORA, "foto", datos)], opciones, contexto()))


class SistemaCambios(unittest.TestCase):
    def test_lo_de_quedarse_es_critico(self):
        casos = [
            ("sistema.usuario", {"usuario": "intruso", "cambio": "nuevo"}),
            ("sistema.usuario", {"usuario": "www-data", "cambio": "uid", "detalle": "uid 33 → 0"}),
            ("sistema.grupo", {"grupo": "sudo", "usuario": "intruso", "cambio": "entra"}),
            ("sistema.clave", {"usuario": "lab", "fichero": "authorized_keys", "cambio": "nueva"}),
            ("sistema.fichero", {"ruta": "/etc/sudoers.d/99-puerta", "cambio": "aparecido"}),
            ("sistema.fichero", {"ruta": "/etc/ld.so.preload", "cambio": "aparecido"}),
            ("sistema.fichero", {"ruta": "/etc/crontab", "cambio": "cambiado"}),
            ("sistema.fichero", {"ruta": "/etc/cron.d/actualizar", "cambio": "aparecido"}),
        ]
        for tipo, datos in casos:
            with self.subTest(tipo=tipo, datos=datos):
                (aviso,) = avisos(tipo, **datos)
                self.assertIs(aviso.gravedad, Gravedad.CRITICO)
                self.assertEqual(aviso.tipo, tipo)

    def test_lo_demas_es_urgente(self):
        casos = [
            ("sistema.fichero", {"ruta": "/etc/ssh/sshd_config", "cambio": "cambiado"}),
            ("sistema.grupo", {"grupo": "sudo", "usuario": "lab", "cambio": "sale"}),
            ("sistema.clave", {"usuario": "lab", "fichero": "authorized_keys", "cambio": "borrada"}),
            ("sistema.puerto", {"protocolo": "tcp", "puerto": 4444, "ambito": "red", "cambio": "abierto"}),
            ("sistema.nftables", {"tabla": "inet filter", "cambio": "cambiada"}),
        ]
        for tipo, datos in casos:
            with self.subTest(tipo=tipo, datos=datos):
                (aviso,) = avisos(tipo, **datos)
                self.assertIs(aviso.gravedad, Gravedad.URGENTE)

    def test_opciones(self):
        self.assertEqual(avisos("sistema.fichero", {"ignorar_ficheros": ("/etc/shadow",), "puertos_locales": False},
                                ruta="/etc/shadow", cambio="cambiado"), [])
        datos = {"protocolo": "tcp", "puerto": 25, "ambito": "local", "cambio": "abierto"}
        self.assertIs(avisos("sistema.puerto", **datos)[0].gravedad, Gravedad.PARTE)
        con = {"ignorar_ficheros": (), "puertos_locales": True}
        self.assertIs(avisos("sistema.puerto", con, **datos)[0].gravedad, Gravedad.URGENTE)

    def test_textos(self):
        (aviso,) = avisos("sistema.puerto", protocolo="tcp", puerto=4444, ambito="red", cambio="abierto")
        self.assertEqual(aviso.titulo, "Puerto nuevo a la escucha: tcp 4444")
        self.assertEqual(aviso.clave, "sistema.puerto:tcp:4444:abierto")
        (aviso,) = avisos("sistema.clave", usuario="lab", fichero="authorized_keys", cambio="cambiada")
        self.assertEqual(aviso.titulo, "Han cambiado las claves de SSH de lab")

    def test_cada_fichero_tiene_su_grupo_de_cupo(self):
        (aviso,) = avisos("sistema.fichero", ruta="/etc/shadow", cambio="cambiado")
        self.assertEqual(aviso.grupo, "sistema.fichero:/etc/shadow")
        (aviso,) = avisos("sistema.puerto", protocolo="tcp", puerto=4444, ambito="red", cambio="abierto")
        self.assertEqual(aviso.grupo, "sistema.puerto")  # los puertos, un cupo para todos: los abre el atacante

    def test_otros_eventos_no_le_tocan(self):
        self.assertEqual(avisos("ssh.fallo", existe=0, metodo="password"), [])


if __name__ == "__main__":
    unittest.main()
