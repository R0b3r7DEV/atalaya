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


class SitiosNuevos(unittest.TestCase):
    """ADR 0020: los sitios para quedarse que mira la foto 2."""

    def test_unidad_nueva_es_critica(self):
        rutas = ["/etc/systemd/system/puerta.service", "/etc/systemd/system/multi-user.target.wants/puerta.service",
                 "/usr/lib/systemd/system/puerta.service", "/etc/cron.hourly/x", "/etc/cron.daily/x",
                 "/etc/cron.weekly/x", "/etc/cron.monthly/x", "/var/spool/cron/atjobs/a0001", "/etc/profile.d/x.sh",
                 "/etc/update-motd.d/99-x", "/etc/pam.d/sshd", "/etc/udev/rules.d/99-x.rules",
                 "/etc/modules-load.d/x.conf", "/etc/ld.so.conf.d/x.conf", "/etc/profile", "/etc/bash.bashrc",
                 "/etc/environment", "/etc/rc.local"]
        for ruta in rutas:
            with self.subTest(ruta=ruta):
                (aviso,) = avisos("sistema.fichero", ruta=ruta, cambio="aparecido")
                self.assertIs(aviso.gravedad, Gravedad.CRITICO)
        (aviso,) = avisos("sistema.fichero", ruta="/etc/profile.dx", cambio="aparecido")
        self.assertIs(aviso.gravedad, Gravedad.URGENTE)

    def test_bashrc_de_un_usuario_es_critico(self):
        for ruta in ("~lab/.bashrc", "~lab/crontab", "~lab/.config/systemd/user/x.service"):
            with self.subTest(ruta=ruta):
                (aviso,) = avisos("sistema.fichero", ruta=ruta, cambio="cambiado")
                self.assertIs(aviso.gravedad, Gravedad.CRITICO)
                self.assertEqual(aviso.titulo, f"Ha cambiado {ruta}")

    def test_ignorar_un_fichero_de_usuario(self):
        tipo = sistema_cambios.OPCIONES["ignorar_ficheros"].tipo
        self.assertEqual(tipo.convertir("~lab/.bashrc, /etc/shadow"), ("~lab/.bashrc", "/etc/shadow"))
        for malo in ("~/x", "~LAB/x", "etc/x"):
            with self.subTest(malo=malo), self.assertRaises(ValueError):
                tipo.convertir(malo)
        self.assertEqual(avisos("sistema.fichero", {**OPCIONES, "ignorar_ficheros": ("~lab/.bashrc",)},
                                ruta="~lab/.bashrc", cambio="cambiado"), [])

    def test_lo_de_apt_solo_va_al_parte(self):
        (aviso,) = avisos("sistema.fichero", ruta="/etc/pam.d/sshd", cambio="cambiado", apt=1)
        self.assertIs(aviso.gravedad, Gravedad.PARTE)
        self.assertIn("Coincide con lo que instaló apt.", aviso.cuerpo)
        self.assertNotIn(sistema_cambios.CONSEJO, aviso.cuerpo)

    def test_un_cambio_de_permisos_no_se_disculpa_por_apt(self):
        (aviso,) = avisos("sistema.fichero", ruta="/etc/pam.d/sshd", cambio="permisos", apt=1,
                          detalle="dueño y permisos: 0 0644 → 0 0666")
        self.assertIs(aviso.gravedad, Gravedad.CRITICO)
        self.assertNotIn("Coincide con lo que instaló apt.", aviso.cuerpo)

    def test_dice_si_apt_estaba_trabajando(self):
        import dataclasses
        from datetime import timedelta

        def con_apt(minutos: int, en_recientes: bool) -> str:
            apt = Evento("sistema.apt", AHORA - timedelta(minutes=minutos), "sesiones", {"ultima": "x"})
            cambio = Evento("sistema.fichero", AHORA, "foto", {"ruta": "/etc/pam.d/sshd", "cambio": "cambiado"})
            ctx = dataclasses.replace(contexto(), recientes=(apt,) if en_recientes else ())
            (aviso,) = sistema_cambios.evaluar([cambio] if en_recientes else [apt, cambio], OPCIONES, ctx)
            return aviso.cuerpo

        frase = "A esa hora apt estaba instalando paquetes: puede ser eso."
        self.assertIn(frase, con_apt(10, True))
        # También en un usuario nuevo (los paquetes crean usuarios del sistema) y en un grupo
        apt = Evento("sistema.apt", AHORA - timedelta(minutes=2), "sesiones", {"ultima": "x"})
        for cambio in (Evento("sistema.usuario", AHORA, "foto", {"usuario": "uuidd", "cambio": "nuevo"}),
                       Evento("sistema.grupo", AHORA, "foto", {"grupo": "sudo", "usuario": "x", "cambio": "entra"})):
            (aviso,) = sistema_cambios.evaluar([apt, cambio], OPCIONES, contexto())
            self.assertIn(frase, aviso.cuerpo)
        self.assertIn(frase, con_apt(0, False))
        self.assertNotIn(frase, con_apt(16, True))

    def test_describir_da_el_titulo(self):
        casos = [
            (Evento("sistema.usuario", AHORA, "foto", {"usuario": "intruso", "cambio": "nuevo"}),
             "Usuario nuevo: intruso"),
            (Evento("sistema.grupo", AHORA, "foto", {"grupo": "sudo", "usuario": "intruso", "cambio": "entra"}),
             "intruso ahora está en el grupo sudo"),
            (Evento("sistema.fichero", AHORA, "foto", {"ruta": "/etc/cron.d/x", "cambio": "aparecido"}),
             "Ha aparecido /etc/cron.d/x"),
            (Evento("sistema.puerto", AHORA, "foto", {"protocolo": "tcp", "puerto": 4444, "ambito": "red",
                                                      "cambio": "abierto"}), "Puerto nuevo a la escucha: tcp 4444"),
            (Evento("sistema.clave", AHORA, "foto", {"usuario": "lab", "fichero": "authorized_keys",
                                                     "cambio": "nueva"}), "Clave de SSH nueva de lab"),
            (Evento("sistema.nftables", AHORA, "foto", {"tabla": "inet x", "cambio": "nueva"}),
             "Tabla nueva de nftables: inet x"),
        ]
        for evento, titulo in casos:
            with self.subTest(titulo=titulo):
                self.assertEqual(sistema_cambios.describir(evento), titulo)
                (aviso,) = sistema_cambios.evaluar([evento], {**OPCIONES, "puertos_locales": True}, contexto())
                self.assertEqual(aviso.titulo, titulo)
        self.assertEqual(sistema_cambios.describir(Evento("sistema.apt", AHORA, "sesiones", {"ultima": "x"})),
                         "sistema.apt")
