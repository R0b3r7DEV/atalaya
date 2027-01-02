import dataclasses
import unittest
from datetime import timedelta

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


def docker(minuto: float, puerto: int = 8099, cambio: str = "publicado", ambito: str = "red",
           protocolo: str = "tcp") -> Evento:
    return Evento("sistema.docker", AHORA + timedelta(minutes=minuto), "foto",
                  {"que": "puerto", "protocolo": protocolo, "puerto": puerto, "ambito": ambito, "cambio": cambio})


def escucha(minuto: float, puerto: int = 8099, cambio: str = "abierto", ambito: str = "red",
            protocolo: str = "tcp") -> Evento:
    return Evento("sistema.puerto", AHORA + timedelta(minutes=minuto), "foto",
                  {"protocolo": protocolo, "puerto": puerto, "ambito": ambito, "cambio": cambio})


class DockerEnElCortafuegos(unittest.TestCase):
    """ADR 0025."""

    def evaluar(self, *eventos, recientes=(), **opciones):
        ctx = dataclasses.replace(contexto(), recientes=tuple(recientes))
        return list(sistema_cambios.evaluar(eventos, {**OPCIONES, **opciones}, ctx))

    def test_publicar_a_la_red(self):
        (aviso,) = self.evaluar(docker(0))
        self.assertIs(aviso.gravedad, Gravedad.URGENTE)
        self.assertEqual(aviso.titulo, "Docker ha publicado el puerto tcp 8099")
        self.assertIn("sudo docker ps --filter publish=8099/tcp", aviso.cuerpo)
        self.assertIn("no pasan por ufw", aviso.cuerpo)
        self.assertEqual(aviso.grupo, "sistema.docker")  # los despliegues no gastan el cupo de los demás puertos

    def test_lo_que_solo_va_al_parte(self):
        reglas = Evento("sistema.docker", AHORA, "foto", {"que": "reglas", "cambio": "cambiadas"})
        for evento, titulo in ((docker(0, ambito="local"), "Docker ha publicado el puerto tcp 8099"),
                               (docker(0, cambio="retirado"), "Docker ya no publica el puerto tcp 8099"),
                               (reglas, "Han cambiado las reglas de Docker en el cortafuegos")):
            with self.subTest(titulo=titulo):
                (aviso,) = self.evaluar(evento)
                self.assertIs(aviso.gravedad, Gravedad.PARTE)
                self.assertEqual(aviso.titulo, titulo)

    def test_puertos_locales(self):
        (aviso,) = self.evaluar(docker(0, ambito="local"), puertos_locales=True)
        self.assertIs(aviso.gravedad, Gravedad.URGENTE)
        (aviso,) = self.evaluar(docker(0, ambito="local", cambio="retirado"), puertos_locales=True)
        self.assertIs(aviso.gravedad, Gravedad.PARTE)

    def test_el_puerto_que_abre_docker_no_avisa_dos_veces(self):
        self.assertEqual([a.tipo for a in self.evaluar(escucha(0), docker(0))], ["sistema.docker"])
        self.assertEqual(self.evaluar(escucha(1), recientes=[docker(0)]), [])

    def test_el_puerto_que_cierra_docker_va_al_parte(self):
        aviso = self.evaluar(escucha(0, cambio="cerrado"), docker(0, cambio="retirado"))[0]
        self.assertEqual((aviso.tipo, aviso.gravedad), ("sistema.puerto", Gravedad.PARTE))
        self.assertNotIn("caído", aviso.cuerpo)

    def test_manda_lo_ultimo_que_hizo_docker_con_ese_puerto(self):
        (aviso,) = self.evaluar(escucha(2), recientes=[docker(0), docker(1, cambio="retirado")])
        self.assertEqual((aviso.tipo, aviso.gravedad), ("sistema.puerto", Gravedad.URGENTE))  # ya no es Docker
        self.assertEqual(self.evaluar(escucha(2), recientes=[docker(1, cambio="retirado"), docker(1.5)]), [])

    def test_lo_que_no_es_de_docker_avisa_como_siempre(self):
        for nombre, otro in (("otro puerto", docker(0, 80)), ("otro protocolo", docker(0, protocolo="udp")),
                             ("solo local", docker(0, ambito="local")), ("retirado", docker(0, cambio="retirado")),
                             ("hace rato", docker(-4))):
            with self.subTest(nombre):
                (aviso,) = self.evaluar(escucha(0), recientes=[otro])
                self.assertEqual((aviso.tipo, aviso.gravedad), ("sistema.puerto", Gravedad.URGENTE))
        (aviso,) = self.evaluar(escucha(0, cambio="cerrado"), recientes=[docker(0)])
        self.assertIs(aviso.gravedad, Gravedad.URGENTE)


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
        apt = Evento("sistema.apt", AHORA, "sesiones", {"ultima": "x"})
        cambio = Evento("sistema.fichero", AHORA, "foto", {"ruta": "/etc/pam.d/sshd", "cambio": "cambiado", "apt": 1})
        (aviso,) = sistema_cambios.evaluar([apt, cambio], OPCIONES, contexto())
        self.assertIs(aviso.gravedad, Gravedad.PARTE)
        self.assertIn("Coincide con lo que instaló apt.", aviso.cuerpo)
        self.assertNotIn(sistema_cambios.CONSEJO, aviso.cuerpo)

    def test_un_cambio_de_permisos_no_se_disculpa_por_apt(self):
        (aviso,) = avisos("sistema.fichero", ruta="/etc/pam.d/sshd", cambio="permisos", apt=1,
                          detalle="dueño y permisos: 0 0644 → 0 0666")
        self.assertIs(aviso.gravedad, Gravedad.CRITICO)
        self.assertNotIn("Coincide con lo que instaló apt.", aviso.cuerpo)

    def test_dice_si_apt_estaba_trabajando(self):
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
        casos = [
            (True, Evento("sistema.usuario", AHORA, "foto",
                          {"usuario": "uuidd", "cambio": "nuevo", "detalle": "uid 999, sin-shell"})),
            # Nada de esto lo hace apt: la frase tranquilizaría sin motivo.
            (False, Evento("sistema.usuario", AHORA, "foto",
                           {"usuario": "x", "cambio": "nuevo", "detalle": "uid 1001, shell"})),
            (False, Evento("sistema.grupo", AHORA, "foto", {"grupo": "sudo", "usuario": "x", "cambio": "entra"})),
            (False, Evento("sistema.fichero", AHORA, "foto", {"ruta": "~www-data/crontab", "cambio": "aparecido"})),
        ]
        for sale, cambio in casos:
            with self.subTest(datos=dict(cambio.datos)):
                (aviso,) = sistema_cambios.evaluar([apt, cambio], OPCIONES, contexto())
                (self.assertIn if sale else self.assertNotIn)(frase, aviso.cuerpo)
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


def fichero(ruta: str, cambio: str = "aparecido", **datos) -> Evento:
    return Evento("sistema.fichero", AHORA, "foto", {"ruta": ruta, "cambio": cambio, **datos})


APT = Evento("sistema.apt", AHORA, "sesiones", {"ultima": "x"})


class ConDpkgTocado(unittest.TestCase):
    """Root puede escribir en el registro de dpkg: la marca de apt no basta para callar lo más grave."""

    def test_sudoers_y_cron_no_se_rebajan_nunca(self):
        for ruta in ("/etc/sudoers", "/etc/sudoers.d/x", "/etc/crontab", "/etc/cron.d/x", "/etc/ld.so.preload"):
            with self.subTest(ruta=ruta):
                (aviso,) = sistema_cambios.evaluar([APT, fichero(ruta, "cambiado", apt=1)], OPCIONES, contexto())
                self.assertIs(aviso.gravedad, Gravedad.CRITICO)

    def test_la_marca_sin_apt_trabajando_no_vale(self):
        (aviso,) = avisos("sistema.fichero", ruta="/etc/pam.d/sshd", cambio="cambiado", apt=1)
        self.assertIs(aviso.gravedad, Gravedad.CRITICO)

    def test_lo_que_genera_apt_al_instalar_es_urgente(self):
        unidad = fichero("/etc/systemd/system/multi-user.target.wants/nginx.service",
                         detalle="enlace: /usr/lib/systemd/system/nginx.service")
        pam = fichero("/etc/pam.d/common-auth", "cambiado")
        for evento in (unidad, pam):
            with self.subTest(ruta=evento.datos["ruta"]):
                (con,) = sistema_cambios.evaluar([APT, evento], OPCIONES, contexto())
                (sin,) = sistema_cambios.evaluar([evento], OPCIONES, contexto())
                self.assertEqual((con.gravedad, sin.gravedad), (Gravedad.URGENTE, Gravedad.CRITICO))
        malo = fichero("/etc/systemd/system/x.service", detalle="enlace: /usr/lib/systemd/system/../../../tmp/x.service")
        (aviso,) = sistema_cambios.evaluar([APT, malo], OPCIONES, contexto())
        self.assertIs(aviso.gravedad, Gravedad.CRITICO)


class EnMasa(unittest.TestCase):
    def test_mil_unidades_de_un_usuario_son_un_aviso(self):
        muchas = [fichero(f"~ana/.config/systemd/user/u{i}.service") for i in range(1000)]
        otro = Evento("sistema.usuario", AHORA, "foto", {"usuario": "intruso", "cambio": "nuevo"})
        salida = list(sistema_cambios.evaluar([*muchas, fichero("~ana/.bashrc", "cambiado"), otro], OPCIONES,
                                              contexto()))
        self.assertEqual([a.titulo for a in salida], [
            "1000 cambios en ~ana/.config/systemd/user", "Ha cambiado ~ana/.bashrc", "Usuario nuevo: intruso"])
        self.assertIs(salida[0].gravedad, Gravedad.CRITICO)
        self.assertIn("Ha aparecido ~ana/.config/systemd/user/u0.service", salida[0].cuerpo)

    def test_de_pocos_en_pocos_tambien(self):
        antes = tuple(fichero(f"~ana/.config/systemd/user/a{i}.service") for i in range(5))
        ctx = dataclasses.replace(contexto(), recientes=antes)
        claves = set()
        for i in range(3):
            (aviso,) = sistema_cambios.evaluar([fichero(f"~ana/.config/systemd/user/b{i}.service")], OPCIONES, ctx)
            claves.add(aviso.clave)
        self.assertEqual(len(claves), 1)  # la misma clave: el freno solo manda uno cada hora

    def test_pocos_salen_uno_a_uno(self):
        salida = list(sistema_cambios.evaluar([fichero(f"~ana/.config/systemd/user/{i}.service") for i in range(3)],
                                              OPCIONES, contexto()))
        self.assertEqual(len(salida), 3)

    def test_los_ficheros_de_skel_de_un_usuario_nuevo_van_al_parte(self):
        nuevo = Evento("sistema.usuario", AHORA, "foto", {"usuario": "bob", "cambio": "nuevo"})
        salida = list(sistema_cambios.evaluar([fichero("~bob/.bashrc"), nuevo, fichero("~bob/crontab"),
                                               fichero("~ana/.bashrc")], OPCIONES, contexto()))
        self.assertEqual([a.gravedad for a in salida],
                         [Gravedad.PARTE, Gravedad.CRITICO, Gravedad.CRITICO, Gravedad.CRITICO])

    def test_los_sitios_de_la_revision_son_criticos(self):
        for ruta in ("/etc/apt/apt.conf.d/99x", "/etc/modprobe.d/x.conf", "/etc/init.d/x", "/etc/systemd/user/x.service",
                     "/usr/local/lib/systemd/system/x.service", "/etc/systemd/system-generators/x"):
            with self.subTest(ruta=ruta):
                (aviso,) = sistema_cambios.evaluar([fichero(ruta)], OPCIONES, contexto())
                self.assertIs(aviso.gravedad, Gravedad.CRITICO)


if __name__ == "__main__":
    unittest.main()
