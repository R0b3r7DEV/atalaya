import dataclasses
import unittest
from datetime import timedelta

from atalaya.nucleo.contratos import Evento, Gravedad
from atalaya.reglas import cadena
from tests.ayuda import AHORA, contexto

OPCIONES = {"minutos": 15, "pasos": 2, "fantasma": True, "fantasma_ignorar": (), "usuarios_de_confianza": ()}
LAB = {"usuario": "lab", "servicio": "sshd", "clase": "user", "desde": 0}


def entrada(minuto: float, usuario: str = "deploy") -> Evento:
    return Evento("ssh.entrada", AHORA + timedelta(minutes=minuto), "ssh", {"usuario": usuario, "metodo": "password"},
                  pais="ES")


def sesion(minuto: float, usuario: str = "deploy", cambio: str = "abierta") -> Evento:
    cuando = AHORA + timedelta(minutes=minuto)
    return Evento("sistema.sesion", cuando + timedelta(seconds=30), "sesiones", {
        "usuario": usuario, "servicio": "sshd", "clase": "user", "cambio": cambio,
        "desde": cuando.strftime("%Y-%m-%dT%H:%M:%S")})


def paso(minuto: float, n: int = 0) -> Evento:
    return Evento("sistema.fichero", AHORA + timedelta(minutes=minuto), "foto",
                  {"ruta": f"/etc/cron.d/p{n}", "cambio": "aparecido"})


def usuario_nuevo(minuto: float, nombre: str = "soporte") -> Evento:
    return Evento("sistema.usuario", AHORA + timedelta(minutes=minuto), "foto",
                  {"usuario": nombre, "cambio": "nuevo", "detalle": "uid 1001, shell"})


def evaluar(eventos, recientes=(), opciones=None, conectados=(LAB,), arranque=None):
    ctx = dataclasses.replace(contexto(), recientes=tuple(recientes), conectados=conectados, arranque=arranque)
    return list(cadena.evaluar(list(eventos), {**OPCIONES, **(opciones or {})}, ctx))


def de_tipo(avisos, tipo):
    return [a for a in avisos if a.tipo == tipo]


class EsPaso(unittest.TestCase):
    def test_que_es_un_paso(self):
        si = [
            usuario_nuevo(0),
            Evento("sistema.usuario", AHORA, "foto", {"usuario": "www-data", "cambio": "uid"}),
            Evento("sistema.usuario", AHORA, "foto", {"usuario": "www-data", "cambio": "shell"}),
            Evento("sistema.grupo", AHORA, "foto", {"grupo": "sudo", "usuario": "x", "cambio": "entra"}),
            Evento("sistema.clave", AHORA, "foto", {"usuario": "x", "fichero": "authorized_keys", "cambio": "nueva"}),
            Evento("sistema.clave", AHORA, "foto",
                   {"usuario": "x", "fichero": "authorized_keys", "cambio": "cambiada"}),
            paso(0),
            Evento("sistema.puerto", AHORA, "foto", {"protocolo": "tcp", "puerto": 4444, "ambito": "red",
                                                     "cambio": "abierto"}),
            Evento("sistema.nftables", AHORA, "foto", {"tabla": "inet filter", "cambio": "cambiada"}),
            Evento("sistema.nftables", AHORA, "foto", {"tabla": "inet filter", "cambio": "borrada"}),
            Evento("fail2ban.estado", AHORA, "fail2ban", {"cambio": "para"}),
        ]
        no = [
            Evento("sistema.usuario", AHORA, "foto", {"usuario": "x", "cambio": "borrado"}),
            Evento("sistema.grupo", AHORA, "foto", {"grupo": "sudo", "usuario": "x", "cambio": "sale"}),
            Evento("sistema.clave", AHORA, "foto", {"usuario": "x", "fichero": "authorized_keys", "cambio": "borrada"}),
            Evento("sistema.puerto", AHORA, "foto", {"protocolo": "tcp", "puerto": 25, "ambito": "local",
                                                     "cambio": "abierto"}),
            Evento("sistema.puerto", AHORA, "foto", {"protocolo": "tcp", "puerto": 22, "ambito": "red",
                                                     "cambio": "cerrado"}),
            Evento("sistema.nftables", AHORA, "foto", {"tabla": "inet filter", "cambio": "nueva"}),
            Evento("fail2ban.estado", AHORA, "fail2ban", {"cambio": "arranca"}),
            entrada(0),
        ]
        for evento in si:
            with self.subTest(si=dict(evento.datos)):
                self.assertTrue(cadena.es_paso(evento))
        for evento in no:
            with self.subTest(no=dict(evento.datos)):
                self.assertFalse(cadena.es_paso(evento))

    def test_lo_de_apt_no_es_paso(self):
        de_apt = Evento("sistema.fichero", AHORA, "foto", {"ruta": "/etc/pam.d/sshd", "cambio": "cambiado", "apt": 1})
        apt = Evento("sistema.apt", AHORA, "sesiones", {"ultima": "x"})
        self.assertFalse(cadena.es_paso(de_apt, [apt]))
        self.assertTrue(cadena.es_paso(de_apt))  # con la marca, pero apt no estaba trabajando
        permisos = Evento("sistema.fichero", AHORA, "foto", {"ruta": "/etc/pam.d/sshd", "cambio": "permisos", "apt": 1})
        self.assertTrue(cadena.es_paso(permisos, [apt]))  # el contenido es el de apt, pero los permisos no
        self.assertEqual(evaluar([entrada(0), apt, de_apt, Evento("sistema.fichero", AHORA + timedelta(minutes=1), "foto",
                                                              {"ruta": "/etc/pam.d/su", "cambio": "cambiado",
                                                               "apt": 1})]), [])


def fichero(minuto: float, ruta: str, cambio: str = "cambiado") -> Evento:
    return Evento("sistema.fichero", AHORA + timedelta(minutes=minuto), "foto", {"ruta": ruta, "cambio": cambio})


class PasosDeVerdad(unittest.TestCase):
    """Lo comprobado en el laboratorio: borrar una cuenta no es quedarse, y crearla no cuenta cada fichero dos veces."""

    def test_borrar_un_usuario_no_es_cadena(self):
        borrado = Evento("sistema.usuario", AHORA + timedelta(minutes=1), "foto",
                         {"usuario": "soporte", "cambio": "borrado"})
        limpieza = [entrada(0), borrado] + [fichero(1, r) for r in ("/etc/passwd", "/etc/shadow", "/etc/group",
                                                                     "/etc/gshadow")]
        limpieza += [fichero(1, f"~soporte/{n}", "desaparecido") for n in (".bashrc", ".profile", ".bash_logout")]
        self.assertEqual(evaluar(limpieza), [])
        self.assertEqual(evaluar(limpieza[1:], conectados=()), [])  # ni fantasma

    def test_los_ficheros_de_cuentas_no_cuentan_dos_veces(self):
        crear = [entrada(0), usuario_nuevo(1)] + [fichero(1, r) for r in ("/etc/passwd", "/etc/shadow", "/etc/group",
                                                                          "/etc/gshadow")]
        self.assertEqual(evaluar(crear), [])  # un solo paso: el usuario nuevo

    def test_un_cambio_de_cuentas_sin_explicar_si_es_paso(self):
        # La contraseña de root escrita a mano en /etc/passwd no da evento de usuario: es un paso.
        (aviso,) = evaluar([entrada(0), fichero(1, "/etc/passwd"), paso(2, 1)])
        self.assertIn("Ha cambiado /etc/passwd", aviso.cuerpo)
        permisos = Evento("sistema.fichero", AHORA + timedelta(minutes=1), "foto",
                          {"ruta": "/etc/shadow", "cambio": "permisos", "detalle": "dueño y permisos: 0 0640 → 0 0666"})
        (aviso,) = evaluar([entrada(0), usuario_nuevo(1), permisos])  # unos permisos así no los explica nadie
        self.assertIn("2 pasos", aviso.titulo)

    def test_cambiar_la_contrasena_de_root_si_es_paso(self):
        self.assertTrue(cadena.es_paso(fichero(1, "/etc/shadow")))
        (aviso,) = evaluar([entrada(0), fichero(1, "/etc/shadow"), paso(2, 1)])
        self.assertIn("Ha cambiado /etc/shadow", aviso.cuerpo)


class Cadena(unittest.TestCase):
    def test_entrada_y_tres_pasos_en_cuatro_minutos(self):
        eventos = [entrada(0), sesion(0), usuario_nuevo(1),
                   Evento("sistema.grupo", AHORA + timedelta(minutes=2), "foto",
                          {"grupo": "sudo", "usuario": "soporte", "cambio": "entra"}),
                   Evento("sistema.clave", AHORA + timedelta(minutes=4), "foto",
                          {"usuario": "soporte", "fichero": "authorized_keys", "cambio": "nueva"})]
        (aviso,) = evaluar(eventos)
        self.assertEqual((aviso.tipo, aviso.gravedad, aviso.repetir), ("cadena.ataque", Gravedad.CRITICO, 7200))
        self.assertEqual(aviso.titulo, "Posible ataque en marcha: entrada de deploy y 3 pasos para quedarse en "
                                       "4 minutos")
        lineas = aviso.cuerpo.splitlines()
        self.assertEqual(lineas[0], f"Hora de la entrada: {AHORA.isoformat(timespec='seconds')} "
                                    "(desde España, con contraseña)")
        hora = (AHORA + timedelta(minutes=1)).strftime("%H:%M")
        self.assertEqual(lineas[1], f"- {hora} Usuario nuevo: soporte")
        self.assertIn("- " + (AHORA + timedelta(minutes=2)).strftime("%H:%M") + " soporte ahora está en el grupo sudo",
                      lineas)
        self.assertIn("Este ritmo es el de un programa o un ataque automatizado, no el de una persona.", lineas)
        self.assertTrue(lineas[-1].startswith("Qué hacer ya: corta la sesión (loginctl terminate-session)"))
        self.assertEqual(aviso.clave, f"cadena.ataque:deploy:{int(AHORA.timestamp())}:2")

    def test_una_sesion_sin_entrada_por_ssh_tambien_es_ancla(self):
        (aviso,) = evaluar([sesion(0, "lab"), paso(1, 1), paso(2, 2)])
        self.assertIn("entrada de lab y 2 pasos", aviso.titulo)
        self.assertIn("(sesión sshd)", aviso.cuerpo.splitlines()[0])

    def test_en_un_minuto_en_singular(self):
        (aviso,) = evaluar([entrada(0), paso(0.2, 1), paso(0.5, 2)])
        self.assertTrue(aviso.titulo.endswith("2 pasos para quedarse en 1 minuto"))

    def test_un_paso_solo_no_es_cadena(self):
        self.assertEqual(evaluar([entrada(0), paso(1)]), [])

    def test_los_pasos_repetidos_cuentan_una_vez(self):
        mismo = Evento("sistema.fichero", AHORA + timedelta(minutes=3), "foto",
                       {"ruta": "/etc/cron.d/p0", "cambio": "cambiado"})
        self.assertEqual(evaluar([entrada(0), paso(1), mismo]), [])

    def test_pasos_antes_o_despues_de_la_ventana_no_cuentan(self):
        self.assertEqual(evaluar([paso(-1, 1), entrada(0), paso(1, 2), paso(16, 3)]), [])
        (aviso,) = evaluar([entrada(0), paso(1, 2), paso(15, 3)])
        self.assertIn("2 pasos", aviso.titulo)

    def test_cada_paso_va_con_la_entrada_mas_reciente(self):
        avisos = evaluar([entrada(0, "ana"), paso(1, 1), entrada(2, "deploy"), paso(3, 2), paso(4, 3)])
        (aviso,) = avisos
        self.assertIn("entrada de deploy y 2 pasos", aviso.titulo)

    def test_cadena_entre_varias_pasadas(self):
        (aviso,) = evaluar([paso(5, 2)], recientes=[entrada(0), sesion(0), paso(2, 1)])
        self.assertIn("entrada de deploy y 2 pasos para quedarse en 5 minutos", aviso.titulo)

    def test_vuelve_a_avisar_a_los_cuatro_y_no_a_los_tres(self):
        def clave(n: int) -> str:
            (aviso,) = evaluar([entrada(0)] + [paso(i * 0.1, i) for i in range(n)])
            return aviso.clave

        base = f"cadena.ataque:deploy:{int(AHORA.timestamp())}"
        self.assertEqual([clave(n) for n in (2, 3, 4, 7, 8, 16, 40)],
                         [f"{base}:2", f"{base}:2", f"{base}:4", f"{base}:4", f"{base}:8", f"{base}:16", f"{base}:16"])
        (aviso,) = evaluar([entrada(0)] + [paso(i * 0.1, i) for i in range(3)], opciones={"pasos": 3})
        self.assertTrue(aviso.clave.endswith(":3"))

    def test_cincuenta_pasos_cortan_en_treinta_lineas(self):
        (aviso,) = evaluar([entrada(0)] + [paso(i * 0.1, i) for i in range(50)])
        lineas = aviso.cuerpo.splitlines()
        self.assertEqual(sum(1 for linea in lineas if linea.startswith("- ")), 30)
        self.assertIn("Y 20 más.", lineas)
        self.assertIn("50 pasos", aviso.titulo)

    def test_usuario_de_confianza_no_hace_cadena(self):
        eventos = [entrada(0, "ansible"), sesion(0, "ansible"), usuario_nuevo(1), paso(2)]
        self.assertEqual(evaluar(eventos, opciones={"usuarios_de_confianza": ("ansible",)}), [])
        self.assertEqual(len(evaluar(eventos)), 1)

    def test_dos_entradas_seguidas_del_mismo_usuario_son_una(self):
        (aviso,) = evaluar([entrada(0), entrada(0.5), paso(1, 1), paso(2, 2)])
        self.assertEqual(aviso.clave, f"cadena.ataque:deploy:{int(AHORA.timestamp())}:2")


class Fantasma(unittest.TestCase):
    def test_fantasma_sin_nadie_conectado(self):
        avisos = evaluar([usuario_nuevo(30)], recientes=[paso(-50, 9)], conectados=())
        (aviso,) = avisos
        self.assertEqual((aviso.tipo, aviso.gravedad), ("cadena.fantasma", Gravedad.CRITICO))
        self.assertEqual(aviso.titulo, "Cambio sin nadie conectado: Usuario nuevo: soporte")
        self.assertIn("Lo más probable es que alguien haya entrado por la web o por otro servicio: revisa qué procesos "
                      "corren y qué ha cambiado.", aviso.cuerpo)
        segundos = int((AHORA + timedelta(minutes=30)).timestamp())
        self.assertEqual(aviso.clave, f"cadena.fantasma:{segundos}:sistema.usuario:soporte:nuevo")

    def test_solo_los_pasos_de_esta_pasada(self):
        self.assertEqual(evaluar([], recientes=[usuario_nuevo(0)], conectados=()), [])

    def test_el_fantasma_dice_si_antes_hubo_algo_en_la_web(self):
        def shell(minuto):
            return Evento("web.proceso", AHORA + timedelta(minutes=minuto), "procesos", {
                "servicio": "nginx.service", "usuario": "www-data", "programa": "/usr/bin/dash", "pid": 7,
                "senal": "shell"})

        [aviso] = evaluar([usuario_nuevo(0)], recientes=[shell(-40), shell(-30)], conectados=())
        self.assertIn("A las 11:30 había una shell dentro de nginx.service: lo más probable es que haya entrado por la web.",
                      aviso.cuerpo)
        self.assertNotIn("Lo más probable", aviso.cuerpo)
        en_docker = Evento("web.proceso", AHORA, "procesos", {**shell(0).datos, "servicio": "docker:tienda"})
        [aviso] = evaluar([usuario_nuevo(0)], recientes=[en_docker], conectados=())
        self.assertIn("había una shell dentro del contenedor tienda: lo más probable", aviso.cuerpo)
        [despues] = evaluar([usuario_nuevo(0)], recientes=[shell(1)], conectados=())
        self.assertIn("Lo más probable", despues.cuerpo)

    def test_el_fantasma_dice_si_antes_aparecio_un_php_en_las_subidas(self):
        php = Evento("web.fichero", AHORA - timedelta(minutes=20), "subidas", {
            "ruta": "/srv/a/uploads/x.php", "que": "php", "cambio": "nuevo", "cuando": "2026-12-28T11:35:00", "cuantos": 1})
        [aviso] = evaluar([usuario_nuevo(0)], recientes=[php], conectados=())
        en_docker = Evento("web.fichero", php.momento, "subidas", {**php.datos, "contenedores": "nginx,php"})
        self.assertIn("en las subidas de los contenedores nginx y php (/srv/a/uploads/x.php): lo más probable",
                      evaluar([usuario_nuevo(0)], recientes=[en_docker], conectados=())[0].cuerpo)
        self.assertIn("A las 11:40 se vio un fichero PHP nuevo en las subidas de la web (/srv/a/uploads/x.php): lo más "
                      "probable es que haya entrado por la web.", aviso.cuerpo)
        self.assertNotIn("Lo más probable", aviso.cuerpo)

    def test_no_hay_fantasma_si_hay_alguien_conectado(self):
        self.assertEqual(evaluar([usuario_nuevo(30)]), [])

    def test_no_hay_fantasma_si_no_se_sabe_quien_esta(self):
        self.assertEqual(evaluar([usuario_nuevo(30)], conectados=None), [])

    def test_no_hay_fantasma_con_apt_trabajando(self):
        apt = Evento("sistema.apt", AHORA + timedelta(minutes=20), "sesiones", {"ultima": "x"})
        de_paquete = Evento("sistema.usuario", AHORA + timedelta(minutes=30), "foto",
                            {"usuario": "uuidd", "cambio": "nuevo", "detalle": "uid 999, sin-shell"})
        self.assertEqual(evaluar([de_paquete], recientes=[apt], conectados=()), [])
        self.assertEqual(evaluar([apt, de_paquete], conectados=()), [])
        viejo = Evento("sistema.apt", AHORA, "sesiones", {"ultima": "x"})
        self.assertEqual(len(evaluar([de_paquete], recientes=[viejo], conectados=())), 1)
        # Lo que apt no hace nunca (el crontab de www-data, una clave, un usuario con shell) no lo tapa apt.
        clave = Evento("sistema.clave", AHORA + timedelta(minutes=30), "foto",
                       {"usuario": "root", "fichero": "authorized_keys", "cambio": "nueva"})
        for evento in (fichero(30, "~www-data/crontab", "aparecido"), clave, usuario_nuevo(30)):
            with self.subTest(evento=dict(evento.datos)):
                self.assertEqual(len(evaluar([evento], recientes=[apt], conectados=())), 1)

    def test_no_hay_fantasma_recien_arrancado(self):
        self.assertEqual(evaluar([usuario_nuevo(30)], conectados=(), arranque=AHORA + timedelta(minutes=21)), [])
        self.assertEqual(len(evaluar([usuario_nuevo(30)], conectados=(), arranque=AHORA + timedelta(minutes=20))), 1)

    def test_no_hay_fantasma_si_alguien_acaba_de_salir(self):
        cerrada = sesion(25, "lab", "cerrada")
        self.assertEqual(evaluar([usuario_nuevo(30)], recientes=[cerrada], conectados=()), [])
        self.assertEqual(evaluar([usuario_nuevo(30)], recientes=[entrada(20, "lab")], conectados=()), [])

    def test_fantasma_ignorar(self):
        cambio = Evento("sistema.fichero", AHORA, "foto", {"ruta": "/etc/systemd/system/plesk-x.service",
                                                           "cambio": "cambiado"})
        opciones = {"fantasma_ignorar": ("/etc/systemd/system/plesk-*",)}
        self.assertEqual(evaluar([cambio], opciones=opciones, conectados=()), [])
        self.assertEqual(len(evaluar([cambio], conectados=())), 1)
        self.assertEqual(evaluar([cambio], opciones={"fantasma": False}, conectados=()), [])

    def test_opciones(self):
        for nombre, malo in (("minutos", "4"), ("minutos", "61"), ("pasos", "1"), ("pasos", "11"),
                             ("usuarios_de_confianza", "Ansible"), ("fantasma_ignorar", "relativa/*")):
            with self.subTest(nombre=nombre, malo=malo), self.assertRaises(ValueError):
                cadena.OPCIONES[nombre].tipo.convertir(malo)
        self.assertEqual(cadena.OPCIONES["fantasma_ignorar"].tipo.convertir("/etc/x/*, ~lab/.bashrc"),
                         ("/etc/x/*", "~lab/.bashrc"))


class DeLaRevision(unittest.TestCase):
    def test_un_adduser_no_es_una_cadena(self):
        skel = [fichero(1, f"~bob/{n}", "aparecido") for n in (".bashrc", ".profile", ".bash_logout")]
        self.assertEqual(evaluar([entrada(0), usuario_nuevo(1, "bob"), *skel]), [])

    def test_instalar_un_paquete_a_mano_no_es_una_cadena(self):
        def a_los_dos(tipo: str, **datos) -> Evento:
            return Evento(tipo, AHORA + timedelta(minutes=2), "foto", datos)

        apt = Evento("sistema.apt", AHORA + timedelta(minutes=2), "sesiones", {"ultima": "x"})
        eventos = [entrada(0), apt,
                   a_los_dos("sistema.usuario", usuario="mysql", cambio="nuevo", detalle="uid 110, sin-shell"),
                   a_los_dos("sistema.puerto", protocolo="tcp", puerto=80, ambito="red", cambio="abierto"),
                   a_los_dos("sistema.fichero", ruta="/etc/systemd/system/multi-user.target.wants/nginx.service",
                             cambio="aparecido", detalle="enlace: /usr/lib/systemd/system/nginx.service"),
                   a_los_dos("sistema.fichero", ruta="/etc/cron.d/php", cambio="aparecido", apt=1)]
        self.assertEqual(evaluar(eventos), [])

    def test_una_conexion_por_paso_no_esquiva_la_cadena(self):
        (aviso,) = evaluar([entrada(0), paso(1, 1), entrada(2), paso(3, 2), entrada(4), paso(5, 3)])
        self.assertIn("entrada de deploy y 3 pasos", aviso.titulo)

    def test_no_se_repite_al_caducar_la_primera_entrada(self):
        self.assertEqual(evaluar([], recientes=[paso(1, 1), entrada(2), paso(3, 2), entrada(4), paso(5, 3)]), [])

    def test_ansible_con_el_administrador_dentro(self):
        eventos = [entrada(0, "admin"), entrada(5, "ansible"), paso(6, 1), paso(6, 2), paso(6, 3)]
        # Los pasos pueden ser de cualquiera de los dos: callar dejaría que un atacante se escondiera detrás de Ansible.
        (aviso,) = evaluar(eventos, opciones={"usuarios_de_confianza": ("ansible",)})
        self.assertIn("entrada de admin y 3 pasos", aviso.titulo)
        self.assertIn("ansible, de confianza, también había entrado: los pasos pueden ser suyos.", aviso.cuerpo)
        # Con Ansible dentro antes que él, el último en entrar es él: sin esa duda.
        (otro,) = evaluar([entrada(0, "ansible"), entrada(5, "admin"), paso(6, 1), paso(6, 2)],
                          opciones={"usuarios_de_confianza": ("ansible",)})
        self.assertNotIn("de confianza", otro.cuerpo)

    def test_mil_unidades_de_un_usuario_son_un_paso_y_un_fantasma(self):
        muchas = [fichero(1, f"~ana/.config/systemd/user/u{i}.service", "aparecido") for i in range(1000)]
        self.assertEqual(evaluar([entrada(0), *muchas]), [])
        (aviso,) = evaluar(muchas, conectados=())
        self.assertEqual(aviso.clave, "cadena.fantasma:sistema.fichero:~ana/.config/systemd/user")



def docker(minuto: float, puerto: int = 8099, cambio: str = "publicado", ambito: str = "red") -> Evento:
    return Evento("sistema.docker", AHORA + timedelta(minutes=minuto), "foto",
                  {"que": "puerto", "protocolo": "tcp", "puerto": puerto, "ambito": ambito, "cambio": cambio})


def escucha(minuto: float, puerto: int = 8099) -> Evento:
    return Evento("sistema.puerto", AHORA + timedelta(minutes=minuto), "foto",
                  {"protocolo": "tcp", "puerto": puerto, "ambito": "red", "cambio": "abierto"})


def reglas_de_docker(minuto: float) -> Evento:
    return Evento("sistema.docker", AHORA + timedelta(minutes=minuto), "foto", {"que": "reglas", "cambio": "cambiadas"})


class Docker(unittest.TestCase):
    """Desplegar con Docker no es una cadena, pero sí un paso (ADR 0025)."""

    def test_que_es_un_paso(self):
        self.assertTrue(cadena.es_paso(docker(0)))
        for evento in (docker(0, ambito="local"), docker(0, cambio="retirado"), reglas_de_docker(0)):
            self.assertFalse(cadena.es_paso(evento))

    def test_un_despliegue_de_tres_puertos_no_es_cadena(self):
        puertos = (8097, 8098, 8099)
        despliegue = [entrada(0), reglas_de_docker(1), *(docker(1, p) for p in puertos),
                      *(escucha(1, p) for p in puertos)]
        self.assertEqual(evaluar(despliegue), [])

    def test_repartido_en_dos_fotos_en_los_dos_ordenes(self):
        self.assertEqual(evaluar([escucha(2)], recientes=[entrada(0), docker(1)]), [])
        self.assertEqual(evaluar([docker(2)], recientes=[entrada(0), escucha(1)]), [])

    def test_con_otro_paso_si_es_cadena(self):
        regla = Evento("sistema.nftables", AHORA + timedelta(minutes=2), "foto",
                       {"tabla": "ip filter", "cambio": "cambiada"})
        for otro in (usuario_nuevo(2), regla, escucha(2, 4444)):
            with self.subTest(otro=otro.tipo):
                (aviso,) = evaluar([entrada(0), docker(1, 80), escucha(1, 80), docker(1), escucha(1), otro])
                self.assertIs(aviso.gravedad, Gravedad.CRITICO)
                self.assertIn("2 pasos", aviso.titulo)

    def test_un_contenedor_que_se_vuelve_a_crear_sin_nadie_no_es_fantasma(self):
        for recientes, eventos in (([docker(-5, cambio="retirado")], [docker(0), escucha(0)]),
                                   ([docker(-14, cambio="retirado"), docker(-1)], [escucha(0)]),
                                   ([docker(-5, cambio="retirado")], [escucha(0)])):  # la regla, en la siguiente foto
            self.assertEqual(evaluar(eventos, recientes=recientes, conectados=()), [])

    def test_un_puerto_nuevo_sin_nadie_es_un_fantasma_y_solo_uno(self):
        casos = (
            ([], [escucha(0), docker(0), docker(0, 80)]),
            ([docker(-5, cambio="retirado")], [docker(0), docker(0, 80)]),        # uno vuelve y el otro es nuevo
            ([docker(-16, cambio="retirado")], [docker(0)]),                      # hace demasiado
            ([docker(-5, cambio="retirado", ambito="local")], [docker(0)]),       # antes no se veía desde fuera
        )
        for recientes, eventos in casos:
            with self.subTest(recientes=recientes):
                (aviso,) = evaluar(eventos, recientes=recientes, conectados=())
                self.assertEqual(aviso.tipo, "cadena.fantasma")
                self.assertIn("Docker ha publicado el puerto tcp", aviso.titulo)

    def test_lo_demas_de_docker_sin_nadie_no_es_fantasma(self):
        self.assertEqual(evaluar([reglas_de_docker(0), docker(0, ambito="local"), docker(0, 80, "retirado")],
                                 conectados=()), [])


if __name__ == "__main__":
    unittest.main()
