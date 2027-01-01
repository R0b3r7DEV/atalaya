import json
import os
from datetime import timedelta

from atalaya import simulacion as s
from atalaya.analizador import estado as estados
from atalaya.analizador import lotes
from atalaya.nucleo.contratos import contiene_ip
from atalaya.nucleo.ficheros import FicheroInseguro
from atalaya.recolector import seguir
from tests.ayuda import AHORA, AL_DIA, ConCarpeta, al_dia
from tests.recolector.test_journald import ConJournalctl

ENTRADA = "2026-12-28T11:58:01+01:00 h sshd-session[1]: Accepted password for lab from 203.0.113.7 port 1 ssh2\n"
FALLO = "2026-12-28T11:59:20+01:00 h sshd-session[3]: Failed password for root from 198.51.100.9 port 3 ssh2\n"
FOTO = b"foto 1\nusuario root 0 0 shell\n"
SIN_VIGILAR = {"cosas": [{"que": "programa", "ruta": "/opt/a", "version": "", "detalle": ""}], "cuantas": 1}
SESIONES = {"lista": [{"usuario": "lab", "servicio": "sshd", "clase": "user", "tipo": "tty", "desde": 100}],
            "apt": 0, "arranque": 50}
MEDIDAS = {"carga": (0.1, 0.2, 0.3), "nucleos": 2, "discos": [{"punto": "/", "uso": 40}]}


def arbol(carpeta: str) -> dict:
    """Cada fichero con su tamaño y su fecha: para ver que no se ha escrito nada."""
    salida = {}
    for raiz, _, ficheros in os.walk(carpeta):
        for nombre in ficheros:
            info = os.lstat(os.path.join(raiz, nombre))
            salida[os.path.join(raiz, nombre)] = (info.st_size, info.st_mtime_ns)
    return salida


WEB = {"servicios": ["nginx.service"], "usuarios": ["www-data"], "conexiones": [], "procesos": [
    {"servicio": "nginx.service", "usuario": "www-data", "programa": "/usr/bin/dash", "pid": 7, "senal": "shell"}]}


SUBIDAS = {"carpetas": ["/srv/a/uploads"], "cuantas_carpetas": 1, "cuantos": 1, "cuantos_enlaces": 0, "parcial": False, "sin_ver": [],
           "ficheros": [{"ruta": "/srv/a/uploads/x.php", "que": "php", "huella": "", "cambio": 1}]}


class LeerFinal(ConCarpeta):
    def test_las_ultimas_lineas_enteras_y_sin_enlaces(self):
        ruta = self.escribir("log/a.log", "uno\ndos\ntres\ncua")
        self.assertEqual(seguir.leer_final(ruta, 100), (b"uno\ndos\ntres\n", []))
        self.assertEqual(seguir.leer_final(ruta, 9), (b"tres\n", ["cortado"]))  # «dos» quedaba a medias
        os.symlink(ruta, os.path.join(self.carpeta, "log", "enlace.log"))
        with self.assertRaises(FicheroInseguro):
            seguir.leer_final(os.path.join(self.carpeta, "log", "enlace.log"), 100)


class Leer(ConJournalctl):
    def test_lee_sin_cursor_ni_posicion_y_no_escribe_nada(self):
        log = self.escribir("log/auth.log", ENTRADA + FALLO)
        self.escribir("conf/atalaya.conf", (
            f"[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = {log}\n"
            "[entrada.kern]\ntipo = journald\nfuente = nftables\nunidad = kernel\n"
        ))
        self.registros(["atalaya: IN=eth0 SRC=198.51.100.9 DST=192.0.2.1 PROTO=TCP DPT=23"])
        antes = arbol(self.carpeta)
        pedidas = []

        def foto(ignorar, apt=None):
            pedidas.append(apt)
            return FOTO

        leido, lote = s.leer(os.path.join(self.carpeta, "conf"), 24, AHORA, self.journalctl,
                             foto, lambda: dict(MEDIDAS), self.yo, self.carpeta, (self.carpeta,),
                             al_dia(), lambda: [{"unidad": "nginx.service", "ficheros": ["libc.so.6"]}],
                             lambda: (SIN_VIGILAR, []), lambda: dict(SESIONES), lambda: {"/etc/pam.d/sshd": ""},
                             lambda web: WEB, lambda extra, ignorar: (SUBIDAS, []))
        self.assertEqual(pedidas, [{"/etc/pam.d/sshd": ""}])  # la foto, con lo que dejó apt (ADR 0020)
        self.assertEqual((lote.sesiones, leido.conectados), (SESIONES, "1 sesión"))
        self.assertEqual([e[0] for e in leido.entradas], ["kern", "ssh"])  # por orden de nombre
        self.assertEqual(lote.entradas["ssh"][1], (ENTRADA + FALLO).encode())
        llamada = self.llamadas()[0]
        self.assertIn(f"--since=@{int((AHORA - timedelta(hours=24)).timestamp())}", llamada)
        self.assertNotIn("--cursor-file", llamada)
        self.assertEqual((lote.foto, lote.medidas["carga"], leido.problemas), (FOTO, [0.1, 0.2, 0.3], []))
        self.assertEqual((lote.medidas["actualizaciones"], leido.actualizaciones), (AL_DIA, True))
        self.assertEqual((lote.medidas["sin_vigilar"], leido.sin_vigilar), (SIN_VIGILAR, True))
        nginx = [{"unidad": "nginx.service", "ficheros": ["libc.so.6"]}]
        self.assertEqual((lote.servicios, leido.servicios), (nginx, True))
        self.assertEqual((lote.web, leido.web), (WEB, "nginx.service"))
        self.assertEqual({c: v for c, v in lote.subidas.items() if c != "ajustes"}, SUBIDAS)
        self.assertEqual(leido.subidas, "1, con 1 fichero que puede ejecutar código: /srv/a/uploads/x.php")
        despues = arbol(self.carpeta)
        despues.pop(os.path.join(self.bin, "llamadas.txt"))  # lo apunta el journalctl de mentira
        self.assertEqual(despues, antes)

    def test_si_la_busqueda_falla_lo_dice(self):
        self.escribir("conf/atalaya.conf", "[foto]\nactiva = no\n")
        fallo = "software sin vigilar: la búsqueda como nobody no ha funcionado"
        leido, lote = s.leer(os.path.join(self.carpeta, "conf"), 24, AHORA, self.journalctl, None,
                             lambda: dict(MEDIDAS), self.yo, self.carpeta, (self.carpeta,), al_dia(), lambda: [],
                             lambda: (None, [fallo]), hacer_subidas=lambda *_: (None, ["subidas"]))
        self.assertEqual((leido.subidas, lote.subidas), ("no se sabe", None))
        self.assertEqual((leido.sin_vigilar, "sin_vigilar" in lote.medidas), (False, False))
        self.assertEqual((lote.sesiones, leido.conectados), (None, "no se mira (sin foto)"))
        self.assertIn(fallo, leido.problemas)

    def test_la_web_que_no_se_mira_o_falla(self):
        def roto(web):
            raise OSError("sin /proc")

        base = "[foto]\nactiva = no\n[medidas]\nactiva = no\n"
        for texto, hacer, dice, problemas in (
            (base, lambda web: {**WEB, "servicios": []}, "no hay ninguno", 0),
            (base, lambda web: {**WEB, "servicios": ["nginx.service", "docker:tienda"]}, "nginx.service, contenedor tienda", 0),
            (base + "[web]\nactiva = no\n", roto, "no se mira", 0), (base, roto, "no se sabe", 1)):
            self.escribir("conf/atalaya.conf", texto)
            leido, _ = s.leer(os.path.join(self.carpeta, "conf"), 24, AHORA, self.journalctl, None, None, self.yo,
                              self.carpeta, (self.carpeta,), hacer_web=hacer, hacer_subidas=lambda *_: (SUBIDAS, []))
            with self.subTest(dice=dice):
                self.assertEqual((leido.web, len(leido.problemas)), (dice, problemas))

    def test_lo_que_no_se_puede_leer_es_un_problema(self):
        self.escribir("conf/atalaya.conf", (
            f"[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = {self.carpeta}/log/no.log\n"
            "[foto]\nactiva = no\n[medidas]\nactiva = no\n"
        ))
        leido, lote = s.leer(os.path.join(self.carpeta, "conf"), 24, AHORA, self.journalctl, None, None,
                             self.yo, self.carpeta, (self.carpeta,), hacer_subidas=lambda *_: (SUBIDAS, []))
        self.assertEqual(len(leido.problemas), 1)
        self.assertEqual(lote.problemas, leido.problemas)  # el analizador avisa de ellos, como en una pasada
        self.assertIsNone(lote.foto)


class ComoAtalaya(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.datos = os.path.join(self.carpeta, "datos")
        for nombre in ("analizador", "salida"):
            os.makedirs(os.path.join(self.datos, nombre), mode=0o700)
        self.escribir("conf/atalaya.conf",
                      "[entrada.ssh]\ntipo = journald\nfuente = ssh_authlog\nunidad = ssh.service\n")

    def simular(self, lineas: str, horas: int = 24, ahora=AHORA, foto=None) -> dict:
        lote = lotes.Lote("simulacion", ahora, {"ssh": ("ssh_authlog", lineas.encode(), [])}, foto=foto)
        datos = s.como_atalaya(os.path.join(self.carpeta, "conf"), self.datos, lote, horas, ahora, self.yo,
                               self.carpeta)
        self.assertFalse(contiene_ip(datos.decode()))  # R16: ni en la respuesta del hijo
        respuesta = s.leer_respuesta(datos)
        self.assertIsNotNone(respuesta)
        return respuesta

    def test_dice_que_avisaria_sin_guardar_ni_dejar_nada(self):
        antes = arbol(self.datos)
        respuesta = self.simular(ENTRADA + FALLO)
        self.assertEqual(respuesta["eventos"], {"ssh": 2})
        self.assertEqual([(clase, a.gravedad.value) for clase, a in respuesta["avisos"]], [("aviso", "critico")])
        self.assertIn("ssh_entrada", [nombre for nombre, _ in respuesta["reglas"]])
        self.assertEqual((respuesta["estado"], respuesta["foto"]), ("ausente", "no"))
        self.assertEqual(arbol(self.datos), antes)  # ni estado ni mensajes

    def test_con_el_estado_de_verdad_frena_lo_ya_mandado(self):
        estado = json.loads(json.dumps(estados.VACIO))
        estado["foto"] = FOTO.decode()
        self.escribir("datos/analizador/estado.json", json.dumps(estado), 0o600)
        primera = self.simular(ENTRADA, foto=FOTO + b"usuario intruso 0 0 shell\n")
        self.assertEqual((primera["estado"], primera["foto"]), ("bien", "comparada"))
        self.assertIn("sistema.", " ".join(a.tipo for _, a in primera["avisos"]))  # la foto ha cambiado
        guardado = os.path.join(self.datos, "analizador", "estado.json")
        with open(guardado, encoding="utf-8") as fichero:
            self.assertEqual(json.load(fichero), estado)  # la copia no se guarda

    def test_solo_las_ultimas_horas(self):
        respuesta = self.simular(ENTRADA + FALLO, horas=1, ahora=AHORA + timedelta(hours=2))
        self.assertEqual((respuesta["eventos"], respuesta["avisos"]), ({"ssh": 0}, []))

    def test_configuracion_mala(self):
        self.escribir("conf/atalaya.conf", "[entrada.ssh]\ntipo = journald\nfuente = no_existe\nunidad = a\n")
        respuesta = self.simular("")
        self.assertTrue(respuesta["config"])
        lineas, codigo = s.informe(s.Leido(), respuesta, 24, self.datos)
        self.assertEqual(codigo, 2)


class LeerRespuesta(ComoAtalaya):
    def test_lo_que_no_cuadra_no_vale(self):
        buena = json.loads(s.como_atalaya(
            os.path.join(self.carpeta, "conf"), self.datos,
            lotes.Lote("simulacion", AHORA, {"ssh": ("ssh_authlog", ENTRADA.encode(), [])}), 24, AHORA, self.yo,
            self.carpeta,
        ))
        self.assertIsNotNone(s.leer_respuesta(json.dumps(buena).encode()))
        self.assertIsNone(s.leer_respuesta(None))
        self.assertIsNone(s.leer_respuesta(b"no es json"))
        for cambio in (
            lambda r: r.pop("avisos"),
            lambda r: r.update(otra=1),
            lambda r: r.update(estado="raro"),
            lambda r: r.update(frenados=-1),
            lambda r: r.update(frenados=True),
            lambda r: r["avisos"][0].update(clase="otra"),
            lambda r: r["avisos"][0].update(gravedad="enorme"),
            lambda r: r["avisos"][0].update(cuerpo="Desde 198.51.100.9"),  # una IP: el contrato la rechaza (R16)
            lambda r: r["eventos"].update(ssh="mucho"),
            lambda r: r.update(problemas=["x"] * (s.MAXIMO_TEXTOS + 1)),
        ):
            mala = json.loads(json.dumps(buena))
            cambio(mala)
            self.assertIsNone(s.leer_respuesta(json.dumps(mala).encode()))

    def test_el_informe_sale_limpio(self):
        respuesta = self.simular(ENTRADA)
        respuesta["problemas"] = ["algo \x1b[2J raro"]
        leido = s.Leido([("ssh", "journald", "unidad ssh.service\x1b[31m", "ssh_authlog", 120)])
        lineas, codigo = s.informe(leido, respuesta, 24, self.datos)
        texto = "\n".join(lineas)
        self.assertEqual(codigo, 1)
        self.assertNotIn("\x1b", texto)
        self.assertIn("ssh: journald, unidad ssh.service [31m, fuente ssh_authlog: 120 bytes y 1 evento.", texto)
        self.assertIn("[critico]", texto)
        self.assertIn("No hay correo configurado: se quedarían en", texto)
        self.assertIn("Irían por correo a yo@ejemplo.org.",
                      s.informe(leido, respuesta, 24, self.datos, ["yo@ejemplo.org"])[0])
        self.assertIn("  quién está conectado: no se mira (sin foto).", texto)
        self.assertEqual(s.informe(leido, None, 24, self.datos)[1], 2)  # el hijo no ha contestado bien

    def test_una_simulacion_con_sesiones_puede_ver_una_cadena(self):
        # 24 horas de registros de una vez: la entrada y los pasos llegan en el mismo lote (ADR 0020).
        nueva = FOTO + b"usuario soporte 1001 1001 shell\ngrupo sudo 27 soporte\n"
        estado = json.loads(json.dumps(estados.VACIO))
        estado["foto"] = FOTO.decode() + "grupo sudo 27\n"
        self.escribir("datos/analizador/estado.json", json.dumps(estado), 0o600)
        lote = lotes.Lote("simulacion", AHORA + timedelta(minutes=2), {"ssh": ("ssh_authlog", ENTRADA.encode(), [])},
                          foto=nueva, sesiones=dict(SESIONES))
        datos = s.como_atalaya(os.path.join(self.carpeta, "conf"), self.datos, lote, 24, AHORA + timedelta(minutes=2),
                               self.yo, self.carpeta)
        tipos = [a.tipo for _, a in s.leer_respuesta(datos)["avisos"]]
        self.assertIn("cadena.ataque", tipos)
