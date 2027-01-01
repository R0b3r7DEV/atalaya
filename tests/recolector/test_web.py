import ipaddress
import os
import shutil
import sys

from atalaya.recolector import web
from atalaya.recolector.ajustes import Web
from tests.ayuda import ConCarpeta

FPM = "0::/system.slice/php8.4-fpm.service\n"
NGINX = "0::/system.slice/nginx.service\n"
APP = "0::/system.slice/app.service\n"
CUENTAS = {0: "root", 33: "www-data", 1000: "deploy", 1001: "tienda"}
# Una dirección pública de verdad (el DNS de Google): las de documentación no cuentan como públicas.
PUBLICA, PUBLICA6 = "8.8.8.8", "2001:4860:4860::8888"


def punta(ip: str, puerto: int) -> str:
    """Una dirección como la escribe el núcleo: cada 4 bytes, en el orden de la máquina."""
    crudo = ipaddress.ip_address(ip).packed
    grupos = [int.from_bytes(crudo[i:i + 4], sys.byteorder) for i in range(0, len(crudo), 4)]
    return "".join(f"{grupo:08X}" for grupo in grupos) + f":{puerto:04X}"


def conexion(remota: str, puerto: int, uid: int = 33, estado: str = "01", local: int = 50000,
             desde: str = "192.0.2.1") -> str:
    return (f"   0: {punta(desde, local)} {punta(remota, puerto)} {estado} 00000000:00000000 00:00000000 00000000 "
            f"{uid:5d}        0 12345 1 0000000000000000 20 4 30 10 -1\n")


class ConProc(ConCarpeta):
    def setUp(self):
        super().setUp()
        self.proc = os.path.join(self.carpeta, "proc")
        self.esperas = []
        self.al_esperar = lambda: None
        self.principales = {}  # servicio -> su proceso principal, según systemd
        self.preguntas = []
        os.makedirs(self.proc)

    def proceso(self, pid, exe, cgroup=FPM, uid=33, padre=100, inicio=5000, nombre="x"):
        base = os.path.join(self.proc, str(pid))
        shutil.rmtree(base, ignore_errors=True)
        self.escribir(f"proc/{pid}/cgroup", cgroup)
        self.escribir(f"proc/{pid}/stat", f"{pid} ({nombre}) S {padre} " + "0 " * 17 + f"{inicio} 0 0\n")
        self.escribir(f"proc/{pid}/status", f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t33\t33\t33\t33\n")
        os.symlink(exe, os.path.join(base, "exe"))

    def red(self, pid, tcp="", tcp6=""):
        cabecera = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        self.escribir(f"proc/{pid}/net/tcp", cabecera + tcp)
        self.escribir(f"proc/{pid}/net/tcp6", cabecera + tcp6)

    def quitar(self, pid):
        shutil.rmtree(os.path.join(self.proc, str(pid)))

    def fpm(self):
        self.proceso(100, "/usr/sbin/php-fpm8.4", uid=0, padre=1, inicio=1000)
        self.proceso(101, "/usr/sbin/php-fpm8.4", inicio=1001)
        self.principales["php8.4-fpm.service"] = 100

    def mirar(self, **opciones):
        def esperar(segundos):
            self.esperas.append(segundos)
            self.al_esperar()

        def principales(servicios):
            self.preguntas.append(servicios)
            return self.principales

        return web.mirar(Web(**opciones), self.proc, esperar, lambda uid: CUENTAS.get(uid, f"uid{uid}"), principales)

    def senales(self, **opciones):
        return [(p["programa"], p["senal"]) for p in self.mirar(**opciones)["procesos"]]


class Servicios(ConProc):
    def test_una_web_sana(self):
        self.fpm()
        self.proceso(200, "/usr/sbin/nginx", NGINX, uid=0, padre=1)
        self.proceso(201, "/usr/sbin/nginx", NGINX, padre=200)
        self.proceso(300, "/usr/bin/bash", "0::/system.slice/ssh.service\n", padre=1)
        self.red(100, conexion(PUBLICA, 443))
        self.assertEqual(self.mirar(), {
            "servicios": ["nginx.service", "php8.4-fpm.service"], "usuarios": ["www-data"], "procesos": [],
            "conexiones": [],
        })
        self.assertEqual(self.esperas, [])  # sin nada raro, no espera

    def test_todos_los_servidores_web(self):
        for n, programa in enumerate(("nginx", "apache2", "httpd", "php-fpm", "php-fpm8.2", "caddy", "lighttpd",
                                      "openresty", "frankenphp")):
            self.proceso(100 + n, f"/usr/sbin/{programa}", f"0::/system.slice/w{n}.service\n", padre=1)
        self.assertEqual(self.mirar()["servicios"], [f"w{n}.service" for n in range(9)])

    def test_plesk_y_un_nginx_recien_actualizado(self):
        self.proceso(100, "/opt/plesk/php/8.3/sbin/php-fpm", "0::/system.slice/plesk-php83-fpm.service\n", padre=1)
        self.proceso(200, "/usr/sbin/nginx (deleted)", NGINX, padre=1)
        resultado = self.mirar()
        self.assertEqual(resultado["servicios"], ["nginx.service", "plesk-php83-fpm.service"])
        self.assertEqual(resultado["procesos"], [])

    def test_quien_lanza_nginx_un_momento_no_es_una_web(self):
        self.proceso(400, "/usr/bin/python3.13", "0::/system.slice/certbot.service\n", uid=0, padre=1)
        self.proceso(401, "/usr/sbin/nginx", "0::/system.slice/certbot.service\n", uid=0, padre=400)
        self.assertEqual(self.mirar(), web.NADA)

    def test_un_nginx_lanzado_desde_cron_no_hace_web_a_cron(self):
        """Si no, cualquiera con un crontab podría hacer pasar las copias de root por un intruso."""
        cron = "0::/system.slice/cron.service\n"
        self.proceso(50, "/usr/sbin/cron", cron, uid=0, padre=1)
        self.proceso(600, "/home/deploy/nginx", cron, uid=1000, padre=1)
        self.proceso(601, "/usr/sbin/nginx", cron, uid=1000, padre=1)
        self.proceso(700, "/usr/bin/dash", cron, uid=0, padre=50)
        self.principales["cron.service"] = 50
        self.assertEqual(self.mirar(), web.NADA)

    def test_un_servicio_sin_proceso_principal(self):
        """Los de /etc/init.d: systemd no sabe cuál es (0)."""
        self.proceso(200, "/usr/sbin/nginx", NGINX, uid=0, padre=1)
        self.principales["nginx.service"] = 0
        self.assertEqual(self.mirar()["servicios"], ["nginx.service"])

    def test_solo_pregunta_por_los_que_pueden_ser_una_web(self):
        self.proceso(300, "/usr/sbin/sshd", "0::/system.slice/ssh.service\n", padre=1)
        self.mirar()
        self.assertEqual(self.preguntas, [])
        self.fpm()
        self.mirar(servicios=("ssh.service",))
        self.assertEqual(self.preguntas, [["php8.4-fpm.service", "ssh.service"]])

    def test_lo_que_contesta_systemd(self):
        def ejecutar(argumentos):
            self.assertEqual(argumentos[-2:], ["--", "nginx.service"])
            return b"MainPID=812\nId=nginx.service\n"

        self.assertEqual(web.principales(["nginx.service"], ejecutar), {"nginx.service": 812})
        self.assertEqual(web.principales(["nginx.service"], lambda a: b"MainPID=x\nId=nginx.service\n"), {})
        with self.assertRaises(OSError):  # si systemd no contesta se dice, y no se calla
            web.principales(["nginx.service"], lambda a: None)

    def test_ni_contenedores_ni_sesiones(self):
        for n, cgroup in enumerate(("0::/system.slice/docker-abc.scope\n", "1:name=systemd:/nginx.service\n",
                                    "0::/system.slice/docker-abc.scope/system.slice/nginx.service\n",
                                    "0::/system.slice/web.service/libpod-payload-abc\n",
                                    "0::/user.slice/user-1000.slice/user@1000.service/app.slice/nginx.service\n")):
            self.proceso(100 + n, "/usr/sbin/nginx", cgroup, padre=1)
            self.proceso(200 + n, "/usr/bin/dash", cgroup)
        self.assertEqual(self.mirar(), web.NADA)

    def test_una_shell_que_es_lo_mas_antiguo_del_servicio(self):
        self.proceso(90, "/usr/bin/bash", padre=1, inicio=10)
        self.fpm()
        self.assertEqual(self.senales(), [("/usr/bin/bash", "shell")])

    def test_los_usuarios_de_cada_dominio(self):
        self.fpm()
        self.proceso(102, "/usr/sbin/php-fpm8.4", uid=1001)
        self.proceso(103, "/usr/bin/dash", uid=1000)  # el intruso ha pasado a otra cuenta: no es de la web
        self.assertEqual(self.mirar()["usuarios"], ["tienda", "www-data"])

    def test_sin_proc_falla_y_no_calla(self):
        shutil.rmtree(self.proc)
        with self.assertRaises(OSError):
            self.mirar()


class Contenedores(ConProc):
    def test_los_que_hay_en_marcha(self):
        """ADR 0024: los de Docker, por su nombre; de los demás, solo si hay."""
        self.fpm()
        self.assertEqual(web.contenedores_en_marcha(self.proc, self.carpeta), ([], False))
        for cgroup in ("0::/machine.slice/libpod-abc.scope/container\n", "0::/system.slice/w.service/libpod-payload-a\n",
                       "0::/kubepods.slice/cri-containerd-abc.scope\n", f"0::/system.slice/nerdctl-{'a1' * 32}.scope\n",
                       f"0::/user.slice/user-1000.slice/user@1000.service/user.slice/docker-{'a1' * 32}.scope\n"):
            self.proceso(900, "/usr/bin/x", cgroup)
            with self.subTest(cgroup=cgroup):
                self.assertEqual(web.contenedores_en_marcha(self.proc, self.carpeta), ([], True))
        self.proceso(900, "/usr/bin/dockerd", "0::/system.slice/docker.service\n")
        for pid, cual in ((901, "b2"), (902, "b2"), (903, "a1")):
            self.proceso(pid, "/usr/bin/x", f"0::/docker/{cual * 32}\n")
        self.escribir(f"var/lib/docker/containers/{'b2' * 32}/config.v2.json", '{"Name": "/base"}')
        self.assertEqual(web.contenedores_en_marcha(self.proc, self.carpeta), (["a1" * 6, "base"], False))


class Procesos(ConProc):
    def test_una_shell(self):
        self.fpm()
        self.proceso(2841, "/usr/bin/dash", padre=1)  # con setsid cuelga del proceso 1, pero sigue en el servicio
        self.assertEqual(self.mirar()["procesos"], [{
            "servicio": "php8.4-fpm.service", "usuario": "www-data", "programa": "/usr/bin/dash", "pid": 2841,
            "senal": "shell"}])
        self.assertEqual(self.esperas, [10])

    def test_cada_programa(self):
        for nombre, cuenta in (("sh", 1), ("dash", 1), ("bash", 1), ("zsh", 1), ("ksh", 1), ("busybox", 1), ("nc", 1),
                               ("nc.openbsd", 1), ("ncat", 1), ("socat", 1), ("telnet", 1), ("python3.13", 1),
                               ("perl", 1), ("ruby3.3", 1), ("convert", 0), ("sendmail", 0), ("pythonista", 0)):
            self.fpm()
            self.proceso(500, f"/usr/bin/{nombre}")
            with self.subTest(nombre=nombre):
                self.assertEqual(len(self.mirar()["procesos"]), cuenta)

    def test_una_shell_de_un_instante_no_cuenta(self):
        self.fpm()
        self.proceso(500, "/usr/bin/dash")
        self.al_esperar = lambda: self.quitar(500)
        self.assertEqual(self.senales(), [])

    def test_otro_proceso_con_el_mismo_numero(self):
        self.fpm()
        self.proceso(500, "/usr/bin/dash", inicio=5000)
        self.al_esperar = lambda: self.proceso(500, "/usr/bin/dash", inicio=6000)
        self.assertEqual(self.senales(), [])

    def test_una_shell_que_pasa_a_ser_otro_programa(self):
        self.fpm()
        self.proceso(500, "/usr/bin/dash")
        self.al_esperar = lambda: self.proceso(500, "/usr/bin/mariadb-dump")
        self.assertEqual(self.senales(), [])

    def test_carpetas_temporales_y_borrados_sin_esperar(self):
        self.fpm()
        self.proceso(500, "/tmp/kworker")
        self.proceso(501, "/dev/shm/x (deleted)")
        self.proceso(502, "/var/tmp/bash")
        self.proceso(503, "/memfd:a (deleted)")
        self.proceso(504, "/var/www/web/cache/m (deleted)")
        self.proceso(505, "/usr/bin/convert (deleted)")  # actualizado por apt
        self.proceso(506, "/opt/imagen/bin/x (deleted)")
        self.proceso(507, "/usr/local/bin/x (deleted)")
        self.proceso(508, "/tmpx/y")
        self.assertEqual(sorted(self.senales()), [
            ("/dev/shm/x", "temporal"), ("/memfd", "borrado"), ("/tmp/kworker", "temporal"),
            ("/var/tmp/bash", "temporal"), ("/var/www/web/cache/m", "borrado")])
        self.assertEqual(self.esperas, [])

    def test_un_programa_que_se_hace_pasar_por_el_servidor(self):
        self.fpm()
        self.proceso(500, "/tmp/php-fpm")
        self.proceso(501, "/var/www/web/nginx (deleted)")
        self.assertEqual(sorted(self.senales()), [("/tmp/php-fpm", "temporal"), ("/var/www/web/nginx", "borrado")])

    def test_una_shell_actualizada_por_apt(self):
        self.fpm()
        self.proceso(500, "/usr/bin/dash (deleted)")
        self.assertEqual(self.senales(), [("/usr/bin/dash", "shell")])

    def test_nombres_raros_y_con_una_ip(self):
        self.fpm()
        self.proceso(500, "/tmp/a\nb", nombre="a) S 1 (b\n")
        self.proceso(501, "/tmp/192.0.2.7")
        self.proceso(502, "/tmp/" + "a" * 200)
        self.proceso(503, "/tmp/203.0.113.9.elf")
        self.assertEqual({p["programa"] for p in self.mirar()["procesos"]}, {"(nombre raro)"})
        self.assertEqual(len(self.mirar()["procesos"]), 4)

    def test_el_nombre_del_proceso_no_engana_al_padre(self):
        self.proceso(400, "/usr/sbin/nginx", padre=300, nombre="x) S 1 (y")
        self.assertEqual(self.mirar(), web.NADA)

    def test_muchos_procesos_no_tapan_a_los_demas(self):
        self.fpm()
        self.proceso(200, "/usr/sbin/nginx", NGINX, padre=1)
        for pid in range(1000, 1500):
            self.proceso(pid, "/usr/bin/dash")
        self.proceso(1600, "/tmp/x")
        self.proceso(1601, "/usr/bin/bash", NGINX)
        procesos = self.mirar()["procesos"]
        self.assertEqual(len(procesos), 20)
        self.assertEqual({(p["servicio"], p["senal"]) for p in procesos}, {
            ("php8.4-fpm.service", "shell"), ("php8.4-fpm.service", "temporal"), ("nginx.service", "shell")})

    def test_un_programa_repetido_no_tapa_a_otro(self):
        """Los que están en «ignorar» también gastan sitio: el recolector no conoce esa opción (R19)."""
        self.fpm()
        for pid in range(1000, 1025):
            self.proceso(pid, "/usr/bin/perl")
        self.proceso(2000, "/usr/bin/dash")
        self.assertIn(("/usr/bin/dash", "shell"), self.senales())
        for pid in range(3000, 3040):  # ni muchos distintos de una clase tapan las otras
            self.proceso(pid, f"/tmp/x{pid}")
        self.assertIn(("/usr/bin/dash", "shell"), self.senales())

    def test_procesos_a_medias(self):
        self.fpm()
        for falta in ("stat", "status", "exe", "cgroup"):
            self.proceso(500, "/usr/bin/dash")
            os.unlink(os.path.join(self.proc, "500", falta))
            with self.subTest(falta=falta):
                self.assertEqual(self.senales(), [])
        self.proceso(500, "/usr/bin/dash")
        self.escribir("proc/500/stat", "basura")
        self.assertEqual(self.senales(), [])

    def test_un_servicio_con_una_ip_en_el_nombre(self):
        for n, (unidad, sale) in enumerate((("web@10.0.0.1.service", "web@.service"),
                                            ("10.0.0.1.service", "(nombre raro)"))):
            self.proceso(100 + n, "/usr/sbin/nginx", f"0::/system.slice/{unidad}\n", padre=1)
            self.proceso(200 + n, "/usr/bin/dash", f"0::/system.slice/{unidad}\n")
            with self.subTest(unidad=unidad):
                resultado = self.mirar()
                self.assertIn(sale, resultado["servicios"])
                self.assertIn(sale, [p["servicio"] for p in resultado["procesos"]])
                self.assertNotIn("10.0.0.1", repr(resultado))


class AplicacionPropia(ConProc):
    def setUp(self):
        super().setUp()
        self.hz = os.sysconf("SC_CLK_TCK")
        self.proceso(700, "/usr/bin/python3.13", APP, uid=1000, padre=1, inicio=1000)
        self.principales["app.service"] = 700

    def test_solo_si_se_configura(self):
        self.proceso(701, "/usr/bin/dash", APP, uid=1000, inicio=1000 + 60 * self.hz)
        self.assertEqual(self.mirar(), web.NADA)
        resultado = self.mirar(servicios=("app.service",))
        self.assertEqual((resultado["servicios"], resultado["usuarios"]), (["app.service"], ["deploy"]))
        self.assertEqual([p["programa"] for p in resultado["procesos"]], ["/usr/bin/dash"])

    def test_su_propio_programa_no_cuenta(self):
        self.proceso(701, "/usr/bin/python3.13", APP, uid=1000, inicio=1000 + 60 * self.hz)
        self.proceso(702, "/srv/app/servidor (deleted)", APP, uid=1000, inicio=1000 + 60 * self.hz)
        self.assertEqual(self.senales(servicios=("app.service",)), [("/srv/app/servidor", "borrado")])

    def test_lo_que_arranca_con_el_servicio_no_cuenta(self):
        self.proceso(701, "/usr/bin/dash", APP, uid=1000, inicio=1000 + 2 * self.hz)  # npm start: sh -c node…
        self.assertEqual(self.senales(servicios=("app.service",)), [])

    def test_una_shell_que_sobrevive_al_reinicio(self):
        """Con KillMode=process queda dentro, más vieja que la propia aplicación."""
        self.proceso(600, "/usr/bin/bash", APP, uid=1000, padre=1, inicio=10)
        self.assertEqual(self.senales(servicios=("app.service",)), [("/usr/bin/bash", "shell")])

    def test_si_arranca_con_un_guion_otra_shell_si_cuenta(self):
        self.proceso(700, "/usr/bin/bash", APP, uid=0, padre=1, inicio=1000)
        self.proceso(701, "/usr/bin/node", APP, uid=1000, padre=700, inicio=1010)
        self.assertEqual(self.senales(servicios=("app.service",)), [])
        self.proceso(702, "/usr/bin/bash", APP, uid=1000, inicio=1000 + 900 * self.hz)
        resultado = self.mirar(servicios=("app.service",))
        self.assertEqual([p["pid"] for p in resultado["procesos"]], [702])
        self.assertEqual(resultado["usuarios"], ["deploy"])

    def test_en_php_fpm_si_cuenta_aunque_se_configure(self):
        self.fpm()
        self.proceso(500, "/usr/bin/dash", inicio=1002)
        self.assertEqual(self.senales(servicios=("php8.4-fpm.service",)), [("/usr/bin/dash", "shell")])

    def test_configurado_pero_parado(self):
        self.assertEqual(self.mirar(servicios=("otra.service",)), web.NADA)


class Conexiones(ConProc):
    def conexiones(self, tcp="", tcp6="", despues=None, **opciones):
        self.fpm()
        self.red(100, tcp, tcp6)
        self.al_esperar = lambda: self.red(100, *(despues if despues is not None else (tcp, tcp6)))
        return self.mirar(**opciones)["conexiones"]

    def test_a_un_puerto_raro_de_internet(self):
        resultado = self.conexiones(conexion(PUBLICA, 4444))
        self.assertEqual(resultado, [{"usuario": "www-data", "puerto": 4444}])
        self.assertEqual(self.esperas, [10])

    def test_ipv6_y_ipv4_dentro_de_ipv6(self):
        self.assertEqual(self.conexiones("", conexion(PUBLICA6, 4444, desde="2001:db8::1")
                                         + conexion("::ffff:" + PUBLICA, 5555, desde="::ffff:192.0.2.1")
                                         + conexion("::ffff:10.0.0.1", 6666, desde="::ffff:192.0.2.1")),
                         [{"usuario": "www-data", "puerto": 4444}, {"usuario": "www-data", "puerto": 5555}])

    def test_lo_que_no_cuenta(self):
        escucha = conexion("0.0.0.0", 0, estado="0A", local=8080, desde="0.0.0.0")
        for nombre, tcp in (("puerto normal", conexion(PUBLICA, 443)), ("privada", conexion("10.0.0.5", 4444)),
                            ("local", conexion("127.0.0.1", 9000)), ("de root", conexion(PUBLICA, 4444, uid=0)),
                            ("de otro", conexion(PUBLICA, 4444, uid=1000)),
                            ("cerrándose", conexion(PUBLICA, 4444, estado="06")),
                            ("entrante", escucha + conexion(PUBLICA, 4444, local=8080)),
                            ("rota", "   0: ZZ:1 8:9 01 a b c 33\n\nbasura\n")):
            with self.subTest(nombre=nombre):
                self.assertEqual(self.conexiones(tcp), [])
        self.assertEqual(self.esperas, [])

    def test_entrante_por_un_puerto_que_escucha_en_ipv6(self):
        escucha = conexion("::", 0, estado="0A", local=80, desde="::")
        self.assertEqual(self.conexiones("", escucha + conexion("::ffff:" + PUBLICA, 4444, local=80,
                                                                desde="::ffff:192.0.2.1")), [])

    def test_tiene_que_seguir_ahi(self):
        self.assertEqual(self.conexiones(conexion(PUBLICA, 4444), despues=("", "")), [])
        otra = conexion(PUBLICA, 4444, local=50001)
        self.assertEqual(self.conexiones(conexion(PUBLICA, 4444), despues=(otra, "")), [])

    def test_puertos_normales_de_la_configuracion(self):
        tcp = conexion(PUBLICA, 8443) + conexion(PUBLICA, 443)
        self.assertEqual(self.conexiones(tcp, puertos_normales=frozenset({8443})),
                         [{"usuario": "www-data", "puerto": 443}])

    def test_muchas_y_repetidas(self):
        tcp = "".join(conexion(PUBLICA, 6000 + n % 50, local=20000 + n) for n in range(200))
        self.assertEqual(len(self.conexiones(tcp)), 20)

    def test_ninguna_ip_en_el_resultado(self):
        self.fpm()
        self.red(100, conexion(PUBLICA, 4444))
        texto = repr(self.mirar())
        self.assertNotIn(PUBLICA, texto)
        self.assertNotIn(punta(PUBLICA, 4444)[:8], texto)


class EnContenedores(ConProc):
    """ADR 0024: una web dentro de Docker, vista desde fuera."""

    TIENDA, BASE = "a1" * 32, "b2" * 32

    def setUp(self):
        super().setUp()
        self.proceso(50, "/usr/bin/containerd-shim-runc-v2", "0::/system.slice/containerd.service\n", uid=0, padre=1)
        self.espacio(1, 1)

    def espacio(self, pid, cual):
        os.makedirs(os.path.join(self.proc, str(pid), "ns"), exist_ok=True)
        os.symlink(f"net:[{cual}]", os.path.join(self.proc, str(pid), "ns", "net"))

    def dentro(self, pid, exe, padre, cual=None, red=2, aparte=True, **mas):
        cual = cual or self.TIENDA
        self.proceso(pid, exe, f"0::/system.slice/docker-{cual}.scope\n", padre=padre, **mas)
        # El principal, que cuelga de fuera y es el primero, es el 1 de su propio espacio de procesos.
        self.escribir(f"proc/{pid}/status", self.leer_status(pid) + f"NSpid:\t{pid}\t{1 if pid == 200 and aparte else pid}\n")
        self.espacio(pid, red)
        self.red(pid)

    def leer_status(self, pid):
        with open(os.path.join(self.proc, str(pid), "status"), encoding="utf-8") as fichero:
            return fichero.read()

    def nombre(self, cual, nombre):
        self.escribir(f"var/lib/docker/containers/{cual}/config.v2.json", '{"Name": "/' + nombre + '"}')

    def tienda(self, **mas):
        self.nombre(self.TIENDA, "tienda")
        self.dentro(200, "/usr/sbin/nginx", 50, uid=0, inicio=1000, **mas)
        self.dentro(201, "/usr/sbin/nginx", 200, uid=101, inicio=1001, **mas)

    def mirar(self, **opciones):
        def esperar(segundos):
            self.esperas.append(segundos)
            self.al_esperar()

        return web.mirar(Web(**opciones), self.proc, esperar, lambda uid: CUENTAS.get(uid, f"uid{uid}"),
                         lambda servicios: self.principales, self.carpeta)

    def test_sana(self):
        self.tienda()
        self.assertEqual(self.mirar(), {"servicios": ["docker:tienda"], "usuarios": [], "procesos": [],
                                        "conexiones": []})
        self.assertEqual(self.esperas, [])

    def test_una_shell_en_un_contenedor(self):
        self.tienda()
        self.dentro(300, "/usr/bin/dash", 200, uid=101)
        self.assertEqual(self.mirar()["procesos"], [
            {"servicio": "docker:tienda", "usuario": "uid101", "programa": "/usr/bin/dash", "pid": 300, "senal": "shell"}])
        self.assertEqual(self.esperas, [10])
        self.al_esperar = lambda: self.quitar(300)
        self.assertEqual(self.senales(), [])

    def test_temporal_borrado_y_docker_exec(self):
        self.tienda()
        self.dentro(300, "/tmp/minero", 200)
        self.dentro(301, "/var/www/x (deleted)", 200)
        self.dentro(302, "/usr/bin/bash", 50, uid=0)
        self.dentro(303, "/usr/bin/dash", 302, uid=0)
        self.assertEqual(self.senales(), [("/var/www/x", "borrado"), ("/tmp/minero", "temporal")])

    def test_con_los_procesos_del_servidor(self):
        # --pid=host: una shell con setsid cuelga de containerd-shim, como docker exec.
        self.tienda(aparte=False)
        self.dentro(300, "/usr/bin/dash", 50, aparte=False)
        self.assertEqual(self.senales(), [("/usr/bin/dash", "shell")])

    def test_usuarios_del_contenedor_no_son_de_la_web(self):
        # El uid 1000 de un contenedor suele ser el de una persona en el servidor: su sudo fallido no es de la web.
        self.nombre(self.TIENDA, "tienda")
        self.dentro(200, "/usr/sbin/nginx", 50, uid=1000, inicio=1)
        self.dentro(300, "/usr/bin/dash", 200, uid=1000)
        datos = self.mirar()
        self.assertEqual(datos["usuarios"], [])
        self.assertEqual(datos["procesos"][0]["usuario"], "uid1000")

    def test_junto_a_un_servicio_con_una_sola_espera(self):
        self.fpm()
        self.proceso(102, "/usr/bin/dash")
        self.tienda()
        self.dentro(300, "/usr/bin/dash", 200)
        datos = self.mirar()
        self.assertEqual(datos["servicios"], ["php8.4-fpm.service", "docker:tienda"])
        self.assertEqual(datos["usuarios"], ["www-data"])
        self.assertEqual({p["servicio"] for p in datos["procesos"]}, {"php8.4-fpm.service", "docker:tienda"})
        self.assertEqual(self.esperas, [10])

    def test_contenedor_configurado_con_asterisco(self):
        self.nombre(self.TIENDA, "tienda-api-1")
        self.dentro(200, "/usr/local/bin/node", 50, inicio=1000)
        self.dentro(300, "/usr/bin/dash", 200, inicio=99000)
        self.assertEqual(self.mirar()["servicios"], [])
        self.assertEqual(self.mirar(contenedores=("otra", "tienda-*"))["servicios"], ["docker:tienda-api-1"])
        self.assertEqual(self.senales(contenedores=("tienda-api-1",)), [("/usr/bin/dash", "shell")])

    def test_una_base_de_datos_no(self):
        self.nombre(self.BASE, "base")
        self.dentro(400, "/usr/bin/postgres", 50, self.BASE)
        self.dentro(401, "/usr/bin/dash", 400, self.BASE)
        self.assertEqual(self.mirar()["servicios"], [])

    def test_servicio_con_systemd_dentro_de_un_contenedor(self):
        # Con el otro driver, el nombre del servicio de dentro está en el cgroup: no es un servicio del servidor.
        self.proceso(200, "/usr/lib/systemd/systemd", f"0::/docker/{self.TIENDA}/init.scope\n", uid=0, padre=50)
        self.proceso(201, "/usr/sbin/nginx", f"0::/docker/{self.TIENDA}/system.slice/nginx.service\n", padre=200)
        self.assertEqual(self.mirar()["servicios"], [f"docker:{self.TIENDA[:12]}"])

    def test_conexion_de_root_con_red_propia(self):
        self.tienda()
        self.red(200, conexion(PUBLICA, 4444, uid=0) + conexion(PUBLICA, 443, uid=0, local=50001))
        self.assertEqual(self.mirar()["conexiones"], [{"servicio": "docker:tienda", "usuario": "uid0", "puerto": 4444}])
        self.al_esperar = lambda: self.red(200)
        self.assertEqual(self.mirar()["conexiones"], [])

    def test_red_del_servidor(self):
        # Con --network host se ven las conexiones de todo el servidor: solo cuentan las de los usuarios de la web.
        self.tienda(red=1)
        self.red(200, conexion(PUBLICA, 22, uid=1000) + conexion(PUBLICA, 4444, uid=101, local=50001)
                 + conexion(PUBLICA, 5555, uid=0, local=50002))
        self.assertEqual(self.mirar()["conexiones"],
                         [{"servicio": "docker:tienda", "usuario": "uid101", "puerto": 4444}])

    def test_la_del_servidor_no_lleva_servicio(self):
        self.fpm()
        self.red(100, conexion(PUBLICA, 4444))
        self.assertEqual(self.mirar()["conexiones"], [{"usuario": "www-data", "puerto": 4444}])

    def test_muchas_conexiones_de_uno_no_tapan_a_otro(self):
        self.tienda()
        self.red(200, "".join(conexion(PUBLICA, 5000 + n, local=40000 + n) for n in range(40)))
        self.nombre(self.BASE, "zeta")
        self.dentro(400, "/usr/sbin/nginx", 50, self.BASE, red=3)
        self.red(400, conexion(PUBLICA, 4444))
        datos = self.mirar()["conexiones"]
        self.assertEqual(len(datos), 20)
        self.assertIn({"servicio": "docker:zeta", "usuario": "uid33", "puerto": 4444}, datos)

    def test_contenedor_que_desaparece(self):
        self.tienda()
        self.dentro(300, "/usr/bin/dash", 200)
        self.red(200, conexion(PUBLICA, 4444))
        self.al_esperar = lambda: [self.quitar(pid) for pid in (200, 201, 300)]
        datos = self.mirar()
        self.assertEqual((datos["procesos"], datos["conexiones"]), ([], []))
