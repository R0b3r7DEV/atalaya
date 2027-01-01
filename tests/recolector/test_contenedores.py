import json
import os
import unittest

from atalaya.recolector import contenedores as c
from atalaya.recolector.procesos import Proceso
from tests.ayuda import ConCarpeta

A, B = "a1" * 32, "b2" * 32
TIC = os.sysconf("SC_CLK_TCK")
SHIM, VIVOS = 50, frozenset(range(1, 1000))
NGINX, SH, PYTHON = "/usr/sbin/nginx", "/usr/bin/dash", "/usr/local/bin/python3.13"
NODE = "/usr/local/bin/node"


def proceso(pid, ruta, padre, segundo=0.0, borrado=False, uid=33):
    return Proceso(pid, "", ruta, borrado, uid, padre, 1000 + int(segundo * TIC))


class Identidad(unittest.TestCase):
    def test_los_dos_drivers_y_anidados(self):
        for cgroup in (f"0::/system.slice/docker-{A}.scope\n", f"0::/docker/{A}\n",
                       f"0::/clientes.slice/docker-{A}.scope\n", f"0::/docker/{A}/system.slice/nginx.service\n",
                       f"0::/system.slice/docker-{A}.scope/docker/{B}\n"):
            with self.subTest(cgroup=cgroup):
                self.assertEqual(c.identidad(cgroup), A)

    def test_un_grupo_falso_en_una_sesion(self):
        # Un usuario sí puede crear grupos con cualquier nombre dentro de su sesión.
        for cgroup in (f"0::/user.slice/user-1000.slice/user@1000.service/app.slice/docker-{A}.scope\n",
                       f"0::/user.slice/docker/{A}\n"):
            self.assertIsNone(c.identidad(cgroup))

    def test_podman_y_kubernetes_no(self):
        for cgroup in (f"0::/machine.slice/libpod-{A}.scope/container\n",
                       f"0::/kubepods.slice/cri-containerd-{A}.scope\n",
                       "0::/system.slice/docker.service\n", "0::/system.slice/docker-abc.scope\n", "0::/\n", "",
                       f"0::/docker/{A}x\n", "0::/docker\n"):
            with self.subTest(cgroup=cgroup):
                self.assertIsNone(c.identidad(cgroup))


class Nombres(ConCarpeta):
    def config(self, identidad, contenido):
        return self.escribir(f"var/lib/docker/containers/{identidad}/config.v2.json", contenido)

    def test_el_de_docker(self):
        self.config(A, json.dumps({"Name": "/tienda-web-1"}))
        self.assertEqual(c.nombres([A], self.carpeta), {A: "tienda-web-1"})

    def test_sin_config_raro_o_con_ip(self):
        self.assertEqual(c.nombres([A], self.carpeta), {A: A[:12]})
        for contenido in ('{"Name": "/x y"}', '{"Name": "/web-192.0.2.7"}', '{"Name": 3}', "[]", "{", "",
                          '{"Name": "/' + "x" * 200 + '"}', '{"Name": "/x\\n"}', "[" * 100000):
            self.config(A, contenido)
            with self.subTest(contenido=contenido[:30]):
                self.assertEqual(c.nombres([A], self.carpeta), {A: A[:12]})

    def test_config_que_es_un_enlace(self):
        otro = self.escribir("otro.json", '{"Name": "/otro"}')
        os.makedirs(os.path.join(self.carpeta, "var/lib/docker/containers", A))
        os.symlink(otro, os.path.join(self.carpeta, "var/lib/docker/containers", A, "config.v2.json"))
        self.assertEqual(c.nombres([A], self.carpeta), {A: A[:12]})


class Juzgar(unittest.TestCase):
    def nginx(self, *mas):
        return [proceso(100, NGINX, SHIM, uid=0), proceso(101, NGINX, 100), *mas]

    def mirar(self, procesos, propia=False, vivos=VIVOS):
        web, otros = c.juzgar(procesos, propia, vivos)
        self.assertTrue(web)
        return [p.pid for p in otros if p.ruta not in (NGINX, NODE)]  # estos no dan ninguna señal

    def test_shell_del_atacante(self):
        # Colgando del servidor web, y huérfana (setsid, nohup): pasa a colgar del principal.
        self.assertEqual(self.mirar(self.nginx(proceso(200, SH, 101, 60), proceso(201, SH, 100, 60))), [200, 201])

    def test_docker_exec_y_lo_que_lanza(self):
        suyos = (proceso(200, SH, SHIM, 60, uid=0), proceso(201, SH, 200, 61), proceso(202, "/tmp/x", 201, 62))
        self.assertEqual(self.mirar(self.nginx(*suyos)), [])

    def test_salud_que_deja_algo_corriendo(self):
        # La comprobación de salud acaba, y lo que dejó corriendo cuelga del principal.
        self.assertEqual(self.mirar(self.nginx(proceso(300, SH, SHIM, 90), proceso(200, SH, 100, 60))), [200])

    def test_principal_con_sh(self):
        procesos = [proceso(100, SH, SHIM), proceso(101, NGINX, 100), proceso(200, SH, 101, 60)]
        self.assertEqual(self.mirar(procesos), [200])

    def test_gunicorn_renueva_procesos(self):
        # El principal es un guion, o el propio Python: los de después son suyos.
        for primero in (SH, PYTHON):
            procesos = [proceso(100, primero, SHIM), proceso(101, PYTHON, 100, 1), proceso(102, PYTHON, 101, 9000)]
            with self.subTest(primero=primero):
                self.assertEqual(self.mirar(procesos, propia=True), [])
        # Otro intérprete no lo es, ni el mismo desde otro sitio.
        raros = [proceso(103, "/usr/bin/perl", 101, 9000), proceso(104, "/tmp/python3.13", 101, 9000)]
        self.assertEqual(self.mirar(procesos + raros, propia=True), [103, 104])

    def test_supervisor_en_python_junto_a_nginx(self):
        procesos = [proceso(100, PYTHON, SHIM), proceso(101, NGINX, 100, 1), proceso(102, PYTHON, 100, 500)]
        self.assertEqual(self.mirar(procesos), [])

    def test_interprete_del_atacante_recien_arrancado(self):
        # Entrar por la web solo se puede cuando ya ha arrancado: un perl posterior al servidor no es de la aplicación, ni
        # disculpa a los que vengan detrás.
        perl = [proceso(200, "/usr/bin/perl", 100, 6), proceso(201, "/usr/bin/perl", 100, 9000)]
        self.assertEqual(self.mirar(self.nginx(*perl)), [200, 201])
        self.assertEqual(self.mirar(self.nginx(*perl), propia=True), [200, 201])

    def test_gunicorn_antes_que_nginx(self):
        procesos = [proceso(100, SH, SHIM), proceso(101, PYTHON, 100, 1), proceso(102, NGINX, 100, 2),
                    proceso(103, PYTHON, 101, 3), proceso(104, PYTHON, 101, 9000)]
        self.assertEqual(self.mirar(procesos), [])

    def test_shell_a_los_5_segundos(self):
        # Con un servidor conocido no hay tregua: si no, bastaría con esperar a que el contenedor se reinicie.
        self.assertEqual(self.mirar(self.nginx(proceso(200, SH, 101, 5))), [200])
        self.assertEqual(self.mirar(self.nginx(proceso(200, SH, 101, 5)), propia=True), [200])
        node = [proceso(100, SH, SHIM), proceso(101, NODE, 100, 1), proceso(102, SH, 101, 5)]
        self.assertEqual(self.mirar(node, propia=True), [])
        self.assertEqual(self.mirar(node + [proceso(200, SH, 101, 60)], propia=True), [200])

    def test_temporal_en_los_primeros_segundos(self):
        # La tregua es para las shells: un programa de /tmp, o borrado, se mira siempre.
        procesos = [proceso(100, SH, SHIM), proceso(200, "/tmp/x", 100, 2), proceso(201, "/opt/x", 100, 2, True)]
        self.assertEqual(self.mirar(procesos, propia=True), [200, 201])

    def test_sin_servidor_web_no_se_mira(self):
        base = [proceso(100, "/usr/lib/postgresql/17/bin/postgres", SHIM), proceso(200, SH, 100, 60)]
        self.assertEqual(c.juzgar(base, False, VIVOS), (False, []))
        # Un nginx que lanza el administrador con docker exec no lo convierte en una web.
        self.assertEqual(c.juzgar(base + [proceso(300, NGINX, SHIM, 70)], False, VIVOS), (False, []))
        self.assertEqual(c.juzgar([], True, VIVOS), (False, []))

    def test_padre_que_acaba_a_medias(self):
        # Su padre ha acabado mientras se leía: no es docker exec, y no se calla.
        self.assertEqual(self.mirar(self.nginx(proceso(200, SH, 5000, 60))), [200])
        # Un bucle (un número de proceso reutilizado) no cuelga.
        self.assertEqual(self.mirar(self.nginx(proceso(200, SH, 201, 60), proceso(201, SH, 200, 60))), [200, 201])

    def test_sin_principal(self):
        self.assertEqual(c.juzgar([proceso(200, NGINX, 5000)], False, VIVOS), (False, []))
