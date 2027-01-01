import grp
import json
import os
import pwd
import time
import unittest
from datetime import date
from unittest import mock

from atalaya import comprobacion as c
from atalaya import simulacion
from atalaya.analizador import estado as estados
from atalaya.envio import consulta
from atalaya.envio import estado as estado_envio
from atalaya.envio import latido as latido_envio
from atalaya.nucleo import hijo
from atalaya.recolector.ajustes import Entrada, Web
from tests.ayuda import ConCarpeta

COMO_ROOT = unittest.skipUnless(os.geteuid() == 0, "hace falta root (en la CI, dentro del contenedor)")
OTRO = 54321  # un uid que no es de nadie en el contenedor
HOY = date(2026, 12, 29)
YO = pwd.getpwuid(os.getuid()).pw_name
MI_GRUPO = grp.getgrgid(os.getgid()).gr_name


def niveles(resultados) -> list[str]:
    return [r.nivel for r in resultados]


class Hijo(unittest.TestCase):
    def test_respuesta_demasiado_larga_lenta_o_con_error_no_vale(self):
        self.assertIsNone(hijo.como(os.getuid(), os.getgid(), lambda: b"x" * 101, 5, 100))
        inicio = time.monotonic()
        self.assertIsNone(hijo.como(os.getuid(), os.getgid(), lambda: time.sleep(30) or b"", 0.5, 100))
        self.assertLess(time.monotonic() - inicio, 5)
        self.assertIsNone(hijo.como(os.getuid(), os.getgid(), lambda: 1 / 0, 5, 100))
        self.assertEqual(hijo.como(os.getuid(), os.getgid(), lambda: b"hola", 5, 100), b"hola")

    @COMO_ROOT
    def test_el_hijo_de_verdad_deja_de_ser_root(self):
        quien = lambda: json.dumps([os.getuid(), os.geteuid(), os.getgid(), os.getgroups()]).encode()  # noqa: E731
        self.assertEqual(json.loads(hijo.como(OTRO, OTRO, quien, 5, 100)), [OTRO, OTRO, OTRO, []])

    @COMO_ROOT
    def test_hijo_con_grupo_extra(self):
        # ADR 0020: para leer su crontab, el hijo lleva el grupo crontab, y solo ese.
        quien = lambda: json.dumps([os.getuid(), os.getgid(), os.getgroups()]).encode()  # noqa: E731
        self.assertEqual(json.loads(hijo.como(OTRO, OTRO, quien, 5, 100, grupos=(OTRO + 1,))),
                         [OTRO, OTRO, [OTRO + 1]])


class Lectores(unittest.TestCase):
    def test_el_grupo_que_lee_la_configuracion_y_ninguno_si_no_existe(self):
        with mock.patch.object(c, "LECTORES", MI_GRUPO):
            self.assertEqual(c.lectores(), (grp.getgrnam(MI_GRUPO).gr_gid,))
        with mock.patch.object(c, "LECTORES", "no-existe-este-grupo"):
            self.assertEqual(c.lectores(), ())

    def test_los_dos_usuarios_tienen_que_estar_en_el_grupo(self):
        with mock.patch.multiple(c, USUARIO=YO, ENVIO=YO, LECTORES=MI_GRUPO):
            self.assertEqual(niveles(c.pueden_leer()), ["bien"])
        with mock.patch.multiple(c, USUARIO=YO, ENVIO="no-existe", LECTORES="nogroup"):
            resultados = c.pueden_leer()
        self.assertEqual(niveles(resultados), ["mal", "mal"])
        self.assertIn(f"usermod -aG nogroup {YO}", resultados[0].texto)

    def test_simular_usa_el_mismo(self):
        self.assertIs(simulacion.lectores, c.lectores)


class Carpetas(ConCarpeta):
    def esperadas(self, modo_b=0o2770):
        return (("", YO, MI_GRUPO, 0o755), ("a", YO, MI_GRUPO, 0o700), ("b", YO, MI_GRUPO, modo_b),
                ("paises", YO, MI_GRUPO, 0o755))

    def test_bien_de_mas_de_menos_enlace_y_falta(self):
        os.makedirs(os.path.join(self.carpeta, "a"))
        os.chmod(os.path.join(self.carpeta, "a"), 0o700)
        os.symlink("/etc", os.path.join(self.carpeta, "b"))
        resultados = c.carpetas(self.carpeta, self.esperadas())
        self.assertEqual(niveles(resultados), ["bien", "bien", "mal", "aviso"])  # paises falta: solo aviso
        os.unlink(os.path.join(self.carpeta, "b"))
        os.makedirs(os.path.join(self.carpeta, "b"))
        os.chmod(os.path.join(self.carpeta, "b"), 0o777)
        os.chmod(os.path.join(self.carpeta, "a"), 0o750)
        resultados = c.carpetas(self.carpeta, self.esperadas())
        self.assertEqual(niveles(resultados)[1:3], ["mal", "mal"])  # más permisos de la cuenta
        self.assertIn("chmod 0700", resultados[1].texto)
        os.chmod(os.path.join(self.carpeta, "b"), 0o770)
        self.assertEqual(niveles(c.carpetas(self.carpeta, self.esperadas()))[2], "aviso")  # le falta el setgid
        os.rmdir(os.path.join(self.carpeta, "a"))
        self.assertEqual(niveles(c.carpetas(self.carpeta, self.esperadas()))[1], "mal")

    @COMO_ROOT
    def test_otro_dueno_es_mal(self):
        os.makedirs(os.path.join(self.carpeta, "a"))
        os.chmod(os.path.join(self.carpeta, "a"), 0o700)
        os.chown(os.path.join(self.carpeta, "a"), OTRO, OTRO)
        self.assertEqual(niveles(c.carpetas(self.carpeta, self.esperadas()))[1], "mal")


class Protecciones(ConCarpeta):
    def test_activadas_o_no(self):
        self.escribir("fs/protected_hardlinks", "1\n")
        self.escribir("fs/protected_symlinks", "0\n")
        resultados = c.protecciones(os.path.join(self.carpeta, "fs"))
        self.assertEqual(niveles(resultados), ["bien", "aviso"])
        self.assertIn("sysctl -w fs.protected_symlinks=1", resultados[1].texto)


class Entradas(ConCarpeta):
    def test_ficheros_como_los_abre_el_recolector(self):
        bueno = self.escribir("log/bueno.log", "SECRETO de un registro\n")
        os.symlink("/etc/passwd", os.path.join(self.carpeta, "log", "enlace.log"))
        os.link(bueno, os.path.join(self.carpeta, "log", "duro.log"))
        lista = [Entrada(n, "fichero", "fail2ban", os.path.join(self.carpeta, "log", f"{n}.log"))
                 for n in ("bueno", "enlace", "falta")]
        resultados = c.entradas(lista)
        self.assertEqual(niveles(resultados), ["mal", "mal", "aviso"])  # bueno tiene dos nombres (enlace duro)
        os.unlink(os.path.join(self.carpeta, "log", "duro.log"))
        resultados = c.entradas(lista[:1])
        self.assertEqual(niveles(resultados), ["bien"])
        self.assertNotIn("SECRETO", resultados[0].texto)  # nunca enseña lo de dentro

    def test_journald(self):
        pedidos = []

        def ejecutar(argumentos):
            pedidos.append(argumentos[-1])
            return {"--unit=ssh.service": b'{"_TRANSPORT":"syslog"}\n', "--unit=nada.service": b"",
                    "_TRANSPORT=kernel": None}[argumentos[-1]]

        lista = [Entrada("ssh", "journald", "ssh_journald", unidad="ssh.service"),
                 Entrada("nada", "journald", "ssh_journald", unidad="nada.service"),
                 Entrada("nf", "journald", "nftables", unidad="kernel")]
        self.assertEqual(niveles(c.entradas(lista, ejecutar)), ["bien", "aviso", "mal"])
        self.assertEqual(pedidos, ["--unit=ssh.service", "--unit=nada.service", "_TRANSPORT=kernel"])

    def test_sudo_con_el_filtro_del_recolector_y_sin_nada_no_es_un_problema(self):
        pedidos = []

        def ejecutar(argumentos):
            pedidos.append(argumentos)
            return b""

        lista = [Entrada("sudo", "journald", "sudo_journald", unidad="sudo")]
        [resultado] = c.entradas(lista, ejecutar)
        self.assertEqual(resultado.nivel, "bien")
        self.assertEqual(pedidos[0][-2:], ["_COMM=sudo", "_COMM=su"])

    def test_sin_la_entrada_de_sudo_avisa(self):
        # Quien actualiza y conserva su atalaya.conf de antes no la tiene, y no se entera (ADR 0023).
        ssh = Entrada("ssh", "journald", "ssh_journald", unidad="ssh.service")
        [resultado] = c.sin_sudo([ssh], Web())
        self.assertEqual(resultado.nivel, "aviso")
        for trozo in ("[entrada.sudo]", "tipo = journald", "fuente = sudo_journald", "unidad = sudo", "conf.d"):
            self.assertIn(trozo, resultado.texto)
        self.assertEqual(niveles(c.sin_sudo([], Web())), ["aviso"])

    def test_con_la_entrada_de_sudo_o_sin_vigilar_la_web_no_avisa(self):
        # Vale con cualquier nombre: lo que cuenta es lo que lee.
        self.assertEqual(c.sin_sudo([Entrada("otra", "journald", "sudo_journald", unidad="sudo")], Web()), [])
        self.assertEqual(c.sin_sudo([], Web(activa=False)), [])


class Nftables(unittest.TestCase):
    def test_la_regla_con_el_prefijo(self):
        reglas = b'table inet filter {\n chain input {\n  log prefix "atalaya: " limit rate 10/second\n }\n}\n'
        resultados = c.nftables({"nf": "atalaya:", "otra": "otro:"}, lambda a: reglas)
        self.assertEqual(niveles(resultados), ["bien", "aviso"])
        self.assertEqual(niveles(c.nftables({"nf": "atalaya:"}, lambda a: None)), ["mal"])
        self.assertEqual(c.nftables({}, lambda a: None), [])  # sin entradas de nftables, ni se pregunta


class Unidades(unittest.TestCase):
    def test_temporizadores_y_ultima_pasada(self):
        def ejecutar(argumentos):
            unidad = argumentos[-1]
            if unidad == "atalaya-analizar.timer":
                return b"LoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n"
            if unidad == "atalaya-sistema.service":
                return b"LoadState=loaded\nActiveState=failed\nResult=exit-code\n"
            if unidad == "atalaya-paises.timer":
                return b"LoadState=not-found\n"
            if unidad.endswith(".timer"):
                return b"LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nResult=success\n"
            return b"LoadState=loaded\nActiveState=inactive\nResult=success\nRaro=$(rm -rf /)\n"

        resultados = c.unidades(ejecutar)
        self.assertEqual(niveles(resultados), ["bien", "mal", "bien", "mal", "aviso"])  # recoger, sistema, procesos…
        self.assertIn("systemctl enable --now atalaya-analizar.timer", resultados[3].texto)
        self.assertIn("journalctl -u atalaya-sistema.service", resultados[1].texto)


class Correo(unittest.TestCase):
    AHORA = 1_800_000_000

    def correo(self, problema: str = "", unidad: str = "success", **cambios) -> list:
        estado = {**estado_envio.VACIO, **cambios.pop("estado", {})}
        datos = {"errores": [], "salida": "correo", "para": ["yo@ejemplo.org"], "servidor": "web-1", **cambios}
        ejecutar = lambda _: f"LoadState=loaded\nActiveState=inactive\nResult={unidad}\n".encode()  # noqa: E731
        return c.correo(consulta.Respuesta(estado=estado, **datos), problema, ejecutar)

    def test_todo_bien(self):
        resultados = self.correo(estado={"ultimo": self.AHORA})
        self.assertEqual(set(niveles(resultados)), {"bien"})
        self.assertIn("yo@ejemplo.org", resultados[0].texto)

    def test_sin_seccion_los_avisos_no_salen(self):
        resultados = self.correo(salida="", para=[], problema="Falta la clave")
        self.assertEqual(niveles(resultados), ["aviso"])
        self.assertIn("los avisos no salen del servidor", resultados[0].texto)

    def test_clave_legible_por_otros_es_mal(self):
        self.assertIn("mal", niveles(self.correo(problema="la clave la pueden leer otros")))

    def test_ultimo_error_y_nunca(self):
        resultados = self.correo(estado={"error": "el servidor no contesta", "fallos": 3})
        self.assertEqual(niveles(resultados), ["bien", "nota", "mal"])
        self.assertIn("el servidor no contesta", resultados[2].texto)
        self.assertIn("probar-correo", resultados[1].texto)

    def test_la_unidad_ha_fallado_sin_apuntar_nada(self):
        resultados = self.correo(unidad="exit-code", estado={"ultimo": self.AHORA})
        self.assertEqual(niveles(resultados)[-1], "mal")
        self.assertIn("journalctl -u atalaya-envio.service", resultados[-1].texto)

    def test_no_se_ha_podido_preguntar_o_configuracion_mala(self):
        self.assertEqual(niveles(c.correo(None, "", lambda _: None)), ["mal"])
        self.assertEqual(niveles(self.correo(errores=["x"], salida="")), ["mal"])


class Latido(unittest.TestCase):
    AHORA = 1_800_000_000

    def latido(self, existe: bool = True, problema: str = "", **estado) -> list:
        respuesta = consulta.Respuesta([], "", [], "web-1", dict(estado_envio.VACIO), {**latido_envio.VACIO, **estado})
        return c.latido(respuesta, existe, problema, self.AHORA)

    def test_sin_direccion(self):
        (resultado,) = self.latido(existe=False, problema="Falta")
        self.assertEqual(resultado.nivel, "aviso")
        self.assertIn("Nadie de fuera se entera", resultado.texto)
        self.assertIn("docs/latido.md", resultado.texto)

    def test_direccion_que_leen_otros(self):
        self.assertEqual(niveles(self.latido(problema="la pueden leer otros", ultimo=self.AHORA)), ["mal"])

    def test_late(self):
        self.assertEqual(niveles(self.latido(ultimo=self.AHORA - 299)), ["bien"])

    def test_no_late(self):
        (resultado,) = self.latido(ultimo=self.AHORA - 301, motivo="systemd no contesta")
        self.assertEqual(resultado.nivel, "mal")
        self.assertIn("systemd no contesta", resultado.texto)
        (resultado,) = self.latido()
        self.assertEqual(resultado.nivel, "mal")
        self.assertIn("sudo atalaya probar-latido", resultado.texto)
        self.assertEqual(niveles(self.latido(ultimo=self.AHORA + 9999)), ["mal"])  # el reloj ha ido hacia atrás

    def test_no_se_ha_podido_preguntar(self):
        self.assertEqual(c.latido(None, True, "", self.AHORA), [])  # ya lo dice lo del correo


class Guardia(unittest.TestCase):
    def guardia(self, estado: str = "active", clave_de: float = 100, **cambios) -> list:
        datos = {"errores": [], "salida": "correo", "para": [], "servidor": "web-1", **cambios}
        ejecutar = lambda _: (f"Id=atalaya-guardia.service\nActiveState={estado}\n"  # noqa: E731
                              "ActiveEnterTimestampMonotonic=200000000\n").encode()
        # Arrancó hace 300 s: a las 200 en la hora de la prueba.
        return c.guardia(consulta.Respuesta(estado=dict(estado_envio.VACIO), **datos), clave_de, 500, 500_000_000, ejecutar)

    def test_en_su_puesto(self):
        self.assertEqual(niveles(self.guardia()), ["bien"])

    def test_parada(self):
        for estado in ("inactive", "failed", "activating"):
            (resultado,) = self.guardia(estado)
            self.assertEqual(resultado.nivel, "mal")
            self.assertIn("sudo systemctl start atalaya-guardia", resultado.texto)

    def test_con_la_clave_vieja(self):
        (resultado,) = self.guardia(clave_de=250)
        self.assertEqual(resultado.nivel, "aviso")
        self.assertIn("sudo atalaya probar-correo", resultado.texto)

    def test_sin_correo_no_hay_guardia(self):
        self.assertEqual(self.guardia("inactive", salida=""), [])
        self.assertEqual(self.guardia("inactive", clave_de=0), [])  # sin clave: ya lo dice lo del correo
        self.assertEqual(c.guardia(None, 100, 500, 1, lambda _: None), [])


class Lotes(ConCarpeta):
    def test_pendientes_y_viejos(self):
        entrada = os.path.join(self.carpeta, "entrada")
        os.makedirs(os.path.join(entrada, "lote-1"))
        self.assertEqual(niveles(c.lotes(self.carpeta)), ["bien"])
        viejo = time.time() - 3600
        os.utime(os.path.join(entrada, "lote-1"), (viejo, viejo))
        self.assertEqual(niveles(c.lotes(self.carpeta)), ["mal"])
        for n in range(2, 31):
            os.makedirs(os.path.join(entrada, f"lote-{n}"))
        self.assertIn("ha parado", c.lotes(self.carpeta)[0].texto)


class DeAtalaya(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.datos = os.path.join(self.carpeta, "datos")
        os.makedirs(os.path.join(self.datos, "analizador"))
        self.escribir("conf/atalaya.conf", (
            "[entrada.ssh]\ntipo = journald\nfuente = ssh_journald\nunidad = ssh.service\n"
            "[entrada.nf]\ntipo = journald\nfuente = nftables\nunidad = kernel\nprefijo = cortafuegos:\n"
            "[entrada.f2b]\ntipo = fichero\nfuente = fail2ban\nruta = /var/log/fail2ban.log\n"
            "[entrada.nueva]\ntipo = fichero\nfuente = fail2ban\nruta = /var/log/nueva.log\n"
        ))

    def preguntar(self) -> dict:
        datos = c.de_atalaya(os.path.join(self.carpeta, "conf"), self.datos, HOY, self.yo, self.carpeta)
        respuesta = c.leer_respuesta(datos)
        self.assertIsNotNone(respuesta)
        return respuesta

    def test_sin_estado_ni_base_de_paises(self):
        respuesta = self.preguntar()
        self.assertEqual((respuesta["config"], respuesta["estado"], respuesta["paises"]), ([], "ausente", None))
        self.assertEqual(respuesta["prefijos"], {"nf": "cortafuegos:"})

    def test_lo_que_da_cada_entrada(self):
        estado = dict(estados.VACIO, parte="2026-12-28")
        # nf no aparece en ningún lote: el recolector no la mete si no trae nada.
        dia = dict(estados.DIA, pasadas=700, entrada_lotes={"ssh": 5, "f2b": 5},
                   entrada_bytes={"ssh": 900, "f2b": 300}, entrada_eventos={"ssh": 7, "f2b": 0})
        ayer = dict(estados.DIA, pasadas=720)
        viejo = dict(estados.DIA, pasadas=9, entrada_lotes={"nf": 9}, entrada_bytes={"nf": 9},
                     entrada_eventos={"nf": 9})
        estado["dias"] = {"2026-12-29": dia, "2026-12-28": ayer, "2026-12-01": viejo}  # el día 1, fuera de los 7
        self.escribir("datos/analizador/estado.json", json.dumps(estado))
        respuesta = self.preguntar()
        self.assertEqual((respuesta["estado"], respuesta["activos"]), ("bien", 2))
        self.assertEqual(respuesta["entradas"], {
            "ssh": [1, 5, 900, 7], "nf": [0, 0, 0, 0], "f2b": [1, 5, 300, 0], "nueva": [0, 0, 0, 0],
        })
        textos = {r.texto.split(":")[0]: r.nivel for r in c.lo_del_analizador(respuesta, HOY)}
        self.assertEqual(
            (textos["Entrada ssh"], textos["Entrada nf"], textos["Entrada f2b"]), ("bien", "aviso", "aviso")
        )
        # Recién instalado (un solo día con pasadas): sin datos o sin eventos es una nota, no un aviso.
        respuesta["activos"] = 1
        textos = {r.texto.split(":")[0]: r.nivel for r in c.lo_del_analizador(respuesta, HOY)}
        self.assertEqual((textos["Entrada ssh"], textos["Entrada nf"], textos["Entrada f2b"]), ("bien", "nota", "nota"))

    def test_estado_roto_y_configuracion_mala(self):
        self.escribir("datos/analizador/estado.json", "{roto")
        self.escribir("conf/atalaya.conf", "[entrada.x]\ntipo = fichero\nfuente = fail2ban\nruta = /etc/shadow\n")
        respuesta = self.preguntar()
        self.assertEqual(respuesta["estado"], "roto")
        self.assertTrue(respuesta["config"])
        self.assertEqual(niveles(c.lo_del_analizador(respuesta, HOY))[0], "mal")


class LeerRespuesta(unittest.TestCase):
    BUENA = {"config": [], "prefijos": {"nf": "atalaya:"}, "estado": "bien", "entradas": {"ssh": [1, 2, 3, 4]},
             "activos": 2, "parte": "2026-12-28", "paises": 3}

    def test_buena_y_todas_las_que_no_valen(self):
        self.assertEqual(c.leer_respuesta(json.dumps(self.BUENA).encode())["paises"], 3)
        malas = [
            None, b"", b"[]", b"{roto",
            {**self.BUENA, "otra": 1},
            {**self.BUENA, "prefijos": {"nf": 'x"; rm -rf /'}},
            {**self.BUENA, "prefijos": {"Nf/..": "a"}},
            {**self.BUENA, "estado": "perfecto"},
            {**self.BUENA, "entradas": {"ssh": [1, 2, 3]}},
            {**self.BUENA, "entradas": {"ssh": [1, 2, -3, 4]}},
            {**self.BUENA, "entradas": {"ssh": [1, 2, True, 4]}},
            {**self.BUENA, "parte": "ayer"},
            {**self.BUENA, "paises": "3"},
            {**self.BUENA, "activos": 8},
            {**self.BUENA, "config": ["x"] * 21},
        ]
        for mala in malas:
            with self.subTest(mala=mala):
                datos = mala if mala is None or isinstance(mala, bytes) else json.dumps(mala).encode()
                self.assertIsNone(c.leer_respuesta(datos))

    def test_los_errores_de_la_configuracion_salen_limpios(self):
        respuesta = c.leer_respuesta(json.dumps({**self.BUENA, "config": ["mal\x1b[31m rojo\notra"]}).encode())
        self.assertNotIn("\x1b", respuesta["config"][0])
        self.assertNotIn("\n", respuesta["config"][0])


class Webs(unittest.TestCase):
    """ADR 0023: qué servicios web se vigilan, y qué se queda fuera."""

    def mirar(self, vistas, hay=([], False), **opciones):
        return [(r.nivel, r.texto) for r in c.webs(Web(**opciones), lambda web: {"servicios": vistas},
                                                   lambda: hay)]

    def test_las_que_se_vigilan(self):
        self.assertEqual(self.mirar(["nginx.service", "php8.4-fpm.service"]),
                         [("bien", "Webs vigiladas: nginx.service, php8.4-fpm.service.")])

    def test_ninguna(self):
        [(nivel, texto)] = self.mirar([])
        self.assertEqual(nivel, "nota")
        self.assertIn("servicios, en la sección [web]", texto)

    def test_una_configurada_que_no_esta(self):
        resultados = self.mirar(["nginx.service"], servicios=("app.service", "nginx.service"))
        self.assertEqual([n for n, _ in resultados], ["bien", "aviso"])
        self.assertIn("app.service", resultados[1][1])
        self.assertEqual(self.mirar(["web@.service"], servicios=("web@10.0.0.1.service",))[0][0], "bien")

    def test_contenedores(self):
        """ADR 0024."""
        self.assertEqual(self.mirar(["nginx.service", "docker:tienda"], (["base", "cola", "tienda"], False)), [
            ("bien", "Webs vigiladas: nginx.service, contenedor tienda."),
            ("nota", "Contenedores que no se vigilan: base, cola. Si alguno es una web, ponlo en contenedores, en la "
                     "sección [web]."),
        ])
        self.assertEqual(self.mirar(["docker:tienda"], (["tienda"], False)), [("bien", "Webs vigiladas: contenedor tienda.")])
        muchos = self.mirar(["nginx.service"], ([f"c{n:02}" for n in range(30)], False))[1][1]
        self.assertIn("c19 y 10 más. Si", muchos)
        self.assertNotIn("c20", muchos)

    def test_muchas_webs_en_contenedores(self):
        # El lote lleva 20 como mucho: de los demás no se puede decir que no se vigilen.
        textos = [t for _, t in self.mirar([f"docker:c{n:02}" for n in range(20)], ([f"c{n:02}" for n in range(30)], False))]
        self.assertFalse([t for t in textos if "que no se vigilan" in t])
        self.assertIn("solo salen 20", textos[1])

    def test_contenedor_configurado_y_nombres_que_no_se_leen(self):
        [_, (nivel, texto), _] = self.mirar(["nginx.service"], (["a1b2c3d4e5f6"], False), contenedores=("tienda",))
        self.assertEqual(nivel, "aviso")
        self.assertIn("identificador", texto)

    def test_contenedores_que_no_son_de_docker(self):
        [_, (nivel, texto)] = self.mirar(["nginx.service"], ([], True))
        self.assertEqual(nivel, "nota")
        self.assertIn("Podman", texto)

    def test_un_contenedor_configurado_que_no_esta(self):
        resultados = self.mirar(["docker:api-1"], (["api-1", "base"], False), contenedores=("api-*", "tienda"))
        self.assertEqual([n for n, _ in resultados], ["bien", "aviso", "nota"])
        self.assertIn("tienda", resultados[1][1])
        self.assertIn("docker ps", resultados[1][1])

    def test_apagada_o_sin_proc(self):
        self.assertEqual([n for n, _ in self.mirar(["nginx.service"], (["base"], True), activa=False)], ["nota"])

        def roto(web):
            raise OSError("sin /proc")
        self.assertEqual([r.nivel for r in c.webs(Web(), roto, lambda: ([], False))], ["mal"])


class Subidas(unittest.TestCase):
    """ADR 0023, señal 5: qué carpetas de subidas se miran."""

    BASE = {"carpetas": ["/srv/a/uploads"], "cuantas_carpetas": 1, "ficheros": [], "cuantos": 0, "cuantos_enlaces": 0,
            "parcial": False, "sin_ver": []}

    def mirar(self, opciones=None, **cambios):
        return [(r.nivel, r.texto) for r in c.subidas(Web(**(opciones or {})),
                                                      lambda extra, ignorar: ({**self.BASE, **cambios}, []))]

    def test_las_que_se_vigilan(self):
        self.assertEqual(self.mirar(), [("bien", "Carpetas de subidas vigiladas: /srv/a/uploads.")])
        muchas = [f"/srv/{n}/uploads" for n in range(9)]
        self.assertIn("/srv/4/uploads y 4 más.", self.mirar(carpetas=muchas, cuantas_carpetas=9)[0][1])

    def test_ninguna(self):
        [(nivel, texto)] = self.mirar(carpetas=[], cuantas_carpetas=0)
        self.assertEqual(nivel, "nota")
        self.assertIn("carpetas_subidas", texto)

    def test_lo_que_no_se_ve(self):
        notas = [{"ruta": "/srv/b", "motivo": m} for m in ("permiso", "enlace", "no-existe")]
        resultados = self.mirar(sin_ver=notas, parcial=True)
        self.assertEqual([n for n, _ in resultados], ["bien", "aviso", "aviso", "aviso", "aviso"])
        for (_, texto), dice in zip(resultados[1:], ("no se ha llegado", "permiso", "enlace", "no existe")):
            self.assertIn(dice, texto)

    def test_enlaces_y_aplicaciones_conocidas(self):
        enlaces = [{"ruta": f"/srv/a/uploads/{n}", "que": "enlace", "huella": "", "cambio": 1} for n in range(5)]
        [_, codigo, enlace] = self.mirar(ficheros=enlaces, cuantos_enlaces=9,
                                         sin_ver=[{"ruta": "/srv/m/files", "motivo": "codigo"}])
        self.assertEqual((codigo[0], enlace[0]), ("nota", "aviso"))
        self.assertIn("/srv/m/files no se mira", codigo[1])
        self.assertIn("/srv/a/uploads/2 y 6 más.", enlace[1])

    def test_drupal(self):
        twig = {"ruta": "/srv/d/sites/default/files/php/twig/a/b.php", "que": "php", "huella": "", "cambio": 1}
        self.assertIn(("aviso", "Si esa web usa Drupal, guarda ahí PHP de su caché y avisará cada vez que cambie. En la sección [web]: "
                       "subidas_ignorar = /srv/d/sites/default/files/php/twig/*"),
                      self.mirar(ficheros=[twig, twig], cuantos=2))

    def test_apagada_o_rota(self):
        self.assertEqual([n for n, _ in self.mirar({"subidas": False})], ["nota"])
        self.assertEqual(self.mirar({"activa": False, "subidas": False}), [])  # ya lo dice webs()
        self.assertEqual([r.nivel for r in c.subidas(Web(), lambda *_: (None, ["mal"]))], ["mal"])


class LoDelAnalizador(unittest.TestCase):
    def test_parte_viejo_y_base_de_paises(self):
        respuesta = dict(LeerRespuesta.BUENA, parte="2026-12-20", paises=90, entradas={})
        textos = [r.texto for r in c.lo_del_analizador(respuesta, HOY) if r.nivel == "aviso"]
        self.assertEqual(len(textos), 2)
        self.assertEqual(niveles(c.lo_del_analizador(None, HOY)), ["mal"])
        sin_base = dict(LeerRespuesta.BUENA, paises=None, entradas={})
        self.assertIn("systemctl start atalaya-paises.service", c.lo_del_analizador(sin_base, HOY)[-1].texto)

    def test_una_entrada_sin_fallos_de_sudo_es_lo_normal(self):
        for bytes_ in (0, 500):
            respuesta = dict(LeerRespuesta.BUENA, activos=9, entradas={"sudo": [9, 9, bytes_, 0]})
            self.assertIn("aviso", niveles(c.lo_del_analizador(respuesta, HOY)))
            resultados = c.lo_del_analizador(respuesta, HOY, {"sudo"})
            self.assertNotIn("aviso", niveles(resultados))
            self.assertIn("ningún intento fallido en 9 días", " ".join(r.texto for r in resultados))

    def test_codigo_de_salida(self):
        r = c.Resultado
        self.assertEqual(c.codigo([r("bien", ""), r("nota", "")]), 0)
        self.assertEqual(c.codigo([r("bien", ""), r("aviso", "")]), 1)
        self.assertEqual(c.codigo([r("aviso", ""), r("mal", "")]), 2)


if __name__ == "__main__":
    unittest.main()
