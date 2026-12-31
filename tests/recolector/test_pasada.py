import json
import os
import stat
import unittest
from datetime import timedelta
from unittest import mock

from atalaya.nucleo.config import ErrorConfiguracion
from atalaya.nucleo.ficheros import FicheroInseguro
from atalaya.recolector import lote, pasada
from tests.ayuda import AHORA, AL_DIA, ConCarpeta, al_dia


class Pasada(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.grupo = os.getgid()
        self.registro = self.escribir("log/auth.log", "vieja\n")
        self.configurar(f"[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = {self.registro}\n")
        self.datos = os.path.join(self.carpeta, "datos")
        os.makedirs(os.path.join(self.datos, "recogida"), mode=0o700)
        os.chmod(os.path.join(self.datos, "recogida"), 0o700)
        self.compartida = os.path.join(self.datos, "entrada")
        os.makedirs(self.compartida)
        os.chmod(self.compartida, 0o2770)

    def configurar(self, texto: str) -> None:
        self.escribir("conf/atalaya.conf", texto)

    def pasar(self):
        return pasada.pasada(
            self.grupo, os.path.join(self.carpeta, "conf"), self.datos, AHORA, self.yo, self.carpeta,
            (os.path.join(self.carpeta, "log"),), hacer_foto=None, hacer_medidas=None,
            hacer_subidas=None
        )

    def añadir(self, texto: str) -> None:
        with open(self.registro, "a", encoding="utf-8") as fichero:
            fichero.write(texto)

    def lotes(self) -> list[str]:
        return sorted(n for n in os.listdir(self.compartida) if n.startswith("lote-"))

    def test_primera_pasada_sin_lote_y_despues_lo_nuevo(self):
        self.assertIsNone(self.pasar().lote)
        self.añadir("nueva 1\nnueva 2\n")
        resumen = self.pasar()
        self.assertEqual(self.lotes(), [resumen.lote])
        carpeta = os.path.join(self.compartida, resumen.lote)
        with open(os.path.join(carpeta, "ssh.log"), "rb") as fichero:
            self.assertEqual(fichero.read(), b"nueva 1\nnueva 2\n")
        with open(os.path.join(carpeta, "lote.json"), encoding="utf-8") as fichero:
            manifiesto = json.load(fichero)
        esperado = {"fuente": "ssh_authlog", "bytes": 16, "lineas": 2, "notas": []}
        self.assertEqual(manifiesto["entradas"]["ssh"], esperado)
        self.assertIsNone(self.pasar().lote)  # sin nada nuevo, ningún lote

    def test_permisos_del_lote_y_nada_a_medias_en_la_carpeta_propia(self):
        self.pasar()
        self.añadir("x\n")
        carpeta = os.path.join(self.compartida, self.pasar().lote)
        self.assertEqual(stat.S_IMODE(os.stat(carpeta).st_mode), 0o770)
        for nombre in ("ssh.log", "lote.json"):
            info = os.stat(os.path.join(carpeta, nombre))
            self.assertEqual((stat.S_IMODE(info.st_mode), info.st_gid), (0o640, self.grupo))
        self.assertEqual(os.listdir(os.path.join(self.datos, "recogida")), ["estado.json"])

    def test_si_falla_el_lote_no_se_pierde_nada(self):
        self.pasar()
        self.añadir("importante\n")
        with mock.patch.object(lote, "escribir", side_effect=OSError("disco lleno")):
            with self.assertRaises(OSError):
                self.pasar()
        resumen = self.pasar()
        with open(os.path.join(self.compartida, resumen.lote, "ssh.log"), "rb") as fichero:
            self.assertEqual(fichero.read(), b"importante\n")

    def test_con_demasiados_lotes_espera_sin_avanzar(self):
        self.pasar()
        for i in range(lote.MAXIMO_PENDIENTES):
            os.mkdir(os.path.join(self.compartida, f"lote-{i:02d}"))
        self.añadir("espera\n")
        self.assertTrue(self.pasar().atrasado)
        os.rmdir(os.path.join(self.compartida, "lote-00"))
        resumen = self.pasar()
        with open(os.path.join(self.compartida, resumen.lote, "ssh.log"), "rb") as fichero:
            self.assertEqual(fichero.read(), b"espera\n")

    def test_un_registro_cambiado_por_un_enlace_es_un_problema_en_el_lote(self):
        self.pasar()
        secreto = self.escribir("secreto", "no\n")
        os.unlink(self.registro)
        os.symlink(secreto, self.registro)
        resumen = self.pasar()
        self.assertEqual(len(resumen.problemas), 1)
        self.assertIn("enlace simbólico", resumen.problemas[0])
        with open(os.path.join(self.compartida, resumen.lote, "lote.json"), encoding="utf-8") as fichero:
            self.assertEqual(json.load(fichero)["problemas"], resumen.problemas)

    def test_la_configuracion_ajena_al_recolector_no_carga_modulos(self):
        # Una regla que no existe: el recolector no la mira (es cosa del analizador), y no carga ningún módulo.
        self.configurar(f"[entrada.ssh]\ntipo = fichero\nfuente = no_existe\nruta = {self.registro}\nraro = 1\n"
                        "[regla.no_existe]\n[salida.tampoco]\n")
        self.assertEqual(self.pasar().problemas, [])

    def test_r12_capa_1_fuera_de_las_permitidas(self):
        fuera = self.escribir("otra/x.log", "")
        self.configurar(f"[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = {fuera}\n")
        with self.assertRaisesRegex(ErrorConfiguracion, "solo se puede vigilar dentro"):
            self.pasar()

    def test_r10_carpetas_inseguras(self):
        os.chmod(self.compartida, 0o2777)
        with self.assertRaisesRegex(FicheroInseguro, "sin escritura para otros"):
            self.pasar()
        os.chmod(self.compartida, 0o2770)
        os.chmod(os.path.join(self.datos, "recogida"), 0o770)
        with self.assertRaisesRegex(FicheroInseguro, "chmod go-w"):
            self.pasar()

    def test_estado_roto_empieza_de_cero(self):
        self.pasar()
        with open(os.path.join(self.datos, "recogida", "estado.json"), "w", encoding="utf-8") as fichero:
            fichero.write('{"entradas": {"ssh": {"ruta": 1}}}')
        resumen = self.pasar()
        self.assertIn("estado del recolector estaba roto", resumen.problemas[0])


if __name__ == "__main__":
    unittest.main()


class ConMedidas(Pasada):
    def pasar_con(self, momento, hacer, actualizaciones=None, sin_vigilar=None):
        return pasada.pasada(
            self.grupo, os.path.join(self.carpeta, "conf"), self.datos, momento, self.yo, self.carpeta,
            (os.path.join(self.carpeta, "log"),), hacer_foto=None, hacer_medidas=hacer,
            hacer_actualizaciones=actualizaciones, hacer_sin_vigilar=sin_vigilar,
            hacer_subidas=None
        )

    def test_sin_vigilar_una_vez_al_dia(self):
        from datetime import timedelta

        medida = {"carga": [0.1, 0.2, 0.3], "nucleos": 2, "discos": []}
        cosas = {"cosas": [{"que": "programa", "ruta": "/opt/a", "version": "", "detalle": ""}], "cuantas": 1}
        llamadas = []

        def mirar():
            llamadas.append(1)
            return cosas, ["software sin vigilar: búsqueda cortada a las 20000 carpetas"]

        resumen = self.pasar_con(AHORA, lambda: dict(medida), sin_vigilar=mirar)
        self.assertTrue(resumen.sin_vigilar)
        self.assertEqual(self.lote(resumen)["medidas"]["sin_vigilar"], cosas)
        self.assertEqual(resumen.problemas, ["software sin vigilar: búsqueda cortada a las 20000 carpetas"])
        for horas in (1, 23):
            resumen = self.pasar_con(AHORA + timedelta(hours=horas), lambda: dict(medida), sin_vigilar=mirar)
            self.assertNotIn("sin_vigilar", self.lote(resumen)["medidas"])
            self.assertFalse(resumen.sin_vigilar)
        resumen = self.pasar_con(AHORA + timedelta(hours=24), lambda: dict(medida), sin_vigilar=mirar)
        self.assertIn("sin_vigilar", self.lote(resumen)["medidas"])
        self.assertEqual(len(llamadas), 2)

    def test_si_la_busqueda_falla_no_va_nada_y_se_reintenta_manana(self):
        from datetime import timedelta

        medida = {"carga": [0.1, 0.2, 0.3], "nucleos": 2, "discos": []}
        fallo = "software sin vigilar: la búsqueda como nobody no ha funcionado"
        llamadas = []

        def mirar():
            llamadas.append(1)
            return None, [fallo]

        resumen = self.pasar_con(AHORA, lambda: dict(medida), sin_vigilar=mirar)
        self.assertNotIn("sin_vigilar", self.lote(resumen)["medidas"])
        self.assertEqual((resumen.sin_vigilar, resumen.problemas), (False, [fallo]))
        self.pasar_con(AHORA + timedelta(hours=1), lambda: dict(medida), sin_vigilar=mirar)
        self.assertEqual(len(llamadas), 1)

    def test_sin_vigilar_apagado(self):
        self.configurar(f"[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = {self.registro}\n"
                        "[medidas]\nsin_vigilar = no\n")
        resumen = self.pasar_con(AHORA, lambda: {"carga": [0, 0, 0], "nucleos": 1, "discos": []},
                                 sin_vigilar=lambda: self.fail("no tenía que buscar"))
        self.assertNotIn("sin_vigilar", self.lote(resumen)["medidas"])

    def lote(self, resumen) -> dict:
        with open(os.path.join(self.compartida, resumen.lote, "lote.json"), encoding="utf-8") as fichero:
            return json.load(fichero)

    def test_si_esta_al_dia_va_con_las_medidas_cada_hora(self):
        from datetime import timedelta

        medida = {"carga": [0.1, 0.2, 0.3], "nucleos": 2, "discos": []}
        llamadas = []

        def mirar():
            llamadas.append(1)
            return dict(AL_DIA), ["actualizaciones: apt-config no ha funcionado"]

        resumen = self.pasar_con(AHORA, lambda: dict(medida), mirar)
        self.assertTrue(resumen.actualizaciones)
        self.assertEqual(self.lote(resumen)["medidas"]["actualizaciones"], AL_DIA)
        self.assertEqual(resumen.problemas, ["actualizaciones: apt-config no ha funcionado"])
        for minutos in (5, 55):  # medidas sí, actualizaciones no: hasta que pase una hora
            resumen = self.pasar_con(AHORA + timedelta(minutes=minutos), lambda: dict(medida), mirar)
            self.assertNotIn("actualizaciones", self.lote(resumen)["medidas"])
        self.assertIn("actualizaciones", self.lote(self.pasar_con(AHORA + timedelta(minutes=60),
                                                                  lambda: dict(medida), mirar))["medidas"])
        self.assertEqual(len(llamadas), 2)

    def test_actualizaciones_desactivadas(self):
        self.configurar(f"[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = {self.registro}\n"
                        "[medidas]\nactualizaciones = no\n")
        resumen = self.pasar_con(AHORA, lambda: {"carga": [0, 0, 0], "nucleos": 1, "discos": []}, al_dia())
        self.assertNotIn("actualizaciones", self.lote(resumen)["medidas"])

    def test_las_medidas_van_en_el_lote_cada_cinco_minutos(self):
        from datetime import timedelta

        medida = {"carga": [0.1, 0.2, 0.3], "nucleos": 2, "discos": []}
        resumen = self.pasar_con(AHORA, lambda: medida)
        self.assertTrue(resumen.medidas)
        with open(os.path.join(self.compartida, resumen.lote, "lote.json"), encoding="utf-8") as fichero:
            self.assertEqual(json.load(fichero)["medidas"], medida)
        self.assertIsNone(self.pasar_con(AHORA + timedelta(minutes=4), lambda: medida).lote)
        self.assertTrue(self.pasar_con(AHORA + timedelta(minutes=5), lambda: medida).medidas)

    def test_si_no_se_puede_medir_es_un_problema_y_no_se_reintenta_en_cada_pasada(self):
        from datetime import timedelta

        def rota():
            raise OSError("sin /proc")

        resumen = self.pasar_con(AHORA, rota)
        self.assertEqual(resumen.problemas, ["medidas del sistema: sin /proc"])
        self.assertIsNone(self.pasar_con(AHORA + timedelta(minutes=1), rota).lote)

    def test_desactivadas(self):
        self.configurar(f"[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = {self.registro}\n"
                        "[medidas]\nactiva = no\n")
        self.assertIsNone(self.pasar_con(AHORA, lambda: {"carga": [0, 0, 0], "nucleos": 1, "discos": []}).lote)


class Procesos(Pasada):
    def test_la_parte_procesos_solo_deja_los_servicios(self):
        viejos = [{"unidad": "nginx.service", "ficheros": ["libc.so.6"]}]
        resumen = pasada.pasada(
            self.grupo, os.path.join(self.carpeta, "conf"), self.datos, AHORA, self.yo, self.carpeta,
            (os.path.join(self.carpeta, "log"),), hacer_foto=lambda ignorar: b"foto\n",
            hacer_medidas=lambda: {"carga": [0, 0, 0], "nucleos": 1, "discos": []}, parte="procesos",
            hacer_actualizaciones=al_dia(), hacer_servicios=lambda: viejos,
            hacer_sin_vigilar=lambda: self.fail("la parte procesos no busca software sin vigilar"), hacer_web=None,
            hacer_subidas=None
        )
        self.assertTrue(resumen.servicios)
        self.assertFalse(resumen.foto or resumen.medidas)
        with open(os.path.join(self.compartida, resumen.lote, "lote.json"), encoding="utf-8") as fichero:
            manifiesto = json.load(fichero)
        self.assertEqual((manifiesto["servicios"], manifiesto["entradas"]), (viejos, {}))
        self.assertTrue(os.path.exists(os.path.join(self.datos, "recogida", "estado-procesos.json")))

    def test_las_demas_partes_no_miran_los_procesos(self):
        for parte in ("todo", "sistema", "registros"):
            with self.subTest(parte=parte):
                resumen = pasada.pasada(
                    self.grupo, os.path.join(self.carpeta, "conf"), self.datos, AHORA, self.yo, self.carpeta,
                    (os.path.join(self.carpeta, "log"),), hacer_foto=None, hacer_medidas=None, parte=parte,
                    hacer_servicios=lambda: self.fail("no tenía que mirar los procesos"),
                    hacer_web=lambda web: self.fail("no tenía que mirar la web"),
                    hacer_subidas=None
                )
                self.assertFalse(resumen.servicios)


class LaWeb(Pasada):
    """ADR 0023: la parte procesos mira la web en cada pasada, y las librerías viejas, cada hora."""

    def setUp(self):
        super().setUp()
        self.web = {"servicios": ["nginx.service"], "usuarios": ["www-data"], "procesos": [], "conexiones": []}
        self.shell = {**self.web, "procesos": [{"servicio": "nginx.service", "usuario": "www-data",
                                                "programa": "/usr/bin/dash", "pid": 7, "senal": "shell"}]}
        self.vistas, self.librerias = [], []

    def mirar(self, minutos, web=None, servicios=None):
        def hacer_web(opciones):
            self.vistas.append(opciones)
            if isinstance(web, Exception):
                raise web
            return web or self.web

        def hacer_servicios():
            self.librerias.append(minutos)
            if isinstance(servicios, Exception):
                raise servicios
            return []

        resumen = pasada.pasada(
            self.grupo, os.path.join(self.carpeta, "conf"), self.datos, AHORA + timedelta(minutes=minutos), self.yo,
            self.carpeta, (os.path.join(self.carpeta, "log"),), parte="procesos", hacer_servicios=hacer_servicios,
            hacer_web=hacer_web,
            hacer_subidas=None)
        if resumen.lote is None:
            return resumen, None
        with open(os.path.join(self.compartida, resumen.lote, "lote.json"), encoding="utf-8") as fichero:
            return resumen, json.load(fichero)

    def test_la_web_siempre_y_las_librerias_cada_hora(self):
        resumen, manifiesto = self.mirar(0)
        self.assertTrue(resumen.web and resumen.servicios)
        self.assertEqual((manifiesto["web"], manifiesto["servicios"]), (self.web, []))
        self.assertEqual(self.mirar(1)[1], None)  # sin cambios, ningún lote
        resumen, manifiesto = self.mirar(2, self.shell)
        self.assertEqual(manifiesto["web"], self.shell)
        self.assertNotIn("servicios", manifiesto)
        self.assertIsNone(self.mirar(3, self.shell)[1])
        self.assertEqual(self.mirar(4)[1]["web"], self.web)  # el intruso se ha ido
        self.assertNotIn("web", self.mirar(60)[1])
        self.assertEqual((len(self.vistas), self.librerias), (6, [0, 60]))

    def test_una_vez_al_dia_aunque_no_cambie(self):
        self.mirar(0)
        self.assertNotIn("web", self.mirar(24 * 60 - 1)[1])
        self.assertIn("web", self.mirar(24 * 60)[1])

    def test_si_falla_una_la_otra_sale_igual(self):
        resumen, manifiesto = self.mirar(0, OSError("sin /proc"))
        self.assertEqual(resumen.problemas, ["servicios web: sin /proc"])
        self.assertEqual((manifiesto["servicios"], "web" in manifiesto), ([], False))
        resumen, manifiesto = self.mirar(60, None, OSError("roto"))
        self.assertEqual(resumen.problemas, ["servicios con librerías viejas: roto"])
        self.assertEqual((manifiesto["web"], "servicios" in manifiesto), (self.web, False))

    def test_opciones_y_desactivada(self):
        self.configurar("[web]\nservicios = app.service\n")
        self.mirar(0)
        self.assertEqual(self.vistas[0].servicios, ("app.service",))
        self.configurar("[web]\nactiva = no\n")
        self.mirar(1)
        self.assertEqual(len(self.vistas), 1)
        self.configurar("[medidas]\nactualizaciones = no\n")  # no tiene que ver con la web
        self.mirar(120)
        self.assertEqual((len(self.vistas), self.librerias), (2, [0]))

    def test_estado_de_una_version_anterior_y_estado_roto(self):
        fichero = os.path.join(self.datos, "recogida", "estado-procesos.json")
        self.escribir("datos/recogida/estado-procesos.json", '{"version": 1, "entradas": {}}')
        self.assertEqual(self.mirar(0)[0].problemas, [])
        with open(fichero, encoding="utf-8") as abierto:
            bueno = json.load(abierto)
        for clave, malo in (("servicios", -1), ("servicios", True), ("web", {"huella": "x", "momento": 1}), ("web", 3)):
            with open(fichero, "w", encoding="utf-8") as abierto:
                json.dump({**bueno, clave: malo}, abierto)
            with self.subTest(clave=clave, malo=malo):
                self.assertIn("roto", self.mirar(1)[0].problemas[0])


SUBIDAS = {"carpetas": ["/srv/a/uploads"], "cuantas_carpetas": 1, "cuantos": 0, "cuantos_enlaces": 0, "parcial": False, "sin_ver": [],
           "ficheros": []}


class LasSubidas(Pasada):
    """ADR 0023, señal 5: la parte sistema mira las carpetas de subidas cada 15 minutos."""

    def setUp(self):
        super().setUp()
        self.vistas = []

    def mirar(self, minutos, subidas=(SUBIDAS, []), parte="sistema", sin_vigilar=None):
        def hacer(extra, ignorar):
            self.vistas.append((minutos, extra, ignorar) if ignorar else (minutos, extra))
            if isinstance(subidas, Exception):
                raise subidas
            return subidas

        resumen = pasada.pasada(
            self.grupo, os.path.join(self.carpeta, "conf"), self.datos, AHORA + timedelta(minutes=minutos), self.yo,
            self.carpeta, (os.path.join(self.carpeta, "log"),), hacer_foto=None, parte=parte,
            hacer_medidas=(lambda: {"carga": [0, 0, 0], "nucleos": 1, "discos": []}) if sin_vigilar else None,
            hacer_actualizaciones=None, hacer_sin_vigilar=sin_vigilar, hacer_servicios=None, hacer_web=None,
            hacer_subidas=hacer)
        if resumen.lote is None:
            return resumen, None
        with open(os.path.join(self.compartida, resumen.lote, "lote.json"), encoding="utf-8") as fichero:
            return resumen, json.load(fichero)

    def cuando(self):
        return [vista[0] for vista in self.vistas]

    def test_cada_quince_minutos_y_solo_si_cambia(self):
        resumen, manifiesto = self.mirar(0)
        self.assertTrue(resumen.subidas)
        self.assertRegex(manifiesto["subidas"].pop("ajustes"), "^[0-9a-f]{16}$")
        self.assertEqual(manifiesto["subidas"], SUBIDAS)
        self.assertIsNone(self.mirar(14)[1])
        self.assertIsNone(self.mirar(15)[1])
        con_algo = {**SUBIDAS, "cuantos": 1, "ficheros": [
            {"ruta": "/srv/a/uploads/x.php", "que": "php", "huella": "", "cambio": 1}]}
        self.assertIsNone(self.mirar(16, (con_algo, []))[1])
        self.assertEqual(self.mirar(30, (con_algo, []))[1]["subidas"]["cuantos"], 1)
        self.assertEqual(self.cuando(), [0, 15, 30])

    def test_una_vez_al_dia_aunque_no_cambie(self):
        self.mirar(0)
        self.assertIsNone(self.mirar(24 * 60 - 1)[1])
        self.assertIn("subidas", self.mirar(24 * 60 + 14)[1])

    def test_el_reloj_hacia_atras(self):
        self.mirar(600)
        self.mirar(0)
        self.assertEqual(self.cuando(), [600, 0])

    def test_si_falla_se_dice_y_se_sigue_a_los_quince_minutos(self):
        for minutos, malo, dice in ((0, (None, ["no ha funcionado"]), "no ha funcionado"),
                                    (15, OSError("roto"), "subidas de la web: roto")):
            resumen, manifiesto = self.mirar(minutos, malo)
            self.assertEqual((resumen.problemas, "subidas" in manifiesto), ([dice], False))
        self.assertIsNone(self.mirar(16)[1])
        self.assertIn("subidas", self.mirar(30)[1])

    def test_no_a_la_vez_que_el_software_sin_vigilar(self):
        buscar = lambda: ({"cosas": [], "cuantas": 0}, [])  # noqa: E731
        self.assertNotIn("subidas", self.mirar(0, sin_vigilar=buscar)[1])
        self.assertIn("subidas", self.mirar(1, sin_vigilar=buscar)[1])

    def test_en_que_partes(self):
        for parte in ("registros", "procesos"):
            self.mirar(0, parte=parte)
        self.assertEqual(self.vistas, [])
        self.mirar(0, parte="todo")
        self.assertEqual(self.cuando(), [0])

    def test_opciones(self):
        self.configurar("[web]\ncarpetas_subidas = /srv/b/c\nsubidas_cada = 1h\n")
        otra = self.mirar(0)[1]["subidas"]["ajustes"]
        self.mirar(59)
        self.assertEqual(self.vistas, [(0, ("/srv/b/c",))])
        self.configurar("")
        self.assertNotEqual(self.mirar(60)[1]["subidas"]["ajustes"], otra)  # aunque lo que hay sea lo mismo
        self.configurar("[web]\nsubidas_ignorar = /srv/x/*\n")
        self.assertIn("subidas", self.mirar(120)[1])  # quitar o poner una ruta también cambia los ajustes
        self.assertEqual(self.vistas.pop(), (120, (), ("/srv/x/*",)))
        for texto in ("[web]\nsubidas = no\n", "[web]\nactiva = no\n"):
            self.configurar(texto)
            self.mirar(600)
        self.assertEqual(self.cuando(), [0, 60])

    def test_estado_roto(self):
        self.mirar(0)
        fichero = os.path.join(self.datos, "recogida", "estado-sistema.json")
        with open(fichero, encoding="utf-8") as abierto:
            bueno = json.load(abierto)
        for clave, malo in (("subidas", 3), ("subidas", {"huella": "x", "momento": 1}), ("subidas_buscado", -1)):
            with open(fichero, "w", encoding="utf-8") as abierto:
                json.dump({**bueno, clave: malo}, abierto)
            with self.subTest(clave=clave, malo=malo):
                self.assertIn("roto", self.mirar(1)[0].problemas[0])


class Partes(Pasada):
    def pasar_parte(self, parte, momento=AHORA):
        medida = {"carga": [0.1, 0.2, 0.3], "nucleos": 2, "discos": []}
        return pasada.pasada(
            self.grupo, os.path.join(self.carpeta, "conf"), self.datos, momento, self.yo, self.carpeta,
            (os.path.join(self.carpeta, "log"),), hacer_foto=lambda ignorar: b"foto\n",
            hacer_medidas=lambda: dict(medida), parte=parte, hacer_actualizaciones=al_dia(),
            hacer_sin_vigilar=None, hacer_sesiones=None, indice_dpkg=None, dpkg_trabajando=None,
            hacer_subidas=None
        )

    def test_registros_y_sistema_por_separado_y_con_su_estado(self):
        from datetime import timedelta

        self.pasar_parte("registros")  # la primera vez, desde el final
        self.añadir("nueva\n")
        registros = self.pasar_parte("registros", AHORA + timedelta(minutes=1))
        self.assertFalse(registros.foto or registros.medidas)
        with open(os.path.join(self.compartida, registros.lote, "lote.json"), encoding="utf-8") as fichero:
            self.assertEqual(list(json.load(fichero)["entradas"]), ["ssh"])
        sistema = self.pasar_parte("sistema", AHORA + timedelta(minutes=1))
        self.assertTrue(sistema.foto and sistema.medidas)
        with open(os.path.join(self.compartida, sistema.lote, "lote.json"), encoding="utf-8") as fichero:
            self.assertEqual(json.load(fichero)["entradas"], {})
        recogida = os.path.join(self.datos, "recogida")
        self.assertEqual(sorted(n for n in os.listdir(recogida) if n.startswith("estado")),
                         ["estado-sistema.json", "estado.json"])
        with open(os.path.join(recogida, "estado.json"), encoding="utf-8") as fichero:
            self.assertNotIn("foto", json.load(fichero))  # la foto es del estado de «sistema»

    def test_parte_desconocida(self):
        with self.assertRaises(ValueError):
            self.pasar_parte("otra")


class Sesiones(Pasada):
    """ADR 0020: quién está conectado va en el lote solo si ha cambiado (o con la foto, que es el latido)."""

    def pasar_sesiones(self, momento, hacer, foto=b"foto 2\n", parte="sistema"):
        return pasada.pasada(
            self.grupo, os.path.join(self.carpeta, "conf"), self.datos, momento, self.yo, self.carpeta,
            (os.path.join(self.carpeta, "log"),), hacer_foto=lambda ignorar: foto, hacer_medidas=None, parte=parte,
            hacer_sesiones=hacer, indice_dpkg=None, dpkg_trabajando=None,
            hacer_subidas=None
        )

    def manifiesto(self, resumen) -> dict:
        if resumen.lote is None:
            return {}
        with open(os.path.join(self.compartida, resumen.lote, "lote.json"), encoding="utf-8") as fichero:
            return json.load(fichero)

    def test_las_sesiones_solo_van_si_cambian(self):
        from datetime import timedelta

        una = {"lista": [{"usuario": "lab", "servicio": "sshd", "clase": "user", "tipo": "tty", "desde": 5}],
               "apt": 7, "arranque": 1}
        primera = self.pasar_sesiones(AHORA, lambda: una)
        self.assertEqual(self.manifiesto(primera)["sesiones"], una)
        self.assertTrue(primera.sesiones)
        igual = self.pasar_sesiones(AHORA + timedelta(minutes=1), lambda: una)
        self.assertNotIn("sesiones", self.manifiesto(igual))
        self.assertFalse(igual.sesiones)
        nadie = {**una, "lista": []}
        cambio = self.pasar_sesiones(AHORA + timedelta(minutes=2), lambda: nadie)
        self.assertEqual(self.manifiesto(cambio)["sesiones"], nadie)
        # Con la foto del latido (cambia la foto), van también aunque no cambien.
        latido = self.pasar_sesiones(AHORA + timedelta(minutes=3), lambda: nadie, foto=b"foto 2\nusuario x 1 1 shell\n")
        self.assertEqual(self.manifiesto(latido)["sesiones"], nadie)

    def test_sin_foto_ni_registros_no_se_miran(self):
        self.configurar(f"[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = {self.registro}\n"
                        "[foto]\nactiva = no\n")
        self.pasar_sesiones(AHORA, lambda: self.fail("sin foto no se miran las sesiones"))
        self.configurar(f"[entrada.ssh]\ntipo = fichero\nfuente = ssh_authlog\nruta = {self.registro}\n")
        self.pasar_sesiones(AHORA, lambda: self.fail("la parte registros no mira las sesiones"), parte="registros")

    def test_si_loginctl_falla_se_dice_solo_al_mandar(self):
        from datetime import timedelta

        nada = {"lista": None, "apt": 0, "arranque": 1}
        primera = self.pasar_sesiones(AHORA, lambda: nada)
        self.assertEqual(primera.problemas, ["sesiones: loginctl no ha funcionado; no se sabe quién está conectado"])
        segunda = self.pasar_sesiones(AHORA + timedelta(minutes=1), lambda: nada)
        self.assertEqual(segunda.problemas, [])


class EsperaDpkg(Pasada):
    """ADR 0020: mientras dpkg instala, la foto espera, como mucho media hora; y lleva el índice de dpkg."""

    def pasar_foto(self, momento, trabajando, pedidas, indice=None):
        def hacer(ignorar, apt=None):
            pedidas.append(apt)
            return b"foto 2\nmira base\n" + str(momento).encode()

        return pasada.pasada(
            self.grupo, os.path.join(self.carpeta, "conf"), self.datos, momento, self.yo, self.carpeta,
            (os.path.join(self.carpeta, "log"),), hacer_foto=hacer, hacer_medidas=None, parte="sistema",
            hacer_sesiones=None, indice_dpkg=indice, dpkg_trabajando=lambda: trabajando,
            hacer_subidas=None
        )

    def test_la_foto_espera_a_dpkg_como_mucho_media_hora(self):
        from datetime import timedelta

        pedidas = []
        primera = self.pasar_foto(AHORA, True, pedidas)
        self.assertFalse(primera.foto)
        self.assertEqual(pedidas, [])
        casi = self.pasar_foto(AHORA + timedelta(minutes=29), True, pedidas)
        self.assertFalse(casi.foto)
        media = self.pasar_foto(AHORA + timedelta(minutes=30), True, pedidas)
        self.assertTrue(media.foto)
        self.assertEqual(media.problemas, ["dpkg lleva más de 30 minutos trabajando; la foto se hace igual"])
        acaba = self.pasar_foto(AHORA + timedelta(minutes=31), False, pedidas)
        self.assertTrue(acaba.foto)
        self.assertEqual(acaba.problemas, [])
        otra = self.pasar_foto(AHORA + timedelta(minutes=32), True, pedidas)  # otra vez: espera de nuevo
        self.assertFalse(otra.foto)

    def test_la_foto_recibe_el_indice_de_dpkg(self):
        pedidas, carpetas = [], []

        def indice(carpeta):
            carpetas.append(carpeta)
            return {"/etc/pam.d/sshd": "0" * 32}

        self.pasar_foto(AHORA, False, pedidas, indice)
        self.assertEqual(pedidas, [{"/etc/pam.d/sshd": "0" * 32}])
        self.assertEqual(carpetas, [os.path.join(self.datos, "recogida")])

    def test_si_el_indice_falla_la_foto_se_hace_sin_el(self):
        pedidas = []

        def roto(carpeta):
            raise OSError("disco lleno")

        resumen = self.pasar_foto(AHORA, False, pedidas, roto)
        self.assertTrue(resumen.foto)
        self.assertEqual(pedidas, [None])
        self.assertEqual(resumen.problemas, ["índice de dpkg: disco lleno"])
