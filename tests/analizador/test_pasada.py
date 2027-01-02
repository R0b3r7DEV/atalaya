import copy
import json
import os
import re
import types
import unittest
from datetime import timedelta
from unittest import mock

from atalaya.analizador import estado as estados
from atalaya.analizador import freno, lotes, parte, pasada
from atalaya.nucleo.contratos import Aviso, Gravedad, contiene_ip
from atalaya.nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces
from atalaya.recolector import lote
from tests.ayuda import AHORA, AL_DIA, ConCarpeta, contexto

H1, H2 = "a" * 64, "b" * 64
FOTO = f"foto 1\nusuario root 0 0 shell\nusuario lab 1000 1000 shell\ngrupo sudo 27 lab\npuerto tcp 22 red\n"
MARCA = "zz_usuario_inexistente_zz"
LINEAS = (
    "2026-12-28T11:58:01+01:00 h sshd-session[1]: Accepted publickey for lab from 203.0.113.7 port 1 ssh2\n"
    "2026-12-28T11:59:10+01:00 h sshd-session[2]: Invalid user admin from 198.51.100.9 port 2\n"
    "2026-12-28T11:59:20+01:00 h sshd-session[3]: Failed password for root from 198.51.100.9 port 3 ssh2\n"
    f"2026-12-28T11:59:30+01:00 h sshd-session[4]: Invalid user {MARCA} from 198.51.100.9 port 4\n"
)


class ConAnalizador(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.datos = os.path.join(self.carpeta, "datos")
        for nombre, modo in (("recogida", 0o700), ("entrada", 0o2770), ("analizador", 0o700), ("salida", 0o2770)):
            os.makedirs(os.path.join(self.datos, nombre))
            os.chmod(os.path.join(self.datos, nombre), modo)
        self.configurar("[entrada.ssh]\ntipo = journald\nfuente = ssh_authlog\nunidad = ssh.service\n")

    def configurar(self, texto: str) -> None:
        self.escribir("conf/atalaya.conf", texto)

    def lote(self, datos: str = "", foto: "str | None" = None, momento=AHORA, problemas=None, otras=(),
             medidas=None, sesiones=None) -> str:
        recogida = abrir_carpeta_sin_enlaces(os.path.join(self.datos, "recogida"))
        entrada = abrir_carpeta_sin_enlaces(os.path.join(self.datos, "entrada"))
        try:
            partes = [("ssh", "ssh_authlog", datos.encode(), [])] if datos else []
            partes += [(nombre, fuente, texto.encode(), []) for nombre, fuente, texto in otras]
            return lote.escribir(recogida, entrada, os.getgid(), momento, partes, problemas,
                                 foto.encode() if foto is not None else None, medidas, None, sesiones)
        finally:
            os.close(recogida)
            os.close(entrada)

    def analizar(self, ahora=AHORA):
        return pasada.pasada(os.path.join(self.carpeta, "conf"), self.datos, ahora, self.yo, self.carpeta, self.yo,
                             os.path.join(self.carpeta, "modulos"), contexto(ahora))

    def mensajes(self) -> list[dict]:
        carpeta = os.path.join(self.datos, "salida")
        salida = []
        for nombre in sorted(os.listdir(carpeta)):
            with open(os.path.join(carpeta, nombre), encoding="utf-8") as fichero:
                salida.append(json.load(fichero))
        return salida

    def estado(self) -> dict:
        with open(os.path.join(self.datos, "analizador", "estado.json"), encoding="utf-8") as fichero:
            return json.load(fichero)


class Pasada(ConAnalizador):
    def test_de_las_lineas_al_aviso_sin_ip_ni_usuarios_inexistentes(self):
        self.lote(LINEAS)
        resumen = self.analizar()
        self.assertEqual((resumen.lotes, resumen.eventos), (1, 4))
        self.assertEqual(os.listdir(os.path.join(self.datos, "entrada")), [])  # lote borrado
        dia = self.estado()["dias"]["2026-12-28"]
        self.assertEqual((dia["ssh_fallos"], dia["inexistentes"], dia["usuarios"]), (3, 2, {"root": 1}))
        self.assertEqual(dia["entradas"][0]["usuario"], "lab")
        texto = json.dumps(self.estado()) + json.dumps(self.mensajes())
        self.assertFalse(contiene_ip(texto))  # R16
        self.assertNotIn(MARCA, texto)        # R8
        self.assertNotIn("admin", texto)

    def test_cuenta_lotes_bytes_y_eventos_de_cada_entrada(self):
        # Para que «atalaya comprobar» diga qué entrada no da nada (ADR 0013). Solo las de la configuración.
        self.configurar(
            "[entrada.ssh]\ntipo = journald\nfuente = ssh_authlog\nunidad = ssh.service\n"
            "[entrada.raro]\ntipo = journald\nfuente = ssh_authlog\nunidad = otro.service\n"
            "[entrada.mudo]\ntipo = journald\nfuente = ssh_authlog\nunidad = mudo.service\n"
        )
        self.lote(LINEAS, otras=[("raro", "ssh_authlog", "formato que no entiende\n"), ("mudo", "ssh_authlog", ""),
                                 ("viejo", "ssh_authlog", "x\n")])
        self.lote("", otras=[("mudo", "ssh_authlog", "")])
        self.analizar()
        dia = self.estado()["dias"]["2026-12-28"]
        self.assertEqual(dia["entrada_lotes"], {"ssh": 1, "raro": 1, "mudo": 2})
        self.assertEqual(dia["entrada_bytes"], {"ssh": len(LINEAS), "raro": 24, "mudo": 0})
        self.assertEqual(dia["entrada_eventos"], {"ssh": 4, "raro": 0, "mudo": 0})

    def test_la_foto_cambiada_avisa_y_la_primera_solo_se_guarda(self):
        self.lote(foto=FOTO)
        self.assertEqual(self.analizar().avisos, 0)
        self.lote(foto=FOTO + "usuario intruso 1001 1001 shell\ngrupo sudo 27 intruso\n", momento=AHORA + timedelta(minutes=2))
        resumen = self.analizar(AHORA + timedelta(minutes=2))
        self.assertEqual(resumen.avisos, 2)
        titulos = sorted(m["titulo"] for m in self.mensajes())
        self.assertEqual(titulos, ["Usuario nuevo: intruso", "intruso ahora está en el grupo sudo"])
        self.assertTrue(all(m["gravedad"] == "critico" and m["clase"] == "aviso" for m in self.mensajes()))

    def test_de_foto_1_a_foto_2_apunta_lo_que_vigila_desde_hoy(self):
        self.lote(foto=FOTO)
        self.analizar()
        nueva = FOTO.replace("foto 1\n", "foto 2\nmira base\n") + "mira cron\nhuella /etc/cron.d/x " + "a" * 64 + \
            " 0 0644\nmira systemd\nmira entrar\nmira puertas\n"
        self.lote(foto=nueva, momento=AHORA + timedelta(minutes=2))
        resumen = self.analizar(AHORA + timedelta(minutes=2))
        self.assertEqual(resumen.avisos, 0)
        self.assertEqual(self.estado()["dias"]["2026-12-28"]["vigila_desde_hoy"],
                         ["cron", "systemd", "entrar", "puertas"])
        self.lote(foto=nueva.replace("mira puertas\n", ""), momento=AHORA + timedelta(minutes=4))
        resumen = self.analizar(AHORA + timedelta(minutes=4))
        self.assertIn("la foto del sistema ya no mira: puertas", resumen.problemas)

    def test_permisos_de_los_mensajes(self):
        self.lote(foto=FOTO)
        self.analizar()
        self.lote(foto=FOTO + "puerto tcp 4444 red\n")
        self.analizar()
        nombres = os.listdir(os.path.join(self.datos, "salida"))
        self.assertEqual(len(nombres), 1)
        self.assertRegex(nombres[0], r"^aviso-\d{8}T\d{6}-[0-9a-f]{16}\.json$")
        self.assertEqual(os.stat(os.path.join(self.datos, "salida", nombres[0])).st_mode & 0o777, 0o644)
        self.assertEqual(sorted(os.listdir(os.path.join(self.datos, "analizador"))), ["estado.json"])

    def test_problemas_del_recolector_avisan(self):
        self.lote(problemas=["ssh: /var/log/auth.log: es un enlace simbólico"])
        self.analizar()
        (mensaje,) = self.mensajes()
        self.assertEqual(mensaje["tipo"], "atalaya.recolector")
        self.assertIn("enlace simbólico", mensaje["cuerpo"])

    def test_un_problema_con_una_ip_se_manda_sin_el_detalle(self):
        self.lote(problemas=["algo con 203.0.113.7 dentro"])
        self.analizar()
        (mensaje,) = self.mensajes()
        self.assertNotIn("203.0.113.7", json.dumps(mensaje))

    def test_si_falla_antes_de_borrar_no_se_cuenta_dos_veces(self):
        self.lote(LINEAS)
        original = lotes.borrar
        lotes.borrar = lambda fd, nombre: False
        try:
            self.analizar()
        finally:
            lotes.borrar = original
        self.assertEqual(len(os.listdir(os.path.join(self.datos, "entrada"))), 1)
        self.analizar()
        self.assertEqual(self.estado()["dias"]["2026-12-28"]["ssh_fallos"], 3)
        self.assertEqual(os.listdir(os.path.join(self.datos, "entrada")), [])

    def test_carpeta_propia_que_pueden_leer_otros(self):
        os.chmod(os.path.join(self.datos, "analizador"), 0o750)
        with self.assertRaises(FicheroInseguro):
            self.analizar()

    def test_carpeta_de_salida_que_escriben_otros(self):
        os.chmod(os.path.join(self.datos, "salida"), 0o2777)
        with self.assertRaises(FicheroInseguro):
            self.analizar()


class Hostil(ConAnalizador):
    def test_un_lote_falso_o_roto_se_descarta(self):
        carpeta = os.path.join(self.datos, "entrada", "lote-20261228T120000-0123456789abcdef")
        os.makedirs(carpeta)
        with open(os.path.join(carpeta, "lote.json"), "w", encoding="utf-8") as fichero:
            fichero.write('{"version": 1, "momento": "2026-12-28T12:00:00+01:00", "entradas": {"../x": {}}}')
        os.symlink("/etc/passwd", os.path.join(carpeta, "ssh.log"))
        resumen = self.analizar()
        self.assertTrue(any("descartado" in p for p in resumen.problemas))
        self.assertEqual(os.listdir(os.path.join(self.datos, "entrada")), [])

    def test_un_log_que_es_un_enlace(self):
        nombre = self.lote("x\n")
        carpeta = os.path.join(self.datos, "entrada", nombre)
        os.unlink(os.path.join(carpeta, "ssh.log"))
        os.symlink("/etc/passwd", os.path.join(carpeta, "ssh.log"))
        resumen = self.analizar()
        self.assertTrue(any("no se puede abrir ssh.log" in p for p in resumen.problemas))

    def test_lineas_hostiles_no_paran_la_pasada(self):
        from tests.contrato.test_contrato import lineas_falsificadas, lineas_hostiles

        # Sin las que llevan un salto dentro: en un fichero de registro serían dos líneas de verdad.
        hostiles = [linea for linea in lineas_hostiles() + lineas_falsificadas() if "\n" not in linea]
        self.lote("\n".join(hostiles) + "\n" + LINEAS)
        resumen = self.analizar()
        self.assertEqual(self.estado()["dias"]["2026-12-28"]["eventos"].get("ssh.entrada"), 1)
        self.assertFalse(contiene_ip(json.dumps(self.estado())))
        self.assertFalse(any("ha fallado" in p for p in resumen.problemas))

    def test_una_fuente_que_falla_con_una_linea_solo_pierde_esa(self):
        from atalaya.fuentes import ssh_authlog

        original = ssh_authlog.leer

        def rota(lineas, opciones, contexto_):
            if "Invalid" in lineas[0]:
                raise RuntimeError("línea rara")
            return original(lineas, opciones, contexto_)

        ssh_authlog.leer = rota
        try:
            self.lote(LINEAS)
            self.analizar()
        finally:
            ssh_authlog.leer = original
        self.assertEqual(self.estado()["dias"]["2026-12-28"]["eventos"], {"ssh.entrada": 1, "ssh.fallo": 1})

    def test_estado_roto_se_empieza_de_cero_y_se_avisa(self):
        with open(os.path.join(self.datos, "analizador", "estado.json"), "w", encoding="utf-8") as fichero:
            fichero.write('{"version": 1, "dias": []}')
        resumen = self.analizar()
        self.assertIn("el estado del analizador estaba roto; se empieza de cero", resumen.problemas)
        self.assertEqual(self.estado()["dias"]["2026-12-28"]["pasadas"], 1)


class Freno(ConAnalizador):
    def puertos(self, n: int, desde: int = 1000) -> str:
        return FOTO + "".join(f"puerto tcp {p} red\n" for p in range(desde, desde + n))

    def test_cupo_por_tipo_y_lo_critico_sin_cupo(self):
        self.lote(foto=FOTO)
        self.analizar()
        usuarios = "".join(f"usuario u{i} {2000 + i} {2000 + i} shell\n" for i in range(15))
        self.lote(foto=self.puertos(15) + usuarios)
        resumen = self.analizar()
        tipos = [m["tipo"] for m in self.mensajes()]
        self.assertEqual(tipos.count("sistema.puerto"), 10)  # cupo de 10 al día por tipo (R7)
        self.assertEqual(tipos.count("sistema.usuario"), 15)  # CRITICO: sin cupo
        self.assertEqual(resumen.frenados, 5)
        self.assertEqual(self.estado()["dias"]["2026-12-28"]["frenados"], {"sistema.puerto": 5})

    def test_lo_critico_no_gasta_el_cupo_de_los_urgentes(self):
        # H-3 (informe del H3): un /etc/ld.so.preload que aparece y desaparece 12 veces no calla el cron ni el passwd.
        self.configurar("[atalaya]\navisos_por_tipo = 2\nrepetir_tras = 10m\n")
        base = FOTO + f"huella /etc/passwd {H1} 0 0644\nhuella /etc/ld.so.preload ausente\n"
        self.lote(foto=base)
        self.analizar()
        for i in range(1, 13):
            ahora = AHORA + timedelta(minutes=11 * i)
            preload = f"huella /etc/ld.so.preload {H1} 0 0644\n" if i % 2 else "huella /etc/ld.so.preload ausente\n"
            self.lote(foto=FOTO + f"huella /etc/passwd {H1} 0 0644\n" + preload, momento=ahora)
            self.analizar(ahora)
        ahora = AHORA + timedelta(minutes=11 * 13)
        self.lote(foto=FOTO + f"huella /etc/passwd {H2} 0 0644\nhuella /etc/ld.so.preload ausente\n", momento=ahora)
        self.analizar(ahora)
        titulos = [m["titulo"] for m in self.mensajes()]
        self.assertEqual(sum("ld.so.preload" in t for t in titulos), 12)
        self.assertIn("Ha cambiado /etc/passwd", titulos)
        self.assertEqual(self.estado()["dias"]["2026-12-28"]["frenados"], {})

    def test_cada_fichero_tiene_su_cupo(self):
        # Crear un usuario cambia cuatro ficheros de cuentas a la vez: no gastan el cupo de los demás ficheros.
        self.configurar("[atalaya]\navisos_por_tipo = 2\nrepetir_tras = 10m\n")
        cuentas = ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow")
        self.lote(foto=FOTO + "".join(f"huella {r} {H1} 0 0644\n" for r in cuentas))
        self.analizar()
        for i, huella in enumerate((H2, H1, H2), start=1):
            ahora = AHORA + timedelta(minutes=11 * i)
            self.lote(foto=FOTO + "".join(f"huella {r} {huella} 0 0644\n" for r in cuentas), momento=ahora)
            self.analizar(ahora)
        titulos = [m["titulo"] for m in self.mensajes()]
        for ruta in cuentas:
            with self.subTest(ruta=ruta):
                self.assertEqual(titulos.count(f"Ha cambiado {ruta}"), 2)  # el tercero lo frena su propio cupo
        dia = self.estado()["dias"]["2026-12-28"]
        self.assertEqual(dia["frenados"], {"sistema.fichero": 4})
        self.assertEqual(dia["urgentes"], {f"sistema.fichero:{r}": 2 for r in cuentas})

    def test_los_grupos_no_crecen_sin_limite(self):
        estado = copy.deepcopy(estados.VACIO)
        control = freno.Freno(estado, 1, 3600, AHORA)
        for i in range(estados.MAXIMO_GRUPOS + 5):
            aviso = Aviso("sistema.fichero", Gravedad.URGENTE, "t", "c", f"c{i}", f"sistema.fichero:/f{i}")
            if control.decidir(aviso):
                control.mandado(aviso)
        urgentes = estados.dia(estado, AHORA.date().isoformat())["urgentes"]
        self.assertEqual(len(urgentes), estados.MAXIMO_GRUPOS + 1)  # los que sobran, en el de su tipo
        self.assertEqual(urgentes["sistema.fichero"], 1)

    def test_el_mismo_aviso_no_se_repite_en_una_hora_y_luego_lo_cuenta(self):
        self.configurar("[atalaya]\navisos_por_tipo = 100\n")
        self.lote(foto=FOTO)
        self.analizar()
        for minuto, foto in ((2, self.puertos(1)), (4, FOTO), (6, self.puertos(1)), (70, FOTO), (72, self.puertos(1))):
            ahora = AHORA + timedelta(minutes=minuto)
            self.lote(foto=foto, momento=ahora)
            self.analizar(ahora)
        abiertos = [m for m in self.mensajes() if m["titulo"].startswith("Puerto nuevo")]
        self.assertEqual(len(abiertos), 2)
        self.assertIn("Se ha repetido 1 vez", sorted(m["cuerpo"] for m in abiertos)[-1])

    def test_salida_llena_se_cuenta(self):
        for i in range(200):
            with open(os.path.join(self.datos, "salida", f"aviso-{i:03d}.json"), "w", encoding="utf-8") as f:
                f.write("{}")
        self.lote(problemas=["algo"])
        self.analizar()
        self.assertEqual(self.estado()["dias"]["2026-12-28"]["sin_enviar"], 1)


class ParteYLatido(ConAnalizador):
    def test_el_primer_dia_no_hay_parte_y_el_segundo_si(self):
        self.lote(LINEAS)
        self.analizar()  # a las 12: el primer día solo se apunta
        self.assertFalse(any(m["clase"] == "parte" for m in self.mensajes()))
        self.assertTrue(self.analizar(AHORA + timedelta(hours=20)).parte)  # al día siguiente, a las 8
        (parte,) = [m for m in self.mensajes() if m["clase"] == "parte"]
        self.assertEqual(parte["titulo"].split(" · ")[1], "2026-12-28")
        self.assertIn("SSH: 3 intentos fallidos (2 con cuentas que no existen) y 1 entradas.", parte["cuerpo"])
        self.assertIn("Cuentas que existen más probadas: root (1).", parte["cuerpo"])
        self.assertNotIn(MARCA, parte["cuerpo"])
        self.assertFalse(self.analizar(AHORA + timedelta(hours=21)).parte)  # una vez al día

    def test_antes_de_la_hora_no_hay_parte(self):
        self.configurar("[atalaya]\nhora_parte = 23\n")
        self.analizar()
        self.assertFalse(self.analizar(AHORA + timedelta(days=1)).parte)

    def test_si_falta_la_foto_avisa_una_vez(self):
        self.lote(foto=FOTO)
        self.analizar()
        self.analizar(AHORA + timedelta(hours=25))
        self.assertEqual([m for m in self.mensajes() if m["clase"] == "aviso"], [])
        self.analizar(AHORA + timedelta(hours=27))
        self.analizar(AHORA + timedelta(hours=29))
        latidos = [m for m in self.mensajes() if m["tipo"] == "atalaya.latido"]
        self.assertEqual(len(latidos), 1)
        self.assertIn("2026-12-28 12:00", latidos[0]["cuerpo"])

    def test_nada_que_parezca_una_ip_en_ningun_mensaje(self):
        self.lote(LINEAS, foto=FOTO)
        self.analizar()
        self.analizar(AHORA + timedelta(days=1))
        for mensaje in self.mensajes():
            self.assertIsNone(re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", json.dumps(mensaje)))


class Paises(ConAnalizador):
    def test_el_pais_sale_del_indice_y_la_ip_no(self):
        from atalaya import descarga_paises
        from tests.nucleo.test_paises import CSV, comprimir

        os.makedirs(os.path.join(self.datos, "paises"))
        with open(os.path.join(self.datos, "paises", "paises.idx"), "wb") as fichero:
            fichero.write(descarga_paises.construir(comprimir(CSV), minimo=1))
        self.lote("2026-12-28T11:59:20+01:00 h sshd-session[3]: Failed password for root from 203.0.113.7 port 3 ssh2\n"
                  "2026-12-28T11:59:21+01:00 h sshd-session[3]: Failed password for root from 2001:db8::5 port 3 ssh2\n")
        pasada.pasada(os.path.join(self.carpeta, "conf"), self.datos, AHORA, self.yo, self.carpeta, self.yo,
                      os.path.join(self.carpeta, "modulos"))
        dia = self.estado()["dias"]["2026-12-28"]
        self.assertEqual(dia["paises"], {"ES": 1, "DE": 1})
        self.assertEqual(dia["sin_paises"], 0)
        self.assertFalse(contiene_ip(json.dumps(self.estado())))

    def test_sin_indice_se_cuenta_y_el_parte_lo_dice(self):
        pasada.pasada(os.path.join(self.carpeta, "conf"), self.datos, AHORA, self.yo, self.carpeta, self.yo,
                      os.path.join(self.carpeta, "modulos"))
        pasada.pasada(os.path.join(self.carpeta, "conf"), self.datos, AHORA + timedelta(hours=20), self.yo,
                      self.carpeta, self.yo, os.path.join(self.carpeta, "modulos"))
        (parte,) = [m for m in self.mensajes() if m["clase"] == "parte"]
        self.assertIn("Sin base de países en 1 revisiones", parte["cuerpo"])
        self.assertIn("DB-IP (db-ip.com), CC BY 4.0", parte["cuerpo"])
        self.assertIn("CC BY 4.0", parte["atribucion"])


class Semanal(ConAnalizador):
    """AHORA es el lunes 28-12-2026 (semana 2026-S53): la primera semana no se vigila entera."""

    def linea(self, dia: str) -> str:
        return f"{dia}T10:00:00+01:00 h sshd-session[3]: Failed password for root from 198.51.100.9 port 3 ssh2\n"

    def semanales(self) -> list[dict]:
        return [m for m in self.mensajes() if m["clase"] == "semanal"]

    def test_el_de_la_primera_semana_completa_y_una_sola_vez(self):
        self.analizar()
        self.analizar(AHORA + timedelta(days=7, hours=-4))  # lunes 04-01 a las 8: la semana 53 fue a medias
        self.assertEqual(self.semanales(), [])
        for dia in range(4, 11):  # de lunes 04-01 a domingo 10-01
            momento = AHORA.replace(year=2027, month=1, day=dia)
            self.lote(self.linea(f"2027-01-{dia:02d}") * (dia - 3), momento=momento)
            self.analizar(momento)
        lunes = AHORA.replace(year=2027, month=1, day=11, hour=8)
        self.assertTrue(self.analizar(lunes).semanal)
        self.assertFalse(self.analizar(lunes + timedelta(hours=1)).semanal)
        (informe,) = self.semanales()
        self.assertEqual(informe["titulo"].split(" · ")[1], "2027-S01 (2027-01-04 a 2027-01-10)")
        self.assertIn("SSH: 28 intentos fallidos (0 con cuentas que no existen) y 0 entradas.", informe["cuerpo"])
        # El contrato Aviso quita los espacios del principio. El lunes tuvo dos revisiones (a las 8 y a las 12).
        self.assertIn("\nlun 04/01: 1 intentos, 0 baneos, 0 entradas, 0 avisos, 2 revisiones\n", informe["cuerpo"])
        self.assertIn("\ndom 10/01: 7 intentos, 0 baneos, 0 entradas, 0 avisos, 1 revisiones\n", informe["cuerpo"])
        self.assertTrue(informe["cuerpo"].endswith("CC BY 4.0."))
        self.assertEqual(informe["tipo"], "atalaya.semanal")
        self.assertFalse(contiene_ip(json.dumps(informe)))

    def test_antes_de_la_hora_otro_dia_o_desactivado_no_hay(self):
        self.analizar()
        lunes = AHORA.replace(year=2027, month=1, day=11, hour=7)
        self.assertFalse(self.analizar(lunes).semanal)                      # antes de las 8
        self.assertFalse(self.analizar(lunes + timedelta(days=1, hours=2)).semanal)  # martes
        self.configurar("[entrada.ssh]\ntipo = journald\nfuente = ssh_authlog\nunidad = ssh.service\n"
                        "[atalaya]\ninforme_semanal = no\n")
        self.assertFalse(self.analizar(lunes + timedelta(days=7, hours=2)).semanal)
        self.assertEqual(self.semanales(), [])


class Fail2ban(ConAnalizador):
    def setUp(self) -> None:
        super().setUp()
        self.configurar("[entrada.ssh]\ntipo = journald\nfuente = ssh_authlog\nunidad = ssh.service\n"
                        "[entrada.f2b]\ntipo = fichero\nfuente = fail2ban\nruta = /var/log/fail2ban.log\n")
        with open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "datos", "fail2ban.txt"),
                  encoding="utf-8") as fichero:
            self.registro = fichero.read()

    def test_baneos_al_parte_sin_ip_y_un_reinicio_no_avisa(self):
        self.lote(otras=[("f2b", "fail2ban", self.registro)])
        resumen = self.analizar()
        self.assertEqual(resumen.avisos, 0)
        dia = self.estado()["dias"]["2026-12-29"]
        self.assertEqual((dia["baneos"], dia["paises_baneos"]), ({"sshd": 2, "nginx-http-auth": 1},
                                                                  {"CN": 1, "DE": 1, "ES": 1}))
        self.assertFalse(contiene_ip(json.dumps(self.estado())))

    def test_parar_fail2ban_avisa(self):
        parada = "2026-12-29 11:00:00,000 fail2ban.server         [1944]: INFO    Exiting Fail2ban\n"
        self.lote(otras=[("f2b", "fail2ban", parada)])
        self.assertEqual(self.analizar().avisos, 1)
        (mensaje,) = self.mensajes()
        self.assertEqual((mensaje["tipo"], mensaje["gravedad"]), ("fail2ban.parado", "urgente"))


class Nftables(ConAnalizador):
    def test_paquetes_al_parte_sin_ip(self):
        self.configurar("[entrada.nf]\ntipo = journald\nfuente = nftables\nunidad = kernel\n")
        base = {"SYSLOG_FACILITY": "0", "_TRANSPORT": "kernel", "__REALTIME_TIMESTAMP": "1798455600000000"}
        mensaje = "atalaya: IN=e OUT= SRC=198.51.100.9 DST=192.0.2.1 PROTO=TCP SPT=1 DPT={} SYN"
        lineas = [json.dumps({**base, "MESSAGE": mensaje.format(p)}) for p in (23, 23, 3389)]
        lineas.append(json.dumps({**base, "SYSLOG_FACILITY": "1", "MESSAGE": mensaje.format(22)}))  # de /dev/kmsg
        self.lote(otras=[("nf", "nftables", "\n".join(lineas) + "\n")])
        resumen = self.analizar()
        self.assertEqual((resumen.eventos, resumen.avisos), (3, 0))
        dia = self.estado()["dias"]["2026-12-28"]
        self.assertEqual((dia["paquetes"], dia["paises_paquetes"]), ({"tcp/23": 2, "tcp/3389": 1}, {"CN": 3}))
        self.assertFalse(contiene_ip(json.dumps(self.estado())))


class Medidas(ConAnalizador):
    MEDIDAS = {"carga": [0.5, 1.0, 1.5], "nucleos": 2, "discos": [
        {"punto": "/", "uso": 95, "inodos": 20}, {"punto": "/mnt/10.0.0.1", "uso": 30},
    ]}

    def test_medidas_al_estado_y_aviso_del_disco_lleno(self):
        self.lote(medidas=self.MEDIDAS)
        self.assertEqual(self.analizar().avisos, 1)
        dia = self.estado()["dias"]["2026-12-28"]
        self.assertEqual((dia["carga_max"], dia["discos"]), (75, {"/": 95, "(un disco)": 30}))
        (mensaje,) = self.mensajes()
        self.assertEqual((mensaje["tipo"], mensaje["titulo"]), ("recursos.disco", "El disco / está al 95 %"))
        self.assertFalse(contiene_ip(json.dumps(self.estado())))

    def test_medidas_con_otra_forma_invalidan_el_lote(self):
        raras = [
            {**self.MEDIDAS, "otra": 1}, {**self.MEDIDAS, "carga": [1, 2]}, {**self.MEDIDAS, "nucleos": True},
            {**self.MEDIDAS, "carga": [1, 2, -1]}, {**self.MEDIDAS, "discos": [{"punto": "/", "uso": 101}]},
            {**self.MEDIDAS, "discos": [{"punto": "", "uso": 1}]}, {**self.MEDIDAS, "discos": [{"uso": 1}]},
            {**self.MEDIDAS, "discos": [{"punto": "/", "uso": 1, "x": 1}]},
            {**self.MEDIDAS, "discos": [{"punto": "/", "uso": 1}] * 21},
        ]
        for medidas in raras:
            with self.subTest(medidas=str(medidas)[:80]):
                self.lote(medidas=medidas)
                resumen = self.analizar()
                self.assertEqual(resumen.eventos, 0)
                self.assertTrue(any("medidas" in p for p in resumen.problemas))


class AlDia(ConAnalizador):
    """ADR 0018: el aviso de que el servidor no está al día, de punta a punta."""

    def medir(self, ahora, **cambios):
        actualizaciones = {**AL_DIA, "lista": int(ahora.timestamp()) - 3600, **cambios}
        medidas = {"carga": [0.1, 0.1, 0.1], "nucleos": 2, "discos": [], "actualizaciones": actualizaciones}
        self.lote(momento=ahora, medidas=medidas)
        return self.analizar(ahora)

    def parches(self) -> list[str]:
        return [m["titulo"] for m in self.mensajes() if m["titulo"].startswith("Hay ")]

    def test_parches_pendientes_un_aviso_por_semana_y_otro_si_vuelven_a_faltar(self):
        dia = timedelta(days=1)
        self.medir(AHORA, seguridad=2)
        self.assertEqual(self.estado()["seguridad_desde"], int(AHORA.timestamp()))
        self.medir(AHORA + dia, seguridad=2)
        self.assertEqual(self.parches(), [])  # con un día no avisa: unattended-upgrades puede ir por detrás
        for horas in range(48, 48 + 24 * 3, 7):  # cada pocas horas, durante tres días
            self.medir(AHORA + timedelta(hours=horas), seguridad=2)
        self.assertEqual(self.parches(), ["Hay 2 actualizaciones de seguridad sin instalar desde hace 2 días"])
        self.medir(AHORA + 4 * dia, seguridad=0)
        self.assertIsNone(self.estado()["seguridad_desde"])
        self.medir(AHORA + 5 * dia, seguridad=1)
        self.medir(AHORA + 7 * dia, seguridad=1)
        self.assertEqual(len(self.parches()), 2)  # han vuelto a faltar: aviso nuevo, sin esperar a la semana
        self.medir(AHORA + 15 * dia, seguridad=1)
        self.assertEqual(len(self.parches()), 3)  # una semana después, se recuerda
        self.assertEqual(self.estado()["dias"]["2026-12-28"]["repetidos"], 0)  # recordar no es repetirse

    def test_el_parte_lo_dice_siempre(self):
        self.medir(AHORA, seguridad=0, otras=3)
        self.assertEqual(self.estado()["dias"]["2026-12-28"]["actualizaciones"]["automaticas"], "activas")
        from atalaya.analizador import parte
        linea = parte.al_dia(self.estado()["dias"]["2026-12-28"]["actualizaciones"])
        self.assertEqual(linea, "Al día: sin parches de seguridad pendientes; 3 actualizaciones más; lista de "
                                "seguridad de hoy; automáticas activas; Debian GNU/Linux 13 (trixie) con "
                                "soporte hasta el 2030-06-30.")

    def test_lo_que_no_tiene_su_forma_invalida_el_lote(self):
        base = {"carga": [0.1, 0.1, 0.1], "nucleos": 2, "discos": []}
        malos = [
            {"seguridad": -1}, {"seguridad": True}, {"lista": -2}, {"automaticas": "quizá"}, {"nucleo": "a b"},
            {"sistema": "Debian\x1b[31m"}, {"sistema": "en 198.51.100.9"}, {"soporte": "pronto"}, {"extra": 1},
        ]
        self.assertEqual(lotes._medidas({**base, "actualizaciones": dict(AL_DIA)})["actualizaciones"], AL_DIA)
        for malo in malos:
            with self.subTest(malo=malo), self.assertRaises(lotes.LoteInvalido):
                lotes._medidas({**base, "actualizaciones": {**AL_DIA, **malo}})
        sin = dict(AL_DIA)
        sin.pop("soporte")
        with self.assertRaises(lotes.LoteInvalido):
            lotes._medidas({**base, "actualizaciones": sin})


class ServiciosViejos(ConAnalizador):
    """ADR 0018: los servicios que siguen con una librería vieja, del lote al aviso."""

    def lote_servicios(self, momento, servicios) -> None:
        recogida = abrir_carpeta_sin_enlaces(os.path.join(self.datos, "recogida"))
        entrada = abrir_carpeta_sin_enlaces(os.path.join(self.datos, "entrada"))
        try:
            lote.escribir(recogida, entrada, os.getgid(), momento, [], None, None, None, servicios)
        finally:
            os.close(recogida)
            os.close(entrada)
        self.analizar(momento)

    def test_del_lote_al_aviso_y_al_parte(self):
        nginx = [{"unidad": "nginx.service", "ficheros": ["libc.so.6"]}]
        self.lote_servicios(AHORA, nginx)
        self.assertEqual(self.estado()["servicios_desde"], int(AHORA.timestamp()))
        self.assertEqual(self.mensajes(), [])  # con margen: needrestart o el administrador pueden ir por detrás
        self.lote_servicios(AHORA + timedelta(days=1, hours=1), nginx)
        titulos = [m["titulo"] for m in self.mensajes() if m["tipo"] == "sistema.actualizaciones"]
        self.assertEqual(titulos, ["nginx.service sigue usando una versión vieja de libc.so.6 tras actualizar"])
        self.lote_servicios(AHORA + timedelta(days=1, hours=2), [])
        self.assertIsNone(self.estado()["servicios_desde"])
        from atalaya.analizador import parte
        self.assertEqual(parte.al_dia({}, self.estado()["dias"]["2026-12-29"]["servicios_viejos"]),
                         "Al día: ningún servicio con librerías viejas.")

    def test_lo_que_no_tiene_su_forma_invalida_el_lote(self):
        bien = [{"unidad": "nginx.service", "ficheros": ["libc.so.6"]}, {"unidad": "systemd", "ficheros": ["x.so"]}]
        self.assertEqual(lotes._servicios(bien), bien)
        malos = [
            {}, [{"unidad": "nginx", "ficheros": ["libc.so.6"]}], [{"unidad": "a.service", "ficheros": []}],
            [{"unidad": "a.service", "ficheros": ["a b.so"]}],
            [{"unidad": "a.service", "ficheros": ["libc.so.6"], "x": 1}],
            [{"unidad": "a.service", "ficheros": ["x"]}] * 51,
            [{"unidad": "autossh@10.0.0.1.service", "ficheros": ["libc.so.6"]}],
        ]
        for malo in malos:
            with self.subTest(malo=malo), self.assertRaises(lotes.LoteInvalido):
                lotes._servicios(malo)


class LaWeb(unittest.TestCase):
    """ADR 0023: lo que manda atalaya-procesos se valida entero."""

    PROCESO = {"servicio": "nginx.service", "usuario": "www-data", "programa": "/usr/bin/dash", "pid": 7,
               "senal": "shell"}
    WEB = {"servicios": ["nginx.service"], "usuarios": ["www-data"], "procesos": [PROCESO],
           "conexiones": [{"usuario": "www-data", "puerto": 4444}]}

    def test_lo_que_vale(self):
        for bien in (self.WEB, {"servicios": [], "usuarios": [], "procesos": [], "conexiones": []},
                     {**self.WEB, "procesos": [{**self.PROCESO, "servicio": "(nombre raro)", "programa": "(nombre raro)",
                                                "usuario": "uid1234", "senal": "borrado"}]},
                     {**self.WEB, "usuarios": [f"u{n}" for n in range(200)]}):
            self.assertEqual(lotes._web(bien), bien)

    EN_DOCKER = {"servicio": "docker:tienda-web_1.a", "usuario": "uid0", "programa": "/usr/bin/dash", "pid": 7,
                 "senal": "shell"}

    def test_un_contenedor(self):
        """ADR 0024."""
        bien = {"servicios": ["nginx.service"] * 20 + ["docker:tienda"] * 20, "usuarios": [], "procesos": [self.EN_DOCKER],
                "conexiones": [{"servicio": "docker:tienda", "usuario": "uid0", "puerto": 4444}]}
        self.assertEqual(lotes._web(bien), bien)
        conexion = bien["conexiones"][0]
        for malo in (
            {"servicios": ["docker:tienda"] * 21}, {"servicios": ["docker:"]}, {"servicios": ["docker:a b"]},
            {"servicios": ["docker:-a"]}, {"servicios": ["docker:web-192.0.2.7"]}, {"servicios": ["docker:" + "a" * 129]},
            {"servicios": ["docker:a\n"]}, {"servicios": ["docker:a;id"]},
            # Una cuenta del servidor no puede ser la de un contenedor: se mezclarían sus avisos.
            {"procesos": [{**self.EN_DOCKER, "usuario": "www-data"}]},
            {"conexiones": [{**conexion, "usuario": "www-data"}]},
            {"conexiones": [{**conexion, "servicio": "nginx.service"}]}, {"conexiones": [{**conexion, "servicio": ""}]},
            {"conexiones": [{**conexion, "servicio": 3}]},
        ):
            with self.subTest(malo=malo), self.assertRaises(lotes.LoteInvalido):
                lotes._web({**bien, **malo})

    def test_lo_que_no_tiene_su_forma_invalida_el_lote(self):
        def proceso(**cambios):
            return {**self.WEB, "procesos": [{**self.PROCESO, **cambios}]}

        malos = [
            [], {}, {**self.WEB, "otra": 1}, {**self.WEB, "servicios": ["nginx"]}, {**self.WEB, "servicios": "x"},
            {**self.WEB, "servicios": ["web@10.0.0.1.service"]}, {**self.WEB, "servicios": ["a.service"] * 21},
            {**self.WEB, "usuarios": ["Con Espacio"]}, {**self.WEB, "usuarios": [1]},
            {**self.WEB, "usuarios": ["a"] * 201}, {**self.WEB, "procesos": [self.PROCESO] * 21},
            proceso(senal="otra"), proceso(pid=True), proceso(pid=0), proceso(pid="7"), proceso(cmdline="x"),
            proceso(programa="/tmp/10.0.0.1"), proceso(programa="sh"), proceso(programa="/tmp/a b"),
            proceso(programa=["x"]), proceso(usuario=""), proceso(servicio="x"), {**self.WEB, "procesos": [3]},
        ] + [{**self.WEB, "conexiones": [c]} for c in (
            {"usuario": "www-data", "puerto": 0}, {"usuario": "www-data", "puerto": 65536}, {"usuario": "www-data"},
            {"usuario": "www-data", "puerto": True}, {"usuario": "a b", "puerto": 1},
            {"usuario": "www-data", "puerto": 1, "ip": "x"})]
        for malo in malos:
            with self.subTest(malo=malo), self.assertRaises(lotes.LoteInvalido):
                lotes._web(malo)


class LasSubidas(ConAnalizador):
    """ADR 0023, señal 5: lo que se encuentra en las subidas se valida entero."""

    FICHERO = {"ruta": "/srv/a/uploads/x.php", "que": "php", "huella": "", "cambio": 1}
    BIEN = {"carpetas": ["/srv/a/uploads"], "cuantas_carpetas": 1, "cuantos": 1, "cuantos_enlaces": 0, "parcial": False,
            "sin_ver": [{"ruta": "/srv/b", "motivo": "permiso"}], "ficheros": [FICHERO], "ajustes": "0" * 16}

    def test_lo_que_vale(self):
        self.assertEqual(lotes._subidas(self.BIEN), self.BIEN)

    def test_lo_que_no_tiene_su_forma(self):
        for malo in ([], {}, {**self.BIEN, "ajustes": "x"}, {**self.BIEN, "ajustes": 1}, {**self.BIEN, "otra": 1},
                     {c: v for c, v in self.BIEN.items() if c != "ajustes"}, {**self.BIEN, "cuantos": 0},
                     {**self.BIEN, "ficheros": [{**self.FICHERO, "ruta": "/srv/192.0.2.7/x.php"}]}):
            with self.subTest(malo=malo), self.assertRaises(lotes.LoteInvalido):
                lotes._subidas(malo)

    def test_con_los_volumenes_de_docker(self):
        uno = {"ruta": "/var/lib/docker/volumes/html/_data", "contenedores": ["tienda"], "modo": "0" * 8}
        bien = {**self.BIEN, "volumenes": [uno]}
        self.assertEqual(lotes._subidas(bien), bien)
        for malo in ([{**uno, "contenedores": ["a;b"]}], [{**uno, "ruta": "/etc"}], None, []):
            with self.subTest(malo=malo), self.assertRaises(lotes.LoteInvalido):
                lotes._subidas({**self.BIEN, "volumenes": malo})

    def test_el_lote_mas_grande_cabe(self):
        from atalaya.recolector import subidas as busqueda

        busca = busqueda._Busqueda("/", lambda: 0)
        busca.cuantos = 1000
        busca.mejores = [(n, "/srv/" + "\U0001f600" * 180 + str(n), "php", "") for n in range(1000)]
        volumen = {"ruta": "/var/lib/docker/volumes/" + "v" * 128 + "/_data", "contenedores": ["c" * 128] * 10, "modo": "0" * 8}
        sin_ver = [{"ruta": f"/srv/{n:03}" + "x" * 190, "motivo": "cerrada"} for n in range(200)]
        datos = {**self.BIEN, "ficheros": busca.lista(), "cuantos": 1000, "volumenes": [volumen] * 50, "sin_ver": sin_ver}
        recogida = abrir_carpeta_sin_enlaces(os.path.join(self.datos, "recogida"))
        entrada = abrir_carpeta_sin_enlaces(os.path.join(self.datos, "entrada"))
        try:
            nombre = lote.escribir(recogida, entrada, os.getgid(), AHORA, [], subidas=datos)
            self.assertEqual(lotes.leer(entrada, nombre, self.yo).subidas, datos)
        finally:
            os.close(recogida)
            os.close(entrada)


class DelLoteAlParteDeLasSubidas(ConAnalizador):
    """ADR 0023, señal 5: del lote al estado y al parte."""

    def test_en_el_parte_los_volumenes_nuevos(self):
        for ya, dice in (({"tienda_html": 3}, "3 ficheros ya estaban en el volumen nuevo tienda_html."),
                         ({"a" * 64: 1}, "1 fichero ya estaba en el volumen nuevo aaaaaaaaaaaa."),
                         ({"a": 1, "b": 2, "c": 3, "d": 4, "e": 5},
                          "15 ficheros ya estaban en los volúmenes nuevos a, b, c y 2 más.")):
            linea = parte.subidas({"carpetas": 1, "ficheros": 15, "nuevos": 0, "ya_estaban": ya}, "ese día")
            self.assertTrue(linea.endswith(f"ninguno nuevo ese día. {dice}"), linea)
        for roto in (3, {"a": "x"}, {}):
            self.assertNotIn("volumen", parte.subidas({"carpetas": 1, "ya_estaban": roto}, "ese día"))

    def test_en_el_informe_semanal_los_volumenes_de_todos_los_dias(self):
        dias = [{**estados.dia({"dias": {}}, "x"), "subidas": s} for s in (
            {"carpetas": 1, "ficheros": 2, "nuevos": 1, "ya_estaban": {"a": 2}}, {"carpetas": 2, "ficheros": 3, "nuevos": 1},
            {"carpetas": 2, "ficheros": 3, "nuevos": 0, "ya_estaban": {"b": 1}})]
        self.assertEqual(parte.juntar(dias)["subidas"],
                         {"carpetas": 2, "ficheros": 3, "nuevos": 2, "ya_estaban": {"a": 2, "b": 1}})

    def mirar(self, minutos, *nombres):
        momento = AHORA + timedelta(minutes=minutos)
        ficheros = [{**LasSubidas.FICHERO, "ruta": f"/srv/a/uploads/{n}", "cambio": int(momento.timestamp())}
                    for n in nombres]
        datos = {**LasSubidas.BIEN, "ficheros": ficheros, "cuantos": len(ficheros)}
        recogida = abrir_carpeta_sin_enlaces(os.path.join(self.datos, "recogida"))
        entrada = abrir_carpeta_sin_enlaces(os.path.join(self.datos, "entrada"))
        try:
            lote.escribir(recogida, entrada, os.getgid(), momento, [], subidas=datos)
        finally:
            os.close(recogida)
            os.close(entrada)
        self.analizar(momento)

    def avisos(self):
        return [m["titulo"] for m in self.mensajes() if m["tipo"] == "web.fichero"]

    def test_el_aviso_y_un_solo_aviso(self):
        self.mirar(0, "a.php")
        self.assertEqual(self.avisos(), [])
        self.mirar(15, "a.php", "x.php")
        self.assertEqual(self.avisos(), ["Posible intruso por la web: un fichero PHP nuevo en las subidas"])
        self.mirar(30, "a.php", "x.php")
        self.assertEqual(len(self.avisos()), 1)
        self.mirar(45, "a.php")
        self.mirar(50, "a.php", "x.php")  # vuelve a subirlo antes de una hora
        self.assertEqual(len(self.avisos()), 2)

    def test_si_la_salida_esta_llena_sale_cuando_hay_sitio(self):
        from unittest import mock

        from atalaya.analizador import salida

        self.mirar(0, "a.php")
        with mock.patch.object(salida, "MAXIMO_PENDIENTES", 0):
            self.mirar(15, "a.php", "x.php")
            self.analizar(AHORA + timedelta(minutes=16))
        self.assertEqual(self.avisos(), [])
        self.analizar(AHORA + timedelta(minutes=17))
        self.assertEqual(len(self.avisos()), 1)
        self.analizar(AHORA + timedelta(minutes=18))
        self.assertEqual(len(self.avisos()), 1)
        self.assertEqual(self.estado()["dias"][AHORA.date().isoformat()]["eventos"]["web.fichero"], 1)

    def test_en_el_parte(self):
        self.mirar(0, "a.php")
        self.mirar(15, "a.php", "x.php")
        self.assertEqual(self.estado()["dias"][AHORA.date().isoformat()]["eventos"]["web.fichero"], 1)
        self.analizar(AHORA + timedelta(days=1))
        parte = next(m["cuerpo"] for m in self.mensajes() if m["tipo"] == "atalaya.parte")
        self.assertIn("Subidas de la web: 1 carpeta vigilada; 2 ficheros que pueden ejecutar código, 1 nuevo ese día. "
                      "Sin permiso para mirar en: /srv/b.", parte)
        self.assertNotIn("web.fichero", parte)


class DelLoteAlAvisoDeLaWeb(ConAnalizador):
    """ADR 0023: lo que hay dentro del servicio web, del lote al aviso."""

    def mirar(self, minutos, procesos=(), conexiones=(), usuarios=("www-data",), entradas=(), contenedor=""):
        momento = AHORA + timedelta(minutes=minutos)
        recogida = abrir_carpeta_sin_enlaces(os.path.join(self.datos, "recogida"))
        entrada = abrir_carpeta_sin_enlaces(os.path.join(self.datos, "entrada"))
        web = {"servicios": ["nginx.service"], "usuarios": list(usuarios), "procesos": [
            {"servicio": contenedor or "nginx.service", "usuario": "uid33" if contenedor else "www-data",
             "programa": "/usr/bin/dash", "pid": pid, "senal": "shell"} for pid in procesos],
            "conexiones": [{"usuario": "uid33", "puerto": puerto, "servicio": contenedor} if contenedor else
                           {"usuario": "www-data", "puerto": puerto} for puerto in conexiones]}
        try:
            lote.escribir(recogida, entrada, os.getgid(), momento, list(entradas), None, None, None, None, None, web)
        finally:
            os.close(recogida)
            os.close(entrada)
        self.analizar(momento)
        return [m["tipo"] for m in self.mensajes()]

    def sin_lote(self, minutos):
        self.analizar(AHORA + timedelta(minutes=minutos))
        return [m["tipo"] for m in self.mensajes()]

    def test_una_shell_que_sigue_ahi_es_un_solo_aviso(self):
        self.assertEqual(self.mirar(0), [])
        self.assertEqual(self.mirar(1, [7]), ["web.intruso"])
        self.assertEqual(self.mirar(2, [7]), ["web.intruso"])
        self.assertEqual(self.mirar(120, [7]), ["web.intruso"])  # la misma, dos horas después: no es nueva
        self.assertEqual(self.mirar(121, [8]), ["web.intruso"] * 2)
        self.assertEqual(self.estado()["dias"][AHORA.date().isoformat()]["eventos"]["web.proceso"], 2)

    def test_una_shell_nueva_cada_minuto_no_es_un_correo_por_minuto(self):
        for minuto in range(30):
            tipos = self.mirar(minuto, [100 + minuto])
        self.assertEqual(tipos, ["web.intruso"])

    def test_una_conexion(self):
        self.assertEqual(self.mirar(0, conexiones=[4444]), ["web.conexion"])

    def test_quien_vuelve_antes_de_una_hora_tambien_avisa(self):
        """El freno calla la segunda shell; si sigue ahí cuando pasa la hora, sale. Aunque no llegue otro lote."""
        self.assertEqual(self.mirar(0, [7]), ["web.intruso"])
        self.mirar(10)
        self.assertEqual(self.mirar(30, [8]), ["web.intruso"])
        self.assertEqual(self.sin_lote(59), ["web.intruso"])
        self.assertEqual(self.sin_lote(60), ["web.intruso"] * 2)
        self.assertEqual(self.sin_lote(61), ["web.intruso"] * 2)
        self.assertEqual(self.sin_lote(300), ["web.intruso"] * 2)
        hoy = self.estado()["dias"][AHORA.date().isoformat()]
        self.assertEqual(hoy["eventos"]["web.proceso"], 2)  # mirarla otra vez no es otro evento

    def test_quien_vuelve_y_se_va_no_avisa_despues(self):
        self.mirar(0, [7])
        self.mirar(30, [8])
        self.mirar(40)
        self.assertEqual(self.sin_lote(90), ["web.intruso"])

    def test_una_conexion_que_vuelve(self):
        self.mirar(0, conexiones=[4444])
        self.mirar(10)
        self.assertEqual(self.mirar(20, conexiones=[4444]), ["web.conexion"])
        self.assertEqual(self.sin_lote(61), ["web.conexion"] * 2)

    def test_en_un_contenedor_tambien_se_repite_y_vuelve(self):
        """ADR 0024: el freno y la vuelta a la hora, igual que en un servicio."""
        # «cafe» y «d:» son hexadecimales: no se pueden tomar por una IPv6.
        for nombre in ("docker:tienda", "docker:cafe", "docker:d"):
            with self.subTest(nombre=nombre):
                self.setUp()
                self.assertEqual(self.mirar(0, [7], [4444], contenedor=nombre), ["web.intruso"])
                self.assertEqual(self.mirar(1, [7], [4444], contenedor=nombre), ["web.intruso"])
                self.mirar(10)
                self.assertEqual(self.mirar(30, [8], [4444], contenedor=nombre), ["web.intruso"])
                self.assertEqual(self.sin_lote(60), ["web.intruso"] * 2)

    def test_una_conexion_de_un_contenedor_que_vuelve(self):
        self.assertEqual(self.mirar(0, conexiones=[4444], contenedor="docker:tienda"), ["web.conexion"])
        self.assertEqual(self.mirar(1, conexiones=[4444], contenedor="docker:otra"), ["web.conexion"] * 2)
        self.mirar(10)
        self.mirar(20, conexiones=[4444], contenedor="docker:tienda")
        self.assertEqual(self.sin_lote(60), ["web.conexion"] * 3)

    def test_los_usuarios_de_la_web_se_recuerdan_dos_dias(self):
        from atalaya.analizador import pasada

        self.mirar(0)
        self.mirar(1, usuarios=[])
        estado = self.estado()
        self.assertEqual(pasada._usuarios_web(estado, AHORA + timedelta(hours=47)), {"www-data"})
        self.assertEqual(pasada._usuarios_web(estado, AHORA + timedelta(hours=49)), frozenset())
        for roto in ({}, {"usuarios": 3}, {"usuarios": {"a": "x"}}, {"usuarios": [1]}):
            self.assertEqual(pasada._usuarios_web({"web": roto}, AHORA), frozenset())

    def test_un_estado_tocado_no_para_la_pasada(self):
        from atalaya.analizador import estado as estados
        from atalaya.analizador import pasada

        for roto in ({"procesos": 3}, {"procesos": [3], "conexiones": [{}]}, {"usuarios": []},
                     {"procesos": [{"servicio": 3}], "conexiones": [{}, 3], "callados": [":::", 3, []],
                      "volver": 0}, {"callados": 3}, {"callados": ["x"], "volver": "x"}):
            estado = {**json.loads(json.dumps(estados.VACIO)), "web": roto}
            self.assertEqual(pasada._web_callado(estado, AHORA), [])
            uno = lotes.Lote("x", AHORA, web=LaWeb.WEB)
            self.assertEqual([e.tipo for e in pasada._web(uno, estado)], ["web.proceso", "web.conexion"])


def cosa(que="wordpress", ruta="/var/www/blog", version="6.4.2", detalle=""):
    return {"que": que, "ruta": ruta, "version": version, "detalle": detalle}


class SinVigilar(ConAnalizador):
    """ADR 0019: el software que apt no actualiza, del lote al estado."""

    def buscar(self, ahora, *cosas):
        medidas = {"carga": [0.1, 0.1, 0.1], "nucleos": 2, "discos": [],
                   "sin_vigilar": {"cosas": list(cosas), "cuantas": len(cosas)}}
        self.lote(momento=ahora, medidas=medidas)
        self.analizar(ahora)
        estado = self.estado()
        return estado["sin_vigilar_marca"], estado["dias"][ahora.date().isoformat()]["sin_vigilar"]

    def test_lo_nuevo_cambia_la_marca(self):
        dia = timedelta(days=1)
        marca, hoy = self.buscar(AHORA, cosa())
        self.assertEqual(marca, int(AHORA.timestamp()))
        self.assertEqual(hoy, {"cuantas": 1, "lista": [{**cosa(), "nuevo": 1, "desde": "2026-12-28T12:00"}]})
        marca, hoy = self.buscar(AHORA + dia, cosa())
        self.assertEqual((marca, hoy["lista"][0]["nuevo"]), (int(AHORA.timestamp()), 0))
        marca, hoy = self.buscar(AHORA + 2 * dia, cosa(), cosa("pip", "/usr/local/lib/python3.13/dist-packages", ""))
        self.assertEqual(marca, int((AHORA + 2 * dia).timestamp()))
        self.assertEqual([c["nuevo"] for c in hoy["lista"]], [0, 1])

    def test_cuenta_el_total_aunque_no_quepa(self):
        medidas = {"carga": [0.1, 0.1, 0.1], "nucleos": 2, "discos": [],
                   "sin_vigilar": {"cosas": [cosa()], "cuantas": 250}}
        self.lote(momento=AHORA, medidas=medidas)
        self.analizar(AHORA)
        self.assertEqual(self.estado()["dias"]["2026-12-28"]["sin_vigilar"]["cuantas"], 250)
        titulos = [m["titulo"] for m in self.mensajes() if m["tipo"] == "sistema.sin_vigilar"]
        self.assertEqual(titulos, ["Hay software que apt no actualiza: WordPress 6.4.2 en /var/www/blog y 249 más"])

    def test_cambiar_de_version_o_desaparecer_no_cambia_la_marca(self):
        dia = timedelta(days=1)
        pip = cosa("pip", "/usr/local/lib/python3.13/dist-packages", "")
        primera, _ = self.buscar(AHORA, cosa(), pip)
        self.assertEqual(self.buscar(AHORA + dia, cosa(version="6.5"), pip)[0], primera)
        self.assertEqual(self.buscar(AHORA + 2 * dia, cosa(version="6.5"))[0], primera)
        marca, hoy = self.buscar(AHORA + 3 * dia)
        self.assertEqual((marca, hoy), (None, {"cuantas": 0, "lista": []}))
        self.assertEqual(self.estado()["sin_vigilar"], {})
        self.assertEqual(self.buscar(AHORA + 4 * dia, pip)[0], int((AHORA + 4 * dia).timestamp()))

    def test_el_parte_y_el_informe_semanal(self):
        from atalaya.analizador import parte
        self.assertIsNone(parte.sin_vigilar({}))
        pip = cosa("pip", "/usr/local/lib/python3.13/dist-packages", "", "2 paquetes: a 1, b 2")
        _, hoy = self.buscar(AHORA, cosa(), pip)
        self.assertEqual(parte.sin_vigilar(hoy),
                         "Sin vigilar por apt: WordPress 6.4.2 en /var/www/blog, 2 paquetes de pip.")
        self.assertEqual(parte.sin_vigilar({"cuantas": 0, "lista": []}), "Sin vigilar por apt: nada fuera de apt.")
        vacio = estados.dia({"dias": {}}, "x")
        self.assertEqual(parte.juntar([{**vacio, "sin_vigilar": hoy}, vacio])["sin_vigilar"], hoy)
        cuerpo = self.mensajes()
        self.assertTrue(any(m["titulo"].startswith("Hay software que apt no actualiza") for m in cuerpo))

    def test_lote_con_forma_mala_es_invalido(self):
        buena = {"cosas": [cosa(), cosa("docker", "web", "", "imagen nginx:1.25")], "cuantas": 5}
        self.assertEqual(lotes._sin_vigilar(buena), buena)
        malas = [
            [], {"cosas": []}, {"cosas": [], "cuantas": -1}, {"cosas": [cosa()], "cuantas": 0},
            {"cosas": ["no"], "cuantas": 1}, {"cosas": [cosa(que="raro")], "cuantas": 1},
            {"cosas": [{**cosa(), "x": 1}], "cuantas": 1}, {"cosas": [cosa(ruta="relativa")], "cuantas": 1},
            {"cosas": [cosa("docker", "/web")], "cuantas": 1}, {"cosas": [cosa(detalle="a\nb")], "cuantas": 1},
            {"cosas": [cosa(version="v" * 41)], "cuantas": 1}, {"cosas": [cosa()] * 101, "cuantas": 101},
            {"cosas": [cosa(ruta="/var/www/10.0.0.1")], "cuantas": 1},
            {"cosas": [cosa(version="1.2.3.4")], "cuantas": 1},
        ]
        for mala in malas:
            with self.subTest(mala=mala), self.assertRaises(lotes.LoteInvalido):
                lotes._sin_vigilar(mala)
        self.assertEqual(lotes._sin_vigilar({"cosas": [cosa(ruta="(ruta con una IP)")], "cuantas": 1})["cuantas"], 1)


class EventosRecientes(ConAnalizador):
    """ADR 0020: las reglas ven los eventos de las pasadas anteriores, solo para leer."""

    def test_las_reglas_ven_los_eventos_de_pasadas_anteriores(self):
        import types
        from unittest import mock

        vistos = []

        def mirar(eventos, opciones, contexto_):
            vistos.append(([e.tipo for e in contexto_.recientes], [e.tipo for e in eventos]))
            return iter(())

        espia = types.SimpleNamespace(nombre="espia", funcion=mirar, opciones={})
        original = pasada._cargar

        def cargar(*args, **kwargs):
            cargados = original(*args, **kwargs)
            cargados.reglas.append((espia, {}))
            return cargados

        with mock.patch.object(pasada, "_cargar", cargar):
            self.lote(LINEAS)
            self.analizar()
            self.lote("2026-12-28T12:01:00+01:00 h sshd-session[9]: Failed password for root from 198.51.100.9 "
                      "port 9 ssh2\n", momento=AHORA + timedelta(minutes=2))
            self.analizar(AHORA + timedelta(minutes=2))
        self.assertEqual(vistos[0][0], [])                       # la primera pasada no tiene nada de antes
        self.assertIn("ssh.entrada", vistos[0][1])
        self.assertEqual(vistos[1][0], ["ssh.entrada"])          # ve la entrada de la primera, no los fallos
        self.assertEqual(vistos[1][1], ["ssh.fallo"])            # y los de su pasada, como siempre
        self.assertFalse(contiene_ip(json.dumps(self.estado()["eventos_recientes"])))


def espiar(vistos: list):
    """Una regla de prueba que apunta lo que le llega, metida en la pasada como si fuera del paquete."""
    import types
    from unittest import mock

    def mirar(eventos, opciones, contexto_):
        vistos.append({"eventos": list(eventos), "contexto": contexto_})
        return iter(())

    espia = types.SimpleNamespace(nombre="espia", funcion=mirar, opciones={})
    original = pasada._cargar

    def cargar(*args, **kwargs):
        cargados = original(*args, **kwargs)
        cargados.reglas.append((espia, {}))
        return cargados

    return mock.patch.object(pasada, "_cargar", cargar)


LAB = {"usuario": "lab", "servicio": "sshd", "clase": "user", "tipo": "tty", "desde": int(AHORA.timestamp()) - 60}


class Sesiones(ConAnalizador):
    """ADR 0020: las sesiones del lote se convierten en eventos y el contexto dice quién está conectado."""

    def pasar(self, sesiones, minutos=0):
        vistos = []
        momento = AHORA + timedelta(minutes=minutos)
        with espiar(vistos):
            self.lote(momento=momento, sesiones=sesiones)
            resumen = self.analizar(momento)
        return vistos[0], resumen

    def test_primera_vez_no_da_eventos(self):
        visto, _ = self.pasar({"lista": [LAB], "apt": 0, "arranque": 100})
        self.assertEqual([e.tipo for e in visto["eventos"]], [])
        self.assertEqual(visto["contexto"].conectados, ({k: LAB[k] for k in ("usuario", "servicio", "clase",
                                                                              "desde")},))
        self.assertEqual(int(visto["contexto"].arranque.timestamp()), 100)

    def test_sesion_que_se_abre_y_se_cierra(self):
        self.pasar({"lista": [], "apt": 0, "arranque": 100})
        visto, _ = self.pasar({"lista": [LAB], "apt": 0, "arranque": 100}, 1)
        (abierta,) = visto["eventos"]
        self.assertEqual((abierta.tipo, abierta.datos["cambio"], abierta.datos["usuario"]),
                         ("sistema.sesion", "abierta", "lab"))
        self.assertEqual(int(abierta.momento.timestamp()), LAB["desde"])
        self.assertEqual(abierta.datos["desde"], abierta.momento.strftime("%Y-%m-%dT%H:%M:%S"))
        visto, _ = self.pasar({"lista": [], "apt": 0, "arranque": 100}, 2)
        (cerrada,) = visto["eventos"]
        self.assertEqual((cerrada.datos["cambio"], cerrada.momento), ("cerrada", AHORA + timedelta(minutes=2)))
        self.assertEqual(visto["contexto"].conectados, ())
        self.assertIn("sistema.sesion", [e.tipo for e in visto["contexto"].recientes])

    def test_apt_ha_trabajado(self):
        hace = int(AHORA.timestamp()) - 300
        visto, _ = self.pasar({"lista": [], "apt": hace, "arranque": 100})
        (apt,) = visto["eventos"]
        self.assertEqual((apt.tipo, int(apt.momento.timestamp())), ("sistema.apt", hace))
        visto, _ = self.pasar({"lista": [LAB], "apt": hace, "arranque": 100}, 1)
        self.assertNotIn("sistema.apt", [e.tipo for e in visto["eventos"]])  # sin trabajar otra vez, nada

    def test_conectados_none_si_no_se_sabe(self):
        visto, _ = self.pasar({"lista": None, "apt": 0, "arranque": 0})
        self.assertIsNone(visto["contexto"].conectados)
        self.assertIsNone(visto["contexto"].arranque)
        visto, _ = self.pasar({"lista": [LAB], "apt": 0, "arranque": 0}, 1)
        self.assertEqual(visto["eventos"], [])  # de no saber a saber: no es que se acaben de abrir todas
        vistos = []
        with espiar(vistos):
            self.analizar(AHORA + timedelta(minutes=2))  # sin lote nuevo: se queda lo último que se supo
        self.assertEqual(len(vistos[0]["contexto"].conectados), 1)

    def test_lote_con_sesion_rara_no_vale(self):
        raras = [
            {"lista": [{**LAB, "usuario": "Root;rm"}], "apt": 0, "arranque": 1},
            {"lista": [{**LAB, "servicio": "s" * 40}], "apt": 0, "arranque": 1},
            {"lista": [{**LAB, "desde": -1}], "apt": 0, "arranque": 1},
            {"lista": [{**LAB, "ip": "203.0.113.7"}], "apt": 0, "arranque": 1},
            {"lista": [LAB] * 101, "apt": 0, "arranque": 1},
            {"lista": "nadie", "apt": 0, "arranque": 1},
            {"lista": [], "apt": "ayer", "arranque": 1},
            {"lista": [], "apt": 0},
            {"lista": [], "apt": True, "arranque": 1},
            [],
        ]
        for i, rara in enumerate(raras):
            with self.subTest(rara=rara):
                self.lote(momento=AHORA + timedelta(seconds=i), sesiones=rara)
                resumen = self.analizar(AHORA + timedelta(seconds=i))
                self.assertTrue(any("descartado" in p and "sesi" in p for p in resumen.problemas), resumen.problemas)
        self.assertEqual(self.estado()["sesiones"], {})


FOTO_SIN_INDICE = "foto 2\nmira base\nmira systemd\n{systemd}"


class ReglaQueFalla(ConAnalizador):
    """Un evento con el que una regla falla solo se pierde a sí mismo, como las líneas de una fuente."""

    def test_solo_se_pierde_ese_evento(self):
        def regla(eventos, opciones, contexto):
            for evento in eventos:
                if evento.datos.get("usuario") == "malo":
                    raise RuntimeError("no me gusta")
                if evento.tipo == "sistema.usuario":
                    yield Aviso("prueba.regla", Gravedad.CRITICO, evento.datos["usuario"], "c", evento.datos["usuario"])

        original = pasada._cargar

        def cargar(*args, **kwargs):
            cargados = original(*args, **kwargs)
            cargados.reglas[:] = [(types.SimpleNamespace(nombre="prueba", funcion=regla), {})]
            return cargados

        self.lote(foto=FOTO)
        self.analizar()
        self.lote(foto=FOTO + "usuario malo 1001 1001 shell\nusuario otro 1002 1002 shell\n")
        with mock.patch.object(pasada, "_cargar", cargar):
            resumen = self.analizar()
        self.assertIn("otro", [m["titulo"] for m in self.mensajes()])
        self.assertIn("la regla prueba ha fallado con 1 evento (RuntimeError); los demás se han mirado",
                      resumen.problemas)


class SinIndice(ConAnalizador):
    def test_una_unidad_puesta_mientras_falta_el_indice_avisa_al_volver(self):
        lib = "/usr/lib/systemd/system"
        self.lote(foto=FOTO_SIN_INDICE.format(systemd=f"carpeta {lib} 0 0755\n"))
        self.analizar()
        self.lote(foto=FOTO_SIN_INDICE.format(systemd=f"carpeta {lib} sin-indice\n"))
        self.assertIn(f"sin el índice de dpkg no se ha mirado: {lib}", self.analizar().problemas)
        self.lote(foto=FOTO_SIN_INDICE.format(systemd=f"carpeta {lib} 0 0755\nhuella {lib}/mala.service "
                                              + "a" * 64 + " 0 0644\n"))
        self.analizar()
        self.assertIn(f"Ha aparecido {lib}/mala.service", [m["titulo"] for m in self.mensajes()])


class DatosImposibles(unittest.TestCase):
    def test_una_hora_que_no_cabe_en_una_fecha_no_vale(self):
        from atalaya.analizador import lotes

        for hora in (2**40 - 1, 253402214400):
            with self.subTest(hora=hora), self.assertRaises(lotes.LoteInvalido):
                lotes._sesiones({"lista": [], "apt": hora, "arranque": 0})

    def test_un_null_en_el_estado_no_vale(self):
        from atalaya.analizador import estado

        self.assertFalse(estado._tipos_bien({"apt_ultima": None}, estado.VACIO))
        self.assertFalse(estado._tipos_bien({"vigila_desde_hoy": None}, estado.DIA))
        self.assertTrue(estado._tipos_bien({"foto": None}, estado.VACIO))
