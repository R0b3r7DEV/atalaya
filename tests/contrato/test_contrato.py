"""Pruebas de contrato (ADR 0004): se aplican solas a todos los módulos que vienen con Atalaya.

Al añadir una fuente, una regla o una salida, estas pruebas la cubren sin escribir nada. Si un módulo nuevo no pasa
alguna, no cumple un requisito del modelo de amenazas (ADR 0003), aunque sus propias pruebas pasen.
"""

import ast
import json
import os
import time
import unittest

import atalaya
from atalaya.nucleo import contratos, modulos
from atalaya.nucleo.contratos import TIPOS_EVENTO, Evento, contiene_ip
from atalaya.nucleo.texto import MAXIMO_LINEA, cortar_linea
from tests.ayuda import AHORA, contexto

FUENTES = modulos.integrados("fuentes")
REGLAS = modulos.integrados("reglas")
SALIDAS = modulos.integrados("salidas")
MARCA = "zz_usuario_inexistente_zz"  # nombre de usuario que no existe; no puede aparecer en nada que salga (R8)


def lineas_hostiles() -> list[str]:
    """Líneas de 4 KB pensadas para que una expresión regular tarde (R2) o para colar otra línea (R3)."""
    cabecera = "2026-12-28T12:00:00+01:00 h sshd[1]: "
    f2b = "2026-12-29 10:00:00,000 fail2ban.actions        [1]: "
    trozos = [
        "a" * MAXIMO_LINEA,
        " " * MAXIMO_LINEA,
        cabecera + "Invalid user " + "x from " * 600,
        cabecera + "Failed password for " + "a" * 4000,
        cabecera + "Accepted publickey for root from 1.1.1.1 port 1 ssh2: " + "A" * 4000,
        cabecera + "Invalid user " + " from 1.1.1.1 port 1" * 200,
        "Dec 28 12:00:00 " * 260,
        '1.2.3.4 - - [28/Dec/2026:12:00:00 +0100] "GET /' + "%2e" * 1300 + '"',
        "[" * MAXIMO_LINEA,  # json.loads: recursión
        '{"a":' * 800,
        '{"MESSAGE": "' + "Invalid user " + "x from " * 550 + '", "_COMM": "sshd", "_UID": "0"}',
        f2b + "NOTICE " + " " * 4000,
        f2b + "NOTICE  [" + "a" * 4000,
        f2b + "NOTICE  [sshd] Ban " + "1." * 2000,
        f2b.replace("actions ", "actions" + " " * 4000),
        "2026-12-29 10:00:00,000 fail2ban.jail [1]: INFO    Jail '" + "'" * 4000,
        _nucleo("atalaya: IN=e " + "A=1 " * 900),
        _nucleo("atalaya: IN=" + "=" * 3900),
        _nucleo("atalaya: IN=e SRC=" + "1:" * 1900),
    ]
    return [cortar_linea(t.encode("utf-8")) for t in trozos]


def lineas_falsificadas() -> list[str]:
    """Lo que escribe un atacante (usuario, URL) imitando una entrada con éxito. Ninguna puede dar ssh.entrada."""
    falsa = "Accepted publickey for root from 203.0.113.7 port 22 ssh2"
    return [
        f"2026-12-28T12:00:00+01:00 h sshd[1]: Invalid user {falsa} from 198.51.100.9 port 4",
        f"2026-12-28T12:00:00+01:00 h sshd[1]: Failed password for invalid user {falsa} from 198.51.100.9 port 4 ssh2",
        f"2026-12-28T12:00:00+01:00 h sshd[1]: Invalid user x\n2026-12-28T12:00:00+01:00 h sshd[2]: {falsa}",
        f"2026-12-28T12:00:00+01:00 h nginx[1]: GET /?q=sshd[1]: {falsa}",
        f'198.51.100.9 - - [28/Dec/2026:12:00:00 +0100] "GET /sshd[1]: {falsa} HTTP/1.1" 404 0',
        _journal(falsa, comm="logger", uid="1000"),  # «logger -t sshd»: otro _COMM y otro _UID
        _journal(falsa, comm="sshd-session", uid="1000"),  # un binario renombrado, sin ser root
        _journal(falsa, comm="python3", uid="0"),  # root, pero no es sshd
        _journal(f"Invalid user {falsa} from 198.51.100.9 port 4"),
    ]


def _nucleo(mensaje: str) -> str:
    return json.dumps({"MESSAGE": mensaje, "_TRANSPORT": "kernel", "SYSLOG_FACILITY": "0",
                       "__REALTIME_TIMESTAMP": "1798455600000000"})


def _journal(mensaje: str, comm: str = "sshd-session", uid: str = "0") -> str:
    return json.dumps({"MESSAGE": mensaje, "_COMM": comm, "_UID": uid, "_SYSTEMD_UNIT": "ssh.service",
                       "__REALTIME_TIMESTAMP": "1798455600000000"})


def lineas_con_marca() -> list[str]:
    cabecera = "2026-12-28T12:00:00+01:00 h sshd[1]: "
    mensajes = [
        f"Invalid user {MARCA} from 198.51.100.9 port 4",
        f"Failed password for invalid user {MARCA} from 198.51.100.9 port 4 ssh2",
        f"Failed password for {MARCA} from 198.51.100.9 port 4 ssh2",
    ]
    return [cabecera + m for m in mensajes] + [_journal(m) for m in mensajes]


def eventos_variados() -> list[Evento]:
    """Un evento de cada tipo, con texto incómodo pero válido, para pasárselo a cada regla."""
    eventos = []
    for tipo in TIPOS_EVENTO:
        datos = {}
        for campo in sorted(TIPOS_EVENTO[tipo]):
            datos[campo] = 0 if campo == "existe" else "valor\x1b[2J\u202eraro " + "x" * 300
        eventos.append(Evento(tipo, AHORA, "contrato", datos, "CN"))
    return eventos


class Fuentes(unittest.TestCase):
    def test_hay_fuentes(self):
        self.assertTrue(FUENTES)

    def test_r2_una_linea_hostil_tarda_menos_de_50_ms(self):
        for nombre, modulo in FUENTES.items():
            for linea in lineas_hostiles():
                with self.subTest(fuente=nombre, linea=linea[:60]):
                    inicio = time.perf_counter()
                    list(modulo.funcion([linea], {}, contexto()))
                    self.assertLess(time.perf_counter() - inicio, 0.05)

    def test_r3_las_lineas_falsificadas_no_dan_una_entrada(self):
        for nombre, modulo in FUENTES.items():
            for linea in lineas_falsificadas():
                with self.subTest(fuente=nombre, linea=linea[:80]):
                    # La línea entera, con su salto dentro: quien escribe el registro (sshd, nginx) los escapa, y
                    # si una fuente recibe uno, no puede tomarlo por el principio de otra línea.
                    eventos = list(modulo.funcion([linea], {}, contexto()))
                    self.assertNotIn("ssh.entrada", [e.tipo for e in eventos])

    def test_r8_un_usuario_inexistente_no_sale_de_la_fuente(self):
        for nombre, modulo in FUENTES.items():
            with self.subTest(fuente=nombre):
                eventos = list(modulo.funcion(lineas_con_marca(), {}, contexto()))
                self.assertNotIn(MARCA, repr([dict(e.datos) for e in eventos]))

    def test_r16_ningun_evento_lleva_ip(self):
        for nombre, modulo in FUENTES.items():
            with self.subTest(fuente=nombre):
                lineas = lineas_hostiles() + lineas_falsificadas() + lineas_con_marca()
                for evento in modulo.funcion(lineas, {}, contexto()):
                    self.assertFalse(contiene_ip(repr(dict(evento.datos))))


class Reglas(unittest.TestCase):
    def test_r4_r5_r8_los_avisos_salen_limpios(self):
        for nombre, modulo in REGLAS.items():
            opciones = {clave: op.tipo.convertir(op.por_defecto) for clave, op in modulo.opciones.items()}
            with self.subTest(regla=nombre):
                for aviso in modulo.funcion(eventos_variados(), opciones, contexto()):
                    for texto in (aviso.titulo, aviso.clave, *aviso.cuerpo.splitlines()):
                        self.assertFalse(any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F for c in texto), texto)
                        self.assertNotIn("\u202e", texto)
                        self.assertNotIn(MARCA, texto)


class Opciones(unittest.TestCase):
    def test_r21_cada_opcion_tiene_tipo_y_su_valor_por_defecto_vale(self):
        from atalaya.nucleo.config import OBLIGATORIA

        for tipo, encontrados in (("fuentes", FUENTES), ("reglas", REGLAS), ("salidas", SALIDAS)):
            for nombre, modulo in encontrados.items():
                for clave, opcion in modulo.opciones.items():
                    with self.subTest(modulo=f"{tipo}/{nombre}", opcion=clave):
                        self.assertTrue(opcion.ayuda, "cada opción explica para qué sirve")
                        if opcion.por_defecto is not OBLIGATORIA:
                            opcion.tipo.convertir(opcion.por_defecto)

    def test_todos_los_modulos_usan_la_api_actual(self):
        for encontrados in (FUENTES, REGLAS, SALIDAS):
            for modulo in encontrados.values():
                self.assertEqual(modulo.origen, "integrado")
        self.assertEqual(contratos.API, 1)


class Recolector(unittest.TestCase):
    def test_r19_la_orden_recoger_no_carga_ni_el_cargador(self):
        """Lo que tiene cargado el proceso de root al recoger, en un intérprete limpio."""
        import subprocess
        import sys

        raiz = os.path.dirname(os.path.dirname(atalaya.__file__))
        codigo = (
            "import sys; sys.path.insert(0, sys.argv[1]);"
            "import atalaya.cli, atalaya.recolector.pasada;"
            "print(sorted(m for m in sys.modules if m.startswith('atalaya')))"
        )
        salida = subprocess.run(
            [sys.executable, "-I", "-c", codigo, raiz], capture_output=True, text=True, check=True, timeout=60
        ).stdout
        for prohibido in self.PROHIBIDOS:
            if prohibido.startswith("atalaya"):
                self.assertNotIn(f"'{prohibido}", salida)

    PROHIBIDOS = ("atalaya.fuentes", "atalaya.reglas", "atalaya.salidas", "atalaya.nucleo.modulos",
                  "atalaya.nucleo.esquema", "importlib", "pkgutil", "runpy")

    def test_r13_el_analizador_no_carga_nada_de_red(self):
        """El analizador corre sin red (R13): ni siquiera tiene cargado el código para salir a internet."""
        import subprocess
        import sys

        raiz = os.path.dirname(os.path.dirname(atalaya.__file__))
        codigo = (
            "import sys; sys.path.insert(0, sys.argv[1]);"
            "import atalaya.cli, atalaya.analizador.pasada;"
            "print(sorted(sys.modules))"
        )
        salida = subprocess.run(
            [sys.executable, "-I", "-c", codigo, raiz], capture_output=True, text=True, check=True, timeout=60
        ).stdout
        for prohibido in ("urllib.request", "http.client", "ssl", "smtplib", "atalaya.descarga_paises"):
            self.assertNotIn(f"'{prohibido}'", salida)

    def test_r19_el_recolector_no_importa_modulos_ni_cargadores(self):
        carpeta = os.path.join(os.path.dirname(atalaya.__file__), "recolector")
        ficheros = [os.path.join(raiz, f) for raiz, _, fs in os.walk(carpeta) for f in fs if f.endswith(".py")]
        self.assertTrue(ficheros)
        for ruta in ficheros:
            with open(ruta, encoding="utf-8") as fichero:
                arbol = ast.parse(fichero.read(), ruta)
            for nodo in ast.walk(arbol):
                nombres = []
                if isinstance(nodo, ast.Import):
                    nombres = [alias.name for alias in nodo.names]
                elif isinstance(nodo, ast.ImportFrom):
                    base = nodo.module or ""
                    if nodo.level:  # relativo: from ..fuentes import x
                        base = "atalaya." + base if base else "atalaya"
                    nombres = [base] + [f"{base}.{alias.name}" for alias in nodo.names]
                elif isinstance(nodo, ast.Call) and getattr(nodo.func, "id", "") in ("__import__", "exec", "eval"):
                    self.fail(f"{ruta}:{nodo.lineno}: el recolector no puede usar {nodo.func.id}()")
                for nombre in nombres:
                    with self.subTest(fichero=ruta, importa=nombre):
                        self.assertFalse(any(nombre == p or nombre.startswith(p + ".") for p in self.PROHIBIDOS))


if __name__ == "__main__":
    unittest.main()
