"""Las reglas de tests/datos/docker son de verdad: Docker 20 (Debian 12, cuyo nft escribe las condiciones en otro
orden), Docker 26 (Debian 13) y Docker 29 con ufw (Ubuntu 26.04).

inicio: Docker sin contenedores. todo: una red propia, una interna y los puertos 8099/tcp, 8097/udp y 8098/tcp (este
solo en 127.0.0.1). docker: lo mismo tras reiniciar Docker. sinproxy: lo mismo con «userland-proxy» apagado.
"""

import hashlib
import os
import re
import unittest
from ipaddress import IPv4Network
from unittest import mock

from atalaya.recolector import cortafuegos
from tests.ayuda import ConCarpeta

DATOS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "datos", "docker")
VERSIONES = ("docker20", "docker26", "docker29")
REDES = {
    "docker20": {"docker0": IPv4Network("172.18.0.0/16"), "br-a133c5fe6768": IPv4Network("172.19.0.0/16"),
                 "br-df778c236857": IPv4Network("172.20.0.0/16")},
    "docker26": {"docker0": IPv4Network("172.17.0.0/16"), "br-c7187c7c96e3": IPv4Network("172.18.0.0/16"),
                 "br-950ed05b24b3": IPv4Network("172.19.0.0/16")},
    "docker29": {"docker0": IPv4Network("172.17.0.0/16"), "br-e7f14fee5653": IPv4Network("172.18.0.0/16"),
                 "br-4245e21f43b6": IPv4Network("172.19.0.0/16")},
}
PROPIAS = {IPv4Network(ip) for ip in ("127.0.0.1", "172.17.0.1", "172.18.0.1", "172.19.0.1", "172.20.0.1", "198.51.100.9", "172.17.5.0/24")}
PUERTOS = ["docker puerto tcp 8098 local", "docker puerto tcp 8099 red", "docker puerto udp 8097 red"]
FIB_TRIE = """Main:
  +-- 0.0.0.0/0 3 0 4
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 172.16.0.0/14 3 0 6
        |-- 172.17.0.0
           /16 link UNICAST
        |-- 172.17.0.1
           /32 host LOCAL
        |-- 172.17.5.0
           /24 host LOCAL tos=0x10
        |-- 172.17.255.255
           /32 link BROADCAST
     |-- 198.51.100.9
        /32 link UNICAST
        /32 host LOCAL
"""
SIN_DOCKER = """table inet filter {
\tset vetadas {
\t\ttype ipv4_addr
\t\telements = { 203.0.113.7 }
\t}

\tchain input {
\t\ttype filter hook input priority filter; policy drop;
\t\ttcp dport 22 accept
\t}
}
table ip nat {
\tchain POSTROUTING {
\t\ttype nat hook postrouting priority srcnat; policy accept;
\t\tip saddr 10.8.0.0/24 oifname "eth0" counter masquerade
\t}

\tchain ANTES {
\t}
}
"""


def dato(version: str, cual: str) -> str:
    with open(os.path.join(DATOS, f"{version}-{cual}"), encoding="utf-8") as fichero:
        return fichero.read()


def separar(texto: str, version: str = "docker26", redes=None, propias=PROPIAS, ignorar=("f2b-*",)) -> "list[str]":
    return cortafuegos.separar(texto, ignorar, REDES[version] if redes is None else redes, propias)


def personas(lineas: "list[str]") -> "list[str]":
    return [linea for linea in lineas if linea.startswith("nftables ")]


def de_docker(lineas: "list[str]") -> "list[str]":
    return [linea for linea in lineas if linea.startswith("docker ")]


def meter(texto: str, tabla: str, cadena: str, regla: str) -> str:
    """Una regla más en esa cadena, después de la línea «type … policy …» si la hay."""
    inicio = texto.index(f"table {tabla} {{\n")
    inicio = texto.index(f"\tchain {cadena} {{\n", inicio) + len(f"\tchain {cadena} {{\n")
    if texto.startswith("\t\ttype ", inicio):
        inicio = texto.index("\n", inicio) + 1
    return f"{texto[:inicio]}\t\t{regla}\n{texto[inicio:]}"


def reglas(texto: str):
    """(tabla, cadena, regla) de cada regla del texto."""
    tabla = cadena = ""
    for linea in texto.splitlines():
        if linea.startswith("table "):
            tabla = linea[6:-2]
        elif linea.startswith("\tchain "):
            cadena = linea[7:-2]
        elif linea.startswith("\t\t") and not linea.startswith("\t\ttype "):
            yield tabla, cadena, linea.strip()


class DockerDeVerdad(unittest.TestCase):
    def test_las_huellas_de_las_personas_no_cambian_con_docker(self):
        for version in VERSIONES:
            antes = personas(separar(dato(version, "inicio.nft"), version))
            self.assertTrue(antes)
            for cual in ("todo", "docker", "sinproxy"):
                with self.subTest(version=version, cual=cual):
                    self.assertEqual(personas(separar(dato(version, f"{cual}.nft"), version)), antes)

    def test_los_puertos_publicados_y_la_huella_de_docker(self):
        for version in VERSIONES:
            vistas = {}
            for cual, puertos in (("inicio", []), ("todo", PUERTOS), ("docker", []), ("sinproxy", PUERTOS)):
                with self.subTest(version=version, cual=cual):
                    primera, *resto = de_docker(separar(dato(version, f"{cual}.nft"), version))
                    self.assertRegex(primera, r"\Adocker reglas [0-9a-f]{64}\Z")
                    self.assertEqual(resto, puertos)
                    vistas[cual] = primera
            self.assertEqual(len(set(vistas.values())), 4)

    def test_el_orden_de_las_reglas_de_docker_solo_cambia_la_huella_de_docker(self):
        texto = dato("docker26", "todo.nft")
        uno = '\t\toifname "docker0" counter drop\n'
        otro = '\t\toifname "br-c7187c7c96e3" counter drop\n'
        self.assertIn(otro + uno, texto)
        for cambiado in (texto.replace(otro + uno, uno + otro), texto.replace(uno, uno + uno)):
            antes, ahora = separar(texto), separar(cambiado)
            self.assertEqual(personas(ahora), personas(antes))
            self.assertNotEqual(de_docker(ahora)[0], de_docker(antes)[0])  # en una cadena, el orden decide: al parte
            self.assertEqual(de_docker(ahora)[1:], de_docker(antes)[1:])

    def test_el_orden_de_las_cadenas_no_cuenta(self):
        texto = dato("docker26", "todo.nft")
        inicio = texto.index("\tchain DOCKER-USER {")
        fin = texto.index("\t}\n", inicio) + 3
        cabecera = "table ip filter {\n"
        otro = (texto[:inicio] + texto[fin:]).replace(cabecera, cabecera + texto[inicio:fin] + "\n")
        self.assertNotEqual(otro, texto)
        self.assertEqual(separar(otro), separar(texto))

    def test_ninguna_direccion_en_la_foto(self):
        for version in VERSIONES:
            self.assertNotRegex("\n".join(separar(dato(version, "todo.nft"), version)), r"\d+\.\d+\.\d+")

    def test_las_tablas_que_no_usa_docker_conservan_su_huella(self):
        sin = separar(SIN_DOCKER, redes={})[0]
        self.assertTrue(sin.startswith("nftables inet filter "))
        con = separar(SIN_DOCKER.split("table ip nat")[0] + dato("docker29", "todo.nft"), "docker29")
        self.assertIn(sin, con)


class DeUnaPersona(unittest.TestCase):
    """Lo que un atacante puede meter pareciéndose a Docker: la huella de las personas cambia siempre."""

    def comprobar(self, tabla: str, cadena: str, regla: str) -> None:
        for version in VERSIONES:
            texto = dato(version, "todo.nft")
            if f"table {tabla} {{" not in texto:  # Docker 26 no usa ip raw
                continue
            with self.subTest(version=version, regla=regla):
                antes, ahora = separar(texto, version), separar(meter(texto, tabla, cadena, regla), version)
                self.assertNotEqual(personas(ahora), personas(antes))
                self.assertEqual(de_docker(ahora), de_docker(antes))

    def test_disfraces(self):
        for tabla, cadena, regla in (
            ("ip filter", "DOCKER", "tcp dport 4444 accept"),
            ("ip filter", "DOCKER", "counter accept"),
            ("ip filter", "DOCKER-USER", 'iifname "docker0" counter accept'),
            ("ip filter", "DOCKER-USER", "counter accept"),
            ("ip filter", "DOCKER", 'iifname "br-aaaaaaaaaaaa" counter accept'),
            ("ip filter", "FORWARD", 'iifname "br-aaaaaaaaaaaa" counter accept'),
            ("ip filter", "FORWARD", 'iifname != "docker0" counter accept'),
            ("ip filter", "FORWARD", 'iifname != "docker0" oifname "docker0" counter accept'),
            ("ip filter", "FORWARD", 'iifname "docker0" oifname "eth0" counter accept'),
            ("ip filter", "DOCKER", 'iifname "docker0" counter accept'),
            ("ip filter", "DOCKER", 'ip daddr 172.17.0.9 iifname != "docker0" oifname "docker0" counter accept'),
            ("ip nat", "DOCKER", 'iifname != "docker0" tcp dport 4444 counter dnat to 203.0.113.5:443'),
            ("ip nat", "DOCKER", 'iifname != "docker0" tcp dport 4444 counter dnat to 172.17.0.1:22'),
            ("ip nat", "DOCKER", 'iifname != "docker0" tcp dport 4444 counter dnat to 172.17.5.1:22'),  # local, un /24
            ("ip nat", "DOCKER", 'iifname != "docker0" tcp dport 4444 counter dnat to 172.19.0.9:80'),
            ("ip nat", "DOCKER", 'iifname != "docker0" tcp dport 1-65535 counter dnat to 172.17.0.9:80'),
            ("ip nat", "DOCKER", 'iifname != "docker0" sctp dport 4444 counter dnat to 172.17.0.9:80'),
            ("ip nat", "DOCKER", "tcp dport 4444 counter dnat to 172.17.0.1:22"),
            ("ip nat", "DOCKER", "tcp dport 4444 counter dnat to 203.0.113.5:443"),
            ("ip nat", "DOCKER", "ip saddr 203.0.113.5 tcp dport 4444 counter dnat to 172.17.0.9:80"),
            ("ip nat", "DOCKER", 'iifname != "docker0" tcp dport 99999 counter dnat to 172.17.0.9:80'),
            ("ip nat", "DOCKER", 'iifname != "docker0" tcp dport 4444 counter dnat to 999.17.0.9:80'),
            ("ip nat", "PREROUTING", 'iifname != "docker0" tcp dport 4444 counter dnat to 172.17.0.9:80'),
            ("ip nat", "POSTROUTING", "counter masquerade"),
            ("ip nat", "POSTROUTING", 'ip saddr 0.0.0.0/0 oifname != "docker0" counter masquerade'),
            ("ip nat", "POSTROUTING", 'ip saddr 172.17.0.0/99 oifname != "docker0" counter masquerade'),
            ("ip raw", "PREROUTING", "ip daddr 203.0.113.5 counter drop"),
        ):
            self.comprobar(tabla, cadena, regla)

    def test_el_orden_de_las_condiciones_no_cuenta(self):
        for regla, suya in (
            ('iifname != "docker0" oifname "docker0" ip daddr 172.17.0.9 tcp dport 80 counter accept', True),
            ('oifname "docker0" ip daddr 172.17.0.9 iifname != "docker0" tcp dport 80 counter accept', True),
            ('iifname != "docker0" oifname "docker0" ip daddr 203.0.113.5 tcp dport 80 counter accept', False),
            ('iifname "docker0" oifname "docker0" ip daddr 172.17.0.9 tcp dport 80 counter accept', False),
            ('iifname != "docker0" oifname "docker0" ip daddr 172.17.0.9 ip daddr 172.17.0.9 tcp dport 80 counter '
             'accept', False),
        ):
            with self.subTest(regla=regla):
                encaja = cortafuegos.de_docker("ip filter", "DOCKER", regla, REDES["docker26"], PROPIAS)
                self.assertEqual(encaja is not None, suya)

    def test_quitar_el_salto_a_las_reglas_del_dueno(self):
        for version in VERSIONES:
            texto = dato(version, "todo.nft")
            sin = texto.replace("\t\tcounter jump DOCKER-USER\n", "", 1)
            self.assertNotEqual(sin, texto)
            self.assertNotEqual(personas(separar(sin, version)), personas(separar(texto, version)))

    def test_adelantar_una_regla_de_docker_a_las_del_dueno(self):
        """Lo que va antes del salto a DOCKER-USER pasa sin que lo miren las reglas del dueño."""
        for version, regla in (("docker20", 'oifname "docker0" counter jump DOCKER'),
                               ("docker26", "counter jump DOCKER-ISOLATION-STAGE-1"),
                               ("docker26", 'iifname "docker0" oifname != "docker0" counter accept'),
                               ("docker29", "counter jump DOCKER-FORWARD")):
            texto = dato(version, "todo.nft")
            inicio = texto.index("table ip filter")
            salto = "\t\tcounter jump DOCKER-USER\n"
            self.assertIn(f"\t\t{regla}\n", texto)
            otros = {"repetida": texto[:inicio] + texto[inicio:].replace(salto, f"\t\t{regla}\n{salto}", 1),
                     "salto al final": texto[:inicio] + texto[inicio:].replace(salto, "", 1).replace(
                         f"\t\t{regla}\n", f"\t\t{regla}\n{salto}", 1)}
            for como, otro in otros.items():
                with self.subTest(version=version, regla=regla, como=como):
                    self.assertNotEqual(personas(separar(otro, version)), personas(separar(texto, version)))

    def test_salir_antes_de_aislar_las_redes(self):
        for version in ("docker20", "docker26"):
            texto = dato(version, "todo.nft")
            for cadena in ("DOCKER-ISOLATION-STAGE-1", "DOCKER-ISOLATION-STAGE-2"):
                otro = meter(texto, "ip filter", cadena, "counter return")
                self.assertNotEqual(personas(separar(otro, version)), personas(separar(texto, version)))

    def test_cambiar_la_politica_o_vaciar_una_tabla(self):
        texto = dato("docker26", "todo.nft")
        antes = personas(separar(texto))
        corte = texto.index("table ip filter")
        for otro in (texto[:corte] + texto[corte:].replace("policy drop", "policy accept"), texto[:corte]):
            self.assertNotEqual(personas(separar(otro)), antes)

    def test_la_politica_de_una_cadena_sin_reglas(self):
        texto = dato("docker29", "todo.nft")
        corte = texto.index("table ip raw")
        otro = texto[:corte] + texto[corte:].replace("policy accept", "policy drop", 1)
        self.assertNotEqual(personas(separar(otro, "docker29")), personas(separar(texto, "docker29")))

    def test_cada_regla_de_docker_con_algo_cambiado_deja_de_serlo(self):
        vistas = 0
        for version in VERSIONES:
            for cual in ("todo", "sinproxy"):
                for tabla, cadena, regla in set(reglas(dato(version, f"{cual}.nft"))):
                    def es(t=tabla, c=cadena, r=regla, redes=None):
                        redes = REDES[version] if redes is None else redes
                        return cortafuegos.de_docker(t, c, r, redes, PROPIAS) is not None
                    if not es():
                        continue
                    vistas += 1
                    with self.subTest(version=version, tabla=tabla, cadena=cadena, regla=regla):
                        self.assertFalse(es(t="inet filter"))
                        self.assertFalse(es(c="INPUT"))
                        self.assertFalse(es(c="DOCKER-USER"))
                        self.assertFalse(es(r=regla + ' comment "x"'))
                        self.assertFalse(es(r="meta mark 0x1 " + regla))
                        if '"docker0"' in regla or '"br-' in regla:
                            self.assertFalse(es(r=re.sub(r'"(docker0|br-\w+)"', '"br-aaaaaaaaaaaa"', regla)))
                            self.assertFalse(es(redes={}))
                        if "172." in regla:
                            self.assertFalse(es(r=re.sub(r"172\.\d+\.\d+\.\d+", "203.0.113.5", regla)))
        self.assertGreater(vistas, 60)

    def test_demasiados_puertos_son_de_una_persona(self):
        texto = dato("docker26", "inicio.nft")
        antes = personas(separar(texto))
        for cuantos, igual in ((cortafuegos.MAXIMO_PUERTOS, True), (cortafuegos.MAXIMO_PUERTOS + 1, False)):
            muchas = texto
            for puerto in range(1000, 1000 + cuantos):
                muchas = meter(muchas, "ip nat", "DOCKER",
                               f'iifname != "docker0" tcp dport {puerto} counter dnat to 172.17.0.2:80')
            lineas = separar(muchas)
            self.assertEqual(personas(lineas) == antes, igual)
            self.assertEqual(len(de_docker(lineas)), 1 + (cuantos if igual else 0))


class SinDocker(unittest.TestCase):
    def test_da_lo_mismo_que_siempre(self):
        esperado, nombre, lineas = [], "", []
        for linea in SIN_DOCKER.splitlines():  # como lo hacía la foto antes del ADR 0025
            if linea.startswith("table "):
                nombre, lineas = linea[6:-2], []
                continue
            lineas.append(linea)
            if linea == "}":
                esperado.append(f"nftables {nombre} {hashlib.sha256(chr(10).join(lineas).encode()).hexdigest()}")
        for redes in ({}, REDES["docker26"]):
            self.assertEqual(separar(SIN_DOCKER, redes=redes), [*esperado, "docker reglas ninguna"])

    def test_sin_redes_nada_es_de_docker(self):
        lineas = separar(dato("docker26", "todo.nft"), redes={})
        self.assertEqual(de_docker(lineas), ["docker reglas ninguna"])

    def test_vacio(self):
        self.assertEqual(separar(""), ["nftables vacío", "docker reglas ninguna"])


class Proc(ConCarpeta):
    def test_redes(self):
        for version in VERSIONES:
            ruta = os.path.dirname(self.escribir(f"{version}/route", dato(version, "todo.route")))
            self.assertEqual(cortafuegos.redes(ruta), REDES[version])

    def test_redes_solo_las_de_docker_y_sin_duda(self):
        cabecera = dato("docker26", "todo.route").splitlines()[0] + "\n"
        casos = (
            ("eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n", {}),
            ("br-casa\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n", {}),
            ("docker0\t000011AC\t010011AC\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0\n", {}),  # una ruta con pasarela
            ("docker0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n", {}),  # todo internet por docker0
            ("docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
             "docker0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n", {}),  # dos redes: cuál, no se sabe
            ("docker0\tbasura\n", {}),
            ("docker0\tZZ0011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n", {}),
        )
        for indice, (linea, esperado) in enumerate(casos):
            with self.subTest(linea=linea):
                ruta = os.path.dirname(self.escribir(f"caso{indice}/route", cabecera + linea))
                self.assertEqual(cortafuegos.redes(ruta), esperado)
        self.assertEqual(cortafuegos.redes(os.path.join(self.carpeta, "no-hay")), {})

    def test_propias(self):
        ruta = os.path.dirname(self.escribir("net/fib_trie", FIB_TRIE))
        self.assertEqual(cortafuegos.propias(ruta), {IPv4Network("172.17.0.1/32"), IPv4Network("172.17.5.0/24"),
                                                      IPv4Network("198.51.100.9/32")})
        self.assertEqual(cortafuegos.propias(os.path.join(self.carpeta, "no-hay")), set())

    def test_lo_que_no_cabe_no_se_sabe(self):
        ruta = os.path.dirname(self.escribir("net/fib_trie", FIB_TRIE))
        self.escribir("net/route", dato("docker26", "todo.route"))
        for leer, fichero, nada in ((cortafuegos.propias, "fib_trie", set()), (cortafuegos.redes, "route", {})):
            justo = os.path.getsize(os.path.join(ruta, fichero))
            with self.subTest(fichero), mock.patch.object(cortafuegos, "MAXIMO_SALIDA", justo):
                self.assertTrue(leer(ruta))
            with self.subTest(fichero), mock.patch.object(cortafuegos, "MAXIMO_SALIDA", justo - 1):
                self.assertEqual(leer(ruta), nada)  # cortado, faltarían direcciones sin que nadie lo supiera


class Nft(ConCarpeta):
    def nft(self, texto: str, codigo: int = 0) -> str:
        self.escribir("nft/reglas.txt", texto)
        return self.escribir("nft/nft", f'#!/bin/sh\ncat "$(dirname "$0")/reglas.txt"\nexit {codigo}\n', 0o755)

    def red(self, **ficheros: str) -> str:
        for nombre, texto in ficheros.items():
            self.escribir(f"net/{nombre}", texto)
        return os.path.join(self.carpeta, "net")

    def test_de_punta_a_punta(self):
        red = self.red(route=dato("docker26", "todo.route"), fib_trie=FIB_TRIE)
        lineas = cortafuegos.nftables(("f2b-*",), self.nft(dato("docker26", "todo.nft")), red)
        self.assertEqual(de_docker(lineas)[1:], PUERTOS)

    def test_si_falta_route_o_fib_trie_nada_es_de_docker(self):
        nft = self.nft(dato("docker26", "todo.nft"))
        for indice, ficheros in enumerate(({"route": dato("docker26", "todo.route")}, {"fib_trie": FIB_TRIE})):
            red = os.path.join(self.carpeta, f"red{indice}")
            for nombre, texto in ficheros.items():
                self.escribir(f"red{indice}/{nombre}", texto)
            self.assertEqual(de_docker(cortafuegos.nftables((), nft, red)), ["docker reglas ninguna"])

    def test_sin_nft_con_error_o_vacio(self):
        red = self.red(route="", fib_trie="")
        ninguna = "docker reglas ninguna"
        no_hay = os.path.join(self.carpeta, "no-hay")
        self.assertEqual(cortafuegos.nftables((), no_hay, red), ["nftables ausente", ninguna])
        self.assertEqual(cortafuegos.nftables((), self.nft("", 1), red), ["nftables error"])
        self.assertEqual(cortafuegos.nftables((), self.nft(""), red), ["nftables vacío", ninguna])


if __name__ == "__main__":
    unittest.main()
