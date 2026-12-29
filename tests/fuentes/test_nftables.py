import json
import unittest
from datetime import datetime

from atalaya.fuentes import nftables
from tests.ayuda import MADRID, contexto

# Copiado de lab-debian (2026-12-29), con IPs y MAC de documentación.
REAL = ("atalaya: IN=enp0s1 OUT= MAC=52:54:00:12:34:56:52:54:00:65:43:21:08:00 SRC=198.51.100.9 DST=192.0.2.1 LEN=60 "
        "TOS=0x00 PREC=0x00 TTL=64 ID=20831 DF PROTO=TCP SPT=47738 DPT=23 WINDOW=64240 RES=0x00 SYN URGP=0 ")


def registro(mensaje=REAL, facilidad="0", transporte="kernel", **otros):
    datos = {"MESSAGE": mensaje, "SYSLOG_FACILITY": facilidad, "_TRANSPORT": transporte,
             "__REALTIME_TIMESTAMP": "1798534703688886", **otros}
    return json.dumps({k: v for k, v in datos.items() if v is not None})


def leer(lineas, opciones=None):
    return list(nftables.leer(lineas, opciones or {"prefijo": "atalaya:"}, contexto()))


class Nftables(unittest.TestCase):
    def test_el_registro_real(self):
        (evento,) = leer([registro()])
        self.assertEqual((evento.tipo, dict(evento.datos), evento.pais), ("nftables.paquete",
                                                                          {"protocolo": "tcp", "puerto": 23}, "CN"))
        self.assertEqual(evento.momento.tzinfo, MADRID)
        self.assertEqual(evento.momento.replace(microsecond=0), datetime(2026, 12, 29, 9, 58, 23, tzinfo=MADRID))
        self.assertNotIn("198.51.100.9", repr(evento))

    def test_ipv6_udp_e_icmp(self):
        ipv6 = ("atalaya: IN=enp0s1 OUT= MAC= SRC=2001:db8::5 DST=2001:db8::1 LEN=80 TC=0 HOPLIMIT=64 FLOWLBL=1 "
                "PROTO=UDP SPT=5353 DPT=161 LEN=40")
        icmp = "atalaya: IN=enp0s1 OUT= SRC=203.0.113.7 DST=192.0.2.1 LEN=84 PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=1"
        eventos = leer([registro(ipv6), registro(icmp)])
        self.assertEqual([(dict(e.datos), e.pais) for e in eventos], [
            ({"protocolo": "udp", "puerto": 161}, "DE"), ({"protocolo": "icmp"}, "ES"),
        ])

    def test_r3_lo_que_un_programa_escribe_en_kmsg_no_cuenta(self):
        # Probado en el laboratorio: «echo "<0>atalaya: …" > /dev/kmsg» como root llega con la facility 1.
        self.assertEqual(leer([registro(facilidad="1")]), [])
        self.assertEqual(leer([registro(facilidad=None)]), [])
        self.assertEqual(leer([registro(transporte="syslog")]), [])
        self.assertEqual(leer([registro(transporte="stdout", _COMM="logger")]), [])

    def test_solo_paquetes_que_entran_y_con_el_prefijo(self):
        sale = REAL.replace("IN=enp0s1 OUT=", "IN= OUT=enp0s1")
        for mensaje in (sale, REAL.replace("atalaya:", "otro:"), REAL.replace("atalaya: ", "atalaya:x "),
                        "atalaya: " + REAL, REAL.replace("SRC=198.51.100.9 ", "")):
            with self.subTest(mensaje=mensaje[:40]):
                self.assertEqual(leer([registro(mensaje)]), [])
        self.assertEqual(len(leer([registro(REAL.replace("atalaya:", "vigia:"))], {"prefijo": "vigia:"})), 1)

    def test_campos_raros_se_descartan(self):
        raros = [
            REAL.replace("SRC=198.51.100.9", "SRC=servidor.ejemplo"),
            REAL.replace("DPT=23", "DPT=70000"), REAL.replace("DPT=23", "DPT=-1"), REAL.replace("DPT=23", "DPT="),
            REAL.replace("DPT=23", "DPT=٢٣"),  # dígitos que no son ASCII
            REAL.replace("PROTO=TCP", "PROTO=T/CP"), REAL.replace("PROTO=TCP ", ""),
            REAL + " SRC=203.0.113.7",  # dos SRC: ¿cuál vale? (LEN sí puede repetirse: lo hace el núcleo en UDP)
            REAL + " DPT=22",
            REAL + " x=1",
            "atalaya: IN=e " + "A=1 " * 100,
        ]
        for mensaje in raros:
            with self.subTest(mensaje=mensaje[-40:]):
                self.assertEqual(leer([registro(mensaje)]), [])
        self.assertEqual(leer(["no es json", "[" * 5000, json.dumps([1]), registro(mensaje=7)]), [])
