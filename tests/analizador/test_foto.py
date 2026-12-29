import unittest

from atalaya.analizador import foto
from tests.ayuda import AHORA

H1, H2 = "a" * 64, "b" * 64
BASE = f"""foto 1
huella /etc/passwd {H1} 0 0644
huella /etc/shadow {H1} 0 0640
huella /etc/ld.so.preload ausente
carpeta /etc/sudoers.d 0 0750
huella /etc/sudoers.d/README {H1} 0 0440
usuario root 0 0 shell
usuario lab 1000 1000 shell
usuario www-data 33 33 sin-shell
grupo sudo 27
grupo sudo 27 lab
clave lab authorized_keys {H1} 1000 0600
puerto tcp 22 red
puerto tcp 25 local
nftables inet filter {H1}
"""


def cambios(antes: str, despues: str) -> list[tuple[str, dict]]:
    eventos = foto.diferencias(foto.interpretar(antes.encode()), foto.interpretar(despues.encode()), AHORA)
    return [(e.tipo, dict(e.datos)) for e in eventos]


class Interpretar(unittest.TestCase):
    def test_lee_cada_linea(self):
        f = foto.interpretar(BASE.encode())
        self.assertEqual(f.ficheros["/etc/ld.so.preload"], "ausente")
        self.assertEqual(f.usuarios["www-data"], (33, "sin-shell"))
        self.assertEqual(f.grupos, {"sudo": {"lab"}})
        self.assertEqual(f.claves[("lab", "authorized_keys")], f"{H1} 1000 0600")
        self.assertEqual(f.puertos, {("tcp", 22, "red"), ("tcp", 25, "local")})
        self.assertEqual(f.raras, 0)

    def test_lineas_raras_se_cuentan_y_no_entran(self):
        f = foto.interpretar(b"foto 1\nusuario ROOT 0 0 shell\nhuella relativa " + H1.encode() + b" 0 0644\n"
                             b"puerto tcp 22 red extra\nclave lab ../../etc/shadow " + H1.encode() + b" 0 0600\n")
        self.assertEqual(f.raras, 4)
        self.assertEqual((f.usuarios, f.ficheros, f.puertos, f.claves), ({}, {}, set(), {}))

    def test_otra_version_no_vale(self):
        with self.assertRaises(ValueError):
            foto.interpretar(b"foto 2\n")


class Diferencias(unittest.TestCase):
    def test_sin_cambios_ningun_evento(self):
        self.assertEqual(cambios(BASE, BASE), [])

    def test_lo_que_hace_un_atacante_para_quedarse(self):
        despues = (BASE.replace("grupo sudo 27 lab", "grupo sudo 27 lab\ngrupo sudo 27 intruso")
                   .replace("usuario www-data 33 33 sin-shell", "usuario www-data 0 33 shell\nusuario intruso 1001 1001 shell")
                   .replace("huella /etc/ld.so.preload ausente", f"huella /etc/ld.so.preload {H2} 0 0644")
                   .replace(f"clave lab authorized_keys {H1}", f"clave lab authorized_keys {H2}")
                   .replace("puerto tcp 25 local", "puerto tcp 25 local\npuerto tcp 4444 red")
                   + "clave intruso authorized_keys inseguro\n")
        self.assertEqual(cambios(BASE, despues), [
            ("sistema.fichero", {"ruta": "/etc/ld.so.preload", "cambio": "aparecido"}),
            ("sistema.usuario", {"usuario": "intruso", "cambio": "nuevo", "detalle": "uid 1001, shell"}),
            ("sistema.usuario", {"usuario": "www-data", "cambio": "uid", "detalle": "uid 33 → 0"}),
            ("sistema.grupo", {"grupo": "sudo", "usuario": "intruso", "cambio": "entra"}),
            ("sistema.clave", {"usuario": "intruso", "fichero": "authorized_keys", "cambio": "inseguro"}),
            ("sistema.clave", {"usuario": "lab", "fichero": "authorized_keys", "cambio": "cambiada"}),
            ("sistema.puerto", {"protocolo": "tcp", "puerto": 4444, "ambito": "red", "cambio": "abierto"}),
        ])

    def test_permisos_ficheros_y_nftables(self):
        despues = (BASE.replace(f"huella /etc/shadow {H1} 0 0640", f"huella /etc/shadow {H1} 0 0644")
                   .replace(f"huella /etc/sudoers.d/README {H1} 0 0440", "")
                   .replace(f"nftables inet filter {H1}", f"nftables inet filter {H2}\nnftables inet puerta {H1}")
                   .replace("puerto tcp 22 red\n", ""))
        self.assertEqual(cambios(BASE, despues), [
            ("sistema.fichero", {"ruta": "/etc/shadow", "cambio": "permisos", "detalle": "dueño y permisos: 0 0640 → 0 0644"}),
            ("sistema.fichero", {"ruta": "/etc/sudoers.d/README", "cambio": "desaparecido"}),
            ("sistema.puerto", {"protocolo": "tcp", "puerto": 22, "ambito": "red", "cambio": "cerrado"}),
            ("sistema.nftables", {"tabla": "inet filter", "cambio": "cambiada"}),
            ("sistema.nftables", {"tabla": "inet puerta", "cambio": "nueva"}),
        ])

    def test_nft_deja_de_funcionar(self):
        despues = BASE.replace(f"nftables inet filter {H1}", "nftables error")
        self.assertEqual(cambios(BASE, despues), [
            ("sistema.nftables", {"tabla": "*", "cambio": "error"}),
            ("sistema.nftables", {"tabla": "inet filter", "cambio": "borrada"}),
        ])


if __name__ == "__main__":
    unittest.main()


class Parte(unittest.TestCase):
    def test_juntar_y_la_atribucion_siempre_al_final(self):
        from atalaya.analizador import estado, parte

        a, b = estado.dia({"dias": {}}, "a"), estado.dia({"dias": {}}, "b")
        a["ssh_fallos"], b["ssh_fallos"] = 2, 3
        a["usuarios"], b["usuarios"] = {"root": 1}, {"root": 2, "lab": 1}
        total = parte.juntar([a, b])
        self.assertEqual((total["ssh_fallos"], total["usuarios"]), (5, {"root": 3, "lab": 1}))
        dias = {f"2027-01-{d:02d}": a for d in range(4, 11)}
        aviso = parte.crear_semanal(dias, list(dias), "servidor", None, 10)
        self.assertLessEqual(len(aviso.cuerpo.splitlines()), 40)
        largo = parte._cuerpo(total, None, 10, str, 720, [f"  línea {i}" for i in range(60)])
        lineas = largo.splitlines()
        self.assertEqual(len(lineas), 40)
        self.assertEqual(lineas[-2:], ["(Cortado: hay más en el servidor.)",
                                       "Datos de país: DB-IP (db-ip.com), CC BY 4.0."])


class ParteFail2ban(unittest.TestCase):
    def test_baneos_en_el_parte(self):
        from atalaya.analizador import estado, parte

        dia = estado.dia({"dias": {}}, "2026-12-28")
        dia["baneos"], dia["paises_baneos"] = {"sshd": 5, "nginx": 1}, {"CN": 4, "ES": 2}
        dia["eventos"] = {"fail2ban.baneo": 7, "fail2ban.estado": 2}
        cuerpo = parte._cuerpo(dia, None, 10, {"CN": "China", "ES": "España"}.get, 720)
        self.assertIn("fail2ban: 6 baneos nuevos (sshd (5), nginx (1)).", cuerpo)
        self.assertIn("Países más baneados: China (4), España (2).", cuerpo)
        self.assertIn("Otros eventos: arranques y paradas de fail2ban (2).", cuerpo)


class ParteNftables(unittest.TestCase):
    def test_paquetes_en_el_parte(self):
        from atalaya.analizador import estado, parte

        dia = estado.dia({"dias": {}}, "2026-12-28")
        dia["paquetes"], dia["paises_paquetes"] = {"tcp/23": 3, "icmp": 1}, {"CN": 4}
        dia["eventos"] = {"nftables.paquete": 4}
        cuerpo = parte._cuerpo(dia, None, 10, {"CN": "China"}.get, 720)
        self.assertIn("nftables: 4 paquetes apuntados. Puertos más probados: tcp/23 (3), icmp (1).", cuerpo)
        self.assertIn("  Desde: China (4).", cuerpo)
        self.assertNotIn("Otros eventos", cuerpo)


class ParteRecursos(unittest.TestCase):
    def test_recursos_en_el_parte_y_el_maximo_de_la_semana(self):
        from atalaya.analizador import estado, parte

        lunes, martes = estado.dia({"dias": {}}, "a"), estado.dia({"dias": {}}, "b")
        lunes["carga_max"], lunes["discos"], lunes["eventos"] = 40, {"/": 50, "/var": 10}, {"recursos.carga": 3}
        martes["carga_max"], martes["discos"] = 20, {"/": 70}
        total = parte.juntar([lunes, martes])
        self.assertEqual((total["carga_max"], total["discos"]), (40, {"/": 70, "/var": 10}))
        cuerpo = parte._cuerpo(lunes, None, 10, str, 720)
        self.assertIn("Recursos: carga más alta, 40 % de los núcleos (media de 15 minutos). Discos, lo más lleno: "
                      "/ 50 %, /var 10 %.", cuerpo)
        self.assertNotIn("Otros eventos", cuerpo)
