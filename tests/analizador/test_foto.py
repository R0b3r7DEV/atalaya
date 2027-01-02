import unittest

from atalaya.analizador import foto
from tests.ayuda import AHORA

H1, H2, H3 = "a" * 64, "b" * 64, "c" * 64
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
            foto.interpretar(b"foto 3\n")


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



class Docker(unittest.TestCase):
    """Lo que pone Docker en el cortafuegos (ADR 0025)."""

    CON = BASE + f"""nftables ip nat {H1}
docker reglas {H1}
docker puerto tcp 8099 red
docker puerto tcp 8098 local
"""
    REGLAS = ("sistema.docker", {"que": "reglas", "cambio": "cambiadas"})

    def puerto(self, puerto: int, ambito: str, cambio: str, protocolo: str = "tcp") -> tuple:
        return ("sistema.docker", {"que": "puerto", "protocolo": protocolo, "puerto": puerto, "ambito": ambito,
                                   "cambio": cambio})

    def test_lee_las_lineas(self):
        f = foto.interpretar(self.CON.encode())
        self.assertEqual((f.docker, f.docker_puertos, f.raras),
                         (H1, {("tcp", 8099): "red", ("tcp", 8098): "local"}, 0))
        f = foto.interpretar((BASE + "docker reglas ninguna\n").encode())
        self.assertEqual((f.docker, f.docker_puertos, f.raras), ("ninguna", {}, 0))
        self.assertIsNone(foto.interpretar(BASE.encode()).docker)

    def test_lineas_raras(self):
        f = foto.interpretar((BASE + "docker reglas x\ndocker puerto sctp 1 red\ndocker puerto tcp 1 fuera\n"
                              f"docker reglas {H1} 172.17.0.2\n").encode())
        self.assertEqual((f.raras, f.docker, f.docker_puertos), (4, None, {}))

    def test_un_puerto_en_los_dos_ambitos_es_de_la_red(self):
        for orden in (("red", "local"), ("local", "red")):
            lineas = "".join(f"docker puerto tcp 80 {ambito}\n" for ambito in orden)
            self.assertEqual(foto.interpretar((BASE + lineas).encode()).docker_puertos, {("tcp", 80): "red"})

    def test_publicar_y_retirar(self):
        despues = (self.CON.replace(f"docker reglas {H1}", f"docker reglas {H2}")
                   .replace("docker puerto tcp 8099 red", "docker puerto udp 53 red\ndocker puerto tcp 9000 local"))
        self.assertEqual(cambios(self.CON, despues), [
            self.REGLAS, self.puerto(9000, "local", "publicado"), self.puerto(53, "red", "publicado", "udp"),
            self.puerto(8099, "red", "retirado")])

    def test_de_local_a_la_red_es_publicarlo(self):
        despues = self.CON.replace("8098 local", "8098 red")
        self.assertEqual(cambios(self.CON, despues), [self.puerto(8098, "red", "publicado")])

    def test_al_actualizar_es_el_punto_de_partida_y_el_siguiente_cambio_se_ve(self):
        vieja = BASE + f"nftables ip nat {H2}\n"
        self.assertEqual(cambios(vieja, self.CON), [])
        despues = self.CON.replace(f"nftables ip nat {H1}", f"nftables ip nat {H3}")
        self.assertEqual(cambios(self.CON, despues), [("sistema.nftables", {"tabla": "ip nat", "cambio": "cambiada"})])

    def test_al_actualizar_sin_docker_se_compara_como_siempre(self):
        ahora = BASE.replace(f"nftables inet filter {H1}", f"nftables inet filter {H2}") + "docker reglas ninguna\n"
        self.assertEqual(cambios(BASE, ahora), [("sistema.nftables", {"tabla": "inet filter", "cambio": "cambiada"})])

    def test_al_actualizar_lo_demas_se_compara(self):
        ahora = self.CON.replace("puerto tcp 25 local\n", "puerto tcp 25 local\npuerto tcp 4444 red\n", 1)
        self.assertEqual([tipo for tipo, _ in cambios(BASE, ahora)], ["sistema.puerto"])

    def test_si_nft_falla_los_puertos_ni_se_van_ni_vuelven(self):
        falla = BASE.replace(f"nftables inet filter {H1}", "nftables error")
        for antes, ahora in ((self.CON, falla), (falla, self.CON)):
            tipos = {tipo for tipo, _ in cambios(antes, ahora)}
            self.assertEqual(tipos, {"sistema.nftables"})  # y al volver, se compara: no es un punto de partida

    def test_una_tabla_sin_reglas_que_aparece_o_se_va_no_es_nada(self):
        vacia = self.CON + f"nftables ip raw {foto.SIN_REGLAS}\n"
        self.assertEqual(cambios(self.CON, vacia), [])
        self.assertEqual(cambios(vacia, self.CON), [])
        con_algo = self.CON + f"nftables ip raw {H2}\n"
        self.assertEqual(cambios(vacia, con_algo), [("sistema.nftables", {"tabla": "ip raw", "cambio": "cambiada"})])
        self.assertEqual(cambios(self.CON, con_algo), [("sistema.nftables", {"tabla": "ip raw", "cambio": "nueva"})])

    def test_docker_se_instala_o_se_quita(self):
        sin = BASE + "docker reglas ninguna\n"
        self.assertEqual(cambios(sin, self.CON)[1:], [
            self.REGLAS, self.puerto(8098, "local", "publicado"), self.puerto(8099, "red", "publicado")])
        self.assertEqual(cambios(self.CON, sin)[1:], [
            self.REGLAS, self.puerto(8098, "local", "retirado"), self.puerto(8099, "red", "retirado")])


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


def foto_2(base: str = BASE, cron: str = "", systemd: str = "", entrar: str = "", puertas: str = "") -> str:
    """Una foto 2 con lo de la foto 1 en «base» y lo que se le pase en cada sitio."""
    return (base.replace("foto 1\n", "foto 2\nmira base\n") + "mira cron\n" + cron + "mira systemd\n" + systemd
            + "mira entrar\n" + entrar + "mira puertas\n" + puertas)


class Foto2(unittest.TestCase):
    """ADR 0020: la foto va por sitios; lo de un sitio nuevo es la línea base, no un aviso."""

    def test_lee_los_sitios(self):
        f = foto.interpretar(foto_2(cron=f"huella /etc/cron.d/x {H1} 0 0644 apt\n").encode())
        self.assertEqual(f.sitios, {"base", "cron", "systemd", "entrar", "puertas"})
        self.assertEqual((f.sitio_de["/etc/cron.d/x"], f.sitio_de["/etc/passwd"]), ("cron", "base"))
        self.assertEqual((f.ficheros["/etc/cron.d/x"], f.apt), (f"{H1} 0 0644", {"/etc/cron.d/x"}))
        self.assertEqual(f.raras, 0)

    def test_foto_1_es_todo_base(self):
        f = foto.interpretar(BASE.encode())
        self.assertEqual(f.sitios, {"base"})
        self.assertEqual(f.sitio_de["/etc/shadow"], "base")

    def test_lineas_raras_de_la_foto_2(self):
        raro = (f"foto 2\nhuella /etc/a {H1} 0 0644\nmira base\nmira inventado\nhuella /etc/b {H1} 0 0644\n"
                f"mira cron\nusuario lab 1000 1000 shell\nhuella /etc/c error apt\nmira cron\n")
        f = foto.interpretar(raro.encode())
        # antes de «mira», un sitio que no existe y lo que va en él, un usuario fuera de base, la marca apt en un
        # estado y un sitio repetido
        self.assertEqual(f.raras, 6)
        self.assertEqual((f.ficheros, f.usuarios), ({}, {}))
        self.assertEqual(f.sitios, {"base", "cron"})

    def test_de_foto_1_a_foto_2_no_da_eventos_de_lo_nuevo(self):
        muchos = "".join(f"huella /etc/cron.d/f{i} {H1} 0 0644\n" for i in range(200))
        despues = foto_2(BASE + "usuario intruso 1001 1001 shell\n", cron=muchos,
                         systemd="enlace /etc/systemd/system/x.service /dev/null\n",
                         entrar=f"huella ~lab/.bashrc {H1} 1000 0644\n")
        self.assertEqual(cambios(BASE, despues), [
            ("sistema.usuario", {"usuario": "intruso", "cambio": "nuevo", "detalle": "uid 1001, shell"}),
        ])
        self.assertEqual(foto.nuevos_sitios(foto.interpretar(BASE.encode()), foto.interpretar(despues.encode())),
                         ["cron", "systemd", "entrar", "puertas"])

    def test_un_sitio_que_deja_de_estar_no_da_desaparecidos(self):
        antes = foto_2(cron=f"huella /etc/cron.d/x {H1} 0 0644\n")
        despues = antes.replace("mira cron\n", "").replace(f"huella /etc/cron.d/x {H1} 0 0644\n", "")
        self.assertEqual(cambios(antes, despues), [])
        self.assertEqual(foto.sitios_perdidos(foto.interpretar(antes.encode()), foto.interpretar(despues.encode())),
                         ["cron"])

    def test_marca_apt_en_el_evento(self):
        antes = foto_2(puertas=f"huella /etc/pam.d/sshd {H3} 0 0644 apt\nhuella /etc/pam.d/otro {H3} 0 0644\n")
        despues = antes.replace(H3, H2)
        self.assertEqual(cambios(antes, despues), [
            ("sistema.fichero", {"ruta": "/etc/pam.d/otro", "cambio": "cambiado"}),
            ("sistema.fichero", {"ruta": "/etc/pam.d/sshd", "cambio": "cambiado", "apt": 1}),
        ])

    def test_solo_cambia_la_marca_no_avisa(self):
        antes = foto_2(puertas=f"huella /etc/pam.d/sshd {H1} 0 0644\n")
        self.assertEqual(cambios(antes, antes.replace(" 0644\n", " 0644 apt\n")), [])
        self.assertEqual(cambios(antes.replace(" 0644\n", " 0644 apt\n"), antes), [])

    def test_enlace_que_cambia_de_destino(self):
        antes = foto_2(systemd="enlace /etc/systemd/system/sshd.service /usr/lib/systemd/system/ssh.service\n")
        despues = antes.replace("/usr/lib/systemd/system/ssh.service", "/var/tmp/x.service")
        enlace_a_fichero = antes.replace("enlace /etc/systemd/system/sshd.service /usr/lib/systemd/system/ssh.service",
                                         f"huella /etc/systemd/system/sshd.service {H1} 0 0644")
        self.assertEqual(cambios(antes, despues), [
            ("sistema.fichero", {"ruta": "/etc/systemd/system/sshd.service", "cambio": "cambiado",
                                 "detalle": "enlace: /usr/lib/systemd/system/ssh.service → /var/tmp/x.service"}),
        ])
        self.assertEqual(cambios(antes, enlace_a_fichero), [
            ("sistema.fichero", {"ruta": "/etc/systemd/system/sshd.service", "cambio": "cambiado",
                                 "detalle": "enlace: /usr/lib/systemd/system/ssh.service → un fichero"}),
        ])
        self.assertEqual(cambios(antes, antes.replace("enlace /etc/systemd/system/sshd.service "
                                                      "/usr/lib/systemd/system/ssh.service\n", "")), [
            ("sistema.fichero", {"ruta": "/etc/systemd/system/sshd.service", "cambio": "desaparecido"}),
        ])

    def test_fichero_de_usuario_con_tilde(self):
        antes = foto_2(entrar=f"huella ~lab/.bashrc {H3} 1000 0644\n")
        f = foto.interpretar(antes.encode())
        self.assertEqual((f.ficheros["~lab/.bashrc"], f.sitio_de["~lab/.bashrc"]), (f"{H3} 1000 0644", "entrar"))
        self.assertEqual(cambios(antes, antes.replace(H3, H2)), [
            ("sistema.fichero", {"ruta": "~lab/.bashrc", "cambio": "cambiado"}),
        ])
        self.assertEqual(foto.interpretar(b"foto 2\nmira entrar\nhuella ~LAB/x " + H1.encode() + b" 0 0644\n"
                                          b"huella ~/x " + H1.encode() + b" 0 0644\n").raras, 2)

    def test_un_nombre_con_forma_de_ip_no_ciega_la_foto(self):
        # Un nombre de fichero no puede tumbar la comparación entera: el evento sale, con la IP tapada (R16).
        antes = foto_2(cron=f"huella /etc/cron.d/ok {H1} 0 0644\n")
        despues = antes.replace("/etc/cron.d/ok", "/etc/cron.d/10.0.0.1")
        self.assertEqual(cambios(antes, despues), [
            ("sistema.fichero", {"ruta": "/etc/cron.d/##.#.#.#", "cambio": "aparecido"}),
            ("sistema.fichero", {"ruta": "/etc/cron.d/ok", "cambio": "desaparecido"}),
        ])


class ParteVigilaDesdeHoy(unittest.TestCase):
    def test_el_parte_dice_lo_que_vigila_desde_hoy(self):
        from atalaya.analizador import estado, parte

        dia = estado.dia({"dias": {}}, "2026-12-30")
        dia["vigila_desde_hoy"] = ["cron", "systemd", "entrar", "puertas"]
        cuerpo = parte._cuerpo(dia, None, 10, str, 720)
        self.assertIn("Atalaya vigila desde hoy: cron de cada usuario, systemd, lo que se ejecuta al entrar, "
                      "puertas traseras.", cuerpo)
        self.assertNotIn("vigila desde hoy", parte._cuerpo(estado.dia({"dias": {}}, "x"), None, 10, str, 720))
        semana = parte.juntar([dia, dia])
        self.assertEqual(semana["vigila_desde_hoy"], ["cron", "systemd", "entrar", "puertas"])


class LoQueNoSePuedeComparar(unittest.TestCase):
    def test_una_casa_que_no_se_puede_leer_avisa_y_no_da_desaparecidos(self):
        antes = foto_2(entrar=f"huella ~ana/.bashrc {H1} 1000 0644\nhuella ~luis/.bashrc {H1} 1001 0644\n")
        ciega = foto_2(entrar="huella ~ana/* error\n")
        self.assertEqual(cambios(antes, ciega), [
            ("sistema.fichero", {"ruta": "~ana/*", "cambio": "error"}),
            ("sistema.fichero", {"ruta": "~luis/.bashrc", "cambio": "desaparecido"}),
        ])
        # Al volver, sale todo lo suyo (no se sabe qué ha pasado mientras), sin un «desaparecido» de la marca.
        self.assertEqual(cambios(ciega, antes.replace(f"huella ~luis/.bashrc {H1} 1001 0644\n", "")), [
            ("sistema.fichero", {"ruta": "~ana/.bashrc", "cambio": "aparecido"}),
        ])

    def test_sin_indice_de_dpkg_no_se_comparan_las_unidades_de_paquete(self):
        lib = "/usr/lib/systemd/system"
        antes = foto_2(systemd=f"carpeta {lib} 0 0755\nenlace {lib}/sshd.service ssh.service\n")
        sin = foto_2(systemd=f"carpeta {lib} sin-indice\n")
        self.assertEqual(foto.interpretar(sin.encode()).raras, 0)
        self.assertEqual((cambios(antes, sin), cambios(sin, antes)), ([], []))

    def test_sin_indice_se_queda_lo_ultimo_que_se_vio(self):
        lib = "/usr/lib/systemd/system"
        suyo = f"carpeta {lib} 0 0755\nenlace {lib}/sshd.service ssh.service\n"
        antes = foto_2(systemd=suyo, entrar=f"huella ~ana/.bashrc {H1} 1000 0644\n")
        sin = foto_2(systemd=f"carpeta {lib} sin-indice\n", entrar=f"huella ~ana/.bashrc {H2} 1000 0644\n")
        completa, ciegas = foto.completar(antes, sin)
        self.assertEqual((completa, ciegas), (sin.replace(f"carpeta {lib} sin-indice\n", suyo), [lib]))
        # Lo que se añade en el hueco sale cuando vuelve el índice: no entra callado como línea base.
        vuelve = foto_2(systemd=suyo + f"huella {lib}/mala.service {H1} 0 0644\n",
                        entrar=f"huella ~ana/.bashrc {H2} 1000 0644\n")
        self.assertEqual(cambios(completa, vuelve),
                         [("sistema.fichero", {"ruta": f"{lib}/mala.service", "cambio": "aparecido"})])
        # Sin nada anterior no hay qué guardar.
        self.assertEqual(foto.completar(sin, sin), (sin, [lib]))

    def test_una_carpeta_que_se_empieza_a_mirar_es_linea_base(self):
        antes = foto_2()
        nueva = foto_2(puertas=f"carpeta /etc/modprobe.d 0 0755\nhuella /etc/modprobe.d/a.conf {H1} 0 0644\n")
        self.assertEqual(cambios(antes, nueva), [])
        # Pero si antes se miraba y no existía, sí es un cambio.
        ausente = foto_2(puertas="carpeta /etc/modprobe.d ausente\n")
        self.assertEqual([d["ruta"] for _, d in cambios(ausente, nueva)], ["/etc/modprobe.d", "/etc/modprobe.d/a.conf"])
        # Y una carpeta insegura avisa siempre.
        insegura = foto_2(cron="carpeta /var/spool/cron/crontabs inseguro\n")
        self.assertEqual(cambios(antes, insegura),
                         [("sistema.fichero", {"ruta": "/var/spool/cron/crontabs", "cambio": "inseguro"})])

    def test_un_enlace_nuevo_dice_a_donde_apunta(self):
        self.assertEqual(cambios(foto_2(), foto_2(systemd="enlace /etc/systemd/system/x.service /tmp/x.service\n")), [
            ("sistema.fichero", {"ruta": "/etc/systemd/system/x.service", "cambio": "aparecido",
                                 "detalle": "enlace: /tmp/x.service"})])


if __name__ == "__main__":
    unittest.main()
