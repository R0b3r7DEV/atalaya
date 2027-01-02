import hashlib
import json
import os
import re
import time
import unittest
from unittest import mock

from atalaya.nucleo.config import ErrorConfiguracion
from atalaya.recolector import ajustes, cortafuegos, foto, pasada
from tests.ayuda import AHORA, ConCarpeta

COMO_ROOT = unittest.skipUnless(os.geteuid() == 0, "hace falta root (en la CI, dentro del contenedor)")
OTRO = 54321  # un uid que no es de nadie en el contenedor

PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
ana:x:1000:1000:Ana,,,:/home/ana:/bin/bash
sh:x:1001:1001::/home/sh:
git:x:998:27:git:/srv/git:/usr/bin/false
Robert Tables:x:1002:1002::/home/x:/bin/sh
raro:x:uno:1003::/home/raro:/bin/sh
# comentario
"""
GROUP = """root:x:0:
sudo:x:27:ana,Mal Nombre
wheel:x:10:
users:x:100:ana
"""


def sha(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


class Orden(unittest.TestCase):
    def test_los_puertos_se_leen_lo_primero_y_el_cortafuegos_lo_ultimo(self):
        """Docker escucha en el puerto y después pone su regla: así las dos cosas salen en la misma foto (ADR 0025)."""
        vistos = []

        def espia(nombre: str, da):
            return mock.patch.object(*nombre, side_effect=lambda *a, **k: vistos.append(nombre[1]) or da)
        with espia((foto, "puertos"), ["puerto tcp 1 red"]), espia((foto, "_contenido"), (b"", "ausente")), \
                espia((foto, "_casas"), ([], [])), espia((foto, "_atjobs"), []), \
                espia((cortafuegos, "nftables"), ["nftables vacío"]):
            texto = foto.hacer(ficheros=(), carpetas=(), sitios=foto.NINGUNO).decode()
        self.assertEqual((vistos[0], vistos[-1]), ("puertos", "nftables"))
        lineas = texto.splitlines()
        self.assertEqual(lineas[lineas.index("puerto tcp 1 red") + 1], "nftables vacío")
        self.assertLess(lineas.index("nftables vacío"), lineas.index("mira cron"))


class Ficheros(ConCarpeta):
    def foto(self, **cambios) -> str:
        opciones = dict(
            ficheros=(), carpetas=(), passwd=self.escribir("etc/passwd", PASSWD),
            group=self.escribir("etc/group", GROUP), red=os.path.join(self.carpeta, "sin-red"),
            nft=os.path.join(self.carpeta, "sin-nft"), sitios=foto.NINGUNO,
        )
        opciones.update(cambios)
        return foto.hacer(**opciones).decode("utf-8")

    def test_huella_dueno_y_permisos_nunca_el_contenido(self):
        sombra = self.escribir("etc/shadow", "root:$y$SECRETO:20000::::::\n", 0o640)
        texto = self.foto(ficheros=(sombra, os.path.join(self.carpeta, "etc/no-existe")))
        self.assertIn(f"huella {sombra} {sha(b'root:$y$SECRETO:20000::::::' + bytes([10]))} {self.yo} 0640", texto)
        self.assertIn(f"huella {self.carpeta}/etc/no-existe ausente", texto)
        self.assertNotIn("SECRETO", texto)

    def test_enlaces_simbolicos_y_duros_no_se_siguen(self):
        secreto = self.escribir("secreto", "SECRETO\n", 0o600)
        simbolico = os.path.join(self.carpeta, "etc/simbolico")
        duro = os.path.join(self.carpeta, "etc/duro")
        os.makedirs(os.path.dirname(simbolico), exist_ok=True)
        os.symlink(secreto, simbolico)
        os.link(secreto, duro)
        os.symlink(os.path.join(self.carpeta, "etc"), os.path.join(self.carpeta, "atajo"))
        por_atajo = os.path.join(self.carpeta, "atajo/passwd")
        texto = self.foto(ficheros=(simbolico, duro, por_atajo))
        for ruta in (simbolico, duro, por_atajo):
            self.assertIn(f"huella {ruta} inseguro", texto)
        self.assertNotIn(sha(b"SECRETO\n"), texto)

    def test_carpeta_con_nombres_raros_tuberia_y_enlace(self):
        carpeta = os.path.join(self.carpeta, "sudoers.d")
        self.escribir("sudoers.d/90-ana", "ana ALL=(ALL) ALL\n", 0o440)
        self.escribir("sudoers.d/con espacio\ny salto", "x\n", 0o440)
        os.mkfifo(os.path.join(carpeta, "tuberia"))
        os.symlink("/etc/hostname", os.path.join(carpeta, "enlace"))
        inicio = time.monotonic()
        texto = self.foto(carpetas=(carpeta, os.path.join(self.carpeta, "no-hay")))
        self.assertLess(time.monotonic() - inicio, 5)  # la tubería no la cuelga
        self.assertIn(f"huella {carpeta}/90-ana {sha(b'ana ALL=(ALL) ALL' + bytes([10]))} {self.yo} 0440", texto)
        self.assertIn(f"huella {carpeta}/con_espacio_y_salto ", texto)
        self.assertIn(f"huella {carpeta}/tuberia inseguro", texto)
        self.assertIn(f"huella {carpeta}/enlace inseguro", texto)
        self.assertIn(f"carpeta {self.carpeta}/no-hay ausente", texto)
        for linea in texto.splitlines():  # ningún nombre rompe el formato
            self.assertRegex(linea, r"^[a-z]+( \S+)+$")

    def test_usuarios_y_grupos_con_poder(self):
        texto = self.foto()
        for linea in (
            "usuario root 0 0 shell", "usuario daemon 1 1 sin-shell", "usuario ana 1000 1000 shell",
            "usuario sh 1001 1001 shell", "usuario git 998 27 sin-shell", "usuarios raros 2",
            "grupo sudo 27", "grupo sudo 27 ana", "grupo sudo 27 git", "grupo wheel 10",
        ):
            self.assertIn(linea + "\n", texto)
        self.assertNotIn("Mal", texto)
        self.assertNotIn("users", texto)
        self.assertNotIn("Ana,,,", texto)  # el campo GECOS no sale

    def test_siempre_igual_byte_a_byte(self):
        self.assertEqual(self.foto(), self.foto())


class Puertos(ConCarpeta):
    CABECERA = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

    def test_puertos_a_la_escucha_sin_direcciones(self):
        self.escribir("red/tcp", self.CABECERA
                      + "   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  0 0 1 1\n"
                      + "   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000  0 0 2 1\n"
                      + "   2: 0200A8C0:0016 0700A8C0:D431 01 00000000:00000000 00:00000000 00000000  0 0 3 1\n")
        self.escribir("red/tcp6", self.CABECERA
                      + "   0: 00000000000000000000000001000000:0019 00000000000000000000000000000000:0000 0A x\n"
                      + "   1: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A x\n"
                      + "   2: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A x\n")
        self.escribir("red/udp", self.CABECERA
                      + "   0: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000  0 0 4 2\n"
                      + "   1: 0200A8C0:A1B2 08080808:0035 01 00000000:00000000 00:00000000 00000000  0 0 5 2\n")
        lineas = foto.puertos(os.path.join(self.carpeta, "red"))
        self.assertEqual(lineas, [
            "puerto tcp 22 red", "puerto tcp 25 local", "puerto tcp 443 red", "puerto tcp 3306 local",
            "puerto tcp 8080 local", "puerto udp 53 local",
        ])

    def test_lineas_raras_se_ignoran(self):
        self.escribir("red/tcp", self.CABECERA + "basura\n   0: ZZZZ:0016 00000000:0000 0A\n   1: 00000000 0A\n")
        self.assertEqual(foto.puertos(os.path.join(self.carpeta, "red")), [])

    def test_el_proc_de_verdad(self):
        for linea in foto.puertos():
            self.assertRegex(linea, r"^puerto (tcp|udp) \d{1,5} (local|red)$")


class Nftables(ConCarpeta):
    REGLAS = """table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 22 accept
	}
}
table inet f2b-table {
	set addr-set-sshd {
		type ipv4_addr
		elements = { 203.0.113.7 }
	}
}
table ip nat {
}
"""

    def nft(self, reglas: str, codigo: int = 0) -> str:
        self.escribir("nft/reglas.txt", reglas)
        return self.escribir("nft/nft", f'#!/bin/sh\ncat "$(dirname "$0")/reglas.txt"\nexit {codigo}\n', 0o755)

    def test_huella_por_tabla_sin_fail2ban_ni_direcciones(self):
        lineas = cortafuegos.nftables(("f2b-*",), self.nft(self.REGLAS))
        self.assertEqual([linea.rsplit(" ", 1)[0] for linea in lineas],
                         ["nftables inet filter", "nftables ip nat", "docker reglas"])
        self.assertNotIn("203.0.113.7", "".join(lineas))
        otro = self.REGLAS.replace("203.0.113.7", "198.51.100.9")
        self.assertEqual(cortafuegos.nftables(("f2b-*",), self.nft(otro)), lineas)  # un baneo no cambia la foto
        cambiada = self.REGLAS.replace("dport 22", "dport 2222")
        self.assertNotEqual(cortafuegos.nftables(("f2b-*",), self.nft(cambiada))[0], lineas[0])


@COMO_ROOT
class Claves(ConCarpeta):
    """Las claves se leen con los permisos del usuario: lo que él no puede leer, la foto tampoco."""

    def setUp(self) -> None:
        super().setUp()
        self.casa = os.path.join(self.carpeta, "home", "ana")
        os.makedirs(os.path.join(self.casa, ".ssh"))
        for ruta in (self.casa, os.path.join(self.casa, ".ssh")):
            os.chown(ruta, OTRO, OTRO)
            os.chmod(ruta, 0o700)
        self.secreto = self.escribir("secreto", "SECRETO\n", 0o600)  # de root, como /etc/shadow

    def poner(self, nombre: str, texto: str, dueno: int = OTRO, modo: int = 0o600) -> str:
        ruta = os.path.join(self.casa, ".ssh", nombre)
        with open(ruta, "w", encoding="utf-8") as fichero:
            fichero.write(texto)
        os.chown(ruta, dueno, dueno)
        os.chmod(ruta, modo)
        return ruta

    def claves(self, **opciones) -> list[str]:
        return foto._claves([("ana", OTRO, OTRO, self.casa, "/bin/bash")], **opciones)

    def test_huella_de_la_clave_con_su_dueno(self):
        self.poner("authorized_keys", "ssh-ed25519 AAAA ana@portatil\n")
        esperado = f"clave ana authorized_keys {sha(b'ssh-ed25519 AAAA ana@portatil' + bytes([10]))} {OTRO} 0600"
        self.assertEqual(self.claves(), [esperado])

    def test_sin_claves_no_sale_nada(self):
        self.assertEqual(self.claves(), [])

    def test_enlace_a_un_secreto_de_root(self):
        os.symlink(self.secreto, os.path.join(self.casa, ".ssh", "authorized_keys"))
        self.assertEqual(self.claves(), ["clave ana authorized_keys inseguro"])

    def test_carpeta_ssh_que_es_un_enlace(self):
        os.rmdir(os.path.join(self.casa, ".ssh"))
        os.symlink(os.path.dirname(self.secreto), os.path.join(self.casa, ".ssh"))
        self.assertEqual(self.claves(), ["clave ana authorized_keys inseguro", "clave ana authorized_keys2 inseguro"])

    def test_lo_que_el_usuario_no_puede_leer_la_foto_tampoco(self):
        # Un fichero de root dentro de su carpeta: como root se leería; como ana, no. Prueba que deja de ser root.
        self.poner("authorized_keys", "SECRETO\n", dueno=0, modo=0o600)
        self.assertEqual(self.claves(), ["clave ana authorized_keys sin-acceso"])

    def test_enlace_duro_y_tuberia(self):
        os.link(self.poner("authorized_keys", "x\n"), os.path.join(self.casa, "otro-nombre"))
        os.mkfifo(os.path.join(self.casa, ".ssh", "authorized_keys2"))
        os.chown(os.path.join(self.casa, ".ssh", "authorized_keys2"), OTRO, OTRO)
        self.assertEqual(
            self.claves(), ["clave ana authorized_keys inseguro", "clave ana authorized_keys2 inseguro"]
        )

    def test_un_hijo_que_no_contesta_a_tiempo_se_mata(self):
        inicio = time.monotonic()
        self.assertEqual(foto.como_usuario(OTRO, OTRO, ["/a"], leer=lambda r: time.sleep(30), tiempo=0.5), ["error"])
        self.assertLess(time.monotonic() - inicio, 5)

    def test_una_respuesta_rara_no_se_cree(self):
        for leer in (lambda r: "ausente\nclave root authorized_keys 0", lambda r: "a" * 64 + " 0 0600 mentira"):
            self.assertEqual(foto.como_usuario(OTRO, OTRO, ["/a"], leer=leer), ["error"])

    def test_el_hijo_de_verdad_deja_de_ser_root(self):
        quien = lambda r: "ausente" if (os.getuid(), os.geteuid(), os.getgid(), os.getgroups()) == (  # noqa: E731
            OTRO, OTRO, OTRO, []) else "error"
        self.assertEqual(foto.como_usuario(OTRO, OTRO, ["/a"], leer=quien), ["ausente"])


LINEA = re.compile(r"^[a-z]+( \S+)+$")


class Sitios(ConCarpeta):
    """ADR 0020: la foto 2, con sus sitios, y los sitios nuevos para quedarse."""

    def sitios(self, **cambios):
        return foto.Sitios(**{**foto.NINGUNO.__dict__, **cambios})

    def foto(self, sitios) -> str:
        return foto.hacer(ficheros=(), carpetas=(), passwd=self.escribir("etc/passwd", PASSWD),
                          group=self.escribir("etc/group", GROUP), red=os.path.join(self.carpeta, "sin-red"),
                          nft=os.path.join(self.carpeta, "sin-nft"), sitios=sitios).decode("utf-8")

    def test_la_foto_2_tiene_sus_sitios_en_orden(self):
        lineas = self.foto(foto.NINGUNO).splitlines()
        self.assertEqual(lineas[0], "foto 2")
        miras = [linea for linea in lineas if linea.startswith("mira ")]
        self.assertEqual(miras, ["mira base", "mira cron", "mira systemd", "mira entrar", "mira puertas"])
        self.assertLess(lineas.index("mira base"), lineas.index("usuario root 0 0 shell"))
        self.assertLess(lineas.index("usuario root 0 0 shell"), lineas.index("mira cron"))

    def test_cada_sitio_con_sus_ficheros(self):
        self.escribir("cron.daily/limpiar", "#!/bin/sh\n", 0o755)
        self.escribir("profile.d/x.sh", "export A=1\n")
        self.escribir("pam.d/sshd", "auth required pam_unix.so\n")
        perfil = self.escribir("profile", "umask 022\n")
        sitios = self.sitios(cron=(os.path.join(self.carpeta, "cron.daily"),),
                             entrar_ficheros=(perfil,), entrar_carpetas=(os.path.join(self.carpeta, "profile.d"),),
                             puertas_carpetas=(os.path.join(self.carpeta, "pam.d"),))
        texto = self.foto(sitios)
        bloques = {}
        actual = None
        for linea in texto.splitlines():
            if linea.startswith("mira "):
                actual = linea[5:]
                continue
            bloques.setdefault(actual, []).append(linea)
        self.assertTrue(any(l.startswith(f"huella {self.carpeta}/cron.daily/limpiar ") for l in bloques["cron"]))
        self.assertTrue(any(l.startswith(f"huella {perfil} ") for l in bloques["entrar"]))
        self.assertTrue(any(l.startswith(f"huella {self.carpeta}/profile.d/x.sh ") for l in bloques["entrar"]))
        self.assertTrue(any(l.startswith(f"huella {self.carpeta}/pam.d/sshd ") for l in bloques["puertas"]))
        for linea in texto.splitlines():
            self.assertRegex(linea, LINEA)

    def test_trabajo_de_at_no_se_abre(self):
        carpeta = os.path.join(self.carpeta, "atjobs")
        os.makedirs(carpeta)
        os.mkfifo(os.path.join(carpeta, "a0001"))
        self.escribir("atjobs/.SEQ", "1\n")
        inicio = time.monotonic()
        texto = self.foto(self.sitios(atjobs=carpeta))
        self.assertLess(time.monotonic() - inicio, 5)
        info = os.stat(os.path.join(carpeta, "a0001"), follow_symlinks=False)
        meta = sha(f"{info.st_uid} {info.st_size} {info.st_mtime_ns} {info.st_ino}".encode())
        self.assertIn(f"huella {carpeta}/a0001 {meta} {info.st_uid} {info.st_mode & 0o7777:04o}\n", texto)
        self.assertNotIn(".SEQ", texto)

    def test_enlace_de_systemd_con_su_destino(self):
        base = os.path.join(self.carpeta, "systemd")
        self.escribir("systemd/puerta.service", "[Service]\nExecStart=/tmp/x\n")
        os.makedirs(os.path.join(base, "multi-user.target.wants"))
        os.symlink("/etc/systemd/system/puerta.service", os.path.join(base, "multi-user.target.wants",
                                                                       "puerta.service"))
        os.makedirs(os.path.join(base, "otra-carpeta", "honda"))  # solo se baja a *.wants, *.requires y *.d
        self.escribir("systemd/otra-carpeta/escondido.service", "x\n")
        texto = self.foto(self.sitios(systemd=(base,)))
        self.assertIn(f"enlace {base}/multi-user.target.wants/puerta.service /etc/systemd/system/puerta.service\n",
                      texto)
        self.assertIn(f"huella {base}/puerta.service {sha(b'[Service]' + bytes([10]) + b'ExecStart=/tmp/x' + bytes([10]))}",
                      texto)
        self.assertNotIn("escondido", texto)

    def test_enlace_con_nombre_raro_se_limpia(self):
        base = os.path.join(self.carpeta, "systemd")
        os.makedirs(base)
        os.symlink("/destino con espacio\ny salto", os.path.join(base, "raro x.service"))
        os.symlink("/" + "a" * 500, os.path.join(base, "largo.service"))
        texto = self.foto(self.sitios(systemd=(base,)))
        self.assertIn(f"enlace {base}/raro_x.service /destino_con_espacio_y_salto\n", texto)
        for linea in texto.splitlines():
            self.assertRegex(linea, LINEA)
            self.assertLessEqual(len(linea), 700)

    def test_dos_fotos_iguales_byte_a_byte(self):
        base = os.path.join(self.carpeta, "systemd")
        self.escribir("systemd/b.service", "b\n")
        self.escribir("systemd/a.service", "a\n")
        sitios = self.sitios(systemd=(base,))
        self.assertEqual(self.foto(sitios), self.foto(sitios))
        lineas = [l for l in self.foto(sitios).splitlines() if l.startswith("huella")]
        self.assertEqual(lineas, sorted(lineas))


@COMO_ROOT
class DeCadaUsuario(ConCarpeta):
    """ADR 0020: el crontab y los ficheros de la carpeta de cada usuario, leídos como ese usuario."""

    GRUPO = OTRO + 7

    def setUp(self) -> None:
        super().setUp()
        self.casa = os.path.join(self.carpeta, "home", "ana")
        os.makedirs(self.casa)
        os.chown(self.casa, OTRO, OTRO)
        os.chmod(self.casa, 0o700)
        self.crontabs = os.path.join(self.carpeta, "spool", "crontabs")
        os.makedirs(self.crontabs)
        os.chown(self.crontabs, 0, self.GRUPO)
        os.chmod(self.crontabs, 0o1730)
        self.lista = [("ana", OTRO, OTRO, self.casa, "/bin/bash")]

    def poner(self, ruta: str, texto: str, dueno: int = OTRO, modo: int = 0o600) -> str:
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, "w", encoding="utf-8") as fichero:
            fichero.write(texto)
        os.chown(ruta, dueno, dueno)
        os.chmod(ruta, modo)
        return ruta

    def test_crontab_de_un_usuario_se_lee_como_el(self):
        self.poner(os.path.join(self.crontabs, "ana"), "* * * * * /tmp/x\n")
        lineas = foto._crontabs(self.lista, self.crontabs, self.GRUPO)
        self.assertEqual(lineas, [f"huella ~ana/crontab {sha(b'* * * * * /tmp/x' + bytes([10]))} {OTRO} 0600"])

    def test_crontab_que_no_es_suyo_no_vale(self):
        self.poner(os.path.join(self.crontabs, "ana"), "SECRETO\n", dueno=0)  # de root: ana no lo puede leer
        self.assertEqual(foto._crontabs(self.lista, self.crontabs, self.GRUPO), ["huella ~ana/crontab sin-acceso"])
        os.unlink(os.path.join(self.crontabs, "ana"))
        os.symlink("/etc/shadow", os.path.join(self.crontabs, "ana"))
        self.assertEqual(foto._crontabs(self.lista, self.crontabs, self.GRUPO), ["huella ~ana/crontab inseguro"])

    def test_crontab_de_alguien_que_no_existe_no_sale(self):
        self.poner(os.path.join(self.crontabs, "fantasma"), "x\n")
        self.assertEqual(foto._crontabs(self.lista, self.crontabs, self.GRUPO), [])
        self.assertEqual(foto._crontabs(self.lista, os.path.join(self.carpeta, "no-hay"), self.GRUPO), [])
        self.assertEqual(foto._crontabs(self.lista, self.crontabs, None), [])  # sin grupo crontab, sin cron

    def test_ficheros_de_la_carpeta_del_usuario(self):
        self.poner(os.path.join(self.casa, ".bashrc"), "alias ls=ls\n")
        self.poner(os.path.join(self.casa, ".profile"), "SECRETO\n", dueno=0)  # ana no lo puede leer
        unidades = os.path.join(self.casa, ".config", "systemd", "user")
        self.poner(os.path.join(unidades, "minero.service"), "[Service]\n")
        os.makedirs(os.path.join(unidades, "default.target.wants"))
        os.symlink("../minero.service", os.path.join(unidades, "default.target.wants", "minero.service"))
        for ruta in (os.path.join(self.casa, ".config"), os.path.join(self.casa, ".config", "systemd"), unidades,
                     os.path.join(unidades, "default.target.wants")):
            os.chown(ruta, OTRO, OTRO, follow_symlinks=False)
        entrar, systemd = foto._casas(self.lista)
        self.assertEqual(entrar, [f"huella ~ana/.bashrc {sha(b'alias ls=ls' + bytes([10]))} {OTRO} 0600",
                                  "huella ~ana/.profile sin-acceso"])
        self.assertEqual(systemd, [
            "enlace ~ana/.config/systemd/user/default.target.wants/minero.service ../minero.service",
            f"huella ~ana/.config/systemd/user/minero.service {sha(b'[Service]' + bytes([10]))} {OTRO} 0600",
        ])
        self.assertNotIn("SECRETO", repr(entrar))

    def test_una_respuesta_rara_de_la_casa_no_se_cree(self):
        for respuesta in (b".bashrc " + b"a" * 64 + b" 0 0600 mentira", b"../../etc/shadow ausente",
                          b".config/systemd/user/../../x ausente", b"otro-fichero ausente"):
            with self.subTest(respuesta=respuesta):
                self.assertEqual(foto._casas(self.lista, leer=lambda carpeta: respuesta),
                                 (["huella ~ana/* error"], []))

    def test_un_hijo_que_no_contesta_no_esconde_la_casa(self):
        self.assertEqual(foto._casas(self.lista, leer=lambda carpeta: b"x" * (foto.MAXIMO_CASA + 1)),
                         (["huella ~ana/* error"], []))

    def test_demasiadas_unidades_se_dice(self):
        unidades = os.path.join(self.casa, ".config", "systemd", "user")
        for i in range(foto.MAXIMO_UNIDADES_CASA + 5):
            self.poner(os.path.join(unidades, f"u{i}.service"), "x\n")
        for ruta in (os.path.join(self.casa, ".config"), os.path.join(self.casa, ".config", "systemd"), unidades):
            os.chown(ruta, OTRO, OTRO)
        _, systemd = foto._casas(self.lista)
        self.assertIn("huella ~ana/.config/systemd/user grande", systemd)
        self.assertEqual(len(systemd), foto.MAXIMO_UNIDADES_CASA + 1)


class EnLaPasada(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.datos = os.path.join(self.carpeta, "datos")
        os.makedirs(os.path.join(self.datos, "recogida"), mode=0o700)
        os.chmod(os.path.join(self.datos, "recogida"), 0o700)
        self.compartida = os.path.join(self.datos, "entrada")
        os.makedirs(self.compartida)
        os.chmod(self.compartida, 0o2770)
        self.configurar("")
        self.texto = b"foto 1\nhuella /etc/passwd x\n"
        self.pedidas = []

    def configurar(self, texto: str) -> None:
        self.escribir("conf/atalaya.conf", texto)

    def hacer(self, ignorar):
        self.pedidas.append(ignorar)
        return self.texto

    def pasar(self, momento=AHORA, hacer=None):
        return pasada.pasada(os.getgid(), os.path.join(self.carpeta, "conf"), self.datos, momento, self.yo,
                             self.carpeta, (os.path.join(self.carpeta, "log"),), hacer_foto=hacer or self.hacer,
                             hacer_medidas=None, hacer_sesiones=None,
                             indice_dpkg=None, dpkg_trabajando=None,
                             hacer_subidas=None)

    def test_la_primera_foto_va_en_un_lote(self):
        resumen = self.pasar()
        self.assertTrue(resumen.foto)
        carpeta = os.path.join(self.compartida, resumen.lote)
        with open(os.path.join(carpeta, "foto.txt"), "rb") as fichero:
            self.assertEqual(fichero.read(), self.texto)
        with open(os.path.join(carpeta, "lote.json"), encoding="utf-8") as fichero:
            self.assertEqual(json.load(fichero)["foto"], {"bytes": len(self.texto), "huella": sha(self.texto)})
        self.assertEqual(self.pedidas, [("f2b-*",)])

    def test_sin_cambios_no_se_repite_hasta_el_latido(self):
        from datetime import timedelta

        self.pasar()
        self.assertIsNone(self.pasar(AHORA + timedelta(hours=1)).lote)
        self.texto += b"usuario nuevo 0 0 shell\n"
        self.assertTrue(self.pasar(AHORA + timedelta(hours=2)).foto)  # cambia: se manda
        self.assertIsNone(self.pasar(AHORA + timedelta(hours=3)).lote)
        self.assertTrue(self.pasar(AHORA + timedelta(hours=26)).foto)  # un día sin mandarla: latido (R23)

    def test_configurable_y_desactivable(self):
        self.configurar("[foto]\ncada = 2h\nignorar_tablas = f2b-*, crowdsec*\n")
        self.pasar()
        self.assertEqual(self.pedidas, [("f2b-*", "crowdsec*")])
        self.configurar("[foto]\nactiva = no\n")
        self.assertIsNone(self.pasar().lote)
        self.assertEqual(len(self.pedidas), 1)

    def test_opciones_que_no_valen(self):
        for texto in ("[foto]\ncada = 5m\n", "[foto]\nignorar_tablas = a b\n", "[foto]\notra = 1\n"):
            self.configurar(texto)
            with self.assertRaises(ErrorConfiguracion):
                ajustes.leer_todo(os.path.join(self.carpeta, "conf"), self.yo, self.carpeta)

    def test_si_falla_la_foto_se_avisa_y_se_sigue(self):
        def rota(ignorar):
            raise OSError("sin memoria")

        resumen = self.pasar(hacer=rota)
        self.assertEqual(resumen.problemas, ["foto del sistema: sin memoria"])
        self.assertFalse(resumen.foto)

    def test_estado_con_una_foto_rota_se_empieza_de_cero(self):
        self.pasar()
        estado = os.path.join(self.datos, "recogida", "estado.json")
        with open(estado, encoding="utf-8") as fichero:
            crudo = json.load(fichero)
        self.assertEqual(set(crudo["foto"]), {"huella", "momento"})
        crudo["foto"]["huella"] = "../../etc"
        with open(estado, "w", encoding="utf-8") as fichero:
            json.dump(crudo, fichero)
        resumen = self.pasar()
        self.assertTrue(resumen.foto)
        self.assertTrue(any("roto" in p for p in resumen.problemas))


class FotoDeVerdad(unittest.TestCase):
    """En el contenedor de la CI: la foto del sistema real tiene el formato esperado y nada que parezca una IP."""

    def test_formato(self):
        texto = foto.hacer().decode("utf-8")
        self.assertTrue(texto.startswith("foto 2\nmira base\n"))
        self.assertIn("usuario root 0 0 ", texto)
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", texto))


if __name__ == "__main__":
    unittest.main()
