import hashlib
import os

from atalaya.recolector import dpkg, foto
from tests.ayuda import ConCarpeta


def md5(datos: bytes) -> str:
    return hashlib.md5(datos, usedforsecurity=False).hexdigest()


UNIDAD = b"[Service]\nExecStart=/usr/sbin/sshd -D\n"
PAM = b"auth required pam_unix.so\n"


class Indice(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.info = os.path.join(self.carpeta, "info")
        os.makedirs(self.info)
        self.escribir("info/openssh-server.md5sums",
                      f"{md5(UNIDAD)}  usr/lib/systemd/system/ssh.service\n{md5(b'x')}  usr/sbin/sshd\n"
                      "linea rara\n")
        self.escribir("info/openssh-server.list", "/.\n/usr/lib/systemd/system/ssh.service\n"
                      "/usr/lib/systemd/system/sshd.service\n/usr/sbin/sshd\n")
        self.status = self.escribir("status", (
            "Package: libpam-runtime\nStatus: install ok installed\nConffiles:\n"
            f" /etc/pam.d/sshd {md5(PAM)}\n /etc/pam.d/viejo {md5(b'v')} obsolete\n"
            "Description: x\n\nPackage: otro\nConffiles:\n /etc/fuera 0123\n"
        ))
        self.propia = os.path.join(self.carpeta, "recogida")
        os.makedirs(self.propia, mode=0o700)

    def indice(self):
        return dpkg.indice(self.propia, self.info, self.status, ("/etc/", "/usr/lib/systemd/system/"))

    def test_md5_de_paquete_y_de_conffile(self):
        indice = self.indice()
        self.assertEqual(indice["/usr/lib/systemd/system/ssh.service"], md5(UNIDAD))
        self.assertEqual(indice["/etc/pam.d/sshd"], md5(PAM))
        self.assertEqual(indice["/usr/lib/systemd/system/sshd.service"], "")  # de un paquete, sin md5 (un enlace)
        self.assertNotIn("/usr/sbin/sshd", indice)       # fuera de lo vigilado
        self.assertNotIn("/etc/pam.d/viejo", indice)     # obsoleto: ya no es del paquete
        self.assertNotIn("/etc/fuera", indice)           # md5 raro
        self.assertEqual(os.stat(os.path.join(self.propia, dpkg.FICHERO)).st_mode & 0o777, 0o600)

    def test_el_indice_no_se_rehace_si_status_no_cambia(self):
        self.indice()
        os.unlink(os.path.join(self.info, "openssh-server.md5sums"))
        self.assertEqual(self.indice()["/usr/lib/systemd/system/ssh.service"], md5(UNIDAD))  # de la caché
        os.utime(self.status, ns=(1, 1))
        self.assertEqual(self.indice()["/usr/lib/systemd/system/ssh.service"], "")  # rehecho: ya sin su md5
        with open(os.path.join(self.propia, dpkg.FICHERO), "w", encoding="utf-8") as fichero:
            fichero.write("{roto")
        self.assertIn("/etc/pam.d/sshd", self.indice())  # una caché rota se rehace

    def test_sin_dpkg_no_hay_indice(self):
        self.assertEqual(dpkg.indice(self.propia, os.path.join(self.carpeta, "no"), os.path.join(self.carpeta, "n"),
                                     ("/etc/",)), {})


class Trabajando(ConCarpeta):
    def proceso(self, pid: int, nombre: str, uid: int) -> None:
        self.escribir(f"proc/{pid}/comm", nombre + "\n")
        self.escribir(f"proc/{pid}/status", f"Name:\t{nombre}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")

    def test_un_dpkg_falso_de_otro_usuario_no_para_la_foto(self):
        self.proceso(10, "bash", 0)
        self.proceso(11, "dpkg", 33)  # www-data con un proceso llamado dpkg
        self.escribir("proc/self/comm", "dpkg\n")
        self.escribir("proc/cpuinfo", "")
        self.assertFalse(dpkg.trabajando(os.path.join(self.carpeta, "proc")))
        self.proceso(12, "dpkg", 0)
        self.assertTrue(dpkg.trabajando(os.path.join(self.carpeta, "proc")))
        self.assertFalse(dpkg.trabajando(os.path.join(self.carpeta, "no-hay")))

    def test_uid_real_de_root_pero_efectivo_no(self):
        self.escribir("proc/13/comm", "dpkg\n")
        self.escribir("proc/13/status", "Name:\tdpkg\nUid:\t0\t1000\t1000\t1000\n")
        self.assertFalse(dpkg.trabajando(os.path.join(self.carpeta, "proc")))


class MarcaApt(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.lib = os.path.join(self.carpeta, "lib")
        self.escribir("lib/ssh.service", UNIDAD.decode())
        self.escribir("lib/minero.service", "[Service]\n")
        os.symlink("ssh.service", os.path.join(self.lib, "sshd.service"))
        os.symlink("minero.service", os.path.join(self.lib, "alias.service"))
        self.pam = self.escribir("pam.d/sshd", PAM.decode())

    def foto(self, apt) -> str:
        sitios = foto.Sitios(**{**foto.NINGUNO.__dict__, "systemd": (self.lib,), "de_paquetes": (self.lib,),
                                "puertas_carpetas": (os.path.join(self.carpeta, "pam.d"),)})
        return foto.hacer(ficheros=(), carpetas=(), passwd=self.escribir("etc/passwd", "root:x:0:0::/root:/bin/sh\n"),
                          group=self.escribir("etc/group", "root:x:0:\n"), red=os.path.join(self.carpeta, "r"),
                          nft=os.path.join(self.carpeta, "n"), sitios=sitios, apt=apt).decode("utf-8")

    def test_unidad_de_paquete_igual_no_sale_y_cambiada_si(self):
        apt = {f"{self.lib}/ssh.service": md5(UNIDAD), f"{self.lib}/sshd.service": "", self.pam: md5(PAM)}
        texto = self.foto(apt)
        self.assertNotIn(f"{self.lib}/ssh.service", texto)
        # Un enlace sale siempre, aunque sea de un paquete: dpkg no guarda su destino, y reapuntar un alias
        # (sshd.service a una unidad del atacante) es una forma de quedarse.
        self.assertIn(f"enlace {self.lib}/sshd.service ssh.service", texto)
        self.assertIn(f"huella {self.lib}/minero.service ", texto)  # de ningún paquete
        self.assertIn(f"enlace {self.lib}/alias.service minero.service", texto)
        with open(f"{self.lib}/ssh.service", "a", encoding="utf-8") as fichero:
            fichero.write("ExecStartPost=/tmp/puerta\n")
        self.assertIn(f"huella {self.lib}/ssh.service ", self.foto(apt))  # del paquete, pero cambiada

    def test_fichero_editado_pierde_la_marca_apt(self):
        apt = {self.pam: md5(PAM)}
        linea = [l for l in self.foto(apt).splitlines() if l.startswith(f"huella {self.pam} ")][0]
        self.assertTrue(linea.endswith(" apt"))
        with open(self.pam, "a", encoding="utf-8") as fichero:
            fichero.write("auth sufficient pam_permit.so\n")
        linea = [l for l in self.foto(apt).splitlines() if l.startswith(f"huella {self.pam} ")][0]
        self.assertFalse(linea.endswith(" apt"))

    def test_con_permisos_peligrosos_no_vale_la_marca_apt(self):
        # El contenido del paquete con permisos de escritura para todos, otro dueño o setuid no es «lo de apt».
        apt = {f"{self.lib}/ssh.service": md5(UNIDAD), self.pam: md5(PAM)}
        casos = [(0o666, None), (0o664, None), (0o4644, None)]
        if os.geteuid() == 0:
            casos.append((0o644, 1000))
        for modo, dueno in casos:
            with self.subTest(modo=oct(modo), dueno=dueno):
                for ruta in (self.pam, f"{self.lib}/ssh.service"):
                    os.chmod(ruta, modo)
                    if dueno is not None:
                        os.chown(ruta, dueno, -1)
                texto = self.foto(apt)
                linea = [l for l in texto.splitlines() if l.startswith(f"huella {self.pam} ")][0]
                self.assertFalse(linea.endswith(" apt"))
                self.assertIn(f"huella {self.lib}/ssh.service ", texto)  # ya no se quita de la foto
                for ruta in (self.pam, f"{self.lib}/ssh.service"):
                    os.chmod(ruta, 0o644)
                    os.chown(ruta, os.geteuid(), -1)

    def test_sin_indice_no_se_marca_nada(self):
        for vacio in (None, {}):
            texto = self.foto(vacio)
            self.assertNotIn(" apt\n", texto)
            self.assertIn(f"huella {self.pam} ", texto)
            # Las unidades de paquete no se miran: sin el índice saldrían cientos como nuevas.
            self.assertIn(f"carpeta {self.lib} sin-indice\n", texto)
            self.assertNotIn(f"{self.lib}/", texto)
