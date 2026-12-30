import os
import unittest

from atalaya.recolector import procesos
from tests.ayuda import ConCarpeta

MAPS_NGINX = """\
aaaac0000000-aaaac0010000 r-xp 00000000 fe:01 1234   /usr/sbin/nginx
ffff80000000-ffff80180000 r-xp 00000000 fe:01 5678   /usr/lib/aarch64-linux-gnu/libc.so.6 (deleted)
ffff80200000-ffff80400000 r-xp 00000000 fe:01 5679   /usr/lib/aarch64-linux-gnu/libssl.so.3 (deleted)
ffff80400000-ffff80500000 r--p 00000000 fe:01 5680   /usr/lib/locale/locale-archive (deleted)
ffff80600000-ffff80700000 rw-s 00000000 00:01 9      /memfd:cache (deleted)
ffff80700000-ffff80800000 r-xp 00000000 fe:01 9      /tmp/libmia.so (deleted)
ffff80800000-ffff80900000 r-xp 00000000 fe:01 9      /usr/lib/x/lib raro;rm -rf.so (deleted)
ffffc0000000-ffffc0021000 rw-p 00000000 00:00 0      [stack]
"""


class Maps(unittest.TestCase):
    def test_solo_las_librerias_del_sistema_que_ya_no_estan(self):
        # locale-archive no es una librería, memfd y /tmp no son del sistema, y el nombre raro no pasa.
        self.assertEqual(procesos.de_maps(MAPS_NGINX), {"libc.so.6", "libssl.so.3"})
        self.assertEqual(procesos.de_maps("basura\n\n"), set())

    def test_el_servicio_de_systemd(self):
        self.assertEqual(procesos.servicio("0::/system.slice/nginx.service\n"), "nginx.service")
        self.assertEqual(procesos.servicio("0::/system.slice/system-getty.slice/getty@tty1.service\n"),
                         "getty@tty1.service")
        self.assertIsNone(procesos.servicio("0::/user.slice/user-1000.slice/session-3.scope\n"))
        self.assertIsNone(procesos.servicio("1:name=systemd:/x.service\n"))  # cgroups v1: no


class Viejos(ConCarpeta):
    def proceso(self, pid: str, maps: str, cgroup: str, exe: str = "/usr/sbin/x") -> None:
        self.escribir(f"proc/{pid}/maps", maps)
        self.escribir(f"proc/{pid}/cgroup", cgroup)
        os.symlink(exe, os.path.join(self.carpeta, "proc", pid, "exe"))

    def test_agrupa_por_servicio(self):
        libc = "a-b r-xp 0 fe:01 1 /usr/lib/aarch64-linux-gnu/libc.so.6 (deleted)\n"
        self.proceso("1", libc, "0::/init.scope\n", "/usr/lib/systemd/systemd")
        self.proceso("100", MAPS_NGINX, "0::/system.slice/nginx.service\n")
        self.proceso("101", libc, "0::/system.slice/nginx.service\n")
        self.proceso("200", "", "0::/system.slice/ssh.service\n", "/usr/sbin/sshd (deleted)")  # el programa mismo
        self.proceso("300", libc, "0::/user.slice/user-1000.slice/session-3.scope\n")  # una sesión: no cuenta
        self.proceso("400", "a-b r-xp 0 fe:01 1 /usr/lib/libc.so.6\n", "0::/system.slice/cron.service\n")  # al día
        self.proceso("500", libc, "0::/system.slice/system-autossh.slice/autossh@10.0.0.1.service\n")
        self.proceso("501", libc, "0::/system.slice/10.0.0.1.service\n")  # sin plantilla: no se guarda
        self.escribir("proc/self", "")
        self.assertEqual(procesos.viejos(os.path.join(self.carpeta, "proc")), [
            {"unidad": "autossh@.service", "ficheros": ["libc.so.6"]},
            {"unidad": "nginx.service", "ficheros": ["libc.so.6", "libssl.so.3"]},
            {"unidad": "ssh.service", "ficheros": ["sshd"]},
            {"unidad": "systemd", "ficheros": ["libc.so.6"]},
        ])

    def test_sin_proc(self):
        self.assertEqual(procesos.viejos(os.path.join(self.carpeta, "no")), [])


if __name__ == "__main__":
    unittest.main()
