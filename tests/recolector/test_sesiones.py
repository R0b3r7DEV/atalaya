import os
import subprocess
from datetime import datetime

from atalaya.recolector import sesiones
from tests.ayuda import ConCarpeta

LISTA = "217 1000 lab - 25433 user    - no -\n218 1000 lab - 25438 manager - no -\n"
SESION = {
    "217": "Name=lab\nService=sshd\nClass=user\nType=tty\nTimestampMonotonic=34609117634\n",
    "218": "Name=lab\nService=\nClass=manager\nType=unspecified\nTimestampMonotonic=34609200000\n",
}
BTIME = 1798593259


def falso(lista=LISTA, sesion=None, codigo=0, llamadas=None):
    sesion = SESION if sesion is None else sesion

    def ejecutar(orden, **opciones):
        if llamadas is not None:
            llamadas.append((orden, opciones))
        if orden[1] == "list-sessions":
            return subprocess.CompletedProcess(orden, codigo, lista, "")
        numero = orden[2]
        return subprocess.CompletedProcess(orden, 0 if numero in sesion else 1, sesion.get(numero, ""), "")
    return ejecutar


class Sesiones(ConCarpeta):
    def setUp(self) -> None:
        super().setUp()
        self.stat = self.escribir("stat", f"cpu 1 2 3\nbtime {BTIME}\nprocesses 9\n")

    def test_lee_las_sesiones_sin_la_ip(self):
        llamadas = []
        con_ip = {**SESION, "217": SESION["217"] + "RemoteHost=10.0.0.1\nRemote=yes\n"}
        lista = sesiones.leer(ejecutar=falso(sesion=con_ip, llamadas=llamadas), proc_stat=self.stat)
        self.assertEqual(lista, [{"usuario": "lab", "servicio": "sshd", "clase": "user", "tipo": "tty",
                                  "desde": BTIME + 34609}])
        self.assertNotIn("10.0.0.1", repr(lista))
        orden, opciones = llamadas[1]
        self.assertEqual(orden, ["/usr/bin/loginctl", "show-session", "217", "-p", "Name", "-p", "Service", "-p",
                                 "Class", "-p", "Type", "-p", "TimestampMonotonic"])
        self.assertEqual(opciones["env"]["LC_ALL"], "C")
        self.assertTrue(opciones["timeout"] <= 10)

    def test_loginctl_falla_da_none(self):
        self.assertIsNone(sesiones.leer(ejecutar=falso(codigo=1), proc_stat=self.stat))

        def no_existe(orden, **opciones):
            raise FileNotFoundError(orden[0])
        self.assertIsNone(sesiones.leer(ejecutar=no_existe, proc_stat=self.stat))

        def tarda(orden, **opciones):
            raise subprocess.TimeoutExpired(orden, 10)
        self.assertIsNone(sesiones.leer(ejecutar=tarda, proc_stat=self.stat))

    def test_salida_rara_no_rompe(self):
        lista = "".join(f"{n} 1000 lab - 1 user - no -\n" for n in range(500))
        lista += "99999999999999999999 x\n-1 y\n\n   \nabc def\n"
        sesion = {str(n): f"Name=u{n}\nService=sshd\nClass=user\nType=tty\nTimestampMonotonic=1000000\n"
                  for n in range(500)}
        hechas = sesiones.leer(ejecutar=falso(lista=lista, sesion=sesion), proc_stat=self.stat)
        self.assertEqual(len(hechas), sesiones.MAXIMO)
        raras = {"1": "Name=../root\nService=ssh d\nClass=user\nType=tty\nTimestampMonotonic=x\n",
                 "2": "Name=ana\nService=sshd;rm\nClass=USER\nType=\nTimestampMonotonic=99999999999999999999999\n"}
        hechas = sesiones.leer(ejecutar=falso(lista="1\n2\n", sesion=raras), proc_stat=self.stat)
        self.assertEqual(hechas, [{"usuario": "ana", "servicio": "otro", "clase": "otro", "tipo": "otro",
                                   "desde": BTIME}])

    def test_ultima_linea_de_dpkg(self):
        ruta = self.escribir("dpkg.log", "2026-12-28 03:09:00 startup archives unpack\n"
                             "2026-12-28 03:10:00 status installed man-db:arm64 2.13.1-1\nbasura sin fecha\n")
        self.assertEqual(sesiones.apt_ultima(ruta), int(datetime(2026, 12, 28, 3, 10).timestamp()))
        self.assertEqual(sesiones.apt_ultima(os.path.join(self.carpeta, "no-existe")), 0)
        grande = self.escribir("grande.log", "2026-12-28 01:00:00 x\n" + "y" * 200_000 + "\n")
        self.assertEqual(sesiones.apt_ultima(grande), 0)  # solo se miran los últimos 64 KB

    def test_dpkg_log_enlace_no_se_lee(self):
        ruta = self.escribir("de-verdad.log", "2026-12-28 03:10:00 status installed x 1\n")
        enlace = os.path.join(self.carpeta, "dpkg.log")
        os.symlink(ruta, enlace)
        self.assertEqual(sesiones.apt_ultima(enlace), 0)

    def test_dpkg_log_que_puede_escribir_otro_no_vale(self):
        # En Ubuntu, /var/log es de root:syslog con permiso de escritura para el grupo.
        ruta = self.escribir("dpkg.log", "2026-12-28 03:10:00 status installed x:all 1\n")
        self.assertNotEqual(sesiones.apt_ultima(ruta), 0)
        os.chmod(ruta, 0o664)
        self.assertEqual(sesiones.apt_ultima(ruta), 0)
        os.chmod(ruta, 0o644)
        if os.geteuid() == 0:
            os.chown(ruta, 1000, 1000)
            self.assertEqual(sesiones.apt_ultima(ruta), 0)

    def test_hacer_lo_junta_todo(self):
        log = self.escribir("dpkg.log", "2026-12-28 03:10:00 status installed x 1\n")
        hecho = sesiones.hacer(ejecutar=falso(), proc_stat=self.stat, dpkg_log=log)
        self.assertEqual(set(hecho), {"lista", "apt", "arranque"})
        self.assertEqual(hecho["arranque"], BTIME)
        self.assertEqual(len(hecho["lista"]), 1)
        self.assertIsNone(sesiones.hacer(ejecutar=falso(codigo=1), proc_stat=self.stat, dpkg_log=log)["lista"])
