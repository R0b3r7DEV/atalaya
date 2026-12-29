import os
import unittest
from types import SimpleNamespace

from atalaya.recolector import medidas
from tests.ayuda import ConCarpeta


def info(bloques=1000, libres=400, disponibles=300, ficheros=100, ficheros_libres=50, fsid=1):
    return SimpleNamespace(f_blocks=bloques, f_bfree=libres, f_bavail=disponibles, f_files=ficheros,
                           f_ffree=ficheros_libres, f_fsid=fsid)


def linea(punto, tipo="ext4", raiz="/", opciones="rw,relatime", opciones_sf="rw", origen="/dev/vda1", n=[100]):
    """Una línea de /proc/self/mountinfo."""
    n[0] += 1
    return f"{n[0]} 1 253:1 {raiz} {punto} {opciones} shared:1 - {tipo} {origen} {opciones_sf}\n"


class Medidas(ConCarpeta):
    def montajes(self, texto: str, por_punto: dict):
        ruta = self.escribir("mountinfo", texto)
        pedidos = []

        def statvfs(punto):
            pedidos.append(punto)
            valor = por_punto[punto]
            if isinstance(valor, Exception):
                raise valor
            return valor

        return medidas.discos(ruta, statvfs), pedidos

    def test_carga(self):
        self.assertEqual(medidas.carga(self.escribir("loadavg", "0.52 1.10 2.25 3/412 9999\n")), [0.52, 1.10, 2.25])
        for raro in ("", "a b c", "1 2", "-1 2 3", "nan 1 1"):
            with self.subTest(raro=raro), self.assertRaises(ValueError):
                medidas.carga(self.escribir("loadavg", raro))

    def test_solo_discos_locales_y_nunca_fuse_ni_red(self):
        texto = (
            linea("/")
            + linea("/proc", "proc", origen="proc")
            + linea("/run", "tmpfs", origen="tmpfs")
            + linea("/mnt/nfs", "nfs4", origen="servidor:/x")
            + linea("/home/ana/remoto", "fuse.sshfs", origen="u@h:")
            + linea("/snap/core/1", "squashfs", opciones="ro", opciones_sf="ro", origen="/dev/loop0")
            + linea("/var", "xfs", opciones="ro,relatime", opciones_sf="ro", origen="/dev/vda2")
            + linea("/datos\\040de\\040ana", "btrfs", origen="/dev/vdb1")
            + "corta\n" + "1 2 3 4 5 6 sin separador\n"
        )
        discos, pedidos = self.montajes(texto, {"/": info(), "/datos de ana": info(ficheros=0, fsid=2)})
        # statvfs ni se llama con los de red, FUSE, tmpfs o solo lectura: no pueden dejar colgado al recolector.
        self.assertEqual(pedidos, ["/", "/datos de ana"])
        self.assertEqual(discos, [{"punto": "/", "uso": 67, "inodos": 50}, {"punto": "/datos de ana", "uso": 67}])

    def test_desde_la_unidad_de_systemd(self):
        # Lo que se vio en el laboratorio (ADR 0012): con ProtectSystem=strict cada montaje sale «ro», pero el sistema
        # de ficheros sigue «rw»; BindPaths=/var/lib/atalaya es el mismo disco que /, montado otra vez; y
        # InaccessiblePaths=/var/log tapa un /var/log que aquí es un disco aparte.
        texto = (
            linea("/var/lib/atalaya", raiz="/var/lib/atalaya", opciones="rw,nosuid")
            + linea("/", opciones="ro,nosuid")
            + linea("/boot", opciones="ro,nosuid", origen="/dev/vda13")
            + linea("/var/log", opciones="ro,nosuid", origen="/dev/vda3")
            + linea("/var/log", "tmpfs", opciones="ro,nosuid", origen="tmpfs")
        )
        discos, pedidos = self.montajes(texto, {
            "/": info(), "/boot": info(fsid=2), "/var/lib/atalaya": info(),
        })
        self.assertEqual(pedidos, ["/", "/boot", "/var/lib/atalaya"])
        self.assertEqual([d["punto"] for d in discos], ["/", "/boot"])

    def test_redondea_como_df_y_salta_lo_raro(self):
        texto = linea("/") + linea("/bind") + linea("/vacio") + linea("/fuera")
        discos, _ = self.montajes(texto, {
            "/": info(bloques=1000, libres=1, disponibles=1),  # 999 de 1000: sale 100 %, no 99
            "/bind": info(),  # el mismo sistema de ficheros (fsid 1) montado otra vez
            "/vacio": info(bloques=0, fsid=3),
            "/fuera": OSError("desmontado"),
        })
        self.assertEqual(discos, [{"punto": "/", "uso": 100, "inodos": 50}])

    def test_r6_como_mucho_veinte_discos(self):
        texto = "".join(linea(f"/d{i}") for i in range(30))
        discos, _ = self.montajes(texto, {f"/d{i}": info(fsid=i) for i in range(30)})
        self.assertEqual(len(discos), medidas.MAXIMO_DISCOS)

    def test_el_sistema_de_verdad(self):
        # En el contenedor de las pruebas: lo que haya, con la forma que espera el analizador.
        resultado = medidas.hacer()
        self.assertEqual(set(resultado), {"carga", "nucleos", "discos"})
        self.assertGreaterEqual(resultado["nucleos"], 1)
        self.assertTrue(os.path.exists(medidas.CARGA))


if __name__ == "__main__":
    unittest.main()
