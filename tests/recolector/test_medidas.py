import os
import unittest
from types import SimpleNamespace

from atalaya.recolector import medidas
from tests.ayuda import ConCarpeta


def info(bloques=1000, libres=400, disponibles=300, ficheros=100, ficheros_libres=50, fsid=1):
    return SimpleNamespace(f_blocks=bloques, f_bfree=libres, f_bavail=disponibles, f_files=ficheros,
                           f_ffree=ficheros_libres, f_fsid=fsid)


class Medidas(ConCarpeta):
    def montajes(self, texto: str, por_punto: dict):
        ruta = self.escribir("mounts", texto)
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
            "/dev/vda1 / ext4 rw,relatime 0 0\n"
            "proc /proc proc rw 0 0\n"
            "tmpfs /run tmpfs rw 0 0\n"
            "servidor:/x /mnt/nfs nfs4 rw 0 0\n"
            "sshfs#u@h: /home/ana/remoto fuse.sshfs rw 0 0\n"
            "/dev/loop0 /snap/core/1 squashfs ro 0 0\n"
            "/dev/vda2 /var xfs ro,relatime 0 0\n"
            "/dev/vdb1 /datos\\040de\\040ana btrfs rw 0 0\n"
        )
        discos, pedidos = self.montajes(texto, {"/": info(), "/datos de ana": info(ficheros=0, fsid=2)})
        # statvfs ni se llama con los de red, FUSE, tmpfs o solo lectura: no pueden dejar colgado al recolector.
        self.assertEqual(pedidos, ["/", "/datos de ana"])
        self.assertEqual(discos, [{"punto": "/", "uso": 67, "inodos": 50}, {"punto": "/datos de ana", "uso": 67}])

    def test_redondea_como_df_y_salta_lo_raro(self):
        texto = "a / ext4 rw 0 0\nb /bind ext4 rw 0 0\nc /vacio ext4 rw 0 0\nd /fuera ext4 rw 0 0\ncorta\n"
        discos, _ = self.montajes(texto, {
            "/": info(bloques=1000, libres=1, disponibles=1),  # 999 de 1000: sale 100 %, no 99
            "/bind": info(),  # el mismo sistema de ficheros (fsid 1) montado otra vez
            "/vacio": info(bloques=0, fsid=3),
            "/fuera": OSError("desmontado"),
        })
        self.assertEqual(discos, [{"punto": "/", "uso": 100, "inodos": 50}])

    def test_r6_como_mucho_veinte_discos(self):
        texto = "".join(f"d /d{i} ext4 rw 0 0\n" for i in range(30))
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
