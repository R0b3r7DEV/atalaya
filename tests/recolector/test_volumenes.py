"""Los volúmenes de Docker: cuáles hay y abrir solo su carpeta (ADR 0024, parte 2)."""

import json
import os

from atalaya.recolector import volumenes as v
from tests.ayuda import ConCarpeta

A, B, C = "a1" * 32, "b2" * 32, "c3" * 32
ANONIMO = "9f" * 32


def montaje(nombre, destino, tipo="volume", driver="local", origen=""):
    return {"Type": tipo, "Name": nombre, "Source": origen, "Destination": destino, "Driver": driver, "RW": True}


class ConDocker(ConCarpeta):
    def contenedor(self, identidad, nombre, *montajes, en_marcha=True):
        self.escribir(f"var/lib/docker/containers/{identidad}/config.v2.json", json.dumps({
            "Name": "/" + nombre, "State": {"Running": en_marcha},
            "MountPoints": {m["Destination"]: m for m in montajes},
        }))

    def volumen(self, nombre):
        ruta = os.path.join(self.carpeta, "var/lib/docker/volumes", nombre, "_data")
        os.makedirs(ruta)
        return ruta

    def montado(self, ruta, tipo):
        antes = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n"
        self.escribir("proc/self/mountinfo", antes + f"90 22 0:50 / {ruta} rw,relatime shared:9 - {tipo} origen rw\n")


class Cuales(ConDocker):
    def nombres(self):
        return [x.nombre for x in v.de_docker(self.carpeta)]

    def test_con_muchos_contenedores_parados(self):
        for n in range(250):
            self.contenedor(f"{n:064x}", f"viejo{n}", en_marcha=False)
        self.contenedor("f" * 64, "tienda", montaje("html", "/var/www/html"))
        self.assertEqual(self.nombres(), ["html"])

    def test_primero_los_que_importan(self):
        self.contenedor(A, "db", *(montaje(f"a{n:02}", f"/d{n}") for n in range(60)))
        self.contenedor(B, "tienda", montaje("zz", "/var/www/html"))
        vistos = [x.nombre for x in v.de_docker(self.carpeta, lambda destinos: "/var/www/html" in destinos)]
        self.assertEqual((vistos[0], len(vistos)), ("zz", 50))

    def test_volumen_con_nombre_y_anonimo(self):
        self.contenedor(A, "tienda", montaje("tienda_html", "/var/www/html"), montaje(ANONIMO, "/datos"))
        self.assertEqual(v.de_docker(self.carpeta), [
            v.Volumen(ANONIMO, ("/datos",), ("tienda",)), v.Volumen("tienda_html", ("/var/www/html",), ("tienda",)),
        ])

    def test_source_no_cuenta(self):
        # Creado y sin arrancar, Docker lo deja vacío (visto en 26.1 y 29.1). Y nunca se abre lo que diga.
        self.contenedor(A, "tienda", montaje("html", "/var/www/html", origen="/etc"))
        self.assertEqual(v.ruta(v.de_docker(self.carpeta)[0]), "/var/lib/docker/volumes/html/_data")

    def test_dos_contenedores_un_volumen(self):
        self.contenedor(A, "php", montaje("html", "/app/public"))
        self.contenedor(B, "nginx", montaje("html", "/usr/share/nginx/html"))
        self.assertEqual(v.de_docker(self.carpeta),
                         [v.Volumen("html", ("/app/public", "/usr/share/nginx/html"), ("nginx", "php"))])

    def test_bind_y_otros_drivers_no(self):
        self.contenedor(A, "tienda", montaje("", "/a", tipo="bind", driver="", origen="/srv/a"),
                        montaje("s3", "/b", driver="rclone"), montaje("", "/c", tipo="tmpfs", driver=""),
                        montaje("raro", "/d", tipo="cluster"))
        self.assertEqual(self.nombres(), [])

    def test_contenedor_parado_cuenta_y_va_detras(self):
        self.contenedor(A, "vieja", montaje("a", "/var/www/html"), en_marcha=False)
        self.contenedor(B, "nueva", montaje("z", "/var/www/html"))
        self.assertEqual(self.nombres(), ["z", "a"])

    def test_nombre_raro_o_con_ip(self):
        for nombre in ("../etc", "a/b", "", ".", "..", "x y", "copia_192.0.2.7", "a\n", 3, None, "x" * 200):
            self.contenedor(A, "tienda", montaje(nombre, "/var/www/html"))
            with self.subTest(nombre=nombre):
                self.assertEqual(self.nombres(), [])

    def test_destino_raro(self):
        for destino in ("var/www", "/var/../etc", "/a\nb", "/" + "x" * 5000, ""):
            self.contenedor(A, "tienda", montaje("html", destino))
            with self.subTest(destino=destino[:20]):
                self.assertEqual(self.nombres(), [])

    def test_contenedor_sin_nombre_que_se_pueda_decir(self):
        self.contenedor(A, "web-192.0.2.7", montaje("html", "/var/www/html"))
        self.assertEqual(v.de_docker(self.carpeta)[0].contenedores, (A[:12],))

    def test_config_roto_enorme_o_enlace(self):
        self.contenedor(C, "buena", montaje("html", "/var/www/html"))
        fuera = self.escribir("fuera.json", json.dumps({"Name": "/x", "MountPoints": {"/x": montaje("malo", "/x")}}))
        os.makedirs(os.path.join(self.carpeta, "var/lib/docker/containers", B))
        os.symlink(fuera, os.path.join(self.carpeta, "var/lib/docker/containers", B, "config.v2.json"))
        for contenido in ("{", "[]", "", '{"MountPoints": []}', '{"MountPoints": {"/a": 3}}', "[" * 100000,
                          '{"MountPoints": null}', json.dumps({"x": "y" * 1100000})):
            self.escribir(f"var/lib/docker/containers/{A}/config.v2.json", contenido)
            with self.subTest(contenido=contenido[:30]):
                self.assertEqual(self.nombres(), ["html"])

    def test_sin_docker(self):
        self.assertEqual(v.de_docker(self.carpeta), [])

    def test_mas_de_50(self):
        self.contenedor(A, "muchos", *(montaje(f"v{i:03}", f"/d{i}") for i in range(70)), en_marcha=False)
        self.contenedor(B, "web", montaje("zeta", "/var/www/html"))
        nombres = self.nombres()
        self.assertEqual((len(nombres), nombres[0]), (50, "zeta"))


class Abrir(ConDocker):
    def abre(self, nombre="html"):
        fd = v.abrir(v.Volumen(nombre, ("/var/www/html",), ("tienda",)), self.carpeta)
        if fd is None:
            return None
        self.addCleanup(os.close, fd)
        with self.assertRaises(OSError):  # no deja leerla sin volver a abrirla
            os.listdir(fd)
        otra = os.open(".", os.O_RDONLY, dir_fd=fd)
        self.addCleanup(os.close, otra)
        return sorted(os.listdir(otra))

    def test_abre_su_carpeta(self):
        os.makedirs(os.path.join(self.volumen("html"), "wp-content"))
        self.assertEqual(self.abre(), ["wp-content"])

    def test_data_que_es_un_enlace(self):
        os.makedirs(os.path.join(self.carpeta, "var/lib/docker/volumes/html"))
        os.symlink("/etc", os.path.join(self.carpeta, "var/lib/docker/volumes/html/_data"))
        self.assertIsNone(self.abre())

    def test_volumen_que_es_un_enlace(self):
        self.volumen("otro")
        os.symlink("otro", os.path.join(self.carpeta, "var/lib/docker/volumes/html"))
        self.assertIsNone(self.abre())

    def test_ya_no_esta(self):
        self.volumen("otro")
        self.assertIsNone(self.abre())

    def test_disco_de_red_no_se_abre(self):
        ruta = os.path.realpath(self.volumen("html"))
        for tipo in ("nfs", "nfs4", "cifs", "smb3", "ceph", "fuse.sshfs", "fuse", "9p", "autofs"):
            self.montado(ruta, tipo)
            with self.subTest(tipo=tipo):
                self.assertIsNone(self.abre())
                self.assertTrue(v.en_red(v.Volumen("html", ("/x",), ("t",)), self.carpeta))

    def test_docker_entero_en_un_disco_de_red(self):
        self.volumen("html")
        self.montado(os.path.realpath(os.path.join(self.carpeta, "var/lib/docker")), "nfs4")
        self.assertIsNone(self.abre())

    def test_otro_disco_local_u_otro_volumen_en_red(self):
        ruta = os.path.realpath(self.volumen("html"))
        self.montado(ruta, "xfs")
        self.assertEqual(self.abre(), [])
        self.montado(ruta + "2", "nfs4")
        self.assertEqual(self.abre(), [])

    def test_ruta_con_espacios_en_los_montajes(self):
        self.assertEqual(v._tipo("/a b/c", "1 0 8:1 / / rw - ext4 x rw\n2 1 0:5 / /a\\040b rw - nfs4 x rw\n"), "nfs4")

    def test_un_montaje_con_el_nombre_a_medias(self):
        self.assertEqual(v._tipo("/a/html2", "1 0 8:1 / / rw - ext4 x rw\n2 1 0:5 / /a/html rw - nfs4 x rw\n"), "ext4")

    def test_el_ultimo_montaje_tapa_al_anterior(self):
        self.assertEqual(v._tipo("/a/c", "2 1 0:5 / /a rw - nfs4 x rw\n3 1 8:1 / /a rw - ext4 x rw\n"), "ext4")
