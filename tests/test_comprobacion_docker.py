"""Lo que «comprobar» dice de las subidas en los volúmenes de Docker (ADR 0024, parte 2)."""

import os
import unittest

from atalaya import comprobacion as c
from atalaya.recolector.ajustes import Web
from tests.recolector.test_volumenes import A, B, C, ConDocker, montaje

DATOS = "/var/lib/docker/volumes/{}/_data"
WEB = "/var/www/html"


class Subidas(ConDocker):
    def mirar(self, *volumenes, carpetas=(), webs=(), opciones=None, **cambios):
        datos = {"carpetas": list(carpetas), "cuantas_carpetas": len(carpetas), "ficheros": [], "cuantos": 0,
                 "cuantos_enlaces": 0, "parcial": False, "sin_ver": [], **cambios}
        if volumenes:
            datos["volumenes"] = [{"ruta": DATOS.format(n), "contenedores": list(usan)} for n, usan in volumenes]
        return [(r.nivel, r.texto) for r in c.subidas(
            Web(**(opciones or {})), lambda *_: (datos, []), self.carpeta, lambda _: [f"docker:{w}" for w in webs])]

    def test_cuales_se_vigilan(self):
        self.assertEqual(
            self.mirar(("tienda_html", ["tienda"]), ("base", ["db"]), ("9f" * 32, ["nginx", "php"]),
                       carpetas=[DATOS.format("tienda_html") + "/uploads", DATOS.format("9f" * 32) + "/a/files"]),
            [("bien", "Subidas vigiladas en Docker: tienda (volumen tienda_html), nginx y php (volumen 9f9f9f9f9f9f).")])

    def test_con_las_del_servidor(self):
        resultados = self.mirar(("a", ["a"]), carpetas=["/srv/x/uploads", DATOS.format("a")], cuantas_carpetas=9)
        self.assertEqual(resultados[0][1], "Carpetas de subidas vigiladas: /srv/x/uploads.")
        self.assertIn("a (volumen a)", resultados[1][1])

    def test_muchos(self):
        muchos = [(f"v{n}", [f"c{n}"]) for n in range(9)]
        [(_, texto)] = self.mirar(*muchos, carpetas=[DATOS.format(n) for n, _ in muchos])
        self.assertTrue(texto.endswith("c4 (volumen v4) y 4 más."), texto)

    def test_ninguna(self):
        [(nivel, texto)] = self.mirar(("a", ["a"]))
        self.assertEqual(nivel, "nota")
        self.assertIn("ni en los volúmenes de Docker", texto)

    def notas(self, *webs, **opciones):
        return self.mirar(carpetas=["/srv/x/uploads"], webs=webs, opciones=opciones)[1:]

    def test_una_web_sin_nada_fuera(self):
        self.contenedor(A, "tienda", montaje("", "/etc/nginx/nginx.conf", "bind", "", "/srv/nginx.conf"))
        self.contenedor(B, "base")
        self.contenedor(C, "blog", montaje("blog", WEB))
        [(nivel, texto)] = self.notas("tienda", "blog")
        self.assertEqual(nivel, "nota")
        self.assertEqual(texto, (
            "No se ven las subidas de estos contenedores, y no se miran: tienda. Si están en un volumen, pon su carpeta en "
            "carpetas_subidas, en la sección [web]."))

    def test_un_volumen_de_otra_cosa_no_cuenta(self):
        self.contenedor(A, "blog", montaje("claves", "/etc/letsencrypt"))
        self.contenedor(B, "otra", montaje("datos", "/datos"))
        [_, _, (_, texto)] = self.mirar(("datos", ["otra"]), carpetas=["/srv/x/uploads", DATOS.format("datos") + "/media"],
                                        webs=["blog", "otra"])
        self.assertIn("no se miran: blog.", texto)

    def test_lo_cerrado_de_una_base_de_datos_no_se_dice(self):
        self.assertEqual(len(self.mirar(carpetas=["/srv/x/uploads"], sin_ver=[{"ruta": DATOS.format("db"),
                                                                                "motivo": "cerrada"}])), 1)

    def test_una_carpeta_del_servidor_que_no_se_mira(self):
        origen = os.path.join(self.carpeta, "home/ana/web")
        os.makedirs(origen + "/uploads")
        self.contenedor(A, "tienda", montaje("", WEB, "bind", "", origen))
        self.contenedor(B, "fotos", montaje("", "/app/media", "bind", "", origen + "/uploads"))
        self.contenedor(C, "otra", montaje("", WEB, "bind", "", origen))  # no es una web: no se dice
        self.assertEqual(self.notas("tienda", "fotos"), [
            ("aviso", f"{origen} es la web del contenedor tienda y no se mira. Pon su carpeta de subidas en "
                      "carpetas_subidas, en la sección [web]."),
            ("aviso", f"{origen}/uploads son las subidas del contenedor fotos y no se miran. En la sección [web]: "
                      f"carpetas_subidas = {origen}/uploads")])
        self.assertEqual(self.notas("tienda", "fotos", carpetas_subidas=(origen + "/uploads",)), [])

    def test_las_del_servidor_que_ya_se_miran(self):
        for n, origen in enumerate(("/var/www", "/srv/tienda")):
            self.contenedor(f"{n:064x}", f"c{n}", montaje("", WEB, "bind", "", origen))
        self.assertEqual(self.notas("c0", "c1"), [])

    def test_un_fichero_suelto_no_es_una_carpeta(self):
        fichero = self.escribir("home/ana/php.ini", "x")
        self.contenedor(A, "tienda", montaje("web", WEB), montaje("", WEB + "/php.ini", "bind", "", fichero))
        self.assertEqual(self.notas("tienda"), [])

    def test_una_ruta_que_no_se_puede_decir(self):
        origen = os.path.join(self.carpeta, "home/192.0.2.7")
        os.makedirs(origen)
        self.contenedor(A, "tienda", montaje("", WEB, "bind", "", origen))
        [(_, texto)] = self.notas("tienda")
        self.assertTrue(texto.startswith("Una carpeta del servidor es la web del contenedor tienda"), texto)

    def test_volumenes_que_no_se_miran(self):
        self.contenedor(A, "red", montaje("nube", WEB))
        self.contenedor(B, "rara", montaje("web_192.0.2.7", WEB), montaje("plug", "/srv", driver="rexray"))
        self.montado(os.path.join(self.volumen("nube")), "nfs4")
        textos = [t for _, t in self.notas("red", "rara")]
        self.assertEqual(textos, [
            "El volumen nube (contenedor red) está en un disco de red y no se mira.",
            "Un volumen del contenedor rara lleva una IP en el nombre y no se mira: no se podría decir cuál es.",
            "El volumen plug (contenedor rara) usa el controlador rexray, no el de Docker, y no se mira.",
        ])

    def test_los_de_una_base_de_datos_no_se_dicen(self):
        self.contenedor(A, "db", montaje("nube", "/var/lib/mysql", driver="rexray"))
        self.assertEqual(self.notas(), [])

    def test_uno_compartido_se_dice_una_vez(self):
        self.contenedor(A, "nginx", montaje("web", WEB, driver="rexray"))
        self.contenedor(B, "php", montaje("web", WEB, driver="rexray"))
        self.assertEqual(len(self.notas("nginx", "php")), 1)

    def test_mas_volumenes_de_los_que_se_miran(self):
        self.contenedor(A, "todo", *(montaje(f"v{n}", f"/d{n}") for n in range(51)))
        [(nivel, texto)] = self.notas()
        self.assertEqual((nivel, texto), ("aviso", "Hay 51 volúmenes de Docker y solo se miran 50."))

    def test_el_controlador_con_un_nombre_raro(self):
        self.contenedor(A, "t", montaje("v", WEB, driver="x\n192.0.2.7"))
        self.assertEqual([t for _, t in self.notas("t")],
                         ["El volumen v (contenedor t) no usa el controlador de Docker y no se mira."])


if __name__ == "__main__":
    unittest.main()
