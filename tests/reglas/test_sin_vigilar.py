import unittest

from atalaya.nucleo.contratos import Evento, Gravedad
from atalaya.reglas import sin_vigilar
from tests.ayuda import AHORA, contexto

OPCIONES = {"ignorar": (), "repetir_dias": 30}
WORDPRESS = {"que": "wordpress", "ruta": "/var/www/blog", "version": "6.4.2", "detalle": "plugins: akismet 5.3"}
PIP = {"que": "pip", "ruta": "/usr/local/lib/python3.13/dist-packages", "version": "",
       "detalle": "12 paquetes: requests 2.31.0 y 11 más"}
WEB = {"que": "docker", "ruta": "web", "version": "", "detalle": "imagen nginx:1.25"}


def eventos(*cosas, marca="2026-12-28T12:00", cuantas=None):
    nuevas = sum(c.get("nuevo", 0) for c in cosas)
    salida = [Evento("sistema.sin_vigilar_resumen", AHORA, "medidas",
                     {"cuantas": len(cosas) if cuantas is None else cuantas, "nuevas": nuevas, "marca": marca})]
    salida += [Evento("sistema.sin_vigilar", AHORA, "medidas", {"nuevo": 0, "desde": "2026-12-01T10:00", **c})
               for c in cosas]
    return salida


def avisos(*cosas, opciones=OPCIONES, **resumen):
    return list(sin_vigilar.evaluar(eventos(*cosas, **resumen), opciones, contexto()))


class SinVigilar(unittest.TestCase):
    def test_un_solo_aviso_con_todo(self):
        (aviso,) = avisos(WORDPRESS, {**PIP, "nuevo": 1}, WEB)
        self.assertEqual(aviso.titulo, "Hay software que apt no actualiza: WordPress 6.4.2 en /var/www/blog y 2 más")
        self.assertEqual((aviso.gravedad, aviso.tipo, aviso.grupo), (Gravedad.URGENTE, "sistema.sin_vigilar",
                                                                       "sistema.sin_vigilar"))
        self.assertEqual((aviso.clave, aviso.repetir), ("sistema.sin_vigilar:2026-12-01T10:00", 30 * 86400))
        lineas = aviso.cuerpo.splitlines()
        self.assertIn("- WordPress 6.4.2 en /var/www/blog: plugins: akismet 5.3. Desde su panel, o con wp core update "
                      "y wp plugin update --all.", lineas)
        self.assertIn("- 12 paquetes de pip (nuevo): requests 2.31.0 y 11 más. sudo pip install -U con cada paquete.",
                      lineas)
        self.assertIn("- el contenedor web: imagen nginx:1.25. docker pull de la imagen y volver a crear el "
                      "contenedor.", lineas)
        self.assertEqual(lineas[-1], "Atalaya no sabe si estas versiones tienen fallos: no tiene red. Se ha mirado "
                                     "en /opt, /usr/local, /var/www, /srv y Docker.")

    def test_una_sola_cosa(self):
        (aviso,) = avisos({"que": "programa", "ruta": "/opt/miapp", "version": "", "detalle": ""})
        self.assertEqual(aviso.titulo, "Hay software que apt no actualiza: /opt/miapp")
        self.assertIn("- /opt/miapp. Con el instalador de quien lo hizo.", aviso.cuerpo.splitlines())

    def test_ignorar(self):
        opciones = {**OPCIONES, "ignorar": ("/var/www/*", "docker:web")}
        (aviso,) = avisos(WORDPRESS, PIP, WEB, opciones=opciones)
        self.assertEqual(aviso.titulo, "Hay software que apt no actualiza: 12 paquetes de pip")
        self.assertEqual(avisos(WORDPRESS, WEB, opciones=opciones), [])

    def test_la_clave_es_lo_mas_nuevo_que_no_se_ignora(self):
        nuevo = {**WEB, "ruta": "eager_turing", "nuevo": 1, "desde": "2026-12-28T12:00"}
        self.assertEqual(avisos(WORDPRESS, nuevo)[0].clave, "sistema.sin_vigilar:2026-12-28T12:00")
        (aviso,) = avisos(WORDPRESS, nuevo, opciones={**OPCIONES, "ignorar": ("docker:*",)})
        self.assertEqual(aviso.clave, "sistema.sin_vigilar:2026-12-01T10:00")  # el contenedor no cambia nada

    def test_nada_no_avisa(self):
        self.assertEqual(avisos(marca=""), [])
        self.assertEqual(list(sin_vigilar.evaluar([], OPCIONES, contexto())), [])

    def test_titulo_largo_y_muchas_cosas(self):
        larga = {"que": "programa", "ruta": "/opt/" + "a" * 190, "version": "", "detalle": ""}
        self.assertEqual(avisos(larga)[0].titulo, "Hay 1 programa que apt no actualiza")
        muchas = [{"que": "programa", "ruta": f"/opt/p{n:02}", "version": "", "detalle": ""} for n in range(40)]
        (aviso,) = avisos(*muchas, cuantas=120)
        self.assertEqual(aviso.titulo, "Hay software que apt no actualiza: /opt/p00 y 119 más")
        self.assertIn("Y 90 más (atalaya simular las lista todas).", aviso.cuerpo.splitlines())
        self.assertLessEqual(len(aviso.cuerpo.splitlines()), 40)

    def test_resumen_corto_para_el_parte(self):
        self.assertEqual(sin_vigilar.resumen_corto([WORDPRESS, PIP], 2),
                         "WordPress 6.4.2 en /var/www/blog, 12 paquetes de pip")
        self.assertEqual(sin_vigilar.resumen_corto([WORDPRESS], 25), "WordPress 6.4.2 en /var/www/blog y 24 más")
        self.assertEqual(sin_vigilar.resumen_corto([], 0), "nada fuera de apt")


if __name__ == "__main__":
    unittest.main()
