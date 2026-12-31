"""Los avisos de un programa en las carpetas de subidas (ADR 0023, señal 5)."""

import unittest

from atalaya.nucleo.contratos import Evento, Gravedad
from atalaya.reglas import acceso_web
from tests.ayuda import AHORA, contexto

SUBIDAS = "/var/www/blog/wp-content/uploads"


def fichero(ruta=f"{SUBIDAS}/2026/x.php", que="php", cambio="nuevo", cuantos=1, cuando="2026-12-28T11:52:10"):
    return Evento("web.fichero", AHORA, "subidas", {"ruta": ruta, "que": que, "cambio": cambio, "cuando": cuando,
                                                    "cuantos": cuantos})


def evaluar(*eventos):
    return list(acceso_web.evaluar(list(eventos), {"ignorar": ()}, contexto()))


class Subidas(unittest.TestCase):
    def test_un_php(self):
        [aviso] = evaluar(fichero())
        self.assertEqual((aviso.tipo, aviso.gravedad), ("web.fichero", Gravedad.CRITICO))
        self.assertEqual(aviso.titulo, "Posible intruso por la web: un fichero PHP nuevo en las subidas")
        for trozo in (f"{SUBIDAS}/2026/x.php (28/12 a las 11:52)", "fotos y documentos",
                      f"sudo stat -- {SUBIDAS}/2026/x.php\n", "No lo abras en el navegador",
                      f"sudo chmod 000 -- {SUBIDAS}/2026/x.php ", "No lo borres todavía",
                      f"subidas_ignorar = {SUBIDAS}/2026/x.php"):
            self.assertIn(trozo, aviso.cuerpo)

    def test_varios_en_un_solo_aviso(self):
        [aviso] = evaluar(*(fichero(f"{SUBIDAS}/{n}.php", cuantos=1000) for n in range(20)))
        self.assertEqual(aviso.titulo, "Posible intruso por la web: 1000 ficheros PHP nuevos en las subidas")
        self.assertIn(f"{SUBIDAS}/9.php", aviso.cuerpo)
        self.assertNotIn(f"{SUBIDAS}/10.php", aviso.cuerpo)
        self.assertIn("Y 990 más.", aviso.cuerpo)

    def test_htaccess_y_user_ini(self):
        for que, nombre in (("htaccess", ".htaccess"), ("ini", ".user.ini")):
            for cambio in ("nuevo", "cambiado"):
                [aviso] = evaluar(fichero(f"{SUBIDAS}/{nombre}", que, cambio))
                self.assertEqual(aviso.titulo, f"Posible intruso por la web: un {nombre} {cambio} en las subidas")
                self.assertIn("que una foto se ejecute", aviso.cuerpo)
                self.assertNotIn("chmod", aviso.cuerpo)
        [aviso] = evaluar(fichero(cuantos=2), fichero(f"{SUBIDAS}/.htaccess", "htaccess", cuantos=2))
        self.assertIn("2 ficheros que ejecutan código en las subidas", aviso.titulo)
        self.assertIn("que una foto se ejecute", aviso.cuerpo)

    def test_nombres_que_hay_que_entrecomillar(self):
        [aviso] = evaluar(fichero(f"{SUBIDAS}/a b'; id #.php"))
        self.assertIn(f"""sudo stat -- '{SUBIDAS}/a b'"'"'; id #.php'""", aviso.cuerpo)
        self.assertNotIn("subidas_ignorar", aviso.cuerpo)

    def test_nombres_raros_se_buscan_por_su_inodo(self):
        [aviso] = evaluar(fichero(f"{SUBIDAS}/(nombre raro, inodo 77)"))
        self.assertIn(f"sudo find {SUBIDAS} -xdev -inum 77\n", aviso.cuerpo)
        self.assertNotIn("stat --", aviso.cuerpo)
        self.assertNotIn("chmod", aviso.cuerpo)
        [aviso] = evaluar(fichero("(ruta rara, inodo 78)"))
        self.assertIn("sudo find /var/www /srv -xdev -inum 78\n", aviso.cuerpo)

    def test_la_cache_de_drupal_con_su_linea(self):
        [aviso] = evaluar(fichero("/var/www/d/sites/default/files/php/twig/65_a.html.twig_b/c.php"))
        self.assertIn("subidas_ignorar = /var/www/d/sites/default/files/php/twig/*", aviso.cuerpo)
        self.assertIn("Drupal", aviso.cuerpo)

    def test_una_ruta_hecha_para_que_se_ignore_de_mas(self):
        """El nombre de las carpetas lo elige el atacante, y la línea que se sugiere acaba en la configuración."""
        for ruta in ("/srv/a/uploads/x, /srv/*/sites/a/files/php/twig/x.php", "/srv/a/*/sites/a/files/php/twig/x.php",
                     "/srv/a/[a-z]/sites/a/files/php/twig/x.php", f"{SUBIDAS}/files/php/twig/x.php"):
            with self.subTest(ruta=ruta):
                self.assertIsNone(acceso_web.twig(ruta))
                self.assertNotIn("/*\n", evaluar(fichero(ruta))[0].cuerpo + "\n")

    def test_una_carpeta_escondida(self):
        [aviso] = evaluar(fichero(f"{SUBIDAS}/x", "carpeta", "sin-permiso"))
        self.assertEqual((aviso.gravedad, aviso.tipo), (Gravedad.URGENTE, "web.fichero"))
        self.assertEqual(aviso.titulo, "Una carpeta de las subidas de la web ya no se puede mirar")
        self.assertIn(f"sudo ls -la -- {SUBIDAS}/x", aviso.cuerpo)
        [aviso] = evaluar(fichero(cuantos=2), fichero(f"{SUBIDAS}/x", "carpeta", "sin-permiso", 2))
        self.assertEqual(aviso.gravedad, Gravedad.CRITICO)
        self.assertIn("un fichero PHP nuevo", aviso.titulo)
        self.assertIn(f"Ya no se puede mirar en {SUBIDAS}/x", aviso.cuerpo)

    def test_la_clave_distingue_dos_veces_el_mismo(self):
        uno, otro = evaluar(fichero())[0].clave, evaluar(fichero(cuando="2026-12-28T11:58:00"))[0].clave
        self.assertNotEqual(uno, otro)
        self.assertRegex(uno, "^web.fichero:[0-9a-f]{16}$")

    def test_rutas_largas(self):
        eventos = [fichero("/srv/" + "ñ" * 185 + f"{n:03}.php", cuantos=20) for n in range(20)]
        [aviso] = evaluar(*eventos)
        self.assertIn("No lo borres todavía", aviso.cuerpo)


if __name__ == "__main__":
    unittest.main()
