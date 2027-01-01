import dataclasses
import unittest
from datetime import timedelta

from atalaya.nucleo.config import Opcion
from atalaya.nucleo.contratos import Evento, Gravedad
from atalaya.reglas import acceso_web
from tests.ayuda import AHORA, contexto

FPM = "php8.4-fpm.service"


def proceso(programa="/usr/bin/dash", senal="shell", pid=2841, servicio=FPM, usuario="www-data", minuto=0):
    return Evento("web.proceso", AHORA + timedelta(minutes=minuto), "procesos", {
        "servicio": servicio, "usuario": usuario, "programa": programa, "pid": pid, "senal": senal})


def conexion(puerto=4444, usuario="www-data"):
    return Evento("web.conexion", AHORA, "procesos", {"usuario": usuario, "puerto": puerto})


def fallo(usuario="www-data", programa="su"):
    return Evento("sudo.fallo", AHORA, "sudo_journald", {"usuario": usuario, "programa": programa})


def evaluar(*eventos, ignorar=(), web=("www-data",), conectados=()):
    ctx = dataclasses.replace(contexto(), usuarios_web=frozenset(web),
                              conectados=conectados)
    return list(acceso_web.evaluar(list(eventos), {"ignorar": tuple(ignorar)}, ctx))


class EnUnContenedor(unittest.TestCase):
    """ADR 0024."""

    def shell(self, **mas):
        return proceso(servicio="docker:tienda", usuario="uid33", **mas)

    def conexion(self, puerto=4444, servicio="docker:tienda"):
        return Evento("web.conexion", AHORA, "procesos", {"usuario": "uid33", "puerto": puerto, "servicio": servicio})

    def test_el_aviso_entero(self):
        [aviso] = evaluar(self.shell())
        self.assertEqual((aviso.tipo, aviso.gravedad, aviso.clave),
                         ("web.intruso", Gravedad.CRITICO, "web.intruso:docker:tienda:shell"))
        self.assertEqual(aviso.titulo, "Posible intruso por la web: una shell dentro del contenedor tienda")
        self.assertEqual(aviso.cuerpo.split("\n"), [
            "Usuario: uid33. Programa: /usr/bin/dash. Proceso: 2841. Visto a las 12:00.",
            acceso_web._POR_QUE["shell"],
            "Qué hacer ya:",
            "- Mira qué es: sudo ps -o user,lstart,args -p 2841",
            "- Corta el acceso: sudo docker pause tienda (la web dejará de funcionar)",
            "- No borres el contenedor ni uses «docker compose down»: dentro está por dónde ha entrado.",
        ])

    def test_solo_una_conexion(self):
        [aviso] = evaluar(self.conexion(), self.conexion(5555))
        self.assertEqual((aviso.tipo, aviso.gravedad, aviso.clave),
                         ("web.conexion", Gravedad.URGENTE, "web.conexion:docker:tienda"))
        self.assertEqual(aviso.titulo, "El contenedor tienda está conectado a un puerto raro de internet")
        for trozo in ("a los puertos 4444, 5555", "sudo docker pause tienda", "nsenter", "puertos_normales"):
            self.assertIn(trozo, aviso.cuerpo)
        self.assertTrue(all(len(linea) <= 300 for linea in aviso.cuerpo.split("\n")))

    def test_shell_y_conexion_en_un_solo_aviso(self):
        [aviso] = evaluar(self.shell(), self.conexion())
        self.assertEqual(aviso.clave, "web.intruso:docker:tienda:conexion,shell")
        self.assertIn("al puerto 4444", aviso.cuerpo)

    def test_el_nombre_mas_largo_cabe(self):
        largo = "docker:" + "a" * 128
        todas = [proceso(servicio=largo, usuario="uid33", senal=s, programa="/tmp/x", pid=n)
                 for n, s in enumerate(("shell", "temporal", "borrado"), 1)]
        [aviso] = evaluar(*todas, self.conexion(servicio=largo))
        self.assertIn("a" * 128, aviso.clave)
        [aviso] = evaluar(self.conexion(servicio=largo))
        self.assertTrue(all(len(linea) <= 300 for linea in aviso.cuerpo.split("\n")))

    def test_no_se_mezcla_con_otro_ni_con_el_servidor(self):
        # El uid 33 de un contenedor no es el de otro, ni una cuenta del servidor que se llame así.
        avisos = evaluar(self.shell(), self.conexion(servicio="docker:otra"), conexion(6666, "uid33"), fallo("uid33"),
                         web=("uid33",))
        self.assertEqual(sorted(a.clave for a in avisos),
                         ["web.conexion:docker:otra", "web.intruso:docker:tienda:shell", "web.intruso:uid33:conexion,sudo"])

    def test_ignorar(self):
        perl = self.shell(programa="/usr/bin/perl")
        for patron in ("docker:tienda:perl", "docker:*:/usr/bin/perl", "docker:tie*:perl"):
            self.assertEqual(evaluar(perl, ignorar=[patron]), [], patron)
            acceso_web.OPCIONES["ignorar"].tipo.convertir(patron)
        for patron in ("docker:otra:perl", "tienda:perl", "docker:tienda:dash"):
            self.assertEqual(len(evaluar(perl, ignorar=[patron])), 1, patron)


class AccesoWeb(unittest.TestCase):
    def test_una_shell(self):
        [aviso] = evaluar(proceso())
        self.assertEqual((aviso.tipo, aviso.gravedad), ("web.intruso", Gravedad.CRITICO))
        self.assertEqual(aviso.titulo, f"Posible intruso por la web: una shell dentro de {FPM}")
        self.assertEqual(aviso.clave, f"web.intruso:{FPM}:shell")
        self.assertIn("Usuario: www-data. Programa: /usr/bin/dash. Proceso: 2841. Visto a las 12:00.", aviso.cuerpo)
        self.assertIn("sudo ps -o user,lstart,args -p 2841\n", aviso.cuerpo)
        self.assertIn("sudo systemctl stop php8.4-fpm.service", aviso.cuerpo)
        self.assertIn("No borres nada todavía", aviso.cuerpo)

    def test_cada_cosa_por_su_nombre(self):
        for programa, senal, dice in (("/usr/bin/bash", "shell", "una shell"),
                                      ("/usr/bin/python3.13", "shell", "un intérprete (python3.13)"),
                                      ("/usr/bin/nc.openbsd", "shell", "una herramienta de red (nc.openbsd)"),
                                      ("/tmp/bash", "temporal", "un programa en una carpeta temporal"),
                                      ("(nombre raro)", "temporal", "un programa en una carpeta temporal"),
                                      ("/memfd", "borrado", "un programa que ya no está en el disco")):
            with self.subTest(programa=programa):
                self.assertIn(dice, evaluar(proceso(programa, senal))[0].titulo)

    def test_varias_senales_en_un_solo_aviso(self):
        [aviso] = evaluar(proceso(), proceso("/tmp/x", "temporal", 2842), conexion(), fallo())
        self.assertEqual(aviso.gravedad, Gravedad.CRITICO)
        self.assertTrue(aviso.titulo.endswith("y 3 señales más"), aviso.titulo)
        self.assertEqual(aviso.clave, f"web.intruso:{FPM}:conexion,shell,sudo,temporal")
        for trozo in ("/usr/bin/dash", "/tmp/x", "al puerto 4444", "ha probado su", "-p 2841,2842"):
            self.assertIn(trozo, aviso.cuerpo)

    def test_un_aviso_por_servicio(self):
        avisos = evaluar(proceso(), proceso(servicio="nginx.service", pid=9), conexion())
        self.assertEqual(sorted(a.clave for a in avisos),
                         ["web.intruso:nginx.service:conexion,shell", f"web.intruso:{FPM}:conexion,shell"])

    def test_solo_una_conexion_es_urgente(self):
        [aviso] = evaluar(conexion(4444), conexion(5555))
        self.assertEqual((aviso.tipo, aviso.gravedad), ("web.conexion", Gravedad.URGENTE))
        self.assertEqual(aviso.clave, "web.conexion:www-data")
        self.assertIn("a los puertos 4444, 5555", aviso.cuerpo)
        self.assertIn("puertos_normales", aviso.cuerpo)

    def test_sudo_solo_del_usuario_de_la_web(self):
        [aviso] = evaluar(fallo(), fallo(programa="sudo"))
        self.assertEqual((aviso.tipo, aviso.gravedad, aviso.clave),
                         ("web.intruso", Gravedad.CRITICO, "web.intruso:www-data:sudo"))
        self.assertIn("www-data ha probado su y sudo", aviso.titulo)
        self.assertIn("sudo ps -u www-data", aviso.cuerpo)
        self.assertEqual(evaluar(fallo("lab")), [])
        self.assertEqual(evaluar(fallo(), web=()), [])

    def test_sudo_de_una_persona_conectada(self):
        """Una aplicación propia puede correr con la cuenta de quien la lleva: equivocarse no es un ataque."""
        sesion = ({"usuario": "deploy", "servicio": "sshd", "clase": "user", "desde": 0},)
        self.assertEqual(evaluar(fallo("deploy"), web=("deploy",), conectados=sesion), [])
        self.assertEqual(len(evaluar(fallo("deploy"), web=("deploy",))), 1)
        self.assertEqual(len(evaluar(fallo("deploy"), web=("deploy",), conectados=None)), 1)
        self.assertEqual(len(evaluar(fallo(), conectados=sesion)), 1)

    def test_ignorar(self):
        convertir = proceso("/usr/bin/dash")
        self.assertEqual(evaluar(convertir, ignorar=[f"{FPM}:dash"]), [])
        self.assertEqual(evaluar(convertir, ignorar=["php*:/usr/bin/dash"]), [])
        self.assertEqual(len(evaluar(convertir, ignorar=["nginx.service:dash", f"{FPM}:bash"])), 1)
        self.assertEqual(evaluar(proceso("/tmp/ffmpeg", "temporal"), ignorar=[f"{FPM}:/tmp/ffmpeg"]), [])
        # Un nombre suelto solo calla la señal de shell: si no, bastaría con llamar «dash» al programa de /tmp.
        self.assertEqual(len(evaluar(proceso("/tmp/dash", "temporal"), ignorar=[f"{FPM}:dash"])), 1)

    def test_la_opcion_ignorar(self):
        opcion: Opcion = acceso_web.OPCIONES["ignorar"]
        self.assertEqual(opcion.tipo.convertir("php*:dash, app.service:/srv/app/x"), ("php*:dash", "app.service:/srv/app/x"))
        for malo in ("dash", "a b:dash", ":dash", "php:", "php:a b"):
            with self.subTest(malo=malo), self.assertRaises(ValueError):
                opcion.tipo.convertir(malo)

    def test_servicios_que_no_se_pueden_parar_por_su_nombre(self):
        for servicio in ("(nombre raro)", "web@.service"):
            [aviso] = evaluar(proceso(servicio=servicio))
            self.assertNotIn("systemctl stop", aviso.cuerpo)
        [aviso] = evaluar(proceso(servicio="a\\x2db.service"))
        self.assertIn("systemctl stop 'a\\x2db.service'", aviso.cuerpo)

    def test_muchos_procesos_caben(self):
        [aviso] = evaluar(*(proceso(pid=n) for n in range(1, 101)))
        self.assertIn("Y 90 más.", aviso.cuerpo)
        self.assertLess(len(aviso.cuerpo.splitlines()), 40)
        self.assertIn("No borres nada todavía", aviso.cuerpo)

    def test_otros_eventos_no_dicen_nada(self):
        self.assertEqual(evaluar(Evento("sistema.apt", AHORA, "x", {"ultima": "x"})), [])


if __name__ == "__main__":
    unittest.main()
