"""«sudo atalaya probar-correo» y «probar-latido»: lanzan la unidad de verdad y dicen si ha funcionado (ADR 0021, 0022).

Hace el camino de verdad, con la unidad, su usuario y su clave: si la prueba llega, los avisos también llegan. Root
no lee la clave ni habla con la red. El mensaje se crea en recogida/, que es de root, y se mueve a salida/ con dir_fd:
en la compartida no se abre nada por nombre.
"""

import os
import pwd
import subprocess
import time
from datetime import datetime, timezone
from typing import Callable

from atalaya.analizador import salida
from atalaya.nucleo import mensajes
from atalaya.nucleo.contratos import Aviso, Gravedad

from . import buzon, consulta, guardia, pasada

INTENTOS = 3
PAUSA = 4           # segundos entre intentos: systemd deja arrancar una unidad 5 veces cada 10 segundos
TIEMPO = 330        # la unidad tiene 5 minutos
SYSTEMCTL = "/usr/bin/systemctl"
LATIDO = "atalaya-latido"
SECCION = """Falta la sección [salida.correo]. En /etc/atalaya/conf.d/correo.conf, por ejemplo:
  [salida.correo]
  servidor = smtp.ejemplo.org:465
  usuario = avisos@ejemplo.org
  de = avisos@ejemplo.org
  para = tu@ejemplo.org"""


def _lanzar(orden: str = "start", unidad: str = consulta.UNIDAD) -> None:
    """Espera a que systemd acabe. Si va mal no se mira aquí: lo dice lo que la unidad deja apuntado, o comprobar."""
    try:
        subprocess.run([SYSTEMCTL, orden, unidad], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=TIEMPO, check=False, env={"PATH": "/usr/bin:/bin"})
    except (OSError, subprocess.TimeoutExpired):
        pass


def _renovar() -> None:
    """La guardia vuelve a arrancar con la clave de ahora: la que tenía cargada puede ser la vieja (ADR 0022)."""
    _lanzar("restart", guardia.UNIDAD)


def _dejar(datos: str, servidor: str, ahora: datetime, dueno: int, dueno_mensajes: int) -> "tuple[int, str]":
    """El descriptor de salida/ y el nombre del mensaje. Lanza FicheroInseguro si alguna carpeta no es la que toca."""
    aviso = Aviso("atalaya.prueba", Gravedad.PARTE, "Prueba del correo de Atalaya",
                  "Si lees esto, los avisos de este servidor te llegan.\nNo ha pasado nada: la ha pedido root con "
                  "«atalaya probar-correo».", "envio")
    propia_fd = salida.comprobar(os.path.join(datos, "recogida"), dueno)
    try:
        salida_fd = salida.comprobar(os.path.join(datos, "salida"), dueno_mensajes)
        try:
            nombre = salida.poner(propia_fd, salida_fd, mensajes.crear(aviso, "prueba", ahora, servidor), ahora,
                                  dueno_mensajes)
        except BaseException:
            os.close(salida_fd)
            raise
        return salida_fd, nombre
    finally:
        os.close(propia_fd)


def probar(datos: str, *, preguntar: "Callable[[], consulta.Respuesta | None]", lanzar: "Callable[[], None]" = _lanzar,
           clave: str = consulta.CLAVE, dueno: int = 0, dueno_mensajes: "int | None" = None,
           ahora: "datetime | None" = None, pausa: float = PAUSA, renovar: "Callable[[], None]" = _renovar) -> "tuple[list[str], int]":
    """Lo que se enseña y el código: 0 ha salido, 1 no ha salido (o no a todos) y 2 si falta algo antes de probar."""
    respuesta = preguntar()
    if respuesta is None:
        return ["No se ha podido leer la configuración como el usuario atalaya-envio: lanza atalaya comprobar."], 2
    if respuesta.errores:
        return ["La configuración tiene errores:"] + ["  - " + e for e in respuesta.errores], 2
    faltan = [] if respuesta.salida else SECCION.splitlines()
    problema = consulta.problema_de_clave(clave, dueno)
    if faltan or problema:
        return faltan + ([problema] if problema else []), 2

    ahora = ahora or datetime.now(timezone.utc).astimezone()
    if dueno_mensajes is None:
        dueno_mensajes = pwd.getpwnam(pasada.ANALIZADOR).pw_uid
    salida_fd, nombre = _dejar(datos, respuesta.servidor, ahora, dueno, dueno_mensajes)
    try:
        for intento in range(INTENTOS):
            # Una pasada que ya estaba en marcha puede haber leído la carpeta antes de que llegara el mensaje.
            if intento:
                time.sleep(pausa)
            lanzar()
            if nombre not in os.listdir(salida_fd):
                break
        else:
            buzon.borrar(salida_fd, [nombre])  # que no salga horas después, cuando ya nadie la espera
            return [f"El envío no ha recogido la prueba. Mira por qué: journalctl -u {consulta.UNIDAD}"], 1
    finally:
        os.close(salida_fd)

    despues = preguntar()
    if despues is None:
        return ["No se ha podido leer si ha salido: lanza atalaya comprobar."], 1
    error = despues.estado["error"]
    if nombre not in despues.estado["pruebas"]:
        return ["No ha salido: " + (error or f"mira journalctl -u {consulta.UNIDAD}")], 1
    renovar()
    lineas = ["Ha salido el correo de prueba" + (" para " + ", ".join(respuesta.para) if respuesta.para else "") + ".",
              "Si no lo ves en unos minutos, busca en el correo no deseado y márcalo como bueno."]
    return (lineas + ["Pero " + error], 1) if error else (lineas, 0)


def probar_latido(*, preguntar: "Callable[[], consulta.Respuesta | None]",
                  lanzar: "Callable[[], None]" = lambda: _lanzar("start", f"{LATIDO}.service"),
                  arrancar: "Callable[[], None]" = lambda: _lanzar("start", f"{LATIDO}.timer"),
                  direccion: str = consulta.DIRECCION, dueno: int = 0,
                  ahora: "int | None" = None) -> "tuple[list[str], int]":
    """Lo mismo que «probar», con el latido. Si ha ido bien, lo deja en marcha."""
    problema = consulta.problema_de_clave(direccion, dueno, "la dirección del latido")
    if problema:
        return [problema, "La da el servicio que vigila desde fuera: cómo crearla, en docs/latido.md."], 2
    empezado = int(time.time()) if ahora is None else ahora
    lanzar()
    respuesta = preguntar()
    if respuesta is None:
        return ["No se ha podido leer si ha latido: lanza atalaya comprobar."], 1
    estado = respuesta.latido
    if estado["intento"] < empezado:
        return [f"El latido no ha llegado a lanzarse. Mira por qué: journalctl -u {LATIDO}.service"], 1
    if estado["motivo"]:
        return ["No ha latido: " + estado["motivo"]], 1
    arrancar()
    return ["Ha latido. El servicio contesta: " + (estado["respuesta"] or "(nada)"),
            "Desde ahora, una vez por minuto. Mira en la página del servicio que ha llegado."], 0
