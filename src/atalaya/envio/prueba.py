"""«sudo atalaya probar-correo»: deja un mensaje de prueba, lanza el envío y dice si ha salido (ADR 0021).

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

from . import buzon, consulta, pasada

INTENTOS = 3
PAUSA = 4           # segundos entre intentos: systemd deja arrancar una unidad 5 veces cada 10 segundos
TIEMPO = 330        # la unidad tiene 5 minutos
SYSTEMCTL = "/usr/bin/systemctl"
SECCION = """Falta la sección [salida.correo]. En /etc/atalaya/conf.d/correo.conf, por ejemplo:
  [salida.correo]
  servidor = smtp.ejemplo.org:465
  usuario = avisos@ejemplo.org
  de = avisos@ejemplo.org
  para = tu@ejemplo.org"""


def _lanzar() -> None:
    """Espera a que la unidad acabe. Si va mal no se mira aquí: lo dice lo que el envío deja apuntado."""
    try:
        subprocess.run([SYSTEMCTL, "start", consulta.UNIDAD], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=TIEMPO, check=False, env={"PATH": "/usr/bin:/bin"})
    except (OSError, subprocess.TimeoutExpired):
        pass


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
           ahora: "datetime | None" = None, pausa: float = PAUSA) -> "tuple[list[str], int]":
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
    lineas = ["Ha salido el correo de prueba" + (" para " + ", ".join(respuesta.para) if respuesta.para else "") + ".",
              "Si no lo ves en unos minutos, busca en el correo no deseado y márcalo como bueno."]
    return (lineas + ["Pero " + error], 1) if error else (lineas, 0)
