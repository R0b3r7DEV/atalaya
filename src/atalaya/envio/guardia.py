"""La guardia: el correo que sale cuando paran Atalaya o se apaga el servidor (ADR 0022).

atalaya-guardia.service está atada a los temporizadores. Al parar uno, systemd la para a ella antes, y su ExecStop=
lanza «atalaya despedir», que pregunta a systemd qué está pasando.
"""

from typing import Callable

from atalaya.nucleo import systemd

from . import pasada

UNIDAD = "atalaya-guardia.service"
TEMPORIZADORES = ("recoger", "sistema", "procesos", "analizar")
REINICIO = ("reboot.target", "kexec.target", "soft-reboot.target")
APAGADO = ("poweroff.target", "halt.target")
ESPERA = 5  # segundos a que acabe un envío en marcha; systemd da 20 para todo


def motivo(trabajos: "dict[str, str] | None") -> "tuple[str, tuple[str, ...]]":
    """«reinicio», «apagado», «parada» o vacío si no hay nada que contar, y los temporizadores que se están parando.

    Vacío solo si todo lo de Atalaya va a volver: es lo que hace el paquete al actualizarse. Si no se sabe qué pasa,
    es una parada: mejor un correo de más que callarse.
    """
    trabajos = trabajos or {}
    for nombre, destinos in (("reinicio", REINICIO), ("apagado", APAGADO)):
        if any(trabajos.get(destino) == "start" for destino in destinos):
            return nombre, ()
    parados = tuple(t for t in TEMPORIZADORES if trabajos.get(f"atalaya-{t}.timer") == "stop")
    if not parados and trabajos.get(UNIDAD) == "restart":
        return "", ()
    return "parada", parados


def despedir(carpeta_config: str, datos: str, clave: str, *, trabajos: Callable = systemd.trabajos,
             **opciones) -> pasada.Resumen:
    """Lo que hace la guardia al pararse. Lanza lo mismo que «pasada.pasada»."""
    que, temporizadores = motivo(trabajos())
    if not que:
        return pasada.Resumen()
    return pasada.despedir(que, temporizadores, carpeta_config, datos, clave, espera=ESPERA, **opciones)
