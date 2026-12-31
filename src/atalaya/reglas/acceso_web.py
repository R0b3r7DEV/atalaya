"""Alguien ha entrado por la web (ADR 0023).

Quien aprovecha un fallo de la web ejecuta órdenes con su usuario. Se ve en cuatro cosas: una shell dentro del servicio
web, un programa que corre desde una carpeta temporal o ya borrado, un intento fallido de sudo o su, y una conexión a un
puerto raro de internet. Las tres primeras son CRITICO: una web sana no las hace. La conexión sola es URGENTE, porque hay
aplicaciones que usan sus propios puertos.

Todo lo de un servicio en una pasada sale en un solo aviso. La clave lleva el servicio y las señales, no el número del
proceso: una shell nueva cada minuto no manda un correo cada minuto.
"""

import fnmatch
import os
import re
import shlex
from typing import Iterable, Iterator

from atalaya.nucleo.config import Lista, Opcion, Texto
from atalaya.nucleo.contratos import API, Aviso, Contexto, Evento, Gravedad  # noqa: F401 - API es del contrato

NOMBRE = "acceso_web"
OPCIONES = {
    "ignorar": Opcion(
        Lista(Texto(300, r"[A-Za-z0-9@._:\\*-]{1,108}:/?[A-Za-z0-9._+/*-]{1,150}", "php8.4-fpm.service:dash")), "",
        "Programas normales en un servicio web, como servicio:programa (con *): el programa, por su nombre o con su "
        "ruta. Uno de una carpeta temporal, siempre con su ruta.",
    ),
}
MAXIMO_LINEAS = 10
_INTERPRETE = re.compile(r"(?:python|perl|ruby)[0-9.]*")
_RED = re.compile(r"nc|nc\..*|ncat|socat|telnet")
_ORDEN = ("shell", "temporal", "borrado", "sudo", "conexion")
_POR_QUE = {
    "shell": "Un servidor web no deja una shell ni un intérprete abiertos. Lo más probable es que alguien esté ejecutando "
             "órdenes por un fallo de la web.",
    "temporal": "Una web no ejecuta programas de una carpeta temporal. Es donde un atacante deja sus herramientas.",
    "borrado": "Borrar un programa mientras corre es una forma de esconderlo.",
    "sudo": "El usuario de la web no tiene por qué usar sudo ni su: es lo que prueba un atacante para llegar a root.",
    "conexion": "Las shells inversas y los programas de control remoto usan conexiones así.",
}


def _dato(evento: Evento, campo: str) -> str:
    return str(evento.datos.get(campo, "?"))


def describir(evento: Evento) -> str:
    """Qué es un web.proceso, sin decir dónde. También lo usa la regla cadena."""
    senal, nombre = _dato(evento, "senal"), os.path.basename(_dato(evento, "programa"))
    if senal == "temporal":
        return "un programa en una carpeta temporal"
    if senal == "borrado":
        return "un programa que ya no está en el disco"
    if _INTERPRETE.fullmatch(nombre):
        return f"un intérprete ({nombre})"
    return f"una herramienta de red ({nombre})" if _RED.fullmatch(nombre) else "una shell"


def donde(evento: Evento) -> str:
    servicio = _dato(evento, "servicio")
    return "un servicio web" if servicio.startswith("(") else servicio


def _ignorado(evento: Evento, patrones: Iterable[str]) -> bool:
    programa = _dato(evento, "programa")
    for patron in patrones:
        servicio, _, cual = patron.rpartition(":")
        # Un nombre sin ruta solo vale para las shells: si no, bastaría con llamar «dash» a un programa de /tmp.
        valor = programa if "/" in cual else os.path.basename(programa) if _dato(evento, "senal") == "shell" else ""
        if fnmatch.fnmatchcase(_dato(evento, "servicio"), servicio) and fnmatch.fnmatchcase(valor, cual) and valor:
            return True
    return False


def _unicos(valores: Iterable) -> list:
    return list(dict.fromkeys(valores))


def _probado(fallos: "list[Evento]") -> str:
    return f"{_dato(fallos[0], 'usuario')} ha probado {' y '.join(_unicos(_dato(f, 'programa') for f in fallos))}"


def _intruso(procesos: "list[Evento]", fallos: "list[Evento]", conexiones: "list[Evento]") -> Aviso:
    senales = {_dato(p, "senal") for p in procesos}
    senales |= {nombre for nombre, eventos in (("sudo", fallos), ("conexion", conexiones)) if eventos}
    procesos = sorted(procesos, key=lambda p: (*_ORDEN, _dato(p, "senal")).index(_dato(p, "senal")))
    cuerpo = []
    for p in procesos[:MAXIMO_LINEAS]:
        cuerpo.append(f"Usuario: {_dato(p, 'usuario')}. Programa: {_dato(p, 'programa')}. Proceso: {_dato(p, 'pid')}. "
                      f"Visto a las {p.momento.strftime('%H:%M')}.")
    if len(procesos) > MAXIMO_LINEAS:
        cuerpo.append(f"Y {len(procesos) - MAXIMO_LINEAS} más.")
    if fallos:
        cuerpo.append(f"A las {fallos[0].momento.strftime('%H:%M')}, {_probado(fallos)}, y no le han dejado.")
    if conexiones:
        cuerpo.append(_conectado(conexiones))
    cuerpo += [_POR_QUE[senal] for senal in _ORDEN if senal in senales]
    cuerpo.append("Qué hacer ya:")
    if procesos:
        que, sitio, servicio = describir(procesos[0]), donde(procesos[0]), _dato(procesos[0], "servicio")
        titulo = f"Posible intruso por la web: {que} dentro de {sitio}"
        pids = ",".join(_unicos(_dato(p, "pid") for p in procesos[:MAXIMO_LINEAS]))
        cuerpo.append(f"- Mira qué es: sudo ps -o user,lstart,args -p {pids}")
        if servicio.startswith("(") or "@." in servicio:  # sin su nombre de verdad no hay orden que copiar
            cuerpo.append("- Corta el acceso: para ese servicio web (la web dejará de funcionar)")
        else:
            cuerpo.append(f"- Corta el acceso: sudo systemctl stop {shlex.quote(servicio)} (la web dejará de funcionar)")
        cual = servicio
    else:
        cual = _dato(fallos[0], "usuario")
        titulo = f"Posible intruso por la web: {_probado(fallos)}"
        cuerpo.append(f"- Mira qué está haciendo: sudo ps -u {shlex.quote(cual)} -o pid,lstart,args")
        cuerpo.append("- Corta el acceso: para el servidor web (la web dejará de funcionar)")
    cuerpo.append("- No borres nada todavía: los ficheros y los registros dicen por dónde ha entrado.")
    if len(senales) > 1:
        titulo += f" y {len(senales) - 1} {'señal' if len(senales) == 2 else 'señales'} más"
    return Aviso(tipo="web.intruso", gravedad=Gravedad.CRITICO, titulo=titulo, cuerpo="\n".join(cuerpo),
                 clave=f"web.intruso:{cual}:{','.join(sorted(senales))}")


def _conectado(conexiones: "list[Evento]") -> str:
    puertos = _unicos(_dato(c, "puerto") for c in conexiones)[:MAXIMO_LINEAS]
    return (f"{_dato(conexiones[0], 'usuario')} está conectado a una dirección de internet, "
            f"{'al puerto' if len(puertos) == 1 else 'a los puertos'} {', '.join(puertos)}.")


def _conexion(conexiones: "list[Evento]") -> Aviso:
    usuario = _dato(conexiones[0], "usuario")
    return Aviso(
        tipo="web.conexion", gravedad=Gravedad.URGENTE,
        titulo=f"El usuario de la web, {usuario}, está conectado a un puerto raro de internet",
        cuerpo="\n".join([
            f"Hora: {conexiones[0].momento.isoformat(timespec='seconds')}", _conectado(conexiones), _POR_QUE["conexion"],
            "Mira qué programa es: sudo ss -tnp",
            "Si es de tu aplicación, añade el puerto a puertos_normales, en la sección [web].",
        ]),
        clave=f"web.conexion:{usuario}",
    )


def evaluar(eventos: Iterable[Evento], opciones: dict, contexto: Contexto) -> Iterator[Aviso]:
    servicios: "dict[str, list[Evento]]" = {}
    fallos: "dict[str, list[Evento]]" = {}
    conexiones: "dict[str, list[Evento]]" = {}
    # Una aplicación propia puede correr con la cuenta de una persona: si está conectada, el fallo de sudo es suyo.
    sospechosos = contexto.usuarios_web - {str(s.get("usuario")) for s in contexto.conectados or ()}
    for evento in eventos:
        if evento.tipo == "web.proceso" and not _ignorado(evento, opciones["ignorar"]):
            servicios.setdefault(_dato(evento, "servicio"), []).append(evento)
        elif evento.tipo == "sudo.fallo" and _dato(evento, "usuario") in sospechosos:
            fallos.setdefault(_dato(evento, "usuario"), []).append(evento)
        elif evento.tipo == "web.conexion":
            conexiones.setdefault(_dato(evento, "usuario"), []).append(evento)
    contados = set()
    for procesos in servicios.values():
        usuarios = _unicos(_dato(p, "usuario") for p in procesos)
        contados.update(usuarios)
        yield _intruso(procesos, [f for u in usuarios for f in fallos.get(u, [])],
                       [c for u in usuarios for c in conexiones.get(u, [])])
    for usuario, suyos in fallos.items():
        if usuario not in contados:
            contados.add(usuario)
            yield _intruso([], suyos, conexiones.get(usuario, []))
    for usuario, suyas in conexiones.items():
        if usuario not in contados:
            yield _conexion(suyas)
