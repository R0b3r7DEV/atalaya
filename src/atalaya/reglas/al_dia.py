"""Al día: avisa si el servidor no tiene puestos los parches de seguridad, si no puede descargarlos, si las
actualizaciones automáticas están apagadas, si hace falta reiniciar, si hay servicios que siguen usando una librería
vieja tras el parche o si la versión del sistema se queda sin soporte (ADR 0018).

Es el único aviso que llega antes del ataque: la mayoría entran por un fallo que ya tenía parche. Cada aviso es
URGENTE, con su propio cupo, y dice qué hacer con las órdenes exactas, para quien no sabe que tenía que mirarlo.
Llega en cuanto se ve el problema y, si sigue igual, se recuerda una vez por semana (no en cada pasada: el ruido hace
que se ignoren también los avisos de ataques). El parte diario lo dice siempre.
"""

import re
from typing import Iterable, Iterator

from atalaya.nucleo.config import Booleano, Entero, Opcion
from atalaya.nucleo.contratos import API, Aviso, Contexto, Evento, Gravedad  # noqa: F401 - API es del contrato

NOMBRE = "al_dia"
OPCIONES = {
    "dias_seguridad": Opcion(
        Entero(0, 60), "2",
        "Días con parches de seguridad sin instalar a partir de los que se avisa. Con actualizaciones automáticas, "
        "un parche puede pasar unas horas pendiente: con 2 días no avisa si todo funciona.",
    ),
    "dias_lista": Opcion(
        Entero(1, 90), "7", "Días sin una lista de seguridad nueva (apt update no llega) a partir de los que se avisa."
    ),
    "dias_reinicio": Opcion(Entero(0, 90), "7", "Días con un reinicio pendiente a partir de los que se avisa."),
    "dias_servicios": Opcion(
        Entero(0, 90), "1",
        "Días con servicios que siguen usando librerías ya actualizadas a partir de los que se avisa.",
    ),
    "automaticas": Opcion(
        Booleano(), "sí", "Si es «sí», avisa si las actualizaciones automáticas están apagadas."
    ),
    "dias_soporte": Opcion(
        Entero(0, 730), "90", "Días antes del fin del soporte de la versión del sistema en los que empieza a avisar."
    ),
}
SEMANA = 7 * 86400
TIPO = "sistema.actualizaciones"
ACTUALIZAR = "Para ponerlos ahora: sudo apt update && sudo apt upgrade"
AUTOMATICAS = (
    "Para que se pongan solos cada día: sudo apt install unattended-upgrades && "
    "sudo dpkg-reconfigure -plow unattended-upgrades (y contesta «Sí»)."
)


def _dias(n: int) -> str:
    return "1 día" if n == 1 else f"{n} días"


def _aviso(evento: Evento, que: str, titulo: str, clave: str, *lineas: str) -> Aviso:
    cuerpo = "\n".join([f"Hora: {evento.momento.isoformat(timespec='seconds')}", *lineas])
    return Aviso(tipo=TIPO, gravedad=Gravedad.URGENTE, titulo=titulo, cuerpo=cuerpo, clave=f"{TIPO}:{clave}",
                 grupo=f"{TIPO}:{que}", repetir=SEMANA)


def _seguridad(evento: Evento, datos, opciones: dict) -> Iterator[Aviso]:
    seguridad, dias = datos.get("seguridad"), datos.get("seguridad_dias")
    if not isinstance(seguridad, int) or not isinstance(dias, int) or seguridad <= 0:
        return
    if dias < opciones["dias_seguridad"]:
        return
    cuantas = "1 actualización de seguridad" if seguridad == 1 else f"{seguridad} actualizaciones de seguridad"
    lineas = [
        "Son parches de fallos ya conocidos y publicados: los atacantes los buscan, también de forma automática.",
        ACTUALIZAR,
    ]
    if datos.get("automaticas") == "activas":
        lineas.append("Las actualizaciones automáticas están activadas, pero no las están poniendo: mira "
                      "/var/log/unattended-upgrades/unattended-upgrades.log.")
    elif datos.get("automaticas") in ("apagadas", "sin-instalar"):
        lineas.append(AUTOMATICAS)
    yield _aviso(evento, "seguridad", f"Hay {cuantas} sin instalar desde hace {_dias(dias)}",
                 f"seguridad:{datos.get('seguridad_desde', '?')}", *lineas)


def _lista(evento: Evento, datos, opciones: dict) -> Iterator[Aviso]:
    dias = datos.get("lista_dias")
    if not isinstance(dias, int):
        return
    if dias < 0:
        yield _aviso(
            evento, "lista", "El servidor no tiene ninguna fuente de parches de seguridad", "lista:sin-fuente",
            "En la configuración de apt no hay ningún repositorio de seguridad: aunque se actualice, no le llegan "
            "los parches de seguridad.",
            "Comprueba los ficheros de /etc/apt/sources.list.d/ (o /etc/apt/sources.list): tiene que haber uno "
            "con «-security», como en una instalación nueva del sistema.",
        )
    elif dias >= opciones["dias_lista"]:
        yield _aviso(
            evento, "lista", f"El servidor no descarga la lista de parches de seguridad desde hace {_dias(dias)}",
            "lista:vieja",
            "Sin una lista nueva, el servidor no se entera de los parches que salen, y parecerá que está al día "
            "aunque no lo esté.",
            "Prueba «sudo apt update» y mira el error: suele ser un repositorio que ya no existe, el DNS o un "
            "cortafuegos que no deja salir.",
        )


def _automaticas(evento: Evento, datos, opciones: dict) -> Iterator[Aviso]:
    modo = datos.get("automaticas")
    if not opciones["automaticas"] or modo not in ("apagadas", "sin-instalar"):
        return
    explicacion = (
        "No está instalado unattended-upgrades, el programa que pone solos los parches de seguridad."
        if modo == "sin-instalar" else
        "unattended-upgrades está instalado, pero apagado: los parches de seguridad no se ponen solos."
    )
    yield _aviso(
        evento, "automaticas", "Las actualizaciones automáticas de seguridad están apagadas", f"automaticas:{modo}",
        explicacion, "Sin ellas, cada parche espera a que alguien entre a ponerlo.", AUTOMATICAS,
        "Si las apagaste a propósito, este aviso se calla con «automaticas = no» en [regla.al_dia].",
    )


def _reinicio(evento: Evento, datos, opciones: dict) -> Iterator[Aviso]:
    dias, nucleo = datos.get("reinicio_dias"), datos.get("nucleo")
    if not isinstance(dias, int) or dias < opciones["dias_reinicio"]:
        return
    if isinstance(nucleo, str) and nucleo:
        titulo = f"Hace falta reiniciar: el núcleo {nucleo} lleva {_dias(dias)} instalado sin usarse"
        explicacion = "El núcleo de Linux nuevo trae parches, pero no se usa hasta que el servidor se reinicia."
    else:
        titulo = f"Hace falta reiniciar el servidor desde hace {_dias(dias)}"
        explicacion = "Una actualización pide reiniciar para que sus parches se usen (/run/reboot-required)."
    yield _aviso(
        evento, "reinicio", titulo, f"reinicio:{nucleo or 'sistema'}", explicacion,
        "Reinicia en un momento tranquilo: sudo reboot. Antes, mira que los servicios arrancan solos al encender.",
    )


REINICIAR_TODO = ("systemd", "dbus.service", "dbus-broker.service", "systemd-logind.service")


def _servicios(evento: Evento, datos, opciones: dict) -> Iterator[Aviso]:
    cuantos, dias = datos.get("cuantos"), datos.get("dias")
    if not isinstance(cuantos, int) or cuantos <= 0 or not isinstance(dias, int) or dias < opciones["dias_servicios"]:
        return
    servicios, ficheros = str(datos.get("servicios", "")), str(datos.get("ficheros", ""))
    # En la orden solo van nombres sin nada que el intérprete de órdenes pueda entender de otra forma. Una plantilla
    # («autossh@.service», lo que queda de una instancia con una IP) se reinicia con todas sus instancias.
    nombres = []
    for nombre in servicios.split(", "):
        if re.fullmatch(r"[A-Za-z0-9_.:-]{1,100}@\.service", nombre):
            nombres.append(f"'{nombre[:-len('.service')]}*.service'")
        elif re.fullmatch(r"[A-Za-z0-9_.:-]{1,100}(@[A-Za-z0-9_.:-]{1,100})?\.service", nombre):
            nombres.append(nombre)
    if cuantos == 1:
        titulo = f"{servicios} sigue usando una versión vieja de {ficheros} tras actualizar"
    else:
        titulo = f"{cuantos} servicios siguen usando librerías viejas tras actualizar"
    lineas = [
        f"Servicios: {servicios}.", f"Librerías o programas ya actualizados: {ficheros}.",
        "El parche está instalado, pero estos servicios lo cargaron antes y siguen con la versión vieja, la que tiene "
        "el fallo, hasta que se reinician.",
    ]
    todos = servicios.split(", ")
    if any(nombre in REINICIAR_TODO for nombre in todos) or servicios.endswith(" más") or len(nombres) < len(todos):
        lineas.append("Lo más sencillo es reiniciar el servidor en un momento tranquilo: sudo reboot")
    else:
        lineas.append("Para que usen la versión nueva: sudo systemctl restart " + " ".join(nombres))
        lineas.append("(o reinicia el servidor en un momento tranquilo: sudo reboot).")
    titulo = titulo if len(titulo) <= 120 else f"{cuantos} servicio(s) siguen usando librerías viejas tras actualizar"
    yield _aviso(evento, "servicios", titulo, f"servicios:{datos.get('desde', '?')}", *lineas)


def _soporte(evento: Evento, datos, opciones: dict) -> Iterator[Aviso]:
    fin, dias, sistema = datos.get("soporte"), datos.get("soporte_dias"), datos.get("sistema") or "Esta versión"
    if not isinstance(fin, str) or not isinstance(dias, int) or dias > opciones["dias_soporte"]:
        return
    if dias < 0:
        titulo = f"{sistema} no tiene soporte desde el {fin}"
        explicacion = "Ya no recibe parches de seguridad: cada fallo nuevo que se descubra se queda abierto."
    else:
        titulo = f"{sistema} se queda sin soporte el {fin} (dentro de {_dias(dias)})"
        explicacion = "Desde ese día no recibirá parches de seguridad. Hay que pasar a la versión siguiente antes."
    yield _aviso(
        evento, "soporte", titulo, f"soporte:{fin}", explicacion,
        "Prepara la actualización a la versión nueva del sistema con tiempo: haz una copia de seguridad y pruébala "
        "antes en otra máquina si puedes.",
    )


def evaluar(eventos: Iterable[Evento], opciones: dict, contexto: Contexto) -> Iterator[Aviso]:
    ultimo, servicios = None, None
    for evento in eventos:  # de cada uno, solo cuenta lo último que se sabe
        if evento.tipo == TIPO:
            ultimo = evento
        elif evento.tipo == "sistema.servicios_viejos":
            servicios = evento
    if ultimo is not None:
        for comprobar in (_seguridad, _lista, _automaticas, _reinicio, _soporte):
            yield from comprobar(ultimo, ultimo.datos, opciones)
    if servicios is not None:
        yield from _servicios(servicios, servicios.datos, opciones)
