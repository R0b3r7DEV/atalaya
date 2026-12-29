"""Recursos: avisa si un disco se llena o si la CPU lleva un rato trabajando mucho más de lo que puede (ADR 0011).

Un disco lleno deja al servidor sin registros (y a Atalaya sin nada que leer): es también lo que busca quien inunda
los registros para tapar lo que hace. Una carga alta durante 15 minutos seguidos es la señal típica de un minero de
criptomonedas metido en el servidor. Los dos son URGENTE: con cupo y sin repetirse antes de «repetir_tras» (R7).
"""

from typing import Iterable, Iterator

from atalaya.nucleo.config import Entero, Opcion
from atalaya.nucleo.contratos import API, Aviso, Contexto, Evento, Gravedad  # noqa: F401 - API es del contrato

NOMBRE = "recursos"
OPCIONES = {
    "umbral_disco": Opcion(Entero(50, 100), "90", "Uso de un disco, en %, a partir del que se avisa."),
    "umbral_inodos": Opcion(Entero(50, 100), "90", "Inodos usados de un disco, en %, a partir de los que se avisa."),
    "umbral_carga": Opcion(
        Entero(50, 10000), "200",
        "Carga media de 15 minutos, en % de los núcleos (100 = todos ocupados), a partir de la que se avisa.",
    ),
}


def evaluar(eventos: Iterable[Evento], opciones: dict, contexto: Contexto) -> Iterator[Aviso]:
    # De cada disco y de la carga, solo la última medida de la pasada.
    discos: dict[str, Evento] = {}
    carga: "Evento | None" = None
    for evento in eventos:
        if evento.tipo == "recursos.disco":
            discos[str(evento.datos.get("punto", "?"))] = evento
        elif evento.tipo == "recursos.carga":
            carga = evento
    for punto, evento in sorted(discos.items()):
        uso, inodos = evento.datos.get("uso"), evento.datos.get("inodos")
        hora = f"Hora: {evento.momento.isoformat(timespec='seconds')}"
        if isinstance(uso, int) and uso >= opciones["umbral_disco"]:
            yield Aviso(
                tipo="recursos.disco",
                gravedad=Gravedad.URGENTE,
                titulo=f"El disco {punto} está al {uso} %",
                # La orden no lleva el punto de montaje: su nombre puede venir de la etiqueta de un USB, y quien
                # copie la orden tal cual ejecutaría lo que lleve dentro.
                cuerpo=f"{hora}\nSi se llena, el servidor deja de guardar registros y Atalaya se queda ciega.\n"
                       "Mira qué ocupa más con «du -xh --max-depth=1» en ese disco. Si son registros que crecen muy "
                       "deprisa, puede ser alguien que los inunda.",
                clave=f"recursos.disco:{punto}",
            )
        if isinstance(inodos, int) and inodos >= opciones["umbral_inodos"]:
            yield Aviso(
                tipo="recursos.disco",
                gravedad=Gravedad.URGENTE,
                titulo=f"El disco {punto} tiene el {inodos} % de los inodos usados",
                cuerpo=f"{hora}\nSin inodos no se pueden crear ficheros aunque quede espacio. Suelen ser millones de "
                       "ficheros pequeños (sesiones, colas de correo, cachés).",
                clave=f"recursos.inodos:{punto}",
            )
    if carga is not None:
        valor, nucleos = carga.datos.get("carga"), carga.datos.get("nucleos")
        if isinstance(valor, int) and valor >= opciones["umbral_carga"]:
            yield Aviso(
                tipo="recursos.carga",
                gravedad=Gravedad.URGENTE,
                titulo=f"La CPU lleva 15 minutos al {valor} %",
                cuerpo=f"Hora: {carga.momento.isoformat(timespec='seconds')}\nNúcleos: {nucleos}. Es la media de "
                       "15 minutos: no es un pico.\nMira qué la usa: top -o %CPU. Un proceso desconocido que no "
                       "para puede ser un minero de criptomonedas.",
                clave="recursos.carga",
            )
