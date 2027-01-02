"""Los eventos recientes que ven todas las reglas (ADR 0020).

El analizador guarda en el estado los eventos de los tipos de RECIENTES de la última hora, como mucho MAXIMO. Al
leerlos se vuelven a crear con Evento(...), que los valida otra vez: un estado tocado a mano no mete nada que no
cumpla el contrato (una IP, un tipo inventado, un campo de otro tipo). Lo que no valida se descarta sin más.

De lo que un usuario puede repetir cuanto quiera (entrar, crear unidades suyas) solo se guarda lo último de cada uno:
su ruido no puede echar las entradas de los demás.
"""

from datetime import datetime

from atalaya.nucleo.contratos import RECIENTES, ContratoRoto, Evento
from atalaya.nucleo.rutas import en_masa

VENTANA = 3600  # segundos que se recuerda un evento
FUTURO = 300    # un evento con un momento más adelantado que esto respecto a «ahora» no vale
MAXIMO = 1000
MAXIMO_DE_UNO = 100  # de una misma cuenta (sus entradas y sesiones) o de una carpeta en la que puede crear lo que quiera


def _dentro(momento: datetime, ahora: datetime) -> bool:
    return -FUTURO <= (ahora - momento).total_seconds() <= VENTANA


def _rehacer(crudo: object) -> "Evento | None":
    if not isinstance(crudo, list) or len(crudo) != 5:
        return None
    tipo, momento, fuente, datos, pais = crudo
    if tipo not in RECIENTES or not isinstance(momento, str) or not isinstance(fuente, str):
        return None
    if not isinstance(datos, dict) or not isinstance(pais, str):
        return None
    try:
        return Evento(tipo, datetime.fromisoformat(momento), fuente[:50], datos, pais)
    except (ValueError, TypeError, ContratoRoto):
        return None


def _de_quien(evento: Evento) -> "str | None":
    if evento.tipo in ("ssh.entrada", "sistema.sesion"):
        return f"{evento.tipo}:{evento.datos.get('usuario')}"
    if evento.tipo in ("sudo.fallo", "web.conexion", "web.proceso"):
        return f"{evento.tipo}:{evento.datos.get('servicio', evento.datos.get('usuario'))}"
    if evento.tipo in ("web.fichero", "sistema.docker"):  # quien usa Docker publica y retira lo que quiere
        return evento.tipo
    return en_masa(str(evento.datos.get("ruta", "")))


def _sin_ruido(eventos: "list[Evento]") -> "list[Evento]":
    """Los eventos (de viejo a nuevo) con, como mucho, los MAXIMO_DE_UNO últimos de cada uno."""
    cuantos: "dict[str, int]" = {}
    quedan = []
    for evento in reversed(eventos):
        quien = _de_quien(evento)
        if quien is not None:
            cuantos[quien] = cuantos.get(quien, 0) + 1
            if cuantos[quien] > MAXIMO_DE_UNO:
                continue
        quedan.append(evento)
    return quedan[::-1]


def cargar(estado: dict, ahora: datetime) -> "tuple[Evento, ...]":
    """Los eventos recientes guardados, válidos y dentro de la ventana, de más viejo a más nuevo."""
    crudos = estado.get("eventos_recientes")
    if not isinstance(crudos, list):
        return ()
    eventos = []
    for crudo in crudos[-MAXIMO:]:
        evento = _rehacer(crudo)
        if evento is not None and _dentro(evento.momento, ahora):
            eventos.append(evento)
    return tuple(sorted(eventos, key=lambda e: e.momento))


def guardar(estado: dict, previos: "tuple[Evento, ...]", nuevos: "list[Evento]", ahora: datetime) -> None:
    """Guarda los previos más los nuevos que importan, dentro de la ventana: los MAXIMO más nuevos."""
    todos = [e for e in (*previos, *nuevos) if e.tipo in RECIENTES and _dentro(e.momento, ahora)]
    todos = _sin_ruido(sorted(todos, key=lambda e: e.momento))[-MAXIMO:]
    estado["eventos_recientes"] = [
        [e.tipo, e.momento.isoformat(), e.fuente, dict(e.datos), e.pais] for e in todos
    ]

