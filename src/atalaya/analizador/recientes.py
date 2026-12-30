"""Los eventos recientes que ven todas las reglas (ADR 0020).

El analizador guarda en el estado los eventos de los tipos de RECIENTES de la última hora, como mucho MAXIMO. Al
leerlos se vuelven a crear con Evento(...), que los valida otra vez: un estado tocado a mano no mete nada que no
cumpla el contrato (una IP, un tipo inventado, un campo de otro tipo). Lo que no valida se descarta sin más.
"""

from datetime import datetime

from atalaya.nucleo.contratos import RECIENTES, ContratoRoto, Evento

VENTANA = 3600  # segundos que se recuerda un evento
FUTURO = 300    # un evento con un momento más adelantado que esto respecto a «ahora» no vale
MAXIMO = 1000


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
    todos = sorted(todos, key=lambda e: e.momento)[-MAXIMO:]
    estado["eventos_recientes"] = [
        [e.tipo, e.momento.isoformat(), e.fuente, dict(e.datos), e.pais] for e in todos
    ]

