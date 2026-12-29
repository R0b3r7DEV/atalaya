"""fail2ban parado: avisa si fail2ban, o una de sus jaulas, se para y no vuelve a arrancar (ADR 0009).

Lo primero que hace quien quiere probar contraseñas sin que le corten es parar fail2ban, o solo la jaula de SSH.
Un reinicio (para y arranca en menos de un segundo) no avisa: se mira cómo acaba cada uno con todos los eventos de
la pasada. Si se para todo fail2ban, sale un solo aviso, no uno por jaula. Es URGENTE: con cupo, porque parar y
arrancar muchas veces no debe gastar los avisos CRITICO (R7). Los baneos no avisan: solo cuentan en el parte.
"""

from typing import Iterable, Iterator

from atalaya.fuentes.fail2ban import JAULA
from atalaya.nucleo.config import Lista, Opcion, Texto
from atalaya.nucleo.contratos import API, Aviso, Contexto, Evento, Gravedad  # noqa: F401 - API es del contrato

NOMBRE = "fail2ban_parado"
OPCIONES = {
    "ignorar_jaulas": Opcion(
        Lista(Texto(64, JAULA)), "", "Jaulas que se paran a propósito y no tienen que avisar."
    ),
}
_QUE_HACER = (
    "Si no lo has parado tú, revisa quién ha entrado como root y vuelve a arrancarlo: systemctl start fail2ban."
)


def evaluar(eventos: Iterable[Evento], opciones: dict, contexto: Contexto) -> Iterator[Aviso]:
    servicio: "Evento | None" = None
    jaulas: dict[str, Evento] = {}
    for evento in eventos:
        if evento.tipo != "fail2ban.estado":
            continue
        jaula = evento.datos.get("jaula")
        if jaula is None:
            servicio = evento
        else:
            jaulas[str(jaula)] = evento
    if servicio is not None and servicio.datos.get("cambio") == "para":
        yield Aviso(
            tipo="fail2ban.parado",
            gravedad=Gravedad.URGENTE,
            titulo="fail2ban se ha parado",
            cuerpo=f"Hora: {servicio.momento.isoformat(timespec='seconds')}\nNo hay baneos mientras siga "
                   f"parado.\n{_QUE_HACER}",
            clave="fail2ban.parado",
        )
        return
    for jaula, evento in sorted(jaulas.items()):
        if evento.datos.get("cambio") != "para" or jaula in opciones["ignorar_jaulas"]:
            continue
        # Probado en el laboratorio: tras «fail2ban-client stop <jaula>» la jaula deja de existir y «start <jaula>»
        # no la encuentra; solo vuelve con «fail2ban-client reload».
        yield Aviso(
            tipo="fail2ban.parado",
            gravedad=Gravedad.URGENTE,
            titulo=f"La jaula {jaula} de fail2ban se ha parado",
            cuerpo=f"Hora: {evento.momento.isoformat(timespec='seconds')}\nLo que vigila esa jaula ya no se banea.\n"
                   f"{_QUE_HACER.replace('systemctl start fail2ban', 'fail2ban-client reload')}",
            clave=f"fail2ban.parado:{jaula}",
        )
