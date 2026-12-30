"""De los mensajes que esperan a los correos que se mandan (R4, R15, ADR 0021).

El asunto es una cabecera: solo lleva textos de este fichero y el nombre del servidor. El título de un aviso puede
llevar algo escrito por un atacante (el nombre de un fichero), así que solo va en el cuerpo, y con los enlaces rotos.
"""

import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Mapping

from atalaya.nucleo import paises
from atalaya.nucleo.contratos import Gravedad
from atalaya.nucleo.mensajes import Mensaje

MAXIMO_ENTEROS = 20
MAXIMO_CRITICOS = 50  # títulos en el resumen de la primera vez
SEPARADOR = "-" * 40
GRAVEDADES = {Gravedad.CRITICO: "CRÍTICO", Gravedad.URGENTE: "URGENTE", Gravedad.PARTE: "INFORMATIVO"}
_ORDEN = list(GRAVEDADES)
FAMILIAS = ("ssh", "sistema", "cadena", "fail2ban", "nftables", "recursos", "atalaya")
NOMBRES = {
    "ssh.entrada": "entrada por SSH",
    "cadena.ataque": "cadena de ataque",
    "cadena.fantasma": "cambio sin nadie conectado",
    "sistema.usuario": "cambio de usuarios",
    "sistema.grupo": "cambio de grupos",
    "sistema.clave": "clave de SSH",
    "sistema.fichero": "fichero vigilado",
    "sistema.puerto": "cambio de puertos",
    "sistema.nftables": "cambio en el cortafuegos",
    "sistema.actualizaciones": "servidor sin actualizar",
    "sistema.servicios_viejos": "servicios por reiniciar",
    "sistema.sin_vigilar": "software que apt no actualiza",
    "fail2ban.parado": "fail2ban parado",
    "recursos.disco": "disco casi lleno",
    "recursos.carga": "CPU al límite",
    "atalaya.latido": "Atalaya no recibe datos",
    "atalaya.recolector": "problema del recolector",
    "atalaya.parte": "parte diario",
    "atalaya.semanal": "informe semanal",
    "atalaya.prueba": "correo de prueba",
}
APARTE = {"prueba": "Correo de prueba de", "parte": "Parte diario de", "semanal": "Informe semanal de"}


@dataclass(frozen=True)
class Envio:
    asunto: str
    cuerpo: str
    nombres: "tuple[str, ...]"  # los mensajes que lleva, para borrarlos cuando el correo esté aceptado


def _nombre(tipo: str) -> str:
    return NOMBRES.get(tipo, "aviso")  # el tipo de un módulo de un cliente no se conoce


def _sin_enlaces(texto: str) -> str:
    return re.sub(r"(?i)(www)\.", r"\1[.]", texto.replace("://", "[:]//"))


def _cuerpo(bloques: Iterable[str]) -> str:
    # La atribución la pone el envío: la del mensaje no se usa.
    return _sin_enlaces("\n".join(bloques)) + f"\n\n{paises.ATRIBUCION}\n"


def _titulo(mensaje: Mensaje) -> str:
    return f"{GRAVEDADES[mensaje.gravedad]} · {mensaje.titulo}"


def _urgencia(mensaje: Mensaje) -> tuple:
    """Los más graves primero; entre ellos, la cadena y el fantasma antes que sus pasos; después, por hora."""
    return (_ORDEN.index(mensaje.gravedad), not mensaje.tipo.startswith("cadena."), mensaje.momento)


def _avisos(mensajes: "dict[str, Mensaje]", descartados: int) -> Envio:
    orden = sorted(mensajes.values(), key=_urgencia)
    primero, mas = orden[0], len(orden) - 1
    asunto = f"[Atalaya] {GRAVEDADES[primero.gravedad]} en {primero.servidor}: {_nombre(primero.tipo)}"
    if mas:
        asunto += f" (y {mas} aviso{'s' if mas > 1 else ''} más)"
    bloques = []
    for mensaje in orden[:MAXIMO_ENTEROS]:
        bloques += [_titulo(mensaje), mensaje.cuerpo, SEPARADOR]
    if len(orden) > MAXIMO_ENTEROS:
        bloques.append("Los demás, solo con su título:")
        bloques += [f"- {m.momento.strftime('%H:%M')} {_titulo(m)}" for m in orden[MAXIMO_ENTEROS:]]
    if descartados:
        bloques.append(f"Además había {descartados} mensaje{'s' if descartados > 1 else ''} con un formato que no vale, "
                       "sin mandar. Los deja el analizador: si no lo has cambiado tú, míralo.")
    return Envio(asunto, _cuerpo(bloques), tuple(mensajes))


def redactar(mensajes: Mapping[str, Mensaje], descartados: int) -> "list[Envio]":
    """Un correo con todos los avisos, y uno por cada parte, informe o prueba. La prueba, la primera."""
    de = {clase: {n: m for n, m in mensajes.items() if m.clase == clase} for clase in (*APARTE, "aviso")}

    def aparte(clase: str) -> "list[Envio]":
        return [Envio(f"[Atalaya] {APARTE[clase]} {m.servidor}", _cuerpo([m.titulo, "", m.cuerpo]), (n,))
                for n, m in de[clase].items()]

    avisos = [_avisos(de["aviso"], descartados)] if de["aviso"] else []
    return aparte("prueba") + avisos + aparte("parte") + aparte("semanal")


def resumen(mensajes: Mapping[str, Mensaje]) -> Envio:
    """El correo de la primera vez: lo que llevaba esperando más de un día, contado."""
    todos = sorted(mensajes.values(), key=_urgencia)
    cuantos = f"{len(todos)} mensaje{'s' if len(todos) > 1 else ''}"
    bloques = [f"Al activar el correo había {cuantos} de hace más de un día. Por tipo:"]
    bloques += [f"- {n} de {nombre}" for nombre, n in Counter(_nombre(m.tipo) for m in todos).most_common()]
    criticos = [m for m in todos if m.gravedad is Gravedad.CRITICO]
    if criticos:
        bloques += ["", "Los críticos:"]
        bloques += [f"- {m.momento.strftime('%d/%m %H:%M')} {m.titulo}" for m in criticos[:MAXIMO_CRITICOS]]
        if len(criticos) > MAXIMO_CRITICOS:
            bloques.append(f"Y {len(criticos) - MAXIMO_CRITICOS} más.")
    return Envio(f"[Atalaya] Lo que esperaba en {todos[0].servidor}: {cuantos}", _cuerpo(bloques),
                 tuple(mensajes))
