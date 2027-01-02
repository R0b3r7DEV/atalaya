"""De los mensajes que esperan a los correos que se mandan (R4, R15, ADR 0021).

El asunto es una cabecera: solo lleva textos de este fichero y el nombre del servidor. El título de un aviso puede
llevar algo escrito por un atacante (el nombre de un fichero), así que solo va en el cuerpo, y con los enlaces rotos.
"""

import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Mapping, Sequence

from atalaya.nucleo import paises
from atalaya.nucleo.contratos import Gravedad
from atalaya.nucleo.mensajes import Mensaje

MAXIMO_ENTEROS = 20
MAXIMO_CRITICOS = 50  # títulos en el resumen de la primera vez
SEPARADOR = "-" * 40
GRAVEDADES = {Gravedad.CRITICO: "CRÍTICO", Gravedad.URGENTE: "URGENTE", Gravedad.PARTE: "INFORMATIVO"}
_ORDEN = list(GRAVEDADES)
FAMILIAS = ("ssh", "sistema", "cadena", "sudo", "web", "fail2ban", "nftables", "recursos", "atalaya")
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
    "sistema.docker": "puerto publicado con Docker",
    "sistema.actualizaciones": "servidor sin actualizar",
    "sistema.servicios_viejos": "servicios por reiniciar",
    "sistema.sin_vigilar": "software que apt no actualiza",
    "web.intruso": "intruso en la web",
    "web.conexion": "conexión rara de la web",
    "web.fichero": "fichero raro en las subidas",
    "fail2ban.parado": "fail2ban parado",
    "recursos.disco": "disco casi lleno",
    "recursos.carga": "CPU al límite",
    "atalaya.latido": "Atalaya no recibe datos",
    "atalaya.recolector": "problema del recolector",
    "atalaya.analizador": "problema del analizador",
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
    sin_texto: str = ""         # el cuerpo sin nada que haya podido escribir otro, por si el proveedor rechaza el otro
    descartados: int = 0        # los que no valían y este correo cuenta


def _nombre(tipo: str) -> str:
    return NOMBRES.get(tipo, "aviso")  # el tipo de un módulo de un cliente no se conoce


# Terminaciones que no son dominios de internet: un «ssh.service» se tiene que poder copiar tal cual.
_NO_SON_DOMINIOS = {"service", "timer", "socket", "conf", "cfg", "ini", "local", "php", "phtml", "phar", "htaccess", "html", "js", "json", "yml", "yaml",
                    "xml", "sql", "log", "txt", "list", "rules", "key", "pem", "crt", "deb", "bak", "old", "tmp"}


def _punto(trozo: "re.Match[str]") -> str:
    return "." if trozo[1].lower() in _NO_SON_DOMINIOS else "[.]"


def _sin_enlaces(texto: str) -> str:
    """Los programas de correo convierten en enlace hasta un «dominio.com» suelto."""
    texto = re.sub(r"(?i)(mailto):", r"\1[:]", texto.replace("://", "[:]//"))
    return re.sub(r"(?<=\w)\.(?=([^\W\d_][\w-]+))", _punto, texto)


def _cuerpo(bloques: Iterable[str]) -> str:
    # La atribución la pone el envío: la del mensaje no se usa.
    texto = "\n".join(b.replace(paises.ATRIBUCION, "") for b in bloques).rstrip()
    texto = _sin_enlaces(texto)
    if re.search(r"^.*sudo .*\[\.\]", texto, re.MULTILINE):
        texto += "\n\nLos puntos que salen como [.] son para que nada se convierta en un enlace: al copiar una orden, " \
                 "quítales los corchetes."
    return texto + f"\n\n{paises.ATRIBUCION}\n"


def _titulo(mensaje: Mensaje) -> str:
    return f"{GRAVEDADES[mensaje.gravedad]} · {mensaje.titulo}"


def _urgencia(mensaje: Mensaje) -> tuple:
    """Los más graves primero; entre ellos, la cadena y el fantasma antes que sus pasos; después, por hora."""
    return (_ORDEN.index(mensaje.gravedad), not mensaje.tipo.startswith("cadena."), mensaje.momento)


def _apartados(descartados: int) -> "list[str]":
    return [f"Además había {descartados} mensaje{'s' if descartados > 1 else ''} con un formato que no vale, sin mandar. "
            "Los deja el analizador: si no lo has cambiado tú, míralo."] if descartados else []


def _sin_texto(mensajes: Iterable[Mensaje]) -> str:
    return _cuerpo([
        "El servidor de correo ha rechazado el texto de este correo, así que va sin él. Llevaba:",
        *(f"- {m.momento.strftime('%d/%m %H:%M')} {GRAVEDADES[m.gravedad]}: {_nombre(m.tipo)}" for m in mensajes), "",
        "El texto entero está en el servidor, en /var/lib/atalaya/envio/rechazados (solo lo lee root)."])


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
        bloques += [f"- {m.momento.strftime('%d/%m %H:%M')} {_titulo(m)}" for m in orden[MAXIMO_ENTEROS:]]
    return Envio(asunto, _cuerpo(bloques + _apartados(descartados)), tuple(mensajes), _sin_texto(orden), descartados)


def redactar(mensajes: Mapping[str, Mensaje], descartados: int) -> "list[Envio]":
    """Un correo con todos los avisos, y uno por cada parte, informe o prueba. La prueba, la primera. El primero que no
    es una prueba dice cuántos mensajes se han descartado."""
    de = {clase: {n: m for n, m in mensajes.items() if m.clase == clase} for clase in (*APARTE, "aviso")}

    def aparte(clase: str, n: str, m: Mensaje, cuantos: int) -> Envio:
        return Envio(f"[Atalaya] {APARTE[clase]} {m.servidor}", _cuerpo([m.titulo, "", m.cuerpo, *_apartados(cuantos)]),
                     (n,), _sin_texto([m]), cuantos)

    envios = [aparte("prueba", n, m, 0) for n, m in de["prueba"].items()]
    if de["aviso"]:
        envios.append(_avisos(de["aviso"], descartados))
        descartados = 0
    for clase in ("parte", "semanal"):
        for n, m in de[clase].items():
            envios.append(aparte(clase, n, m, descartados))
            descartados = 0
    return envios


def despedida(motivo: str, temporizadores: Sequence[str], servidor: str, momento: datetime) -> Envio:
    """El correo de la guardia (ADR 0022). Todo el texto es de aquí: los nombres de los temporizadores son fijos."""
    cuando = momento.strftime("%d/%m/%Y %H:%M")
    if motivo in ("reinicio", "apagado"):
        que = "reiniciando" if motivo == "reinicio" else "apagando"
        bloques = [f"El servidor {servidor} se está {que} ({cuando}). Mientras tanto, Atalaya no vigila.", "",
                   "Si no lo has pedido tú ni es una actualización, entra en cuanto vuelva y mira quién ha entrado."]
        return Envio(f"[Atalaya] {servidor} se está {que}", _cuerpo(bloques), ())
    unidades = [f"atalaya-{t}.timer" for t in temporizadores] or ["atalaya-guardia.service"]
    parando = unidades[0] if len(unidades) == 1 else ", ".join(unidades[:-1]) + " y " + unidades[-1]
    bloques = [f"Alguien con permisos de root está parando {parando} en {servidor} ({cuando}).",
               "Desde ahora, Atalaya no vigila del todo: puede que no llegue ningún aviso más.", "",
               "Si no has sido tú, entra ya y mira quién está conectado. Para volver a arrancarla:",
               "  sudo systemctl start " + " ".join(unidades)]
    return Envio(f"[Atalaya] Están parando Atalaya en {servidor}", _cuerpo(bloques), ())


def resumen(mensajes: Mapping[str, Mensaje], descartados: int = 0) -> Envio:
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
    return Envio(f"[Atalaya] Lo que esperaba en {todos[0].servidor}: {cuantos}",
                 _cuerpo(bloques + _apartados(descartados)), tuple(mensajes), _sin_texto(todos), descartados)
