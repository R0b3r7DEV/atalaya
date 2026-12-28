"""Entradas por SSH con éxito: avisa al momento de las que no son las de siempre.

Una entrada es «de siempre» si usa uno de los métodos esperados y, si se han dado países esperados, viene de uno de
ellos. Las demás son un aviso CRITICO, que no tiene cupo (R7): es lo primero que hace un atacante que ha entrado.
Las de siempre solo cuentan en el parte diario.
"""

from typing import Iterable, Iterator

from atalaya.nucleo.config import Elegir, Lista, Opcion, Texto
from atalaya.nucleo.contratos import API, Aviso, Contexto, Evento, Gravedad  # noqa: F401 - API es del contrato

NOMBRE = "ssh_entrada"
METODOS = ("publickey", "password", "keyboard-interactive/pam", "hostbased", "gssapi-with-mic")
OPCIONES = {
    "metodos_esperados": Opcion(
        Lista(Elegir(METODOS)), "publickey", "Métodos normales en este servidor; los demás avisan."
    ),
    "paises_esperados": Opcion(
        Lista(Texto(2, r"[A-Z]{2}")), "", "Países desde los que se entra normalmente (ES, PT…); vacío: todos."
    ),
}


def evaluar(eventos: Iterable[Evento], opciones: dict, contexto: Contexto) -> Iterator[Aviso]:
    for evento in eventos:
        if evento.tipo != "ssh.entrada":
            continue
        usuario = str(evento.datos.get("usuario", "?"))
        metodo = str(evento.datos.get("metodo", "?"))
        pais = contexto.nombre_pais(evento.pais)
        motivos = []
        if metodo not in opciones["metodos_esperados"]:
            motivos.append(f"el método «{metodo}» no es de los esperados")
        if opciones["paises_esperados"] and evento.pais not in opciones["paises_esperados"]:
            motivos.append(f"{pais} no es de los países esperados")
        cuerpo = [
            f"Hora: {evento.momento.isoformat(timespec='seconds')}",
            f"Usuario: {usuario}",
            f"Método: {metodo}",
            f"País: {pais}",
        ]
        if "clave" in evento.datos:
            cuerpo.append(f"Clave: {evento.datos['clave']}")
        if motivos:
            cuerpo.append("Por qué avisa: " + "; ".join(motivos) + ".")
            cuerpo.append("Si no has sido tú, alguien tiene acceso al servidor: revisa ya las claves y los usuarios.")
        yield Aviso(
            tipo="ssh.entrada",
            gravedad=Gravedad.CRITICO if motivos else Gravedad.PARTE,
            titulo=f"Entrada por SSH de {usuario} desde {pais}",
            cuerpo="\n".join(cuerpo),
            clave=f"ssh.entrada:{usuario}:{metodo}:{evento.pais}",
        )
