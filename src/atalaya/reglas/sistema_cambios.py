"""Cambios en la foto del sistema (ADR 0006, ADR 0007): usuarios, sudo, claves, ficheros, puertos y nftables.

Lo que hace un atacante para quedarse es CRITICO, sin cupo (R7): un usuario nuevo o con otro uid, alguien que entra en
sudo, una clave de SSH nueva, un cambio en sudoers, en cron o un /etc/ld.so.preload. Lo demás es URGENTE, con su cupo
por tipo; los ficheros, con un cupo para cada uno (ADR 0017): crear un usuario cambia cuatro a la vez.
"""

from typing import Iterable, Iterator

from atalaya.nucleo.config import Booleano, Lista, Opcion, Texto
from atalaya.nucleo.contratos import API, Aviso, Contexto, Evento, Gravedad  # noqa: F401 - API es del contrato

NOMBRE = "sistema_cambios"
OPCIONES = {
    "ignorar_ficheros": Opcion(
        Lista(Texto(300, r"/[A-Za-z0-9._@+/-]{1,299}")), "",
        "Ficheros de la foto cuyos cambios no avisan (p. ej. /etc/shadow si se cambian contraseñas a menudo).",
    ),
    "puertos_locales": Opcion(
        Booleano(), "no", "Si es «sí», también avisan los puertos que solo escuchan dentro del servidor."
    ),
}
CRITICOS = ("/etc/sudoers", "/etc/sudoers.d", "/etc/ld.so.preload", "/etc/crontab", "/etc/cron.d")
CARPETAS_CRITICAS = ("/etc/sudoers.d/", "/etc/cron.d/")
QUE_FICHERO = {
    "aparecido": "Ha aparecido", "desaparecido": "Ha desaparecido", "cambiado": "Ha cambiado",
    "permisos": "Han cambiado el dueño o los permisos de", "inseguro": "Es un enlace o no es un fichero normal:",
    "sin-acceso": "No se puede leer", "grande": "Es demasiado grande para vigilarlo:", "error": "No se puede leer",
}
QUE_CLAVE = {
    "nueva": "Clave de SSH nueva",
    "cambiada": "Han cambiado las claves de SSH",
    "borrada": "Se han borrado las claves de SSH",
    "inseguro": "Las claves de SSH son un enlace o no son un fichero normal",
    "sin-acceso": "No se pueden leer las claves de SSH",
    "grande": "Las claves de SSH son demasiado grandes",
    "error": "No se pueden leer las claves de SSH",
}
CONSEJO = "Si no has sido tú, alguien puede estar preparándose para quedarse en el servidor: revisa quién entró."


def _dato(evento: Evento, campo: str) -> str:
    return str(evento.datos.get(campo, "?"))


def _aviso(evento: Evento, gravedad: Gravedad, titulo: str, clave: str, *lineas: str, grupo: str = "") -> Aviso:
    cuerpo = [f"Hora: {evento.momento.isoformat(timespec='seconds')}", *[linea for linea in lineas if linea]]
    if gravedad is Gravedad.CRITICO:
        cuerpo.append(CONSEJO)
    return Aviso(tipo=evento.tipo, gravedad=gravedad, titulo=titulo, cuerpo="\n".join(cuerpo), clave=clave,
                 grupo=grupo)


def evaluar(eventos: Iterable[Evento], opciones: dict, contexto: Contexto) -> Iterator[Aviso]:
    for evento in eventos:
        tipo, cambio = evento.tipo, _dato(evento, "cambio")
        detalle = f"Detalle: {evento.datos['detalle']}" if "detalle" in evento.datos else ""
        if tipo == "sistema.usuario":
            usuario = _dato(evento, "usuario")
            titulo = {"nuevo": f"Usuario nuevo: {usuario}", "borrado": f"Se ha borrado el usuario {usuario}",
                      "uid": f"Ha cambiado el uid de {usuario}", "shell": f"Ha cambiado el shell de {usuario}"}
            gravedad = Gravedad.URGENTE if cambio == "borrado" else Gravedad.CRITICO
            yield _aviso(evento, gravedad, titulo.get(cambio, f"Cambio en el usuario {usuario}"),
                         f"{tipo}:{usuario}:{cambio}", detalle)
        elif tipo == "sistema.grupo":
            usuario, grupo = _dato(evento, "usuario"), _dato(evento, "grupo")
            if cambio == "entra":
                yield _aviso(evento, Gravedad.CRITICO, f"{usuario} ahora está en el grupo {grupo}",
                             f"{tipo}:{grupo}:{usuario}:{cambio}", f"Con el grupo {grupo} se puede ser root.")
            else:
                yield _aviso(evento, Gravedad.URGENTE, f"{usuario} ya no está en el grupo {grupo}",
                             f"{tipo}:{grupo}:{usuario}:{cambio}")
        elif tipo == "sistema.clave":
            usuario, fichero = _dato(evento, "usuario"), _dato(evento, "fichero")
            gravedad = Gravedad.CRITICO if cambio in ("nueva", "cambiada") else Gravedad.URGENTE
            yield _aviso(evento, gravedad, f"{QUE_CLAVE.get(cambio, 'Cambio en las claves de SSH')} de {usuario}",
                         f"{tipo}:{usuario}:{fichero}:{cambio}", f"Fichero: ~{usuario}/.ssh/{fichero}")
        elif tipo == "sistema.fichero":
            ruta = _dato(evento, "ruta")
            if ruta in opciones["ignorar_ficheros"]:
                continue
            critico = ruta in CRITICOS or ruta.startswith(CARPETAS_CRITICAS)
            yield _aviso(evento, Gravedad.CRITICO if critico else Gravedad.URGENTE,
                         f"{QUE_FICHERO.get(cambio, 'Cambio en')} {ruta}", f"{tipo}:{ruta}:{cambio}", detalle,
                         grupo=f"{tipo}:{ruta}"[:200])
        elif tipo == "sistema.puerto":
            protocolo, puerto, ambito = _dato(evento, "protocolo"), _dato(evento, "puerto"), _dato(evento, "ambito")
            donde = "abierto a la red" if ambito == "red" else "solo dentro del servidor"
            gravedad = Gravedad.PARTE if ambito == "local" and not opciones["puertos_locales"] else Gravedad.URGENTE
            if cambio == "abierto":
                titulo, explicacion = f"Puerto nuevo a la escucha: {protocolo} {puerto}", f"Escucha {donde}."
            else:
                titulo = f"Ha dejado de escuchar el puerto {protocolo} {puerto}"
                explicacion = "El servicio que escuchaba ahí ya no está: puede que se haya caído."
            yield _aviso(evento, gravedad, titulo, f"{tipo}:{protocolo}:{puerto}:{cambio}", explicacion)
        elif tipo == "sistema.nftables":
            tabla = _dato(evento, "tabla")
            if tabla == "*":
                titulo = f"nftables: {cambio}"
            else:
                titulo = {"nueva": f"Tabla nueva de nftables: {tabla}", "borrada": f"Se ha borrado la tabla {tabla}",
                          "cambiada": f"Ha cambiado la tabla {tabla} de nftables"}.get(cambio, f"Cambio en {tabla}")
            yield _aviso(evento, Gravedad.URGENTE, titulo, f"{tipo}:{tabla}:{cambio}",
                         "Las reglas del cortafuegos son otras: comprueba que siguen protegiendo lo que deben.")
