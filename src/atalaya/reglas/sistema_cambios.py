"""Cambios en la foto del sistema (ADR 0006, ADR 0007): usuarios, sudo, claves, ficheros, puertos y nftables.

Lo que hace un atacante para quedarse es CRITICO, sin cupo (R7): un usuario nuevo o con otro uid, alguien que entra en
sudo, una clave de SSH nueva, un cambio en sudoers, en cron o un /etc/ld.so.preload. Lo demás es URGENTE, con su cupo
por tipo; los ficheros, con un cupo para cada uno (ADR 0017): crear un usuario cambia cuatro a la vez.

Desde la foto 2 (ADR 0020) también son CRITICO los demás sitios para quedarse: unidades de systemd, los cron de cada
hora, día, semana y mes, los trabajos de at, lo que se ejecuta al entrar, PAM, udev, los módulos, las bibliotecas y
todo lo de la casa de un usuario (las rutas «~usuario/…»). Un fichero que coincide con lo que instaló apt solo va al
parte: es una actualización, no un atacante (no se puede hacer un fichero con la huella del de Debian).
"""

from datetime import timedelta
from typing import Iterable, Iterator

from atalaya.nucleo.config import Booleano, Lista, Opcion, Texto
from atalaya.nucleo.contratos import API, Aviso, Contexto, Evento, Gravedad  # noqa: F401 - API es del contrato

NOMBRE = "sistema_cambios"
OPCIONES = {
    "ignorar_ficheros": Opcion(
        Lista(Texto(300, r"(?:/|~[a-z_][a-z0-9_.-]{0,31}\$?/)[A-Za-z0-9._@+/-]{1,299}")), "",
        "Ficheros de la foto cuyos cambios no avisan (p. ej. /etc/shadow si se cambian contraseñas a menudo).",
    ),
    "puertos_locales": Opcion(
        Booleano(), "no", "Si es «sí», también avisan los puertos que solo escuchan dentro del servidor."
    ),
}
CARPETAS_CRITICAS = (
    "/etc/sudoers.d/", "/etc/cron.d/",
    # ADR 0020
    "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/atjobs/",
    "/etc/systemd/system/", "/usr/lib/systemd/system/", "/etc/profile.d/", "/etc/update-motd.d/", "/etc/pam.d/",
    "/etc/udev/rules.d/", "/etc/modules-load.d/", "/etc/ld.so.conf.d/",
    "~",  # todo lo de la casa de un usuario: lo que se ejecuta al entrar, su crontab, sus unidades
)
CRITICOS = ("/etc/sudoers", "/etc/ld.so.preload", "/etc/crontab", "/etc/profile", "/etc/bash.bashrc",
            "/etc/environment", "/etc/rc.local", *(c.rstrip("/") for c in CARPETAS_CRITICAS if c != "~"))
VENTANA_APT = timedelta(minutes=15)  # un cambio hasta 15 minutos después de trabajar apt puede ser suyo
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
APT = "A esa hora apt estaba instalando paquetes: puede ser eso."


def _dato(evento: Evento, campo: str) -> str:
    return str(evento.datos.get(campo, "?"))


def _aviso(evento: Evento, gravedad: Gravedad, titulo: str, clave: str, *lineas: str, grupo: str = "") -> Aviso:
    cuerpo = [f"Hora: {evento.momento.isoformat(timespec='seconds')}", *[linea for linea in lineas if linea]]
    if gravedad is Gravedad.CRITICO:
        cuerpo.append(CONSEJO)
    return Aviso(tipo=evento.tipo, gravedad=gravedad, titulo=titulo, cuerpo="\n".join(cuerpo), clave=clave,
                 grupo=grupo)


def describir(evento: Evento) -> str:
    """El título del aviso de un evento de la foto; para los demás, su tipo. Lo usa también la cadena (ADR 0020)."""
    tipo, cambio = evento.tipo, _dato(evento, "cambio")
    if tipo == "sistema.usuario":
        usuario = _dato(evento, "usuario")
        return {"nuevo": f"Usuario nuevo: {usuario}", "borrado": f"Se ha borrado el usuario {usuario}",
                "uid": f"Ha cambiado el uid de {usuario}", "shell": f"Ha cambiado el shell de {usuario}"}.get(
                    cambio, f"Cambio en el usuario {usuario}")
    if tipo == "sistema.grupo":
        usuario, grupo = _dato(evento, "usuario"), _dato(evento, "grupo")
        return f"{usuario} ahora está en el grupo {grupo}" if cambio == "entra" else \
            f"{usuario} ya no está en el grupo {grupo}"
    if tipo == "sistema.clave":
        return f"{QUE_CLAVE.get(cambio, 'Cambio en las claves de SSH')} de {_dato(evento, 'usuario')}"
    if tipo == "sistema.fichero":
        return f"{QUE_FICHERO.get(cambio, 'Cambio en')} {_dato(evento, 'ruta')}"
    if tipo == "sistema.puerto":
        protocolo, puerto = _dato(evento, "protocolo"), _dato(evento, "puerto")
        return f"Puerto nuevo a la escucha: {protocolo} {puerto}" if cambio == "abierto" else \
            f"Ha dejado de escuchar el puerto {protocolo} {puerto}"
    if tipo == "sistema.nftables":
        tabla = _dato(evento, "tabla")
        if tabla == "*":
            return f"nftables: {cambio}"
        return {"nueva": f"Tabla nueva de nftables: {tabla}", "borrada": f"Se ha borrado la tabla {tabla}",
                "cambiada": f"Ha cambiado la tabla {tabla} de nftables"}.get(cambio, f"Cambio en {tabla}")
    return tipo


def _apt_cerca(evento: Evento, apts: "list[Evento]") -> bool:
    return any(evento.momento - VENTANA_APT <= apt.momento <= evento.momento for apt in apts)


def evaluar(eventos: Iterable[Evento], opciones: dict, contexto: Contexto) -> Iterator[Aviso]:
    eventos = list(eventos)
    apts = [e for e in (*contexto.recientes, *eventos) if e.tipo == "sistema.apt"]
    for evento in eventos:
        tipo, cambio = evento.tipo, _dato(evento, "cambio")
        detalle = f"Detalle: {evento.datos['detalle']}" if "detalle" in evento.datos else ""
        titulo = describir(evento)
        de_apt = APT if _apt_cerca(evento, apts) else ""
        if tipo == "sistema.usuario":
            usuario = _dato(evento, "usuario")
            gravedad = Gravedad.URGENTE if cambio == "borrado" else Gravedad.CRITICO
            yield _aviso(evento, gravedad, titulo, f"{tipo}:{usuario}:{cambio}", detalle, de_apt)
        elif tipo == "sistema.grupo":
            usuario, grupo = _dato(evento, "usuario"), _dato(evento, "grupo")
            if cambio == "entra":
                yield _aviso(evento, Gravedad.CRITICO, titulo, f"{tipo}:{grupo}:{usuario}:{cambio}",
                             f"Con el grupo {grupo} se puede ser root.", de_apt)
            else:
                yield _aviso(evento, Gravedad.URGENTE, titulo, f"{tipo}:{grupo}:{usuario}:{cambio}")
        elif tipo == "sistema.clave":
            usuario, fichero = _dato(evento, "usuario"), _dato(evento, "fichero")
            gravedad = Gravedad.CRITICO if cambio in ("nueva", "cambiada") else Gravedad.URGENTE
            yield _aviso(evento, gravedad, titulo, f"{tipo}:{usuario}:{fichero}:{cambio}",
                         f"Fichero: ~{usuario}/.ssh/{fichero}")
        elif tipo == "sistema.fichero":
            ruta = _dato(evento, "ruta")
            if ruta in opciones["ignorar_ficheros"]:
                continue
            if evento.datos.get("apt") == 1 and cambio != "permisos":  # unos permisos nuevos no son de apt
                gravedad, lineas = Gravedad.PARTE, ("Coincide con lo que instaló apt.",)
            else:
                critico = ruta in CRITICOS or ruta.startswith(CARPETAS_CRITICAS)
                gravedad = Gravedad.CRITICO if critico else Gravedad.URGENTE
                lineas = (de_apt,)
            yield _aviso(evento, gravedad, titulo, f"{tipo}:{ruta}:{cambio}", detalle, *lineas,
                         grupo=f"{tipo}:{ruta}"[:200])
        elif tipo == "sistema.puerto":
            protocolo, puerto, ambito = _dato(evento, "protocolo"), _dato(evento, "puerto"), _dato(evento, "ambito")
            donde = "abierto a la red" if ambito == "red" else "solo dentro del servidor"
            gravedad = Gravedad.PARTE if ambito == "local" and not opciones["puertos_locales"] else Gravedad.URGENTE
            if cambio == "abierto":
                explicacion = f"Escucha {donde}."
            else:
                explicacion = "El servicio que escuchaba ahí ya no está: puede que se haya caído."
            yield _aviso(evento, gravedad, titulo, f"{tipo}:{protocolo}:{puerto}:{cambio}", explicacion)
        elif tipo == "sistema.nftables":
            tabla = _dato(evento, "tabla")
            yield _aviso(evento, Gravedad.URGENTE, titulo, f"{tipo}:{tabla}:{cambio}",
                         "Las reglas del cortafuegos son otras: comprueba que siguen protegiendo lo que deben.")
