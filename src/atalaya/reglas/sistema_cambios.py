"""Cambios en la foto del sistema (ADR 0006, ADR 0007): usuarios, sudo, claves, ficheros, puertos y nftables.

Lo que hace un atacante para quedarse es CRITICO, sin cupo (R7): un usuario nuevo o con otro uid, alguien que entra en
sudo, una clave de SSH nueva, un cambio en sudoers, en cron o un /etc/ld.so.preload. Lo demás es URGENTE, con su cupo
por tipo; los ficheros, con un cupo para cada uno (ADR 0017): crear un usuario cambia cuatro a la vez.

Desde la foto 2 (ADR 0020) también son CRITICO los demás sitios para quedarse: unidades de systemd, los cron de cada
hora, día, semana y mes, los trabajos de at, lo que se ejecuta al entrar, PAM, udev, los módulos, las bibliotecas y
todo lo de la casa de un usuario (las rutas «~usuario/…»).

Lo que cambia Docker en el cortafuegos al desplegar (ADR 0025) es un solo aviso URGENTE por cada puerto que publica a
la red; lo demás de Docker va al parte.

Un fichero que coincide con lo que instaló apt, si apt acaba de trabajar, solo va al parte: es una actualización. Pero
root puede escribir en el registro de dpkg, así que lo más grave (sudoers, cron.d, crontab, ld.so.preload) no se
rebaja nunca. Lo que un usuario puede crear en masa (sus unidades, los trabajos de at) es un solo aviso.
"""

import re
from collections import Counter
from datetime import timedelta
from typing import Iterable, Iterator

from atalaya.nucleo.config import Booleano, Lista, Opcion, Texto
from atalaya.nucleo.contratos import API, Aviso, Contexto, Evento, Gravedad  # noqa: F401 - API es del contrato
from atalaya.nucleo.rutas import en_masa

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
SIEMPRE = ("/etc/sudoers", "/etc/sudoers.d", "/etc/ld.so.preload", "/etc/crontab", "/etc/cron.d")  # ni apt los rebaja
CARPETAS_CRITICAS = (
    "/etc/sudoers.d/", "/etc/cron.d/",
    # ADR 0020
    "/usr/local/lib/systemd/system/", "/etc/systemd/user/", "/etc/systemd/system-generators/",
    "/usr/local/lib/systemd/system-generators/", "/etc/modprobe.d/", "/etc/apt/apt.conf.d/", "/etc/init.d/",
    "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/atjobs/",
    "/etc/systemd/system/", "/usr/lib/systemd/system/", "/etc/profile.d/", "/etc/update-motd.d/", "/etc/pam.d/",
    "/etc/udev/rules.d/", "/etc/modules-load.d/", "/etc/ld.so.conf.d/",
    "~",  # todo lo de la casa de un usuario: lo que se ejecuta al entrar, su crontab, sus unidades
)
CRITICOS = (*SIEMPRE, "/etc/profile", "/etc/bash.bashrc",
            "/etc/environment", "/etc/rc.local", *(c.rstrip("/") for c in CARPETAS_CRITICAS if c != "~"))
VENTANA_APT = timedelta(minutes=15)  # un cambio hasta 15 minutos después de trabajar apt puede ser suyo
UNIDAD_DE_PAQUETE = re.compile(r"enlace: (?:/usr)?/lib/systemd/system/[A-Za-z0-9_@+-][A-Za-z0-9._@+-]*")
JUNTO_A_DOCKER = timedelta(minutes=3)  # el puerto y la regla de Docker pueden salir en dos fotos seguidas
DE_SKEL = (".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout")
MAXIMO_SUELTOS = 5  # cambios en una hora en una carpeta en_masa que avisan de uno en uno; con más, un resumen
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
    if tipo == "sistema.docker":
        if evento.datos.get("que") != "puerto":
            return "Han cambiado las reglas de Docker en el cortafuegos"
        cual = f"el puerto {_dato(evento, 'protocolo')} {_dato(evento, 'puerto')}"
        return f"Docker ha publicado {cual}" if cambio == "publicado" else f"Docker ya no publica {cual}"
    return tipo


def de_docker(evento: Evento, todos: "Iterable[Evento]") -> bool:
    """Un puerto que se abre o se cierra porque lo publica o lo retira Docker: eso ya tiene su evento (ADR 0025). Si
    Docker solo lo publica dentro del servidor y alguien escucha en la red, no es lo mismo. Cuenta lo último que hizo
    Docker con ese puerto, o lo primero que hace después: la regla puede salir en la foto siguiente."""
    if evento.tipo != "sistema.puerto":
        return False
    datos = evento.datos
    que = {"abierto": "publicado", "cerrado": "retirado"}.get(str(datos.get("cambio")))
    suyos = [e for e in todos if e.tipo == "sistema.docker" and abs(e.momento - evento.momento) <= JUNTO_A_DOCKER
             and all(e.datos.get(campo) == datos.get(campo) for campo in ("protocolo", "puerto"))]
    antes = max((e for e in suyos if e.momento <= evento.momento), key=lambda e: e.momento, default=None)
    despues = min((e for e in suyos if e.momento > evento.momento), key=lambda e: e.momento, default=None)
    return any(e is not None and e.datos.get("cambio") == que and e.datos.get("ambito") == datos.get("ambito")
               for e in (antes, despues))


def _aviso_de_docker(evento: Evento, puertos_locales: bool) -> Aviso:
    datos, titulo = evento.datos, describir(evento)
    if datos.get("que") != "puerto":
        return _aviso(evento, Gravedad.PARTE, titulo, "sistema.docker:reglas")
    protocolo, puerto, cambio = _dato(evento, "protocolo"), _dato(evento, "puerto"), _dato(evento, "cambio")
    clave = f"sistema.docker:{protocolo}:{puerto}:{cambio}"
    if cambio != "publicado":
        return _aviso(evento, Gravedad.PARTE, titulo, clave)
    cual = f"Para saber de qué contenedor es: sudo docker ps --filter publish={puerto}/{protocolo}"
    if datos.get("ambito") == "local":
        return _aviso(evento, Gravedad.URGENTE if puertos_locales else Gravedad.PARTE, titulo, clave,
                      "Solo se puede entrar desde dentro del servidor.", cual)
    return _aviso(evento, Gravedad.URGENTE, titulo, clave,
                  "Está abierto a la red. Los puertos que publica Docker no pasan por ufw: aunque ufw los cierre, "
                  "siguen abiertos.", cual,
                  "Si solo hace falta dentro del servidor, publícalo en 127.0.0.1. Si no lo has puesto tú, revisa "
                  "quién ha entrado.")


def _apt_cerca(evento: Evento, apts: "Iterable[Evento]") -> bool:
    return any(evento.momento - VENTANA_APT <= apt.momento <= evento.momento for apt in apts)


def es_lo_de_apt(evento: Evento, apts: "Iterable[Evento]") -> bool:
    """El fichero es el que instaló apt y apt acaba de trabajar. Unos permisos nuevos no son de apt."""
    return (evento.datos.get("apt") == 1 and evento.datos.get("cambio") != "permisos" and _apt_cerca(evento, apts))


def _lo_genera_apt(evento: Evento) -> bool:
    """Lo que un paquete cambia al instalarse y no lleva su huella: activar una unidad suya, o pam-auth-update."""
    ruta = _dato(evento, "ruta")
    return (ruta.startswith("/etc/systemd/") and bool(UNIDAD_DE_PAQUETE.fullmatch(_dato(evento, "detalle")))) or (
        ruta.startswith("/etc/pam.d/common-") and evento.datos.get("cambio") == "cambiado"
        and "detalle" not in evento.datos)


def puede_ser_de_apt(evento: Evento, apts: "Iterable[Evento]") -> bool:
    """Si este cambio lo explica que apt acabe de instalar algo (ADR 0020). La hora sola no basta: apt no crea usuarios
    con shell, ni los mete en sudo, ni pone claves, ni toca la carpeta de nadie. Quien ya está dentro sabe a qué hora
    trabaja apt y podría esperar a ella."""
    if not _apt_cerca(evento, apts):
        return False
    tipo, cambio = evento.tipo, evento.datos.get("cambio")
    if tipo == "sistema.usuario":
        return cambio == "nuevo" and _dato(evento, "detalle").endswith(", sin-shell")
    if tipo == "sistema.fichero":
        return es_lo_de_apt(evento, apts) or _lo_genera_apt(evento) or (
            _dato(evento, "ruta") in ("/etc/group", "/etc/gshadow") and cambio == "cambiado"
            and "detalle" not in evento.datos)
    return (tipo == "sistema.puerto" and cambio == "abierto") or (tipo == "fail2ban.estado" and cambio == "para")


def de_skel(evento: Evento, todos: "Iterable[Evento]") -> bool:
    """Un .bashrc que aparece en la misma foto que su usuario: lo ha copiado useradd de /etc/skel."""
    usuario, _, nombre = _dato(evento, "ruta").partition("/")
    return (evento.tipo == "sistema.fichero" and evento.datos.get("cambio") == "aparecido" and nombre in DE_SKEL
            and any(e.tipo == "sistema.usuario" and e.datos.get("cambio") == "nuevo" and e.momento == evento.momento
                    and usuario == f"~{e.datos.get('usuario')}" for e in todos))


def _resumen(carpeta: str, suyos: "list[Evento]", total: int) -> Aviso:
    lineas = [f"- {describir(e)}" for e in suyos[:10]]
    if len(suyos) > 10:
        lineas.append(f"Y {len(suyos) - 10} más.")
    # La clave no lleva la hora ni el número: por muchos que cree, un aviso cada hora.
    return _aviso(suyos[0], Gravedad.CRITICO, f"{total} cambios en {carpeta}", f"sistema.fichero:{carpeta}:muchos",
                  "Ahí un usuario sin privilegios puede crear lo que quiera; tantos a la vez no son normales.", *lineas,
                  grupo=f"sistema.fichero:{carpeta}"[:200])


def evaluar(eventos: Iterable[Evento], opciones: dict, contexto: Contexto) -> Iterator[Aviso]:
    eventos = list(eventos)
    todos = [*contexto.recientes, *eventos]
    apts = [e for e in todos if e.tipo == "sistema.apt"]
    nuevos = [e for e in eventos if e.tipo == "sistema.usuario"]
    docker = [e for e in todos if e.tipo == "sistema.docker"]
    por_carpeta = Counter(en_masa(_dato(e, "ruta")) for e in todos if e.tipo == "sistema.fichero")
    resumidas = set()
    for evento in eventos:
        tipo, cambio = evento.tipo, _dato(evento, "cambio")
        detalle = f"Detalle: {evento.datos['detalle']}" if "detalle" in evento.datos else ""
        titulo = describir(evento)
        if tipo == "sistema.usuario":
            usuario = _dato(evento, "usuario")
            gravedad = Gravedad.URGENTE if cambio == "borrado" else Gravedad.CRITICO
            yield _aviso(evento, gravedad, titulo, f"{tipo}:{usuario}:{cambio}", detalle,
                         APT if puede_ser_de_apt(evento, apts) else "")
        elif tipo == "sistema.grupo":
            usuario, grupo = _dato(evento, "usuario"), _dato(evento, "grupo")
            if cambio == "entra":
                yield _aviso(evento, Gravedad.CRITICO, titulo, f"{tipo}:{grupo}:{usuario}:{cambio}",
                             f"Con el grupo {grupo} se puede ser root.")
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
            carpeta = en_masa(ruta)
            if carpeta and por_carpeta[carpeta] > MAXIMO_SUELTOS:
                if carpeta not in resumidas:
                    resumidas.add(carpeta)
                    yield _resumen(carpeta, [e for e in eventos if en_masa(_dato(e, "ruta")) == carpeta],
                                   por_carpeta[carpeta])
                continue
            siempre = ruta in SIEMPRE or ruta.startswith(tuple(f"{s}/" for s in SIEMPRE))
            critico = ruta in CRITICOS or ruta.startswith(CARPETAS_CRITICAS)
            gravedad = Gravedad.CRITICO if critico else Gravedad.URGENTE
            lineas = (APT,) if _apt_cerca(evento, apts) and not ruta.startswith("~") else ()
            if es_lo_de_apt(evento, apts):
                lineas = ("Coincide con lo que instaló apt.",)
                gravedad = gravedad if siempre else Gravedad.PARTE
            elif _lo_genera_apt(evento) and lineas:
                gravedad = Gravedad.URGENTE
            elif de_skel(evento, nuevos):
                gravedad, lineas = Gravedad.PARTE, ("Es de un usuario recién creado, que ya tiene su aviso.",)
            yield _aviso(evento, gravedad, titulo, f"{tipo}:{ruta}:{cambio}", detalle, *lineas,
                         grupo=f"{tipo}:{ruta}"[:200])
        elif tipo == "sistema.puerto":
            protocolo, puerto, ambito = _dato(evento, "protocolo"), _dato(evento, "puerto"), _dato(evento, "ambito")
            donde = "abierto a la red" if ambito == "red" else "solo dentro del servidor"
            gravedad = Gravedad.PARTE if ambito == "local" and not opciones["puertos_locales"] else Gravedad.URGENTE
            suyo = de_docker(evento, docker)
            if cambio == "abierto" and suyo:
                continue  # ya lo dice el aviso de Docker
            if cambio == "abierto":
                explicacion = f"Escucha {donde}."
            elif suyo:
                gravedad, explicacion = Gravedad.PARTE, "Lo publicaba Docker, que también ha quitado su regla."
            else:
                explicacion = "El servicio que escuchaba ahí ya no está: puede que se haya caído."
            yield _aviso(evento, gravedad, titulo, f"{tipo}:{protocolo}:{puerto}:{cambio}", explicacion)
        elif tipo == "sistema.docker":
            yield _aviso_de_docker(evento, opciones["puertos_locales"])
        elif tipo == "sistema.nftables":
            tabla = _dato(evento, "tabla")
            yield _aviso(evento, Gravedad.URGENTE, titulo, f"{tipo}:{tabla}:{cambio}",
                         "Las reglas del cortafuegos son otras: comprueba que siguen protegiendo lo que deben.")
