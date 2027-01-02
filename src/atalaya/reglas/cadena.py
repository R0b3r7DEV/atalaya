"""Cadena de ataque y cambios fantasma (ADR 0020).

Un atacante que entra da varios pasos para quedarse (un usuario, sudo, una clave, una unidad…) en pocos minutos; una
persona tarda mucho más. Con una entrada (por SSH, o una sesión que empieza) y `pasos` o más en los `minutos`
siguientes, la regla da un aviso CRITICO con la lista de los pasos. Vuelve a avisar al llegar a 4, 8 y 16 pasos.
Cada paso es del usuario que entró el último; si volvió a entrar entre paso y paso, cuentan juntos.

Quien entra por la web no deja entrada: un paso con nadie conectado, sin entradas en los `minutos` anteriores y lejos
del arranque es un «fantasma», también CRITICO. Lo que explica apt (sistema_cambios.puede_ser_de_apt) no es un paso.
Todo lo que publica Docker tras una entrada es un solo paso, así que un despliegue no es una cadena (ADR 0025).
Si no se sabe quién está conectado, no hay fantasma: mejor callar que avisar en falso.

Los avisos sueltos de cada paso (sistema_cambios, fail2ban_parado…) siguen como siempre: esta regla va además.
"""

import fnmatch
from datetime import datetime, timedelta
from typing import Iterable, Iterator

from atalaya.nucleo.config import Booleano, Entero, Lista, Opcion, Texto
from atalaya.nucleo.contratos import API, Aviso, Contexto, Evento, Gravedad  # noqa: F401 - API es del contrato
from atalaya.nucleo.rutas import en_masa
from atalaya.reglas import acceso_web
from atalaya.reglas.sistema_cambios import de_docker, de_skel, describir, puede_ser_de_apt

NOMBRE = "cadena"
OPCIONES = {
    "minutos": Opcion(Entero(5, 60), "15", "Minutos tras una entrada en los que los pasos para quedarse cuentan."),
    "pasos": Opcion(Entero(2, 10), "2", "Cuántos pasos tras una entrada hacen una cadena de ataque."),
    "fantasma": Opcion(
        Booleano(), "sí", "Si es «no», no avisa de cambios sin nadie conectado (servidores con Plesk, Puppet…)."
    ),
    "fantasma_ignorar": Opcion(
        Lista(Texto(300, r"(?:/|~[a-z_][a-z0-9_.-]{0,31}\$?/)[A-Za-z0-9._@+/*?-]{1,299}")), "",
        "Rutas (con *) cuyos cambios sin nadie conectado no avisan.",
    ),
    "usuarios_de_confianza": Opcion(
        Lista(Texto(32, r"[a-z_][a-z0-9_.-]{0,31}\$?")), "",
        "Cuentas que dan varios pasos seguidos a propósito (Ansible): sus entradas no hacen cadena.",
    ),
}
NIVELES = (4, 8, 16)  # además de «pasos»: vuelve a avisar al llegar a cada uno
JUNTAR = timedelta(seconds=60)  # dos entradas del mismo usuario a menos de esto son una (ssh.entrada y su sesión)
ARRANQUE = timedelta(minutes=10)  # cloud-init crea usuarios y claves sin nadie conectado
VUELVE = timedelta(minutes=15)  # un puerto que Docker quita y vuelve a publicar: el contenedor se ha creado otra vez
MAXIMO_LINEAS = 30
REPETIR = 7200
METODOS = {"password": "con contraseña", "publickey": "con clave", "keyboard-interactive/pam": "con contraseña (PAM)"}
ACTIVIDAD = ("ssh.entrada", "sistema.sesion")
# Un cambio de contenido en ellos a la vez que un evento de usuario o de grupo es el mismo paso (crear o borrar una
# cuenta): contarlo sería contar dos veces. Sin ese evento sí es un paso (la contraseña de root escrita a mano), y un
# cambio de dueño o de permisos lo es siempre.
CUENTAS = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow")


def _dato(evento: Evento, campo: str) -> str:
    return str(evento.datos.get(campo, "?"))


def es_paso(evento: Evento, apts: "Iterable[Evento]" = ()) -> bool:
    """Un paso para quedarse, según el ADR 0020. Lo que explica apt («apts», sus eventos) no lo es, ni lo que
    desaparece (borrar no es quedarse). Los ficheros de cuentas y los de skel, además, los filtra _pasos."""
    if puede_ser_de_apt(evento, apts):
        return False
    tipo, cambio = evento.tipo, evento.datos.get("cambio")
    return (
        (tipo == "sistema.usuario" and cambio in ("nuevo", "uid", "shell"))
        or (tipo == "sistema.grupo" and cambio == "entra")
        or (tipo == "sistema.clave" and cambio in ("nueva", "cambiada"))
        or (tipo == "sistema.fichero" and cambio != "desaparecido")
        or (tipo == "sistema.puerto" and cambio == "abierto" and evento.datos.get("ambito") == "red")
        or (tipo == "sistema.nftables" and cambio in ("cambiada", "borrada"))
        or (tipo == "sistema.docker" and cambio == "publicado" and evento.datos.get("ambito") == "red")
        or (tipo == "fail2ban.estado" and cambio == "para")
    )


def _pasos(todos: "list[Evento]") -> "list[Evento]":
    """Los pasos, sin lo que ya cuenta otro evento: el cambio de un fichero de cuentas y los ficheros que useradd copia
    de /etc/skel (el de usuario o de grupo de la misma foto), y el puerto que abre Docker (el suyo)."""
    apts = [e for e in todos if e.tipo == "sistema.apt"]
    usuarios = [e for e in todos if e.tipo == "sistema.usuario"]
    docker = [e for e in todos if e.tipo == "sistema.docker"]
    explicados = {e.momento for e in todos if e.tipo in ("sistema.usuario", "sistema.grupo")}

    def explicado(e: Evento) -> bool:
        return (e.tipo == "sistema.fichero" and e.datos.get("ruta") in CUENTAS and e.datos.get("cambio") == "cambiado"
                and "detalle" not in e.datos and e.momento in explicados)  # solo contenido: con permisos, no
    return [e for e in todos if es_paso(e, apts) and not explicado(e) and not de_skel(e, usuarios)
            and not de_docker(e, docker)]


def _identidad(evento: Evento) -> str:
    """Lo que identifica un paso: el mismo fichero cambiado dos veces es un solo paso, y mil unidades de un usuario o
    todos los puertos que publica Docker también."""
    if evento.tipo == "sistema.docker":
        return "publicado"
    if evento.tipo == "sistema.fichero" and en_masa(_dato(evento, "ruta")):
        return str(en_masa(_dato(evento, "ruta")))
    campos = {
        "sistema.usuario": ("usuario", "cambio"), "sistema.grupo": ("grupo", "usuario"),
        "sistema.clave": ("usuario", "fichero"), "sistema.fichero": ("ruta",),
        "sistema.puerto": ("protocolo", "puerto"), "sistema.nftables": ("tabla",), "fail2ban.estado": ("cambio",),
    }[evento.tipo]
    return ":".join(_dato(evento, c) for c in campos)


def _hora_ancla(evento: Evento) -> "datetime | None":
    """Cuándo empezó la entrada: la del registro de SSH, o el «desde» de la sesión (no cuando se vio)."""
    if evento.tipo == "ssh.entrada":
        return evento.momento
    if evento.tipo == "sistema.sesion" and evento.datos.get("cambio") == "abierta":
        try:
            return datetime.fromisoformat(_dato(evento, "desde")).replace(tzinfo=evento.momento.tzinfo)
        except ValueError:
            return evento.momento
    return None


def _anclas(todos: "list[Evento]") -> "list[tuple[datetime, Evento]]":
    anclas: "list[tuple[datetime, Evento]]" = []
    for evento in todos:
        hora = _hora_ancla(evento)
        usuario = _dato(evento, "usuario")
        if hora is None:
            continue
        for i, (otra_hora, otra) in enumerate(anclas):
            if _dato(otra, "usuario") == usuario and abs(otra_hora - hora) < JUNTAR:
                if otra.tipo != "ssh.entrada" and evento.tipo == "ssh.entrada":
                    anclas[i] = (min(hora, otra_hora), evento)  # la de SSH dice más (país y método)
                break
        else:
            anclas.append((hora, evento))
    return sorted(anclas, key=lambda a: a[0])


def _cadena(ancla: Evento, hora: datetime, pasos: "list[Evento]", minimo: int, contexto: Contexto,
            tambien: "list[str]") -> Aviso:
    usuario, n = _dato(ancla, "usuario"), len(pasos)
    minutos = max(1, -(-int((pasos[-1].momento - hora).total_seconds()) // 60))
    if ancla.tipo == "ssh.entrada":
        metodo = _dato(ancla, "metodo")
        origen = f"desde {contexto.nombre_pais(ancla.pais)}, {METODOS.get(metodo, 'con ' + metodo)}"
    else:
        origen = f"sesión {_dato(ancla, 'servicio')}"
    cuerpo = [f"Hora de la entrada: {hora.isoformat(timespec='seconds')} ({origen})"]
    # El contrato junta los espacios de cada línea (R4): los pasos van con un guion, no sangrados.
    cuerpo += [f"- {p.momento.strftime('%H:%M')} {describir(p)}" for p in pasos[:MAXIMO_LINEAS]]
    if n > MAXIMO_LINEAS:
        cuerpo.append(f"Y {n - MAXIMO_LINEAS} más.")
    if tambien:
        cuerpo.append(f"{', '.join(tambien)}, de confianza, también había entrado: los pasos pueden ser suyos.")
    cuerpo.append("Este ritmo es el de un programa o un ataque automatizado, no el de una persona.")
    cuerpo.append("Qué hacer ya: corta la sesión (loginctl terminate-session), bloquea la cuenta y revisa los pasos de "
                  "arriba.")
    nivel = max(x for x in (minimo, *NIVELES) if x <= n)
    return Aviso(
        tipo="cadena.ataque", gravedad=Gravedad.CRITICO,
        titulo=f"Posible ataque en marcha: entrada de {usuario} y {n} pasos para quedarse en {minutos} "
               + ("minuto" if minutos == 1 else "minutos"),
        cuerpo="\n".join(cuerpo), clave=f"cadena.ataque:{usuario}:{int(hora.timestamp())}:{nivel}", repetir=REPETIR,
    )


def _cadenas(anclas, pasos, de_esta_pasada, ventana, opciones, contexto) -> Iterator[Aviso]:
    """Una cadena por cada entrada con bastantes pasos de ese usuario en su ventana.

    Los pasos son del último que entró, sin contar las cuentas de confianza (Ansible) si había alguien más: callarlos
    dejaría que un atacante se escondiera detrás de ellas. El aviso dice entonces que pueden ser suyos. Una entrada que cae en la ventana de una cadena ya dada es de esa misma cadena. Y solo se da si algo
    de ella es de esta pasada: al caducar la primera entrada, las siguientes no la repiten.
    """
    confianza = opciones["usuarios_de_confianza"]
    suyos: "dict[str, list[Evento]]" = {}
    dudosos: "dict[int, str]" = {}  # el paso -> la cuenta de confianza que había entrado después
    for paso in pasos:
        cerca = [_dato(a, "usuario") for hora, a in anclas if hora <= paso.momento <= hora + ventana]
        otros = [u for u in cerca if u not in confianza]
        if otros:
            suyos.setdefault(otros[-1], []).append(paso)
            if cerca[-1] in confianza:
                dudosos[id(paso)] = cerca[-1]
    hasta: "dict[str, datetime]" = {}
    for hora, ancla in anclas:
        usuario = _dato(ancla, "usuario")
        if usuario in confianza or (usuario in hasta and hora <= hasta[usuario]):
            continue
        dentro: "dict[str, Evento]" = {}
        for paso in suyos.get(usuario, []):
            if hora <= paso.momento <= hora + ventana:
                dentro.setdefault(f"{paso.tipo}:{_identidad(paso)}", paso)
        if len(dentro) >= opciones["pasos"]:
            hasta[usuario] = hora + ventana
            if any(id(e) in de_esta_pasada for e in (ancla, *dentro.values())):
                tambien = sorted({dudosos[id(p)] for p in dentro.values() if id(p) in dudosos})
                yield _cadena(ancla, hora, list(dentro.values()), opciones["pasos"], contexto, tambien)


def _ignorado(evento: Evento, patrones) -> bool:
    return evento.tipo == "sistema.fichero" and any(fnmatch.fnmatchcase(_dato(evento, "ruta"), p) for p in patrones)


def _recreado(evento: Evento, todos: "list[Evento]") -> bool:
    """El puerto lo publicaba Docker a la red hasta hace poco: su contenedor se ha vuelto a crear (ADR 0025)."""
    return evento.tipo in ("sistema.docker", "sistema.puerto") and any(
        e.tipo == "sistema.docker" and e.datos.get("cambio") == "retirado"
        and all(e.datos.get(campo) == evento.datos.get(campo) for campo in ("protocolo", "puerto", "ambito"))
        and evento.momento - VUELVE <= e.momento <= evento.momento for e in todos)


def _fantasma(evento: Evento, todos: "list[Evento]", ventana: timedelta, contexto: Contexto) -> "Aviso | None":
    if contexto.arranque is not None and evento.momento - contexto.arranque < ARRANQUE:
        return None
    for otro in todos:
        if otro.tipo in ACTIVIDAD:
            hora = _hora_ancla(otro) or otro.momento
            if evento.momento - ventana <= max(hora, otro.momento) and min(hora, otro.momento) <= evento.momento:
                return None
    minutos = int(ventana.total_seconds() // 60)
    cuerpo = [
        f"Hora: {evento.momento.isoformat(timespec='seconds')}",
        f"No había nadie conectado, nadie ha entrado por SSH en los {minutos} minutos anteriores y no es cosa de apt.",
    ]
    en_la_web = [e for e in todos if e.tipo == "web.proceso" and e.momento <= evento.momento]
    en_las_subidas = [e for e in todos if e.tipo == "web.fichero" and e.momento <= evento.momento
                      and _dato(e, "que") not in ("carpeta", "enlace")]
    if en_la_web:  # ADR 0023
        visto = en_la_web[-1]
        cuerpo.append(f"A las {visto.momento.strftime('%H:%M')} había {acceso_web.describir(visto)} "
                      f"{acceso_web.dentro(visto)}: lo más probable es que haya entrado por la web.")
    elif en_las_subidas:
        visto = en_las_subidas[-1]
        cuerpo.append(f"A las {visto.momento.strftime('%H:%M')} se vio {acceso_web.describir_fichero(visto)} en las "
                      f"subidas{acceso_web.de_quien([visto], ' de la web')} ({_dato(visto, 'ruta')}): lo más probable es "
                      "que haya entrado por la web.")
    else:
        cuerpo.append("Lo más probable es que alguien haya entrado por la web o por otro servicio: revisa qué procesos "
                      "corren y qué ha cambiado.")
    # Los segundos van delante: la clave se corta a 200 caracteres y una ruta larga no debe comérselos. Lo que un usuario
    # puede crear en masa no los lleva: un aviso cada hora, no uno en cada pasada.
    cual = f"{evento.tipo}:{_identidad(evento)}"
    if not en_masa(_dato(evento, "ruta")):
        cual = f"{int(evento.momento.timestamp())}:{cual}"
    return Aviso(
        tipo="cadena.fantasma", gravedad=Gravedad.CRITICO, titulo=f"Cambio sin nadie conectado: {describir(evento)}",
        cuerpo="\n".join(cuerpo),
        clave=f"cadena.fantasma:{cual}",
    )


def evaluar(eventos: Iterable[Evento], opciones: dict, contexto: Contexto) -> Iterator[Aviso]:
    eventos = list(eventos)
    todos = sorted((*contexto.recientes, *eventos), key=lambda e: e.momento)
    ventana = timedelta(minutes=opciones["minutos"])

    de_esta_pasada = {id(e) for e in eventos}
    pasos_de_verdad = _pasos(todos)
    yield from _cadenas(_anclas(todos), pasos_de_verdad, de_esta_pasada, ventana, opciones, contexto)

    if opciones["fantasma"] and contexto.conectados == ():
        vistos = set()
        for evento in pasos_de_verdad:
            cual = (evento.tipo, _identidad(evento))
            if (id(evento) in de_esta_pasada and cual not in vistos
                    and not _ignorado(evento, opciones["fantasma_ignorar"]) and not _recreado(evento, todos)):
                vistos.add(cual)
                aviso = _fantasma(evento, todos, ventana, contexto)
                if aviso:
                    yield aviso
