"""Alguien ha entrado por la web (ADR 0023).

Quien aprovecha un fallo de la web ejecuta órdenes con su usuario. Se ve en cuatro cosas: una shell dentro del servicio
web, un programa que corre desde una carpeta temporal o ya borrado, un intento fallido de sudo o su, y una conexión a un
puerto raro de internet. Y deja un programa en una carpeta de subidas, para volver cuando quiera. Las tres primeras
y el programa son CRITICO: una web sana no las hace. La conexión sola es URGENTE, porque hay
aplicaciones que usan sus propios puertos.

La web puede estar en un contenedor de Docker (ADR 0024): su servicio es «docker:<nombre>». Ahí no hay sudo ni su que
mirar, y sus usuarios son otros: nunca se juntan con los del servidor.

Todo lo de un servicio en una pasada sale en un solo aviso. La clave lleva el servicio y las señales, no el número del
proceso: una shell nueva cada minuto no manda un correo cada minuto.
"""

import fnmatch
import hashlib
import os
import re
import shlex
from typing import Iterable, Iterator

from atalaya.nucleo.config import Lista, Opcion, Texto
from atalaya.nucleo.contratos import API, Aviso, Contexto, Evento, Gravedad  # noqa: F401 - API es del contrato

NOMBRE = "acceso_web"
OPCIONES = {
    "ignorar": Opcion(
        Lista(Texto(300, r"[A-Za-z0-9@._:\\*-]{1,108}:/?[A-Za-z0-9._+/*-]{1,150}", "php8.4-fpm.service:dash")), "",
        "Programas normales en un servicio web, como servicio:programa (con *); en un contenedor, docker:nombre:programa. El programa, por su nombre o con su "
        "ruta. Uno de una carpeta temporal, siempre con su ruta.",
    ),
}
MAXIMO_LINEAS = 10
_INTERPRETE = re.compile(r"(?:python|perl|ruby)[0-9.]*")
_RED = re.compile(r"nc|nc\..*|ncat|socat|telnet")
_DE_DOCKER = "docker:"
_ORDEN = ("shell", "temporal", "borrado", "sudo", "conexion")
_POR_QUE = {
    "shell": "Un servidor web no deja una shell ni un intérprete abiertos. Lo más probable es que alguien esté ejecutando "
             "órdenes por un fallo de la web.",
    "temporal": "Una web no ejecuta programas de una carpeta temporal. Es donde un atacante deja sus herramientas.",
    "borrado": "Borrar un programa mientras corre es una forma de esconderlo.",
    "sudo": "El usuario de la web no tiene por qué usar sudo ni su: es lo que prueba un atacante para llegar a root.",
    "conexion": "Las shells inversas y los programas de control remoto usan conexiones así.",
}


def _dato(evento: Evento, campo: str) -> str:
    return str(evento.datos.get(campo, "?"))


def describir(evento: Evento) -> str:
    """Qué es un web.proceso, sin decir dónde. También lo usa la regla cadena."""
    senal, nombre = _dato(evento, "senal"), os.path.basename(_dato(evento, "programa"))
    if senal == "temporal":
        return "un programa en una carpeta temporal"
    if senal == "borrado":
        return "un programa que ya no está en el disco"
    if _INTERPRETE.fullmatch(nombre):
        return f"un intérprete ({nombre})"
    return f"una herramienta de red ({nombre})" if _RED.fullmatch(nombre) else "una shell"


def _contenedor(evento: Evento) -> str:
    """El nombre del contenedor, o nada si es un servicio del servidor."""
    servicio = str(evento.datos.get("servicio", ""))
    return servicio.removeprefix(_DE_DOCKER) if servicio.startswith(_DE_DOCKER) else ""


def dentro(evento: Evento) -> str:
    """Dónde se ha visto un web.proceso. También lo usa la regla cadena."""
    if _contenedor(evento):
        return f"dentro del contenedor {_contenedor(evento)}"
    servicio = _dato(evento, "servicio")
    return f"dentro de {'un servicio web' if servicio.startswith('(') else servicio}"


def _ignorado(evento: Evento, patrones: Iterable[str]) -> bool:
    programa = _dato(evento, "programa")
    for patron in patrones:
        servicio, _, cual = patron.rpartition(":")
        # Un nombre sin ruta solo vale para las shells: si no, bastaría con llamar «dash» a un programa de /tmp.
        valor = programa if "/" in cual else os.path.basename(programa) if _dato(evento, "senal") == "shell" else ""
        if fnmatch.fnmatchcase(_dato(evento, "servicio"), servicio) and fnmatch.fnmatchcase(valor, cual) and valor:
            return True
    return False


def _unicos(valores: Iterable) -> list:
    return list(dict.fromkeys(valores))


def _probado(fallos: "list[Evento]") -> str:
    return f"{_dato(fallos[0], 'usuario')} ha probado {' y '.join(_unicos(_dato(f, 'programa') for f in fallos))}"


def _intruso(procesos: "list[Evento]", fallos: "list[Evento]", conexiones: "list[Evento]") -> Aviso:
    senales = {_dato(p, "senal") for p in procesos}
    senales |= {nombre for nombre, eventos in (("sudo", fallos), ("conexion", conexiones)) if eventos}
    procesos = sorted(procesos, key=lambda p: (*_ORDEN, _dato(p, "senal")).index(_dato(p, "senal")))
    cuerpo = []
    for p in procesos[:MAXIMO_LINEAS]:
        cuerpo.append(f"Usuario: {_dato(p, 'usuario')}. Programa: {_dato(p, 'programa')}. Proceso: {_dato(p, 'pid')}. "
                      f"Visto a las {p.momento.strftime('%H:%M')}.")
    if len(procesos) > MAXIMO_LINEAS:
        cuerpo.append(f"Y {len(procesos) - MAXIMO_LINEAS} más.")
    if fallos:
        cuerpo.append(f"A las {fallos[0].momento.strftime('%H:%M')}, {_probado(fallos)}, y no le han dejado.")
    if conexiones:
        cuerpo.append(_conectado(conexiones))
    cuerpo += [_POR_QUE[senal] for senal in _ORDEN if senal in senales]
    cuerpo.append("Qué hacer ya:")
    if procesos:
        servicio, contenedor = _dato(procesos[0], "servicio"), _contenedor(procesos[0])
        titulo = f"Posible intruso por la web: {describir(procesos[0])} {dentro(procesos[0])}"
        pids = ",".join(_unicos(_dato(p, "pid") for p in procesos[:MAXIMO_LINEAS]))
        cuerpo.append(f"- Mira qué es: sudo ps -o user,lstart,args -p {pids}")
        if contenedor:
            cuerpo.append(_pausar(contenedor))
        elif servicio.startswith("(") or "@." in servicio:  # sin su nombre de verdad no hay orden que copiar
            cuerpo.append("- Corta el acceso: para ese servicio web (la web dejará de funcionar)")
        else:
            cuerpo.append(f"- Corta el acceso: sudo systemctl stop {shlex.quote(servicio)} (la web dejará de funcionar)")
        cual = servicio
    else:
        cual = _dato(fallos[0], "usuario")
        titulo = f"Posible intruso por la web: {_probado(fallos)}"
        cuerpo.append(f"- Mira qué está haciendo: sudo ps -u {shlex.quote(cual)} -o pid,lstart,args")
        cuerpo.append("- Corta el acceso: para el servidor web (la web dejará de funcionar)")
    if procesos and _contenedor(procesos[0]):
        cuerpo.append("- No borres el contenedor ni uses «docker compose down»: dentro está por dónde ha entrado.")
    else:
        cuerpo.append("- No borres nada todavía: los ficheros y los registros dicen por dónde ha entrado.")
    if len(senales) > 1:
        titulo += f" y {len(senales) - 1} {'señal' if len(senales) == 2 else 'señales'} más"
    return Aviso(tipo="web.intruso", gravedad=Gravedad.CRITICO, titulo=titulo, cuerpo="\n".join(cuerpo),
                 clave=f"web.intruso:{cual}:{','.join(sorted(senales))}")


def _pausar(*contenedores: str) -> str:
    """docker pause, y no stop: lo congela con todo dentro. Al parar uno creado con --rm, Docker lo borra."""
    return f"- Corta el acceso: sudo docker pause {shlex.join(contenedores)} (la web dejará de funcionar)"


def _conectado(conexiones: "list[Evento]") -> str:
    puertos = _unicos(_dato(c, "puerto") for c in conexiones)[:MAXIMO_LINEAS]
    contenedor = _contenedor(conexiones[0])
    quien = f"El contenedor {contenedor}" if contenedor else _dato(conexiones[0], "usuario")
    return (f"{quien} está conectado a una dirección de internet, "
            f"{'al puerto' if len(puertos) == 1 else 'a los puertos'} {', '.join(puertos)}.")


def _conexion(conexiones: "list[Evento]") -> Aviso:
    usuario, contenedor = _dato(conexiones[0], "usuario"), _contenedor(conexiones[0])
    hora = f"Hora: {conexiones[0].momento.isoformat(timespec='seconds')}"
    if contenedor:
        cual = shlex.quote(contenedor)
        return Aviso(
            tipo="web.conexion", gravedad=Gravedad.URGENTE, clave=f"web.conexion:{_DE_DOCKER}{contenedor}",
            titulo=f"El contenedor {contenedor} está conectado a un puerto raro de internet",
            cuerpo="\n".join([
                hora, _conectado(conexiones), _POR_QUE["conexion"],
                # Su red es otra: el «ss» del servidor no la ve.
                *_orden("- Mira qué programa es: sudo nsenter -n -t \"$(sudo docker inspect -f '{{.State.Pid}}' "
                        f"{cual})\" ss -tnp"),
                f"- Si no es tuyo, córtalo: sudo docker pause {cual} (la web dejará de funcionar)",
                "- Si es de tu aplicación, añade el puerto a puertos_normales, en la sección [web].",
            ]),
        )
    return Aviso(
        tipo="web.conexion", gravedad=Gravedad.URGENTE,
        titulo=f"El usuario de la web, {usuario}, está conectado a un puerto raro de internet",
        cuerpo="\n".join([
            hora, _conectado(conexiones), _POR_QUE["conexion"],
            "Mira qué programa es: sudo ss -tnp",
            "Si es de tu aplicación, añade el puerto a puertos_normales, en la sección [web].",
        ]),
        clave=f"web.conexion:{usuario}",
    )


# --- Las carpetas de subidas ---------------------------------------------------------------------------------

_RARO = re.compile(r"(?:(/.*)/\(nombre|\(ruta) rar[oa], inodo ([0-9]+)\)(?:/.*)?")
# Lo que se sugiere poner en subidas_ignorar. Las carpetas las puede haber creado el atacante: sin comas, *, corchetes ni
# nada que haga que la línea ignore otra cosa.
_PARA_IGNORAR = re.compile(r"(?:/[A-Za-z0-9._@+-][A-Za-z0-9._@+ -]*){3,}")
_TWIG = re.compile(r"(/.+/sites/[^/]+/files/php/twig)/.+")  # la caché de Drupal
MAXIMO_JUNTOS = 3   # contenedores que se nombran en una línea
MAXIMO_ORDEN = 280  # una línea del cuerpo se corta a 300: una orden a medias es peor que ninguna


def twig(ruta: str) -> "str | None":
    """Lo que hay que poner en subidas_ignorar si «ruta» es de la caché de Drupal. También lo usa «comprobar»."""
    encontrado = _TWIG.fullmatch(ruta)
    return f"{encontrado[1]}/*" if encontrado and _PARA_IGNORAR.fullmatch(encontrado[1]) else None


def describir_fichero(evento: Evento) -> str:
    que, cambio = _dato(evento, "que"), _dato(evento, "cambio")
    nombre = {"htaccess": ".htaccess", "ini": ".user.ini"}.get(que)
    return f"un {nombre} {cambio}" if nombre else "un fichero PHP nuevo"


def _hora_de(evento: Evento) -> str:
    fecha, _, hora = _dato(evento, "cuando").partition("T")
    return f"{fecha[8:10]}/{fecha[5:7]} a las {hora[:5]}"


def _contenedores_de(eventos: Iterable[Evento]) -> "list[str]":
    """Los de los volúmenes de Docker en los que ha aparecido algo (ADR 0024)."""
    return _unicos(c for e in eventos for c in str(e.datos.get("contenedores", "")).split(",") if c)


def de_quien(eventos: "list[Evento]", si_no: str = "") -> str:
    """« del contenedor tienda», si todo lo que ha aparecido está en volúmenes de Docker. También lo usa cadena."""
    if not all(e.datos.get("contenedores") for e in eventos):
        return si_no
    todos = _contenedores_de(eventos)
    if len(todos) > MAXIMO_JUNTOS:
        return f" de {len(todos)} contenedores"
    if len(todos) == 1:
        return f" del contenedor {todos[0]}"
    return f" de los contenedores {', '.join(todos[:-1])} y {todos[-1]}"


def _cortar(eventos: "list[Evento]") -> "list[str]":
    todos = _contenedores_de(eventos)
    if not todos:
        return []
    juntos = MAXIMO_JUNTOS
    while juntos > 1 and len(_pausar(*todos[:juntos])) > MAXIMO_ORDEN:
        juntos -= 1
    lineas, demas = [_pausar(*todos[:juntos])], todos[juntos:]
    if demas:
        lineas += _orden(f"- Haz lo mismo con: {', '.join(demas)}.") or ["- Haz lo mismo con los demás."]
    return [*lineas, "- No borres el contenedor ni el volumen, ni uses «docker compose down -v»: dentro está por dónde ha "
                     "entrado."]


def _orden(texto: str) -> "list[str]":
    return [texto] if len(texto) <= MAXIMO_ORDEN else []


# (qué, cambio): título si es uno solo, qué se dice de cada sitio
_SIN_MIRAR = {
    ("carpeta", "sin-permiso"): ("Una carpeta de las subidas de la web ya no se puede mirar",
                                 "Atalaya ya no tiene permiso para entrar"),
    ("carpeta", "enlace"): ("Una carpeta de subidas de la web ahora es un enlace", "ahora es un enlace a otro sitio"),
    ("carpeta", "demasiadas"): ("Hay demasiadas carpetas en las subidas de la web para mirarlas todas",
                                "tiene tantas carpetas dentro que no se han mirado todas"),
    ("carpeta", "codigo"): ("Una carpeta de subidas de la web ha dejado de mirarse",
                            "ahora parece el código de una aplicación conocida, y no se mira"),
    ("enlace", ""): ("Un enlace a otro sitio en las subidas de la web", "un enlace a otro sitio, y Atalaya no los sigue"),
}


def _sin_mirar(evento: Evento) -> "tuple[str, str]":
    que = _dato(evento, "que")
    return _SIN_MIRAR.get((que, "" if que == "enlace" else _dato(evento, "cambio")), _SIN_MIRAR["carpeta", "sin-permiso"])


def _orden_para(ruta: str, normal: str) -> "list[str]":
    """La orden para mirar «ruta», o para encontrarla por su inodo si su nombre no se puede decir."""
    raro = _RARO.fullmatch(ruta)
    if raro:
        donde_ = shlex.quote(raro[1]) if raro[1] else "/var/www /srv"
        return _orden(f"- Mira cuál es: sudo find {donde_} -xdev -inum {raro[2]}")
    return _orden(normal.format(shlex.quote(ruta)))


def _entre_parentesis(evento: Evento) -> str:
    suyos = str(evento.datos.get("contenedores", "")).replace(",", ", ")
    return f" (contenedor {suyos})" if suyos else ""


def _escondidas(eventos: "list[Evento]", clave: str) -> Aviso:
    cuantas = max([len(eventos), *(e.datos["cuantos"] for e in eventos if type(e.datos.get("cuantos")) is int)])
    primera = eventos[0]
    normal = "- Mira qué hay: sudo ls -la -- {}"
    if _dato(primera, "cambio") == "demasiadas":
        normal = "- Busca los programas de estos dos días: sudo find {} -xdev -iname '*.ph*' -ctime -2"
    return Aviso(
        tipo="web.fichero", gravedad=Gravedad.URGENTE, clave=clave,
        titulo=_sin_mirar(primera)[0] if cuantas == 1 else
               f"{cuantas} sitios de las subidas de la web que Atalaya no puede mirar",
        cuerpo="\n".join([
            *(f"{_dato(e, 'ruta')}: {_sin_mirar(e)[1]}{_entre_parentesis(e)}." for e in eventos[:MAXIMO_LINEAS]),
            *([f"Y {cuantas - len(eventos[:MAXIMO_LINEAS])} más."] if cuantas > len(eventos[:MAXIMO_LINEAS]) else []),
            "Es una forma de esconder un programa. También puede ser un cambio tuyo o de tu aplicación.",
            *_orden_para(_dato(primera, "ruta"), normal),
        ]),
    )


def _subidas(eventos: "list[Evento]") -> Aviso:
    escondidas = [e for e in eventos if _dato(e, "que") in ("carpeta", "enlace")]
    ficheros = [e for e in eventos if e not in escondidas]
    huella = hashlib.sha256("\n".join(sorted(f"{_dato(e, 'ruta')} {_dato(e, 'cuando')}" for e in eventos)).encode())
    clave = f"web.fichero:{huella.hexdigest()[:16]}"
    if not ficheros:
        return _escondidas(escondidas, clave)
    cuantos = max([len(ficheros), *(e.datos["cuantos"] for e in ficheros if type(e.datos.get("cuantos")) is int)])
    ques = {_dato(e, "que") for e in ficheros}
    if cuantos == 1:
        que = describir_fichero(ficheros[0])
    else:
        que = f"{cuantos} ficheros {'PHP nuevos' if ques == {'php'} else 'que ejecutan código'}"
    cuerpo = [f"{_dato(e, 'ruta')} ({_hora_de(e)})" for e in ficheros[:MAXIMO_LINEAS]]
    if cuantos > len(cuerpo):
        cuerpo.append(f"Y {cuantos - len(cuerpo)} más.")
    if "php" in ques:
        cuerpo.append("En una carpeta de subidas van fotos y documentos, no programas. Es lo que deja quien aprovecha un "
                      "fallo de la web para volver cuando quiera.")
    if ques - {"php"}:
        cuerpo.append("Un .htaccess o un .user.ini puede hacer que una foto se ejecute como si fuera un programa.")
    cuerpo += [f"Además, puede haber algo escondido. {_dato(e, 'ruta')}: {_sin_mirar(e)[1]}." for e in escondidas[:3]]
    cuerpo.append("Qué hacer ya:")
    en_docker = [e for e in ficheros if e.datos.get("contenedores")]
    # Uno del servidor delante: ahí no hay contenedor que parar, y las órdenes son para él.
    primero = min(ficheros, key=lambda e: (e in en_docker, _dato(e, "que") != "php"))
    ruta = _dato(primero, "ruta")
    raro = _RARO.fullmatch(ruta)
    cuerpo += _orden_para(ruta, "- Mira de quién es y de cuándo: sudo stat -- {}")
    if primero not in en_docker:
        cuerpo.append("- No lo abras en el navegador: se ejecutaría.")
        cuerpo.append("- No lo borres todavía: su fecha y los registros de la web dicen por dónde han entrado.")
    if primero not in en_docker and not raro and _dato(primero, "que") == "php":
        cuerpo += _orden(f"- Para que deje de funcionar: sudo chmod 000 -- {shlex.quote(ruta)} (si es un enlace, no: "
                         "cambiaría el fichero al que apunta)")
    cuerpo += _cortar(en_docker)
    ignorar = twig(ruta) or (ruta if _PARA_IGNORAR.fullmatch(ruta) else None)
    if ignorar and not raro:
        suyo = "Parece la caché de Drupal. Solo si esa web usa Drupal" if twig(ruta) else "Si lo ha puesto tu aplicación"
        cuerpo += _orden(f"{suyo}, para que no avise, en la sección [web]: subidas_ignorar = {ignorar}")
    return Aviso(tipo="web.fichero", gravedad=Gravedad.CRITICO, clave=clave, cuerpo="\n".join(cuerpo),
                 titulo=f"Posible intruso por la web: {que} en las subidas{de_quien(ficheros)}")


def evaluar(eventos: Iterable[Evento], opciones: dict, contexto: Contexto) -> Iterator[Aviso]:
    servicios: "dict[str, list[Evento]]" = {}
    fallos: "dict[str, list[Evento]]" = {}
    conexiones: "dict[str, list[Evento]]" = {}
    ficheros: "list[Evento]" = []
    # Una aplicación propia puede correr con la cuenta de una persona: si está conectada, el fallo de sudo es suyo.
    sospechosos = contexto.usuarios_web - {str(s.get("usuario")) for s in contexto.conectados or ()}
    for evento in eventos:
        if evento.tipo == "web.proceso" and not _ignorado(evento, opciones["ignorar"]):
            servicios.setdefault(_dato(evento, "servicio"), []).append(evento)
        elif evento.tipo == "sudo.fallo" and _dato(evento, "usuario") in sospechosos:
            fallos.setdefault(_dato(evento, "usuario"), []).append(evento)
        elif evento.tipo == "web.conexion":
            # Las de un contenedor van con él, y no con su usuario.
            conexiones.setdefault(str(evento.datos.get("servicio") or _dato(evento, "usuario")), []).append(evento)
        elif evento.tipo == "web.fichero":
            ficheros.append(evento)
    if ficheros:
        yield _subidas(ficheros)
    contados = set()
    for servicio, procesos in servicios.items():
        en_docker = servicio.startswith(_DE_DOCKER)
        usuarios = [servicio] if en_docker else _unicos(_dato(p, "usuario") for p in procesos)
        contados.update(usuarios)
        yield _intruso(procesos, [f for u in usuarios for f in fallos.get(u, [])],
                       [c for u in usuarios for c in conexiones.get(u, [])])
    for usuario, suyos in fallos.items():
        if usuario not in contados:
            contados.add(usuario)
            yield _intruso([], suyos, conexiones.get(usuario, []))
    for usuario, suyas in conexiones.items():
        if usuario not in contados:
            yield _conexion(suyas)
