"""Interpretar la foto del sistema (ADR 0006) y convertir lo que cambia entre dos fotos en eventos (ADR 0007).

Cada línea se compara entera con su formato; las que no encajan se cuentan y se ignoran. Las reglas no ven la foto:
ven eventos sistema.* ya validados, como cualquier otro.

La foto 2 (ADR 0020) va por sitios («mira base», «mira cron»…). Solo se compara lo de los sitios que están en las dos
fotos: lo de un sitio nuevo es la línea base, no un aviso. La foto 1 es toda del sitio «base».
"""

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime

from atalaya.nucleo.contratos import ContratoRoto, Evento

USUARIO = r"[a-z_][a-z0-9_.-]{0,31}\$?"
HUELLA = r"[0-9a-f]{64} \d{1,10} [0-7]{4}"
ESTADOS = ("ausente", "inseguro", "sin-acceso", "grande", "error")
_ESTADO = "|".join(ESTADOS)
SITIOS = ("base", "cron", "systemd", "entrar", "puertas")
NOMBRES_SITIOS = {"cron": "cron de cada usuario", "systemd": "systemd", "entrar": "lo que se ejecuta al entrar",
                  "puertas": "puertas traseras"}
_RUTA = rf"/\S{{1,300}}|~{USUARIO}/\S{{1,300}}"  # las de la casa de un usuario: ~usuario/…
_MIRA = re.compile(r"mira ([a-z]{1,20})")
_CARPETA = re.compile(r"\d{1,10} [0-7]{4}|ausente")  # el valor normal de una carpeta (el de un fichero lleva huella)
_DE_FICHEROS = ("huella", "carpeta", "demasiados", "enlace")  # lo único que puede ir fuera de «base»
_LINEAS = {
    "huella": re.compile(rf"huella ({_RUTA}) (?:({HUELLA})( apt)?|({_ESTADO}))"),
    "enlace": re.compile(rf"enlace ({_RUTA}) ([A-Za-z0-9._@+/-]{{1,300}})"),
    "carpeta": re.compile(r"carpeta (/\S{1,300}) (\d{1,10} [0-7]{4}|ausente|inseguro|sin-indice)"),
    "demasiados": re.compile(r"carpeta (/\S{1,300}) demasiados \d{1,10}"),
    "usuario": re.compile(rf"usuario ({USUARIO}) (\d{{1,10}}) (\d{{1,10}}) (shell|sin-shell)"),
    "raros": re.compile(r"usuarios raros \d{1,10}"),
    "grupo": re.compile(rf"grupo (sudo|admin|wheel) (\d{{1,10}})(?: ({USUARIO}))?"),
    "clave": re.compile(rf"clave ({USUARIO}) (authorized_keys2?) ({HUELLA}|{_ESTADO})"),
    "puerto": re.compile(r"puerto (tcp|udp) (\d{1,5}) (local|red)"),
    "puertos": re.compile(r"puertos (tcp|udp) error"),
    "nftables": re.compile(r"nftables ([a-z0-9]{1,20} [A-Za-z0-9._@+-]{1,100}) ([0-9a-f]{64})"),
    "nft_estado": re.compile(r"nftables (ausente|error|vacío|grande)"),
    "docker": re.compile(r"docker reglas ([0-9a-f]{64}|ninguna)"),
    "docker_puerto": re.compile(r"docker puerto (tcp|udp) (\d{1,5}) (local|red)"),
}
SIN_REGLAS = hashlib.sha256(b"").hexdigest()  # una tabla en la que no hay nada que haga algo (cortafuegos.py)


@dataclass
class Foto:
    ficheros: "dict[str, str]" = field(default_factory=dict)     # ruta (fichero o carpeta) -> huella o estado
    usuarios: "dict[str, tuple[int, str]]" = field(default_factory=dict)  # nombre -> (uid, shell|sin-shell)
    grupos: "dict[str, set[str]]" = field(default_factory=dict)  # sudo, admin, wheel -> miembros
    claves: "dict[tuple[str, str], str]" = field(default_factory=dict)  # (usuario, fichero) -> huella o estado
    puertos: "set[tuple[str, int, str]]" = field(default_factory=set)
    nftables: "dict[str, str]" = field(default_factory=dict)     # tabla -> huella; «*» -> estado de nft
    docker: "str | None" = None       # huella de las reglas de Docker o «ninguna»; None, si no se sabe (ADR 0025)
    docker_puertos: "dict[tuple[str, int], str]" = field(default_factory=dict)  # (protocolo, puerto) -> local|red
    raras: int = 0
    sitios: "set[str]" = field(default_factory=set)              # los sitios que mira esta foto (ADR 0020)
    sitio_de: "dict[str, str]" = field(default_factory=dict)     # ruta -> su sitio
    apt: "set[str]" = field(default_factory=set)                 # rutas que coinciden con lo que dejó apt


def interpretar(datos: bytes) -> Foto:
    """Lanza ValueError si no es una foto de la versión 1 o 2."""
    lineas = datos.decode("utf-8", "replace").split("\n")
    if lineas[0] not in ("foto 1", "foto 2"):
        raise ValueError("no es una foto de la versión 1 ni de la 2")
    foto = Foto()
    sitio = "base" if lineas[0] == "foto 1" else None  # en la foto 2, nada vale antes del primer «mira»
    if sitio:
        foto.sitios.add(sitio)
    for linea in lineas[1:]:
        if not linea:
            continue
        mira = _MIRA.fullmatch(linea) if lineas[0] == "foto 2" else None
        if mira:
            sitio = mira.group(1) if mira.group(1) in SITIOS and mira.group(1) not in foto.sitios else None
            if sitio:
                foto.sitios.add(sitio)
            else:
                foto.raras += 1  # un sitio que no existe o repetido: lo que va en él tampoco vale
            continue
        for que, patron in _LINEAS.items():
            coincide = patron.fullmatch(linea)
            if coincide and sitio and (sitio == "base" or que in _DE_FICHEROS):
                _anotar(foto, que, coincide.groups(), sitio)
                break
        else:
            foto.raras += 1
    return foto


def completar(antes: str, ahora: str) -> "tuple[str, list[str]]":
    """La foto «ahora» con lo último que se vio de cada carpeta que no se ha podido mirar («sin-indice»), y esas
    carpetas. Sin esto, al volver el índice todo sería línea base, y con ello lo añadido mientras faltaba."""
    ciegas = [linea.split(" ")[1] for linea in ahora.split("\n")
              if linea.startswith("carpeta ") and linea.endswith(" sin-indice") and linea.count(" ") == 2]
    lineas = []
    for linea in ahora.split("\n"):
        partes = linea.split(" ")
        if partes[0] == "carpeta" and partes[-1] == "sin-indice" and len(partes) == 3:
            de_antes = [x for x in antes.split("\n") if x.split(" ")[0] in ("carpeta", "huella", "enlace")
                        and _de_carpeta((x.split(" ") + [""])[1], {partes[1]})]
            lineas.extend(de_antes or [linea])
        else:
            lineas.append(linea)
    return "\n".join(lineas), ciegas


def _anotar(foto: Foto, que: str, g: tuple, sitio: str) -> None:
    if que == "huella":
        foto.ficheros[g[0]] = g[1] or g[3]
        foto.sitio_de[g[0]] = sitio
        if g[2]:
            foto.apt.add(g[0])
    elif que == "enlace":
        foto.ficheros[g[0]] = f"enlace {g[1]}"
        foto.sitio_de[g[0]] = sitio
    elif que == "carpeta":
        foto.ficheros[g[0]] = g[1]
        foto.sitio_de[g[0]] = sitio
    elif que == "usuario":
        foto.usuarios[g[0]] = (int(g[1]), g[3])
    elif que == "grupo":
        miembros = foto.grupos.setdefault(g[0], set())
        if g[2]:
            miembros.add(g[2])
    elif que == "clave":
        foto.claves[(g[0], g[1])] = g[2]
    elif que == "puerto":
        foto.puertos.add((g[0], int(g[1]), g[2]))
    elif que == "nftables":
        foto.nftables[g[0]] = g[1]
    elif que == "nft_estado":
        foto.nftables["*"] = g[0]
    elif que == "docker":
        foto.docker = g[0]
    elif que == "docker_puerto":
        cual = (g[0], int(g[1]))
        if foto.docker_puertos.get(cual) != "red":  # publicado dos veces: cuenta lo más abierto
            foto.docker_puertos[cual] = g[2]


def _cambio_fichero(antes: str, ahora: str) -> "tuple[str, str]":
    if antes == "ausente":
        if ahora.startswith("enlace "):
            return "aparecido", f"enlace: {ahora[7:]}"
        return ("aparecido" if ahora not in ESTADOS else ahora), ""
    if ahora == "ausente":
        return "desaparecido", ""
    if ahora in ESTADOS:
        return ahora, ""
    if antes in ESTADOS:
        return "cambiado", f"antes: {antes}"
    if antes.startswith("enlace ") or ahora.startswith("enlace "):
        def que(valor: str) -> str:
            return valor[7:] if valor.startswith("enlace ") else "un fichero"
        return "cambiado", f"enlace: {que(antes)} → {que(ahora)}"
    huella_a, *permisos_a = antes.split(" ")
    huella_b, *permisos_b = ahora.split(" ")
    detalle = ""
    if permisos_a != permisos_b:
        detalle = f"dueño y permisos: {' '.join(permisos_a)} → {' '.join(permisos_b)}"
    return ("cambiado" if huella_a != huella_b else "permisos"), detalle


def nuevos_sitios(antes: Foto, ahora: Foto) -> list[str]:
    """Los sitios que mira la foto nueva y no la anterior, en su orden (ADR 0020)."""
    return [s for s in SITIOS if s in ahora.sitios and s not in antes.sitios]


def sitios_perdidos(antes: Foto, ahora: Foto) -> list[str]:
    """Los sitios que miraba la foto anterior y ya no mira la nueva."""
    return [s for s in SITIOS if s in antes.sitios and s not in ahora.sitios]


def _sin_ip(valor: "str | int") -> "str | int":
    """Un nombre con forma de IP no puede tumbar la comparación (R16): se tapan las cifras y los «:»."""
    return re.sub(r"[0-9:]", "#", valor) if isinstance(valor, str) else valor


def _de_carpeta(ruta: str, carpetas: "set[str]") -> bool:
    return ruta in carpetas or any(ruta.startswith(c + "/") for c in carpetas)


def _incomparables(antes: Foto, ahora: Foto) -> "set[str]":
    """Las carpetas cuyo contenido no se puede comparar: las que una de las dos fotos no miró (sin el índice de dpkg,
    o porque Atalaya las empieza a mirar ahora). Lo suyo es línea base. El recolector pone siempre la línea de cada
    carpeta, aunque no exista: que falte en la foto anterior no lo puede provocar nadie creándola."""
    sin_indice = {r for f in (antes, ahora) for r, v in f.ficheros.items() if v == "sin-indice"}
    nuevas = {r for r, v in ahora.ficheros.items() if r not in antes.ficheros and _CARPETA.fullmatch(v)}
    return sin_indice | nuevas


def _sin_leer(ruta: str, antes: Foto, ahora: Foto) -> bool:
    """La casa de un usuario no se pudo leer («~usuario/* error»): que falte lo suyo no es que haya desaparecido."""
    if not ruta.startswith("~") or ruta in ahora.ficheros:
        return False
    return ruta.endswith("/*") or (ruta.split("/", 1)[0] + "/*" in ahora.ficheros and not ruta.endswith("/crontab"))


def diferencias(antes: Foto, ahora: Foto, momento: datetime) -> list[Evento]:
    eventos = []
    comunes = antes.sitios & ahora.sitios
    incomparables = _incomparables(antes, ahora)

    def evento(tipo: str, **datos) -> None:
        datos = {k: v for k, v in datos.items() if v != ""}
        try:
            eventos.append(Evento(tipo, momento, "foto", datos))
        except ContratoRoto:
            eventos.append(Evento(tipo, momento, "foto", {k: _sin_ip(v) for k, v in datos.items()}))

    for ruta in sorted(set(antes.ficheros) | set(ahora.ficheros)):
        if ahora.sitio_de.get(ruta, antes.sitio_de.get(ruta)) not in comunes:
            continue  # de un sitio que la otra foto no mira: línea base, no cambio
        if _de_carpeta(ruta, incomparables) or _sin_leer(ruta, antes, ahora):
            continue
        a, b = antes.ficheros.get(ruta, "ausente"), ahora.ficheros.get(ruta, "ausente")
        if a != b:
            cambio, detalle = _cambio_fichero(a, b)
            evento("sistema.fichero", ruta=ruta, cambio=cambio, detalle=detalle,
                   apt=1 if ruta in ahora.apt else "")
    if "base" not in comunes:
        return eventos
    for nombre in sorted(set(antes.usuarios) | set(ahora.usuarios)):
        a, b = antes.usuarios.get(nombre), ahora.usuarios.get(nombre)
        if a is None and b is not None:
            evento("sistema.usuario", usuario=nombre, cambio="nuevo", detalle=f"uid {b[0]}, {b[1]}")
        elif b is None and a is not None:
            evento("sistema.usuario", usuario=nombre, cambio="borrado", detalle="")
        elif a and b and a[0] != b[0]:
            evento("sistema.usuario", usuario=nombre, cambio="uid", detalle=f"uid {a[0]} → {b[0]}")
        elif a and b and a[1] != b[1]:
            evento("sistema.usuario", usuario=nombre, cambio="shell", detalle=f"{a[1]} → {b[1]}")
    for grupo in sorted(set(antes.grupos) | set(ahora.grupos)):
        a, b = antes.grupos.get(grupo, set()), ahora.grupos.get(grupo, set())
        for nombre in sorted(b - a):
            evento("sistema.grupo", grupo=grupo, usuario=nombre, cambio="entra")
        for nombre in sorted(a - b):
            evento("sistema.grupo", grupo=grupo, usuario=nombre, cambio="sale")
    for clave in sorted(set(antes.claves) | set(ahora.claves)):
        a, b = antes.claves.get(clave), ahora.claves.get(clave)
        if a == b:
            continue
        if b is None:
            cambio = "borrada"
        elif b in ESTADOS:
            cambio = b
        else:
            cambio = "nueva" if a is None or a in ESTADOS else "cambiada"
        evento("sistema.clave", usuario=clave[0], fichero=clave[1], cambio=cambio)
    for protocolo, puerto, ambito in sorted(ahora.puertos - antes.puertos):
        evento("sistema.puerto", protocolo=protocolo, puerto=puerto, ambito=ambito, cambio="abierto")
    for protocolo, puerto, ambito in sorted(antes.puertos - ahora.puertos):
        evento("sistema.puerto", protocolo=protocolo, puerto=puerto, ambito=ambito, cambio="cerrado")
    if antes.docker is None and ahora.docker not in (None, "ninguna") and "*" not in antes.nftables:
        return eventos  # la foto anterior no separaba lo de Docker (ADR 0025): punto de partida del cortafuegos
    for tabla in sorted(set(antes.nftables) | set(ahora.nftables)):
        a, b = antes.nftables.get(tabla), ahora.nftables.get(tabla)
        if a == b or {a, b} == {None, SIN_REGLAS}:  # Docker crea ip raw vacía con el primer contenedor
            continue
        if tabla == "*":
            cambio = b or "funciona"  # nft ha empezado o ha dejado de funcionar
        else:
            cambio = "nueva" if a is None else "borrada" if b is None else "cambiada"
        evento("sistema.nftables", tabla=tabla, cambio=cambio)
    if antes.docker is not None and ahora.docker is not None:  # si nft falla no se sabe: ni se van ni vuelven
        _de_docker(antes, ahora, evento)
    return eventos


def _de_docker(antes: Foto, ahora: Foto, evento) -> None:
    if antes.docker != ahora.docker:
        evento("sistema.docker", que="reglas", cambio="cambiadas")
    for (protocolo, puerto), ambito in sorted(ahora.docker_puertos.items()):
        if antes.docker_puertos.get((protocolo, puerto)) != ambito:
            evento("sistema.docker", que="puerto", protocolo=protocolo, puerto=puerto, ambito=ambito,
                   cambio="publicado")
    for (protocolo, puerto), ambito in sorted(antes.docker_puertos.items()):
        if (protocolo, puerto) not in ahora.docker_puertos:
            evento("sistema.docker", que="puerto", protocolo=protocolo, puerto=puerto, ambito=ambito,
                   cambio="retirado")
