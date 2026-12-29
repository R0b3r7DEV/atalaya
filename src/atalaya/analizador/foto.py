"""Interpretar la foto del sistema (ADR 0006) y convertir lo que cambia entre dos fotos en eventos (ADR 0007).

Cada línea se compara entera con su formato; las que no encajan se cuentan y se ignoran. Las reglas no ven la foto:
ven eventos sistema.* ya validados, como cualquier otro.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime

from atalaya.nucleo.contratos import Evento

USUARIO = r"[a-z_][a-z0-9_.-]{0,31}\$?"
HUELLA = r"[0-9a-f]{64} \d{1,10} [0-7]{4}"
ESTADOS = ("ausente", "inseguro", "sin-acceso", "grande", "error")
_ESTADO = "|".join(ESTADOS)
_LINEAS = {
    "huella": re.compile(rf"huella (/\S{{1,300}}) ({HUELLA}|{_ESTADO})"),
    "carpeta": re.compile(r"carpeta (/\S{1,300}) (\d{1,10} [0-7]{4}|ausente|inseguro)"),
    "demasiados": re.compile(r"carpeta (/\S{1,300}) demasiados \d{1,10}"),
    "usuario": re.compile(rf"usuario ({USUARIO}) (\d{{1,10}}) (\d{{1,10}}) (shell|sin-shell)"),
    "raros": re.compile(r"usuarios raros \d{1,10}"),
    "grupo": re.compile(rf"grupo (sudo|admin|wheel) (\d{{1,10}})(?: ({USUARIO}))?"),
    "clave": re.compile(rf"clave ({USUARIO}) (authorized_keys2?) ({HUELLA}|{_ESTADO})"),
    "puerto": re.compile(r"puerto (tcp|udp) (\d{1,5}) (local|red)"),
    "puertos": re.compile(r"puertos (tcp|udp) error"),
    "nftables": re.compile(r"nftables ([a-z0-9]{1,20} [A-Za-z0-9._@+-]{1,100}) ([0-9a-f]{64})"),
    "nft_estado": re.compile(r"nftables (ausente|error|vacío|grande)"),
}


@dataclass
class Foto:
    ficheros: "dict[str, str]" = field(default_factory=dict)     # ruta (fichero o carpeta) -> huella o estado
    usuarios: "dict[str, tuple[int, str]]" = field(default_factory=dict)  # nombre -> (uid, shell|sin-shell)
    grupos: "dict[str, set[str]]" = field(default_factory=dict)  # sudo, admin, wheel -> miembros
    claves: "dict[tuple[str, str], str]" = field(default_factory=dict)  # (usuario, fichero) -> huella o estado
    puertos: "set[tuple[str, int, str]]" = field(default_factory=set)
    nftables: "dict[str, str]" = field(default_factory=dict)     # tabla -> huella; «*» -> estado de nft
    raras: int = 0


def interpretar(datos: bytes) -> Foto:
    """Lanza ValueError si no es una foto de la versión 1."""
    lineas = datos.decode("utf-8", "replace").split("\n")
    if lineas[0] != "foto 1":
        raise ValueError("no es una foto de la versión 1")
    foto = Foto()
    for linea in lineas[1:]:
        if not linea:
            continue
        for que, patron in _LINEAS.items():
            coincide = patron.fullmatch(linea)
            if coincide:
                _anotar(foto, que, coincide.groups())
                break
        else:
            foto.raras += 1
    return foto


def _anotar(foto: Foto, que: str, g: tuple) -> None:
    if que in ("huella", "carpeta"):
        foto.ficheros[g[0]] = g[1]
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


def _cambio_fichero(antes: str, ahora: str) -> "tuple[str, str]":
    if antes == "ausente":
        return ("aparecido" if ahora not in ESTADOS else ahora), ""
    if ahora == "ausente":
        return "desaparecido", ""
    if ahora in ESTADOS:
        return ahora, ""
    if antes in ESTADOS:
        return "cambiado", f"antes: {antes}"
    huella_a, *permisos_a = antes.split(" ")
    huella_b, *permisos_b = ahora.split(" ")
    detalle = ""
    if permisos_a != permisos_b:
        detalle = f"dueño y permisos: {' '.join(permisos_a)} → {' '.join(permisos_b)}"
    return ("cambiado" if huella_a != huella_b else "permisos"), detalle


def diferencias(antes: Foto, ahora: Foto, momento: datetime) -> list[Evento]:
    eventos = []

    def evento(tipo: str, **datos) -> None:
        eventos.append(Evento(tipo, momento, "foto", {k: v for k, v in datos.items() if v != ""}))

    for ruta in sorted(set(antes.ficheros) | set(ahora.ficheros)):
        a, b = antes.ficheros.get(ruta, "ausente"), ahora.ficheros.get(ruta, "ausente")
        if a != b:
            cambio, detalle = _cambio_fichero(a, b)
            evento("sistema.fichero", ruta=ruta, cambio=cambio, detalle=detalle)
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
    for tabla in sorted(set(antes.nftables) | set(ahora.nftables)):
        a, b = antes.nftables.get(tabla), ahora.nftables.get(tabla)
        if a == b:
            continue
        if tabla == "*":
            cambio = b or "funciona"  # nft ha empezado o ha dejado de funcionar
        else:
            cambio = "nueva" if a is None else "borrada" if b is None else "cambiada"
        evento("sistema.nftables", tabla=tabla, cambio=cambio)
    return eventos
