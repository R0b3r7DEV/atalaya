"""Dejar avisos y partes para el envío sin abrir nada dentro de la carpeta compartida (R9, R15, ADR 0007).

Cada mensaje es un .json con formato fijo, creado en la carpeta propia del analizador y movido de una vez con
os.rename y dir_fd a la de salida. El envío solo ve mensajes enteros, y lo vuelve a validar todo (R15).
"""

import json
import os
import secrets
from datetime import datetime

from atalaya.nucleo import paises
from atalaya.nucleo.contratos import Aviso
from atalaya.nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces

VERSION = 1
MAXIMO_PENDIENTES = 200


def comprobar(ruta: str, dueno: int) -> int:
    """Abre la carpeta sin enlaces y comprueba que es del analizador y que no la escriben otros. Devuelve su fd."""
    fd = abrir_carpeta_sin_enlaces(ruta)
    info = os.fstat(fd)
    if info.st_uid != dueno or info.st_mode & 0o002:
        os.close(fd)
        raise FicheroInseguro(
            f"{ruta}: tiene que ser del usuario {dueno} y sin escritura para otros "
            f"(es {info.st_uid}, {info.st_mode & 0o7777:04o})"
        )
    return fd


def pendientes(salida_fd: int) -> int:
    return sum(1 for nombre in os.listdir(salida_fd) if nombre.startswith("aviso-"))


def mensaje(aviso: Aviso, clase: str, momento: datetime, servidor: str) -> bytes:
    datos = {
        "version": VERSION,
        "clase": clase,  # aviso, parte o semanal
        "tipo": aviso.tipo,
        "gravedad": aviso.gravedad.value,
        "titulo": aviso.titulo,
        "cuerpo": aviso.cuerpo,
        "momento": momento.isoformat(timespec="seconds"),
        "servidor": servidor,
        "atribucion": paises.ATRIBUCION,  # CC BY 4.0: el envío la pone al pie de cada correo (ADR 0008)
    }
    return (json.dumps(datos, ensure_ascii=False, sort_keys=True, indent=1) + "\n").encode("utf-8")


def escribir(propia_fd: int, salida_fd: int, datos: bytes, momento: datetime) -> bool:
    """False si hay demasiados pendientes (el envío está parado): el mensaje no se deja y quien llama lo cuenta."""
    if pendientes(salida_fd) >= MAXIMO_PENDIENTES:
        return False
    nombre = f"aviso-{momento.strftime('%Y%m%dT%H%M%S')}-{secrets.token_hex(8)}.json"
    temporal = "." + nombre
    fd = os.open(temporal, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=propia_fd)
    try:
        # 0644 dentro de una carpeta 2770: solo entran el analizador y el envío (ADR 0007).
        os.fchmod(fd, 0o644)
        vista = memoryview(datos)
        while vista:
            vista = vista[os.write(fd, vista):]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        os.unlink(temporal, dir_fd=propia_fd)
        raise
    os.close(fd)
    try:
        os.rename(temporal, nombre, src_dir_fd=propia_fd, dst_dir_fd=salida_fd)
    except BaseException:
        os.unlink(temporal, dir_fd=propia_fd)
        raise
    return True
