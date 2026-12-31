"""Dejar un lote para el analizador sin abrir nada dentro de la carpeta compartida (R9, R10, ADR 0005).

El lote se monta en la carpeta propia del recolector (root, 0700), con el grupo y los permisos puestos sobre cada
descriptor, y se mueve de una vez con os.rename a la compartida, con dir_fd de las dos y un nombre que no se puede
adivinar. En la compartida solo se cuentan los lotes; nunca se abre ni se lee nada de dentro.
"""

import hashlib
import json
import os
import secrets
from datetime import datetime

from atalaya.nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces

VERSION = 1
MAXIMO_PENDIENTES = 30


def pendientes(compartida_fd: int) -> int:
    return sum(1 for nombre in os.listdir(compartida_fd) if nombre.startswith("lote-"))


def comprobar_compartida(ruta: str, dueno: int, grupo: int) -> int:
    """Abre la carpeta compartida sin enlaces y comprueba que es de root, del grupo de Atalaya y no la escriben otros.

    Devuelve su descriptor; quien llama lo cierra.
    """
    fd = abrir_carpeta_sin_enlaces(ruta)
    info = os.fstat(fd)
    if info.st_uid != dueno or info.st_gid != grupo or info.st_mode & 0o002:
        os.close(fd)
        raise FicheroInseguro(
            f"{ruta}: tiene que ser del usuario {dueno} y del grupo {grupo}, sin escritura para otros "
            f"(es {info.st_uid}:{info.st_gid}, {info.st_mode & 0o7777:04o})"
        )
    return fd


def _escribir(carpeta_fd: int, nombre: str, datos: bytes, grupo: int) -> None:
    fd = os.open(nombre, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=carpeta_fd)
    try:
        os.fchown(fd, -1, grupo)
        os.fchmod(fd, 0o640)
        vista = memoryview(datos)
        while vista:
            escritos = os.write(fd, vista)
            vista = vista[escritos:]
        os.fsync(fd)
    finally:
        os.close(fd)


def escribir(
    recogida_fd: int,
    compartida_fd: int,
    grupo: int,
    momento: datetime,
    partes: "list[tuple[str, str, bytes, list]]",
    problemas: "list[str] | None" = None,
    foto: "bytes | None" = None,
    medidas: "dict | None" = None,
    servicios: "list | None" = None,
    sesiones: "dict | None" = None,
    web: "dict | None" = None,
    subidas: "dict | None" = None,
) -> str:
    """Monta el lote en la carpeta propia y lo mueve a la compartida. Devuelve su nombre.

    partes: (entrada, fuente, datos, notas) por cada entrada que tiene algo. problemas: lo que no se pudo leer, para
    que el analizador avise (un registro que deja de leerse es también una señal). foto: la foto del sistema, si
    toca mandarla (ADR 0006). medidas: la carga y los discos, si toca (ADR 0011); van dentro de lote.json, como
    servicios: los que siguen con librerías viejas (ADR 0018).
    sesiones: quién está conectado, cuándo trabajó apt y el arranque (ADR 0020).
    web: los servicios web y lo que no tendría que estar dentro (ADR 0023).
    subidas: los programas que hay en las carpetas de subidas de la web (ADR 0023).
    """
    nombre = f"lote-{momento.strftime('%Y%m%dT%H%M%S')}-{secrets.token_hex(8)}"
    temporal = "." + nombre
    os.mkdir(temporal, 0o700, dir_fd=recogida_fd)
    carpeta = os.open(temporal, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=recogida_fd)
    try:
        manifiesto = {
            "version": VERSION,
            "momento": momento.isoformat(timespec="seconds"),
            "entradas": {},
            "problemas": list(problemas or []),
        }
        for entrada, fuente, datos, notas in partes:
            _escribir(carpeta, entrada + ".log", datos, grupo)
            manifiesto["entradas"][entrada] = {
                "fuente": fuente, "bytes": len(datos), "lineas": datos.count(b"\n"), "notas": notas,
            }
        if foto is not None:
            _escribir(carpeta, "foto.txt", foto, grupo)
            manifiesto["foto"] = {"bytes": len(foto), "huella": hashlib.sha256(foto).hexdigest()}
        if medidas is not None:
            manifiesto["medidas"] = medidas
        if servicios is not None:
            manifiesto["servicios"] = servicios
        if sesiones is not None:
            manifiesto["sesiones"] = sesiones
        if web is not None:
            manifiesto["web"] = web
        if subidas is not None:
            manifiesto["subidas"] = subidas
        texto = json.dumps(manifiesto, ensure_ascii=False, sort_keys=True, indent=1) + "\n"
        _escribir(carpeta, "lote.json", texto.encode("utf-8"), grupo)
        os.fchown(carpeta, -1, grupo)
        # 0770: el analizador (grupo atalaya) tiene que poder borrar lo de dentro cuando acabe. Lo peor que puede
        # hacer con eso es tocar su propia entrada: el recolector no vuelve a mirar dentro de este lote (R13).
        os.fchmod(carpeta, 0o770)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.fsync(carpeta)
    except BaseException:
        os.close(carpeta)
        _borrar(recogida_fd, temporal)
        raise
    os.close(carpeta)
    try:
        os.rename(temporal, nombre, src_dir_fd=recogida_fd, dst_dir_fd=compartida_fd)
    except BaseException:
        _borrar(recogida_fd, temporal)
        raise
    os.fsync(compartida_fd)
    return nombre


def _borrar(recogida_fd: int, temporal: str) -> None:
    """Quita un lote a medias de la carpeta propia (no hay subcarpetas ni enlaces: lo ha creado el recolector)."""
    try:
        carpeta = os.open(temporal, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=recogida_fd)
    except FileNotFoundError:
        return
    try:
        for nombre in os.listdir(carpeta):
            os.unlink(nombre, dir_fd=carpeta)
    finally:
        os.close(carpeta)
    os.rmdir(temporal, dir_fd=recogida_fd)
