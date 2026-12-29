"""Medidas del sistema: la carga de la CPU y lo lleno que está cada disco (ADR 0011).

Solo lee del núcleo; no abre ningún fichero de nadie:

- La carga, de /proc/loadavg (las medias de 1, 5 y 15 minutos), y los núcleos, de os.cpu_count().
- Los discos, de /proc/self/mounts, y de cada uno, os.statvfs. Solo los sistemas de ficheros locales de una lista
  cerrada (ext4, xfs, btrfs…). FUSE y los de red (nfs, cifs, sshfs) nunca: el de un usuario, o un servidor de red
  caído, pueden dejar a statvfs esperando para siempre, y el recolector es root. Los tmpfs y los de solo lectura
  (squashfs de los snaps) no se llenan con lo que hace un atacante, o no cuentan.
- R6: como mucho 4096 líneas de montajes y 20 discos. Un mismo sistema de ficheros montado en varios sitios
  (montajes «bind») cuenta una vez, por su f_fsid.
"""

import os

MONTAJES = "/proc/self/mounts"
CARGA = "/proc/loadavg"
LOCALES = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "jfs", "reiserfs", "zfs", "bcachefs"})
MAXIMO_LINEAS = 4096
MAXIMO_DISCOS = 20
MAXIMO_LEIDO = 1024 * 1024
_ESCAPES = {"\\040": " ", "\\011": "\t", "\\012": "\n", "\\134": "\\"}


def _leer(ruta: str) -> str:
    fd = os.open(ruta, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return os.read(fd, MAXIMO_LEIDO).decode("utf-8", "replace")
    finally:
        os.close(fd)


def _punto(texto: str) -> str:
    """El punto de montaje sin los escapes del núcleo (\\040 es un espacio)."""
    for escape, caracter in _ESCAPES.items():
        texto = texto.replace(escape, caracter)
    return texto


def _por_ciento(usado: int, total: int) -> int:
    """Como df: redondeando hacia arriba, para que un disco casi lleno no salga al 99 %."""
    return 0 if total <= 0 else min(100, -(-100 * usado // total))


def carga(ruta: str = CARGA) -> "list[float]":
    trozos = _leer(ruta).split()
    medias = [float(t) for t in trozos[:3]]
    if len(medias) != 3 or not all(0 <= m < 1_000_000 for m in medias):
        raise ValueError(f"{ruta}: formato raro")
    return medias


def discos(ruta: str = MONTAJES, statvfs=os.statvfs) -> "list[dict]":
    resultado: list[dict] = []
    vistos = set()
    for linea in _leer(ruta).splitlines()[:MAXIMO_LINEAS]:
        campos = linea.split(" ")
        if len(campos) < 4 or campos[2] not in LOCALES or "ro" in campos[3].split(","):
            continue
        punto = _punto(campos[1])
        try:
            info = statvfs(punto)
        except OSError:
            continue  # desmontado entre medias o sin permiso: en la siguiente
        if info.f_fsid in vistos or info.f_blocks == 0:
            continue
        vistos.add(info.f_fsid)
        usado = info.f_blocks - info.f_bfree
        disco = {"punto": punto, "uso": _por_ciento(usado, usado + info.f_bavail)}
        if info.f_files > 0:  # btrfs no tiene un número fijo de inodos
            disco["inodos"] = _por_ciento(info.f_files - info.f_ffree, info.f_files)
        resultado.append(disco)
        if len(resultado) >= MAXIMO_DISCOS:
            break
    return resultado


def hacer() -> dict:
    """Las medidas de ahora. Lanza OSError o ValueError si no se pueden leer."""
    return {"carga": carga(), "nucleos": os.cpu_count() or 1, "discos": discos()}
