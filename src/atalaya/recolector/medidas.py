"""Medidas del sistema: la carga de la CPU y lo lleno que está cada disco (ADR 0011).

Solo lee del núcleo; no abre ningún fichero de nadie:

- La carga, de /proc/loadavg (las medias de 1, 5 y 15 minutos), y los núcleos, de os.cpu_count().
- Los discos, de /proc/self/mountinfo, y de cada uno, os.statvfs. Solo los sistemas de ficheros locales de una lista
  cerrada (ext4, xfs, btrfs…). FUSE y los de red (nfs, cifs, sshfs) nunca: el de un usuario, o un servidor de red
  caído, pueden dejar a statvfs esperando para siempre, y el recolector es root. Los tmpfs y los de solo lectura
  (squashfs de los snaps) no se llenan con lo que hace un atacante, o no cuentan.
- Desde la unidad de systemd (ADR 0012), cada montaje se ve de solo lectura (ProtectSystem=strict) y hay montajes
  que no existen fuera (BindPaths=/var/lib/atalaya). Por eso mountinfo y no mounts: «solo lectura» se mira en las
  opciones del sistema de ficheros, que son las de verdad, y entre los sitios donde está montado un mismo sistema de
  ficheros se nombra el que lo monta entero (su raíz es «/»).
- Un punto con otro montaje encima (InaccessiblePaths, TemporaryFileSystem) no se mide: statvfs daría el de encima.
- R6: como mucho 4096 líneas de montajes y 20 discos. Un mismo sistema de ficheros montado en varios sitios
  (montajes «bind») cuenta una vez, por su f_fsid.
"""

import os

MONTAJES = "/proc/self/mountinfo"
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


def _montajes(texto: str) -> "list[str]":
    """Los puntos de los montajes que se pueden medir, los que montan el sistema de ficheros entero primero.

    Cada línea de mountinfo es «id padre mayor:menor raíz punto opciones [etiquetas…] - tipo origen opciones-del-sf».
    """
    lineas = []
    for linea in texto.splitlines()[:MAXIMO_LINEAS]:
        izquierda, separador, derecha = linea.partition(" - ")
        campos, finales = izquierda.split(" "), derecha.split(" ")
        if not separador or len(campos) < 6 or len(finales) < 3:
            continue
        lineas.append((_punto(campos[4]), _punto(campos[3]), finales[0], finales[2].split(",")))
    ultimo = {punto: n for n, (punto, *_resto) in enumerate(lineas)}
    elegidos = [
        (n, punto, raiz) for n, (punto, raiz, tipo, opciones) in enumerate(lineas)
        if tipo in LOCALES and "ro" not in opciones and ultimo[punto] == n  # lo de encima es lo que se ve
    ]
    elegidos.sort(key=lambda e: (e[2] != "/", e[0]))
    return [punto for _n, punto, _raiz in elegidos]


def discos(ruta: str = MONTAJES, statvfs=os.statvfs) -> "list[dict]":
    resultado: list[dict] = []
    vistos = set()
    for punto in _montajes(_leer(ruta)):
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
