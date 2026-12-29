"""Una pasada del recolector (ADR 0005): lee lo nuevo de cada entrada y lo deja en un lote.

La posición de cada fichero solo se guarda después de mover el lote a la carpeta compartida. Si algo falla antes,
la siguiente pasada vuelve a leer lo mismo: no se pierde nada.

Se hace en dos partes, cada una en su unidad de systemd y con su propio estado (ADR 0012): «registros» sigue las
entradas de la configuración, y «sistema» hace la foto y las medidas, con rutas fijas del código. Así la parte que
abre rutas de la configuración (R12) corre sin ver /home, /root ni /etc/shadow. «todo» hace las dos, para probar a
mano.
"""

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone

from atalaya.nucleo import entradas
from atalaya.nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces, comprobar_carpetas, escribir_atomico
from atalaya.nucleo.texto import limpiar

from . import ajustes, foto, journald, lote, medidas, seguir

CARPETA_CONFIG = "/etc/atalaya"
CARPETA_DATOS = "/var/lib/atalaya"
MAXIMO_ENTRADA = 20 * 1024 * 1024  # R6
MAXIMO_LOTE = 64 * 1024 * 1024
MAXIMO_ESTADO = 1024 * 1024
ESTADO = "estado.json"
PARTES = {"todo": ESTADO, "registros": ESTADO, "sistema": "estado-sistema.json"}  # parte -> su fichero de estado


@dataclass
class Resumen:
    lote: "str | None" = None
    bytes: int = 0
    atrasado: bool = False  # hay demasiados lotes sin leer: no se ha recogido nada
    foto: bool = False  # el lote lleva la foto del sistema
    medidas: bool = False  # el lote lleva la carga y los discos (ADR 0011)
    problemas: list = field(default_factory=list)


def _valida(valor: object) -> bool:
    """Una entrada del estado tiene la forma de su tipo (fichero o journald)."""
    if not isinstance(valor, dict):
        return False
    numero = lambda clave: type(valor.get(clave)) is int and valor[clave] >= 0  # noqa: E731
    if valor.get("tipo") == "fichero":
        return isinstance(valor.get("ruta"), str) and all(numero(c) for c in ("dispositivo", "inodo", "posicion"))
    if valor.get("tipo") == "journald":
        return isinstance(valor.get("unidad"), str) and numero("inicio")
    return False


def _foto_valida(valor: object) -> bool:
    return (
        isinstance(valor, dict) and set(valor) == {"huella", "momento"} and isinstance(valor["huella"], str)
        and re.fullmatch(r"[0-9a-f]{64}", valor["huella"]) is not None
        and type(valor["momento"]) is int and valor["momento"] >= 0
    )


def _leer_estado(
    recogida_fd: int, fichero: str = ESTADO
) -> "tuple[dict[str, dict], dict | None, int | None, list[str]]":
    """El estado de la pasada anterior: por entrada, la última foto mandada y cuándo se midió por última vez. Si está
    roto, se empieza de cero."""
    try:
        fd = os.open(fichero, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=recogida_fd)
    except FileNotFoundError:
        return {}, None, None, []
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return {}, None, None, ["el estado del recolector no es un fichero normal; se empieza de cero"]
        datos = os.read(fd, MAXIMO_ESTADO + 1)
    finally:
        os.close(fd)
    try:
        crudo = json.loads(datos) if len(datos) <= MAXIMO_ESTADO else None
        entradas_ = crudo["entradas"]
        if not isinstance(entradas_, dict) or not all(_valida(v) for v in entradas_.values()):
            raise ValueError("estado")
        ultima = crudo.get("foto")
        if ultima is not None and not _foto_valida(ultima):
            raise ValueError("estado")
        medido = crudo.get("medidas")
        if medido is not None and (type(medido) is not int or medido < 0):
            raise ValueError("estado")
        return dict(entradas_), ultima, medido, []
    except (TypeError, KeyError, ValueError, RecursionError, AttributeError):
        return {}, None, None, [
            "el estado del recolector estaba roto; se empieza de cero (desde el final de cada entrada)"
        ]


def _guardar_estado(recogida: str, estado: "dict[str, dict]", ultima: "dict | None" = None,
                    medido: "int | None" = None, fichero: str = ESTADO) -> None:
    datos: dict = {"version": 1, "entradas": dict(sorted(estado.items()))}
    if ultima is not None:
        datos["foto"] = ultima
    if medido is not None:
        datos["medidas"] = medido
    escribir_atomico(os.path.join(recogida, fichero), (json.dumps(datos, indent=1) + "\n").encode("utf-8"), 0o600)


def pasada(
    grupo: int,
    carpeta_config: str = CARPETA_CONFIG,
    datos: str = CARPETA_DATOS,
    momento: "datetime | None" = None,
    dueno: int = 0,
    hasta: str = "/",
    permitidas: "tuple[str, ...]" = entradas.PERMITIDAS,
    journalctl: str = journald.JOURNALCTL,
    hacer_foto=foto.hacer,
    hacer_medidas=medidas.hacer,
    parte: str = "todo",
) -> Resumen:
    """Lanza ErrorConfiguracion si la configuración no vale y FicheroInseguro si las carpetas no son seguras.

    parte: «registros» (solo las entradas), «sistema» (solo la foto y las medidas) o «todo».
    """
    if parte not in PARTES:
        raise ValueError(f"parte desconocida: {parte!r}")
    momento = momento or datetime.now(timezone.utc).astimezone()
    leidos = ajustes.leer_todo(carpeta_config, dueno, hasta, permitidas)
    if not leidos.foto.activa:
        hacer_foto = None
    if not leidos.medidas.activa or parte == "registros":
        hacer_medidas = None
    if parte == "registros":
        hacer_foto = None
    recogida = os.path.join(datos, "recogida")
    comprobar_carpetas(recogida, dueno, hasta)  # la carpeta propia: de root y nadie más escribe (R10)
    recogida_fd = abrir_carpeta_sin_enlaces(recogida)
    try:
        compartida_fd = lote.comprobar_compartida(os.path.join(datos, "entrada"), dueno, grupo)
        try:
            return _pasada(leidos, recogida, recogida_fd, compartida_fd, grupo, momento, journalctl, hacer_foto,
                           hacer_medidas, parte)
        finally:
            os.close(compartida_fd)
    finally:
        os.close(recogida_fd)


def _pasada(leidos, recogida, recogida_fd, compartida_fd, grupo, momento, journalctl, hacer_foto,
            hacer_medidas=None, parte="todo") -> Resumen:
    resumen = Resumen()
    if lote.pendientes(compartida_fd) >= lote.MAXIMO_PENDIENTES:
        resumen.atrasado = True  # no se avanza: los registros esperan en su sitio (ADR 0005)
        return resumen
    fichero = PARTES[parte]
    anterior, ultima, medido, resumen.problemas = _leer_estado(recogida_fd, fichero)
    lista = [] if parte == "sistema" else leidos.entradas
    nuevo: dict[str, dict] = {}
    cursores = []  # cursores de journald que se hacen buenos después del lote
    partes = []
    for entrada in lista:
        previa = anterior.get(entrada.nombre)
        maximo = min(MAXIMO_ENTRADA, MAXIMO_LOTE - resumen.bytes)
        if maximo <= 0:
            if previa:
                nuevo[entrada.nombre] = previa  # no cabe en este lote: en la siguiente pasada
            continue
        if entrada.tipo == "fichero":
            resultado = _fichero(entrada, previa, maximo, resumen)
        else:
            resultado = _journald(entrada, previa, maximo, resumen, recogida, momento, journalctl, cursores)
        if resultado is None:
            if previa:
                nuevo[entrada.nombre] = previa
            continue
        estado, datos, notas = resultado
        nuevo[entrada.nombre] = estado
        if datos or set(notas) - {"primera vez", "cortado"}:
            partes.append((entrada.nombre, entrada.fuente, datos, notas))
            resumen.bytes += len(datos)
    datos_foto, ultima = _foto(hacer_foto, leidos.foto, ultima, momento, resumen)
    datos_medidas, medido = _medidas(hacer_medidas, leidos.medidas, medido, momento, resumen)
    if partes or resumen.problemas or datos_foto is not None or datos_medidas is not None:
        resumen.lote = lote.escribir(
            recogida_fd, compartida_fd, grupo, momento, partes, resumen.problemas, datos_foto, datos_medidas
        )
        resumen.foto = datos_foto is not None
        resumen.medidas = datos_medidas is not None
    # Después del lote: si algo falla antes, se vuelve a leer lo mismo.
    for nuevo_cursor, cursor in cursores:
        os.replace(nuevo_cursor, cursor)
    _guardar_estado(recogida, nuevo, ultima, medido, fichero)
    return resumen


def _medidas(hacer_medidas, ajustes_medidas, medido, momento, resumen) -> "tuple[dict | None, int | None]":
    """La carga y los discos, si toca medir (cada «cada»). Si no, None. Devuelve también cuándo se midió."""
    ahora = int(momento.timestamp())
    if hacer_medidas is None or (medido is not None and 0 <= ahora - medido < ajustes_medidas.cada):
        return None, medido
    try:
        return hacer_medidas(), ahora
    except (OSError, ValueError) as error:
        resumen.problemas.append(limpiar(f"medidas del sistema: {error}", 300))
        return None, ahora  # no se reintenta en cada pasada: en la siguiente que toque


def _foto(hacer_foto, ajustes_foto, ultima, momento, resumen) -> "tuple[bytes | None, dict | None]":
    """La foto, si ha cambiado desde la última mandada o si toca el latido (ADR 0006). Si no, None.

    Devuelve también lo que se guarda en el estado: la huella y el momento de la última foto mandada.
    """
    if hacer_foto is None:
        return None, ultima
    try:
        datos = hacer_foto(ajustes_foto.ignorar_tablas)
    except (OSError, ValueError) as error:
        resumen.problemas.append(limpiar(f"foto del sistema: {error}", 300))
        return None, ultima
    huella = hashlib.sha256(datos).hexdigest()
    ahora = int(momento.timestamp())
    if ultima and ultima["huella"] == huella and 0 <= ahora - ultima["momento"] < ajustes_foto.cada:
        return None, ultima
    return datos, {"huella": huella, "momento": ahora}


def _fichero(entrada, previa, maximo, resumen):
    posicion = None
    if previa and previa["tipo"] == "fichero" and previa["ruta"] == entrada.ruta:  # si cambia la ruta, como nueva
        posicion = seguir.Posicion(previa["dispositivo"], previa["inodo"], previa["posicion"])
    try:
        leido = seguir.leer_nuevo(entrada.ruta, posicion, maximo)
    except (OSError, FicheroInseguro) as error:
        resumen.problemas.append(limpiar(f"{entrada.nombre}: {error}", 300))
        return None
    p = leido.posicion
    estado = {"tipo": "fichero", "ruta": entrada.ruta, "dispositivo": p.dispositivo, "inodo": p.inodo,
              "posicion": p.posicion}
    return estado, leido.datos, leido.notas


def _journald(entrada, previa, maximo, resumen, recogida, momento, journalctl, cursores):
    cursor = os.path.join(recogida, f"cursor-{entrada.nombre}")
    inicio = None
    if previa and previa["tipo"] == "journald" and previa["unidad"] == entrada.unidad:
        inicio = previa["inicio"]
    else:
        try:
            os.unlink(cursor)  # otra unidad con el mismo nombre de entrada: su cursor no vale
        except FileNotFoundError:
            pass
    try:
        leido = journald.leer_nuevo(entrada.unidad, cursor, inicio, maximo, journalctl)
    except (OSError, FicheroInseguro) as error:
        resumen.problemas.append(limpiar(f"{entrada.nombre}: {error}", 300))
        return None
    if leido.error:
        resumen.problemas.append(limpiar(f"{entrada.nombre}: {leido.error}", 300))
        return None
    if os.path.lexists(cursor + ".nuevo"):
        cursores.append((cursor + ".nuevo", cursor))
    estado = {"tipo": "journald", "unidad": entrada.unidad, "inicio": inicio or int(momento.timestamp())}
    return estado, leido.datos, leido.notas
