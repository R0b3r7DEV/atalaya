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

from . import (
    actualizaciones, ajustes, dpkg, foto, journald, lote, medidas, procesos, seguir, sesiones, sin_vigilar, subidas,
)
from . import web as web_

CARPETA_CONFIG = "/etc/atalaya"
CARPETA_DATOS = "/var/lib/atalaya"
MAXIMO_ENTRADA = 20 * 1024 * 1024  # R6
MAXIMO_LOTE = 64 * 1024 * 1024
MAXIMO_ESTADO = 1024 * 1024
ESTADO = "estado.json"
# parte -> su fichero de estado. «procesos» va aparte, en su unidad, por el permiso que necesita (ADR 0018).
ESPERA_DPKG = 1800  # la foto espera a dpkg como mucho media hora (ADR 0020)
CADA_SERVICIOS = 3600  # las librerías viejas, que es lo caro: cada hora (ADR 0018)
CADA_WEB = 86400  # la web y sus subidas se mandan cuando cambia, y una vez al día aunque no cambie (ADR 0023)
PARTES = {"todo": ESTADO, "registros": ESTADO, "sistema": "estado-sistema.json", "procesos": "estado-procesos.json"}


@dataclass
class Resumen:
    lote: "str | None" = None
    bytes: int = 0
    atrasado: bool = False  # hay demasiados lotes sin leer: no se ha recogido nada
    foto: bool = False  # el lote lleva la foto del sistema
    medidas: bool = False  # el lote lleva la carga y los discos (ADR 0011)
    actualizaciones: bool = False  # y si el servidor está al día (ADR 0018)
    servicios: bool = False  # los servicios con librerías viejas (ADR 0018)
    web: bool = False  # lo que hay dentro del servicio web (ADR 0023)
    subidas: bool = False  # los programas de las carpetas de subidas (ADR 0023)
    sin_vigilar: bool = False  # el software que apt no actualiza (ADR 0019)
    sesiones: bool = False  # quién está conectado, cuándo trabajó apt y el arranque (ADR 0020)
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


@dataclass
class Estado:
    """Lo que el recolector recuerda entre pasadas."""

    entradas: "dict[str, dict]" = field(default_factory=dict)
    foto: "dict | None" = None        # huella y momento de la última foto mandada
    medido: "int | None" = None       # cuándo se midieron la carga y los discos
    actualizado: "int | None" = None  # cuándo se miró si el servidor está al día (ADR 0018)
    buscado: "int | None" = None      # cuándo se buscó el software que apt no actualiza (ADR 0019)
    sesiones: "str | None" = None     # huella de las últimas sesiones mandadas (ADR 0020)
    foto_esperando: "int | None" = None  # desde cuándo la foto espera a que dpkg acabe (ADR 0020)
    servicios: "int | None" = None    # cuándo se miraron las librerías viejas (ADR 0018)
    web: "dict | None" = None         # huella y momento de lo último de la web que se mandó (ADR 0023)
    subidas: "dict | None" = None     # y lo mismo de las carpetas de subidas
    subidas_buscado: "int | None" = None  # cuándo se miraron


def _momento_valido(valor: object) -> bool:
    return valor is None or (type(valor) is int and valor >= 0)


def _leer_estado(recogida_fd: int, fichero: str = ESTADO) -> "tuple[Estado, list[str]]":
    """El estado de la pasada anterior. Si está roto, se empieza de cero."""
    try:
        fd = os.open(fichero, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=recogida_fd)
    except FileNotFoundError:
        return Estado(), []
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return Estado(), ["el estado del recolector no es un fichero normal; se empieza de cero"]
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
        medido, actualizado, buscado = crudo.get("medidas"), crudo.get("actualizaciones"), crudo.get("sin_vigilar")
        if not all(_momento_valido(m) for m in (medido, actualizado, buscado)):
            raise ValueError("estado")
        huella_sesiones = crudo.get("sesiones")
        if huella_sesiones is not None and not (
            isinstance(huella_sesiones, str) and re.fullmatch(r"[0-9a-f]{64}", huella_sesiones)
        ):
            raise ValueError("estado")
        esperando = crudo.get("foto_esperando")
        if not _momento_valido(esperando):
            raise ValueError("estado")
        servicios, web = crudo.get("servicios"), crudo.get("web")
        if not _momento_valido(servicios) or (web is not None and not _foto_valida(web)):
            raise ValueError("estado")
        subidas_, subidas_buscado = crudo.get("subidas"), crudo.get("subidas_buscado")
        if not _momento_valido(subidas_buscado) or (subidas_ is not None and not _foto_valida(subidas_)):
            raise ValueError("estado")
        return Estado(dict(entradas_), ultima, medido, actualizado, buscado, huella_sesiones, esperando, servicios,
                      web, subidas_, subidas_buscado), []
    except (TypeError, KeyError, ValueError, RecursionError, AttributeError):
        return Estado(), [
            "el estado del recolector estaba roto; se empieza de cero (desde el final de cada entrada)"
        ]


def _guardar_estado(recogida: str, estado: Estado, fichero: str = ESTADO) -> None:
    datos: dict = {"version": 1, "entradas": dict(sorted(estado.entradas.items()))}
    if estado.foto is not None:
        datos["foto"] = estado.foto
    if estado.medido is not None:
        datos["medidas"] = estado.medido
    if estado.actualizado is not None:
        datos["actualizaciones"] = estado.actualizado
    if estado.buscado is not None:
        datos["sin_vigilar"] = estado.buscado
    if estado.sesiones is not None:
        datos["sesiones"] = estado.sesiones
    if estado.foto_esperando is not None:
        datos["foto_esperando"] = estado.foto_esperando
    if estado.servicios is not None:
        datos["servicios"] = estado.servicios
    if estado.web is not None:
        datos["web"] = estado.web
    if estado.subidas is not None:
        datos["subidas"] = estado.subidas
    if estado.subidas_buscado is not None:
        datos["subidas_buscado"] = estado.subidas_buscado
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
    hacer_actualizaciones=actualizaciones.hacer,
    hacer_servicios=procesos.viejos,
    hacer_sin_vigilar=sin_vigilar.hacer,
    hacer_sesiones=sesiones.hacer,
    indice_dpkg=dpkg.indice,
    dpkg_trabajando=dpkg.trabajando,
    hacer_web=web_.mirar,
    hacer_subidas=subidas.hacer,
) -> Resumen:
    """Lanza ErrorConfiguracion si la configuración no vale y FicheroInseguro si las carpetas no son seguras.

    parte: «registros» (solo las entradas), «sistema» (la foto, las medidas y las subidas), «todo» (las dos) o
    «procesos» (los servicios con librerías viejas y lo que corre dentro del servicio web, en su propia unidad).
    """
    if parte not in PARTES:
        raise ValueError(f"parte desconocida: {parte!r}")
    momento = momento or datetime.now(timezone.utc).astimezone()
    leidos = ajustes.leer_todo(carpeta_config, dueno, hasta, permitidas)
    if not leidos.foto.activa:
        hacer_foto = None
    if not leidos.medidas.activa or parte == "registros":
        hacer_medidas = None
    if hacer_medidas is None or not leidos.medidas.actualizaciones:
        hacer_actualizaciones = None
    if hacer_medidas is None or not leidos.medidas.sin_vigilar:
        hacer_sin_vigilar = None
    if parte == "registros":
        hacer_foto = None
    if parte == "procesos":
        hacer_foto = hacer_medidas = hacer_actualizaciones = hacer_sin_vigilar = None
    if parte != "procesos" or not leidos.medidas.actualizaciones:
        hacer_servicios = None
    if parte != "procesos" or not leidos.web.activa:
        hacer_web = None
    if parte in ("registros", "procesos") or not leidos.web.subidas:
        hacer_subidas = None
    if hacer_foto is None:  # quién está conectado y lo de dpkg solo sirven junto a la foto (ADR 0020)
        hacer_sesiones = indice_dpkg = dpkg_trabajando = None
    recogida = os.path.join(datos, "recogida")
    comprobar_carpetas(recogida, dueno, hasta)  # la carpeta propia: de root y nadie más escribe (R10)
    recogida_fd = abrir_carpeta_sin_enlaces(recogida)
    try:
        compartida_fd = lote.comprobar_compartida(os.path.join(datos, "entrada"), dueno, grupo)
        try:
            return _pasada(leidos, recogida, recogida_fd, compartida_fd, grupo, momento, journalctl, hacer_foto,
                           hacer_medidas, parte, hacer_actualizaciones, hacer_servicios, hacer_sin_vigilar,
                           hacer_sesiones, indice_dpkg, dpkg_trabajando, hacer_web, hacer_subidas)
        finally:
            os.close(compartida_fd)
    finally:
        os.close(recogida_fd)


def _pasada(leidos, recogida, recogida_fd, compartida_fd, grupo, momento, journalctl, hacer_foto,
            hacer_medidas=None, parte="todo", hacer_actualizaciones=None, hacer_servicios=None,
            hacer_sin_vigilar=None, hacer_sesiones=None, indice_dpkg=None, dpkg_trabajando=None,
            hacer_web=None, hacer_subidas=None) -> Resumen:
    resumen = Resumen()
    if lote.pendientes(compartida_fd) >= lote.MAXIMO_PENDIENTES:
        resumen.atrasado = True  # no se avanza: los registros esperan en su sitio (ADR 0005)
        return resumen
    fichero = PARTES[parte]
    previo, resumen.problemas = _leer_estado(recogida_fd, fichero)
    anterior = previo.entradas
    lista = [] if parte in ("sistema", "procesos") else leidos.entradas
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
    hacer_foto, esperando = _esperar_dpkg(hacer_foto, dpkg_trabajando, previo.foto_esperando, momento, resumen)
    if hacer_foto is not None and indice_dpkg is not None:
        hacer_foto = _con_indice(hacer_foto, indice_dpkg, recogida, resumen)
    datos_foto, ultima = _foto(hacer_foto, leidos.foto, previo.foto, momento, resumen)
    datos_medidas, medido = _medidas(hacer_medidas, leidos.medidas, previo.medido, momento, resumen)
    actualizado, buscado = previo.actualizado, previo.buscado
    if datos_medidas is not None:
        actualizado = _actualizaciones(hacer_actualizaciones, leidos.medidas, actualizado, momento, datos_medidas,
                                       resumen)
        buscado = _sin_vigilar(hacer_sin_vigilar, leidos.medidas, buscado, momento, datos_medidas, resumen)
    datos_sesiones, huella_sesiones = _sesiones(hacer_sesiones, previo.sesiones, datos_foto is not None, resumen)
    servicios, servicios_mirados = _servicios(hacer_servicios, previo.servicios, momento, resumen)
    datos_web, ultima_web = _web(hacer_web, leidos.web, previo.web, momento, resumen)
    if buscado != previo.buscado:
        hacer_subidas = None  # las dos búsquedas seguidas pueden acercarse al tiempo de la unidad: en la siguiente
    datos_subidas, ultima_subidas, subidas_buscado = _subidas(hacer_subidas, leidos.web, previo, momento, resumen)
    if partes or resumen.problemas or any(d is not None for d in (datos_foto, datos_medidas, servicios, datos_sesiones,
                                                                    datos_web, datos_subidas)):
        resumen.lote = lote.escribir(
            recogida_fd, compartida_fd, grupo, momento, partes, resumen.problemas, datos_foto, datos_medidas,
            servicios, datos_sesiones, datos_web, datos_subidas,
        )
        resumen.subidas = datos_subidas is not None
        resumen.web = datos_web is not None
        resumen.sesiones = datos_sesiones is not None
        resumen.servicios = servicios is not None
        resumen.foto = datos_foto is not None
        resumen.medidas = datos_medidas is not None
        resumen.actualizaciones = datos_medidas is not None and "actualizaciones" in datos_medidas
        resumen.sin_vigilar = datos_medidas is not None and "sin_vigilar" in datos_medidas
    # Después del lote: si algo falla antes, se vuelve a leer lo mismo.
    for nuevo_cursor, cursor in cursores:
        os.replace(nuevo_cursor, cursor)
    _guardar_estado(recogida, Estado(nuevo, ultima, medido, actualizado, buscado, huella_sesiones, esperando,
                                     servicios_mirados, ultima_web, ultima_subidas, subidas_buscado), fichero)
    return resumen


def _servicios(hacer, mirados, momento, resumen) -> "tuple[list | None, int | None]":
    """Los servicios con librerías viejas, si toca (ADR 0018). Si no, None. Devuelve también cuándo se miraron."""
    ahora = int(momento.timestamp())
    if hacer is None or (mirados is not None and 0 <= ahora - mirados < CADA_SERVICIOS):
        return None, mirados
    try:
        return hacer(), ahora
    except OSError as error:
        resumen.problemas.append(limpiar(f"servicios con librerías viejas: {error}", 300))
        return None, ahora


def _web(hacer, ajustes_web, ultima, momento, resumen) -> "tuple[dict | None, dict | None]":
    """Lo que hay dentro del servicio web (ADR 0023), si ha cambiado desde lo último mandado o si hace un día. Si no,
    None. Devuelve también lo que se guarda en el estado: la huella y cuándo se mandó."""
    if hacer is None:
        return None, ultima
    try:
        datos = hacer(ajustes_web)
    except (OSError, ValueError) as error:
        resumen.problemas.append(limpiar(f"servicios web: {error}", 300))
        return None, ultima
    huella = hashlib.sha256(json.dumps(datos, sort_keys=True).encode("utf-8")).hexdigest()
    ahora = int(momento.timestamp())
    if ultima and ultima["huella"] == huella and 0 <= ahora - ultima["momento"] < CADA_WEB:
        return None, ultima
    return datos, {"huella": huella, "momento": ahora}


def _subidas(hacer, ajustes_web, previo, momento, resumen) -> "tuple[dict | None, dict | None, int | None]":
    """Los programas de las carpetas de subidas (ADR 0023), si toca mirar (cada «subidas_cada») y han cambiado, o si
    hace un día que no se mandan. Devuelve también la huella de lo último mandado y cuándo se miró."""
    ahora, ultima, buscado = int(momento.timestamp()), previo.subidas, previo.subidas_buscado
    if hacer is None or (buscado is not None and 0 <= ahora - buscado < ajustes_web.subidas_cada):
        return None, ultima, buscado
    try:
        datos, problemas = hacer(ajustes_web.carpetas_subidas, ajustes_web.subidas_ignorar)
    except (OSError, ValueError) as error:
        datos, problemas = None, [f"subidas de la web: {error}"]
    resumen.problemas.extend(limpiar(problema, 300) for problema in problemas)
    if datos is None:
        return None, ultima, ahora
    # Si cambia qué se mira, lo que aparezca por eso no es nuevo: el analizador tiene que saberlo.
    carpetas = json.dumps([sorted(ajustes_web.carpetas_subidas), sorted(ajustes_web.subidas_ignorar)]).encode("utf-8")
    datos = {**datos, "ajustes": hashlib.sha256(carpetas).hexdigest()[:16]}
    huella = hashlib.sha256(json.dumps(datos, sort_keys=True).encode("utf-8")).hexdigest()
    if ultima and ultima["huella"] == huella and 0 <= ahora - ultima["momento"] < CADA_WEB:
        return None, ultima, ahora
    return datos, {"huella": huella, "momento": ahora}, ahora


def _actualizaciones(hacer, ajustes_medidas, actualizado, momento, datos_medidas, resumen) -> "int | None":
    """Si toca (cada «actualizaciones_cada»), añade a las medidas si el servidor está al día (ADR 0018). Devuelve
    cuándo se miró."""
    ahora = int(momento.timestamp())
    if hacer is None or (actualizado is not None and 0 <= ahora - actualizado < ajustes_medidas.actualizaciones_cada):
        return actualizado
    try:
        datos, problemas = hacer()
    except (OSError, ValueError) as error:
        resumen.problemas.append(limpiar(f"actualizaciones: {error}", 300))
        return ahora
    datos_medidas["actualizaciones"] = datos
    resumen.problemas.extend(limpiar(problema, 300) for problema in problemas)
    return ahora


def _sin_vigilar(hacer, ajustes_medidas, buscado, momento, datos_medidas, resumen) -> "int | None":
    """Si toca (cada «sin_vigilar_cada»), añade a las medidas el software que apt no actualiza (ADR 0019). Devuelve
    cuándo se buscó."""
    ahora = int(momento.timestamp())
    if hacer is None or (buscado is not None and 0 <= ahora - buscado < ajustes_medidas.sin_vigilar_cada):
        return buscado
    try:
        datos, problemas = hacer()
    except (OSError, ValueError) as error:
        resumen.problemas.append(limpiar(f"software sin vigilar: {error}", 300))
        return ahora
    if datos is not None:  # None: la búsqueda ha fallado; no se sabe qué hay, y se vuelve a mirar mañana
        datos_medidas["sin_vigilar"] = datos
    resumen.problemas.extend(limpiar(problema, 300) for problema in problemas)
    return ahora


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


def _esperar_dpkg(hacer_foto, dpkg_trabajando, esperando, momento, resumen):
    """Mientras dpkg instala, la foto no se hace: los ficheros están a medio cambiar (ADR 0020). Como mucho, media
    hora; después se hace igual y se dice. Devuelve la función de la foto (o None) y desde cuándo se espera."""
    if hacer_foto is None or dpkg_trabajando is None or not dpkg_trabajando():
        return hacer_foto, None
    ahora = int(momento.timestamp())
    esperando = esperando if esperando is not None and esperando <= ahora else ahora
    if ahora - esperando < ESPERA_DPKG:
        return None, esperando
    resumen.problemas.append("dpkg lleva más de 30 minutos trabajando; la foto se hace igual")
    return hacer_foto, esperando


def _con_indice(hacer_foto, indice_dpkg, recogida, resumen):
    """La foto con el índice de dpkg, para marcar lo que dejó apt. Si el índice falla, la foto va sin él."""
    try:
        apt = indice_dpkg(recogida)
    except (OSError, ValueError) as error:
        resumen.problemas.append(limpiar(f"índice de dpkg: {error}", 300))
        apt = None
    return lambda ignorar: hacer_foto(ignorar, apt=apt)


def _sesiones(hacer_sesiones, ultima, con_foto, resumen) -> "tuple[dict | None, str | None]":
    """Quién está conectado (ADR 0020), si ha cambiado desde lo último mandado o si va la foto. Si no, None."""
    if hacer_sesiones is None:
        return None, ultima
    try:
        datos = hacer_sesiones()
    except (OSError, ValueError) as error:
        resumen.problemas.append(limpiar(f"sesiones: {error}", 300))
        return None, ultima
    huella = hashlib.sha256(json.dumps(datos, sort_keys=True).encode("utf-8")).hexdigest()
    if huella == ultima and not con_foto:
        return None, ultima
    if datos["lista"] is None:  # solo cuando se manda: no en cada pasada
        resumen.problemas.append("sesiones: loginctl no ha funcionado; no se sabe quién está conectado")
    return datos, huella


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
