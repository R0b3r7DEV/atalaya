"""Una pasada del analizador (ADR 0007): lotes → fuentes y foto → eventos → reglas → freno → salida y parte.

Corre como el usuario atalaya, sin red. Un módulo que falla no para a los demás: una línea que rompe una fuente se
cuenta como rara, y una regla que falla se apaga en esa pasada. Los lotes se borran después de guardar el estado.
"""

import dataclasses
import os
import pwd
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from atalaya.nucleo import config, entradas, esquema, mensajes, modulos, paises
from atalaya.nucleo.contratos import Aviso, Contexto, ContratoRoto, Evento, Gravedad
from atalaya.nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces, comprobar_carpetas
from atalaya.nucleo.texto import cortar_linea, limpiar

from . import estado as estados
from . import foto as fotos
from . import freno, lotes, parte, recientes, salida, subidas

CARPETA_CONFIG = "/etc/atalaya"
CARPETA_DATOS = "/var/lib/atalaya"
MAXIMO_RARAS = 1000        # líneas que rompen una fuente en una pasada antes de apagarla
MAXIMO_LINEAS = 500_000    # por entrada y lote (R6)
MARGEN_LATIDO = 2 * 3600


@dataclass
class Resumen:
    lotes: int = 0
    eventos: int = 0
    avisos: int = 0
    frenados: int = 0
    parte: bool = False
    semanal: bool = False
    problemas: list = field(default_factory=list)


RECORDAR_USUARIOS_WEB = 2 * 86400  # el recolector los vuelve a mandar cada día aunque no cambien (ADR 0023)
MAXIMO_USUARIOS_WEB = 500
MAXIMO_CALLADOS = 100
MAXIMO_VOLVER = 86400  # repetir_tras no pasa de un día: más tarde, es que ha cambiado el reloj


def _uid(nombre: str) -> "int | None":
    try:
        return pwd.getpwnam(nombre).pw_uid
    except (KeyError, ValueError):
        return None


def _existe(nombre: str) -> bool:
    return _uid(nombre) is not None


def contexto_real(ahora: datetime, indice: "paises.Indice | None") -> Contexto:
    """El país sale del índice de DB-IP Lite (ADR 0008); sin índice, ZZ. La IP no sale de este proceso (R16)."""
    pais = indice.pais if indice is not None else (lambda ip: paises.DESCONOCIDO)
    return Contexto(ahora=lambda: ahora, pais=pais, usuario_existe=_existe, nombre_pais=paises.nombre,
                    uid_de=_uid)


@dataclass
class _Modulos:
    fuentes: dict          # nombre de entrada -> (módulo, opciones, fuente)
    reglas: list           # (módulo, opciones)


def _cargar(cfg: config.Config, carpeta_modulos: str, dueno: int, hasta: str) -> _Modulos:
    fuentes = {}
    for nombre, valores in cfg.con_prefijo("entrada").items():
        propias = entradas.propias(valores["tipo"])
        modulo = modulos.buscar("fuentes", valores["fuente"], carpeta_modulos, dueno, hasta)
        fuentes[nombre] = (modulo, {k: v for k, v in valores.items() if k not in propias}, valores["fuente"])
    reglas = []
    secciones = cfg.con_prefijo("regla")
    nombres = sorted(set(modulos.integrados("reglas")) | set(secciones))
    for nombre in nombres:
        modulo = modulos.buscar("reglas", nombre, carpeta_modulos, dueno, hasta)
        if nombre in secciones:
            valores = dict(secciones[nombre])
            if not valores.pop("activa"):
                continue
        else:  # una regla del paquete sin sección: activa y con sus valores por defecto
            valores = {k: op.tipo.convertir(op.por_defecto) for k, op in modulo.opciones.items()}
        reglas.append((modulo, valores))
    return _Modulos(fuentes, reglas)


def pasada(
    carpeta_config: str = CARPETA_CONFIG,
    datos: str = CARPETA_DATOS,
    ahora: "datetime | None" = None,
    dueno_config: int = 0,
    hasta: str = "/",
    dueno_lotes: int = 0,
    carpeta_modulos: "str | None" = None,
    contexto: "Contexto | None" = None,
) -> Resumen:
    """Lanza ErrorConfiguracion si la configuración no vale y FicheroInseguro si las carpetas no son seguras."""
    ahora = ahora or datetime.now(timezone.utc).astimezone()
    indice = paises.leer(os.path.join(datos, "paises"))
    contexto = contexto or contexto_real(ahora, indice)
    if carpeta_modulos is None:
        carpeta_modulos = modulos.CARPETA_EXTERNOS if carpeta_config == CARPETA_CONFIG else os.path.join(
            carpeta_config, "modulos")
    capas = config.leer_capas(config.ficheros_de(carpeta_config), dueno_config, hasta)
    cfg = config.validar(capas, esquema.crear(carpeta_modulos, dueno_config, hasta))
    cargados = _cargar(cfg, carpeta_modulos, dueno_config, hasta)
    propia = os.path.join(datos, "analizador")
    comprobar_carpetas(datos, dueno_config, hasta)  # las de arriba: de root y nadie más escribe (R10)
    propia_fd = abrir_carpeta_sin_enlaces(propia)
    try:
        info = os.fstat(propia_fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:  # la propia: solo del analizador (0700)
            raise FicheroInseguro(
                f"{propia}: tiene que ser del usuario {os.getuid()} y 0700 "
                f"(es {info.st_uid}, {info.st_mode & 0o7777:04o})"
            )
        entrada_fd = abrir_carpeta_sin_enlaces(os.path.join(datos, "entrada"))
        try:
            salida_fd = salida.comprobar(os.path.join(datos, "salida"), os.getuid())
            try:
                return _pasada(cfg, cargados, contexto, ahora, propia, propia_fd, entrada_fd, salida_fd, dueno_lotes,
                               indice is not None)
            finally:
                os.close(salida_fd)
        finally:
            os.close(entrada_fd)
    finally:
        os.close(propia_fd)


def _pasada(
    cfg, cargados, contexto, ahora, propia, propia_fd, entrada_fd, salida_fd, dueno_lotes, con_paises
) -> Resumen:
    resumen = Resumen()
    estado, resumen.problemas = estados.leer(propia_fd)
    presentes = lotes.nombres(entrada_fd)
    contados = set(estado["procesados"])
    leidos = presentes[: lotes.MAXIMO_LOTES]

    def cargar():
        for nombre in leidos:
            if nombre in contados:
                continue  # ya contado en una pasada que no llegó a borrarlo
            contados.add(nombre)
            try:
                yield lotes.leer(entrada_fd, nombre, dueno_lotes)
            except (lotes.LoteInvalido, OSError) as error:
                resumen.problemas.append(f"lote {nombre} descartado: {error}")

    def dejar(aviso: Aviso, clase: str, servidor: str) -> bool:
        return salida.escribir(propia_fd, salida_fd, mensajes.crear(aviso, clase, ahora, servidor), ahora)

    decidir(cfg, cargados, contexto, ahora, estado, cargar(), con_paises, dejar, resumen)
    estado["procesados"] = sorted(contados)
    estados.podar(estado, int(ahora.timestamp()), cfg["atalaya"]["repetir_tras"], set(presentes))
    estados.guardar(propia, estado)
    # Después de guardar el estado: si algo falla antes, la siguiente pasada vuelve a leer lo mismo sin contarlo dos
    # veces (los nombres están en «procesados»).
    for nombre in leidos:
        lotes.borrar(entrada_fd, nombre)
    return resumen


def decidir(cfg, cargados, contexto, ahora, estado, lotes_, con_paises, dejar, resumen, desde=None) -> None:
    """Lo que hace una pasada con unos lotes ya leídos: eventos, reglas, freno, parte e informe semanal.

    Cambia «estado» y «resumen». Cada mensaje que toca dejar se da a dejar(aviso, clase, servidor), que devuelve False
    si no hay sitio. La pasada los deja en la salida; `atalaya simular` solo los apunta (ADR 0015), y con «desde»
    descarta los eventos de antes.
    """
    general, ajustes_foto = cfg["atalaya"], cfg["foto"]
    hoy = estados.dia(estado, ahora.date().isoformat())
    hoy["pasadas"] += 1
    if not con_paises:
        hoy["sin_paises"] += 1
    eventos: list[Evento] = []
    avisos: list[Aviso] = []
    raras: dict[str, int] = {}
    for lote in lotes_:
        resumen.lotes += 1
        hoy["lotes"] += 1
        avisos.extend(_problemas_del_recolector(lote))
        for entrada, (fuente, datos, notas) in lote.entradas.items():
            if any(nota.startswith("descartados") for nota in notas):
                hoy["descartes"] += 1
            interpretados = _interpretar(entrada, fuente, datos, cargados, contexto, raras, resumen)
            if desde is not None:
                interpretados = [e for e in interpretados if e.momento >= desde]
            cabe = entrada in hoy["entrada_lotes"] or len(hoy["entrada_lotes"]) < lotes.MAXIMO_ENTRADAS  # R6
            if entrada in cargados.fuentes and cabe:
                estados.sumar(hoy["entrada_lotes"], entrada)
                estados.sumar(hoy["entrada_bytes"], entrada, len(datos))
                estados.sumar(hoy["entrada_eventos"], entrada, len(interpretados))
            eventos.extend(interpretados)
        if lote.foto is not None:
            eventos.extend(_foto(lote, estado, hoy, resumen))
        if lote.medidas is not None:
            eventos.extend(_medidas(lote, estado))
        if lote.servicios is not None:
            eventos.append(_servicios(lote, estado))
        if lote.sesiones is not None:
            eventos.extend(_sesiones(lote, estado))
        if lote.web is not None:
            eventos.extend(_web(lote, estado))
        if lote.subidas is not None:
            eventos.extend(subidas.comparar(lote.subidas, estado, lote.momento.astimezone(ahora.tzinfo)))
    for evento in eventos:
        _contar(estado, evento, ahora)
    resumen.eventos = len(eventos)
    vuelven = [*_web_callado(estado, ahora), *subidas.vuelven(estado)]  # no se cuentan ni se recuerdan otra vez: solo los ven las reglas
    previos = recientes.cargar(estado, ahora)
    para_reglas = dataclasses.replace(contexto, recientes=previos, conectados=_conectados(estado),
                                      arranque=_arranque(estado, ahora), usuarios_web=_usuarios_web(estado, ahora))
    for modulo, opciones in cargados.reglas:
        avisos.extend(_evaluar(modulo, [*eventos, *vuelven], opciones, para_reglas, resumen))
    recientes.guardar(estado, previos, eventos, ahora)
    avisos.extend(_latido(estado, ajustes_foto, ahora))
    avisos.extend(_avisos_de_problemas(resumen.problemas))
    servidor = mensajes.nombre_servidor(general["servidor"])
    control = freno.Freno(estado, general["avisos_por_tipo"], general["repetir_tras"], ahora)
    sin_salir: list[Aviso] = []
    for aviso in avisos:
        decidido = control.decidir(aviso)
        if decidido is None:
            sin_salir.append(aviso)
            if aviso.gravedad is not Gravedad.PARTE:
                resumen.frenados += 1
            continue
        if dejar(decidido, "aviso", servidor):
            control.mandado(decidido)
            resumen.avisos += 1
        else:
            sin_salir.append(aviso)
            control.sin_sitio()
    _apuntar_callados(estado, [*eventos, *vuelven], sin_salir, ahora, general["repetir_tras"])
    if any(aviso.tipo == "web.fichero" for aviso in sin_salir):
        subidas.callar(estado, [e for e in [*eventos, *vuelven] if e.tipo == "web.fichero"])
    resumen.parte = _parte(estado, general, ahora, servidor, dejar, contexto.nombre_pais)
    resumen.semanal = _semanal(estado, general, ahora, servidor, dejar, contexto.nombre_pais)
    for problema in resumen.problemas:
        if len(hoy["problemas"]) < estados.MAXIMO_PROBLEMAS:
            hoy["problemas"].append(limpiar(problema, 200))


def _evaluar(modulo, eventos, opciones, contexto, resumen) -> list[Aviso]:
    """Los avisos de una regla. Si falla, se le vuelven a dar los eventos de uno en uno: solo se pierden los que la
    hacen fallar, no los demás de la pasada (un nombre raro no puede callar un usuario nuevo)."""
    try:
        return [a for a in modulo.funcion(list(eventos), opciones, contexto) if isinstance(a, Aviso)]
    except Exception as error:  # noqa: BLE001 - un módulo roto no para a los demás (ADR 0004)
        fallo = type(error).__name__
    avisos, malos = [], 0
    for evento in eventos:
        try:
            avisos.extend([a for a in modulo.funcion([evento], opciones, contexto) if isinstance(a, Aviso)])
        except Exception:  # noqa: BLE001
            malos += 1
            if malos >= MAXIMO_RARAS:
                break
    if malos >= min(len(eventos), MAXIMO_RARAS):
        resumen.problemas.append(f"la regla {modulo.nombre} ha fallado ({fallo}); apagada en esta pasada")
    else:
        resumen.problemas.append(f"la regla {modulo.nombre} ha fallado con {malos} evento{'s' if malos != 1 else ''} "
                                 f"({fallo}); los demás se han mirado")
    return avisos


def _interpretar(entrada, fuente, datos, cargados, contexto, raras, resumen) -> list[Evento]:
    if entrada not in cargados.fuentes:
        resumen.problemas.append(f"la entrada {entrada} del lote ya no está en la configuración; no se interpreta")
        return []
    modulo, opciones, configurada = cargados.fuentes[entrada]
    if configurada != fuente:
        resumen.problemas.append(f"la entrada {entrada} se recogió con la fuente {fuente}, no con {configurada}")
        return []
    eventos = []
    for crudo in datos.splitlines()[:MAXIMO_LINEAS]:
        if raras.get(entrada, 0) >= MAXIMO_RARAS:
            break
        try:
            # De una en una: si la fuente falla con una línea, solo se pierde esa (ADR 0007).
            eventos.extend(modulo.funcion([cortar_linea(crudo)], opciones, contexto))
        except Exception:  # noqa: BLE001
            raras[entrada] = raras.get(entrada, 0) + 1
            if raras[entrada] == MAXIMO_RARAS:
                resumen.problemas.append(
                    f"la fuente {fuente} ha fallado con {MAXIMO_RARAS} líneas de {entrada}; apagada en esta pasada"
                )
    return [e for e in eventos if isinstance(e, Evento)]


def _foto(lote, estado, hoy, resumen) -> list[Evento]:
    try:
        texto, ciegas = fotos.completar(estado["foto"] or "", lote.foto.decode("utf-8", "replace"))
        nueva = fotos.interpretar(texto.encode("utf-8"))
    except ValueError as error:
        resumen.problemas.append(f"foto del lote {lote.nombre}: {error}")
        return []
    hoy["fotos"] += 1
    if ciegas:
        resumen.problemas.append("sin el índice de dpkg no se ha mirado: " + ", ".join(ciegas))
    eventos = []
    if estado["foto"] is not None:
        try:
            anterior = fotos.interpretar(estado["foto"].encode("utf-8"))
            eventos = fotos.diferencias(anterior, nueva, lote.momento)
            for sitio in fotos.nuevos_sitios(anterior, nueva):
                if sitio not in hoy["vigila_desde_hoy"]:
                    hoy["vigila_desde_hoy"].append(sitio)
            perdidos = fotos.sitios_perdidos(anterior, nueva)
            if perdidos:
                resumen.problemas.append("la foto del sistema ya no mira: " + ", ".join(perdidos))
        except (ValueError, ContratoRoto) as error:
            resumen.problemas.append(f"no se ha podido comparar la foto del sistema: {error}")
    if nueva.raras:
        resumen.problemas.append(f"la foto del sistema tiene {nueva.raras} líneas que no se entienden")
    estado["foto"] = texto
    estado["ultima_foto"] = int(lote.momento.timestamp())
    return eventos


def _clave_sesion(sesion: dict) -> tuple:
    return (sesion["usuario"], sesion["servicio"], sesion["desde"])


def _sesiones(lote, estado) -> list[Evento]:
    """Las sesiones que se han abierto o cerrado desde el lote anterior, y si apt ha trabajado (ADR 0020).

    La primera vez, o al pasar de no saber quién estaba a saberlo, solo se apunta: no es que se acaben de abrir todas.
    """
    nuevas, momento, zona = lote.sesiones, lote.momento, lote.momento.tzinfo
    eventos = []

    def hora(segundos: int) -> datetime:
        return datetime.fromtimestamp(segundos, zona)

    if nuevas["apt"] > estado["apt_ultima"]:
        cuando = hora(nuevas["apt"])
        eventos.append(Evento("sistema.apt", cuando, "sesiones", {"ultima": cuando.strftime("%Y-%m-%dT%H:%M:%S")}))
        estado["apt_ultima"] = nuevas["apt"]
    estado["arranque"] = nuevas["arranque"]
    antes = estado["sesiones"].get("lista") if isinstance(estado["sesiones"], dict) else None
    if nuevas["lista"] is not None and isinstance(antes, list):
        previas = {_clave_sesion(s): s for s in antes if isinstance(s, dict) and _sesion_bien(s)}
        ahora_ = {_clave_sesion(s): s for s in nuevas["lista"]}
        for clave in sorted(set(ahora_) - set(previas)):
            sesion = ahora_[clave]
            eventos.append(_evento_sesion(sesion, "abierta", hora(sesion["desde"])))
        for clave in sorted(set(previas) - set(ahora_)):
            eventos.append(_evento_sesion(previas[clave], "cerrada", momento))
    estado["sesiones"] = {"lista": nuevas["lista"]}
    return eventos


def _sesion_bien(sesion: dict) -> bool:
    return all(isinstance(sesion.get(c), str) for c in ("usuario", "servicio", "clase")) and type(
        sesion.get("desde")) is int


def _evento_sesion(sesion: dict, cambio: str, momento: datetime) -> Evento:
    desde = datetime.fromtimestamp(sesion["desde"], momento.tzinfo).strftime("%Y-%m-%dT%H:%M:%S")
    return Evento("sistema.sesion", momento, "sesiones", {
        "usuario": sesion["usuario"], "servicio": sesion["servicio"], "clase": sesion["clase"], "cambio": cambio,
        "desde": desde,
    })


def _web(lote, estado) -> list[Evento]:
    """Lo que no tendría que estar dentro del servicio web, como eventos (ADR 0023): solo lo que no estaba en el lote
    anterior. Así, una shell que sigue ahí es un evento, y no uno cada vez que cambia otra cosa."""
    def de_antes(clave: str, cual) -> "set[str]":
        lista = antes.get(clave)
        return {cual(x) for x in lista if isinstance(x, dict)} if isinstance(lista, list) else set()

    nuevo, antes = lote.web, estado["web"]
    ya_procesos, ya_conexiones = de_antes("procesos", _cual_proceso), de_antes("conexiones", _cual_conexion)
    eventos = [Evento("web.proceso", lote.momento, "procesos", p) for p in nuevo["procesos"]
               if _cual_proceso(p) not in ya_procesos]
    eventos += [Evento("web.conexion", lote.momento, "procesos", c) for c in nuevo["conexiones"]
                if _cual_conexion(c) not in ya_conexiones]
    vistos = {u: int(lote.momento.timestamp()) for u in nuevo["usuarios"]}
    for usuario, cuando in _vistos(estado, lote.momento).items():
        if len(vistos) < MAXIMO_USUARIOS_WEB:
            vistos.setdefault(usuario, cuando)
    estado["web"] = {"servicios": nuevo["servicios"], "procesos": nuevo["procesos"],
                     "conexiones": nuevo["conexiones"], "usuarios": vistos,
                     **{c: antes[c] for c in ("callados", "volver") if c in antes}}
    return eventos


def _web_callado(estado, ahora: datetime) -> list[Evento]:
    """Lo que hay ahora dentro de la web y no llegó a salir en un aviso, porque hacía menos de «repetir_tras» del
    anterior: cuando pasa ese tiempo, otra vez. Sin esto, quien vuelve a los diez minutos de que lo echen no se vería
    nunca más, aunque se quede días."""
    web, t = estado["web"], int(ahora.timestamp())
    callados, volver = web.get("callados"), web.get("volver")
    if not isinstance(callados, list) or not callados or (type(volver) is int and t < volver <= t + MAXIMO_VOLVER):
        return []
    web.pop("callados")
    web.pop("volver", None)
    eventos = []
    for tipo, clave, cual in (("web.proceso", "procesos", _cual_proceso), ("web.conexion", "conexiones", _cual_conexion)):
        lista = web.get(clave)
        for cosa in lista if isinstance(lista, list) else ():
            try:
                if cual(cosa) in callados:
                    eventos.append(Evento(tipo, ahora, "procesos", cosa))
            except (AttributeError, TypeError, ContratoRoto):
                continue  # un estado tocado no para la pasada
    return eventos


def _apuntar_callados(estado, eventos, sin_salir, ahora: datetime, repetir: int) -> None:
    """Recuerda los procesos y conexiones cuyo aviso no ha salido, y cuándo volver a mirarlos."""
    web, t = estado["web"], int(ahora.timestamp())
    callados, volver = set(), []
    for aviso in sin_salir:
        suyos = {_cual_proceso(e.datos) for e in eventos
                 if e.tipo == "web.proceso" and aviso.clave.startswith(f"web.intruso:{e.datos.get('servicio')}:")}
        suyos |= {_cual_conexion(e.datos) for e in eventos
                  if e.tipo == "web.conexion" and aviso.clave == f"web.conexion:{e.datos.get('servicio') or e.datos.get('usuario')}"}
        if suyos:
            callados |= suyos
            volver.append(estado["recientes"].get(aviso.clave, t) + repetir)
    if callados:
        antes = web.get("callados")
        web["callados"] = sorted(callados | set(antes if isinstance(antes, list) else ()))[:MAXIMO_CALLADOS]
        web["volver"] = min([*volver, *([web["volver"]] if type(web.get("volver")) is int else [])])


def _cual_proceso(p: dict) -> str:
    return ":".join(str(p.get(c)) for c in ("servicio", "programa", "pid", "senal"))


def _cual_conexion(c: dict) -> str:
    return f"{c['servicio'] + ':' if c.get('servicio') else ''}{c.get('usuario')}:{c.get('puerto')}"


def _vistos(estado, ahora: datetime) -> "dict[str, int]":
    """Los usuarios de la web de los últimos dos días. Con php-fpm «ondemand» van y vienen con las visitas, y un
    intento de sudo puede llegar cuando ya no hay ninguno."""
    usuarios, segundos = estado["web"].get("usuarios"), int(ahora.timestamp())
    if not isinstance(usuarios, dict):
        return {}
    return {u: v for u, v in usuarios.items() if type(v) is int and segundos - v <= RECORDAR_USUARIOS_WEB}


def _usuarios_web(estado, ahora: datetime) -> "frozenset[str]":
    return frozenset(_vistos(estado, ahora))


def _conectados(estado) -> "tuple[dict, ...] | None":
    """Las sesiones abiertas según el último lote que las trajo; None si no se sabe (ADR 0020)."""
    guardadas = estado["sesiones"]
    lista = guardadas.get("lista") if isinstance(guardadas, dict) else None
    if not isinstance(lista, list):
        return None
    return tuple({c: s[c] for c in ("usuario", "servicio", "clase", "desde")} for s in lista
                 if isinstance(s, dict) and _sesion_bien(s))


def _arranque(estado, ahora: datetime) -> "datetime | None":
    segundos = estado["arranque"]
    return datetime.fromtimestamp(segundos, ahora.tzinfo) if type(segundos) is int and segundos > 0 else None


def _dias(desde: int, hasta: datetime) -> int:
    return max(0, (int(hasta.timestamp()) - desde) // 86400)


def _actualizaciones(lote, estado: dict) -> Evento:
    """Si el servidor está al día, como evento (ADR 0018). Cuántos días llevan pendientes los parches de seguridad
    lo sabe el analizador (apt no lo dice): guarda desde cuándo hay alguno, y lo olvida cuando ya no queda ninguno."""
    datos_lote, momento = lote.medidas["actualizaciones"], lote.momento
    datos: dict = {}
    seguridad = datos_lote["seguridad"]
    if seguridad is not None:
        if seguridad == 0:
            estado["seguridad_desde"] = None
        elif estado["seguridad_desde"] is None:
            estado["seguridad_desde"] = int(momento.timestamp())
        datos["seguridad"], datos["otras"] = seguridad, datos_lote["otras"]
        if seguridad:
            desde = estado["seguridad_desde"]
            datos["seguridad_dias"] = _dias(desde, momento)
            datos["seguridad_desde"] = datetime.fromtimestamp(desde, momento.tzinfo).date().isoformat()
    if datos_lote["lista"] is not None:
        datos["lista_dias"] = -1 if datos_lote["lista"] < 0 else _dias(datos_lote["lista"], momento)
    if datos_lote["automaticas"] is not None:
        datos["automaticas"] = datos_lote["automaticas"]
    if datos_lote["reinicio"] is not None:
        datos["reinicio_dias"] = _dias(datos_lote["reinicio"], momento)
        if datos_lote["nucleo"]:
            datos["nucleo"] = datos_lote["nucleo"]
    if datos_lote["sistema"]:
        datos["sistema"] = datos_lote["sistema"]
    if datos_lote["soporte"] is not None:
        try:
            fin = date.fromisoformat(datos_lote["soporte"])
            datos["soporte"], datos["soporte_dias"] = datos_lote["soporte"], (fin - momento.date()).days
        except ValueError:
            pass
    return Evento("sistema.actualizaciones", momento, "medidas", datos)


def _unir(nombres, maximo: int = 200) -> str:
    """Los nombres separados por comas, sin pasar de «maximo» (los que no caben, como «y N más»)."""
    nombres = list(nombres)
    for cuantos in range(len(nombres), 0, -1):
        texto = ", ".join(nombres[:cuantos]) + (f" y {len(nombres) - cuantos} más" if cuantos < len(nombres) else "")
        if len(texto) <= maximo:
            return texto
    return f"{len(nombres)}"


def _servicios(lote, estado: dict) -> Evento:
    """Los servicios con librerías viejas, como un evento (ADR 0018). Desde cuándo, como con los parches."""
    servicios, momento = lote.servicios, lote.momento
    if not servicios:
        estado["servicios_desde"] = None
        return Evento("sistema.servicios_viejos", momento, "procesos", {"cuantos": 0})
    if estado["servicios_desde"] is None:
        estado["servicios_desde"] = int(momento.timestamp())
    desde = estado["servicios_desde"]
    ficheros = sorted({fichero for servicio in servicios for fichero in servicio["ficheros"]})
    return Evento("sistema.servicios_viejos", momento, "procesos", {
        "cuantos": len(servicios), "servicios": _unir(s["unidad"] for s in servicios), "ficheros": _unir(ficheros),
        "dias": _dias(desde, momento), "desde": datetime.fromtimestamp(desde, momento.tzinfo).date().isoformat(),
    })


def _sin_vigilar(lote, estado: dict) -> list[Evento]:
    """El software que apt no actualiza, como eventos (ADR 0019). El analizador recuerda desde cuándo está cada cosa;
    la marca solo cambia cuando aparece algo nuevo: si cambia una versión o desaparece algo, el aviso es el mismo."""
    cosas, cuantas, momento = lote.medidas["sin_vigilar"]["cosas"], lote.medidas["sin_vigilar"]["cuantas"], lote.momento
    ahora = int(momento.timestamp())
    antes = estado["sin_vigilar"] if isinstance(estado["sin_vigilar"], dict) else {}
    claves = [f"{c['que']}:{c['ruta']}" for c in cosas]
    nuevas = [clave not in antes for clave in claves]
    estado["sin_vigilar"] = {
        clave: antes[clave] if type(antes.get(clave)) is int else ahora for clave in claves
    }
    if any(nuevas):
        estado["sin_vigilar_marca"] = ahora
    if not cosas:
        estado["sin_vigilar_marca"] = None
    def minuto(segundos: "int | None") -> str:
        return datetime.fromtimestamp(segundos, momento.tzinfo).strftime("%Y-%m-%dT%H:%M") if segundos else ""

    eventos = [Evento("sistema.sin_vigilar_resumen", momento, "medidas",
                      {"cuantas": cuantas, "nuevas": sum(nuevas), "marca": minuto(estado["sin_vigilar_marca"])})]
    for cosa, nueva, clave in zip(cosas, nuevas, claves):
        datos = {**cosa, "nuevo": int(nueva), "desde": minuto(estado["sin_vigilar"][clave])}
        eventos.append(Evento("sistema.sin_vigilar", momento, "medidas", datos))
    return eventos


def _medidas(lote, estado: "dict | None" = None) -> list[Evento]:
    """Las medidas del lote como eventos (ADR 0011). Un punto de montaje que no puede salir (lleva algo con forma de
    IP, como /mnt/10.0.0.1) va como «(un disco)»: la medida cuenta igual."""
    medidas = lote.medidas
    carga = round(100 * medidas["carga"][2] / medidas["nucleos"])  # la media de 15 minutos, por núcleo
    eventos = [Evento("recursos.carga", lote.momento, "medidas", {"carga": carga, "nucleos": medidas["nucleos"]})]
    for disco in medidas["discos"]:
        datos = {clave: disco[clave] for clave in ("uso", "inodos") if clave in disco}
        try:
            eventos.append(Evento("recursos.disco", lote.momento, "medidas", {"punto": disco["punto"], **datos}))
        except ContratoRoto:
            eventos.append(Evento("recursos.disco", lote.momento, "medidas", {"punto": "(un disco)", **datos}))
    if "actualizaciones" in medidas and estado is not None:
        eventos.append(_actualizaciones(lote, estado))
    if "sin_vigilar" in medidas and estado is not None:
        eventos.extend(_sin_vigilar(lote, estado))
    return eventos


def _contar(estado: dict, evento: Evento, ahora: datetime) -> None:
    dia = estados.dia(estado, evento.momento.astimezone(ahora.tzinfo).date().isoformat())
    estados.sumar(dia["eventos"], evento.tipo)
    if evento.tipo.startswith("ssh."):
        estados.sumar(dia["paises"], evento.pais)
    if evento.tipo == "ssh.fallo":
        dia["ssh_fallos"] += 1
        usuario = evento.datos.get("usuario")
        if evento.datos.get("existe") == 0 or not isinstance(usuario, str):
            dia["inexistentes"] += 1  # R8: solo se cuentan
        else:
            clave = usuario if usuario in dia["usuarios"] or len(dia["usuarios"]) < estados.MAXIMO_USUARIOS else "otros"
            estados.sumar(dia["usuarios"], clave)
    elif evento.tipo == "fail2ban.baneo" and evento.datos.get("restaurado") == 0:  # los restaurados ya se contaron
        jaula = str(evento.datos.get("jaula", "?"))
        clave = jaula if jaula in dia["baneos"] or len(dia["baneos"]) < estados.MAXIMO_JAULAS else "otras"
        estados.sumar(dia["baneos"], clave)
        estados.sumar(dia["paises_baneos"], evento.pais)
    elif evento.tipo == "nftables.paquete":
        protocolo, puerto = str(evento.datos.get("protocolo", "?")), evento.datos.get("puerto")
        nombre = f"{protocolo}/{puerto}" if puerto is not None else protocolo
        clave = nombre if nombre in dia["paquetes"] or len(dia["paquetes"]) < estados.MAXIMO_PUERTOS else "otros"
        estados.sumar(dia["paquetes"], clave)
        estados.sumar(dia["paises_paquetes"], evento.pais)
    elif evento.tipo == "recursos.carga":
        dia["carga_max"] = max(dia["carga_max"], int(evento.datos.get("carga", 0)))
    elif evento.tipo == "sistema.actualizaciones":
        dia["actualizaciones"] = dict(evento.datos)
    elif evento.tipo == "sistema.servicios_viejos":
        dia["servicios_viejos"] = dict(evento.datos)
    elif evento.tipo == "sistema.sin_vigilar_resumen":
        dia["sin_vigilar"] = {"cuantas": int(evento.datos.get("cuantas", 0)), "lista": []}
    elif evento.tipo == "sistema.sin_vigilar" and isinstance(dia["sin_vigilar"].get("lista"), list):
        if len(dia["sin_vigilar"]["lista"]) < estados.MAXIMO_SIN_VIGILAR:
            dia["sin_vigilar"]["lista"].append(dict(evento.datos))
    elif evento.tipo == "recursos.disco":
        punto = str(evento.datos.get("punto", "?"))
        if punto in dia["discos"] or len(dia["discos"]) < estados.MAXIMO_DISCOS:
            dia["discos"][punto] = max(dia["discos"].get(punto, 0), int(evento.datos.get("uso", 0)))
    elif evento.tipo == "ssh.entrada" and len(dia["entradas"]) < estados.MAXIMO_ENTRADAS:
        dia["entradas"].append({
            "hora": evento.momento.astimezone(ahora.tzinfo).strftime("%H:%M"),
            "usuario": str(evento.datos.get("usuario", "?")), "metodo": str(evento.datos.get("metodo", "?")),
            "pais": evento.pais,
        })


def _aviso_seguro(tipo: str, titulo: str, cuerpo: str, clave: str) -> Aviso:
    try:
        return Aviso(tipo, Gravedad.URGENTE, titulo, cuerpo, clave)
    except ContratoRoto:  # el texto llevaba algo que no puede salir (una IP): sin el detalle
        return Aviso(tipo, Gravedad.URGENTE, titulo, "El detalle no se puede mandar; está en el servidor.", tipo)


def _problemas_del_recolector(lote) -> list[Aviso]:
    return [
        _aviso_seguro("atalaya.recolector", "El recolector no ha podido leer algo", problema,
                      f"atalaya.recolector:{problema[:150]}")
        for problema in lote.problemas
    ]


def _avisos_de_problemas(problemas: list[str]) -> list[Aviso]:
    return [
        _aviso_seguro("atalaya.analizador", "El analizador ha tenido un problema", problema,
                      f"atalaya.analizador:{problema[:150]}")
        for problema in problemas
    ]


def _latido(estado: dict, ajustes_foto: dict, ahora: datetime) -> list[Aviso]:
    """R23: si la foto, que llega al menos una vez cada «cada», lleva demasiado sin llegar, el recolector no
    funciona."""
    ultima = estado["ultima_foto"]
    if not ajustes_foto["activa"] or ultima is None or estado["latido_avisado"] == ultima:
        return []
    if int(ahora.timestamp()) - ultima <= ajustes_foto["cada"] + MARGEN_LATIDO:
        return []
    estado["latido_avisado"] = ultima
    desde = datetime.fromtimestamp(ultima, ahora.tzinfo).strftime("%Y-%m-%d %H:%M")
    return [Aviso(
        "atalaya.latido", Gravedad.URGENTE, "El recolector de Atalaya no está funcionando",
        f"La última foto del sistema llegó el {desde}. Hasta que vuelva, no se vigilan los registros ni los cambios "
        "del sistema.\nRevisa atalaya-recoger.service.", f"atalaya.latido:{ultima}",
    )]


def _parte(estado: dict, general: dict, ahora: datetime, servidor: str, dejar, nombre_pais) -> bool:
    if ahora.hour < general["hora_parte"]:
        return False
    ayer = (ahora.date() - timedelta(days=1)).isoformat()
    if estado["parte"] == ayer:
        return False
    if not estado["parte"]:  # el primer día no se vigiló entero: no hay parte
        estado["parte"] = ayer
        return False
    ultima = estado["ultima_foto"]
    aviso = parte.crear(
        estados.dia(estado, ayer), ayer, servidor,
        datetime.fromtimestamp(ultima, ahora.tzinfo) if ultima is not None else None, general["avisos_por_tipo"],
        nombre_pais,
    )
    if not dejar(aviso, "parte", servidor):
        return False  # el envío está lleno: se intenta en la siguiente pasada
    estado["parte"] = ayer
    return True


def _semanal(estado: dict, general: dict, ahora: datetime, servidor: str, dejar, nombre_pais) -> bool:
    """Los lunes, a partir de hora_parte, el informe de la semana anterior (de lunes a domingo), una sola vez.

    La primera vez que corre el analizador apunta la semana en curso como hecha: esa semana no se vigila entera, así
    que su informe daría números falsos. El primero llega el lunes de la semana siguiente a la primera completa.
    """
    if not estado["semanal"]:
        estado["semanal"] = parte.semana_de(ahora.date())
        return False
    if not general["informe_semanal"] or ahora.weekday() != 0 or ahora.hour < general["hora_parte"]:
        return False
    lunes = ahora.date() - timedelta(days=7)
    semana = parte.semana_de(lunes)
    if estado["semanal"] >= semana:
        return False
    fechas = [(lunes + timedelta(days=i)).isoformat() for i in range(7)]
    ultima = estado["ultima_foto"]
    aviso = parte.crear_semanal(
        estado["dias"], fechas, servidor,
        datetime.fromtimestamp(ultima, ahora.tzinfo) if ultima is not None else None, general["avisos_por_tipo"],
        nombre_pais,
    )
    if not dejar(aviso, "semanal", servidor):
        return False
    estado["semanal"] = semana
    return True
