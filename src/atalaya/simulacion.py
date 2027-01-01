"""`atalaya simular`: qué vigilaría y qué avisos mandaría ahora con la configuración real, sin cambiar nada (ADR 0015).

Corre como root y hace una pasada de prueba de las últimas horas, con el mismo código que las de verdad, pero sin
dejar nada escrito:

- Como root: lee las entradas como el recolector (journald con «--since» y sin cursor; de los ficheros, el final,
  con abrir_sin_enlaces), y hace la foto y las medidas. No toca la posición de nada ni deja ningún lote.
- Como el usuario atalaya, en un proceso hijo (nucleo/hijo.py): carga la configuración con los módulos, lee una
  copia del estado del analizador y pasa lo leído por las mismas fuentes, reglas y freno que el analizador
  (analizador.pasada.decidir). Los mensajes se apuntan en vez de dejarse, y la copia del estado no se guarda. Así root
  no carga ningún módulo (R19).

Lo que contesta el hijo se valida entero, y cada aviso vuelve a pasar por el contrato (sin IPs, R16) y por limpiar
(R5) antes de enseñarse.
"""

import json
import os
import pwd
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .comprobacion import lectores
from .nucleo import hijo
from .nucleo.contratos import Aviso, ContratoRoto, Gravedad
from .nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces
from .nucleo.texto import limpiar

USUARIO = "atalaya"
CONFIG = "/etc/atalaya"
DATOS = "/var/lib/atalaya"
HORAS = 24
MAXIMO_HORAS = 7 * 24
MAXIMO_ENTRADA = 20 * 1024 * 1024   # como en el recolector (R6)
MAXIMO_TOTAL = 64 * 1024 * 1024
TIEMPO_HIJO = 300
MAXIMO_RESPUESTA = 1024 * 1024
MAXIMO_AVISOS = 200
MAXIMO_TEXTOS = 50
CLASES = ("aviso", "parte", "semanal")
CLAVES = {"config", "reglas", "estado", "eventos", "foto", "avisos", "frenados", "al_parte", "problemas"}


@dataclass
class Leido:
    """Lo que ha leído root: por entrada, (tipo, dónde, fuente, bytes leídos); y lo que no pudo leer."""

    entradas: "list[tuple[str, str, str, str, int]]" = field(default_factory=list)
    foto: bool = False
    medidas: bool = False
    actualizaciones: bool = False  # si se ha mirado si el servidor está al día (ADR 0018)
    servicios: bool = False  # si se han mirado los servicios con librerías viejas (ADR 0018)
    sin_vigilar: bool = False  # si se ha buscado el software que apt no actualiza (ADR 0019)
    conectados: str = "no se mira (sin foto)"  # quién está conectado, como lo vería el analizador (ADR 0020)
    web: str = "no se mira"  # los servicios web que se vigilan por dentro (ADR 0023)
    subidas: str = "no se miran"  # sus carpetas de subidas y los programas que hay hoy
    problemas: "list[str]" = field(default_factory=list)


# --- Como root ---------------------------------------------------------------------------------------------------


def leer(carpeta: str, horas: int, ahora: datetime, journalctl=None, hacer_foto=None, hacer_medidas=None,
         dueno: int = 0, hasta: str = "/", permitidas=None, hacer_actualizaciones=None, hacer_servicios=None,
         hacer_sin_vigilar=None, hacer_sesiones=None, indice_dpkg=None, hacer_web=None,
         hacer_subidas=None):
    """Lee como el recolector, sin escribir nada. Devuelve (Leido, lote en memoria).

    Lanza ErrorConfiguracion si la configuración no vale, igual que el recolector.
    """
    from .analizador import lotes
    from .nucleo import entradas as entradas_
    from .recolector import actualizaciones, ajustes, dpkg, foto, journald, medidas, procesos, seguir, sesiones
    from .recolector import sin_vigilar, subidas, web

    journalctl = journalctl or journald.JOURNALCTL
    hacer_foto = hacer_foto or foto.hacer
    hacer_medidas = hacer_medidas or medidas.hacer
    hacer_actualizaciones = hacer_actualizaciones or actualizaciones.hacer
    hacer_servicios = hacer_servicios or procesos.viejos
    hacer_sin_vigilar = hacer_sin_vigilar or sin_vigilar.hacer
    hacer_sesiones = hacer_sesiones or sesiones.hacer
    hacer_web = hacer_web or web.mirar
    hacer_subidas = hacer_subidas or subidas.hacer
    indice_dpkg = indice_dpkg or dpkg.sin_guardar  # simular no escribe nada: ni la caché del índice
    leidos = ajustes.leer_todo(carpeta, dueno, hasta, permitidas or entradas_.PERMITIDAS)
    resultado = Leido()
    lote = lotes.Lote("simulacion", ahora)
    desde = int((ahora - timedelta(hours=horas)).timestamp())
    total = 0
    for entrada in leidos.entradas:
        maximo = min(MAXIMO_ENTRADA, MAXIMO_TOTAL - total)
        donde = entrada.ruta if entrada.tipo == "fichero" else f"unidad {entrada.unidad}"
        datos, notas = b"", []
        if maximo <= 0:
            resultado.problemas.append(f"{entrada.nombre}: no cabe en la simulación (más de 64 MB en total)")
        elif entrada.tipo == "fichero":
            try:
                datos, notas = seguir.leer_final(entrada.ruta, maximo)
            except (OSError, FicheroInseguro) as error:
                resultado.problemas.append(limpiar(f"{entrada.nombre}: {error}", 300))
        else:
            leido = journald.leer_desde(entrada.unidad, desde, maximo, journalctl)
            if leido.error:
                resultado.problemas.append(limpiar(f"{entrada.nombre}: {leido.error}", 300))
            datos, notas = leido.datos, leido.notas
        total += len(datos)
        resultado.entradas.append((entrada.nombre, entrada.tipo, donde, entrada.fuente, len(datos)))
        lote.entradas[entrada.nombre] = (entrada.fuente, datos, notas)
    if leidos.foto.activa:
        try:
            apt = indice_dpkg()
        except (OSError, ValueError) as error:
            resultado.problemas.append(limpiar(f"índice de dpkg: {error}", 300))
            apt = None
        try:
            lote.foto = hacer_foto(leidos.foto.ignorar_tablas, apt=apt)
            resultado.foto = True
        except (OSError, ValueError) as error:
            resultado.problemas.append(limpiar(f"foto del sistema: {error}", 300))
        try:  # quién está conectado va con la foto, como en el recolector (ADR 0020)
            lote.sesiones = lotes._sesiones(json.loads(json.dumps(hacer_sesiones())))
            lista = lote.sesiones["lista"]
            resultado.conectados = ("no se sabe (loginctl no ha funcionado)" if lista is None
                                    else "1 sesión" if len(lista) == 1 else f"{len(lista)} sesiones")
        except (OSError, ValueError, lotes.LoteInvalido) as error:
            resultado.problemas.append(limpiar(f"sesiones: {error}", 300))
    if leidos.medidas.activa:
        try:
            crudo = hacer_medidas()
            if leidos.medidas.actualizaciones:  # siempre, sin esperar a que toque: es lo que diría ahora
                crudo["actualizaciones"], problemas = hacer_actualizaciones()
                resultado.problemas.extend(limpiar(problema, 300) for problema in problemas)
            if leidos.medidas.sin_vigilar:  # también siempre: lo que diría hoy
                datos_sin_vigilar, problemas = hacer_sin_vigilar()
                if datos_sin_vigilar is not None:
                    crudo["sin_vigilar"] = datos_sin_vigilar
                resultado.problemas.extend(limpiar(problema, 300) for problema in problemas)
            # Por JSON y por la misma validación que al leer un lote: el analizador recibe exactamente eso.
            lote.medidas = lotes._medidas(json.loads(json.dumps(crudo)))
            resultado.medidas = True
            resultado.actualizaciones = "actualizaciones" in crudo
            resultado.sin_vigilar = "sin_vigilar" in crudo
        except (OSError, ValueError, lotes.LoteInvalido) as error:
            resultado.problemas.append(limpiar(f"medidas del sistema: {error}", 300))
        if leidos.medidas.actualizaciones:  # lo que mira atalaya-procesos; simular ya corre como root
            try:
                lote.servicios = lotes._servicios(json.loads(json.dumps(hacer_servicios())))
                resultado.servicios = True
            except (OSError, lotes.LoteInvalido) as error:
                resultado.problemas.append(limpiar(f"servicios con librerías viejas: {error}", 300))
    if leidos.web.activa:  # también lo mira atalaya-procesos (ADR 0023)
        try:
            lote.web = lotes._web(json.loads(json.dumps(hacer_web(leidos.web))))
            resultado.web = web.decir(lote.web["servicios"]) or "no hay ninguno"
        except (OSError, ValueError, lotes.LoteInvalido) as error:
            resultado.web = "no se sabe"
            resultado.problemas.append(limpiar(f"servicios web: {error}", 300))
    if leidos.web.subidas:
        try:
            de_que = (leidos.web.carpetas_subidas, leidos.web.subidas_ignorar)
            datos_subidas, problemas = hacer_subidas(*de_que)
            resultado.problemas.extend(limpiar(problema, 300) for problema in problemas)
            resultado.subidas = "no se sabe"
            if datos_subidas is not None:
                lote.subidas = lotes._subidas({**datos_subidas, "ajustes": subidas.huella_ajustes(*de_que)})
                resultado.subidas = _de_las_subidas(datos_subidas)
        except (OSError, ValueError, lotes.LoteInvalido) as error:
            resultado.problemas.append(limpiar(f"subidas de la web: {error}", 300))
    lote.problemas = list(resultado.problemas)
    return resultado, lote


def _de_las_subidas(datos: dict) -> str:
    """Cuántas carpetas, y qué hay hoy en ellas. No dice que sea nuevo: eso lo sabe el analizador."""
    if not datos["cuantas_carpetas"]:
        return "no hay ninguna"
    cuantos, rutas = datos["cuantos"], [f["ruta"] for f in datos["ficheros"] if f["que"] != "enlace"][:3]
    if not cuantos:
        return f"{datos['cuantas_carpetas']}, sin ningún fichero que pueda ejecutar código"
    return (f"{datos['cuantas_carpetas']}, con {cuantos} "
            f"{'fichero que puede' if cuantos == 1 else 'ficheros que pueden'} ejecutar código: {', '.join(rutas)}"
            + (f" y {cuantos - len(rutas)} más" if cuantos > len(rutas) else ""))


# --- En el hijo, como atalaya ------------------------------------------------------------------------------------


def _mostrar(valor: object) -> str:
    if isinstance(valor, bool):
        return "sí" if valor else "no"
    if isinstance(valor, (tuple, list)):
        valor = ", ".join(str(v) for v in valor)
    return str(valor) or "(nada)"


def como_atalaya(carpeta: str, datos: str, lote, horas: int, ahora: datetime, dueno: int = 0,
                 hasta: str = "/") -> bytes:
    """Pasa el lote por las fuentes, las reglas y el freno, con una copia del estado que no se guarda. En JSON."""
    from .analizador import estado as estados
    from .analizador import pasada
    from .nucleo import config, esquema, modulos, paises

    respuesta: dict = {clave: [] for clave in ("config", "reglas", "avisos", "problemas")}
    respuesta.update({"estado": "ausente", "eventos": {}, "foto": "no", "frenados": 0, "al_parte": 0})
    externos = modulos.CARPETA_EXTERNOS if carpeta == CONFIG else os.path.join(carpeta, "modulos")
    try:
        capas = config.leer_capas(config.ficheros_de(carpeta), dueno, hasta)
        cfg = config.validar(capas, esquema.crear(externos, dueno, hasta))
        cargados = pasada._cargar(cfg, externos, dueno, hasta)
    except config.ErrorConfiguracion as error:
        respuesta["config"] = [limpiar(e, 300) for e in error.errores[:MAXIMO_TEXTOS]]
        return json.dumps(respuesta, ensure_ascii=True).encode("ascii")
    except Exception as error:  # noqa: BLE001 - un módulo que no carga también es un error de la configuración
        respuesta["config"] = [limpiar(f"{type(error).__name__}: {error}", 300)]
        return json.dumps(respuesta, ensure_ascii=True).encode("ascii")
    respuesta["reglas"] = [
        [modulo.nombre, {clave: limpiar(_mostrar(valor), 200) for clave, valor in sorted(opciones.items())}]
        for modulo, opciones in cargados.reglas
    ]
    estado = json.loads(json.dumps(estados.VACIO))
    try:
        fd = abrir_carpeta_sin_enlaces(os.path.join(datos, "analizador"))
    except (OSError, FicheroInseguro):
        respuesta["estado"] = "error"
    else:
        try:
            os.stat(estados.FICHERO, dir_fd=fd, follow_symlinks=False)
            estado, problemas = estados.leer(fd)
            respuesta["estado"] = "roto" if problemas else "bien"
        except FileNotFoundError:
            pass
        finally:
            os.close(fd)
    if lote.foto is not None:
        respuesta["foto"] = "comparada" if estado["foto"] is not None else "sin_anterior"
    hoy = estados.dia(estado, ahora.date().isoformat())
    eventos_antes = dict(hoy["entrada_eventos"])
    al_parte_antes = sum(hoy["en_parte"].values())
    indice = paises.leer(os.path.join(datos, "paises"))
    contexto = pasada.contexto_real(ahora, indice)
    resumen = pasada.Resumen()
    apuntados = []

    def apuntar(aviso: Aviso, clase: str, _servidor: str) -> bool:
        if len(apuntados) < MAXIMO_AVISOS:
            apuntados.append({"clase": clase, "tipo": aviso.tipo, "gravedad": aviso.gravedad.value,
                              "titulo": aviso.titulo, "cuerpo": aviso.cuerpo})
        return True

    desde = ahora - timedelta(hours=horas)
    pasada.decidir(cfg, cargados, contexto, ahora, estado, [lote], indice is not None, apuntar, resumen, desde)
    respuesta["eventos"] = {
        nombre: int(hoy["entrada_eventos"].get(nombre, 0)) - int(eventos_antes.get(nombre, 0))
        for nombre in lote.entradas
    }
    respuesta["avisos"] = apuntados
    respuesta["frenados"] = resumen.frenados
    respuesta["al_parte"] = sum(hoy["en_parte"].values()) - al_parte_antes
    respuesta["problemas"] = [limpiar(p, 300) for p in resumen.problemas[:MAXIMO_TEXTOS]]
    return json.dumps(respuesta, ensure_ascii=True).encode("ascii")


def leer_respuesta(datos: "bytes | None") -> "dict | None":
    """Valida entera la respuesta del hijo. Cada aviso vuelve a pasar por el contrato; si algo no cuadra, nada."""
    if datos is None:
        return None
    try:
        crudo = json.loads(datos)
        if not isinstance(crudo, dict) or set(crudo) != CLAVES:
            return None
        textos = lambda v: isinstance(v, list) and len(v) <= MAXIMO_TEXTOS and all(  # noqa: E731
            isinstance(t, str) for t in v)
        bien = (
            textos(crudo["config"]) and textos(crudo["problemas"])
            and isinstance(crudo["reglas"], list) and len(crudo["reglas"]) <= 100
            and all(
                isinstance(r, list) and len(r) == 2 and isinstance(r[0], str) and isinstance(r[1], dict)
                and len(r[1]) <= 50 and all(isinstance(k, str) and isinstance(v, str) for k, v in r[1].items())
                for r in crudo["reglas"]
            )
            and crudo["estado"] in ("ausente", "bien", "roto", "error")
            and crudo["foto"] in ("no", "comparada", "sin_anterior")
            and isinstance(crudo["eventos"], dict) and len(crudo["eventos"]) <= 100
            and all(isinstance(k, str) and type(v) is int and 0 <= v < 2**62 for k, v in crudo["eventos"].items())
            and all(type(crudo[c]) is int and 0 <= crudo[c] < 2**62 for c in ("frenados", "al_parte"))
            and isinstance(crudo["avisos"], list) and len(crudo["avisos"]) <= MAXIMO_AVISOS
        )
        if not bien:
            return None
        avisos = []
        for aviso in crudo["avisos"]:
            if not isinstance(aviso, dict) or set(aviso) != {"clase", "tipo", "gravedad", "titulo", "cuerpo"}:
                return None
            if aviso["clase"] not in CLASES:
                return None
            avisos.append((aviso["clase"], Aviso(aviso["tipo"], Gravedad(aviso["gravedad"]), aviso["titulo"],
                                                 aviso["cuerpo"], "simulacion")))
    except (ValueError, TypeError, RecursionError, ContratoRoto):
        return None
    crudo["avisos"] = avisos
    crudo["config"] = [limpiar(t, 300) for t in crudo["config"]]
    crudo["problemas"] = [limpiar(t, 300) for t in crudo["problemas"]]
    crudo["reglas"] = [(limpiar(n, 60), {limpiar(k, 60): limpiar(v, 200) for k, v in o.items()})
                       for n, o in crudo["reglas"]]
    return crudo


# --- Todo junto --------------------------------------------------------------------------------------------------


def _veces(n: int, palabra: str) -> str:
    return f"{n} {palabra}" if n == 1 else f"{n} {palabra}s"


def informe(leido: Leido, respuesta: "dict | None", horas: int, datos: str,
            para: "list[str] | None" = None) -> "tuple[list[str], int]":
    """Las líneas que se enseñan y el código de salida. «para»: a quién van los correos; None, si no salen. 0 bien, 1 con problemas, 2 si no se ha podido simular."""
    cuando = "la última hora" if horas == 1 else f"las últimas {horas} horas"
    lineas = [f"Qué haría Atalaya con lo de {cuando} (no cambia nada)."]
    if respuesta is None:
        return lineas + [f"No se ha podido simular como el usuario {USUARIO}: lanza atalaya comprobar."], 2
    if respuesta["config"]:
        lineas.append(f"La configuración tiene {len(respuesta['config'])} error(es):")
        return lineas + ["  - " + e for e in respuesta["config"]], 2
    lineas.append("")
    lineas.append("Lee:")
    for nombre, tipo, donde, fuente, bytes_ in leido.entradas:
        eventos = respuesta["eventos"].get(nombre, 0)
        lineas.append(f"  {nombre}: {tipo}, {limpiar(donde, 200)}, fuente {fuente}: "
                      f"{_veces(bytes_, 'byte')} y {_veces(eventos, 'evento')}.")
    if not leido.entradas:
        lineas.append("  ninguna entrada configurada.")
    foto = {"no": "no se hace", "comparada": "comparada con la última que vio el analizador",
            "sin_anterior": "sin una anterior con la que comparar (el analizador no ha visto ninguna)"}
    lineas.append(f"  foto del sistema: {foto[respuesta['foto']] if leido.foto else 'no se hace'}.")
    lineas.append(f"  carga y discos: {'sí' if leido.medidas else 'no'}.")
    lineas.append(f"  si el servidor está al día: {'sí' if leido.actualizaciones else 'no'}.")
    lineas.append(f"  servicios con librerías viejas: {'sí' if leido.servicios else 'no'}.")
    lineas.append(f"  software que apt no actualiza: {'sí' if leido.sin_vigilar else 'no'}.")
    lineas.append(f"  dentro de los servicios web: {limpiar(leido.web, 300)}.")
    lineas.append(f"  carpetas de subidas de la web: {limpiar(leido.subidas, 800)}.")
    lineas.append(f"  quién está conectado: {limpiar(leido.conectados, 100)}.")
    lineas.append("")
    lineas.append(f"Aplica {_veces(len(respuesta['reglas']), 'regla')}:")
    for nombre, opciones in respuesta["reglas"]:
        texto = ", ".join(f"{k} = {v}" for k, v in opciones.items())
        lineas.append(f"  {nombre}" + (f" ({texto})" if texto else ""))
    if respuesta["estado"] != "bien":
        estado = {"ausente": "el analizador no ha pasado todavía", "roto": "el estado del analizador está roto",
                  "error": "no se puede abrir la carpeta del analizador"}[respuesta["estado"]]
        lineas.append(f"(Sin estado del analizador: {estado}; se simula como si fuera la primera pasada.)")
    lineas.append("")
    avisos = respuesta["avisos"]
    lineas.append(f"Dejaría {_veces(len(avisos), 'mensaje')} para el envío:" if avisos
                  else "No dejaría ningún mensaje para el envío.")
    for clase, aviso in avisos:
        que = aviso.gravedad.value if clase == "aviso" else ("parte diario" if clase == "parte" else "informe semanal")
        lineas.append(f"  [{que}] {aviso.titulo}")
        lineas.extend("      " + linea for linea in aviso.cuerpo.splitlines())
    lineas.append(f"Frenados (repetidos o por encima del cupo): {respuesta['frenados']}. "
                  f"Solo para el parte diario: {respuesta['al_parte']}.")
    if para is None:
        lineas.append(f"No hay correo configurado: se quedarían en {os.path.join(datos, 'salida')}, sin salir del "
                      "servidor.")
    else:
        lineas.append("Irían por correo a " + ", ".join(para) + "." if para else "Irían por la salida configurada.")
    problemas = leido.problemas + respuesta["problemas"]
    if problemas:
        lineas.append("")
        lineas.append("Problemas:")
        lineas.extend("  - " + limpiar(p, 300) for p in dict.fromkeys(problemas))
    return lineas, 1 if problemas else 0


def simular(carpeta: str = CONFIG, datos: str = DATOS, horas: int = HORAS,
            ahora: "datetime | None" = None) -> "tuple[list[str], int]":
    from .envio import consulta
    from .nucleo.config import ErrorConfiguracion

    ahora = ahora or datetime.now(timezone.utc).astimezone()
    try:
        leido, lote = leer(carpeta, horas, ahora)
    except ErrorConfiguracion as error:
        return [f"La configuración de {carpeta} tiene {len(error.errores)} error(es):"] + [
            "  - " + limpiar(e, 400) for e in error.errores], 2
    except (OSError, FicheroInseguro) as error:
        return ["No se puede leer la configuración: " + limpiar(str(error), 400)], 2
    try:
        cuenta = pwd.getpwnam(USUARIO)
    except KeyError:
        return [f"No existe el usuario «{USUARIO}» (lo crea el paquete)."], 2
    respuesta = leer_respuesta(hijo.como(
        cuenta.pw_uid, cuenta.pw_gid, lambda: como_atalaya(carpeta, datos, lote, horas, ahora),
        TIEMPO_HIJO, MAXIMO_RESPUESTA, lectores(),
    ))
    envio = consulta.preguntar(carpeta, datos, lectores())
    return informe(leido, respuesta, horas, datos, envio.para if envio is not None and envio.salida else None)
