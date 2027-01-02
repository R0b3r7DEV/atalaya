"""`atalaya comprobar`: dice si Atalaya está bien instalada y si vigila de verdad (ADR 0013). No cambia nada.

Corre como root, porque tiene que ver lo mismo que el recolector, pero solo lee:

- Como root: el usuario y las carpetas, fs.protected_hardlinks y fs.protected_symlinks, cada entrada de la
  configuración (que el fichero se puede abrir como lo abre el recolector, o que journald tiene algo de la unidad),
  la regla de nftables de las entradas de nftables, las unidades de systemd y los lotes sin analizar.
- Como el usuario atalaya, en un proceso hijo (nucleo/hijo.py): la configuración entera, con los módulos, y lo que
  es del analizador (su estado y la base de países). Así root no carga ningún módulo (R19) ni abre por nombre nada
  de una carpeta en la que escribe otro usuario. Lo que contesta el hijo se valida entero.

Nada de lo que enseña sale de un registro: solo nombres de la configuración, números y estados.
"""

import fnmatch
import grp
import json
import os
import pwd
import re
import stat
import time
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from .nucleo import hijo
from .nucleo.config import ErrorConfiguracion
from .nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces, abrir_sin_enlaces
from .nucleo.systemd import SYSTEMCTL, propiedades
from .nucleo.systemd import ejecutar as _ejecutar
from .nucleo.texto import limpiar

BIEN, NOTA, AVISO, MAL = "bien", "nota", "aviso", "mal"
USUARIO = "atalaya"
ENVIO = "atalaya-envio"
LECTORES = "atalaya-conf"  # el grupo que lee la configuración
CONFIG = "/etc/atalaya"
DATOS = "/var/lib/atalaya"
SYSCTL = "/proc/sys/fs"
JOURNALCTL = "/usr/bin/journalctl"
NFT = "/usr/sbin/nft"
TIEMPO_HIJO = 120      # el hijo lee la base de países entera (unos segundos)
MAXIMO_RESPUESTA = 256 * 1024
DIAS = 7               # lo que mira del estado del analizador
LOTE_VIEJO = 15 * 60   # un lote sin analizar más viejo que esto: el analizador no pasa
PAISES_VIEJA = 62      # días: la base se baja cada mes
PARTE_VIEJO = 2        # días sin parte diario
LATIDO_VIEJO = 5 * 60  # segundos sin latir
DIAS_PARA_AVISAR = 2   # días con pasadas del analizador antes de avisar de una entrada sin datos o sin eventos
NOMBRE = re.compile(r"[a-z][a-z0-9_]{0,39}")
PREFIJO = re.compile(r"[A-Za-z0-9_.:-]{1,40}")
FECHA = re.compile(r"\d{4}-\d{2}-\d{2}")
VALOR_SYSTEMD = re.compile(r"[a-z-]{1,40}")
SUDO = "sudo"  # la «unidad» de lo que apuntan sudo y su (ADR 0023)
PARTES = ("recoger", "sistema", "procesos", "analizar", "paises")
# (carpeta, dueño, grupo, modo): lo que crea el paquete (ADR 0005, 0007, 0008, 0021).
CARPETAS = (
    ("", "root", "root", 0o711),
    ("recogida", "root", "root", 0o700),
    ("entrada", "root", USUARIO, 0o2770),
    ("analizador", USUARIO, USUARIO, 0o700),
    ("salida", USUARIO, ENVIO, 0o2770),
    ("envio", ENVIO, ENVIO, 0o700),
    ("paises", USUARIO, USUARIO, 0o755),
    # Con la ruta entera: os.path.join se queda con ella (ADR 0021).
    (CONFIG, "root", LECTORES, 0o750),
    (CONFIG + "/credenciales", "root", "root", 0o700),
)


@dataclass(frozen=True)
class Resultado:
    nivel: str
    texto: str


# --- Como root ---------------------------------------------------------------------------------------------------


def usuario() -> "list[Resultado]":
    try:
        cuenta = pwd.getpwnam(USUARIO)
        grp.getgrnam(USUARIO)
    except KeyError:
        return [Resultado(MAL, f"No existe el usuario o el grupo «{USUARIO}» (los crea el paquete).")]
    if cuenta.pw_uid == 0 or cuenta.pw_gid == 0:
        return [Resultado(MAL, f"El usuario «{USUARIO}» no puede ser root ni del grupo root.")]
    if os.path.basename(cuenta.pw_shell) not in ("nologin", "false"):
        return [Resultado(AVISO, f"El usuario «{USUARIO}» tiene un shell ({limpiar(cuenta.pw_shell, 100)}); no lo "
                                 f"necesita: usermod -s /usr/sbin/nologin {USUARIO}")]
    return [Resultado(BIEN, f"Usuario y grupo «{USUARIO}», sin shell.")]


def _id(nombre: str, de_grupo: bool) -> "int | None":
    try:
        return grp.getgrnam(nombre).gr_gid if de_grupo else pwd.getpwnam(nombre).pw_uid
    except KeyError:
        return None


def lectores() -> "tuple[int, ...]":
    """El grupo con el que un hijo sin privilegios lee la configuración (ADR 0021), si existe."""
    gid = _id(LECTORES, True)
    return () if gid is None else (gid,)


def pueden_leer() -> "list[Resultado]":
    """Que los dos usuarios estén de verdad en el grupo que lee la configuración: a los hijos de comprobar se les da a
    mano, así que ellos no lo notarían."""
    gid, resultados = _id(LECTORES, True), []
    for nombre in dict.fromkeys((USUARIO, ENVIO)):
        try:
            bien = gid is not None and gid in os.getgrouplist(nombre, pwd.getpwnam(nombre).pw_gid)
        except KeyError:
            resultados.append(Resultado(MAL, f"No existe el usuario «{nombre}» (lo crea el paquete)."))
            continue
        if not bien:
            resultados.append(Resultado(MAL, f"«{nombre}» no puede leer la configuración: usermod -aG {LECTORES} "
                                             f"{nombre}"))
    return resultados or [Resultado(BIEN, f"Los usuarios de Atalaya leen la configuración (grupo {LECTORES}).")]


def carpetas(datos: str = DATOS, esperadas=CARPETAS) -> "list[Resultado]":
    """Cada carpeta, con su dueño, su grupo y sus permisos. Más permisos de la cuenta, o otro dueño, es «mal»."""
    resultados = []
    for nombre, dueno, grupo, modo in esperadas:
        ruta = os.path.join(datos, nombre) if nombre else datos
        try:
            info = os.lstat(ruta)
        except FileNotFoundError:
            nivel = AVISO if nombre == "paises" else MAL
            resultados.append(Resultado(nivel, f"Falta la carpeta {ruta} (la crea el paquete)."))
            continue
        except OSError as error:
            resultados.append(Resultado(MAL, f"No se puede ver {ruta}: {limpiar(error.strerror or '', 100)}."))
            continue
        tiene = stat.S_IMODE(info.st_mode)
        if not stat.S_ISDIR(info.st_mode):
            resultados.append(Resultado(MAL, f"{ruta} no es una carpeta (o es un enlace)."))
        elif info.st_uid != _id(dueno, False) or info.st_gid != _id(grupo, True):
            resultados.append(Resultado(MAL, f"{ruta} tiene que ser de {dueno}:{grupo}: chown {dueno}:{grupo} {ruta}"))
        elif tiene & ~modo:
            resultados.append(Resultado(MAL, f"{ruta} tiene más permisos de la cuenta ({tiene:04o}; debe ser "
                                             f"{modo:04o}): chmod {modo:04o} {ruta}"))
        elif tiene != modo:
            texto = f"{ruta} tiene {tiene:04o} y debe ser {modo:04o}: chmod {modo:04o} {ruta}"
            resultados.append(Resultado(AVISO, texto))
        else:
            resultados.append(Resultado(BIEN, f"{ruta}: {dueno}:{grupo} {modo:04o}."))
    return resultados


def protecciones(carpeta: str = SYSCTL) -> "list[Resultado]":
    """fs.protected_hardlinks y fs.protected_symlinks: que un usuario no pueda crear enlaces a ficheros ajenos en
    carpetas compartidas (capa 4 de R12, ADR 0005). El recolector ya rechaza los enlaces, pero es otra capa."""
    resultados = []
    for nombre in ("protected_hardlinks", "protected_symlinks"):
        try:
            with open(os.path.join(carpeta, nombre), encoding="ascii") as fichero:
                valor = fichero.read(16).strip()
        except (OSError, UnicodeDecodeError):
            valor = "?"
        if valor == "1":
            resultados.append(Resultado(BIEN, f"fs.{nombre} = 1."))
        else:
            resultados.append(Resultado(AVISO, (
                f"fs.{nombre} = {limpiar(valor, 10)}: un usuario puede crear enlaces a ficheros que no son suyos. "
                f"Actívalo: sysctl -w fs.{nombre}=1, y en /etc/sysctl.d para que dure."
            )))
    return resultados


def entradas(lista, ejecutar=_ejecutar) -> "list[Resultado]":
    """Que cada entrada se pueda leer como la lee el recolector. Nunca enseña lo que tiene dentro."""
    from .recolector.journald import FILTROS

    resultados = []
    for entrada in lista:
        if entrada.tipo == "fichero":
            resultados.append(_fichero(entrada.nombre, entrada.ruta))
            continue
        filtro = FILTROS.get(entrada.unidad, (f"--unit={entrada.unidad}",))
        salida = ejecutar([JOURNALCTL, "--no-pager", "--quiet", "--lines=1", "--output=json",
                           "--output-fields=_TRANSPORT", *filtro])
        if salida is None:
            resultados.append(Resultado(MAL, f"Entrada {entrada.nombre}: no se puede leer journald."))
        elif not salida.strip() and entrada.unidad == SUDO:
            resultados.append(Resultado(BIEN, f"Entrada {entrada.nombre}: nadie ha usado sudo ni su todavía."))
        elif not salida.strip():
            resultados.append(Resultado(AVISO, (
                f"Entrada {entrada.nombre}: journald no tiene nada de {entrada.unidad}. ¿Es ese el nombre de la "
                "unidad? (systemctl list-units)"
            )))
        else:
            texto = f"Entrada {entrada.nombre}: journald tiene registros de {entrada.unidad}."
            resultados.append(Resultado(BIEN, texto))
    return resultados


def sin_sudo(lista, ajustes_web) -> "list[Resultado]":
    """Si se vigila la web, que alguna entrada lea lo de sudo y su: un atalaya.conf de antes no la trae (ADR 0023)."""
    if not ajustes_web.activa or any(entrada.unidad == SUDO for entrada in lista):
        return []
    return [Resultado(AVISO, (
        "Ninguna entrada lee los intentos de sudo y su: si los hace el usuario de la web, no saldrá ningún aviso. "
        "Añade en un fichero de /etc/atalaya/conf.d/ la sección [entrada.sudo], con tipo = journald, "
        "fuente = sudo_journald y unidad = sudo, cada cosa en su línea (docs/web.md)."
    ))]


def webs(ajustes_web, mirar=None, contenedores=None) -> "list[Resultado]":
    """Qué servicios web se vigilan por dentro y qué se queda fuera (ADR 0023). No dice si hay algo raro: eso avisa."""
    from .recolector import web
    from .recolector.procesos import sin_ip

    if not ajustes_web.activa:
        return [Resultado(NOTA, "No se mira qué corre dentro del servicio web (activa = no, en la sección [web]).")]
    try:
        # Sin esperar entre las dos miradas: aquí solo importa qué servicios hay.
        vistas = (mirar or (lambda a: web.mirar(a, esperar=lambda segundos: None)))(ajustes_web)["servicios"]
        en_docker, de_otra_clase = (contenedores or web.contenedores_en_marcha)()
    except OSError as error:
        return [Resultado(MAL, limpiar(f"No se puede mirar qué corre dentro del servicio web: {error}", 300))]
    if vistas:
        resultados = [Resultado(BIEN, f"Webs vigiladas: {web.decir(vistas)}.")]
    else:
        resultados = [Resultado(NOTA, (
            "No se ve ningún servidor web en marcha. Si tienes una aplicación propia (Node, Python…), ponla en "
            "servicios, en la sección [web]; si está en Docker, en contenedores."
        ))]
    for servicio in ajustes_web.servicios:
        if sin_ip(servicio) is not None and sin_ip(servicio) not in vistas:
            resultados.append(Resultado(AVISO, (
                f"{servicio}, de la sección [web], no está en marcha o no se llama así (systemctl list-units)."
            )))
    sin_nombre = any(re.fullmatch(r"[0-9a-f]{12}", nombre) for nombre in en_docker)
    for patron in ajustes_web.contenedores:
        if not any(fnmatch.fnmatchcase(nombre, patron) for nombre in en_docker):
            resultados.append(Resultado(AVISO, (
                f"Ningún contenedor de Docker en marcha se llama {patron}, de la sección [web] (sudo docker ps)."
                + (" De alguno no se ha podido leer el nombre: a ese ponlo por su identificador (CONTAINER ID)."
                   if sin_nombre else "")
            )))
    fuera = [nombre for nombre in en_docker if web.DE_DOCKER + nombre not in vistas]
    if sum(s.startswith(web.DE_DOCKER) for s in vistas) >= web.MAXIMO:
        resultados.append(Resultado(NOTA, (
            f"Aquí solo salen {web.MAXIMO} contenedores con una web. Si hay más, también se vigilan."
        )))
    elif fuera:
        mas = f" y {len(fuera) - web.MAXIMO} más" if len(fuera) > web.MAXIMO else ""
        resultados.append(Resultado(NOTA, (
            f"Contenedores que no se vigilan: {', '.join(fuera[:web.MAXIMO])}{mas}. Si alguno es una web, ponlo en "
            "contenedores, en la sección [web]."
        )))
    if de_otra_clase:
        resultados.append(Resultado(NOTA, (
            "Hay contenedores de Podman, de Kubernetes, de containerd o de un Docker sin root: lo que corre dentro no se "
            "vigila."
        )))
    return resultados


def _webs_en_docker(ajustes_web) -> "list[str]":
    from .recolector import web

    return web.mirar(ajustes_web, esperar=lambda segundos: None)["servicios"]


def _con_subidas(datos: dict) -> "list[dict]":
    return [volumen for volumen in datos.get("volumenes", ())
            if any((carpeta + "/").startswith(volumen["ruta"] + "/") for carpeta in datos["carpetas"])]


def _subidas_en_docker(datos: dict) -> "list[Resultado]":
    """Los volúmenes en los que se ha encontrado alguna carpeta de subidas (ADR 0024)."""
    from .nucleo.subidas import volumen_corto

    vigilados = []
    for volumen in _con_subidas(datos):
        usan = volumen["contenedores"][:3]
        vigilados.append(f"{' y '.join(filter(None, (', '.join(usan[:-1]), usan[-1])))} "
                         f"(volumen {volumen_corto(volumen['ruta'].split('/')[-2])})")
    if not vigilados:
        return []
    mas = f" y {len(vigilados) - 5} más" if len(vigilados) > 5 else ""
    return [Resultado(BIEN, f"Subidas vigiladas en Docker: {', '.join(vigilados[:5])}{mas}.")]


def _fuera_de_docker(ajustes_web, datos: dict, webs_: "list[str]", raiz: str) -> "list[Resultado]":
    """Las subidas de los contenedores que no se miran, y por qué (ADR 0024)."""
    from .nucleo.subidas import se_puede_decir, volumen_corto
    from .recolector import volumenes
    from .recolector.subidas import DE_UNA_WEB, RAICES, es_de_subidas

    def bajo(ruta: str, otra: str) -> bool:
        return ruta == otra or ruta.startswith(otra.rstrip("/") + "/")

    montajes = volumenes.montajes(raiz)
    de_webs = {s.removeprefix("docker:") for s in webs_ if s.startswith("docker:")}
    con_algo, resultados, dichos = {c for v in _con_subidas(datos) for c in v["contenedores"]}, [], set()
    for m in montajes:
        de_la_web = es_de_subidas(m.destino) or DE_UNA_WEB.fullmatch(m.destino) is not None
        if m.tipo == "volume":
            if de_la_web:
                con_algo.add(m.contenedor)
            volumen = volumenes.Volumen(m.nombre, (m.destino,), (m.contenedor,))
            if not de_la_web or m.nombre in dichos:
                continue
            if not volumenes.nombre_valido(m.nombre):
                por_que = (f"Un volumen del contenedor {m.contenedor} lleva una IP en el nombre y no se mira: no se podría "
                           "decir cuál es.")
            elif m.driver != "local":
                cual = (f"usa el controlador {m.driver}, no el de Docker," if re.fullmatch(r"[A-Za-z0-9_/-]{1,60}", m.driver)
                        else "no usa el controlador de Docker")
                por_que = f"El volumen {volumen_corto(m.nombre)} (contenedor {m.contenedor}) {cual} y no se mira."
            elif volumenes.en_red(volumen, raiz):
                por_que = (f"El volumen {volumen_corto(m.nombre)} (contenedor {m.contenedor}) está en un disco de red y no "
                           "se mira.")
            else:
                continue
            dichos.add(m.nombre)
            resultados.append(Resultado(AVISO, por_que))
        elif m.tipo == "bind" and de_la_web and m.contenedor in de_webs:
            vigiladas = (*RAICES, *ajustes_web.carpetas_subidas)
            if any(bajo(m.origen, v) for v in vigiladas) or any(bajo(v, m.origen) for v in vigiladas):
                con_algo.add(m.contenedor)
            elif os.path.isdir(m.origen):
                con_algo.add(m.contenedor)
                carpeta = m.origen if se_puede_decir(m.origen) else "Una carpeta del servidor"
                if es_de_subidas(m.destino):
                    resultados.append(Resultado(AVISO, (
                        f"{carpeta} son las subidas del contenedor {m.contenedor} y no se miran. En la sección [web]: "
                        f"carpetas_subidas = {carpeta if carpeta == m.origen else '(su ruta)'}"
                    )))
                else:
                    resultados.append(Resultado(AVISO, (
                        f"{carpeta} es la web del contenedor {m.contenedor} y no se mira. Pon su carpeta de subidas en "
                        "carpetas_subidas, en la sección [web]."
                    )))
    sin_nada = sorted(de_webs - con_algo)
    if sin_nada:
        mas = f" y {len(sin_nada) - 5} más" if len(sin_nada) > 5 else ""
        resultados.append(Resultado(NOTA, (
            f"No se ven las subidas de estos contenedores, y no se miran: {', '.join(sin_nada[:5])}{mas}. Si están en un "
            "volumen, pon su carpeta en carpetas_subidas, en la sección [web]."
        )))
    cuantos = len({m.nombre for m in montajes if m.tipo == "volume"})
    if cuantos > volumenes.MAXIMO:
        resultados.append(Resultado(AVISO, f"Hay {cuantos} volúmenes de Docker y solo se miran {volumenes.MAXIMO}."))
    return resultados


def subidas(ajustes_web, hacer=None, raiz: str = "/", webs_en_docker=_webs_en_docker) -> "list[Resultado]":
    """Qué carpetas de subidas se vigilan y qué no se puede ver (ADR 0023)."""
    from .recolector import subidas as busqueda
    from .reglas.acceso_web import twig

    if not ajustes_web.activa:
        return []
    if not ajustes_web.subidas:
        return [Resultado(NOTA, "No se miran las carpetas de subidas de la web (subidas = no, en la sección [web]).")]
    datos, problemas = (hacer or busqueda.hacer)(ajustes_web.carpetas_subidas, ajustes_web.subidas_ignorar)
    if datos is None:
        return [Resultado(MAL, limpiar(p, 300)) for p in problemas]
    en_docker = tuple(v["ruta"] + "/" for v in datos.get("volumenes", ()))
    suyas = [ruta for ruta in datos["carpetas"] if (ruta + "/").startswith(en_docker)] if en_docker else []
    del_servidor = [ruta for ruta in datos["carpetas"] if ruta not in suyas]
    # Con volúmenes, las que no caben en la lista no se sabe de quién son: no se cuentan.
    carpetas, cuantas = del_servidor[:5], len(del_servidor) if en_docker else datos["cuantas_carpetas"]
    resultados = []
    if cuantas:
        mas = f" y {cuantas - len(carpetas)} más" if cuantas > len(carpetas) else ""
        resultados = [Resultado(BIEN, f"Carpetas de subidas vigiladas: {', '.join(carpetas)}{mas}.")]
    elif not suyas:
        donde = "en /var/www, en /srv ni en los volúmenes de Docker" if en_docker else "en /var/www ni en /srv"
        resultados = [Resultado(NOTA, (
            f"No se ve ninguna carpeta de subidas {donde}. Si tu web las guarda en otro sitio, ponla en "
            "carpetas_subidas, en la sección [web]."
        ))]
    resultados += _subidas_en_docker(datos)
    try:
        resultados += _fuera_de_docker(ajustes_web, datos, webs_en_docker(ajustes_web), raiz)
    except OSError as error:
        resultados.append(Resultado(MAL, limpiar(f"No se puede mirar qué volúmenes usa Docker: {error}", 300)))
    if datos["parcial"]:
        resultados.append(Resultado(AVISO, "Hay demasiadas carpetas de subidas y no se ha llegado a mirar todo."))
    por_que = {
        "permiso": "no se puede mirar: la cuenta «nobody» no tiene permiso. Un fichero PHP ahí dentro no se vería.",
        "enlace": "es un enlace y no se sigue: pon la carpeta de verdad en carpetas_subidas, en la sección [web].",
        "tope": "tiene demasiadas carpetas y no se han mirado todas.",
        "codigo": "no se mira: parece el código de una aplicación conocida (Moodle o phpBB), no de subidas.",
        "no-existe": "no existe (carpetas_subidas, en la sección [web]).",
    }
    resultados += [Resultado(NOTA if n["motivo"] == "codigo" else AVISO, f"{n['ruta']} {por_que[n['motivo']]}")
                   for n in datos["sin_ver"] if n["motivo"] in por_que]
    enlaces = [f["ruta"] for f in datos["ficheros"] if f["que"] == "enlace"]
    if enlaces:
        mas = f" y {datos['cuantos_enlaces'] - 3} más" if datos["cuantos_enlaces"] > 3 else ""
        resultados.append(Resultado(AVISO, (
            f"Hay enlaces a otros sitios dentro de las subidas, y no se siguen: {', '.join(enlaces[:3])}{mas}. Si son "
            "tuyos, pon las carpetas de verdad en carpetas_subidas, en la sección [web]."
        )))
    for cache in dict.fromkeys(filter(None, (twig(f["ruta"]) for f in datos["ficheros"]))):
        resultados.append(Resultado(AVISO, (
            "Si esa web usa Drupal, guarda ahí PHP de su caché y avisará cada vez que cambie. En la sección [web]: "
            f"subidas_ignorar = {cache}"
        )))
    return resultados


def _fichero(nombre: str, ruta: str) -> Resultado:
    try:
        fd = abrir_sin_enlaces(ruta)  # como el recolector: capas 2 y 3 de R12
    except FileNotFoundError:
        return Resultado(AVISO, f"Entrada {nombre}: {ruta} no existe (¿el programa escribe en otro sitio?).")
    except FicheroInseguro as error:
        return Resultado(MAL, f"Entrada {nombre}: el recolector no la leerá: {limpiar(str(error), 200)}")
    except OSError as error:
        return Resultado(MAL, f"Entrada {nombre}: no se puede abrir {ruta}: {limpiar(error.strerror or '', 100)}.")
    try:
        tamano = os.fstat(fd).st_size
    finally:
        os.close(fd)
    return Resultado(BIEN, f"Entrada {nombre}: {ruta} se puede leer ({tamano} bytes).")


def nftables(prefijos: "dict[str, str]", ejecutar=_ejecutar) -> "list[Resultado]":
    """Que haya una regla con el «log prefix» de cada entrada de nftables; sin ella, no da nada (ADR 0010)."""
    if not prefijos:
        return []
    salida = ejecutar([NFT, "-s", "list", "ruleset"])
    if salida is None:
        return [Resultado(MAL, "No se pueden leer las reglas de nftables (nft list ruleset).")]
    reglas = salida.decode("utf-8", "replace")
    resultados = []
    for nombre, prefijo in sorted(prefijos.items()):
        if f'log prefix "{prefijo}' in reglas:
            texto = f"Entrada {nombre}: hay una regla de nftables con log prefix «{prefijo}»."
            resultados.append(Resultado(BIEN, texto))
        else:
            resultados.append(Resultado(AVISO, (
                f"Entrada {nombre}: ninguna regla de nftables tiene log prefix «{prefijo}», así que no dará nada. "
                "Hay un ejemplo en el ADR 0010."
            )))
    return resultados


def unidades(ejecutar=_ejecutar) -> "list[Resultado]":
    """Que los temporizadores estén activos y que la última pasada de cada servicio fuera bien."""
    if ejecutar is _ejecutar and not os.path.isfile(SYSTEMCTL):
        return [Resultado(NOTA, "No hay systemd: Atalaya se lanza a mano.")]
    resultados = []
    for parte in PARTES:
        temporizador = _propiedades(ejecutar, f"atalaya-{parte}.timer")
        servicio = _propiedades(ejecutar, f"atalaya-{parte}.service")
        nivel_fallo = AVISO if parte == "paises" else MAL  # sin la base de países se sigue vigilando
        if temporizador is None or servicio is None:
            resultados.append(Resultado(MAL, f"No se puede preguntar a systemd por atalaya-{parte}."))
        elif temporizador.get("LoadState") != "loaded":
            resultados.append(Resultado(AVISO, f"atalaya-{parte}.timer no está instalado (lo pone el paquete)."))
        elif temporizador.get("UnitFileState") != "enabled" or temporizador.get("ActiveState") != "active":
            resultados.append(Resultado(nivel_fallo, (
                f"atalaya-{parte}.timer no está activo: systemctl enable --now atalaya-{parte}.timer"
            )))
        elif servicio.get("ActiveState") == "failed" or servicio.get("Result") not in ("success", None):
            resultados.append(Resultado(nivel_fallo, (
                f"La última pasada de atalaya-{parte} falló ({servicio.get('Result')}): "
                f"journalctl -u atalaya-{parte}.service"
            )))
        else:
            resultados.append(Resultado(BIEN, f"atalaya-{parte}: temporizador activo y la última pasada, bien."))
    return resultados


def _propiedades(ejecutar, unidad: str) -> "dict[str, str] | None":
    salida = ejecutar([SYSTEMCTL, "show", "--property=LoadState,UnitFileState,ActiveState,Result", "--", unidad])
    if salida is None:
        return None
    valores = {}
    for linea in salida.decode("ascii", "replace").splitlines():
        clave, _, valor = linea.partition("=")
        if clave in ("LoadState", "UnitFileState", "ActiveState", "Result") and VALOR_SYSTEMD.fullmatch(valor):
            valores[clave] = valor
    return valores


def correo(respuesta, problema_clave: str, ejecutar=_ejecutar) -> "list[Resultado]":
    """Si los avisos salen del servidor (ADR 0021). «respuesta» es la de envio.consulta, ya validada."""
    if respuesta is None:
        return [Resultado(MAL, f"No se ha podido comprobar lo del usuario {ENVIO} (el correo).")]
    if respuesta.errores:
        return [Resultado(MAL, "Con estos errores en la configuración, los avisos no salen del servidor: "
                               + respuesta.errores[0])]
    if not respuesta.salida:
        return [Resultado(AVISO, "Sin [salida.correo] en la configuración, los avisos no salen del servidor.")]
    if problema_clave:
        return [Resultado(MAL, problema_clave)]
    a_quien = f" a {', '.join(respuesta.para)}" if respuesta.para else ""
    resultados = [Resultado(BIEN, f"Los avisos salen por {respuesta.salida}{a_quien}; la clave solo la lee root.")]
    estado = respuesta.estado
    if estado["ultimo"]:
        cuando = datetime.fromtimestamp(estado["ultimo"]).strftime("%Y-%m-%d %H:%M")
        resultados.append(Resultado(BIEN, f"El último correo salió el {cuando}."))
    else:
        resultados.append(Resultado(NOTA, "Todavía no ha salido ningún correo: pruébalo con sudo atalaya "
                                          "probar-correo"))
    if estado["error"]:
        seguidos = f" ({_veces(estado['fallos'], 'fallo')} seguidos)" if estado["fallos"] > 1 else ""
        resultados.append(Resultado(MAL, f"El último intento ha tenido un problema{seguidos}: {estado['error']}"))
    else:
        servicio = _propiedades(ejecutar, f"{ENVIO}.service")
        if servicio is not None and servicio.get("Result") not in ("success", None):
            resultados.append(Resultado(MAL, f"La última pasada del envío falló ({servicio['Result']}): "
                                             f"journalctl -u {ENVIO}.service"))
    return resultados


def latido(respuesta, existe: bool, problema: str, ahora: "float | None" = None) -> "list[Resultado]":
    """Si alguien de fuera se enteraría de que Atalaya se ha parado (ADR 0022)."""
    if not existe:
        return [Resultado(AVISO, "Nadie de fuera se entera si Atalaya se para: ponle un latido (docs/latido.md).")]
    if problema:
        return [Resultado(MAL, problema)]
    if respuesta is None:
        return []  # ya lo dice lo del correo
    ahora = time.time() if ahora is None else ahora
    estado = respuesta.latido
    cuando = datetime.fromtimestamp(estado["ultimo"]).strftime("%Y-%m-%d %H:%M")
    if abs(ahora - estado["ultimo"]) < LATIDO_VIEJO:
        return [Resultado(BIEN, f"El latido llega al servicio de fuera: el último, el {cuando}.")]
    desde = f"no late desde el {cuando}" if estado["ultimo"] else "todavía no ha latido"
    return [Resultado(MAL, f"Atalaya {desde}: {estado['motivo'] or 'no se sabe por qué'}. Pruébalo con: "
                           "sudo atalaya probar-latido")]


def guardia(respuesta, clave_de: float, ahora: "float | None" = None, reloj: "int | None" = None,
            ejecutar=_ejecutar) -> "list[Resultado]":
    """Si saldría un correo al parar Atalaya (ADR 0022). «clave_de»: cuándo se cambió la clave; 0, si no hay."""
    from .envio.guardia import UNIDAD

    if respuesta is None or respuesta.errores or not respuesta.salida or not clave_de:
        return []  # sin correo no hay guardia, y eso ya se ha dicho
    todas = propiedades([UNIDAD], ["ActiveState", "ActiveEnterTimestampMonotonic"], ejecutar)
    if todas is None:
        return []  # sin systemd: ya lo dice lo de las unidades
    estado = todas.get(UNIDAD, {})
    if estado.get("ActiveState") != "active":
        return [Resultado(MAL, "Si alguien para Atalaya no saldrá ningún correo: la guardia está parada. "
                               "Arráncala con: sudo systemctl start atalaya-guardia")]
    ahora = time.time() if ahora is None else ahora
    reloj = time.clock_gettime_ns(time.CLOCK_MONOTONIC) // 1000 if reloj is None else reloj
    desde = estado.get("ActiveEnterTimestampMonotonic", "0")
    if clave_de > ahora - (reloj - int(desde if desde.isdecimal() else 0)) / 1_000_000:
        return [Resultado(AVISO, "La clave del correo ha cambiado y la guardia tiene la de antes. Para que coja la "
                                 "nueva: sudo atalaya probar-correo")]
    return [Resultado(BIEN, "Si alguien para Atalaya o se apaga el servidor, sale un correo.")]


def _cuando_cambio(ruta: str) -> float:
    try:
        return os.lstat(ruta).st_mtime
    except OSError:
        return 0


def lotes(datos: str = DATOS, ahora: "float | None" = None) -> "list[Resultado]":
    """Cuántos lotes esperan al analizador y desde cuándo. Solo mira nombres y fechas: no abre ninguno."""
    from .recolector.lote import MAXIMO_PENDIENTES

    ahora = time.time() if ahora is None else ahora
    try:
        fd = abrir_carpeta_sin_enlaces(os.path.join(datos, "entrada"))
    except (OSError, FicheroInseguro):
        return []  # ya lo dice la comprobación de carpetas
    try:
        nombres = [n for n in os.listdir(fd) if n.startswith("lote-")]
        viejo = 0.0
        for nombre in nombres:
            try:
                viejo = max(viejo, ahora - os.stat(nombre, dir_fd=fd, follow_symlinks=False).st_mtime)
            except OSError:
                continue
    finally:
        os.close(fd)
    if len(nombres) >= MAXIMO_PENDIENTES:
        return [Resultado(MAL, f"Hay {len(nombres)} lotes sin analizar: el recolector ha parado hasta que bajen.")]
    if viejo > LOTE_VIEJO:
        return [Resultado(MAL, (
            f"Hay lotes sin analizar desde hace {int(viejo // 60)} minutos: ¿pasa el analizador? "
            "(journalctl -u atalaya-analizar.service)"
        ))]
    return [Resultado(BIEN, f"Lotes sin analizar: {len(nombres)}.")]


# --- Como el usuario atalaya -------------------------------------------------------------------------------------


def de_atalaya(carpeta: str, datos: str, hoy: date, dueno: int = 0, hasta: str = "/") -> bytes:
    """En el hijo, ya como atalaya: la configuración entera y lo del analizador, en JSON.

    dueno y hasta: de quién tienen que ser la configuración y sus carpetas (R11); otros valores, solo en las pruebas.
    """
    from .analizador import estado as estados
    from .analizador import pasada
    from .nucleo import config, esquema, modulos, paises

    respuesta: dict = {"config": [], "prefijos": {}, "estado": "ausente", "entradas": {}, "activos": 0,
                       "parte": "", "paises": None}
    externos = modulos.CARPETA_EXTERNOS if carpeta == CONFIG else os.path.join(carpeta, "modulos")
    try:
        capas = config.leer_capas(config.ficheros_de(carpeta), dueno, hasta)
        cfg = config.validar(capas, esquema.crear(externos, dueno, hasta))
        pasada._cargar(cfg, externos, dueno, hasta)
        configuradas = cfg.con_prefijo("entrada")
        respuesta["prefijos"] = {
            nombre: str(valores.get("prefijo", "atalaya:"))
            for nombre, valores in configuradas.items() if valores["fuente"] == "nftables"
        }
    except ErrorConfiguracion as error:
        respuesta["config"] = [limpiar(e, 300) for e in error.errores[:20]]
        configuradas = {}
    except Exception as error:  # noqa: BLE001 - un módulo que no carga también es un error de la configuración
        respuesta["config"] = [limpiar(f"{type(error).__name__}: {error}", 300)]
        configuradas = {}
    try:
        fd = abrir_carpeta_sin_enlaces(os.path.join(datos, "analizador"))
    except (OSError, FicheroInseguro):
        respuesta["estado"] = "error"
    else:
        try:
            os.stat(estados.FICHERO, dir_fd=fd, follow_symlinks=False)
            estado, problemas = estados.leer(fd)
            respuesta["estado"] = "roto" if problemas else "bien"
            desde = (hoy - timedelta(days=DIAS - 1)).isoformat()
            dias = [d for fecha, d in estado["dias"].items() if fecha >= desde]
            # El recolector no mete en el lote una entrada sin nada nuevo: que no aparezca un día en que el
            # analizador sí pasó es que no dio nada.
            respuesta["activos"] = sum(1 for d in dias if int(d["pasadas"]) > 0)
            for nombre in configuradas:
                cuentas = [sum(int(d[c].get(nombre, 0)) for d in dias)
                           for c in ("entrada_lotes", "entrada_bytes", "entrada_eventos")]
                con_lotes = sum(1 for d in dias if d["entrada_lotes"].get(nombre))
                respuesta["entradas"][nombre] = [con_lotes, *cuentas]
            respuesta["parte"] = estado["parte"] if FECHA.fullmatch(str(estado["parte"])) else ""
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, AttributeError):
            respuesta["estado"] = "roto"
        finally:
            os.close(fd)
    indice = os.path.join(datos, "paises", paises.FICHERO)
    try:
        edad = time.time() - os.stat(indice, follow_symlinks=False).st_mtime
        respuesta["paises"] = -1 if paises.leer(os.path.dirname(indice)) is None else max(0, int(edad // 86400))
    except OSError:
        pass
    return json.dumps(respuesta, ensure_ascii=True).encode("ascii")


def leer_respuesta(datos: "bytes | None") -> "dict | None":
    """Valida entera la respuesta del hijo; si algo no cuadra, no se cree nada."""
    if datos is None:
        return None
    try:
        crudo = json.loads(datos)
        if not isinstance(crudo, dict) or set(crudo) != {"config", "prefijos", "estado", "entradas", "activos",
                                                          "parte", "paises"}:
            return None
        errores, prefijos, entradas_ = crudo["config"], crudo["prefijos"], crudo["entradas"]
        bien = (
            isinstance(errores, list) and len(errores) <= 20 and all(isinstance(e, str) for e in errores)
            and isinstance(prefijos, dict) and len(prefijos) <= 100
            and all(NOMBRE.fullmatch(str(k)) and isinstance(v, str) and PREFIJO.fullmatch(v)
                    for k, v in prefijos.items())
            and crudo["estado"] in ("ausente", "bien", "roto", "error")
            and isinstance(entradas_, dict) and len(entradas_) <= 100
            and all(
                NOMBRE.fullmatch(str(k)) and isinstance(v, list) and len(v) == 4
                and all(type(n) is int and 0 <= n < 2**62 for n in v)
                for k, v in entradas_.items()
            )
            and type(crudo["activos"]) is int and 0 <= crudo["activos"] <= DIAS
            and isinstance(crudo["parte"], str) and (crudo["parte"] == "" or FECHA.fullmatch(crudo["parte"]))
            and (crudo["paises"] is None or (type(crudo["paises"]) is int and -1 <= crudo["paises"] < 100_000))
        )
    except (ValueError, TypeError, RecursionError):
        return None
    if not bien:
        return None
    crudo["config"] = [limpiar(e, 300) for e in errores]
    return crudo


def _veces(n: int, palabra: str) -> str:
    return f"{n} {palabra}" if n == 1 else f"{n} {palabra}s"


def lo_del_analizador(respuesta: "dict | None", hoy: date, sin_eventos: "set[str]" = frozenset()) -> "list[Resultado]":
    """«sin_eventos»: las entradas en las que no tener ningún evento es lo normal (los intentos fallidos de sudo)."""
    if respuesta is None:
        return [Resultado(MAL, f"No se ha podido comprobar lo del usuario {USUARIO} (configuración y analizador).")]
    resultados = []
    if respuesta["config"]:
        resultados.append(Resultado(MAL, f"La configuración tiene {len(respuesta['config'])} error(es):"))
        resultados.extend(Resultado(MAL, "  " + e) for e in respuesta["config"])
    else:
        resultados.append(Resultado(BIEN, "La configuración vale, con sus módulos (atalaya config la enseña)."))
    estado = respuesta["estado"]
    if estado == "error":
        resultados.append(Resultado(MAL, "No se puede abrir la carpeta del analizador."))
    elif estado == "roto":
        resultados.append(Resultado(AVISO, "El estado del analizador está roto: la siguiente pasada empieza de cero."))
    elif estado == "ausente":
        resultados.append(Resultado(NOTA, "El analizador no ha pasado todavía: no se sabe qué da cada entrada."))
    activos = respuesta["activos"]
    for nombre, (_dias, _lotes, bytes_, eventos) in sorted(respuesta["entradas"].items()):
        if eventos == 0 and nombre in sin_eventos:
            resultados.append(Resultado(BIEN, f"Entrada {nombre}: ningún intento fallido en {_veces(activos, 'día')}."))
        elif eventos == 0 and activos < DIAS_PARA_AVISAR:  # recién instalado: poco tiempo para saberlo
            que = "nada" if bytes_ == 0 else f"{_veces(bytes_, 'byte')} y ningún evento"
            resultados.append(Resultado(NOTA, (
                f"Entrada {nombre}: todavía {que} (el analizador lleva {_veces(activos, 'día')}; se avisa a partir "
                f"de {DIAS_PARA_AVISAR})."
            )))
        elif bytes_ == 0:
            resultados.append(Resultado(AVISO, (
                f"Entrada {nombre}: no ha dado nada en {_veces(activos, 'día')}. ¿Escribe ahí el programa? Si es de "
                "nftables, ¿está la regla?"
            )))
        elif eventos == 0:
            resultados.append(Resultado(AVISO, (
                f"Entrada {nombre}: {_veces(bytes_, 'byte')} en {_veces(activos, 'día')} y ningún evento. ¿Tiene el "
                "formato que espera su fuente? (un formato de registro cambiado, por ejemplo)"
            )))
        else:
            resultados.append(Resultado(BIEN, (
                f"Entrada {nombre}: {_veces(eventos, 'evento')} en {_veces(activos, 'día')}."
            )))
    if respuesta["parte"]:
        retraso = (hoy - date.fromisoformat(respuesta["parte"])).days
        if retraso > PARTE_VIEJO:
            resultados.append(Resultado(AVISO, f"El último parte diario es del {respuesta['parte']}."))
    paises_ = respuesta["paises"]
    if paises_ is None:
        resultados.append(Resultado(AVISO, (
            "No hay base de países: los avisos dirán «país desconocido». systemctl start atalaya-paises.service"
        )))
    elif paises_ == -1:
        resultados.append(Resultado(AVISO, "La base de países no vale: systemctl start atalaya-paises.service"))
    elif paises_ > PAISES_VIEJA:
        resultados.append(Resultado(AVISO, f"La base de países tiene {paises_} días; se baja cada mes."))
    else:
        resultados.append(Resultado(BIEN, f"Base de países de hace {paises_} días."))
    return resultados


# --- Todo junto --------------------------------------------------------------------------------------------------


def comprobar(carpeta: str = CONFIG, datos: str = DATOS, hoy: "date | None" = None) -> "list[Resultado]":
    from .envio import consulta
    from .recolector import ajustes

    hoy = hoy or date.today()
    resultados = usuario() + pueden_leer() + carpetas(datos) + protecciones()
    try:
        leidos = ajustes.leer_todo(carpeta)
        lista = leidos.entradas
        resultados += entradas(lista) + sin_sudo(lista, leidos.web) + webs(leidos.web) + subidas(leidos.web)
    except (ErrorConfiguracion, OSError, FicheroInseguro):
        lista = []  # los errores, con todo detalle, salen de la comprobación como atalaya
    try:
        cuenta = pwd.getpwnam(USUARIO)
    except KeyError:
        respuesta = None
    else:
        respuesta = leer_respuesta(hijo.como(
            cuenta.pw_uid, cuenta.pw_gid, lambda: de_atalaya(carpeta, datos, hoy), TIEMPO_HIJO, MAXIMO_RESPUESTA,
            lectores(),
        ))
    resultados += lo_del_analizador(respuesta, hoy, {e.nombre for e in lista if e.unidad == SUDO})
    resultados += nftables(respuesta["prefijos"] if respuesta else {})
    resultados += unidades() + lotes(datos)
    envio = consulta.preguntar(carpeta, datos, lectores())
    resultados += correo(envio, consulta.problema_de_clave()) + guardia(envio, _cuando_cambio(consulta.CLAVE))
    resultados += latido(envio, os.path.lexists(consulta.DIRECCION),
                         consulta.problema_de_clave(consulta.DIRECCION, que="la dirección del latido"))
    return resultados


def codigo(resultados: "list[Resultado]") -> int:
    """2 si algo está mal, 1 si hay avisos y 0 si todo está bien (las notas no cuentan)."""
    niveles = {r.nivel for r in resultados}
    return 2 if MAL in niveles else 1 if AVISO in niveles else 0
