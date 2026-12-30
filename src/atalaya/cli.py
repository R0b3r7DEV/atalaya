"""La orden «atalaya»: version, config, recoger, analizar, enviar, despedir, latir, paises, comprobar y simular.

Cada orden importa solo lo suyo: «recoger» corre como root y no puede tener cargado el cargador de módulos ni ningún módulo (R19).
"""

import argparse
import os
import sys

from . import VERSION
from .nucleo.texto import limpiar

CARPETA = "/etc/atalaya"
CLAVE = "/etc/atalaya/credenciales/correo"
DIRECCION = "/etc/atalaya/credenciales/latido"


def _mostrar(valor: object) -> str:
    if isinstance(valor, bool):
        return "sí" if valor else "no"
    if isinstance(valor, tuple):
        return ", ".join(str(v) for v in valor)
    return str(valor)


def orden_config(carpeta: str, salida=sys.stdout) -> int:
    """Enseña la configuración final y de dónde sale cada valor; si hay errores, los enseña todos y devuelve 2."""
    from .nucleo import config, esquema
    from .nucleo.modulos import CARPETA_EXTERNOS

    modulos = CARPETA_EXTERNOS if carpeta == CARPETA else os.path.join(carpeta, "modulos")
    try:
        capas = config.leer_capas(config.ficheros_de(carpeta))
        final = config.validar(capas, esquema.crear(modulos))
    except config.ErrorConfiguracion as error:
        print(f"La configuración de {carpeta} tiene {len(error.errores)} error(es):", file=salida)
        for linea in error.errores:
            print("  - " + limpiar(linea, 400), file=salida)  # R5: puede llevar texto de los ficheros
        return 2
    for seccion, valores in final.secciones.items():
        print(f"[{seccion}]", file=salida)
        for clave, valor in valores.items():
            print(f"{clave} = {limpiar(_mostrar(valor.valor), 300)}    # {limpiar(valor.origen, 300)}", file=salida)
        print(file=salida)
    return 0


def orden_recoger(carpeta: str, datos: str, salida=sys.stdout, parte: str = "todo") -> int:
    """Una pasada del recolector. Devuelve 0 si ha ido bien, 1 si hubo problemas con alguna entrada y 2 si no pudo
    ni empezar (configuración o carpetas inseguras)."""
    import grp

    from .nucleo.config import ErrorConfiguracion
    from .nucleo.ficheros import FicheroInseguro
    from .recolector import pasada

    try:
        grupo = grp.getgrnam("atalaya").gr_gid
    except KeyError:
        print("No existe el grupo «atalaya» (lo crea el paquete).", file=salida)
        return 2
    try:
        resumen = pasada.pasada(grupo, carpeta, datos, parte=parte)
    except ErrorConfiguracion as error:
        print(f"La configuración de {carpeta} tiene {len(error.errores)} error(es):", file=salida)
        for linea in error.errores:
            print("  - " + limpiar(linea, 400), file=salida)
        return 2
    except (OSError, FicheroInseguro) as error:
        print("No se puede recoger: " + limpiar(str(error), 400), file=salida)
        return 2
    if resumen.atrasado:
        limite = pasada.lote.MAXIMO_PENDIENTES
        print(f"Hay {limite} lotes o más sin analizar: no se recoge hasta que bajen.", file=salida)
        return 1
    if resumen.lote:
        con_foto = " y la foto del sistema" if resumen.foto else ""
        print(f"Lote {resumen.lote}: {resumen.bytes} bytes de registros{con_foto}.", file=salida)
    for problema in resumen.problemas:
        print("  - " + limpiar(problema, 400), file=salida)
    return 1 if resumen.problemas else 0


def orden_analizar(carpeta: str, datos: str, salida=sys.stdout) -> int:
    """Una pasada del analizador (como el usuario atalaya). Devuelve 0 si ha ido bien, 1 si hubo problemas y 2 si
    no pudo ni empezar (configuración o carpetas inseguras)."""
    from .analizador import pasada
    from .nucleo.config import ErrorConfiguracion
    from .nucleo.ficheros import FicheroInseguro

    try:
        resumen = pasada.pasada(carpeta, datos)
    except ErrorConfiguracion as error:
        print(f"La configuración de {carpeta} tiene {len(error.errores)} error(es):", file=salida)
        for linea in error.errores:
            print("  - " + limpiar(linea, 400), file=salida)
        return 2
    except (OSError, FicheroInseguro) as error:
        print("No se puede analizar: " + limpiar(str(error), 400), file=salida)
        return 2
    parte = ", parte diario dejado" if resumen.parte else ""
    parte += ", informe semanal dejado" if resumen.semanal else ""
    print(
        f"{resumen.lotes} lotes, {resumen.eventos} eventos, {resumen.avisos} avisos para el envío "
        f"({resumen.frenados} frenados){parte}.",
        file=salida,
    )
    for problema in resumen.problemas:
        print("  - " + limpiar(problema, 400), file=salida)
    return 1 if resumen.problemas else 0


def _clave_de_systemd(carpeta: "str | None" = None, nombre: str = "correo") -> "str | None":
    """El secreto que systemd deja solo a una unidad (LoadCredential=, R14). None si no está o no vale."""
    from .nucleo.ficheros import FicheroInseguro, leer_seguro

    try:
        leido = leer_seguro(os.path.join(carpeta or os.environ["CREDENTIALS_DIRECTORY"], nombre), 1024)
        clave = leido.datos.decode("ascii").rstrip("\r\n")
    except (KeyError, OSError, FicheroInseguro, UnicodeDecodeError):
        return None
    return clave if clave and not leido.cortado and clave.isprintable() else None


def orden_enviar(carpeta: str, datos: str, salida=sys.stdout) -> int:
    """Una pasada del envío (como el usuario atalaya-envio, en su unidad). 0 bien, 1 con problemas y 2 si no pudo ni
    empezar (sin clave, configuración o carpetas inseguras)."""
    from .envio import pasada

    return _enviar(pasada.pasada, carpeta, datos, _clave_de_systemd(), salida)


def orden_despedir(carpeta: str, datos: str, credencial: str, salida=sys.stdout) -> int:
    """El correo de la guardia, al parar Atalaya o apagarse el servidor (ADR 0022). Devuelve lo mismo que «enviar»."""
    from .envio import guardia

    return _enviar(guardia.despedir, carpeta, datos, _clave_de_systemd(credencial), salida)


def _enviar(hacer, carpeta: str, datos: str, clave: "str | None", salida) -> int:
    from .nucleo.config import ErrorConfiguracion
    from .nucleo.ficheros import FicheroInseguro

    if clave is None:
        print(f"No hay clave, o no vale (una línea, sin tildes): va en {CLAVE} y la da systemd. Para probar el correo: "
              "sudo atalaya probar-correo", file=salida)
        return 2
    try:
        resumen = hacer(carpeta, datos, clave)
    except ErrorConfiguracion as error:
        print(f"La configuración de {carpeta} tiene {len(error.errores)} error(es):", file=salida)
        for linea in error.errores:
            print("  - " + limpiar(linea, 400), file=salida)
        return 2
    except (OSError, FicheroInseguro, KeyError) as error:
        print("No se puede enviar: " + limpiar(str(error), 400), file=salida)
        return 2
    print(f"{resumen.correos} correos con {resumen.avisos} mensajes; esperan {resumen.esperan}.", file=salida)
    for problema in resumen.problemas:
        print("  - " + limpiar(problema, 400), file=salida)
    return 1 if resumen.problemas else 0


def orden_latir(carpeta: str, datos: str, salida=sys.stdout) -> int:
    """Una visita al servicio de fuera, si todo funciona (ADR 0022). 0 apuntada, 1 no y 2 si no hay dirección."""
    from .envio import latido

    direccion = _clave_de_systemd(nombre="latido")
    if direccion is None:
        print(f"No hay dirección del latido, o no vale (una línea): va en {DIRECCION} y la da systemd.", file=salida)
        return 2
    bien, texto = latido.pasada(carpeta, datos, direccion)
    print(("Latido apuntado: " if bien else "No se ha latido: ") + limpiar(texto, 400), file=salida)
    return 0 if bien else 1


def orden_probar_correo(carpeta: str, datos: str, salida=sys.stdout) -> int:
    """Manda un correo de prueba por el camino de verdad. 0 ha salido, 1 no, 2 si falta algo antes de probar."""
    from .comprobacion import lectores
    from .envio import consulta, prueba
    from .nucleo.ficheros import FicheroInseguro

    if os.geteuid() != 0:
        print("atalaya probar-correo lanza el envío de verdad: lánzalo como root (sudo).", file=salida)
        return 2
    try:
        lineas, codigo = prueba.probar(datos, preguntar=lambda: consulta.preguntar(carpeta, datos, lectores()))
    except (OSError, FicheroInseguro, KeyError) as error:
        lineas, codigo = ["No se puede probar: " + str(error)], 2
    for linea in lineas:
        sangria = len(linea) - len(linea.lstrip(" "))
        print(" " * sangria + limpiar(linea, 500), file=salida)
    return codigo


def orden_probar_latido(carpeta: str, datos: str, salida=sys.stdout) -> int:
    """Late una vez por el camino de verdad. 0 ha latido, 1 no, 2 si falta la dirección."""
    from .comprobacion import lectores
    from .envio import consulta, prueba

    if os.geteuid() != 0:
        print("atalaya probar-latido lanza el latido de verdad: lánzalo como root (sudo).", file=salida)
        return 2
    lineas, codigo = prueba.probar_latido(preguntar=lambda: consulta.preguntar(carpeta, datos, lectores()))
    for linea in lineas:
        print(limpiar(linea, 500), file=salida)
    return codigo


def orden_paises(datos: str, salida=sys.stdout) -> int:
    """Descarga la base de países de DB-IP Lite y deja el índice del analizador (como el usuario atalaya, con red)."""
    from . import descarga_paises

    carpeta = os.path.join(datos, "paises")
    if descarga_paises.al_dia(carpeta):
        print("La base de países tiene menos de 20 días: no se baja otra vez.", file=salida)
        return 0
    try:
        mes, rangos = descarga_paises.actualizar(carpeta)
    except (descarga_paises.BaseInvalida, OSError) as error:
        print("No se ha actualizado la base de países (se sigue con la que había): " + limpiar(str(error), 400),
              file=salida)
        return 1
    print(f"Base de países de {mes} con {rangos} rangos. {limpiar(descarga_paises.paises.ATRIBUCION, 100)}",
          file=salida)
    return 0


def orden_comprobar(carpeta: str, datos: str, salida=sys.stdout) -> int:
    """Dice si Atalaya está bien instalada y si vigila de verdad, sin cambiar nada. 0 bien, 1 avisos, 2 algo mal."""
    from . import comprobacion

    if os.geteuid() != 0:
        print("atalaya comprobar tiene que ver lo mismo que el recolector: lánzalo como root (sudo).", file=salida)
        return 2
    resultados = comprobacion.comprobar(carpeta, datos)
    print(f"Atalaya {VERSION}: comprobación (no cambia nada).", file=salida)
    for resultado in resultados:
        print(f"  {resultado.nivel:<5}  {limpiar(resultado.texto, 400)}", file=salida)
    cuenta = {nivel: sum(1 for r in resultados if r.nivel == nivel) for nivel in ("bien", "aviso", "mal")}
    print(f"{cuenta['bien']} bien, {cuenta['aviso']} avisos y {cuenta['mal']} mal.", file=salida)
    return comprobacion.codigo(resultados)


def orden_simular(carpeta: str, datos: str, horas: int, salida=sys.stdout) -> int:
    """Qué vigilaría y qué avisos dejaría con lo de las últimas horas, sin cambiar nada. 0 bien, 1 con problemas, 2
    si no se ha podido simular."""
    from . import simulacion

    if os.geteuid() != 0:
        print("atalaya simular tiene que leer lo mismo que el recolector: lánzalo como root (sudo).", file=salida)
        return 2
    lineas, codigo = simulacion.simular(carpeta, datos, horas)
    print(f"Atalaya {VERSION}: simulación.", file=salida)
    for linea in lineas:
        sangria = len(linea) - len(linea.lstrip(" "))
        print(" " * sangria + limpiar(linea, 500), file=salida)  # R5: ya viene limpio, pero todo lo que sale pasa
    return codigo


def _horas(texto: str) -> int:
    from .simulacion import MAXIMO_HORAS

    try:
        horas = int(texto)
    except ValueError:
        raise argparse.ArgumentTypeError("tiene que ser un número de horas") from None
    if not 1 <= horas <= MAXIMO_HORAS:
        raise argparse.ArgumentTypeError(f"entre 1 y {MAXIMO_HORAS} horas")
    return horas


def main(argumentos: "list[str] | None" = None) -> int:
    lector = argparse.ArgumentParser(prog="atalaya", description="Vigilante de ataques para Debian y Ubuntu.")
    ordenes = lector.add_subparsers(dest="orden", required=True)
    ordenes.add_parser("version", help="enseña la versión")
    orden = ordenes.add_parser("config", help="enseña la configuración final y de dónde sale cada valor")
    orden.add_argument("--carpeta", default=CARPETA, help=f"carpeta de la configuración (por defecto, {CARPETA})")
    orden = ordenes.add_parser("recoger", help="una pasada del recolector (como root)")
    orden.add_argument("--carpeta", default=CARPETA, help=f"carpeta de la configuración (por defecto, {CARPETA})")
    orden.add_argument(
        "--parte", choices=("todo", "registros", "sistema", "procesos"), default="todo",
        help="registros (las entradas), sistema (la foto y las medidas), todo (las dos) o procesos (los servicios con "
             "librerías viejas); cada unidad de systemd hace una",
    )
    orden.add_argument("--datos", default="/var/lib/atalaya", help="carpeta de datos (por defecto, /var/lib/atalaya)")
    orden = ordenes.add_parser("analizar", help="una pasada del analizador (como el usuario atalaya)")
    orden.add_argument("--carpeta", default=CARPETA, help=f"carpeta de la configuración (por defecto, {CARPETA})")
    orden.add_argument("--datos", default="/var/lib/atalaya", help="carpeta de datos (por defecto, /var/lib/atalaya)")
    orden = ordenes.add_parser("enviar", help="una pasada del envío de avisos (en su unidad de systemd, con la clave)")
    orden.add_argument("--carpeta", default=CARPETA, help=f"carpeta de la configuración (por defecto, {CARPETA})")
    orden.add_argument("--datos", default="/var/lib/atalaya", help="carpeta de datos (por defecto, /var/lib/atalaya)")
    orden = ordenes.add_parser("despedir", help="el correo de que paran Atalaya (lo lanza systemd al parar la guardia)")
    orden.add_argument("--credencial", required=True, help="carpeta donde systemd deja la clave")
    ordenes.add_parser("latir", help="el latido: avisa a un servicio de fuera de que todo va bien (en su unidad)")
    ordenes.add_parser("probar-correo", help="manda un correo de prueba y dice si ha salido (como root)")
    ordenes.add_parser("probar-latido", help="late una vez y dice si el servicio de fuera lo ha apuntado (como root)")
    orden = ordenes.add_parser("paises", help="descarga la base de países de DB-IP Lite (una vez al mes, con red)")
    orden.add_argument("--datos", default="/var/lib/atalaya", help="carpeta de datos (por defecto, /var/lib/atalaya)")
    orden = ordenes.add_parser("comprobar", help="dice si está bien instalada y si vigila de verdad (como root)")
    orden.add_argument("--carpeta", default=CARPETA, help=f"carpeta de la configuración (por defecto, {CARPETA})")
    orden.add_argument("--datos", default="/var/lib/atalaya", help="carpeta de datos (por defecto, /var/lib/atalaya)")
    orden = ordenes.add_parser("simular", help="qué vigilaría y qué avisos dejaría, sin cambiar nada (como root)")
    orden.add_argument("--carpeta", default=CARPETA, help=f"carpeta de la configuración (por defecto, {CARPETA})")
    orden.add_argument("--datos", default="/var/lib/atalaya", help="carpeta de datos (por defecto, /var/lib/atalaya)")
    orden.add_argument("--horas", type=_horas, default=24, help="horas hacia atrás (por defecto, 24; hasta 168)")
    args = lector.parse_args(argumentos)
    if args.orden == "version":
        print(f"atalaya {VERSION}")
        return 0
    if args.orden == "recoger":
        return orden_recoger(args.carpeta, args.datos, parte=args.parte)
    if args.orden == "analizar":
        return orden_analizar(args.carpeta, args.datos)
    if args.orden == "enviar":
        return orden_enviar(args.carpeta, args.datos, sys.stdout)
    if args.orden == "despedir":
        return orden_despedir(CARPETA, "/var/lib/atalaya", args.credencial, sys.stdout)
    if args.orden == "latir":
        return orden_latir(CARPETA, "/var/lib/atalaya", sys.stdout)
    if args.orden == "probar-correo":
        return orden_probar_correo(CARPETA, "/var/lib/atalaya")
    if args.orden == "probar-latido":
        return orden_probar_latido(CARPETA, "/var/lib/atalaya")
    if args.orden == "paises":
        return orden_paises(args.datos)
    if args.orden == "comprobar":
        return orden_comprobar(args.carpeta, args.datos)
    if args.orden == "simular":
        return orden_simular(args.carpeta, args.datos, args.horas)
    return orden_config(args.carpeta)
