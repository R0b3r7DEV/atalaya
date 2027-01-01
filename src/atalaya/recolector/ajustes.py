"""Las entradas que tiene que recoger, sacadas de la configuración (ADR 0005).

Solo se leen las claves que tocan al recolector; lo demás (las opciones de las fuentes, las reglas, las salidas) lo
valida el analizador. Así el proceso de root nunca carga un módulo para validar (R19). Los ficheros de configuración
sí pasan R11 enteros: si uno no es seguro, el recolector no arranca.
"""

from dataclasses import dataclass

from atalaya.nucleo import config, entradas


@dataclass(frozen=True)
class Foto:
    activa: bool = True
    cada: int = 86400
    ignorar_tablas: "tuple[str, ...]" = ("f2b-*",)


@dataclass(frozen=True)
class Medidas:
    activa: bool = True
    cada: int = 300
    actualizaciones: bool = True  # ADR 0018
    actualizaciones_cada: int = 3600
    sin_vigilar: bool = True  # ADR 0019
    sin_vigilar_cada: int = 86400


@dataclass(frozen=True)
class Web:
    """Qué se vigila de la web (ADR 0023): dentro de su servicio y en sus carpetas de subidas."""

    activa: bool = True
    servicios: "tuple[str, ...]" = ()
    puertos_normales: "frozenset[int]" = frozenset(entradas.PUERTOS_NORMALES)
    subidas: bool = True
    subidas_cada: int = 900
    carpetas_subidas: "tuple[str, ...]" = ()
    subidas_ignorar: "tuple[str, ...]" = ()
    contenedores: "tuple[str, ...]" = ()  # de una aplicación propia, con * (ADR 0024)


@dataclass(frozen=True)
class Ajustes:
    entradas: "list[Entrada]"
    foto: Foto
    medidas: Medidas = Medidas()
    web: Web = Web()


@dataclass(frozen=True)
class Entrada:
    nombre: str
    tipo: str
    fuente: str
    ruta: "str | None" = None
    unidad: "str | None" = None


def leer(
    carpeta: str, dueno: int = 0, hasta: str = "/", permitidas: "tuple[str, ...]" = entradas.PERMITIDAS
) -> list[Entrada]:
    return leer_todo(carpeta, dueno, hasta, permitidas).entradas


def leer_todo(
    carpeta: str, dueno: int = 0, hasta: str = "/", permitidas: "tuple[str, ...]" = entradas.PERMITIDAS
) -> Ajustes:
    capas = config.leer_capas(config.ficheros_de(carpeta), dueno, hasta)
    valores = {}
    for seccion, claves in capas.valores.items():
        if seccion in ("foto", "medidas", "web"):
            valores[seccion] = dict(claves)
        elif seccion.startswith("entrada."):
            valores[seccion] = {clave: valor for clave, valor in claves.items() if clave in entradas.CLAVES_RECOLECTOR}
    capas.valores = valores
    final = config.validar(capas, entradas.esquema_recolector(permitidas))
    lista = [
        Entrada(nombre, v["tipo"], v["fuente"], v.get("ruta"), v.get("unidad"))
        for nombre, v in final.con_prefijo("entrada").items()
    ]
    foto = final["foto"]
    medidas = final["medidas"]
    web = final["web"]
    return Ajustes(
        lista, Foto(foto["activa"], foto["cada"], tuple(foto["ignorar_tablas"])),
        Medidas(medidas["activa"], medidas["cada"], medidas["actualizaciones"], medidas["actualizaciones_cada"],
                medidas["sin_vigilar"], medidas["sin_vigilar_cada"]),
        Web(web["activa"], tuple(web["servicios"]), frozenset(web["puertos_normales"]),
            web["activa"] and web["subidas"], web["subidas_cada"], tuple(web["carpetas_subidas"]),
            tuple(web["subidas_ignorar"]), tuple(web["contenedores"])),
    )
