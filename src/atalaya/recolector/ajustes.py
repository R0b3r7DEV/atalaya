"""Las entradas que tiene que recoger, sacadas de la configuración (ADR 0005).

Solo se leen las claves que tocan al recolector; lo demás (las opciones de las fuentes, las reglas, las salidas) lo
valida el analizador. Así el proceso de root nunca carga un módulo para validar (R19). Los ficheros de configuración
sí pasan R11 enteros: si uno no es seguro, el recolector no arranca.
"""

from dataclasses import dataclass

from atalaya.nucleo import config, entradas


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
    capas = config.leer_capas(config.ficheros_de(carpeta), dueno, hasta)
    capas.valores = {
        seccion: {clave: valor for clave, valor in claves.items() if clave in entradas.CLAVES_RECOLECTOR}
        for seccion, claves in capas.valores.items()
        if seccion.startswith("entrada.")
    }
    final = config.validar(capas, entradas.esquema_recolector(permitidas))
    return [
        Entrada(nombre, v["tipo"], v["fuente"], v.get("ruta"), v.get("unidad"))
        for nombre, v in final.con_prefijo("entrada").items()
    ]
