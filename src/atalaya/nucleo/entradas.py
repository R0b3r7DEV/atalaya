"""Opciones de la sección general y de las entradas ([entrada.<nombre>]).

Están aparte de esquema.py porque el recolector las necesita y no puede importar el esquema, que carga módulos
(R19, ADR 0005). Este fichero solo importa config.
"""

import re
from typing import Mapping

from .config import OBLIGATORIA, Booleano, CarpetaWeb, Duracion, Elegir, Entero, Esquema, Lista, Opcion, Ruta, Texto

NOMBRE = r"[a-z][a-z0-9_]{0,39}"
PERMITIDAS = ("/var/log",)  # capa 1 de R12 (ADR 0005); ampliarla para un cliente, con su propio ADR
CLAVES_RECOLECTOR = frozenset({"tipo", "fuente", "ruta", "unidad"})

GENERAL: Mapping[str, Opcion] = {
    "servidor": Opcion(
        Texto(64, r"[A-Za-z0-9.-]{0,64}"), "", "Nombre del servidor en los avisos; vacío para usar el del sistema."
    ),
    "hora_parte": Opcion(Entero(0, 23), "8", "Hora a partir de la que se deja el parte del día anterior (ADR 0007)."),
    "avisos_por_tipo": Opcion(
        Entero(1, 100), "10", "Cupo diario de avisos URGENTE de cada tipo (R7); en los ficheros, de cada fichero."
    ),
    "repetir_tras": Opcion(Duracion(600, 86400), "1h", "El mismo aviso no se manda otra vez antes de este tiempo."),
    "informe_semanal": Opcion(Booleano(), "sí", "Si es «sí», cada lunes se deja el informe de la semana anterior."),
    "avisar_reinicio": Opcion(
        Booleano(), "sí", "Si es «no», no sale un correo al reiniciar o apagar el servidor (ADR 0022)."
    ),
}

FOTO: Mapping[str, Opcion] = {
    "activa": Opcion(Booleano(), "sí", "Si es «no», no se hace la foto del sistema (ADR 0006)."),
    "cada": Opcion(
        Duracion(3600, 7 * 86400), "1d", "Cada cuánto se manda la foto aunque no cambie: sirve de latido (R23)."
    ),
    "ignorar_tablas": Opcion(
        Lista(Texto(40, r"[A-Za-z0-9_.*-]{1,40}"), 20), "f2b-*",
        "Tablas de nftables que cambian solas (fail2ban, crowdsec…) y no cuentan en la foto. No pongas las de Docker.",
    ),
}

MEDIDAS: Mapping[str, Opcion] = {
    "activa": Opcion(Booleano(), "sí", "Si es «no», no se mide la carga de la CPU ni los discos (ADR 0011)."),
    "cada": Opcion(Duracion(60, 3600), "5m", "Cada cuánto se miden la carga y los discos."),
    "actualizaciones": Opcion(
        Booleano(), "sí",
        "Si es «no», no se mira si el servidor está al día: parches, reinicio, fin del soporte (ADR 0018).",
    ),
    "actualizaciones_cada": Opcion(Duracion(600, 86400), "1h", "Cada cuánto se mira si el servidor está al día."),
    "sin_vigilar": Opcion(
        Booleano(), "sí",
        "Si es «no», no se mira el software que apt no actualiza: WordPress, pip, npm, Docker, /opt (ADR 0019).",
    ),
    "sin_vigilar_cada": Opcion(
        Duracion(3600, 7 * 86400), "1d", "Cada cuánto se mira el software que apt no actualiza."
    ),
}

# Puertos a los que una web sana se conecta: correo, DNS, web y bases de datos conocidas (ADR 0023).
PUERTOS_NORMALES = (25, 53, 80, 110, 143, 443, 465, 587, 853, 993, 995, 1433, 3306, 5432, 6379, 11211, 27017)

WEB: Mapping[str, Opcion] = {
    "activa": Opcion(Booleano(), "sí", "Si es «no», no se mira nada de la web: ni lo que corre dentro ni las subidas (ADR 0023)."),
    "servicios": Opcion(
        Lista(Texto(108, r"[A-Za-z0-9@._:\\-]{1,100}\.service", "app.service"), 20), "",
        "Servicios de una aplicación web propia (Node, Python…). nginx, Apache, php-fpm y Caddy se reconocen solos.",
    ),
    "contenedores": Opcion(
        Lista(Texto(128, r"[A-Za-z0-9*][A-Za-z0-9_.*-]{0,127}", "tienda-web-1"), 20), "",
        "Contenedores de Docker (con *) de una aplicación web propia. Los que llevan nginx, Apache, php-fpm o Caddy se "
        "reconocen solos (ADR 0024).",
    ),
    "puertos_normales": Opcion(
        Lista(Entero(1, 65535), 100), ", ".join(str(puerto) for puerto in PUERTOS_NORMALES),
        "Puertos de internet a los que la web se conecta con normalidad; a cualquier otro, avisa.",
    ),
    "subidas": Opcion(
        Booleano(), "sí", "Si es «no», no se buscan ficheros PHP en las carpetas de subidas de la web (ADR 0023)."
    ),
    "subidas_cada": Opcion(Duracion(300, 86400), "15m", "Cada cuánto se miran las carpetas de subidas."),
    "carpetas_subidas": Opcion(
        Lista(CarpetaWeb(), 20), "",
        "Más carpetas de subidas. Las que se llaman uploads, upload, files o media en /var/www, en /srv y en los volúmenes de Docker se miran solas.",
    ),
    "subidas_ignorar": Opcion(
        Lista(Texto(200, r"/[^/*]+/[^/*]+/.+", "/var/www/web/sites/default/files/php/twig/*"), 20), "",
        "Rutas (con *) de las carpetas de subidas donde es normal que haya PHP, como la caché de Drupal.",
    ),
}
COMUN: Mapping[str, Opcion] = {
    "tipo": Opcion(Elegir(("fichero", "journald")), OBLIGATORIA, "De dónde se leen las líneas."),
    "fuente": Opcion(Texto(40, NOMBRE), OBLIGATORIA, "Módulo de fuentes que interpreta las líneas."),
}
JOURNALD: Mapping[str, Opcion] = {
    "unidad": Opcion(
        Texto(100, r"[A-Za-z0-9@._-]+\.service|kernel|sudo"), OBLIGATORIA,
        "Unidad de systemd, p. ej. ssh.service; «kernel» para los mensajes del núcleo (nftables, ADR 0010), o «sudo» "
        "para lo que apuntan sudo y su (ADR 0023).",
    )
}


def fichero(permitidas: "tuple[str, ...]" = PERMITIDAS) -> Mapping[str, Opcion]:
    """Opciones de una entrada de tipo fichero. «permitidas» solo lo cambian las pruebas, nunca la configuración."""
    ayuda = "Fichero de registro dentro de /var/log (se sigue su rotación)."
    return {"ruta": Opcion(Ruta(permitidas), OBLIGATORIA, ayuda)}


def propias(tipo: "str | None", permitidas: "tuple[str, ...]" = PERMITIDAS) -> Mapping[str, Opcion]:
    """Las opciones de una entrada según su tipo, sin las de su fuente."""
    if tipo == "fichero":
        return {**COMUN, **fichero(permitidas)}
    if tipo == "journald":
        return {**COMUN, **JOURNALD}
    return dict(COMUN)


def esquema_recolector(permitidas: "tuple[str, ...]" = PERMITIDAS) -> Esquema:
    """Lo que valida el recolector: la foto, las medidas, la web y las entradas, y de estas solo sus claves (las demás se quitan antes,
    ADR 0005)."""
    def variables(seccion: str, crudo: Mapping[str, str]) -> "Mapping[str, Opcion] | None":
        prefijo, _, nombre = seccion.partition(".")
        if prefijo != "entrada" or not re.fullmatch(NOMBRE, nombre):
            return None
        return propias(crudo.get("tipo"), permitidas)

    return Esquema({"foto": FOTO, "medidas": MEDIDAS, "web": WEB}, variables)
