"""Los contratos entre piezas (ADR 0004): Evento, Aviso y el contexto que reciben los módulos.

Se validan al crearlos. Así un módulo no puede saltarse los requisitos aunque quiera: un Evento con una IP dentro o
un Aviso con caracteres de control no llegan a existir.
"""

import enum
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Callable, Mapping

from .texto import limpiar

API = 1  # versión del contrato; un módulo con otra no se carga

MAXIMO_CAMPO = 200
MAXIMO_REPETIR = 30 * 86400

# Lista cerrada de tipos de evento y de los campos que puede llevar cada uno (ADR 0004, «Compromiso»). Un tipo nuevo
# es un cambio aquí, con su PR: así una regla sabe siempre qué trae cada evento.
TIPOS_EVENTO: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        # Entrada por SSH con éxito. usuario: cuenta que existe; metodo: publickey, password…; clave: huella SHA256.
        "ssh.entrada": frozenset({"usuario", "metodo", "clave"}),
        # Intento fallido. usuario solo si la cuenta existe (R8); existe: 1 o 0; metodo: password, usuario…
        "ssh.fallo": frozenset({"usuario", "existe", "metodo"}),
        # Cambios entre dos fotos del sistema (ADR 0006, ADR 0007). cambio: qué ha pasado; detalle: antes y ahora.
        # sistema.fichero: apt es 1 si el fichero coincide con la huella de su paquete en dpkg (ADR 0020).
        "sistema.fichero": frozenset({"ruta", "cambio", "detalle", "apt"}),  # aparecido, desaparecido, cambiado…
        "sistema.usuario": frozenset({"usuario", "cambio", "detalle"}),  # nuevo, borrado, uid, shell
        "sistema.grupo": frozenset({"grupo", "usuario", "cambio"}),      # entra, sale
        "sistema.clave": frozenset({"usuario", "fichero", "cambio"}),    # nueva, cambiada, borrada, inseguro
        "sistema.puerto": frozenset({"protocolo", "puerto", "ambito", "cambio"}),  # abierto, cerrado
        "sistema.nftables": frozenset({"tabla", "cambio"}),              # nueva, cambiada, borrada, error
        # Lo que pone Docker en el cortafuegos (ADR 0025). que: reglas (cambio: cambiadas) o puerto, con su protocolo,
        # su puerto, el ambito (red o local) y cambio: publicado o retirado. Nunca una dirección.
        "sistema.docker": frozenset({"que", "protocolo", "puerto", "ambito", "cambio"}),
        # fail2ban (ADR 0009). baneo: jaula y restaurado (1 si es un baneo que vuelve al arrancar, 0 si es nuevo).
        # estado: cambio (arranca o para) de una jaula o, sin jaula, de todo fail2ban.
        "fail2ban.baneo": frozenset({"jaula", "restaurado"}),
        "fail2ban.estado": frozenset({"jaula", "cambio"}),
        # Paquete que entra y apunta nftables con «log» (ADR 0010). protocolo: tcp, udp, icmp…; puerto de destino
        # (número) solo en los que lo tienen. El origen va en el país; el destino es el servidor.
        "nftables.paquete": frozenset({"protocolo", "puerto"}),
        # Medidas del recolector (ADR 0011). disco: punto de montaje y uso e inodos en %. carga: la media de 15 minutos
        # por núcleo, en % (200 es el doble de trabajo del que pueden hacer los núcleos), y los núcleos.
        "recursos.disco": frozenset({"punto", "uso", "inodos"}),
        "recursos.carga": frozenset({"carga", "nucleos"}),
        # Si el servidor está al día (ADR 0018). Cada campo, solo si se sabe; los días, cuántos lleva así.
        # seguridad y otras: actualizaciones pendientes; seguridad_desde: el día (AAAA-MM-DD) en que empezaron a
        # faltar parches; lista_dias: los de la lista de seguridad más nueva (-1: no hay fuente de seguridad);
        # automaticas: activas, apagadas o sin-instalar; nucleo: el más nuevo sin usar; reinicio_dias: los que hace
        # falta reiniciar; sistema: el nombre; soporte: cuándo acaba (AAAA-MM-DD) y soporte_dias, cuánto falta
        # (negativo si ya acabó).
        "sistema.actualizaciones": frozenset({
            "seguridad", "seguridad_dias", "seguridad_desde", "otras", "lista_dias", "automaticas", "nucleo",
            "reinicio_dias", "sistema", "soporte", "soporte_dias",
        }),
        # Servicios que siguen usando librerías o programas ya actualizados (ADR 0018). cuantos; servicios: sus
        # nombres, separados por comas («systemd» es el proceso 1); ficheros: las librerías; dias y desde (AAAA-MM-DD):
        # cuánto llevan así. cuantos = 0: ninguno.
        "sistema.servicios_viejos": frozenset({"cuantos", "servicios", "ficheros", "dias", "desde"}),
        # Software que apt no actualiza (ADR 0019), una cosa por evento. que: programa, pip, npm, wordpress,
        # composer, npm_proyecto, python o docker; ruta (o el nombre del contenedor); version y detalle, si se
        # saben; nuevo: 1 si no estaba en la búsqueda anterior; desde: cuándo se vio por primera vez
        # (AAAA-MM-DDTHH:MM). La regla hace la clave con el «desde» más nuevo de lo que no se ignora.
        "sistema.sin_vigilar": frozenset({"que", "ruta", "version", "detalle", "nuevo", "desde"}),
        # Y el resumen de la búsqueda: cuantas cosas, cuantas nuevas, y marca: cuándo apareció la última nueva
        # (AAAA-MM-DDTHH:MM; vacía si no hay nada). Mientras no cambie, el aviso es el mismo.
        "sistema.sin_vigilar_resumen": frozenset({"cuantas", "nuevas", "marca"}),
        # Quién está conectado (ADR 0020): una sesión de logind que se abre o se cierra. servicio: sshd, login…;
        # clase: user…; desde: cuándo empezó (AAAA-MM-DDTHH:MM:SS). Nunca de dónde viene.
        "sistema.sesion": frozenset({"usuario", "servicio", "clase", "cambio", "desde"}),
        # apt ha trabajado: ultima es la hora de la última línea de dpkg.log (AAAA-MM-DDTHH:MM:SS).
        "sistema.apt": frozenset({"ultima"}),
        # Un intento fallido de sudo o su (ADR 0023). programa: sudo o su. Nunca la orden que quería lanzar.
        "sudo.fallo": frozenset({"usuario", "programa"}),
        # Lo que no tendría que estar dentro del servicio web (ADR 0023), una vez por proceso. programa: su ruta, sin
        # argumentos; senal: shell, temporal (corre desde /tmp y parecidas) o borrado. En un contenedor (ADR 0024),
        # servicio es «docker:<nombre>», y usuario, «uid» y su número: no es una cuenta del servidor.
        "web.proceso": frozenset({"servicio", "usuario", "programa", "pid", "senal"}),
        # Una conexión del usuario de la web a un puerto raro de internet. Nunca a qué dirección. servicio: solo si es
        # de un contenedor, como en web.proceso.
        "web.conexion": frozenset({"usuario", "puerto", "servicio"}),
        # Un programa en una carpeta de subidas de la web (ADR 0023). que: php, htaccess, ini,
        # enlace (lleva a otro sitio) o carpeta; cambio: nuevo o cambiado; de una carpeta, por qué ya no se puede mirar
        # (sin-permiso, enlace, demasiadas o codigo); cuando: AAAA-MM-DDTHH:MM:SS, según el núcleo;
        # cuantos: todos los de esa búsqueda (ficheros, o lo demás), aunque solo lleguen los primeros; contenedores:
        # si está en un volumen de Docker, los que lo usan, tres como mucho y separados por comas (ADR 0024).
        "web.fichero": frozenset({"ruta", "que", "cambio", "cuando", "cuantos", "contenedores"}),
    }
)

# Los tipos que el analizador guarda una hora para que todas las reglas los vean (ADR 0020, contexto.recientes). No
# están los que llegan a miles (ssh.fallo, nftables.paquete) ni las medidas.
RECIENTES: frozenset[str] = frozenset({
    "ssh.entrada", "sistema.fichero", "sistema.usuario", "sistema.grupo", "sistema.clave", "sistema.puerto",
    "sistema.nftables", "sistema.docker", "fail2ban.estado", "sistema.sesion", "sistema.apt",
    "sudo.fallo", "web.proceso", "web.conexion", "web.fichero",
})

_TIPO_AVISO = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+")
_PAIS = re.compile(r"[A-Z]{2}")
_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_IPV6 = re.compile(r"[0-9A-Fa-f]*:[0-9A-Fa-f:.%]*:[0-9A-Fa-f:.%]*")


_ESCAPE_SYSTEMD = re.compile(r"\\x([0-9A-Fa-f]{2})")


class ContratoRoto(ValueError):
    """Un módulo ha intentado crear un Evento o un Aviso que no cumple el contrato."""


def contiene_ip(texto: str) -> bool:
    """R16: True si en el texto hay algo que es una dirección IPv4 o IPv6 válida."""
    for candidato in _IPV4.findall(texto):
        try:
            ipaddress.IPv4Address(candidato)
            return True
        except ValueError:
            pass
    for candidato in _IPV6.findall(texto):
        base = candidato.split("%", 1)[0]  # sin la zona (fe80::1%eth0)
        for prueba in (base, base.strip(":."), base.rstrip(".")):
            try:
                ipaddress.IPv6Address(prueba)
                return True
            except ValueError:
                pass
    return False


def unidad_con_ip(unidad: str) -> bool:
    """R16 para los nombres de unidades de systemd: «autossh@10.0.0.1.service» lleva una IP, aunque contiene_ip no la
    vea (detrás viene un punto, como en una versión). Se deshacen los escapes de systemd (\\x3a es «:»)."""
    texto = _ESCAPE_SYSTEMD.sub(lambda m: chr(int(m.group(1), 16)), unidad).removesuffix(".service")
    return contiene_ip(texto) or any(contiene_ip(trozo.strip(".")) for trozo in re.split(r"[^0-9.]+", texto))


class Gravedad(enum.Enum):
    CRITICO = "critico"   # sin cupo (R7): entrada por SSH, clave o usuario nuevo, sudo nuevo
    URGENTE = "urgente"   # al momento, con cupo diario por tipo (ADR 0017)
    PARTE = "parte"       # solo cuenta en el parte diario


def _validar_texto(nombre: str, valor: str, maximo: int) -> str:
    if not isinstance(valor, str):
        raise ContratoRoto(f"{nombre}: tiene que ser texto")
    limpio = limpiar(valor, maximo)
    if contiene_ip(limpio):
        if contiene_ip(limpiar(valor, maximo + 200)):
            raise ContratoRoto(f"{nombre}: lleva una IP, y ninguna IP sale de la fuente (R16)")
        # Solo parece una IP por el corte («…1.2.3.4567» cortado en «…1.2.3.4»): se tapa el final. Lanzar aquí dejaría
        # que el nombre de un fichero tumbara un aviso.
        limpio = limpio[:-50] + re.sub(r"[0-9:]", "#", limpio[-50:])
    return limpio


@dataclass(frozen=True)
class Evento:
    tipo: str
    momento: datetime
    fuente: str
    datos: Mapping[str, "str | int"] = field(default_factory=dict)
    pais: str = "ZZ"  # código ISO 3166; ZZ si no se sabe

    def __post_init__(self) -> None:
        if self.tipo not in TIPOS_EVENTO:
            raise ContratoRoto(f"tipo de evento desconocido: {self.tipo!r}")
        if not isinstance(self.momento, datetime) or self.momento.tzinfo is None:
            raise ContratoRoto("momento: tiene que ser una fecha con zona horaria")
        if not _PAIS.fullmatch(self.pais):
            raise ContratoRoto(f"pais: tiene que ser un código de dos letras, no {self.pais!r}")
        permitidos = TIPOS_EVENTO[self.tipo]
        datos: dict[str, "str | int"] = {}
        for clave, valor in self.datos.items():
            if clave not in permitidos:
                raise ContratoRoto(f"{self.tipo}: el campo {clave!r} no es de este tipo de evento")
            if isinstance(valor, bool) or not isinstance(valor, (str, int)):
                raise ContratoRoto(f"{self.tipo}.{clave}: tiene que ser texto o un número entero")
            if isinstance(valor, str):
                valor = _validar_texto(f"{self.tipo}.{clave}", valor, MAXIMO_CAMPO)
            datos[clave] = valor
        object.__setattr__(self, "datos", MappingProxyType(datos))


@dataclass(frozen=True)
class Aviso:
    tipo: str
    gravedad: Gravedad
    titulo: str
    cuerpo: str
    clave: str  # para no repetir el mismo aviso en una hora
    # El cupo diario de los URGENTE en el que cuenta (R7, ADR 0017). Vacío: el del tipo. Si no, el tipo y algo más
    # («sistema.fichero:/etc/passwd»): un módulo puede partir el cupo de su tipo, pero no gastar el de otro.
    grupo: str = ""
    # Para un aviso que dice cómo está algo (un servidor sin parches) y no algo que acaba de pasar: no se vuelve a
    # mandar en estos segundos, aunque la regla lo dé en cada pasada (ADR 0018). 0: lo normal, «repetir_tras».
    repetir: int = 0

    def __post_init__(self) -> None:
        if not _TIPO_AVISO.fullmatch(self.tipo):
            raise ContratoRoto(f"tipo de aviso con formato raro: {self.tipo!r}")
        if not isinstance(self.gravedad, Gravedad):
            raise ContratoRoto("gravedad: tiene que ser una Gravedad")
        object.__setattr__(self, "titulo", _validar_texto("titulo", self.titulo, 120))
        # El cuerpo puede tener varias líneas: se limpia cada una por separado (R4, R5).
        if not isinstance(self.cuerpo, str):
            raise ContratoRoto("cuerpo: tiene que ser texto")
        lineas = [_validar_texto("cuerpo", linea, 300) for linea in self.cuerpo.splitlines()[:40]]
        object.__setattr__(self, "cuerpo", "\n".join(lineas))
        object.__setattr__(self, "clave", _validar_texto("clave", self.clave, 200))
        grupo = _validar_texto("grupo", self.grupo, 200) or self.tipo
        if grupo != self.tipo and not grupo.startswith(self.tipo + ":"):
            raise ContratoRoto(f"grupo de cupo de otro tipo: {grupo!r}")
        object.__setattr__(self, "grupo", grupo)
        if type(self.repetir) is not int or not 0 <= self.repetir <= MAXIMO_REPETIR:
            raise ContratoRoto(f"repetir: segundos entre 0 y {MAXIMO_REPETIR}")


@dataclass(frozen=True)
class Contexto:
    """Lo que un módulo puede pedir del mundo. Es lo único que cambia en las pruebas."""

    ahora: Callable[[], datetime]
    pais: Callable[[str], str]                # IP -> código de país; la IP no sale de la fuente (R16)
    usuario_existe: Callable[[str], bool]     # para R8
    nombre_pais: Callable[[str], str] = lambda codigo: codigo
    # ADR 0020. recientes: los eventos de RECIENTES de la última hora, de pasadas anteriores, de más viejo a más
    # nuevo (los de la pasada en curso llegan como siempre). conectados: las sesiones abiertas según el último lote,
    # cada una {usuario, servicio, clase, desde}; None si no se sabe. arranque: cuándo arrancó el servidor.
    recientes: "tuple[Evento, ...]" = ()
    conectados: "tuple[Mapping[str, str], ...] | None" = None
    arranque: "datetime | None" = None
    # Las cuentas con las que corre el servidor web, según atalaya-procesos (ADR 0023). Vacío si no hay o no se sabe.
    usuarios_web: "frozenset[str]" = frozenset()
    # El número de una cuenta, para comprobar que un registro lo escribió ella (ADR 0023); None si no existe.
    uid_de: "Callable[[str], int | None]" = lambda nombre: None
