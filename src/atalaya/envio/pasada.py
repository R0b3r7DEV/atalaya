"""Una pasada del envío (ADR 0021): leer lo que espera, redactarlo, mandarlo y, solo entonces, borrarlo.

- Lo aceptado por el servidor se apunta antes de borrarlo: si la pasada se corta en medio, no se repite.
- Si falla, se reintenta a los 2, 4, 8… minutos, como mucho cada hora. Nada se borra sin haber salido.
- Tras 10 correos en una hora, sale uno cada 15 minutos con todo lo que espere. Nada se tira.
- Un mensaje de prueba («atalaya probar-correo») no espera a nada, y si no sale no se queda en la cola.
"""

import os
import pwd
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable

from atalaya.nucleo import config, esquema, modulos
from atalaya.nucleo.ficheros import FicheroInseguro, abrir_carpeta_sin_enlaces, comprobar_carpetas
from atalaya.salidas.correo import NoEnviado

from . import buzon, redactar
from . import estado as estados

CARPETA_CONFIG = "/etc/atalaya"
ANALIZADOR = "atalaya"
VIEJO = timedelta(days=1)
ESPERA_MAXIMA = 60       # minutos entre reintentos
CORREOS_POR_HORA = 10
CON_FRENO = 15 * 60      # segundos entre correos cuando ya han salido muchos


@dataclass
class Resumen:
    correos: int = 0
    avisos: int = 0      # mensajes que han salido
    esperan: int = 0
    problemas: "list[str]" = field(default_factory=list)


def _validada(carpeta_config: str, dueno: int, hasta: str, carpeta_modulos: "str | None"):
    if carpeta_modulos is None:
        carpeta_modulos = modulos.CARPETA_EXTERNOS if carpeta_config == CARPETA_CONFIG else os.path.join(
            carpeta_config, "modulos")
    capas = config.leer_capas(config.ficheros_de(carpeta_config), dueno, hasta)
    return config.validar(esquema.solo_envio(capas), esquema.crear_envio(carpeta_modulos, dueno, hasta)), carpeta_modulos


def leer_servidor(carpeta_config: str, dueno: int = 0, hasta: str = "/") -> str:
    """El nombre configurado para este servidor, o vacío. Lanza ErrorConfiguracion."""
    return _validada(carpeta_config, dueno, hasta, None)[0]["atalaya"]["servidor"]


def leer_config(carpeta_config: str, dueno: int = 0, hasta: str = "/",
                carpeta_modulos: "str | None" = None) -> "tuple[modulos.Modulo, dict] | None":
    """La salida activa y sus opciones, o None si no hay ninguna. Lanza ErrorConfiguracion."""
    cfg, carpeta_modulos = _validada(carpeta_config, dueno, hasta, carpeta_modulos)
    activas = {n: v for n, v in cfg.con_prefijo("salida").items() if v.pop("activa")}
    if len(activas) > 1:
        raise config.ErrorConfiguracion(["solo puede haber una salida activa: " + ", ".join(sorted(activas))])
    for nombre, opciones in activas.items():
        return modulos.buscar("salidas", nombre, carpeta_modulos, dueno, hasta), opciones
    return None


def pasada(carpeta_config: str, datos: str, clave: str, *, ahora: "datetime | None" = None, dueno_config: int = 0,
           hasta: str = "/", dueno_mensajes: "int | None" = None, enviar: "Callable | None" = None) -> Resumen:
    """Lanza ErrorConfiguracion si la configuración no vale y FicheroInseguro si las carpetas no son seguras."""
    ahora = ahora or datetime.now(timezone.utc).astimezone()
    activa = leer_config(carpeta_config, dueno_config, hasta)
    if activa is None:
        return Resumen()
    modulo, opciones = activa
    if dueno_mensajes is None:
        dueno_mensajes = pwd.getpwnam(ANALIZADOR).pw_uid
    comprobar_carpetas(datos, dueno_config, hasta)
    propia = os.path.join(datos, "envio")
    fd = abrir_carpeta_sin_enlaces(propia)
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise FicheroInseguro(f"{propia}: tiene que ser del usuario {os.getuid()} y 0700 "
                              f"(es {info.st_uid}, {info.st_mode & 0o7777:04o})")
    salida_fd = abrir_carpeta_sin_enlaces(os.path.join(datos, "salida"))
    try:
        envio = _Pasada(propia, salida_fd, ahora, modulo.nombre,
                        lambda correo: (enviar or modulo.funcion)(correo, opciones, clave))
        return envio.hacer(dueno_mensajes)
    finally:
        os.close(salida_fd)


class _Pasada:
    def __init__(self, propia: str, salida_fd: int, ahora: datetime, nombre: str, enviar: Callable):
        self.propia, self.salida_fd, self.ahora, self.nombre, self.enviar = propia, salida_fd, ahora, nombre, enviar
        self.segundos = int(ahora.timestamp())
        self.estado = estados.leer(propia)
        self.resumen = Resumen()

    def guardar(self) -> None:
        estados.guardar(self.propia, self.estado)

    def hacer(self, dueno: int) -> Resumen:
        validos, malos = buzon.leer(self.salida_fd, dueno)
        ya = [n for n in validos if n in self.estado["mandados"]]
        esperan = {n: m for n, m in validos.items() if n not in ya}
        if malos:
            self.estado["descartados"] = min(self.estado["descartados"] + len(malos), estados.MAXIMO_LISTA)
            self.guardar()  # antes de borrarlos: si no, no los contaría nadie
        buzon.borrar(self.salida_fd, ya + malos)

        bien = True
        for correo in redactar.redactar({n: m for n, m in esperan.items() if m.clase == "prueba"}, 0):
            bien = self._mandar(correo, prueba=True) and bien
        resto = {n: m for n, m in esperan.items() if m.clase != "prueba"}
        if bien and resto and self._toca():
            for correo in self._redactar(resto):
                if not self._mandar(correo):
                    break
        quedan = set(os.listdir(self.salida_fd))
        self.estado["mandados"] = [n for n in self.estado["mandados"] if n in quedan][-estados.MAXIMO_LISTA:]
        self.guardar()
        self.resumen.esperan = sum(1 for n in resto if n in quedan and n not in self.estado["mandados"])
        return self.resumen

    def _redactar(self, mensajes: dict) -> "list[redactar.Envio]":
        viejos = {} if self.estado["empezado"] else {
            n: m for n, m in mensajes.items() if m.momento < self.ahora - VIEJO}
        nuevos = {n: m for n, m in mensajes.items() if n not in viejos}
        return ([redactar.resumen(viejos)] if viejos else []) + redactar.redactar(nuevos, self.estado["descartados"])

    def _toca(self) -> bool:
        # Un reintento a más de una hora vista es que el reloj ha vuelto atrás: no se le hace caso.
        if self.segundos < self.estado["proximo"] <= self.segundos + ESPERA_MAXIMA * 60:
            return False
        recientes = [t for t in self.estado["correos"] if 0 <= self.segundos - t < 3600]
        self.estado["correos"] = recientes
        return len(recientes) < CORREOS_POR_HORA or self.segundos - max(recientes) >= CON_FRENO

    def _mandar(self, correo: redactar.Envio, prueba: bool = False) -> bool:
        estado = self.estado
        try:
            rechazados = self.enviar(correo)
        except NoEnviado as error:
            motivo = str(error)
        except Exception as error:  # noqa: BLE001 - una salida de un tercero; su texto podría llevar la clave
            motivo = f"la salida {self.nombre} ha fallado ({type(error).__name__})"
        else:
            motivo = ""
        if motivo:
            estado["error"] = motivo
            self.resumen.problemas.append(motivo)
            if prueba:
                buzon.borrar(self.salida_fd, correo.nombres)
            else:
                estado["fallos"] = min(estado["fallos"] + 1, 100)
                estado["proximo"] = self.segundos + 60 * min(2 ** estado["fallos"], ESPERA_MAXIMA)
            self.guardar()
            return False
        estado.update(fallos=0, proximo=0, ultimo=self.segundos, error="")
        if rechazados:
            estado["error"] = "el servidor de correo no acepta a " + ", ".join(rechazados)
            self.resumen.problemas.append(estado["error"])
        if prueba:
            estado["pruebas"] = list(correo.nombres)
        else:
            estado.update(empezado=True, descartados=0)
        estado["correos"] = [*estado["correos"], self.segundos][-estados.MAXIMO_LISTA:]
        estado["mandados"] = [*estado["mandados"], *correo.nombres][-estados.MAXIMO_LISTA:]
        self.guardar()  # antes de borrar: si se corta aquí, la siguiente pasada sabe que ya salieron
        buzon.borrar(self.salida_fd, correo.nombres)
        self.resumen.correos += 1
        self.resumen.avisos += len(correo.nombres)
        return True
