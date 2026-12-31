"""Una pasada del envío (ADR 0021): leer lo que espera, redactarlo, mandarlo y, solo entonces, borrarlo.

- Lo aceptado por el servidor se apunta antes de borrarlo: si la pasada se corta en medio, no se repite.
- Si falla, se reintenta a los 2, 4, 8… minutos, como mucho cada hora. Nada se borra sin haber salido.
- Tras 10 correos en una hora, sale uno cada 15 minutos con todo lo que espere. Nada se tira.
- Un mensaje de prueba («atalaya probar-correo») no espera a nada, y si no sale no se queda en la cola. Una por pasada
  y 10 por hora: un analizador comprometido no puede gastar la cuenta de correo con ellas.
- El fallo se apunta antes de conectar: si systemd mata la pasada a medias, la espera y el motivo ya están.
- Si el proveedor rechaza el texto, sale sin él y el texto se guarda en el servidor. Si no, quien pudiera meter en un
  aviso algo que parezca correo basura (el nombre de un fichero) callaría todos los demás.
"""

import contextlib
import dataclasses
import errno
import fcntl
import os
import pwd
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterator

from atalaya.nucleo import config, esquema, mensajes, modulos
from atalaya.nucleo.ficheros import (
    FicheroInseguro, abrir_carpeta_sin_enlaces, comprobar_carpetas, escribir_atomico,
)
from atalaya.salidas.correo import NoEnviado

from . import buzon, redactar
from . import estado as estados

CARPETA_CONFIG = "/etc/atalaya"
ANALIZADOR = "atalaya"
VIEJO = timedelta(days=1)
ESPERA_MAXIMA = 60       # minutos entre reintentos
CORREOS_POR_HORA = 10
PRUEBAS_POR_HORA = 10
DESPEDIDAS_POR_HORA = 10  # la guardia (ADR 0022)
MAXIMO_RECHAZADOS = 20   # textos que el proveedor no quiso, guardados en envio/rechazados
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
    with _abierta(carpeta_config, datos, clave, activa, ahora, dueno_config, hasta, enviar, 0) as (envio, solo):
        # Si la despedida está en marcha, ella lleva también lo que espera.
        return envio.hacer(_dueno(dueno_mensajes)) if solo else Resumen()


def despedir(motivo: str, temporizadores: "tuple[str, ...]", carpeta_config: str, datos: str, clave: str, *,
             ahora: "datetime | None" = None, dueno_config: int = 0, hasta: str = "/",
             dueno_mensajes: "int | None" = None, enviar: "Callable | None" = None, espera: float = 0) -> Resumen:
    """El correo de la guardia y, detrás, lo que esperaba (ADR 0022). Lanza lo mismo que «pasada»."""
    ahora = ahora or datetime.now(timezone.utc).astimezone()
    activa = leer_config(carpeta_config, dueno_config, hasta)
    if activa is None:
        return Resumen()
    general = _validada(carpeta_config, dueno_config, hasta, None)[0]["atalaya"]
    with _abierta(carpeta_config, datos, clave, activa, ahora, dueno_config, hasta, enviar, espera,
                 True) as (envio, solo):
        correo = None
        if motivo == "parada" or general["avisar_reinicio"]:
            correo = redactar.despedida(motivo, temporizadores, envio.servidor, ahora)
        if (correo is None or envio.despedida(correo)) and solo and envio.salida_fd is not None:
            envio.sin_freno = True
            envio.hacer(_dueno(dueno_mensajes))
        return envio.resumen


def _dueno(dueno_mensajes: "int | None") -> int:
    return pwd.getpwnam(ANALIZADOR).pw_uid if dueno_mensajes is None else dueno_mensajes


@contextlib.contextmanager
def _cerrojo(carpeta_fd: int, espera: float) -> "Iterator[bool]":
    """Que el envío y la despedida no manden lo mismo a la vez. False si lo tiene el otro y no lo suelta en «espera»."""
    try:
        fd = os.open("cerrojo", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=carpeta_fd)
    except OSError as error:
        if error.errno not in (errno.ENOSPC, errno.EDQUOT):
            raise
        yield True  # con el disco lleno, mejor un correo repetido que ninguno
        return
    try:
        limite = time.monotonic() + espera
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                cogido = True
                break
            except BlockingIOError:
                if time.monotonic() >= limite:
                    cogido = False
                    break
                time.sleep(0.1)
        yield cogido
    finally:
        os.close(fd)


@contextlib.contextmanager
def _abierta(carpeta_config, datos, clave, activa, ahora, dueno_config, hasta, enviar,
             espera, sin_salida: bool = False) -> "Iterator[tuple[_Pasada, bool]]":
    """Las carpetas comprobadas, el cerrojo y la pasada lista. El segundo valor: si el cerrojo es nuestro.

    Con «sin_salida» se sigue aunque no se pueda abrir «salida», con salida_fd a None. Es del analizador: si alguien lo
    controla y la cierra, el correo de parada tiene que salir igual.
    """
    modulo, opciones = activa
    comprobar_carpetas(datos, dueno_config, hasta)
    propia = os.path.join(datos, "envio")
    fd = abrir_carpeta_sin_enlaces(propia)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise FicheroInseguro(f"{propia}: tiene que ser del usuario {os.getuid()} y 0700 "
                                  f"(es {info.st_uid}, {info.st_mode & 0o7777:04o})")
        try:
            salida_fd = abrir_carpeta_sin_enlaces(os.path.join(datos, "salida"))
        except (OSError, FicheroInseguro):
            if not sin_salida:
                raise
            salida_fd = None
        try:
            with _cerrojo(fd, espera) as cogido:
                # El nombre sale de la configuración y no del mensaje, porque va en el asunto.
                servidor = mensajes.nombre_servidor(leer_servidor(carpeta_config, dueno_config, hasta))
                envio = _Pasada(propia, salida_fd, ahora, modulo.nombre, servidor,
                                lambda correo: (enviar or modulo.funcion)(correo, opciones, clave))
                if salida_fd is None:
                    envio.resumen.problemas.append("no se han podido leer los avisos que esperaban")
                yield envio, cogido
        finally:
            if salida_fd is not None:
                os.close(salida_fd)
    finally:
        os.close(fd)


class _Pasada:
    def __init__(self, propia: str, salida_fd: "int | None", ahora: datetime, nombre: str, servidor: str,
                 enviar: Callable):
        self.propia, self.salida_fd, self.ahora, self.nombre, self.enviar = propia, salida_fd, ahora, nombre, enviar
        self.servidor = servidor
        self.segundos = int(ahora.timestamp())
        self.estado = estados.leer(propia)
        self.resumen = Resumen()
        self.sin_freno = False  # la despedida no espera a nada

    def guardar(self) -> None:
        """Con el disco lleno se sigue: lo mandado se borra igual, así que no se repite. Con otro error (un disco de solo
        lectura), se para antes de mandar: tampoco se podría borrar, y saldría el mismo correo cada minuto."""
        try:
            estados.guardar(self.propia, self.estado)
        except OSError as error:
            if error.errno not in (errno.ENOSPC, errno.EDQUOT):
                raise
            problema = "no hay sitio en el disco para el estado del envío"
            if problema not in self.resumen.problemas:
                self.resumen.problemas.append(problema)

    def hacer(self, dueno: int) -> Resumen:
        validos, malos = buzon.leer(self.salida_fd, dueno)
        ya = [n for n in validos if n in self.estado["mandados"]]
        esperan = {n: dataclasses.replace(m, servidor=self.servidor) for n, m in validos.items() if n not in ya}
        self.estado["descartados"] = min(self.estado["descartados"] + len(malos), estados.MAXIMO_LISTA)
        self.guardar()  # antes de borrar los malos: si no, no los contaría nadie. Y antes de mandar nada
        buzon.borrar(self.salida_fd, ya + malos)

        bien = self._probar({n: m for n, m in esperan.items() if m.clase == "prueba"})
        resto = {n: m for n, m in esperan.items() if m.clase != "prueba"}
        if bien and resto:
            for correo in self._redactar(resto):
                if not (self._toca() and self._mandar(correo)):
                    break
        quedan = set(os.listdir(self.salida_fd))
        self.estado["mandados"] = [n for n in self.estado["mandados"] if n in quedan][-estados.MAXIMO_LISTA:]
        self.guardar()
        self.resumen.esperan = sum(1 for n in resto if n in quedan and n not in self.estado["mandados"])
        return self.resumen

    def _probar(self, pruebas: dict) -> bool:
        """Como mucho una prueba. False si no ha salido: lo demás tampoco saldría."""
        if not pruebas:
            return True
        intentos = [t for t in self.estado["intentos"] if 0 <= self.segundos - t < 3600]
        if len(intentos) >= PRUEBAS_POR_HORA:
            self.estado["error"] = f"demasiadas pruebas: como mucho, {PRUEBAS_POR_HORA} por hora"
            self.resumen.problemas.append(self.estado["error"])
            buzon.borrar(self.salida_fd, pruebas)
            return True
        self.estado["intentos"] = [*intentos, self.segundos]
        nombre = min(pruebas)
        return self._mandar(redactar.redactar({nombre: pruebas[nombre]}, 0)[0], prueba=True)

    def despedida(self, correo: redactar.Envio) -> bool:
        """False si no ha salido: lo demás tampoco saldría. Pasado el tope no se manda, pero lo demás sí."""
        recientes = [t for t in self.estado["despedidas"] if 0 <= self.segundos - t < 3600]
        if len(recientes) >= DESPEDIDAS_POR_HORA:
            self.resumen.problemas.append(f"demasiadas despedidas: como mucho, {DESPEDIDAS_POR_HORA} por hora")
            return True
        self.estado["despedidas"] = [*recientes, self.segundos]
        return self._mandar(correo, prueba=True)  # como una prueba: si falla, no retrasa los avisos

    def _redactar(self, mensajes: dict) -> "list[redactar.Envio]":
        viejos = {} if self.estado["empezado"] else {
            n: m for n, m in mensajes.items() if m.momento < self.ahora - VIEJO}
        nuevos = {n: m for n, m in mensajes.items() if n not in viejos}
        descartados = self.estado["descartados"]
        if viejos:
            return [redactar.resumen(viejos, descartados)] + redactar.redactar(nuevos, 0)
        return redactar.redactar(nuevos, descartados)

    def _toca(self) -> bool:
        if self.sin_freno:
            return True
        # Un reintento a más de una hora vista es que el reloj ha vuelto atrás: no se le hace caso.
        if self.segundos < self.estado["proximo"] <= self.segundos + ESPERA_MAXIMA * 60:
            return False
        recientes = [t for t in self.estado["correos"] if 0 <= self.segundos - t < 3600]
        self.estado["correos"] = recientes
        return len(recientes) < CORREOS_POR_HORA or self.segundos - max(recientes) >= CON_FRENO

    def _intentar(self, correo: redactar.Envio) -> "tuple[str, bool, list[str]]":
        """El motivo si no ha salido, si lo que no gusta es el texto, y los destinatarios rechazados."""
        try:
            return "", False, list(self.enviar(correo) or ())
        except NoEnviado as error:
            return str(error), error.contenido, []
        except Exception as error:  # noqa: BLE001 - una salida de un tercero; su texto podría llevar la clave
            return f"la salida {self.nombre} ha fallado ({type(error).__name__})", False, []

    def _mandar(self, correo: redactar.Envio, prueba: bool = False) -> bool:
        estado = self.estado
        if not prueba:
            estado["fallos"] = min(estado["fallos"] + 1, 100)
            estado["proximo"] = self.segundos + 60 * min(2 ** estado["fallos"], ESPERA_MAXIMA)
        estado["error"] = "el envío se cortó a medias, sin respuesta del servidor de correo"
        self.guardar()
        motivo, del_texto, rechazados = self._intentar(correo)
        aviso = ""
        if motivo and del_texto and correo.sin_texto:
            self._guardar_texto(correo)
            aviso = f"{motivo}; ha salido sin el texto, que está en {os.path.join(self.propia, 'rechazados')}"
            motivo, _, rechazados = self._intentar(dataclasses.replace(correo, cuerpo=correo.sin_texto))
        if motivo:
            estado["error"] = motivo
            self.resumen.problemas.append(motivo)
            if prueba:
                buzon.borrar(self.salida_fd, correo.nombres)
            self.guardar()
            return False
        estado.update(fallos=0, proximo=0, ultimo=self.segundos, error=aviso)
        if rechazados:
            estado["error"] = "el servidor de correo no acepta a " + ", ".join(rechazados)
        if estado["error"]:
            self.resumen.problemas.append(estado["error"])
        if prueba:
            estado["pruebas"] = [*estado["pruebas"], *correo.nombres][-MAXIMO_RECHAZADOS:]
        else:
            # Sin texto no se ha podido decir cuántos se apartaron: lo dirá el siguiente.
            contados = 0 if aviso else correo.descartados
            estado.update(empezado=True, descartados=max(0, estado["descartados"] - contados))
        estado["correos"] = [*estado["correos"], self.segundos][-estados.MAXIMO_LISTA:]
        estado["mandados"] = [*estado["mandados"], *correo.nombres][-estados.MAXIMO_LISTA:]
        self.guardar()  # antes de borrar: si se corta aquí, la siguiente pasada sabe que ya salieron
        buzon.borrar(self.salida_fd, correo.nombres)
        self.resumen.correos += 1
        self.resumen.avisos += len(correo.nombres)
        return True

    def _guardar_texto(self, correo: redactar.Envio) -> None:
        """Lo que el proveedor no ha querido, para que no se pierda. Los más viejos dejan sitio."""
        carpeta = os.path.join(self.propia, "rechazados")
        try:
            os.makedirs(carpeta, 0o700, exist_ok=True)
            for viejo in sorted(os.listdir(carpeta))[: 1 - MAXIMO_RECHAZADOS]:
                os.unlink(os.path.join(carpeta, viejo))
            nombre = f"{self.ahora.strftime('%Y%m%dT%H%M%S')}-{min(correo.nombres)[-21:-5]}.txt"
            escribir_atomico(os.path.join(carpeta, nombre), f"{correo.asunto}\n\n{correo.cuerpo}".encode(), 0o600)
        except OSError:
            self.resumen.problemas.append("no se ha podido guardar el texto rechazado")
