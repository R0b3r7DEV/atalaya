"""La salida de correo: SMTP con TLS, siempre (R14, R15, R17, ADR 0021).

- Puerto 465 (TLS desde el principio) o 587 (STARTTLS obligatorio). Si el TLS falla, no se manda: nunca en claro.
- El destinatario, el remitente y el servidor salen de la configuración, nunca del mensaje.
- Los errores llevan un texto de este fichero: ni la clave ni lo que conteste el servidor.

smtplib y ssl se importan dentro de las funciones: el analizador carga este fichero para comprobar la configuración, y
no puede tener cargado nada de red (R13).
"""

from typing import TYPE_CHECKING, Mapping

from atalaya.nucleo.config import Lista, Opcion, Texto
from atalaya.nucleo.contratos import API, contiene_ip  # noqa: F401 - API es del contrato

if TYPE_CHECKING:
    import ssl

    from atalaya.envio.redactar import Envio

NOMBRE = "correo"
PUERTOS = {465: "tls", 587: "starttls"}
TIEMPO = 30  # segundos para cada paso de la conversación
_PARTE = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMINIO = rf"{_PARTE}(?:\.{_PARTE}){{1,8}}"
_LOCAL = r"[A-Za-z0-9_%+-]+"  # entre puntos; ninguno al principio, al final ni dos seguidos
_DIRECCION = rf"(?=[^@]{{1,64}}@){_LOCAL}(?:\.{_LOCAL})*@{_DOMINIO}"


class _Servidor(Texto):
    def convertir(self, texto: str) -> str:
        if contiene_ip(super().convertir(texto)):
            raise ValueError("tiene que ser un nombre, no una IP: el certificado se comprueba con el nombre")
        return texto


class _Direcciones(Lista):
    def convertir(self, texto: str) -> tuple:
        valores = super().convertir(texto)
        if not valores:
            raise ValueError("hace falta al menos una dirección")
        return valores


_DIRECCION_DE_CORREO = Texto(254, _DIRECCION, "avisos@ejemplo.org")
OPCIONES = {
    "servidor": Opcion(_Servidor(260, _DOMINIO + ":(?:465|587)", "smtp.ejemplo.org:465"),
                       ayuda="Servidor de correo y puerto: 465 (TLS) o 587 (STARTTLS)."),
    "usuario": Opcion(Texto(200, r"[!-~]{1,200}"), ayuda="Usuario con el que se entra en el servidor de correo."),
    "de": Opcion(_DIRECCION_DE_CORREO, ayuda="Dirección desde la que salen los avisos."),
    "para": Opcion(_Direcciones(_DIRECCION_DE_CORREO, 5), ayuda="Quién los recibe: hasta 5, separadas por comas."),
}


class NoEnviado(Exception):
    """El correo no ha salido. El texto es fijo y se puede enseñar. «contenido»: lo que no gusta es el texto del correo,
    así que repetirlo igual no sirve."""

    def __init__(self, motivo: str, contenido: bool = False):
        super().__init__(motivo)
        self.contenido = contenido


def contexto_por_defecto() -> "ssl.SSLContext":
    import ssl

    contexto = ssl.create_default_context()  # comprueba el certificado con los del sistema, y el nombre
    contexto.minimum_version = ssl.TLSVersion.TLSv1_2
    return contexto


def _mensaje(envio: "Envio", de: str, para: "tuple[str, ...]", dominio: str):
    from email.message import EmailMessage
    from email.utils import formatdate, make_msgid

    mensaje = EmailMessage()
    mensaje["Subject"] = envio.asunto
    mensaje["From"] = f"Atalaya <{de}>"
    mensaje["To"] = ", ".join(para)
    mensaje["Date"] = formatdate(localtime=True)
    mensaje["Message-ID"] = make_msgid(domain=dominio)  # sin dominio, make_msgid pondría el nombre del servidor
    mensaje["Auto-Submitted"] = "auto-generated"  # que no contesten los «estoy de vacaciones»
    mensaje.set_content(envio.cuerpo, cte="quoted-printable")
    return mensaje


def _motivo(error: Exception) -> str:
    import smtplib
    import socket
    import ssl

    if isinstance(error, ssl.SSLCertVerificationError):
        return "el certificado del servidor de correo no vale"
    if isinstance(error, ssl.SSLError):
        return "el TLS con el servidor de correo ha fallado"
    if isinstance(error, smtplib.SMTPNotSupportedError):
        return "el servidor de correo no ofrece STARTTLS o no admite usuario y clave"
    if isinstance(error, smtplib.SMTPAuthenticationError):
        return "el servidor de correo no acepta el usuario o la clave"
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        return "el servidor de correo no acepta a los destinatarios"
    if isinstance(error, smtplib.SMTPResponseException) and type(error.smtp_code) is int:
        return f"el servidor de correo ha rechazado el correo (código {error.smtp_code})"
    if isinstance(error, socket.gaierror):
        return "no se encuentra el servidor de correo (DNS)"
    if isinstance(error, TimeoutError):
        return "el servidor de correo no contesta"
    return f"no se ha podido hablar con el servidor de correo ({type(error).__name__})"


def enviar(envio: "Envio", opciones: Mapping, clave: str, *,
           contexto_tls: "ssl.SSLContext | None" = None) -> "list[str]":
    """Manda el correo. Devuelve los destinatarios que el servidor no ha aceptado; si no sale, lanza NoEnviado."""
    import smtplib

    nombre, _, puerto = opciones["servidor"].rpartition(":")
    dominio = opciones["de"].rpartition("@")[2]
    mensaje = _mensaje(envio, opciones["de"], opciones["para"], dominio)
    conexion = None
    try:
        contexto = contexto_tls or contexto_por_defecto()
        # local_hostname: sin él, smtplib saludaría con el nombre o la IP del servidor.
        if PUERTOS[int(puerto)] == "tls":
            conexion = smtplib.SMTP_SSL(nombre, int(puerto), local_hostname=dominio, timeout=TIEMPO, context=contexto)
        else:
            conexion = smtplib.SMTP(nombre, int(puerto), local_hostname=dominio, timeout=TIEMPO)
            conexion.starttls(context=contexto)  # si no lo ofrece, lanza: no se sigue en claro
        conexion.login(opciones["usuario"], clave)
        rechazados = conexion.send_message(mensaje, opciones["de"], list(opciones["para"]))
    except (OSError, smtplib.SMTPException, ValueError) as error:
        motivo = _motivo(error)
        if conexion is not None:
            conexion.close()
        del_texto = isinstance(error, smtplib.SMTPDataError) and 500 <= error.smtp_code < 600
        raise NoEnviado(motivo, del_texto) from None
    try:
        conexion.quit()
    except (OSError, smtplib.SMTPException):
        conexion.close()  # el servidor ya lo había aceptado: que corte al despedirse da igual
    return sorted(rechazados)
