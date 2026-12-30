"""Un servidor SMTP de mentira, con TLS, para probar el envío sin salir de la máquina."""

import base64
import os
import socket
import ssl
import subprocess
import threading


def certificados(carpeta: str) -> None:
    """Una autoridad de prueba y tres certificados: el bueno (localhost), el de otro nombre y el de otra autoridad."""
    def openssl(*argumentos: str) -> None:
        subprocess.run(["openssl", *argumentos], cwd=carpeta, check=True, capture_output=True, timeout=60)

    ec = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    for autoridad in ("ca", "otra"):
        openssl("req", "-x509", *ec, "-keyout", f"{autoridad}.key", "-out", f"{autoridad}.pem", "-days", "2",
                "-subj", f"/CN=Prueba {autoridad}", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for nombre, dominio, autoridad in (("bueno", "localhost", "ca"), ("otro_nombre", "smtp.ejemplo.org", "ca"),
                                       ("de_otra", "localhost", "otra")):
        openssl("req", *ec, "-keyout", f"{nombre}.key", "-out", f"{nombre}.csr", "-subj", f"/CN={dominio}")
        with open(os.path.join(carpeta, f"{nombre}.ext"), "w", encoding="ascii") as fichero:
            fichero.write(f"subjectAltName=DNS:{dominio}\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n"
                          "basicConstraints=critical,CA:false\n")
        openssl("x509", "-req", "-in", f"{nombre}.csr", "-CA", f"{autoridad}.pem", "-CAkey", f"{autoridad}.key",
                "-CAcreateserial", "-days", "2", "-extfile", f"{nombre}.ext", "-out", f"{nombre}.pem")


class SmtpFalso:
    """Atiende conexiones de una en una. Apunta el saludo, las autenticaciones y los correos que acepta."""

    def __init__(self, carpeta: str, certificado: str = "bueno", tls_directo: bool = True, starttls: bool = True,
                 rechaza_auth: bool = False, rechaza: "tuple[str, ...]" = (), corta_al_salir: bool = False,
                 rechaza_datos: bool = False):
        self.contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.contexto.load_cert_chain(os.path.join(carpeta, f"{certificado}.pem"),
                                      os.path.join(carpeta, f"{certificado}.key"))
        self.tls_directo, self.starttls, self.rechaza_auth = tls_directo, starttls, rechaza_auth
        self.rechaza, self.corta_al_salir, self.rechaza_datos = rechaza, corta_al_salir, rechaza_datos
        self.ehlo, self.autenticaciones, self.correos = "", [], []
        self.en_claro: "list[str]" = []  # las órdenes que llegan sin cifrar
        self.escucha = socket.create_server(("localhost", 0))
        self.puerto = self.escucha.getsockname()[1]
        self.hilo = threading.Thread(target=self._atender, daemon=True)
        self.hilo.start()

    def cerrar(self) -> None:
        try:
            self.escucha.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.escucha.close()
        self.hilo.join(5)

    def _atender(self) -> None:
        while True:
            try:
                conexion, _ = self.escucha.accept()
            except OSError:
                return
            conexion.settimeout(10)
            try:
                if self.tls_directo:
                    conexion = self.contexto.wrap_socket(conexion, server_side=True)
                self._hablar(conexion, self.tls_directo)
            except (OSError, ValueError):
                pass
            finally:
                conexion.close()

    def _hablar(self, conexion, cifrado: bool) -> None:
        fichero = conexion.makefile("rb")
        try:
            conexion.sendall(b"220 smtp de prueba\r\n")
            para: "list[str]" = []
            while linea := fichero.readline():
                orden = linea.decode("ascii").strip()
                verbo = orden.split(" ")[0].upper()
                if not cifrado:
                    self.en_claro.append(verbo)
                if verbo == "EHLO":
                    self.ehlo = orden[5:]
                    extra = b"250-STARTTLS\r\n" if self.starttls and not cifrado else b""
                    conexion.sendall(b"250-hola\r\n" + extra + b"250 AUTH PLAIN\r\n")
                elif verbo == "STARTTLS" and self.starttls:
                    conexion.sendall(b"220 adelante\r\n")
                    fichero.close()
                    conexion = self.contexto.wrap_socket(conexion, server_side=True)
                    fichero, cifrado = conexion.makefile("rb"), True
                elif verbo == "AUTH":
                    self.autenticaciones.append(base64.b64decode(orden.split(" ")[2]).decode())
                    conexion.sendall(b"535 no\r\n" if self.rechaza_auth else b"235 bien\r\n")
                elif verbo == "MAIL":
                    para = []
                    conexion.sendall(b"250 bien\r\n")
                elif verbo == "RCPT":
                    direccion = orden.split("<")[1].split(">")[0]
                    malo = direccion in self.rechaza
                    para += [] if malo else [direccion]
                    conexion.sendall(b"550 no existe\r\n" if malo else b"250 bien\r\n")
                elif verbo == "DATA":
                    conexion.sendall(b"354 adelante\r\n")
                    datos = b""
                    while (trozo := fichero.readline()) not in (b".\r\n", b""):
                        datos += trozo[1:] if trozo.startswith(b"..") else trozo
                    if self.rechaza_datos:
                        conexion.sendall(b"554 no lo quiero\r\n")
                    else:
                        self.correos.append((para, datos))
                        conexion.sendall(b"250 aceptado\r\n")
                elif verbo == "QUIT":
                    if not self.corta_al_salir:
                        conexion.sendall(b"221 adios\r\n")
                    return
                else:
                    conexion.sendall(b"250 bien\r\n")
        finally:
            fichero.close()
            conexion.close()
