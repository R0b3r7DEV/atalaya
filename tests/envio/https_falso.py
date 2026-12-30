"""Un servicio de latidos de mentira, con su certificado, para las pruebas (ADR 0022)."""

import http.server
import os
import ssl
import threading


class HttpsFalso:
    """Contesta siempre lo mismo y apunta lo que le piden."""

    def __init__(self, carpeta: str, estado: int = 200, cuerpo: bytes = b"OK", cabeceras: "dict | None" = None,
                 certificado: str = "bueno", callado: bool = False):
        self.visitas: "list[tuple[str, str, dict]]" = []
        self.escritos = 0
        falso, self.parar = self, threading.Event()

        class Respuesta(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                falso.visitas.append((self.command, self.path, dict(self.headers)))
                if callado:
                    falso.parar.wait(10)
                    return
                self.send_response(estado)
                for nombre, valor in (cabeceras or {}).items():
                    self.send_header(nombre, valor)
                self.send_header("Content-Length", str(len(cuerpo)))
                self.end_headers()
                try:
                    for i in range(0, len(cuerpo), 65536):
                        self.wfile.write(cuerpo[i:i + 65536])
                        falso.escritos += 65536
                except OSError:
                    pass  # el otro lado ha dejado de leer

            def log_message(self, *_: object) -> None:
                pass

        class Servidor(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, *_: object) -> None:
                pass  # un cliente que no se fía del certificado corta: es lo que se prueba

        contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        contexto.load_cert_chain(os.path.join(carpeta, f"{certificado}.pem"), os.path.join(carpeta, f"{certificado}.key"))
        self.servidor = Servidor(("127.0.0.1", 0), Respuesta)
        self.servidor.socket = contexto.wrap_socket(self.servidor.socket, server_side=True, do_handshake_on_connect=False)
        self.puerto = self.servidor.server_address[1]
        threading.Thread(target=self.servidor.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def cerrar(self) -> None:
        self.parar.set()
        self.servidor.shutdown()
        self.servidor.server_close()
