"""Un journalctl de mentira para las pruebas del recolector: imita --cursor-file, --lines=1 y --since.

Sin --cursor-file (como en `atalaya simular`) da todo y no deja ningún cursor.

Lee los registros de «registros.txt», al lado de este fichero, una por línea: «número<TAB>JSON». El cursor es el
número del último registro dado. Si existe «codigo», sale con ese código; si existe «lento», tarda.
Como el de verdad desde systemd 257, no admite --since con --cursor-file.
Si existe «systemd252», imita a Debian 12: con --cursor-file y nada que dar, sale con 1 sin escribir nada.
"""

import os
import sys
import time

AQUI = os.path.dirname(os.path.abspath(__file__))


def main() -> int:
    opciones = dict(a.split("=", 1) if "=" in a else (a, "") for a in sys.argv[1:])
    if "--since" in opciones and "--cursor-file" in opciones:  # como systemd 257 y 259 (252 y 255 lo admitían)
        sys.stderr.write("Please specify only one of --since=, --cursor=, --cursor-file=, and --after-cursor=.\n")
        return 1
    if os.path.exists(os.path.join(AQUI, "lento")):
        time.sleep(30)
    if os.path.exists(os.path.join(AQUI, "codigo")):
        sys.stderr.write("fallo de mentira\x1b[2J\n")
        with open(os.path.join(AQUI, "codigo")) as fichero:
            return int(fichero.read())
    with open(os.path.join(AQUI, "registros.txt"), encoding="utf-8") as fichero:
        registros = [(int(n), j) for n, j in (linea.rstrip("\n").split("\t", 1) for linea in fichero if linea.strip())]
    ruta_cursor = opciones.get("--cursor-file")
    if ruta_cursor and os.path.exists(ruta_cursor):
        with open(ruta_cursor) as fichero:
            desde = int(fichero.read())
        salida = [r for r in registros if r[0] > desde]
    elif "--lines" in opciones:
        salida = registros[-1:]
    else:  # --since: todo lo que hay (las pruebas no miran la hora)
        salida = registros
    if not registros and ruta_cursor and os.path.exists(os.path.join(AQUI, "systemd252")):
        return 1
    for _, texto in salida:
        sys.stdout.write(texto + "\n")
    if salida and ruta_cursor:
        with open(ruta_cursor, "w") as fichero:
            fichero.write(str(salida[-1][0]))
    with open(os.path.join(AQUI, "llamadas.txt"), "a") as fichero:
        fichero.write(" ".join(sys.argv[1:]) + "\n")
    return 0


sys.exit(main())
