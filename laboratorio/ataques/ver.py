"""Lo que ha dejado Atalaya en un servidor del laboratorio, para la batería de ataques (ADR 0016).

Lo lanza ataques.sh por SSH, como el usuario atalaya (setpriv), con el código por la entrada estándar:

    python3 -I - mensajes DESDE   los mensajes de la salida desde DESDE (segundos desde 1970), uno por línea
    python3 -I - contadores       los contadores de hoy del estado del analizador, en JSON

Cada mensaje sale como «clase gravedad tipo segundos ip título», separado por tabuladores. «ip» es 1 si el título o
el cuerpo llevan algo con forma de IP (no debería pasar nunca, R16). No escribe nada.
"""

import json
import os
import sys
from datetime import datetime

from atalaya.nucleo.contratos import contiene_ip

DATOS = "/var/lib/atalaya"


def mensajes(desde: float) -> None:
    carpeta = os.path.join(DATOS, "salida")
    for nombre in sorted(os.listdir(carpeta)):
        if not nombre.startswith("aviso-") or not nombre.endswith(".json"):
            continue
        with open(os.path.join(carpeta, nombre), encoding="utf-8") as fichero:
            mensaje = json.load(fichero)
        momento = datetime.fromisoformat(mensaje["momento"]).timestamp()
        if momento < desde:
            continue
        ip = int(contiene_ip(mensaje["titulo"]) or contiene_ip(mensaje["cuerpo"]))
        campos = (mensaje["clase"], mensaje["gravedad"], mensaje["tipo"], str(int(momento)), str(ip),
                  mensaje["titulo"].replace("\t", " "))
        print("\t".join(campos))


def contadores() -> None:
    with open(os.path.join(DATOS, "analizador", "estado.json"), encoding="utf-8") as fichero:
        estado = json.load(fichero)
    dia = estado["dias"].get(datetime.now().astimezone().date().isoformat(), {})
    print(json.dumps({
        "ssh_fallos": dia.get("ssh_fallos", 0),
        "inexistentes": dia.get("inexistentes", 0),
        "baneos": sum(dia.get("baneos", {}).values()),
        "paquetes": sum(dia.get("paquetes", {}).values()),
        "entradas_ssh": len(dia.get("entradas", [])),
        "ultima_entrada": int(max((datetime.fromisoformat(e[1]).timestamp() for e in estado["eventos_recientes"]
                                   if e[0] == "ssh.entrada"), default=0)),
        "pasadas": dia.get("pasadas", 0),
        "enviados": dia.get("enviados", {}),      # avisos dejados hoy, por tipo (el cupo es por tipo y día)
        "frenados": dia.get("frenados", {}),      # avisos callados hoy por el cupo, por tipo
        "repetidos": dia.get("repetidos", 0),     # avisos callados hoy por repetirse en menos de repetir_tras
    }, sort_keys=True))


if __name__ == "__main__":
    if sys.argv[1:2] == ["mensajes"]:
        mensajes(float(sys.argv[2]))
    elif sys.argv[1:2] == ["contadores"]:
        contadores()
    else:
        sys.exit("uso: ver.py mensajes DESDE | contadores")
