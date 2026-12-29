"""El parte diario (R7, R23, ADR 0007): qué ha pasado el día anterior y si Atalaya ha funcionado.

Es también el latido: si un día no llega, el analizador no está funcionando. Sale del estado, que no tiene IPs, y
pasa por el contrato Aviso como cualquier otro mensaje.
"""

from datetime import datetime

from atalaya.nucleo import paises
from atalaya.nucleo.contratos import Aviso, Gravedad

NOMBRES = {
    "ssh.entrada": "entradas por SSH", "ssh.fallo": "intentos fallidos de SSH",
    "sistema.fichero": "cambios en ficheros vigilados", "sistema.usuario": "cambios de usuarios",
    "sistema.grupo": "cambios en sudo, admin o wheel", "sistema.clave": "cambios en claves de SSH",
    "sistema.puerto": "cambios de puertos", "sistema.nftables": "cambios en nftables",
}
PASADAS_DIA = 24 * 60 // 2  # el temporizador del analizador va cada 2 minutos


def _lista(contador: dict, cuantos: int = 5) -> str:
    return ", ".join(f"{clave} ({n})" for clave, n in sorted(contador.items(), key=lambda x: (-x[1], x[0]))[:cuantos])


def crear(dia: dict, fecha: str, servidor: str, ultima_foto: "datetime | None", cupo: int,
          nombre_pais=paises.nombre) -> Aviso:
    lineas = []
    entradas = dia["entradas"]
    lineas.append(
        f"SSH: {dia['ssh_fallos']} intentos fallidos ({dia['inexistentes']} con cuentas que no existen) "
        f"y {dia['eventos'].get('ssh.entrada', 0)} entradas."
    )
    if dia["usuarios"]:
        lineas.append("  Cuentas que existen más probadas: " + _lista(dia["usuarios"]) + ".")
    for entrada in entradas[:8]:
        desde = nombre_pais(entrada["pais"])
        lineas.append(f"  {entrada['hora']} entra {entrada['usuario']} ({entrada['metodo']}) desde {desde}")
    if len(entradas) > 8:
        lineas.append(f"  Y {len(entradas) - 8} entradas más.")
    if dia["paises"]:
        nombres: dict[str, int] = {}
        for codigo, n in dia["paises"].items():
            nombres[nombre_pais(codigo)] = nombres.get(nombre_pais(codigo), 0) + n
        lineas.append("Países que más lo han intentado: " + _lista(nombres) + ".")
    otros = {NOMBRES.get(t, t): n for t, n in dia["eventos"].items() if t not in ("ssh.entrada", "ssh.fallo")}
    if otros:
        lineas.append("Otros eventos: " + _lista(otros, 10) + ".")
    lineas.append("")
    enviados = sum(dia["enviados"].values())
    lineas.append(f"Avisos mandados: {enviados}.")
    for aviso in dia["avisos"][:10]:
        lineas.append(f"  {aviso['hora']} {aviso['titulo']}")
    if len(dia["avisos"]) > 10:
        lineas.append(f"  Y {len(dia['avisos']) - 10} más.")
    if dia["repetidos"]:
        lineas.append(f"Avisos repetidos que no se volvieron a mandar: {dia['repetidos']}.")
    if dia["frenados"]:
        lineas.append(f"Frenados por el cupo de {cupo} al día de cada tipo: " + _lista(dia["frenados"], 10) + ".")
    if dia["sin_enviar"]:
        lineas.append(f"No se pudieron dejar para el envío (estaba lleno): {dia['sin_enviar']}.")
    if dia["en_parte"]:
        lineas.append("Solo para el parte: " + _lista(dia["en_parte"], 10) + ".")
    if dia["problemas"]:
        lineas.append("")
        lineas.append(f"Problemas: {len(dia['problemas'])}.")
        lineas.extend(f"  - {problema}" for problema in dia["problemas"][:5])
    lineas.append("")
    salud = "funcionando" if dia["pasadas"] >= PASADAS_DIA * 0.9 else "con huecos: revisa el servidor"
    lineas.append(f"Atalaya: {dia['pasadas']} revisiones ({salud}), {dia['lotes']} lotes del recolector.")
    if dia["descartes"]:
        lineas.append(f"  El recolector descartó registros por exceso {dia['descartes']} veces (¿una inundación?).")
    foto = ultima_foto.strftime("%Y-%m-%d %H:%M") if ultima_foto else "ninguna todavía"
    lineas.append(f"  Última foto del sistema: {foto}.")
    if dia["sin_paises"]:
        lineas.append(f"  Sin base de países en {dia['sin_paises']} revisiones: los países salen como desconocidos "
                      "(atalaya paises).")
    lineas.append(paises.ATRIBUCION)
    return Aviso(
        tipo="atalaya.parte",
        gravedad=Gravedad.PARTE,
        titulo=f"Parte diario de {servidor} · {fecha}",
        cuerpo="\n".join(lineas[:40]),
        clave=f"atalaya.parte:{fecha}",
    )
