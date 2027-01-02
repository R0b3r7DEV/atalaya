"""El parte diario y el informe semanal (R7, R23, ADR 0007).

El parte dice qué ha pasado el día anterior y si Atalaya ha funcionado; es también el latido: si un día no llega, el
analizador no está funcionando. El informe semanal junta los siete días de la semana anterior y añade cómo fue cada
uno, para ver de un vistazo si algo ha cambiado. Los dos salen del estado, que no tiene IPs, y pasan por el contrato
Aviso como cualquier otro mensaje.
"""

from datetime import date, datetime

from atalaya.nucleo import paises
from atalaya.nucleo.contratos import Aviso, Gravedad
from atalaya.nucleo.subidas import volumen_corto

from . import estado as estados
from . import foto as fotos

NOMBRES = {
    "ssh.entrada": "entradas por SSH", "ssh.fallo": "intentos fallidos de SSH",
    "sistema.fichero": "cambios en ficheros vigilados", "sistema.usuario": "cambios de usuarios",
    "sistema.grupo": "cambios en sudo, admin o wheel", "sistema.clave": "cambios en claves de SSH",
    "sistema.puerto": "cambios de puertos", "sistema.nftables": "cambios en nftables",
    "sistema.docker": "cambios de Docker en el cortafuegos",
    "fail2ban.baneo": "baneos de fail2ban", "fail2ban.estado": "arranques y paradas de fail2ban",
    "sudo.fallo": "intentos fallidos de sudo o su",
    "web.proceso": "programas raros dentro de la web", "web.conexion": "conexiones raras de la web",
    "web.fichero": "ficheros raros en las subidas de la web",
    "nftables.paquete": "paquetes apuntados por nftables",
    "recursos.disco": "medidas de los discos", "recursos.carga": "medidas de la carga",
    "sistema.actualizaciones": "comprobaciones de si el servidor está al día",
    "sistema.servicios_viejos": "comprobaciones de servicios con librerías viejas",
    "sistema.sin_vigilar": "software que apt no actualiza",
    "sistema.sin_vigilar_resumen": "búsquedas de software que apt no actualiza",
}
DIAS_SEMANA = ("lun", "mar", "mié", "jue", "vie", "sáb", "dom")
PASADAS_DIA = 24 * 3600 // 61  # el temporizador del analizador: un minuto y hasta un segundo de margen
MAXIMO_LINEAS = 40          # las del contrato Aviso
MAXIMOS = ("carga_max", "discos")  # en el informe semanal, el más alto de la semana, no la suma


def _lista(contador: dict, cuantos: int = 5) -> str:
    return ", ".join(f"{clave} ({n})" for clave, n in sorted(contador.items(), key=lambda x: (-x[1], x[0]))[:cuantos])


def juntar(dias: "list[dict]") -> dict:
    """Suma varios días del estado en uno (para el informe semanal)."""
    total = estados.dia({"dias": {}}, "total")
    for dia in dias:
        for clave, valor in dia.items():
            if clave == "carga_max":
                total[clave] = max(total[clave], valor)
            elif clave in ("actualizaciones", "servicios_viejos", "sin_vigilar"):
                if valor:
                    total[clave] = dict(valor)  # lo último que se supo
            elif clave == "subidas":
                if valor:
                    de_volumenes = {**_ya_estaban(total[clave]), **_ya_estaban(valor)}
                    total[clave] = {**valor, "nuevos": _numero(total[clave], "nuevos") + _numero(valor, "nuevos"),
                                    **({"ya_estaban": de_volumenes} if de_volumenes else {})}
            elif clave == "vigila_desde_hoy":
                total[clave].extend(v for v in valor if v not in total[clave])
            elif clave == "discos":
                for punto, uso in valor.items():
                    total[clave][punto] = max(total[clave].get(punto, 0), uso)
            elif isinstance(valor, int):
                total[clave] += valor
            elif isinstance(valor, dict):
                for nombre, n in valor.items():
                    estados.sumar(total[clave], nombre, n)
            elif isinstance(valor, list):
                total[clave].extend(valor)
    return total


def _numero(datos: dict, clave: str) -> int:
    return datos[clave] if type(datos.get(clave)) is int else 0


def _ya_estaban(datos: dict) -> "dict[str, int]":
    """Los ficheros que ya había en cada volumen de Docker nuevo (ADR 0024)."""
    crudo = datos.get("ya_estaban")
    return {v: n for v, n in crudo.items() if type(n) is int} if isinstance(crudo, dict) else {}


def subidas(datos: dict, cuando: str) -> "str | None":
    """La línea de las carpetas de subidas (ADR 0023); None si no hay ninguna web."""
    carpetas, ficheros, nuevos = (_numero(datos, c) for c in ("carpetas", "ficheros", "nuevos"))
    sin_ver = [str(r) for r in datos["sin_ver"]] if isinstance(datos.get("sin_ver"), list) else []
    if not carpetas and not sin_ver:
        return None
    linea = f"Subidas de la web: {carpetas} {'carpeta vigilada' if carpetas == 1 else 'carpetas vigiladas'}; "
    if ficheros or nuevos:
        linea += (f"{ficheros} {'fichero que puede' if ficheros == 1 else 'ficheros que pueden'} ejecutar código, "
                  f"{nuevos or 'ninguno'} {'nuevo' if nuevos < 2 else 'nuevos'} {cuando}.")
    else:
        linea += "ningún fichero que pueda ejecutar código."
    if datos.get("parcial"):
        linea += " Son demasiadas y no se ha llegado a mirar todo."
    de_volumenes = _ya_estaban(datos)
    if de_volumenes:
        cuantos, nombres = sum(de_volumenes.values()), [volumen_corto(v) for v in de_volumenes]
        mas = f" y {len(nombres) - 3} más" if len(nombres) > 3 else ""
        linea += (f" {cuantos} {'fichero ya estaba' if cuantos == 1 else 'ficheros ya estaban'} en "
                  f"{'el volumen nuevo' if len(nombres) == 1 else 'los volúmenes nuevos'} {', '.join(nombres[:3])}{mas}.")
    if sin_ver:
        linea += f" Sin permiso para mirar en: {', '.join(sin_ver)}."
    return linea


def _dias(n) -> str:
    return "1 día" if n == 1 else f"{n} días"


def al_dia(datos: dict, servicios: "dict | None" = None) -> "str | None":
    """Una línea con si el servidor está al día (ADR 0018), o None si no se ha mirado."""
    if not datos and not servicios:
        return None
    partes = []
    seguridad = datos.get("seguridad")
    if isinstance(seguridad, int):
        if seguridad:
            dias = datos.get("seguridad_dias", 0)
            cuantos = "1 parche" if seguridad == 1 else f"{seguridad} parches"
            partes.append(f"{cuantos} de seguridad sin instalar (desde hace {_dias(dias)})")
        else:
            partes.append("sin parches de seguridad pendientes")
        if datos.get("otras"):
            otras = datos["otras"]
            partes.append("1 actualización más" if otras == 1 else f"{otras} actualizaciones más")
    lista = datos.get("lista_dias")
    if lista == -1:
        partes.append("sin fuente de parches de seguridad")
    elif isinstance(lista, int):
        partes.append("lista de seguridad de hoy" if lista == 0 else f"lista de seguridad de hace {_dias(lista)}")
    automaticas = {"activas": "automáticas activas", "apagadas": "automáticas apagadas",
                   "sin-instalar": "sin actualizaciones automáticas"}.get(str(datos.get("automaticas")))
    if automaticas:
        partes.append(automaticas)
    if isinstance(datos.get("reinicio_dias"), int):
        partes.append(f"reinicio pendiente desde hace {_dias(datos['reinicio_dias'])}")
    if datos.get("soporte"):
        partes.append(f"{datos.get('sistema') or 'sistema'} con soporte hasta el {datos['soporte']}")
    if servicios and servicios.get("cuantos"):
        partes.append(f"servicios con librerías viejas: {servicios.get('servicios', '?')}")
    elif servicios:
        partes.append("ningún servicio con librerías viejas")
    return "Al día: " + "; ".join(partes) + "." if partes else None


def sin_vigilar(datos: dict) -> "str | None":
    """La línea del software que apt no actualiza (ADR 0019); None si ese día no se ha buscado."""
    if not isinstance(datos, dict) or not isinstance(datos.get("cuantas"), int):
        return None
    from atalaya.reglas.sin_vigilar import resumen_corto

    lista = [c for c in datos.get("lista", []) if isinstance(c, dict)]
    return f"Sin vigilar por apt: {resumen_corto(lista, datos['cuantas'])}."


def _cuerpo(dia: dict, ultima_foto: "datetime | None", cupo: int, nombre_pais, pasadas_esperadas: int,
            por_dia: "list[str] | None" = None) -> str:
    lineas = []
    entradas = dia["entradas"]
    lineas.append(
        f"SSH: {dia['ssh_fallos']} intentos fallidos ({dia['inexistentes']} con cuentas que no existen) "
        f"y {dia['eventos'].get('ssh.entrada', 0)} entradas."
    )
    if dia["usuarios"]:
        lineas.append("  Cuentas que existen más probadas: " + _lista(dia["usuarios"]) + ".")
    if por_dia is None:  # en el parte diario, cada entrada; en el semanal no caben
        for entrada in entradas[:8]:
            desde = nombre_pais(entrada["pais"])
            lineas.append(f"  {entrada['hora']} entra {entrada['usuario']} ({entrada['metodo']}) desde {desde}")
        if len(entradas) > 8:
            lineas.append(f"  Y {len(entradas) - 8} entradas más.")
    elif entradas:
        quien: dict[str, int] = {}
        for entrada in entradas:
            estados.sumar(quien, f"{entrada['usuario']} desde {nombre_pais(entrada['pais'])}")
        lineas.append("  Quién ha entrado: " + _lista(quien) + ".")
    if dia["paises"]:
        nombres: dict[str, int] = {}
        for codigo, n in dia["paises"].items():
            estados.sumar(nombres, nombre_pais(codigo), n)
        lineas.append("Países que más lo han intentado: " + _lista(nombres) + ".")
    if dia["baneos"]:
        lineas.append(f"fail2ban: {sum(dia['baneos'].values())} baneos nuevos (" + _lista(dia["baneos"]) + ").")
        baneados: dict[str, int] = {}
        for codigo, n in dia["paises_baneos"].items():
            estados.sumar(baneados, nombre_pais(codigo), n)
        lineas.append("  Países más baneados: " + _lista(baneados) + ".")
    if dia["paquetes"]:
        # «apuntados»: los que la regla «log» del administrador apunta, con su límite de ritmo (ADR 0010).
        lineas.append(f"nftables: {sum(dia['paquetes'].values())} paquetes apuntados. Puertos más probados: "
                      + _lista(dia["paquetes"]) + ".")
        origen: dict[str, int] = {}
        for codigo, n in dia["paises_paquetes"].items():
            estados.sumar(origen, nombre_pais(codigo), n)
        lineas.append("  Desde: " + _lista(origen) + ".")
    if dia["eventos"].get("recursos.carga") or dia["discos"]:
        discos = ", ".join(f"{punto} {uso} %" for punto, uso in
                           sorted(dia["discos"].items(), key=lambda x: (-x[1], x[0]))[:5])
        lineas.append(f"Recursos: carga más alta, {dia['carga_max']} % de los núcleos (media de 15 minutos)."
                      + (f" Discos, lo más lleno: {discos}." if discos else ""))
    nuevos = [fotos.NOMBRES_SITIOS[s] for s in dia["vigila_desde_hoy"] if s in fotos.NOMBRES_SITIOS]
    if nuevos:
        lineas.append("Atalaya vigila desde hoy: " + ", ".join(nuevos) + ".")
    for linea in (al_dia(dia["actualizaciones"], dia["servicios_viejos"]), sin_vigilar(dia["sin_vigilar"]),
                  subidas(dia["subidas"], "ese día" if por_dia is None else "esa semana")):
        if linea:
            lineas.append(linea)
    propios = ("ssh.entrada", "ssh.fallo", "fail2ban.baneo", "nftables.paquete", "recursos.disco", "recursos.carga",
               "sistema.actualizaciones", "sistema.servicios_viejos", "sistema.sin_vigilar",
               "sistema.sin_vigilar_resumen", "web.fichero")
    otros = {NOMBRES.get(t, t): n for t, n in dia["eventos"].items() if t not in propios}
    if otros:
        lineas.append("Otros eventos: " + _lista(otros, 10) + ".")
    if por_dia:
        lineas.append("")
        lineas.append("Día a día:")
        lineas.extend(por_dia)
    lineas.append("")
    lineas.append(f"Avisos mandados: {sum(dia['enviados'].values())}.")
    if por_dia is None:
        for aviso in dia["avisos"][:10]:
            lineas.append(f"  {aviso['hora']} {aviso['titulo']}")
        if len(dia["avisos"]) > 10:
            lineas.append(f"  Y {len(dia['avisos']) - 10} más.")
    elif dia["enviados"]:
        lineas.append("  Por tipo: " + _lista(dia["enviados"], 10) + ".")
    if dia["repetidos"]:
        lineas.append(f"Avisos repetidos que no se volvieron a mandar: {dia['repetidos']}.")
    if dia["frenados"]:
        cupo_texto = f"Frenados por el cupo diario ({cupo} avisos urgentes de cada tipo o fichero): "
        lineas.append(cupo_texto + _lista(dia["frenados"], 10) + ".")
    if dia["sin_enviar"]:
        lineas.append(f"No se pudieron dejar para el envío (estaba lleno): {dia['sin_enviar']}.")
    if dia["en_parte"]:
        lineas.append("Solo para el parte: " + _lista(dia["en_parte"], 10) + ".")
    if dia["problemas"]:
        lineas.append("")
        lineas.append(f"Problemas: {len(dia['problemas'])}.")
        lineas.extend(f"  - {problema}" for problema in dia["problemas"][:5])
    lineas.append("")
    salud = "funcionando" if dia["pasadas"] >= pasadas_esperadas * 0.9 else "con huecos: revisa el servidor"
    lineas.append(f"Atalaya: {dia['pasadas']} revisiones ({salud}), {dia['lotes']} lotes del recolector.")
    if dia["descartes"]:
        lineas.append(f"  El recolector descartó registros por exceso {dia['descartes']} veces (¿una inundación?).")
    foto = ultima_foto.strftime("%Y-%m-%d %H:%M") if ultima_foto else "ninguna todavía"
    lineas.append(f"  Última foto del sistema: {foto}.")
    if dia["sin_paises"]:
        lineas.append(f"  Sin base de países en {dia['sin_paises']} revisiones: los países salen como desconocidos "
                      "(atalaya paises).")
    # La atribución de DB-IP (CC BY 4.0, ADR 0008) va siempre, aunque haya que cortar lo de antes.
    if len(lineas) > MAXIMO_LINEAS - 1:
        lineas = lineas[: MAXIMO_LINEAS - 2] + ["(Cortado: hay más en el servidor.)"]
    lineas.append(paises.ATRIBUCION)
    return "\n".join(lineas)


def crear(dia: dict, fecha: str, servidor: str, ultima_foto: "datetime | None", cupo: int,
          nombre_pais=paises.nombre) -> Aviso:
    return Aviso(
        tipo="atalaya.parte",
        gravedad=Gravedad.PARTE,
        titulo=f"Parte diario de {servidor} · {fecha}",
        cuerpo=_cuerpo(dia, ultima_foto, cupo, nombre_pais, PASADAS_DIA),
        clave=f"atalaya.parte:{fecha}",
    )


def semana_de(dia: date) -> str:
    """La semana ISO de un día, como «2026-S52»."""
    anio, semana, _ = dia.isocalendar()
    return f"{anio}-S{semana:02d}"


def crear_semanal(dias: "dict[str, dict]", fechas: "list[str]", servidor: str, ultima_foto: "datetime | None",
                  cupo: int, nombre_pais=paises.nombre) -> Aviso:
    """El informe de los siete días de «fechas» (de lunes a domingo). Un día sin datos cuenta como vacío."""
    vacio = estados.dia({"dias": {}}, "vacio")
    lista = [dias.get(fecha, vacio) for fecha in fechas]
    por_dia = []
    for fecha, dia in zip(fechas, lista):
        nombre = DIAS_SEMANA[date.fromisoformat(fecha).weekday()]
        por_dia.append(
            f"  {nombre} {fecha[8:10]}/{fecha[5:7]}: {dia['ssh_fallos']} intentos, "
            f"{sum(dia['baneos'].values())} baneos, {dia['eventos'].get('ssh.entrada', 0)} entradas, "
            f"{sum(dia['enviados'].values())} avisos, "
            f"{dia['pasadas']} revisiones"
        )
    semana = semana_de(date.fromisoformat(fechas[0]))
    return Aviso(
        tipo="atalaya.semanal",
        gravedad=Gravedad.PARTE,
        titulo=f"Informe semanal de {servidor} · {semana} ({fechas[0]} a {fechas[-1]})",
        cuerpo=_cuerpo(juntar(lista), ultima_foto, cupo, nombre_pais, PASADAS_DIA * len(fechas), por_dia),
        clave=f"atalaya.semanal:{semana}",
    )
