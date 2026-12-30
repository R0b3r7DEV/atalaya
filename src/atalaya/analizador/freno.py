"""El freno de los avisos (R7, ADR 0007 y 0017): sin repetir el mismo aviso y con cupo diario por grupo.

- CRITICO: sin cupo, y no gasta el de nadie. El mismo aviso (misma clave) no se repite antes de «repetir»; se cuenta
  y el siguiente lo dice.
- URGENTE: igual, y además como mucho «cupo» al día de cada grupo (el tipo, o lo que diga el aviso: cada fichero, en
  los cambios de ficheros). Solo los URGENTE mandados gastan el cupo.
- PARTE: no se manda; solo cuenta en el parte diario.
- Un aviso con «repetir» (ADR 0018) dice cómo está algo, y la regla lo da en cada pasada: no se vuelve a mandar en
  esos segundos, ni se cuenta como repetido.
"""

import dataclasses
from datetime import datetime

from atalaya.nucleo.contratos import Aviso, Gravedad

from . import estado as estados


class Freno:
    def __init__(self, estado: dict, cupo: int, repetir: int, ahora: datetime):
        self.estado, self.cupo, self.repetir = estado, cupo, repetir
        self.ahora = ahora
        self.t = int(ahora.timestamp())
        self.hoy = estados.dia(estado, ahora.date().isoformat())

    def decidir(self, aviso: Aviso) -> "Aviso | None":
        """El aviso que hay que mandar (con las repeticiones contadas en el cuerpo) o None si se frena."""
        if aviso.gravedad is Gravedad.PARTE:
            estados.sumar(self.hoy["en_parte"], aviso.tipo)
            return None
        if aviso.repetir and self.t < self.estado["recordados"].get(aviso.clave, 0):
            return None
        anterior = self.estado["recientes"].get(aviso.clave)
        if anterior is not None and 0 <= self.t - anterior < self.repetir:
            estados.sumar(self.estado["repetidos"], aviso.clave)
            self.hoy["repetidos"] += 1
            return None
        if aviso.gravedad is Gravedad.URGENTE and self.hoy["urgentes"].get(self._grupo(aviso), 0) >= self.cupo:
            estados.sumar(self.hoy["frenados"], aviso.tipo)
            return None
        repetidos = self.estado["repetidos"].pop(aviso.clave, 0)
        if repetidos:
            veces = "1 vez" if repetidos == 1 else f"{repetidos} veces"
            extra = f"\nSe ha repetido {veces} desde el aviso anterior."
            aviso = dataclasses.replace(aviso, cuerpo=aviso.cuerpo + extra)
        return aviso

    def mandado(self, aviso: Aviso) -> None:
        self.estado["recientes"][aviso.clave] = self.t
        if aviso.repetir:
            self.estado["recordados"][aviso.clave] = self.t + aviso.repetir
        estados.sumar(self.hoy["enviados"], aviso.tipo)
        if aviso.gravedad is Gravedad.URGENTE:
            estados.sumar(self.hoy["urgentes"], self._grupo(aviso))
        if len(self.hoy["avisos"]) < estados.MAXIMO_AVISOS:
            self.hoy["avisos"].append(
                {"hora": self.ahora.strftime("%H:%M"), "gravedad": aviso.gravedad.value, "titulo": aviso.titulo}
            )

    def _grupo(self, aviso: Aviso) -> str:
        """El grupo del aviso; si ya hay demasiados grupos hoy (R6), el de su tipo, que no crece."""
        if aviso.grupo in self.hoy["urgentes"] or len(self.hoy["urgentes"]) < estados.MAXIMO_GRUPOS:
            return aviso.grupo
        return aviso.tipo

    def sin_sitio(self) -> None:
        self.hoy["sin_enviar"] += 1
