"""Fuentes: convierten las líneas de un formato de registro en Eventos (ADR 0004).

Cada fichero es un módulo con API, NOMBRE, OPCIONES y leer(lineas, opciones, contexto). Son las únicas piezas que
leen texto del atacante: lo leen por posición fija (R3) y no dejan ninguna IP en los eventos (R16).
"""
