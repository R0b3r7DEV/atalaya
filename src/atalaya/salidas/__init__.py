"""Salidas: sacan los avisos del servidor. Corren solo en el proceso de envío, el único con la clave (ADR 0021, R14, R15).

Cada fichero es un módulo con API, NOMBRE, OPCIONES y enviar(envio, opciones, clave), que devuelve los destinatarios
rechazados o lanza una excepción si no ha salido. «envio» ya viene redactado (envio/redactar.py). El analizador también
los carga, para comprobar la configuración: nada de red al importarlos.
"""
