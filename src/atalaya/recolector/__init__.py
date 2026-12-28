"""Recolector: corre como root y solo copia líneas y calcula huellas (ADR 0001, 0003 y 0004).

No es modular (R19): lo que vigila se describe con datos en [entrada.*]. No puede importar nada de
atalaya.fuentes, atalaya.reglas, atalaya.salidas ni el cargador de módulos; lo comprueba una prueba de contrato.
"""
