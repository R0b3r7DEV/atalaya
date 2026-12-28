# 0001. Base del proyecto

Fecha: 2026-12-28 · Estado: aceptada · Modificada por: [ADR 0003](0003-modelo-de-amenazas.md) (el envío, con su
propio usuario) y [ADR 0004](0004-arquitectura.md) (el recolector, en Python)

## Decisión

- **Sistemas:** Debian 12 y 13 y Ubuntu 24.04 y 26.04, con systemd, en amd64 y arm64. Nada más hasta que funcionen
  bien.
- **Lenguaje:** Python 3.11 o superior, **solo la biblioteca estándar**, también el recolector (ADR 0004). Bash, con
  ShellCheck, solo para los scripts del laboratorio y de la CI.
- **Tres piezas separadas**, como en el vigilante de fireteanu.dev (su ADR 0030):
  1. **Recolector**, como root, con el mínimo de capacidades y sin red. Solo copia líneas y calcula huellas; nunca
     interpreta el texto que controla el atacante. Lo deja en una carpeta compartida creando cada fichero en una
     carpeta suya y moviéndolo con un `rename` (nunca abre por nombre nada dentro de la compartida).
  2. **Analizador**, como el usuario de sistema `atalaya`, sin red y sin privilegios. Valida cada línea que lee,
     guarda el estado sin IP y escribe los avisos.
  3. **Envío**, como `atalaya-envio` (ADR 0003, R14), con red solo para el correo. No procesa texto del atacante:
     solo manda lo escrito.
- **Privacidad:** ninguna IP sale del servidor; el país se calcula en local con DB-IP Lite (CC BY 4.0). Atalaya no
  guarda IP: las que hay están en los registros del sistema, con su rotación.
- **Distribución:** paquete `.deb` firmado. Sin `curl | sudo bash`.
- **Licencia:** GPL-3.0. **Repositorio público** desde el primer día. Documentación en español.

## Por qué

- **Debian y Ubuntu** son la mayoría de los VPS pequeños. Acotar al principio hace posible probarlo todo de verdad.
- **Python y solo la biblioteca estándar:** viene instalado en todos esos sistemas, así que el paquete no arrastra
  dependencias. Cada dependencia en un programa que lee datos del atacante es superficie de ataque y una cadena de
  suministro más que vigilar. El vigilante de fireteanu.dev ya demostró que basta.
- **Separar las tres piezas** limita el daño de un fallo: el texto del atacante nunca está en un proceso con
  privilegios ni en el que tiene la clave del correo.
- **GPL-3.0 y público:** un programa que corre como root en tu servidor tiene que poder auditarse, y nadie puede
  cerrarlo y venderlo como suyo. Además, la CI de un repositorio público no gasta minutos.

## Alternativas descartadas

- **Go o Rust, un binario estático:** más fácil de distribuir fuera de Debian, pero el paquete `.deb` ya resuelve la
  instalación, y Python se puede auditar sin compilar. Se revisa si algún día hace falta otro sistema sin Python.
- **Dependencias de PyPI (pydantic, requests, un framework):** comodidad a cambio de superficie y de cadena de
  suministro. Lo que se necesita (JSON, `configparser`, `ipaddress`, `smtplib`) está en la biblioteca estándar.
- **Un agente que manda los registros a un servidor central:** es lo que hacen los SIEM y lo que este proyecto no
  quiere: otro servidor, y las IP fuera.
- **Instalar con `curl | sudo bash`:** se ejecuta como root algo que no se ha visto. El paquete se firma, se puede
  inspeccionar antes y se desinstala con `apt purge`.
- **Licencia MIT:** más simple, pero permite cerrar el código.

## Compromiso

- Solo Debian y Ubuntu al principio: quien use RHEL, Alpine o un sistema sin systemd tiene que esperar.
- Sin dependencias se escribe más código propio (por ejemplo, el formato de los registros). Se compensa con pruebas.
- El recolector corre como root. Es la pieza que más se revisa y la que menos crece.
