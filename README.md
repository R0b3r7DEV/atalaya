# Atalaya

> **En desarrollo. Todavía no está listo para instalarse en un servidor de verdad.**

Atalaya vigila un servidor Linux y avisa en un lenguaje claro de lo que pasa: los ataques que se bloquean, los que
no, las claves nuevas, los cambios en quién puede ser administrador, una shell abierta desde la web, los puertos que se abren o un consumo de CPU
que huele a minero. Y, antes de que pase nada, si al servidor le faltan parches de seguridad, si hace falta
reiniciarlo o si su versión se queda sin soporte. Manda un aviso al momento si algo es grave, y un parte diario con
todo lo demás.

*Atalaya watches a Linux server and explains, in plain language, what is happening: blocked and unblocked attacks,
new SSH keys, admin changes, new open ports, missing security updates. Urgent alerts right away, a daily report for the rest. No IP address
ever leaves the server. Documentation in Spanish for now.*

## Para quién

Servidores pequeños que nadie vigila: el VPS de una pyme, de un autónomo o de una asociación, con una web y poco
más. Tienen como mucho fail2ban, que bloquea pero no cuenta nada. Los SIEM (Wazuh, Elastic) son demasiado para
ellos: necesitan otro servidor y alguien que sepa leerlos.

## Principios

- **Se instala con un paquete y no necesita nada más:** ni otro servidor, ni una base de datos, ni una cuenta en
  ningún sitio.
- **Ninguna IP sale del servidor.** El país se calcula en local (DB-IP Lite). El aviso dice «desde Rusia», no desde
  qué dirección.
- **Privilegios mínimos:** solo un recolector corto corre como root, y no interpreta nada. El análisis corre como un
  usuario sin privilegios y sin red. El correo lo manda otro usuario, el único que tiene la clave.
- **Pocos avisos y claros.** Si un aviso no sirve para actuar, va al parte, no al correo urgente.
- **Código abierto** (GPL-3.0): un programa que corre en tu servidor tiene que poder auditarse.

## Sistemas

Primero, Debian 12 y 13 y Ubuntu 24.04 y 26.04, con systemd. Python 3.11 o superior, solo la biblioteca estándar.

## Probarlo (solo en un servidor de pruebas)

Cada cambio en `main` deja el paquete `atalaya_*_all.deb` en los artefactos de la
[CI](https://github.com/R0b3r7DEV/atalaya/actions/workflows/ci.yml), con su procedencia firmada. Antes de instalarlo,
comprueba que lo ha construido la CI de este repositorio y no otra persona:

```sh
gh attestation verify atalaya_0.0.1_all.deb --repo R0b3r7DEV/atalaya
sudo apt install ./atalaya_0.0.1_all.deb
sudo atalaya comprobar
sudo atalaya simular
```

Para que los avisos salgan del servidor hace falta una cuenta de correo cualquiera: [cómo ponerla](docs/correo.md).
Y para enterarte de que Atalaya se ha parado o el servidor se ha caído: [el latido](docs/latido.md).
Si alguien entra por la web, avisa sin configurar nada: [qué ve y qué hacer](docs/web.md).

`comprobar` dice si está bien instalada. `simular` dice qué haría con lo de las últimas 24 horas: qué lee, qué reglas
aplica y qué avisos dejaría. Ninguna de las dos cambia nada.

`sudo apt purge atalaya` lo quita todo y deja el servidor como estaba. Ver el [ADR 0014](docs/adr/0014-paquete-deb.md).

## Origen

Nace del vigilante que se está poniendo en marcha en el servidor de [fireteanu.dev](https://fireteanu.dev): lo que
allí funcione y demuestre ser útil pasa aquí. Ver [el plan](docs/plan.md) y [las decisiones](docs/adr/).

## Licencia

[GPL-3.0](LICENSE). Datos de país: [DB-IP](https://db-ip.com), CC BY 4.0.
