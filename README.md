# Atalaya

[![CI](https://github.com/R0b3r7DEV/atalaya/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/R0b3r7DEV/atalaya/actions/workflows/ci.yml)
[![Licencia: GPL-3.0](https://img.shields.io/badge/licencia-GPL--3.0-blue)](LICENSE)

**Vigila un servidor Linux y te avisa por correo, en un lenguaje claro, cuando alguien lo ataca.** Qué ha pasado, por qué
importa y qué hacer.

> **En desarrollo.** Todavía no hay una versión publicada: pruébala solo en un servidor de pruebas.
> [Qué falta para la v0.1](#estado).

[English summary](#english-summary)

## Así es un aviso

Alguien aprovecha un fallo de la web y abre una shell. Llega este correo:

```text
Asunto: [Atalaya] CRÍTICO en web-01: intruso en la web

CRÍTICO · Posible intruso por la web: una shell dentro de php8.4-fpm.service y 1 señal más
Usuario: www-data. Programa: /usr/bin/dash. Proceso: 2841. Visto a las 12:00.
www-data está conectado a una dirección de internet, al puerto 4444.
Un servidor web no deja una shell ni un intérprete abiertos. Lo más probable es que alguien
esté ejecutando órdenes por un fallo de la web.
Las shells inversas y los programas de control remoto usan conexiones así.
Qué hacer ya:
- Mira qué es: sudo ps -o user,lstart,args -p 2841
- Corta el acceso: sudo systemctl stop php8.4-fpm.service (la web dejará de funcionar)
- No borres nada todavía: los ficheros y los registros dicen por dónde ha entrado.
```

Casi todo lo grave llega en dos o tres minutos. Las carpetas de subidas se miran cada 15. Lo demás va en un parte diario y un
informe semanal.

## Para quién es

Para servidores pequeños que nadie vigila: el VPS de una pyme, de un autónomo o de una asociación. Suelen tener, como
mucho, fail2ban, que bloquea pero no explica nada. Un SIEM como Wazuh o Elastic pide otro servidor y alguien que sepa
leerlo. Atalaya es un paquete `.deb`: sin otro servidor, sin base de datos y sin cuenta en ningún sitio.

## Qué vigila

| | Avisa de |
| --- | --- |
| **Acceso** | Entradas por SSH que no son las de siempre, fail2ban parado |
| **Web** | Una shell o un programa raro dentro del servidor web, conexiones a puertos raros, ficheros `.php` nuevos en las subidas ([guía](docs/web.md)) |
| **Docker** | Lo mismo dentro de los contenedores web y en sus volúmenes, y los puertos que se publican |
| **Cambios para quedarse** | Usuarios, permisos de administrador, claves de SSH, cron, servicios, puertos y cortafuegos |
| **Cadena de ataque** | Varios de esos cambios en pocos minutos, o hechos sin nadie conectado |
| **Servidor al día** | Parches pendientes, reinicios sin hacer, fin del soporte y software que `apt` no actualiza |
| **Recursos** | Un disco casi lleno o una CPU que no para, como la de un minero |

Los intentos que ya se han cortado (fuerza bruta, baneos) no molestan: se cuentan en el parte.

## Cómo funciona

```mermaid
flowchart LR
    S["Registros y estado<br>del servidor"] --> R["<b>Recolector</b><br>root, sin red<br>solo copia"]
    R --> A["<b>Analizador</b><br>usuario atalaya, sin red<br>decide qué es un ataque"]
    A --> E["<b>Envío</b><br>usuario atalaya-envio<br>el único con la clave del correo"]
    E --> C["Tu correo"]
```

Un atacante escribe parte de lo que Atalaya lee, así que ninguna pieza se fía de la anterior:

- **Privilegios separados.** Lo que corre como root es corto y no interpreta el texto de los registros. Lo que lo
  interpreta no tiene privilegios ni red. Cada pieza va aislada con systemd.
- **Ninguna IP sale del servidor.** El aviso dice «desde Rusia», no desde qué dirección. El país se calcula en local.
- **Sin dependencias de terceros.** Solo Python 3.11 o superior y su biblioteca estándar.
- **Se adapta a cada servidor** con configuración y, si no basta, con [módulos propios](docs/modulos.md).

Los detalles están en el [modelo de amenazas](docs/adr/0003-modelo-de-amenazas.md), con sus 23 requisitos, y en la
[arquitectura](docs/adr/0004-arquitectura.md).

## Probada con ataques de verdad

Dos servidores de un laboratorio sin internet, uno con Debian 13 y otro con Ubuntu 26.04, se atacan entre ellos.
[Un script](laboratorio/ataques.sh) lanza cada ataque y comprueba que sale el aviso que toca:

| Ataque | MITRE ATT&CK | Qué hace Atalaya |
| --- | --- | --- |
| Shell por un fallo de la web, también en Docker | T1505.003 | Aviso crítico |
| `.php` en las subidas, también en un volumen de Docker | T1505.003 | Aviso crítico |
| El usuario de la web prueba `su` | T1110.001 | Aviso crítico |
| Contraseña de SSH adivinada | T1078.003 | Aviso crítico |
| Clave de SSH plantada | T1098.004 | Aviso crítico |
| Usuario nuevo con `sudo` | T1136.001 | Aviso crítico |
| Tarea de cron nueva | T1053.003 | Aviso crítico |
| `/etc/ld.so.preload` nuevo | T1574.006 | Aviso crítico |
| fail2ban parado | T1562.001 | Aviso urgente |
| Puerta trasera en un puerto nuevo | T1571 | Aviso urgente |
| Minero de criptomonedas (simulado) | T1496 | Aviso urgente |
| Fuerza bruta por SSH | T1110.001 | Lo cuenta en el parte |
| Escaneo de puertos, si nftables lo apunta | T1046 | Lo cuenta en el parte |
| Escaneo de puertos, con ufw | T1046 | **Todavía no lo ve** |
| Búsqueda de ficheros olvidados en la web (`.env`) | T1595.003 | **Todavía no lo ve** |

El [informe de la primera batería](docs/informe-h3.md) cuenta cómo se hizo y qué falló.

Además, cada cambio pasa en la [CI](.github/workflows/ci.yml) las pruebas automáticas en los cuatro sistemas, la
instalación y desinstalación del paquete, y un análisis con Semgrep, ShellCheck, zizmor y gitleaks.

## Probarla

Para Debian 12 y 13, y Ubuntu 24.04 y 26.04, con systemd. **Solo en un servidor de pruebas.**

1. Descarga el paquete: está en los artefactos de la última
   [CI de `main`](https://github.com/R0b3r7DEV/atalaya/actions/workflows/ci.yml?query=branch%3Amain). Hace falta una
   cuenta de GitHub.
2. Comprueba que lo ha construido este repositorio, e instálalo:

   ```sh
   gh attestation verify atalaya_0.0.1_all.deb --repo R0b3r7DEV/atalaya
   sudo apt install ./atalaya_0.0.1_all.deb
   ```

3. Mira si vigila bien y qué avisos daría con las últimas 24 horas. Ninguna de las dos órdenes cambia nada:

   ```sh
   sudo atalaya comprobar
   sudo atalaya simular
   ```

4. [Pon el correo](docs/correo.md). **Sin este paso, los avisos no salen del servidor.**
5. [Pon el latido](docs/latido.md), para enterarte si Atalaya se para o el servidor se cae.

Tus cambios van en `/etc/atalaya/conf.d/`. `sudo atalaya config` enseña la configuración final.

Para quitarla sin dejar rastro: `sudo apt purge atalaya`.

## Qué no hace

- **No bloquea.** Avisa. Para bloquear están fail2ban y el cortafuegos.
- **No lo ve todo.** Cada guía dice lo que se le escapa, como [esta de la web](docs/web.md#qué-no-ve).
- **No para a quien ya es root,** que puede apagarla. Por eso conviene sacar los avisos del servidor y poner el latido.
- **No sustituye** a las copias de seguridad ni a tener el servidor actualizado.

## Estado

Hecho: el recolector, el analizador, el paquete, el correo, el latido y la vigilancia de la web y de Docker.

Falta para la v0.1:

- [ ] Leer los registros de nginx y Apache, para ver si alguien se ha llevado un fichero que no debía ser público.
- [ ] Ver los escaneos en servidores con ufw.
- [ ] Unas semanas funcionando en un servidor real, para ajustar los avisos.

El detalle está en [el plan](docs/plan.md).

## Documentación

| | |
| --- | --- |
| [Correo](docs/correo.md) · [Latido](docs/latido.md) · [Web y Docker](docs/web.md) | Ponerla en marcha |
| [Escribir un módulo](docs/modulos.md) | Adaptarla a un servidor |
| [Montar el laboratorio](docs/laboratorio.md) | Repetir los ataques |
| [Decisiones](docs/adr/) | Por qué es así: cada decisión técnica, con lo que se descartó |

## Seguridad

¿Has encontrado un fallo? Avisa [en privado](SECURITY.md), sin abrir una issue.

## Origen

La escribe [R0b3r7DEV](https://github.com/R0b3r7DEV). Nace del vigilante hecho para el servidor de
[fireteanu.dev](https://fireteanu.dev).

## English summary

Atalaya ("watchtower") is a lightweight intrusion alert tool for small Debian and Ubuntu servers that nobody monitors.
It emails you in plain language what happened, why it matters and what to do next.

- **Detects** unusual SSH logins, web shells (also inside Docker containers), suspicious uploads, new admin users, SSH
  keys, cron jobs and open ports, missing security patches and cryptominer-like CPU use.
- **Least privilege:** the root collector only copies data. The analyzer that parses untrusted logs has no privileges and
  no network access. A separate user sends the mail.
- **Private:** no IP address ever leaves the server, only the country.
- **No third-party dependencies:** Python 3.11+ standard library, shipped as a `.deb` with signed build provenance.
- **Tested with real attacks** in an isolated lab, mapped to MITRE ATT&CK, with known gaps listed above.

Still in development, with no release yet. Alerts and documentation are in Spanish for now.

## Licencia

[GPL-3.0](LICENSE). Datos de país: [DB-IP](https://db-ip.com), CC BY 4.0.
