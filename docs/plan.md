# Plan

Documento vivo. Cada decisión técnica, con su ADR en [`adr/`](adr/).

## Punto de partida

El vigilante de fireteanu.dev (fase 1, diciembre de 2026) ya hace casi todo lo que tiene que hacer Atalaya, pero
para un solo servidor: rutas, usuarios y servicios fijos. Atalaya es ese mismo diseño generalizado:

| Pieza | En fireteanu.dev | En Atalaya |
| --- | --- | --- |
| Recolector (root) | `recoger.sh`, fijo para SSH y fail2ban | Fuentes configurables, mismo principio: solo copia |
| Análisis (sin red) | `vigia.py` | Núcleo común y una regla por fichero |
| Ataques web | El observatorio, con Caddy | Lee los registros de nginx, Caddy o Apache |
| Instalación | `instalar.sh` a mano con sudo | Paquete `.deb` firmado, con modo «simular» |
| Avisos | En el servidor (fase 2: correo) | Correo desde el primer día; otros canales después |

**Regla del plan:** lo que decide qué es un ataque y qué merece un aviso (las reglas, los umbrales, el texto) viene
del servidor de fireteanu.dev, medido. Aquí se construye antes todo lo demás: la base, el empaquetado y el
laboratorio de pruebas.

## Hitos

### H0. La base (ahora)

- [x] Repositorio, licencia GPL-3.0, README, política de seguridad.
- [x] ADR 0001: base del proyecto (lenguaje, sistemas, separación de privilegios, privacidad).
- [x] CI en GitHub Actions ([ADR 0002](adr/0002-integracion-continua.md)): pruebas en contenedores de Debian 12 y 13
      y Ubuntu 24.04 y 26.04, gitleaks, ShellCheck, Semgrep y zizmor, todo fijado por SHA y digest.
- [x] [ADR 0003](adr/0003-modelo-de-amenazas.md): modelo de amenazas, con los requisitos R1 a R23.
- [x] [ADR 0004](adr/0004-arquitectura.md): arquitectura con núcleo, fuentes, reglas y salidas, contratos y
      configuración por capas.
- [x] Esqueleto del código: núcleo (ficheros seguros, texto, contratos, configuración por capas, cargador de
      módulos), la fuente `ssh_authlog`, la regla `ssh_entrada`, `atalaya config` y las pruebas de contrato. Guía
      para escribir módulos en [modulos.md](modulos.md).
- [x] Laboratorio en el Mac (ver abajo), con su [guía paso a paso](laboratorio.md) y `laboratorio/crear.sh`.

### H1. El núcleo, portado del vigilante

- [x] Recolector de ficheros ([ADR 0005](adr/0005-recolector.md)): seguimiento con rotación, lotes y R12 por capas
      (1 a 3), y de journald (fuente `ssh_journald`), probados en el laboratorio.
- [x] Foto del sistema ([ADR 0006](adr/0006-foto-del-sistema.md)): huellas de usuarios, sudo, claves (leídas como
      su dueño), puertos y nftables, con latido; probada en el laboratorio.
- [x] Recolector genérico: sigue registros (con rotación), hace la foto del sistema y la deja en la carpeta
      compartida sin abrir nada por nombre en ella (la lección del 2026-12-28). En vez de `os.path.realpath`, R12
      se comprueba abriendo carpeta a carpeta sin seguir enlaces (ADR 0005), que no deja carrera.
- [x] Analizador ([ADR 0007](adr/0007-analizador.md)): lotes, fuentes línea a línea, foto como eventos, regla
      `sistema_cambios`, freno por tipo (R7), estado sin IP, parte diario y latido (R23); probado en el laboratorio.
      Con informe semanal los lunes.
- [x] País de cada IP ([ADR 0008](adr/0008-pais-de-cada-ip.md)): `atalaya paises` descarga DB-IP Lite una vez al mes y
      deja un índice que el analizador lee sin red; probado con la base real.
- [x] fail2ban ([ADR 0009](adr/0009-fail2ban.md)): baneos por jaula y país en el parte y regla `fail2ban_parado`
      (aviso si se para fail2ban o una jaula); probado en el laboratorio.
- [x] nftables ([ADR 0010](adr/0010-nftables.md)): fuente opcional con los paquetes que apunta una regla `log` del
      administrador, leídos del journal del núcleo (`unidad = kernel`); probada en el laboratorio.
- [x] CPU y disco ([ADR 0011](adr/0011-cpu-y-disco.md)): el recolector mide la carga y los discos locales cada 5
      minutos y la regla `recursos` avisa si un disco se llena o la CPU no para; probado en el laboratorio.
- [x] Fuentes: SSH (auth.log y journald), fail2ban y nftables. Usuarios, sudo y puertos van en la foto del sistema;
      CPU y disco, en las medidas.
- [x] Configuración en `/etc/atalaya/atalaya.conf` (formato INI, `configparser`), con valores por defecto sensatos.

- [x] **Rutas que no se escapen (R12), por capas y con su ADR.** Una lista de prohibidas nunca está completa (el
      2026-12-28 se coló `//etc/shadow`), así que se hace imposible la clase entera de ataque:
  1. Lista de **permitidas** (`/var/log` y unidades de journald); fuera de ella, solo con una excepción revisada.
     Las prohibidas quedan como segunda capa.
  2. Abrir carpeta a carpeta desde `/` con `dir_fd` y `O_NOFOLLOW` en cada paso: lo comprobado es lo abierto.
  3. El núcleo de Linux lo impide aunque falle el código: en la unidad del recolector, `TemporaryFileSystem=` y
     `BindReadOnlyPaths=` (o `InaccessiblePaths=`) para que `/home`, `/root` o `/etc/shadow` ni existan.
  4. Enlaces duros: rechazar ficheros con `st_nlink > 1`; `atalaya comprobar` avisa si
     `fs.protected_hardlinks` está desactivado.
  5. Al día: un catálogo de ataques de rutas como pruebas de regresión, un generador de variantes en las pruebas
     (barras, puntos, enlaces simbólicos y duros) y revisar en cada hito CWE-22, CWE-59, los avisos de
     herramientas parecidas (fail2ban, logrotate) y lo que llegue por SECURITY.md.

### H2. El paquete

- [x] `.deb` construido en la CI, reproducible, firmado; usuario de sistema y carpetas creados por el paquete
      (ADR 0014: debhelper, sysusers y tmpfiles; procedencia firmada con Sigstore en cada cambio en main).
- [x] `atalaya comprobar` (ADR 0013): si está bien instalada y si vigila de verdad (carpetas, enlaces, entradas,
      regla de nftables, unidades, lo que da cada entrada), con la orden que lo arregla.
- [x] `atalaya simular` (ADR 0015): con la configuración y el estado reales, qué lee, qué reglas aplica y qué avisos
      dejaría con lo de las últimas horas, sin tocar nada (probado en el laboratorio, con un usuario nuevo).
- [x] Desinstalar deja el sistema como estaba (`apt purge`): probado en la CI en los cuatro sistemas y en el
      laboratorio, con una foto del sistema de ficheros antes y después.
- [x] Unidades de systemd con el aislamiento del vigilante, comprobadas en las cuatro versiones (ADR 0012): la sintaxis
      en la CI con el systemd de cada una, y lo que ve cada unidad en el laboratorio.

### H3. El laboratorio ataca

- [x] Cada servidor del laboratorio ataca al otro (ADR 0016): escaneo, fuzzing web, fuerza bruta, contraseña
      adivinada, claves plantadas, usuario con sudo, cron, ld.so.preload, parar fail2ban, puerta trasera y minero. Cada
      ataque, con su prueba automática (`laboratorio/ataques.sh`) y el aviso que debe salir. Resultados en el
      [informe del H3](informe-h3.md): 12 de 12 vistos la primera vez y 2 huecos conocidos.
- [x] H-3: que el cupo no calle avisos que importan ([ADR 0017](adr/0017-cupo-de-avisos.md)): los críticos no gastan
      cupo, cron es crítico y cada fichero vigilado tiene su propio cupo.
- [x] Avisar si el servidor no está al día ([ADR 0018](adr/0018-sistema-al-dia.md)): parches de seguridad
      pendientes, lista de seguridad vieja, actualizaciones automáticas apagadas, reinicio pendiente y fin del
      soporte. Con las órdenes exactas para arreglarlo, y una vez por semana si sigue igual.
- [x] Servicios que siguen usando una librería ya actualizada (como glibc tras el parche), en su propia unidad con
      `CAP_SYS_PTRACE` ([ADR 0018](adr/0018-sistema-al-dia.md)).
- [x] Extra: avisar si hay software sin vigilar, el que no viene de apt (WordPress y sus plugins, pip, npm, Composer,
      imágenes de Docker, binarios en `/opt`), y decir cuál. `apt upgrade` no los actualiza
      ([ADR 0019](adr/0019-software-sin-vigilar.md)).
- [x] Una regla de «cadena de ataque»: varios pasos para quedarse (usuario, sudo, clave, cron) en pocos minutos
      después de entrar. Es el ritmo de un ataque automatizado o hecho con IA. También avisa de los cambios sin nadie
      conectado, y la foto mira cron, systemd, lo que se ejecuta al entrar y las puertas traseras
      ([ADR 0020](adr/0020-cadena-de-ataque.md)).
- [x] Detectar que alguien ha entrado por la web: una shell o un programa raro dentro del servicio web, `sudo` o `su`
      fallidos, conexiones a puertos raros y programas en las carpetas de subidas
      ([ADR 0023](adr/0023-acceso-por-la-web.md); [guía](web.md)).
- [ ] Lo mismo dentro de los contenedores de Docker ([ADR 0024](adr/0024-web-en-contenedores.md)): hecho lo que corre
      dentro; faltan los `.php` de las subidas en volúmenes.
- [x] Que desplegar con Docker no parezca un ataque: la foto separa sus reglas del cortafuegos de las demás y avisa de
      cada puerto que publica ([ADR 0025](adr/0025-cortafuegos-con-docker.md)).
- [ ] H-2: los escaneos con ufw (su prefijo `[UFW BLOCK]`).
- [ ] H-1: una fuente para los registros del servidor web (nginx y Apache), con su ADR.
- [ ] H-5: el título del aviso de CPU dice «lleva 15 minutos» y es la media de 15 minutos.

### H4. Web y correo

- [ ] Fuentes web: nginx, Caddy y Apache (formatos de registro por defecto y JSON).
- [x] Envío de correo por SMTP con TLS (cualquier proveedor), con la clave en un fichero 0400
  ([ADR 0021](adr/0021-correo.md)).
- [x] Latido visto desde fuera, y correo cuando paran Atalaya o se apaga el servidor
  ([ADR 0022](adr/0022-latido.md)).

### v0.1

Cuando el vigilante de fireteanu.dev lleve semanas funcionando y se haya ajustado con lo medido: se pasan sus
reglas, el servidor de fireteanu.dev pasa a usar Atalaya y se publica la primera versión.

**Después, según lo que pida quien lo use:** trampas (señuelos), otros canales de aviso, RHEL y derivados, bloqueo
activo (con CrowdSec o propio, con su ADR).

## Laboratorio en el Mac

Cómo montarlo: [laboratorio.md](laboratorio.md).

- **Contenedores** para las pruebas rápidas y la CI (lo mismo en el Mac que en GitHub).
- **Dos máquinas virtuales en UTM**, ARM64: Debian 13 y Ubuntu 26.04, con systemd, sshd, fail2ban, nftables y nginx
  reales. Es lo que un contenedor no prueba: el aislamiento de systemd, la rotación de registros, los permisos.
- **La Kali de HTB** como atacante, en la misma red interna de UTM. Nada sale a internet.

## Riesgos

- **Corre como root en servidores ajenos.** Una parte con privilegios mínima y revisada, pruebas de seguridad en
  la CI y aviso privado de vulnerabilidades (SECURITY.md).
- **La variedad de sistemas.** Se acota a Debian y Ubuntu con systemd hasta que funcione bien.
- **El tiempo.** Es un proyecto en paralelo al curso: avanza por hitos pequeños, sin fechas que choquen con las
  entregas.
