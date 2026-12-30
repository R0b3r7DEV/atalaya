# 0019. Avisar del software que apt no actualiza

Fecha: 2026-12-30 · Estado: propuesta

El [ADR 0018](0018-sistema-al-dia.md) avisa si el servidor no está al día. Pero «al día» solo lo puede decir de lo que
instaló apt. Un WordPress, los paquetes de pip o de npm, los contenedores de Docker y los programas copiados a `/opt` o
a `/usr/local` se quedan como estaban el día que se instalaron. `apt upgrade` no los toca. Quien instala y se
despreocupa no sabe que existen, y suelen ser lo que tiene la web delante: lo primero que se ataca.

Atalaya no tiene red, así que no puede saber si una versión tiene fallos conocidos. Sí puede decir **qué hay, dónde,
qué versión y quién lo tiene que actualizar**, para que alguien se encargue.

Los requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

### Qué se mira: solo los sitios típicos, sin `/home`

| Qué | Dónde | Lo que se guarda |
| --- | --- | --- |
| Programas propios | Cada carpeta de primer nivel de `/opt`, y los ficheros de `/usr/local/bin` y `/usr/local/sbin`, que no sean de ningún paquete de dpkg (`/var/lib/dpkg/info/*.list`) | La ruta |
| pip para todo el sistema | `/usr/local/lib/python3*/dist-packages/*.dist-info` | Cuántos paquetes, y los primeros por nombre y versión |
| npm para todo el sistema | `/usr/local/lib/node_modules/*/package.json` (también `@grupo/*`) | Cuántos paquetes, y los primeros por nombre y versión |
| WordPress | En `/var/www` y `/srv`: `wp-includes/version.php` (`$wp_version`); sus plugins (`wp-content/plugins/<p>/<p>.php`, cabecera `Version:`) y temas (`style.css`) | La ruta, la versión, y los plugins y temas con la suya |
| Proyectos con Composer, npm o Python | En `/var/www` y `/srv`: `vendor/composer/installed.json`, `package-lock.json`, `pyvenv.cfg` | La ruta y cuántos paquetes |
| Contenedores de Docker | `/var/lib/docker/containers/*/config.v2.json` | El nombre y la imagen de cada uno en marcha (los parados no: los de nombre al azar avisarían cada vez) |

Lo que no se mira: `/home` (lo decidió el usuario: son carpetas personales y la unidad solo las ve en lectura), snap
(se actualiza solo), flatpak, gems de Ruby, Podman y lo que esté más hondo de 4 niveles en `/var/www` o `/srv`.

### Quién lo mira: `atalaya-sistema`, y lo delicado como `nobody`

En la parte `sistema` del recolector, una vez al día (`[medidas] sin_vigilar = sí`, `sin_vigilar_cada = 1d`):

- **Como `nobody`, en un proceso aparte** (`python3 -I -m atalaya.recolector.sin_vigilar`, sin entorno, desde `/`): todo
  menos Docker. `/var/www` y `/srv` suelen ser de `www-data`: ahí un atacante que haya entrado por la web puede dejar
  ficheros hechos para engañar al que los lee. Root nunca abre nada en una carpeta así (regla del recolector); `nobody`
  sí, porque si lo engañan solo puede leer lo que ya es de todos. Nunca baja por un enlace (`O_NOFOLLOW`, `scandir` sin
  seguirlos), nunca abre `wp-config.php` ni nada con contraseñas: solo los ficheros de la tabla, y de cada uno, como
  mucho 64 KB (4 MB `installed.json` y `package-lock.json`). Como mucho 20.000 carpetas y 2 minutos.
- **Como root**: solo Docker. `/var/lib/docker` es de root y nadie más puede escribir en él.
- Root valida lo que devuelve `nobody` (como mucho 256 KB de JSON) con una forma cerrada: 100 cosas, rutas y nombres
  con caracteres de una lista cerrada, versiones de hasta 40. Lo que no la cumpla se descarta y se apunta como problema.
  Si una ruta lleva una IP (R16), se cambia por «(ruta con una IP)».

- **Lo más importante primero**: WordPress, Docker, Composer, proyectos de npm y de Python, programas, pip y npm.
  Si hay más de 100 cosas, se guardan esas 100 y cuántas hay en total.
- **Un nombre raro no tira nada**: cada nombre y versión de un plugin, un paquete o un programa se limpia por
  separado; si tiene forma de IP (una versión como `6.5.0.1`), se queda sin la versión. El resto de la lista sigue.
- **Si la búsqueda como `nobody` falla** (tarda, habla de más o no responde), el lote no lleva nada, se dice como
  problema y se vuelve a mirar al día siguiente. El analizador conserva lo que sabía: si no, al día siguiente todo
  parecería nuevo.

No hacen falta permisos nuevos: la unidad ya tiene `CAP_SETUID` y `CAP_SETGID` para lanzar apt como `nobody`.

### Qué dice: un mensaje, y uno al mes mientras siga ahí

La regla nueva `sin_vigilar`:

- **Un solo mensaje** con todo lo que hay, cuando aparece algo nuevo; lo nuevo va marcado. Por ejemplo: «Hay software
  que apt no actualiza: WordPress 6.4.2 en /var/www/blog y 2 más». Debajo, cada cosa con quién la actualiza: el panel
  de WordPress o `wp core update`, `pip install -U`, `npm update -g`, `composer update`, `docker pull` y volver a crear
  el contenedor, o el programa de quien lo instaló.
- **Un recordatorio cada 30 días** mientras quede algo (`repetir`, [ADR 0018](0018-sistema-al-dia.md)).
- Que **desaparezca** algo o que **cambie la versión** no avisa: es lo que se quiere.
- La clave del aviso es cuándo apareció lo más nuevo **de lo que no se ignora**: lo que el cliente ignora no hace que
  se vuelva a mandar.
- **El parte diario** lleva siempre la línea «Sin vigilar por apt: …», o «nada fuera de apt».
- Opciones, para adaptarlo a cada cliente: `ignorar` (rutas o `docker:<nombre>` que el cliente ya vigila por su
  cuenta) y `repetir_dias` (30).

**Gravedad urgente, con su propio grupo de cupo.** Atalaya solo tiene crítico, urgente (se manda al momento, con cupo,
[ADR 0017](0017-cupo-de-avisos.md)) y parte (solo en el parte diario). En el parte no llegaría como mensaje; por eso
va como urgente, con el grupo `sin_vigilar`, que tiene su propio cupo y no gasta el de los ataques. El título deja
claro que no es un ataque. Como sale una vez al mes, no hace ruido.

### Comprobado en el laboratorio

En los dos servidores (Debian 13 y Ubuntu 26.04) se crearon, de prueba, un WordPress de `www-data` con un plugin y su
`wp-config.php`, un paquete de pip para todo el sistema y `/opt/prueba-atalaya`. La unidad real `atalaya-sistema`,
dentro de su caja, los encontró los tres, con la versión de WordPress y la del plugin, y sin problemas. El analizador
dejó un solo aviso urgente, con las tres cosas marcadas como nuevas. Al borrarlas, el estado quedó vacío. Docker no
está en el laboratorio: esa parte la prueban solo las pruebas, con contenedores de mentira.

## Por qué

- Es lo que más ayuda a quien instala y se olvida: sin esto, Atalaya diría «al día» en un servidor con un WordPress
  de hace tres años.
- Los sitios típicos cubren la mayoría de los servidores pequeños, sin entrar en las carpetas personales.
- `nobody` para leer lo que puede haber escrito otro es lo mismo que ya se hace con apt: nada nuevo que revisar en la
  unidad.
- Un solo mensaje y uno al mes: lo suficiente para que no se olvide, sin acostumbrar a ignorar los avisos.

## Alternativas descartadas

- **Una unidad propia como `nobody`.** No vería Docker (`/var/lib/docker` es solo de root). Necesitaría otra unidad
  o permisos de root, lo que se quería evitar.
- **Hacerlo en el analizador.** El analizador no ve el sistema, a propósito ([ADR 0012](0012-unidades-de-systemd.md)).
- **Mirar también `/home`.** Lo descartó el usuario.
- **Decir si la versión tiene fallos conocidos** (OSV, WPScan). Necesita red y una base de datos que se actualice; se
  dejó fuera al estudiar el ADR 0018. Queda abierto para más adelante, si un cliente lo pide.
- **Los servicios cuyo programa no viene de apt**, en `atalaya-procesos`. Casi siempre están en `/opt`, `/usr/local` o
  `/srv`, que ya se miran; obligaría a leer cada hora la lista de dpkg.
- **Un aviso por cosa.** Un servidor con diez cosas daría diez mensajes el primer día.
- **Una gravedad nueva («aviso»).** Cambia el contrato y el freno para un solo caso; el grupo de cupo propio da lo
  mismo.

## Compromiso

- Lo que esté fuera de los sitios típicos (`/home`, `/root`, más de 4 niveles, otra carpeta de webs) no se ve. Se dice
  en el manual, y el aviso dice dónde se ha mirado.
- La versión de un plugin se lee de su cabecera, que escribe su autor: puede mentir. Solo se enseña, no se decide nada
  con ella.
- Una vez al día: lo que se instale hoy sale mañana.
- `nobody` puede leer lo que ya es de todos en `/var/www`. Es lo mismo que puede leer cualquier usuario del servidor.
