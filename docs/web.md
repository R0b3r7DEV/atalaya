# Vigilar la web

Muchos ataques entran por la web: un plugin de WordPress sin actualizar o un formulario que deja subir cualquier
fichero. No dejan ninguna entrada por SSH. Atalaya busca lo que hace el atacante justo después, **antes de que llegue a
ser root**. Las razones, en el [ADR 0023](adr/0023-acceso-por-la-web.md).

No hay que configurar nada si usas nginx, Apache, php-fpm (también el de Plesk), Caddy, lighttpd, OpenResty o
FrankenPHP. Para ver qué webs vigila:

```sh
sudo atalaya comprobar
```

```text
  bien   Webs vigiladas: nginx.service, php8.4-fpm.service.
```

## Qué ve

| Señal | Gravedad |
| --- | --- |
| Una shell (`bash`, `sh`…), un intérprete (`python`, `perl`, `ruby`) o una herramienta de red (`nc`, `socat`…) que sigue abierta dentro del servicio web | Crítico |
| Un programa que corre desde `/tmp`, `/var/tmp` o `/dev/shm`, o que se ha borrado mientras corría | Crítico |
| El usuario de la web prueba `sudo` o `su` y no le dejan | Crítico |
| El usuario de la web está conectado a un puerto raro de internet | Urgente |
| Un programa nuevo en una carpeta de subidas (`.php`, `.phtml`…), o un `.htaccess` o `.user.ini` que cambia qué se ejecuta | Crítico |
| Un sitio de las subidas que Atalaya no puede mirar: una carpeta que se cierra, un enlace a otro sitio o demasiadas carpetas | Urgente |

Las cuatro primeras se miran cada minuto. El aviso suele llegar en unos 2 minutos, más lo que tarde el correo. Las
carpetas de subidas se miran cada 15 minutos.

El mismo aviso no se repite antes de una hora. Si echas al intruso y vuelve antes, el aviso sale al cumplirse la hora, si
sigue ahí.

Una shell o una conexión solo cuentan si siguen ahí 10 segundos después. Así no molesta la web que lanza `sh` un momento
para mandar un correo o encoger una foto.

### Las carpetas de subidas

Son las que se llaman `uploads`, `upload`, `files` o `media` dentro de `/var/www` y `/srv`. Guardan fotos y documentos:
un programa ahí es lo que deja un atacante para volver cuando quiera. `sudo atalaya comprobar` dice cuáles vigila.

Lo que ya haya cuando instales Atalaya no avisa: es el punto de partida. Mira qué es con `sudo atalaya simular`.

Si tu web las guarda en otro sitio, añádelas:

```ini
[web]
carpetas_subidas = /home/ana/web/fotos, /opt/tienda/adjuntos
```

Las mira la cuenta `nobody`, que no puede hacer nada en el servidor. Por eso no entra en las carpetas cerradas a los
demás usuarios, y `comprobar` te dirá cuáles son. Tampoco sigue enlaces: si tus subidas son un enlace a otro disco, pon
la carpeta de verdad en `carpetas_subidas`.

## Qué hacer si avisa

Trátalo como un ataque hasta que sepas que no lo es.

1. **Mira qué es**, con la orden que trae el aviso (`sudo ps …` o `sudo stat …`). Si es un fichero, no lo abras en el
   navegador: se ejecutaría. Si es una tarea tuya, ve a [Avisos falsos](#avisos-falsos).
2. **Corta el acceso:** `sudo systemctl stop …`, también en el aviso. La web deja de funcionar, y el atacante también.
3. **No borres nada todavía.** Copia fuera del servidor los registros de la web (`/var/log/nginx` o `/var/log/apache2`)
   y la carpeta de la web: dicen por dónde ha entrado.
4. **Mira si ha pasado de ahí.** Un aviso de usuario nuevo, clave, sudo o cron después de este quiere decir que
   seguramente ya es root. En ese caso, lo seguro es montar el servidor de nuevo, no limpiarlo.
5. **Arregla la causa** antes de volver a encender: actualiza la web y sus plugins, y cambia las contraseñas que
   estaban en su configuración, empezando por la de la base de datos.

## Añadir una aplicación propia

Una web hecha con Node, Python u otro lenguaje no se reconoce sola. Pon su servicio en un fichero de
`/etc/atalaya/conf.d/`, por ejemplo `50-web.conf`:

```ini
[web]
servicios = tienda.service, api.service
```

El programa principal del servicio, y lo que arranque con él en los primeros 10 segundos, cuenta como suyo. De lo que
arranque después, avisa si es una shell, un programa de una carpeta temporal o uno borrado.

Con una web en Python, Ruby o Perl hay un límite: el mismo intérprete, con la misma ruta que el de la aplicación, no
avisa nunca, porque muchos servidores renuevan sus procesos. Una shell sí.

También hay que añadir un nginx o un Apache que no sea el programa principal de su servicio, por ejemplo si lo lanza un
guion o supervisor.

## Si actualizas desde una versión anterior

Los intentos de `sudo` y `su` se leen con una entrada, `[entrada.sudo]`, que viene en el `atalaya.conf` del paquete. Si al
actualizar conservaste el tuyo, te falta, y `comprobar` lo avisa. Ponla en un fichero de `/etc/atalaya/conf.d/`, por
ejemplo `50-sudo.conf`:

```ini
[entrada.sudo]
tipo = journald
fuente = sudo_journald
unidad = sudo
```

## Si la web está en Docker

Un contenedor con nginx, Apache, php-fpm o Caddy dentro se vigila solo. Sale así en `comprobar`:

```text
  bien   Webs vigiladas: nginx.service, contenedor tienda.
  nota   Contenedores que no se vigilan: base, cola. Si alguno es una web, ponlo en contenedores, en la sección [web].
```

Una aplicación propia (Node, Python…) se añade por el nombre de su contenedor. Vale `*`, porque Compose los numera:

```ini
[web]
contenedores = tienda-web-*, api
```

- **Ve** una shell, un programa temporal o ya borrado, una conexión a un puerto raro y los `.php` nuevos de las subidas, si
  están en un volumen de Docker o en una carpeta de `/var/www` o `/srv` del servidor ([más abajo](#las-subidas-en-docker)).
- **Lo que abres con `docker exec` no avisa**, ni las comprobaciones de salud. Si dentro dejas algo corriendo y sales, sí.
- **El usuario sale por su número** (`uid33`): las cuentas del contenedor no son las del servidor.
- **Corta con `docker pause`**, como dice el aviso. Lo congela con todo dentro; `docker unpause` lo vuelve a poner en
  marcha. `docker stop` borra los contenedores creados con `--rm`, y `docker compose down`, todos: se pierden las pruebas.
- **En un contenedor con Alpine puede haber avisos falsos.** Casi todos sus programas son el mismo, `busybox`, y una tarea
  larga se ve igual que una shell. Si la ignoras, en ese contenedor tampoco verás una shell de verdad:

```ini
[regla.acceso_web]
ignorar = docker:tienda:busybox
```

- **Con varios programas dentro** pasa lo mismo con una tarea de `cron` de más de 10 segundos y con la shell o el Python que
  arranque después del servidor web. Lo que ya estaba cuando el servidor arrancó cuenta como tuyo.
- **Con `--pid=host` o `--network host`** el contenedor no está separado del todo: avisará también de tus shells de
  `docker exec`, o de una conexión de un usuario del servidor con el mismo número. Mejor no usarlos en una web.
- **Si `comprobar` enseña un identificador en vez del nombre** (`a1b2c3d4e5f6`), Docker guarda sus datos en otra carpeta o el
  nombre lleva una IP. Se vigila igual, pero en `contenedores` hay que poner ese identificador, que cambia al recrearlo.

### Las subidas en Docker

Atalaya mira solo los volúmenes de los contenedores, también los parados. `comprobar` dice cuáles, y qué se queda fuera:

```text
  bien   Subidas vigiladas en Docker: tienda (volumen tienda_html).
  nota   No se ven las subidas de estos contenedores, y no se miran: blog. Si están en un volumen, pon su carpeta en carpetas_subidas, en la sección [web].
```

El aviso dice de qué contenedor es. Córtalo con `docker pause`, y no borres el volumen: `docker compose down -v` lo borra.

- **Si montas una carpeta del servidor** que no está en `/var/www` ni en `/srv`, añade la de las subidas. Lo mismo si en el
  volumen se llama de otra forma (ni `uploads`, ni `upload`, ni `files`, ni `media`):

```ini
[web]
carpetas_subidas = /home/ana/tienda/uploads, /var/lib/docker/volumes/tienda_html/_data/fotos
```

- **Lo que ya había en un volumen nuevo no avisa.** Sale en el parte, y desde ahí avisa lo que aparezca. Uno que
  desaparece y vuelve (`docker compose down` y `up`) se recuerda 30 días.
- **Con un volumen sin nombre**, al recrear el contenedor se empieza de cero. Mejor ponerle nombre.
- **No se miran** los volúmenes en un disco de red, los de otro controlador y los que llevan una IP en el nombre. Con más de
  50, los demás tampoco. `comprobar` lo dice.
- **Si Docker guarda sus datos en otra carpeta** (`data-root`), sus volúmenes no se ven. Con un enlace en `/var/lib/docker`,
  sí.

## Avisos falsos

**Una tarea larga que lanza la web** (convertir vídeos, un CGI en Perl). Dile qué programa es normal, y en qué servicio:

```ini
[regla.acceso_web]
ignorar = php8.4-fpm.service:perl
```

- Con el nombre solo (`perl`), se ignora como shell o intérprete. Si corre desde una carpeta temporal, avisa igual.
- Con la ruta (`php8.4-fpm.service:/usr/bin/perl`), se ignora solo ese programa.
- Vale `*`. Cuanto más concreto, mejor: ignorar `sh` en una web es dejar de ver casi todos los ataques.

**Una conexión de tu aplicación.** Añade el puerto. La lista sustituye a la de fábrica, así que copia primero la que
enseña `sudo atalaya config`:

```ini
[web]
puertos_normales = 25, 53, 80, 110, 143, 443, 465, 587, 853, 993, 995, 1433, 3306, 5432, 6379, 8883, 11211, 27017
```

Una conexión tuya también cuenta si la aplicación corre con tu cuenta, como un `git pull` largo por SSH. Mejor que la
aplicación tenga su propio usuario.

**Un PHP de tu aplicación en las subidas.** El aviso trae la línea que tienes que añadir. Con Drupal, que guarda ahí su
caché, es esta, con la ruta de tu web:

```ini
[web]
subidas_ignorar = /var/www/web/sites/default/files/php/twig/*
```

Lo que ignores deja de verse, también si lo pone un atacante. Ignora la carpeta más pequeña que puedas.

Para apagar todo lo de la web (no lo recomendamos): `activa = no` en `[web]`; solo las subidas, `subidas = no`. Lo de
`sudo` y `su` es una entrada aparte, `[entrada.sudo]`.

Después de cualquier cambio, `sudo atalaya comprobar`.

## Qué no ve

- **Una orden suelta que dura milisegundos.** Quien solo lance `id` y `cat` no aparece.
- **Un programa del atacante en otra carpeta** (la de la propia web, por ejemplo), si no es una shell, no se ha borrado
  y se conecta por un puerto normal, como el 443.
- **Un `.php` fuera de las subidas,** en un tema o un plugin por ejemplo: ahí los pone cada actualización.
- **Un `.php` que se sube dentro del contenedor y fuera de un volumen.** Desaparece al recrear el contenedor.
- **Un `.php` de las subidas que ya estaba y cambia.** Las cachés lo hacen todo el tiempo.
- **Un `.php` que se sube, se usa y se borra en menos de 15 minutos.** Puedes bajar el plazo: `subidas_cada = 5m`.
- **Los contenedores que no son del Docker del sistema** (Podman, Kubernetes, containerd o un Docker sin root). Si hay
  alguno, `comprobar` lo dice.
- **Dentro de un contenedor,** los intentos de `su` y `sudo`, que no llegan al registro del servidor, y un intérprete igual
  al de la aplicación: otro `python3` en una web hecha con Python.
- **Un contenedor con `--privileged` o con el socket de Docker dentro.** Quien entra en él controla el servidor.
- **Los servicios de usuario** (`systemctl --user`) y lo que se lanza a mano en una sesión, como `node app.js` dentro de
  `tmux`. Una web tiene que ser un servicio del sistema.
- **Lo que la web deje en su `crontab`.** Corre dentro de `cron`, no de la web. El cambio en el `crontab` sí avisa.
- **Algunos `sudo` fallidos.** `sudo -n` no lo apunta, y el `sudo` que trae Ubuntu 26.04 (sudo-rs) tampoco apunta los
  suyos. `su` sí.
- **A quien ya es root:** puede esconderse de esto y de cualquier programa del servidor.

## Qué se guarda

De un proceso, el servicio, el usuario, el programa y su número. **Nunca sus argumentos**, que pueden llevar
contraseñas. De una conexión, el usuario y el puerto. **Nunca la IP.**

Las líneas que escriben `sudo` y `su` pasan por un lote, como las de SSH, que se borra al analizarlo. De ellas solo se
guardan el usuario y si probó `sudo` o `su`. **La orden no.**
