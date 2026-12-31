# 0023. Detectar que alguien ha entrado por la web

Fecha: 2026-12-31 · Estado: aceptada

Quien entra por un plugin vulnerable o por una subida de ficheros no deja ninguna entrada por SSH. Consigue ejecutar
órdenes con el usuario de la web, casi siempre `www-data`. Lo normal es que abra una shell, deje un fichero `.php` para
volver, se baje herramientas a `/tmp` e intente llegar a root.

Atalaya hoy solo lo ve al final: si cambia algo para quedarse, avisa el «fantasma» de la
[cadena de ataque](0020-cadena-de-ataque.md). Para entonces ya suele ser root. Este ADR busca verlo **antes**.

Los requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

Cinco señales y una regla nueva, `acceso_web`:

| Señal | Gravedad | Cada cuánto se mira |
| --- | --- | --- |
| 1. Una shell o una herramienta de red dentro del servicio web | Crítico | Un minuto |
| 2. Un programa que corre desde `/tmp`, `/var/tmp` o `/dev/shm`, o ya borrado, dentro del servicio web | Crítico | Un minuto |
| 3. El usuario de la web, conectado a un puerto raro de internet | Urgente | Un minuto |
| 4. El usuario de la web prueba `sudo` o `su` y no le dejan | Crítico | Un minuto |
| 5. Un `.php` nuevo en una carpeta de subidas | Crítico | 15 minutos |

Se hace en dos partes, cada una con su PR: primero de la 1 a la 4, y después la 5.

### Qué es «el servicio web»

Un servicio de systemd cuyo programa principal es `nginx`, `apache2`, `httpd`, `php-fpm` (cualquier versión), `caddy`,
`lighttpd`, `openresty` o `frankenphp`. Cuál es el principal lo dice systemd (`MainPID`): si no, bastaría con lanzar un
`nginx` desde un `crontab` para que `cron.service` pareciera una web. Se reconoce solo, también el PHP de Plesk. Una aplicación propia (Node, Python…)
se añade con `servicios`, en la sección `[web]`. **Los usuarios de la web** son los de esos procesos, sin contar root.

### 1 y 2. Lo que corre dentro del servicio

Cada proceso dice en `/proc/<pid>/cgroup` a qué servicio pertenece, y un proceso hijo se queda en el de su padre. Se
mira eso, y no quién es el padre, porque del padre se escapa cualquiera con `setsid` o `nohup`. Un proceso no
puede cambiarse de grupo sin permisos de root.

- **El programa sale de `/proc/<pid>/exe`**, no del nombre, que el proceso puede cambiar.
- **Señal 1:** shells (`sh`, `dash`, `bash`, `zsh`, `ksh`, `busybox`), intérpretes (`python`, `perl`, `ruby`) y
  herramientas de red (`nc`, `ncat`, `socat`, `telnet`). No cuenta el programa principal del propio servicio.
- **Se mira dos veces, con 10 segundos entre medias**, y solo avisa lo que sigue ahí. Muchas webs lanzan `sh` un
  instante para mandar un correo o convertir una imagen; una shell de un atacante dura minutos.
- **Señal 2:** no espera. Una web no ejecuta nada desde esas carpetas.
- Del proceso solo se guardan el servicio, el usuario, el programa y su número. **Nunca sus argumentos:** pueden
  llevar contraseñas o la IP del atacante.

### 3. Conexiones hacia fuera

`/proc/<pid>/net/tcp` dice de qué usuario es cada conexión. Avisa si una del usuario de la web, abierta desde el
servidor, va a una dirección pública y a un puerto que no está en `puertos_normales` (web, correo, DNS y bases de datos
conocidas). También tiene que seguir ahí a los 10 segundos.

Las IPs se leen para saber si son públicas y se descartan ahí mismo: solo salen el usuario y el puerto (R16).

### 4. sudo y su

Una entrada fija nueva lee del journal lo que escriben `sudo` y `su`. Solo cuenta si lo dicen los campos que pone
journald (`_COMM` y `_UID`) y el usuario es uno de la web. Se guardan el usuario y si le dejaron, **nunca la orden**. Una
orden permitida no avisa: algunos paneles usan `sudo` así.

### 5. Ficheros PHP en las subidas

En `/var/www` y `/srv`, dentro de las carpetas `uploads`, `upload`, `files` y `media`: ahí van fotos y documentos, no
programas. Cuentan los nuevos con nombre de programa (`.php`, `.phtml`, `.pht`, `.phar` y `.php` con número, también si
son un enlace) y los ficheros que cambian qué se ejecuta, nuevos o cambiados: `.htaccess` (Apache) y `.user.ini`
(php-fpm), que pueden hacer que una imagen se ejecute.

- Lo hace un proceso aparte como `nobody`, igual que en el [ADR 0019](0019-software-sin-vigilar.md): root nunca abre
  nada en una carpeta donde escribe la web.
- La primera vez es el punto de partida: lo que ya hubiera va al parte, no como aviso.
- Los `index.php` que no hacen nada, que ponen muchos plugins para que no se liste la carpeta, no cuentan: vacíos, con
  solo comentarios, o que solo dicen «no existe» (404), vuelven a la carpeta de arriba o acaban. Son formas exactas;
  para saberlo se leen, como mucho, 4 KB. Si llevan un byte de control o un segundo `<?`, cuentan.
- **`files`, `media` y `upload` no cuentan dentro del código** (`core`, `src`, `lib`, `includes`…; las dos primeras,
  tampoco en `plugins`, `themes` o `apps`). Nextcloud, Drupal, MediaWiki y Elementor tienen programas en carpetas con
  esos nombres, y cada actualización daría un aviso falso. Moodle y phpBB los tienen en su raíz: se reconocen por sus
  ficheros. `uploads` cuenta siempre. Está comprobado con los ficheros de 17 aplicaciones.
- **Un `.htaccess` que solo protege no cuenta.** Drupal y varios plugins los crean solos. Hay una lista cerrada de
  líneas inofensivas; con cualquier otra, o si no se puede leer entero, cuenta.
- **Un nombre raro no se salta.** Si lleva una IP, no es texto o es demasiado largo, sale como «(nombre raro, inodo N)»,
  y el aviso da la orden para encontrarlo.
- Tiene topes: 150.000 carpetas, un minuto y los 1.000 ficheros más recientes. Se miran por turnos, para que una web
  enorme no tape a las demás. El proceso tiene además su propio límite de memoria (180 MB): si lo pasa falla él, y no la
  unidad entera con la foto del sistema.
- **Un sitio que deja de poder mirarse avisa**, como urgente, porque ahí se puede esconder el programa:
  - una carpeta sin permiso para `nobody` (con `mkdir` y 0700 basta). Si en esas subidas ya las había, no: hay webs que
    las crean siempre así;
  - una carpeta vigilada que pasa a ser un enlace, o que ahora parece el código de una aplicación;
  - un enlace nuevo dentro de las subidas que no lleva a un fichero normal: por él, la web llega a programas de otro
    sitio. No se sigue; se dice;
  - una carpeta con tantas dentro que no se mira entera. Una vez a la semana, como mucho.
- **Lo viejo no parece nuevo cuando se llega a un sitio que antes no se veía:** porque la búsqueda se cortó ahí (se mira
  entonces cuándo cambió el fichero, el `ctime` del núcleo), no había permiso o se acaba de añadir a la configuración.
  En una carpeta que se veía entera, lo que no estaba es nuevo aunque su fecha sea vieja: mover una carpeta ya preparada
  no cambia la fecha de lo que lleva dentro.

### Quién lo mira

**`atalaya-procesos`**, que ya recorre `/proc` con el permiso necesario, pasa de una vez por hora a **una por minuto**.
Las librerías viejas, que es lo caro, siguen siendo cada hora. No hace falta otra unidad ni ningún permiso más. De paso,
el [latido](0022-latido.md) se entera en 10 minutos de que falla, y no en 2 horas.

### El aviso

```text
Posible intruso por la web: una shell dentro de php8.4-fpm.service
Usuario: www-data. Programa: /usr/bin/dash. Proceso: 2841. Visto a las 11:02.
Un servidor web no deja una shell abierta. Lo más probable es que alguien esté ejecutando órdenes por un fallo de la web.
Qué hacer ya:
- Mira qué es:    sudo ps -o user,lstart,args -p 2841
- Corta el acceso: sudo systemctl stop php8.4-fpm (la web dejará de funcionar)
- No borres nada todavía: los ficheros y los registros dicen por dónde ha entrado.
```

Varias señales a la vez salen en un solo aviso. El mismo proceso no se repite. Un proceso nuevo cuyo aviso calla el freno
([ADR 0007](0007-analizador.md)) se vuelve a mirar cuando pasa `repetir_tras`, y si sigue ahí, avisa: si no, quien
vuelve a los diez minutos de que lo echen no se vería más. Lo que se ve queda una hora en los
eventos recientes, y si después hay un cambio para quedarse, el «fantasma» dice que antes hubo un intruso en la web.

**Opciones**, en dos secciones:

- **`[web]`**, lo que necesita el recolector: `activa`, `servicios` (los que se añaden), `puertos_normales`,
  `subidas`, `subidas_cada`, `carpetas_subidas` y `subidas_ignorar`. No van en la regla porque el recolector corre como
  root y nunca lee las secciones de los módulos (R19, [ADR 0005](0005-recolector.md)).
- **`[regla.acceso_web]`**: `ignorar` (`servicio:programa`, para quien convierta vídeos o use CGI).

`carpetas_subidas` admite rutas de `/home` (`/home/ana/web/fotos`), que R12 prohíbe en el resto de la configuración: ahí
no abre nada root, sino `nobody`, que solo ve lo que ya puede ver cualquiera. No admite una carpeta personal entera ni
una oculta. `subidas_ignorar` lo aplica también ese proceso, antes de los topes: si no, mil ficheros ignorados taparían
al que importa. Está vacía de serie, aunque Drupal guarda PHP de su caché en `files/php/twig` y avisará: el código es
público, y un atacante sabría dónde esconderse. El aviso y `comprobar` dan la línea que hay que poner.

## Por qué

- **La shell es la mejor señal.** Casi todos los ataques pasan por ella, y un servidor web sano no la tiene.
- **Las señales se cubren entre ellas.** Quien no abra una shell puede caer por la conexión o por el fichero que deja.
- **Sin permisos nuevos.** Todo lo de los procesos se puede leer con los que ya tiene `atalaya-procesos`.

## Alternativas descartadas

- **Mirar el proceso padre.** Era la idea inicial. Basta un `setsid` para escaparse.
- **Mirar a qué está conectada cada shell** (`/proc/<pid>/fd`). Daría una señal casi perfecta de shell inversa, pero
  pide `CAP_DAC_READ_SEARCH`: poder leer cualquier fichero del servidor. No compensa.
- **auditd o eBPF.** Verían cada orden, también las que duran milisegundos. Son otra pieza corriendo como root todo el
  rato ([ADR 0006](0006-foto-del-sistema.md)).
- **Avisar de los ejecutables nuevos en `/tmp`.** Muchos instaladores los dejan. Importa cuando se ejecutan (señal 2).
- **Buscar código malicioso dentro de los `.php`.** Son listas que envejecen y se esquivan. En una carpeta de subidas
  sobra el fichero, diga lo que diga.
- **Los registros de nginx y Apache.** Son otra fuente, con texto que escribe el atacante. Van en su propio ADR (H-1).
- **Cortar el proceso.** Atalaya observa y avisa, no actúa (R20).

## Compromiso

- **Una orden suelta que dura milisegundos no se ve.** Una webshell que solo lance `id` y `cat` se nota por el fichero,
  si está en una carpeta de subidas, o no se nota.
- **Quien no abra shell y salga por el puerto 443 se escapa** de las señales 1 y 3.
- **Un `.php` fuera de las subidas** (en un tema, por ejemplo) no se ve: ahí los pone cada actualización.
- **Un `.php` de las subidas que ya estaba y cambia no avisa.** Las cachés se reescriben solas. El primer día conviene
  mirar en `simular` qué hay.
- **Donde `nobody` no puede entrar no se ve nada.** Si la web crea siempre así sus carpetas, solo lo dicen el parte y
  `comprobar`.
- **Un `.php` que se sube, se usa y se borra en menos de 15 minutos no se ve.** Se puede bajar `subidas_cada` a 5.
- **Más de 1.000 ficheros que ejecutan código en las subidas** (una caché sin ignorar): solo se conocen los más
  recientes, y uno movido dentro de su carpeta, con fecha vieja, puede pasar por viejo.
- **Los contenedores quedan fuera.** Dentro es normal que haya `sh`, y pide otra forma de mirar. Para quien tenga la
  web en Docker, las señales 1, 2 y 4 no sirven todavía.
- **Lo que el atacante deje en el `crontab` de la web** corre dentro de `cron.service`, y las señales 1 y 2 no lo ven. El
  cambio en el `crontab` sí avisa ([ADR 0020](0020-cadena-de-ataque.md)).
- **Una aplicación propia en Python, Ruby o Perl** no se distingue de otro proceso con el mismo intérprete.
- **`sudo` no siempre lo cuenta.** `sudo -n` no deja nada en el registro de Debian, y el que trae Ubuntu 26.04 (sudo-rs)
  tampoco apunta los intentos fallidos. `su` sí, en los dos.
- **Las webs que lanzan tareas largas** darán un aviso falso hasta que se pongan en `ignorar`.
- `atalaya-procesos` trabaja 60 veces más a menudo, aunque cada pasada es corta.
- Si el atacante ya es root, puede salirse del grupo y esconderse.

## Comprobado antes de decidir

En el laboratorio, Debian 13 y Ubuntu 26.04, con un servicio de prueba como `www-data` que hacía de web atacada. Se ha
mirado con los permisos de la unidad `atalaya-procesos` de verdad:

- Una shell que se suelta con `setsid` y `nohup` pasa a colgar del proceso 1, pero **sigue en el grupo del servicio**.
- `www-data` no ha podido pasarse a otro grupo ni lanzar una unidad con `systemd-run`.
- Se ve el programa de cada proceso, también uno en `/tmp` cuando el servicio tiene su propio `/tmp`, y uno borrado de
  `/dev/shm` (estos dos, solo en Debian).
- No se puede leer `/proc/<pid>/fd` de otro usuario con los permisos de hoy.
- El usuario de cada conexión sale en la tabla de TCP.
- Lo que apuntan `sudo` y `su`, como se dice arriba.
- Recorrer unos 100 procesos cuesta menos de 10 ms.

## Comprobado al hacerlo (señales 1 a 4)

**En contenedores con systemd**, Debian 12 y 13 y Ubuntu 24.04 y 26.04, con el paquete instalado, nginx con php-fpm y
Apache con PHP, y una página con un fallo que ejecuta lo que le piden:

- Una shell, también con `setsid`; un programa en `/var/tmp`; uno borrado mientras corre; y una shell inversa: todas dan
  su aviso en los cuatro. Una orden de un segundo, ninguno.
- `su` y el `sudo` clásico fallidos salen en los cuatro. El contenedor de Ubuntu 26.04 no llevaba sudo-rs.
- Un `nginx` falso lanzado desde otro servicio no lo convierte en una web.
- Había un fallo de antes: desde systemd 257, una entrada del journal sin ninguna línea en la primera pasada fallaba en
  todas las siguientes ([ADR 0005](0005-recolector.md)).

**Un WordPress** en Debian 13, con los temporizadores en marcha: 15 minutos, unas 4000 visitas, 16 correos de PHP
lanzados por su cron, y PHP y nginx reinstalados y reiniciados a la mitad. **Ningún aviso de la web.** Después, una shell
por la web: aviso a los 126 segundos.

**En el laboratorio**, Debian 13 y Ubuntu 26.04, con la batería completa del [ADR 0016](0016-laboratorio-ataca.md), que
ahora entra también por la web: los avisos de la shell y de `su`, a los 112 o 113 segundos en las dos. El resto de la
batería, como antes. Cada pasada de `atalaya-procesos` gasta entre 0,06 y 0,33 segundos de CPU.
