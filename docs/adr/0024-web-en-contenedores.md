# 0024. La web dentro de contenedores

Fecha: 2027-01-01 · Estado: aceptada

El [ADR 0023](0023-acceso-por-la-web.md) ve a quien entra por la web solo si la web es un servicio del servidor. Muchas
están en Docker, y ahí Atalaya no ve nada: `comprobar` dice que hay contenedores y que no los vigila.

El problema es separar tres cosas que por fuera se parecen: la shell de un atacante, la que abre el administrador con
`docker exec` y la que usan muchos contenedores para arrancar.

## Decisión

**Mirar los contenedores desde fuera, en `/proc`**, en la pasada de cada minuto de `atalaya-procesos` y sin permisos
nuevos. Se hace en dos partes, cada una con su PR.

### Qué contenedores se miran

- Los de Docker que tienen dentro un servidor web conocido (la lista del ADR 0023).
- Una aplicación propia (Node, Python…) se añade por su nombre, con una opción nueva, `contenedores`, en `[web]`.

A qué contenedor pertenece un proceso lo dice su cgroup. El nombre sale de `/var/lib/docker/containers`, que solo puede
escribir root y que Atalaya ya lee ([ADR 0019](0019-software-sin-vigilar.md)).

### Parte 1: qué corre dentro

Las señales 1, 2 y 3 del ADR 0023: una shell, un programa temporal o borrado y una conexión rara. Para saber de quién es
cada proceso se sigue su cadena de padres hasta salir del contenedor:

| De dónde cuelga | Qué es | Avisa |
| --- | --- | --- |
| Del proceso principal del contenedor | La aplicación, o quien ha entrado por ella | Sí, si da una señal |
| De otro proceso que cuelga de fuera | `docker exec`: el administrador, o una comprobación de salud | No |
| Es el propio proceso principal | El arranque (`sh -c …`) | No |

El principal es el más antiguo de los que cuelgan de fuera. Un proceso que pierde a su padre pasa a colgar del principal:
por eso `setsid` y `nohup` no sirven para parecer `docker exec`. Con `--pid=host` o `--pid=container:…` no es así: pasa a
colgar de fuera, no se distingue de `docker exec`, y ahí se mira todo. También avisará una shell del administrador.

En una aplicación propia, una shell que arranca en los primeros 10 segundos cuenta como suya, igual que en el ADR 0023.
Junto a un servidor web conocido, solo si ya estaba cuando el servidor empezó a atender, como el bucle que renueva los
certificados en muchos `compose`. Quien entra por la web entra después, también en los primeros segundos tras un reinicio.

Un intérprete (Python, Perl, Ruby) que arranca con el contenedor, con esa misma regla, también es de la aplicación, y los
que salgan después con su misma ruta: gunicorn y supervisord renuevan sus procesos.

Los usuarios de un contenedor salen por su número (`uid33`) y nunca se juntan con los del servidor. El 1000 de dentro
suele ser otra persona fuera, y un `sudo` suyo fallido parecería de la web. Lo que cuelga de `user.slice` no cuenta como
contenedor: ahí cualquier usuario puede crear un grupo con el nombre que quiera.

En las conexiones cuentan todas las del contenedor, también las de root, porque su red es solo suya. Si usa la red del
servidor, cuentan solo las del usuario de la web.

### Parte 2: los `.php` en las subidas

Los volúmenes están en `/var/lib/docker/volumes`, cerrada para `nobody`. Root abre **solo la carpeta del volumen**, sin
seguir enlaces, y se la pasa ya abierta al proceso de `nobody`, que busca desde ahí. Root no abre nada de lo que hay
dentro.

`nobody` no puede ver qué volúmenes hay, pero con `..` sí llegaría a otro si sabe su nombre y está abierto a todos. Por eso
la búsqueda nunca entra por `..` ni por un enlace: uno puesto por el atacante no la saca del volumen. De un enlace solo mira
a qué tipo de cosa lleva, también como `nobody`. Uno absoluto se mira en el servidor, no dentro del contenedor, y puede dar
un aviso de más.

- **Qué se mira:** `uploads`, `upload`, `files` y `media` dentro de cada volumen, y el volumen entero si está montado en una
  de ellas y en ningún otro contenedor es la web. Como mucho 50, primero los de las webs, todos en una sola vuelta, con los mismos topes que `/var/www`.
- **De qué contenedor es** lo dice root, que lo lee de la configuración de Docker. El proceso de `nobody` lee cosas del
  atacante y no puede decirlo.
- **Un volumen que no se conocía es un punto de partida.** Lo que ya tenía sale en el parte y no avisa: si no, avisaría cada
  vez que se recrea un contenedor con un volumen sin nombre.
- **Uno que falta se recuerda 30 días.** Si vuelve con un `.php` de más, avisa.
- **Lo que no se puede mirar** solo se dice si es de una web o de unas subidas. Los de las bases de datos están cerrados.
  Pero si alguien cierra una carpeta y tapa unas subidas que se vigilaban, avisa, esté donde esté.
- **Si cambia cómo se mira un volumen** (otro contenedor lo monta en otro sitio), lo que ya estaba por su fecha no avisa.

### El aviso

El mismo del ADR 0023, con el nombre del contenedor y sus órdenes: `docker pause` para cortar y no usar
`docker compose down`. `pause` lo congela con todo dentro; `stop` borra los contenedores creados con `--rm`.

## Por qué

- **Sin permisos nuevos y sin hablar con Docker.** Vale con lo que Atalaya ya puede leer.
- **Nada que instalar en los contenedores.** El atacante no puede pararlo desde dentro.

## Alternativas descartadas

- **El socket de Docker.** Da lo mismo más cómodo, pero quien lo controla es, en la práctica, root.
- **Un agente en cada contenedor.** Obliga a cambiar las imágenes de cada cliente, y quien entra puede pararlo.
- **Avisar de cualquier shell en cualquier contenedor.** Las usan muchas bases de datos y tareas programadas.
- **Fiarse del usuario o de la hora** para reconocer al administrador. En muchos contenedores todo corre como root.

## Compromiso

- **`su` dentro de un contenedor no se ve.** No llega al registro del servidor.
- **En Alpine casi todo es `busybox`:** un `sleep` o un `crond` se ve igual que una shell. Si dura más de 10 segundos en
  un contenedor con servidor web, avisará hasta que se ponga en `ignorar`, y entonces tampoco se verá ahí una shell.
- **Un atacante que use el mismo intérprete que la aplicación** (otro `python3` en una web de Python) no se ve.
- **Una shell que el administrador deje suelta** con `setsid` dentro de `docker exec` parecerá la de un atacante.
- **Quien cambie lo que ejecuta la comprobación de salud** puede correr dentro de ella sin que se vea, mientras dure. Lo
  que deje corriendo después sí se ve.
- **Un contenedor con `--privileged` o con el socket de Docker dentro** da el control del servidor. Esto no lo evita.
- **Las subidas que no estén en un volumen** quedan fuera, y las de un volumen en un disco de red, también: si el otro lado
  no responde, abrirlo dejaría parada la foto del sistema. `comprobar` lo dice.
- **Un `.php` que llega a la vez que un volumen nuevo** no avisa: está en su punto de partida, y sale contado en el parte.
- **Varios programas en un contenedor:** una tarea de `cron` de más de 10 segundos, o una shell o un Python que
  supervisord lance después del servidor web, avisarán hasta que se pongan en `ignorar`.
- **Con `--network host`** la red es la de todos. Si en el servidor hay un usuario con el mismo número que el de dentro,
  una conexión suya se tomará por del contenedor.
- **Si Docker guarda sus datos en otra carpeta** (`data-root`, `userns-remap`, el paquete de snap) no se leen los nombres.
  Los servidores conocidos se vigilan igual, con su identificador; una aplicación propia hay que ponerla por él.
- **Podman, Kubernetes, containerd sin Docker y Docker sin root** quedan fuera: no se han probado. `comprobar` lo seguirá
  diciendo. Un contenedor con `--cgroup-parent` y el controlador `cgroupfs` tampoco se ve, y ese no lo dice.

## Comprobado antes de decidir

Debian 13 con Docker 26.1 y Ubuntu 26.04 con Docker 29.1, mirando con los permisos de la unidad `atalaya-procesos`:

- Se leen el programa, el usuario, el padre y la tabla de conexiones de cada proceso, y el nombre del contenedor.
- En un WordPress con un fallo: una shell, otra con `setsid`, otra con `setsid` y `nohup`, un programa en `/tmp` y otro ya
  borrado. Todos cuelgan del proceso principal. También una shell en una aplicación de Node.
- `docker exec` cuelga de fuera, también la shell abierta dentro de otra.
- Lo que deja corriendo una comprobación de salud pasa a colgar del principal, también con `--init`.
- Un `su` fallido no deja nada en el journal del servidor.
- `nobody` no entra en el volumen por su ruta ni ve los demás con `..`, y sí encuentra el `.php` desde la carpeta abierta.

En Docker Desktop, recién arrancados y sin visitas, ningún aviso con Nextcloud, Drupal, MediaWiki, Matomo, phpMyAdmin,
Apache, Caddy, Adminer y el cron de Nextcloud. Ghost y Joomla no arrancaron sin base de datos y no se han podido mirar.

Falta probar, al hacerlo: conexiones raras de verdad desde un contenedor (el laboratorio no sale a internet), webs con
visitas y con tareas programadas, y Debian 12 y Ubuntu 24.04.
