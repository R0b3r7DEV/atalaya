# 0025. El cortafuegos en un servidor con Docker

Fecha: 2027-01-02 · Estado: aceptada

Docker escribe sus propias reglas en el cortafuegos cada vez que publica un puerto. Para Atalaya, hoy, cada tabla que
cambia es un paso de un atacante ([ADR 0020](0020-cadena-de-ataque.md)). Entrar por SSH y desplegar con
`docker run -p 8099:80` da un aviso **crítico** de «Posible ataque en marcha», además de uno urgente por cada tabla y otro
por el puerto. Quien lo reciba en cada despliegue dejará de mirar los avisos, también el día que sea verdad.

Ignorar esas tablas no vale: son las mismas en las que un atacante abriría una puerta.

## Decisión

### 1. La foto separa las reglas de Docker de las demás

Las reglas de Docker tienen formas fijas. La foto reconoce una lista cerrada de ellas, y cada una solo vale si se cumple
todo:

- está en la tabla y la cadena donde Docker la pone;
- su red (`docker0` o `br-` y 12 cifras) existe en el servidor;
- la dirección a la que lleva es de esa red, y **no es del propio servidor**.

Lo que no encaje entero es de una persona, y avisa como hasta ahora. `DOCKER-USER` siempre lo es, y también el salto a ella: quitarlo anularía las reglas
del dueño. Con más de 500 puertos publicados, la tabla entera es de una persona: nadie esconde uno entre miles.
Así, la huella de cada tabla deja de cambiar con los despliegues.

De las de Docker se guardan una huella, común a todas, y los puertos publicados. Ninguna dirección.

### 2. Qué avisa

| Qué cambia | Hoy | Con este ADR |
| --- | --- | --- |
| Docker publica un puerto a la red | Un urgente por tabla, otro por el puerto y un crítico | Un urgente: «Docker ha publicado el puerto tcp 8099» |
| Docker publica un puerto solo en `127.0.0.1` | Un urgente por tabla y un crítico | Parte diario |
| El programa de Docker que escucha en ese puerto se abre o se cierra | Un urgente | Nada al abrirse; al cerrarse, parte |
| Otras reglas de Docker (una red nueva, un contenedor que se borra) | Un urgente por tabla y un crítico | Parte diario |
| Cualquier otra regla | Urgente, y cuenta como paso | Igual |

El puerto publicado sale de la propia regla. Se ve también cuando Docker no deja ningún programa a la escucha
(`userland-proxy` apagado), que hoy no se ve como puerto. Estos avisos tienen su propio cupo diario: diez despliegues no
callan el de un puerto que abra un atacante.

### 3. Cómo cuenta en la cadena de ataque

- **Todo lo que haga Docker tras una entrada es un solo paso**, por muchos puertos que publique. No llega a dos, así que
  un despliegue no es una cadena. Con cualquier otro paso (un usuario, una clave, una tarea de cron), sí.
- **Sin nadie conectado,** solo cuenta un puerto publicado a la red. Si Docker lo había quitado en los 15 minutos
  anteriores, no: es un contenedor que se ha vuelto a crear.

### 4. Al actualizar

Las huellas de las tablas con reglas de Docker cambian de forma. La primera foto de la versión nueva será el punto de
partida del cortafuegos, sin avisar. Lo que cambie en él justo en ese minuto no se verá.

## Por qué

- **Un aviso por despliegue, que dice lo que importa:** qué puerto queda abierto.
- **No se ignora nada.** Lo que pasa a callarse sigue en el parte.
- **Imitar a Docker no sirve para abrir una puerta al servidor.** Solo puede llevar a un contenedor, y publicar un puerto
  avisa igual.
- **Sin permisos nuevos y sin hablar con Docker.** Las redes se leen en `/proc`.

## Alternativas descartadas

- **Poner `ip filter` e `ip nat` en `ignorar_tablas`.** Ahí mismo abriría la puerta un atacante.
- **Contar todo cambio del cortafuegos como un solo paso.** Con el puerto seguirían siendo dos, y taparía cambios que no son
  de Docker.
- **Subir `pasos` a 3.** Haría más lenta la detección de todos los ataques.
- **Fiarse de que Docker esté instalado, o de quién ha entrado.** Un atacante entra con la cuenta de alguien.
- **Preguntar a Docker qué ha publicado.** Su socket da, en la práctica, el control del servidor.

## Compromiso

- **Un root que publique un puerto de un contenedor a mano,** con la forma exacta de Docker, sale como si fuera Docker.
  Avisa igual, pero cuenta como un solo paso.
- **Un contenedor que se cae o que alguien para** ya no da un aviso urgente por su puerto: va al parte. Desde el
  cortafuegos no se distingue de un despliegue.
- **Si quita una regla de aislamiento entre redes de Docker,** solo irá al parte.
- **Una versión nueva de Docker puede traer formas nuevas.** Hasta añadirlas, avisará como hoy: de más, no de menos.
- **Siguen como hoy** las redes con nombre propio, los puertos publicados por IPv6, Swarm, Podman, Kubernetes y el modo
  `nftables` de Docker 29.
- **Un contenedor con `--privileged` o con el disco del servidor dentro** también sirve para quedarse, y Atalaya no lo ve
  como un paso. No lo cambia este ADR; merece uno propio.

## Comprobado antes de decidir

Un prototipo en Debian 13 con Docker 26.1 y Ubuntu 26.04 con Docker 29.1, este último con ufw:

- Crear redes, publicar puertos (a todos, en `127.0.0.1`, UDP), reiniciar un contenedor y reiniciar Docker no cambia la
  huella de las reglas de las personas. Falta reconocer una forma, la de la red interna en Docker 29.
- Se ven como ajenas a Docker: aceptar un puerto en la cadena `DOCKER`, una regla en `DOCKER-USER`, un reenvío a internet,
  una red que no existe, abrir el paso a todo lo que no sea de Docker y una forma buena en otra cadena.
- **El prototipo dejó pasar un reenvío al propio servidor** (la dirección de `docker0`, puerto 22). De ahí la tercera
  condición, que todavía no se ha probado.
