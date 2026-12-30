# 0016. El laboratorio ataca: una batería de ataques reproducible, con el aviso que debe salir

Fecha: 2026-12-29 · Estado: propuesta

Las pruebas de los contenedores comprueban que cada pieza hace lo que dice: dada una línea, sale un evento; dado un
evento, sale un aviso. No comprueban lo que importa a quien instala Atalaya: que, si alguien ataca su servidor, le
llega el aviso que tiene que llegar, a tiempo y sin datos que no deben salir. El hito H3 del [plan](../plan.md) pide
justo eso: «cada ataque, con su prueba automática y el aviso que debe salir».

El laboratorio ([guía](../laboratorio.md)) tiene dos servidores, con systemd, fail2ban y cortafuegos de verdad:

- **lab-debian** (endurecido): SSH solo con clave, nftables y un `.env` señuelo publicado por error.
- **lab-ubuntu** (descuidado): ufw y un usuario `victima` con contraseña débil.

Los requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

`laboratorio/ataques.sh IP_DE_LAB_DEBIAN IP_DE_LAB_UBUNTU [endurecido] [descuidado]` lanza una batería de ataques
reales contra los dos servidores. Comprueba, para cada ataque, lo que tiene que dar Atalaya. Los resultados y lo
que falta se cuentan en el [informe del H3](../informe-h3.md).

### Quién ataca a quién

| Escenario | Atacante | Objetivo | Ataques |
| --- | --- | --- | --- |
| endurecido | lab-ubuntu | lab-debian | Escaneo, fuzzing web y fuerza bruta. Después, como si ya fuera root: parar fail2ban, un usuario con sudo, una clave en root, una tarea de cron y `/etc/ld.so.preload` |
| descuidado | lab-debian | lab-ubuntu | Escaneo, fuerza bruta, la contraseña adivinada, una clave plantada, una puerta trasera y un minero, todo sin ser root |

- **Cada servidor ataca al otro.** Los ataques salen de una máquina del laboratorio hacia la otra, por la red interna
  y sin internet.
- **Solo con lo que trae el sistema:** bash (`/dev/tcp`), ssh, curl y python3. Ni nmap, ni hydra, ni ffuf: el
  laboratorio no sale a internet para instalarlos.
- **El Mac solo manda órdenes por SSH** (con una sola conexión por máquina, `ControlMaster`). De él no sale ningún
  ataque, y no usa `sudo`.
- **Lo que haría un atacante que ya es root,** como parar fail2ban o crear un usuario, se hace con el `sudo` del
  administrador. El objetivo es probar que Atalaya lo ve, no cómo se llega a root.

### Atalaya, sin tocar

La batería no lanza las unidades de Atalaya a mano: espera a sus temporizadores, como en un servidor de verdad. Así
mide el tiempo real hasta cada aviso, desde que empieza el ataque hasta el `momento` del mensaje en la salida. Lee lo
que deja Atalaya como el usuario `atalaya` (`setpriv`), con `laboratorio/ataques/ver.py`, que no escribe nada:

- los mensajes de la salida;
- los contadores de hoy del analizador, que son lo que acabará en el parte diario.

### Qué se espera de cada ataque

| Lo esperado | Cuándo es BIEN |
| --- | --- |
| Un aviso | Llega un aviso de esa gravedad, con ese título, en 8 minutos como mucho (20 para el minero) |
| El parte diario | Suben los contadores que cuenta el parte: paquetes, fallos de SSH o baneos. Sin aviso, por diseño ([ADR 0009](0009-fail2ban.md), [ADR 0010](0010-nftables.md)) |
| Nada (hueco conocido) | Atalaya todavía no puede verlo, y no lo ha visto. Sale como **HUECO**, y el informe lo apunta como algo pendiente |

Si un ataque no da lo esperado, es **FALLO**, y la batería sale con un código distinto de 0. Al final, comprueba
también que ningún mensaje de la batería lleva algo con forma de IP (R16).

### Repetible y sin dejar rastro

- **Nombres propios en cada batería:** el usuario, la clave, la tarea de cron y el puerto llevan un número al azar.
  Así el freno (R7) no calla un aviso por parecerse a uno de la batería anterior.
- **No se repite antes de una hora** (`repetir_tras`): hay avisos con clave fija, como `/etc/ld.so.preload` o la
  carga de la CPU. `FORZAR=1` la lanza igual.
- **Siempre se deshace todo**, también si se corta a medias (`trap EXIT`), con una función por escenario que se
  puede lanzar dos veces sin romper nada. `/etc/ld.so.preload` solo se borra si lo ha creado la batería.
- **Los resultados se guardan en `laboratorio/resultados/`,** fuera de git, una línea por ataque y sin IPs: solo
  nombres de máquinas, títulos de avisos y números.

### La regla `log` de nftables, fija en lab-debian

Sin ella, el escaneo no deja nada que contar ([ADR 0010](0010-nftables.md)). Va en `laboratorio/debian.yaml`, como
última regla de la cadena `input`. Así una máquina recreada ya la trae.

## Por qué

- **Ataques de verdad, contra servicios de verdad:** solo así se prueban a la vez las piezas que las pruebas
  unitarias prueban por separado:
  - el registro que escribe sshd;
  - el formato de fail2ban de cada versión;
  - el aislamiento de las unidades de systemd;
  - el freno;
  - el tiempo que tardan los temporizadores.
- **Cada servidor ataca al otro, y no una Kali:** las dos máquinas se crean solas con `laboratorio/crear.sh`, y la
  batería corre igual en cualquier Mac con el laboratorio montado. Una Kali hay que encenderla aparte, no forma parte
  del laboratorio reproducible, y es la máquina de HTB: mezclarla con estas pruebas es fácil de hacer mal (la VPN).
- **Esperar a los temporizadores:** el tiempo hasta el aviso es parte de lo que se prueba. Forzar las pasadas lo
  escondería.
- **Apuntar los huecos y no esconderlos:** un ataque que Atalaya no ve tiene que estar escrito. Si no, nadie sabe que
  le falta.

## Alternativas descartadas

- **Probar en la CI con contenedores:** no hay systemd con sus temporizadores, ni fail2ban, ni nftables de verdad, ni
  otra máquina que ataque.
- **Atacar desde el Mac:** el Mac llega a la red interna, pero su sistema no se usa para pruebas (reglas del
  proyecto). Además, el atacante sería otra máquina distinta en cada Mac.
- **Herramientas de ataque (nmap, hydra, ffuf):** hacen lo mismo más deprisa, pero necesitan internet para
  instalarse. Lo que aquí importa no es la herramienta, sino que el servidor recibe los mismos paquetes, intentos y
  peticiones.
- **Forzar las pasadas de Atalaya** (`systemctl start` de cada unidad): más rápido, pero no mide lo que tardaría de
  verdad.

## Compromiso

- **Tarda:** alrededor de una hora, sobre todo por los temporizadores y por la carga media de 15 minutos que mira el
  minero. No corre en la CI. Se lanza a mano, antes de cada versión y después de cada cambio en una fuente o en una
  regla.
- **Solo prueba lo que hay en el laboratorio:** Debian 13 y Ubuntu 26.04, con su configuración. Debian 12 y Ubuntu
  24.04 solo se prueban en los contenedores.
- **Son ataques simulados, no exploits:**
  - el minero es un bucle que gasta CPU, con nombre de minero;
  - la puerta trasera es `python3 -m http.server`;
  - lo de root se hace con `sudo`.
  Lo que ve el servidor (el registro, los ficheros, los puertos, la carga) es el mismo que con un ataque real.
- **El atacante no comprueba la clave del servidor** (`StrictHostKeyChecking=no`), como no la comprobaría un atacante
  de verdad. Las conexiones de control desde el Mac sí la comprueban, con su propio `known_hosts`.
- **La contraseña débil de `victima` está en el repositorio a propósito:** solo existe en el laboratorio, que no sale
  a internet.
- **La batería deja mensajes en la salida de los dos servidores:** los de los ataques y los de deshacerlos. Hasta que
  haya envío (H4), se quedan allí. La batería no arranca si ya hay 150 o más, porque con 200 la salida está llena.
