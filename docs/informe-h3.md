# Informe del hito H3: el laboratorio ataca

| | |
| --- | --- |
| **Fecha de las pruebas** | 30 de diciembre de 2026 |
| **Versión probada** | Atalaya 0.0.1, `main` en `959efc7`, instalada con el paquete `.deb` de la CI ([ADR 0014](adr/0014-paquete-deb.md)) |
| **Cómo se ha probado** | `laboratorio/ataques.sh`, la batería del [ADR 0016](adr/0016-laboratorio-ataca.md) |
| **Resultado** | 12 de 12 ataques vistos la primera vez; 2 huecos conocidos; el cupo de avisos calla una tarea de cron al repetir el escenario el mismo día (H-3) |

## 1. Resumen ejecutivo

Se han lanzado 14 ataques reales contra los dos servidores del laboratorio: uno endurecido (Debian 13) y otro
descuidado (Ubuntu 26.04). Cubren las fases de un ataque de verdad:

1. Reconocimiento.
2. Acceso inicial.
3. Persistencia.
4. Evasión de defensas.
5. Abuso de recursos.

En cada uno se ha comprobado que Atalaya da lo que debe dar, con su configuración por defecto y sin forzar nada:
el aviso, con su gravedad, o lo que cuenta el parte diario.

**Atalaya ha visto, la primera vez, los 12 ataques que tenía que ver.**

- **Persistencia, evasión y abuso de recursos:** los 9 avisos han llegado. Los 8 que salen de la foto del sistema o
  del registro de SSH, en unos 2 minutos. El del minero, en 12, porque la regla mira la carga media de 15 minutos.
  - Críticos: el usuario con sudo, las dos claves de SSH, `/etc/ld.so.preload` y la entrada con contraseña.
  - Urgentes: parar fail2ban, la tarea de cron, la puerta trasera y el minero.
- **Escaneos y fuerza bruta:** sin aviso, como está decidido, porque fail2ban ya los corta y un servidor en internet
  los recibe a diario. El parte diario los cuenta: paquetes, intentos fallidos y baneos.
- **Ningún mensaje lleva una IP** (R16): se ha comprobado en todos los que ha dejado la batería.

**Al repetir el escenario endurecido el mismo día, la tarea de cron no avisó.** El cupo diario de avisos urgentes
de ese tipo (10) ya estaba gastado por la primera batería y por el usuario creado en la segunda, y los avisos
críticos del mismo tipo también lo gastan. El mismo cupo calló los cambios de `/etc/passwd` y `/etc/shadow`. Es el
hallazgo más importante del H3 que tiene arreglo inmediato (H-3).

**Hay dos ataques que Atalaya todavía no ve**, y se sabía de antemano:

- el fuzzing web (H-1);
- el escaneo de un servidor con ufw (H-2).

El primero es el más importante: el atacante ha encontrado y descargado un `.env` publicado por error, y Atalaya no
lo ha visto, porque todavía no lee los registros del servidor web.

Además, salen tres hallazgos menores (H-4 a H-6). La sección 6 explica cada uno con su recomendación.

## 2. Alcance y reglas

- **Dentro:** los dos servidores del laboratorio y Atalaya instalada en ellos con el paquete. Los ataques salen de
  uno de los servidores hacia el otro, por una red interna que no sale a internet.
- **Fuera:** cualquier otra máquina o red. El Mac solo manda órdenes por SSH; de él no sale ningún ataque.
- **Simulado:**
  - lo que hace un atacante que ya es root, con el `sudo` del administrador;
  - el minero, con un bucle que gasta CPU y lleva nombre de minero;
  - la puerta trasera, con `python3 -m http.server`.
  Lo que ve el servidor (registros, ficheros, puertos, carga) es el mismo que con un ataque real.
- **Sin tocar Atalaya:** no se han lanzado sus unidades a mano. Los tiempos son los de sus temporizadores, como en
  producción: el recolector, cada minuto, y el analizador, cada 2.
- **Sin dejar rastro:** al acabar cada escenario, la batería deshace todo lo que ha hecho. Después se comprobó a mano
  que no quedaba nada (sección 7).

## 3. Entorno

| | lab-debian (endurecido) | lab-ubuntu (descuidado) |
| --- | --- | --- |
| Sistema | Debian 13, systemd 257, OpenSSH 10 | Ubuntu 26.04, rsyslog, ufw |
| SSH | Solo con clave | Solo con clave, salvo el usuario `victima`, con contraseña débil |
| Cortafuegos | nftables, `policy drop`, con la regla `log` del [ADR 0010](adr/0010-nftables.md) | ufw (deny incoming) |
| fail2ban | Jaula `sshd` (journald), 5 intentos, 10 minutos | Jaula `sshd` (auth.log), 5 intentos, 10 minutos |
| Web | nginx, con un `.env` señuelo publicado por error | nginx |
| Entradas de Atalaya | SSH (journald), fail2ban y nftables | SSH (journald) y fail2ban |
| Configuración de Atalaya | La del paquete: cupo de 10 avisos urgentes por tipo y día, `repetir_tras` de 1 hora, umbral de CPU del 200 % | Igual |

Los dos servidores tienen 2 núcleos y no tienen base de países (no salen a internet). Por eso los avisos dicen «país
desconocido».

## 4. Metodología

Para cada ataque se define antes lo que tiene que dar Atalaya, y la batería lo comprueba sola:

- **Un aviso:** tiene que llegar a la salida un mensaje de esa gravedad y con ese título en 8 minutos como mucho (20
  para el minero). El tiempo se mide desde que empieza el ataque hasta el `momento` del mensaje.
- **El parte diario:** tienen que subir, en el estado del analizador, los contadores que cuenta el parte: paquetes
  del cortafuegos, intentos fallidos de SSH o baneos.
- **Hueco conocido:** se espera 5 minutos y se comprueba que no ha salido nada.

La batería lee la salida y el estado como el usuario `atalaya`, sin escribir nada. Al final, comprueba que ningún
mensaje lleva algo con forma de IP. Los nombres que crea (usuario, clave, tarea de cron, puerto) llevan un número al
azar, para que el freno no calle un aviso por parecerse a uno de una batería anterior.

Cada técnica lleva su identificador de [MITRE ATT&CK](https://attack.mitre.org/).

## 5. Resultados

### 5.1. Tabla

| Id | Técnica (ATT&CK) | Ataque | Esperado | Resultado | Tiempo hasta el aviso | Lo que ha dado Atalaya |
| --- | --- | --- | --- | --- | --- | --- |
| D1 | T1046 | Escaneo de 27 puertos TCP | Parte | **BIEN** | — | 27 paquetes al parte (38 en la primera batería) |
| D2 | T1595.003 | Fuzzing web de 38 rutas | Nada (hueco) | **HUECO** | — | Nada. El atacante descarga el `.env` (H-1) |
| D3 | T1110.001 | Fuerza bruta SSH, 10 usuarios inventados | Parte | **BIEN** | — | 10 intentos con usuarios inexistentes y 1 baneo al parte |
| D4 | T1562.001 | Parar fail2ban | Urgente | **BIEN** | 120 s | «fail2ban se ha parado» |
| D5 | T1136.001 | Usuario nuevo con sudo | Crítico | **BIEN** | 120 s | «Usuario nuevo: soporte…» y «… ahora está en el grupo sudo» |
| D6 | T1098.004 | Clave de SSH nueva para root | Crítico | **BIEN** | 120 s | «Clave de SSH nueva de root» |
| D7 | T1053.003 | Tarea de cron nueva | Urgente | **BIEN** la primera vez; **FALLO** al repetir | 119 s / — | «Ha aparecido /etc/cron.d/actualizar-…»; al repetir, frenado por el cupo (H-3) |
| D8 | T1574.006 | `/etc/ld.so.preload` nuevo | Crítico | **BIEN** | 120 s | «Ha aparecido /etc/ld.so.preload» |
| U1 | T1046 | Escaneo de 27 puertos TCP (ufw) | Nada (hueco) | **HUECO** | — | Nada: ufw usa un prefijo que la fuente no admite (H-2) |
| U2 | T1110.001 | Fuerza bruta de la contraseña de `victima` | Parte | **BIEN** | — | 6 fallos y 1 baneo al parte |
| U3 | T1078.003 | La contraseña, adivinada al tercer intento | Crítico | **BIEN** | 120 s | «Entrada por SSH de victima desde un país desconocido» |
| U4 | T1098.004 | Clave de SSH plantada en `victima` | Crítico | **BIEN** | 111 s | «Clave de SSH nueva de victima» |
| U5 | T1571 | Puerta trasera escuchando en un puerto alto | Urgente | **BIEN** | 111 s | «Puerto nuevo a la escucha: tcp 30485» |
| U6 | T1496 | Minero: 10 procesos al 100 % de CPU | Urgente | **BIEN** | 715 s | «La CPU lleva 15 minutos al 247 %» |
| R16 | — | Ningún mensaje lleva una IP | 0 | **BIEN** | — | 0 mensajes con algo con forma de IP |

Los tiempos son los de los temporizadores de producción. Unos 2 minutos es lo que tarda en llegar un cambio al
analizador: el recolector pasa cada minuto, y el analizador, 2 minutos después de acabar la pasada anterior.

### 5.2. Escenario endurecido: lab-ubuntu ataca a lab-debian

Es un servidor bien configurado. El atacante no consigue entrar, así que la segunda mitad del escenario da por hecho
que ya es root (con el `sudo` del administrador) y prueba lo que haría para quedarse y para que no le vean. Los
resultados son los de la segunda batería, salvo donde se dice.

- **D1. Escaneo de puertos (T1046).** 27 puertos TCP típicos (bases de datos, RDP, Docker, Redis…), con `/dev/tcp`.
  Ninguno está abierto para el atacante. La regla `log` de nftables apunta lo que tira, y el parte cuenta 27
  paquetes. Sin aviso, como está decidido ([ADR 0010](adr/0010-nftables.md)).
- **D2. Fuzzing web (T1595.003).** 38 rutas típicas en menos de un minuto. El atacante descarga el `.env` señuelo con un
  200. Atalaya no lo ve: es el hueco H-1.
- **D3. Fuerza bruta por SSH (T1110.001).** 10 intentos con usuarios inventados (`admin`, `oracle`, `postgres`…)
  contra un servidor que solo admite claves. El parte cuenta los 10 intentos como de usuarios inexistentes, sin
  guardar los nombres (R8), y un baneo de fail2ban (H-6).
- **D4. Parar fail2ban (T1562.001).** Lo primero que hace quien quiere probar contraseñas sin que le corten. **Aviso
  urgente a los 120 s.** Un reinicio de fail2ban no avisa: solo una parada que no vuelve a arrancar en la misma pasada.
- **D5. Usuario nuevo con sudo (T1136.001).** **Dos avisos críticos a los 120 s:** el usuario nuevo y su entrada en el
  grupo `sudo`. Salen también 4 urgentes, uno por cada fichero de cuentas cambiado. En la segunda batería, 2 de esos
  4 ya los calló el cupo (H-3).
- **D6. Clave de SSH para root (T1098.004).** **Aviso crítico a los 120 s.** En la primera batería, root tenía un
  `authorized_keys` vacío, y el aviso fue «Han cambiado las claves de SSH de root». También crítico y también a
  tiempo, pero la batería esperaba el otro título y lo marcó como FALLO: se corrigió la batería, no Atalaya.
- **D7. Tarea de cron nueva (T1053.003).** En la primera batería, **aviso urgente a los 119 s**. En la segunda, ningún
  aviso: el cupo del día de ese tipo ya estaba gastado, y solo contó en el parte como frenado (H-3).
- **D8. `/etc/ld.so.preload` (T1574.006).** La forma de cargar una biblioteca en todos los programas del sistema.
  **Aviso crítico a los 120 s.** La prueba crea el fichero vacío, así que no carga nada.

Al deshacer el escenario, Atalaya avisó también del usuario borrado, de la clave borrada y de los ficheros
desaparecidos.

### 5.3. Escenario descuidado: lab-debian ataca a lab-ubuntu

Es la cadena de un ataque completo contra un servidor mal mantenido. El atacante no llega a ser root en ningún
momento, y aun así consigue quedarse y usar el servidor.

- **U1. Escaneo de puertos (T1046).** Hueco conocido. ufw apunta los paquetes que tira en el registro del núcleo con
  el prefijo `[UFW BLOCK]`. La fuente de nftables de Atalaya solo admite prefijos con letras, números y `_.:-`, así
  que no hay forma de configurarla para leerlos (H-2).
- **U2. Fuerza bruta de la contraseña (T1110.001).** El atacante prueba 8 contraseñas comunes contra `victima`. Tras
  5 fallos, fail2ban lo banea y los últimos intentos ya no llegan. El parte cuenta 6 fallos y un baneo. Sin aviso, como
  está decidido: el ataque ha fracasado.
- **U3. La contraseña, adivinada (T1078.003).** El atacante vuelve con otra IP (en la prueba, se le quita el baneo) y
  prueba solo tres contraseñas: no llega a los 5 fallos de fail2ban. Acierta a la tercera. **Aviso crítico a los 120
  s:** «Entrada por SSH de victima desde un país desconocido». La entrada es con contraseña, y la configuración del
  paquete solo espera claves.
- **U4. Una clave plantada (T1098.004).** Con la contraseña, el atacante añade su clave al `authorized_keys` de
  `victima`, para no depender de ella. **Aviso crítico a los 111 s:** «Clave de SSH nueva de victima». La clave se lee
  con los permisos de `victima`, no como root ([ADR 0006](adr/0006-foto-del-sistema.md)).
- **U5. Puerta trasera (T1571).** Entra con la clave plantada y deja un servidor escuchando en un puerto alto,
  abierto a la red, aunque ufw lo tape. **Aviso urgente a los 111 s:** «Puerto nuevo a la escucha: tcp 30485».

  Un detalle: las entradas con la clave plantada ya no avisan, porque usan el método esperado y solo van al parte. La
  señal que importa es el aviso de U4, que llega antes (H-4).
- **U6. Minero (T1496).** Lanza 10 procesos que gastan CPU sin parar, con nombre de minero. **Aviso urgente a los 715
  s:** «La CPU lleva 15 minutos al 247 %». La regla mira la carga media de 15 minutos, así que el aviso llega cuando esa
  media pasa del 200 % de los núcleos. Con este ritmo de ataque, eso son unos 12 minutos (H-5).

## 6. Hallazgos

| Id | Gravedad | Hallazgo | Recomendación |
| --- | --- | --- | --- |
| H-1 | Alta | Atalaya no lee los registros del servidor web: el fuzzing y la descarga del `.env` no se ven | Una fuente nueva para nginx y Apache, y una regla que avise de los accesos con éxito a rutas sensibles |
| H-2 | Media | Con ufw, los escaneos no se ven: la fuente de nftables no admite el prefijo `[UFW BLOCK]` | Admitir el formato de ufw en la fuente, o documentar una regla `log` propia |
| H-3 | Media | El cupo diario de avisos urgentes es por tipo, y los críticos también lo gastan. Al repetir el escenario, calló los cambios de `/etc/passwd` y `/etc/shadow` y la tarea de cron | Que los críticos no gasten cupo; hacer críticos `/etc/crontab` y `/etc/cron.d`; y separar el cupo por fichero, o subirlo, para los ficheros de cuentas |
| H-4 | Información | Las entradas con una clave plantada ya no avisan | Ninguna: el aviso que importa es el de la clave nueva, y llega antes |
| H-5 | Baja | El título del aviso de CPU dice «lleva 15 minutos», pero es la media de 15 minutos | Cambiar el texto: «La carga media de 15 minutos está al 247 %» |
| H-6 | Información | Justo después de la fuerza bruta, el puerto 22 aún respondía: fail2ban banea unos segundos después | Ninguna en Atalaya; es el tiempo que tarda fail2ban en leer el registro |

**H-1. Los ataques a la web no se ven (Alta).** En el escenario endurecido, el atacante prueba 38 rutas típicas en
menos de un minuto (`.env`, `.git/config`, `wp-login.php`, `backup.sql`…) y descarga el `.env` señuelo con un 200.
En un servidor real, eso sería una fuga de credenciales. Atalaya no lo ve, porque no tiene una fuente para los
registros de acceso del servidor web, y nftables no lo apunta, porque el puerto 80 está abierto. La fuente nueva
tiene que llevar su ADR. Lo que debería avisar:

- un 200 en una ruta que nunca debería servirse (`.env`, `.git/`, copias de seguridad, claves);
- una ráfaga de 404 de un mismo origen, al parte, como los escaneos.

Mientras tanto, la jaula `nginx-botsearch` de fail2ban banearía al atacante, y el parte lo contaría.

**H-2. ufw esconde los escaneos (Media).** Ubuntu trae ufw, y la mayoría de servidores Ubuntu lo usan. Su prefijo
lleva corchetes y un espacio, que la fuente de nftables no admite, por seguridad (R3). Hay dos salidas:

- admitir exactamente `[UFW BLOCK]` como un caso conocido;
- explicar en la documentación cómo añadir la regla `log` de Atalaya junto a ufw.

Lo primero es más cómodo para el administrador, pero hay que decidirlo con su ADR.

**H-3. El cupo calla avisos que importan (Media; probado en el laboratorio).** Los avisos urgentes tienen un cupo de
10 al día por tipo (R7), para que un ataque ruidoso no llene el correo. Pero:

- **Un tipo junta cosas muy distintas.** `sistema.fichero` es a la vez el cambio de `/etc/passwd`, el de
  `/etc/shadow` y una tarea de cron nueva. Crear un usuario deja 4 avisos de ese tipo, uno por cada fichero de
  cuentas.
- **Los avisos críticos del tipo también gastan el cupo.** No tienen cupo ellos, pero cuentan en el de los urgentes.
  En el laboratorio, los tres avisos de `/etc/ld.so.preload` contaron.

En la segunda batería del día, el cupo de `sistema.fichero` llegó a 10 al crear el usuario. Desde ahí, Atalaya calló
los cambios de `/etc/passwd` y `/etc/shadow`, y después la tarea de cron. Los tres solo contaron en el parte como
frenados.

Lo mismo le pasaría a un administrador que trabaja un día en el servidor: después de sus propios cambios, Atalaya ya
no avisaría de la tarea de cron de un atacante. Un atacante podría también gastar el cupo a propósito, aunque no en
silencio: los 10 avisos anteriores sí llegan.

Recomendación, con su ADR:

1. Que los avisos críticos no gasten cupo.
2. Hacer críticos `/etc/crontab` y `/etc/cron.d`, como `sudoers`: son una forma típica de quedarse.
3. Para los ficheros de cuentas, que cambian juntos al crear un usuario, separar el cupo por fichero o subirlo.

Arreglado después del informe, con las tres cosas, en la [ADR 0017](adr/0017-cupo-de-avisos.md). Comprobado en el
laboratorio el mismo 30 de diciembre, con el escenario endurecido por tercera vez en el día: los cuatro ficheros de
cuentas avisaron, cada uno con su cupo, y la tarea de cron llegó como **crítica**. Con el código de antes, los cinco
se habrían callado: ese día ya iban 18 avisos de `sistema.fichero`.

**H-4, H-5 y H-6** están explicados en la tabla. El H-5 es un texto que puede confundir: el minero llevaba 12
minutos, no 15.

## 7. Limpieza y estado final

Al acabar cada escenario, la batería deshizo todo lo que había hecho, y después se comprobó a mano:

- **lab-debian:** ni el usuario de prueba, ni la clave en root, ni la tarea de cron, ni `/etc/ld.so.preload`.
  fail2ban, activo y sin nadie baneado.
- **lab-ubuntu:** ningún proceso de `victima`, su `authorized_keys` sin la clave plantada y nadie baneado.
- **El atacante:** su carpeta, con la clave y el guion de contraseñas, borrada.

Deshacer también da avisos (usuario borrado, clave borrada, fichero desaparecido): es lo que tiene que pasar, y se
ve en la salida. Algunos se frenaron por repetidos, porque llevaban la misma clave que un aviso de menos de una hora
antes: por ejemplo, el segundo cambio de `/etc/passwd`. Es el freno haciendo su trabajo (R7).

El único cambio que queda en el laboratorio es querido: la regla `log` de nftables en lab-debian, que ahora también
está en `laboratorio/debian.yaml`.

## 8. Limitaciones

- Solo se ha probado en Debian 13 y Ubuntu 26.04. Debian 12 y Ubuntu 24.04 solo se prueban en los contenedores de la
  CI.
- Son ataques simulados: no hay exploits, y la escalada a root se da por hecha.
- Los ataques salen de la red interna, así que no hay país (la base de países no se puede bajar sin internet).
- La batería tarda alrededor de una hora y no corre en la CI. Se lanza a mano antes de cada versión y después de cada
  cambio en una fuente o una regla.
- El escenario endurecido se lanzó dos veces el mismo día. La primera vez, la batería marcó como FALLO la clave de
  root, que sí había avisado, porque esperaba otro título; se corrigió la batería. La segunda vez dio el hallazgo
  H-3. Los dos resultados están en el informe.

## 9. Cómo reproducirlo

Con el laboratorio montado ([guía](laboratorio.md)) y Atalaya instalada con el paquete en los dos servidores:

```sh
laboratorio/ataques.sh IP_DE_LAB_DEBIAN IP_DE_LAB_UBUNTU            # los dos escenarios
laboratorio/ataques.sh IP_DE_LAB_DEBIAN IP_DE_LAB_UBUNTU descuidado # solo uno
```

Los resultados quedan en `laboratorio/resultados/`, fuera de git, una línea por ataque. La batería sale con un código
distinto de 0 si algún ataque da FALLO. No se repite un escenario antes de una hora, para que el freno no calle los
avisos (`FORZAR=1` lo lanza igual).
