# 0021. Los avisos salen por correo

Fecha: 2026-12-30 · Estado: aceptada

Hoy los avisos se quedan en `/var/lib/atalaya/salida`, dentro del servidor. Si una cadena de ataque salta a las tres
de la mañana, nadie se entera hasta que entra a mirar. Y un atacante que llega a root puede borrarlos antes.

Este ADR hace la tercera pieza de la [arquitectura](0004-arquitectura.md): el envío. Los requisitos R4, R9, R14, R15,
R16 y R17 son los del [modelo de amenazas](0003-modelo-de-amenazas.md). Además decide dos cosas que se apoyan en él:

- **que el aviso salga cuanto antes**: lo que ya ha salido del servidor no lo borra nadie que esté dentro;
- **que un intruso sin root vea menos**: hoy cualquier usuario, también `www-data`, puede leer `/etc/atalaya` y saber
  qué se vigila, con qué umbrales y qué se ignora.

El latido visto desde fuera va aparte, en su propio ADR.

## Decisión

### 1. Lo que llega

Un correo de texto plano. El asunto no lleva nada que haya podido escribir un atacante (R4): solo la gravedad, el nombre
del servidor y el nombre fijo de ese tipo de aviso.

```text
Asunto: [Atalaya] CRÍTICO en web-1: cadena de ataque (y 2 avisos más)

CRÍTICO · Posible ataque en marcha: entrada de deploy y 3 pasos para quedarse en 4 minutos
Hora de la entrada: 2026-12-30T11:02:10 (desde Rumanía, con contraseña)
- 11:03 Usuario nuevo: soporte
…
----
CRÍTICO · Usuario nuevo: soporte
…
```

- **Los avisos que esperan a la vez van en un solo correo**, primero los más graves; entre ellos, la cadena de
  ataque y el fantasma antes que sus pasos sueltos, y el resto por hora. Los 20 primeros, enteros; de los demás, solo el título.
- El parte diario y el informe semanal van cada uno en su correo.
- Un tipo de aviso que el envío no conoce (el de un módulo de un cliente) sale en el asunto como «aviso».
- Lleva `Auto-Submitted: auto-generated`, para que no conteste ningún «estoy de vacaciones».

### 2. El envío: `atalaya enviar`

Corre en su unidad, `atalaya-envio.service`, con un **usuario propio, `atalaya-envio`** (R14). Es, con la descarga de
países, lo único de Atalaya que tiene red, y lo único que ve la clave.

1. Lee los mensajes de `salida/`. Los trata como datos no fiables (R15): los abre con `O_NOFOLLOW` y `dir_fd`; tienen
   que ser ficheros normales, del usuario `atalaya`, con un solo enlace y de 64 KB como mucho; y con los campos y
   tamaños exactos del formato. Vuelve a limpiar el texto y a comprobar que no lleva ninguna IP (R16). Lo que no
   cumple se aparta sin mandarlo, y el correo dice cuántos han sido.
2. Rompe los enlaces del texto (`://`, `mailto:` y los dominios sueltos, como `evil[.]com`): un nombre de fichero o de usuario no puede poner un enlace para pinchar
   en un correo que parece de confianza. La atribución de DB-IP la pone el envío, no el mensaje.
3. Manda el correo y, solo cuando el servidor de correo lo ha aceptado, apunta los mensajes como mandados y los borra.

**Si el proveedor rechaza el texto** (un 5xx después de enviarlo, como hace un filtro de correo basura), el correo sale en
el momento sin él: solo la gravedad, el tipo y la hora de cada aviso. El texto se guarda en `envio/rechazados`, hasta 20.
Si no, bastaría con meter en un aviso algo que parezca correo basura (el nombre de un fichero) para callar todos los demás.

El destinatario, el remitente, el servidor de correo y el nombre del asunto salen de la configuración, nunca del mensaje. Lo peor que puede hacer un
analizador comprometido es mandar avisos falsos a la dirección de siempre.

**TLS siempre (R17).** Puerto 465 (TLS desde el principio) o 587 (STARTTLS obligatorio), TLS 1.2 como mínimo y el
certificado comprobado con los del sistema. Si falla, no se manda: nunca en claro. El puerto 25 no se admite.

**Saluda con el dominio del remitente**, no con el nombre ni la IP del servidor, que es lo que haría `smtplib`.

### 3. La clave

En `/etc/atalaya/credenciales/correo`, `root:root 0400`, en una carpeta `0700`. systemd se la pasa solo a esta unidad
con `LoadCredential=`. No va en la configuración, ni en la línea de órdenes, ni en una variable de entorno; nunca sale
en un mensaje, tampoco en los de error. Se recomienda una **contraseña de aplicación** o una cuenta solo para esto: si
se roba, no abre el correo personal de nadie.

El envío solo carga las secciones que necesita (`[atalaya]` y `[salida.*]`): el código de las reglas y las fuentes de
terceros (R19) no corre nunca en el proceso que tiene la clave. Y al revés: el analizador comprueba `[salida.correo]`
con el resto de la configuración, pero sin cargar nada de red (R13).

**Cambia el contrato de las salidas** del ADR 0004: en vez de `enviar(aviso, opciones, contexto)`, una por aviso, es
`enviar(envio, opciones, clave)`, con el asunto y el cuerpo ya redactados y limpios. Así toda salida nueva hereda R4 y
R16. Solo puede haber una activa a la vez.

**El paquete pasa a depender de `ca-certificates`**, los certificados del sistema: sin ellos no se puede comprobar el del
servidor de correo, y no saldría ningún aviso. La descarga de países ya los necesitaba. `openssl` hace falta solo al
construirlo, para las pruebas.

### 4. Cuándo sale

- **Al acabar cada pasada del analizador**, con `OnSuccess=` y `OnFailure=` en su unidad. Si `salida/` está vacía o no
  hay clave, la unidad ni arranca (`ConditionDirectoryNotEmpty=`, `ConditionPathExists=`).
- **El analizador pasa cada minuto**, no cada dos. Entre el ataque y el correo pasan como mucho unos dos minutos y
  medio, en vez de tres y medio. Antes se mide cuánto gasta en el laboratorio.
- **Si el correo falla** (la red, el proveedor, la clave), los mensajes esperan y se reintenta a los 2, 4, 8… minutos,
  como mucho cada hora. Una clave corregida se nota sola.
- **Freno:** tras 10 correos en una hora, los avisos se juntan y sale uno cada 15 minutos. No se tira ninguno: el que
  provoque ruido no gasta el límite diario del proveedor ni deja sin salir el aviso que importa. Las pruebas tienen su
  propio tope: una por pasada y 10 por hora.
- **El fallo se apunta antes de conectar**, y lo que el servidor ha aceptado se borra aunque no haya sitio en el disco para
  apuntarlo. Ni una pasada cortada a medias ni un disco lleno hacen que se insista o se repita cada minuto.
- **La primera vez**, lo que llevaba esperando más de un día va en un único correo de resumen: cuántos avisos de cada
  tipo y los títulos de los críticos.

### 5. Configuración

```ini
[salida.correo]
servidor = smtp.ejemplo.org:465
usuario = avisos@ejemplo.org
de = avisos@ejemplo.org
para = yo@ejemplo.org
```

`para` admite hasta 5 direcciones. Sin esta sección, todo sigue como hoy: los avisos se quedan en `salida/`.

**`sudo atalaya probar-correo`** deja un mensaje de prueba, lanza el envío y dice si ha salido o por qué no. Así el
primer correo no es el de un ataque. `atalaya comprobar` gana tres cosas: que la clave está y solo la lee root, cuándo
salió el último correo y el último error. `atalaya simular` dice a quién irían los avisos.

### 6. Que un intruso sin root vea menos

| Carpeta | Antes | Ahora |
| --- | --- | --- |
| `/etc/atalaya` | `root:root 0755` | `root:atalaya-conf 0750` |
| `/etc/atalaya/credenciales` | no existía | `root:root 0700` |
| `/var/lib/atalaya` | `root:root 0755` | `root:root 0711`: se puede atravesar, no listar |
| `/var/lib/atalaya/salida` | `atalaya:atalaya 2770` | `atalaya:atalaya-envio 2770` |
| `/var/lib/atalaya/envio` | no existía | `atalaya-envio:atalaya-envio 0700`, con su estado |

El grupo nuevo `atalaya-conf` solo sirve para leer la configuración. Los usuarios `atalaya` y `atalaya-envio` están en
él. `atalaya-envio` **no** está en el grupo `atalaya`: podría escribir en la carpeta de entrada y dejar lotes falsos.

`atalaya-envio` no tiene carpeta personal (`/nonexistent`). La suya de datos está tapada en las unidades del recolector:
si fuera su carpeta personal, la foto la vería ilegible y lo contaría como un ataque.

Para que el analizador pueda atravesar `/var/lib/atalaya` sin leerla, las carpetas del camino se abren con `O_PATH`. Cada
tramo sigue sin admitir enlaces.

`atalaya config` pasa a necesitar `sudo`. No poder leer la configuración es un error: nunca se usan los valores por
defecto en su lugar (R21). `comprobar` mira que los dos usuarios estén de verdad en el grupo. Al purgar el paquete se borran también el usuario, los grupos y la clave.

**No se esconde que Atalaya está instalada.** Cualquiera puede verlo en `dpkg -l` o en `systemctl list-timers`, y root
lo ve todo. Lo que se esconde es cómo está configurada.

## Por qué

- **El correo es lo que todo el mundo tiene.** No hace falta instalar nada ni abrir una cuenta en otro servicio, y
  `smtplib` está en la biblioteca estándar.
- **Un usuario aparte para la clave.** El analizador es la pieza que lee texto de los atacantes. Si cae, no puede leer
  la clave ni salir a la red.
- **Juntar en vez de limitar.** Un ataque de verdad da muchos avisos a la vez. Un correo con todo se entiende mejor que
  doce, y no se pierde nada.
- **Encadenar con el analizador en vez de otro temporizador:** no suma espera y no hay nada más que vigilar.

## Alternativas descartadas

- **Usar el correo del sistema** (`sendmail`, Postfix, `msmtp`). Obliga a instalar y mantener un servidor de correo, o a
  dejar la clave donde la leen otros programas.
- **La API de un proveedor** (Resend, SendGrid…). Ata a una empresa, y SMTP vale con todas.
- **Una unidad `.path` que mire `salida/`.** Con `DirectoryNotEmpty=` y el correo caído, systemd la lanza sin parar hasta
  que se rinde y deja de mirar, justo cuando hay avisos esperando.
- **Cifrar los correos con OpenPGP.** Sin IPs ni claves dentro, protege poco, y mucha gente no podría leerlos en el
  móvil. Se puede añadir como otra salida.
- **Disfrazar Atalaya** con otro nombre. A root no lo engaña y el código es público. Y un programa que corre como root
  con un nombre falso es lo que hace un malware: confunde al administrador y a quien audite el servidor.

## Compromiso

- **El proveedor de correo ve** el tipo de cada ataque, la hora, el país, los nombres de las cuentas y los ficheros, y
  la IP del servidor, como en cualquier conexión.
- **La unidad puede conectar con cualquier dirección**, no solo con el SMTP: systemd filtra por IP, no por nombre, y las
  de un proveedor cambian. Por eso el envío lee tan poco y no carga módulos de reglas.
- **Un correo puede llegar repetido** si el servidor se apaga justo entre mandarlo y apuntarlo. Mejor dos que ninguno.
- **Con el correo caído mucho tiempo**, `salida/` se llena a los 200 y los avisos nuevos solo se cuentan. Que alguien de
  fuera se entere de eso es trabajo del latido.
- **Quien llega a root en menos de lo que tarda una pasada** puede parar el envío. Para eso está también el latido.
- **Al actualizar un servidor que ya tenía Atalaya llegan cinco avisos juntos:** «Usuario nuevo: atalaya-envio» y los
  cambios de `passwd`, `shadow`, `group` y `gshadow` que trae. No cuentan como cadena de ataque. Es verdad y pasa una vez. Callar un nombre fijo le daría a un atacante uno con el que
  esconderse.
- **Solo SMTP con usuario y clave.** Ni servidores sin contraseña ni OAuth.
- Los avisos pueden acabar en el correo no deseado: `probar-correo` lo recuerda.

## Comprobado en el laboratorio

En Debian 13 (systemd 257) y Ubuntu 26.04 (systemd 259), contra un servidor SMTP de prueba con su propia autoridad:

- Sin clave o con `salida/` vacía, la unidad no arranca y no cuenta como fallo. Con las dos cosas, manda: 80 y 43 mensajes
  que esperaban, en 4 y 3 correos.
- Tras el analizador arranca siempre, también si este muere a mitad.
- **Del cambio al correo**, 60 y 81 segundos con el usuario de prueba.
- Con el servidor de correo parado, los avisos esperan; al volver, llegan una sola vez.
- El analizador gasta como mucho 0,08 s de CPU por pasada: pasar cada minuto no se nota.
- Al actualizar, permisos y grupos nuevos sin perder nada de lo que esperaba, y `www-data` ya no lee `/etc/atalaya`.
- **Encontró un fallo:** la carpeta personal de `atalaya-envio` era la de sus datos, y la foto lo contó como seis cambios
  críticos y una cadena de ataque. Por eso no tiene.

En Debian 12 y Ubuntu 24.04 se ha comprobado en contenedores: las unidades, con su systemd, y la instalación, la
actualización y el borrado. No el envío dentro de la unidad.
