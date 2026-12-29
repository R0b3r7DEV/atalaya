# 0009. fail2ban: baneos en el parte y aviso si se para

Fecha: 2026-12-29 · Estado: aceptada

Muchos servidores llevan fail2ban, que banea las IPs que prueban contraseñas. Atalaya no lo sustituye: lo vigila. Le
interesan dos cosas: cuánto banea (para el parte) y si alguien lo para (para avisar). Parar fail2ban, o solo su
jaula de SSH, es lo primero que hace quien quiere probar contraseñas sin que le corten. Los requisitos R1 a R23 son
los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

### La fuente `fail2ban`

Lee `/var/log/fail2ban.log`, el registro que traen por defecto Debian 13 (fail2ban 1.1.0-8) y Ubuntu 26.04
(1.1.0-9), con una entrada de tipo `fichero`, como `auth.log`:

```ini
[entrada.f2b]
tipo = fichero
fuente = fail2ban
ruta = /var/log/fail2ban.log
```

Solo entiende cuatro mensajes, sacados del registro real del laboratorio:

| Línea de fail2ban | Evento |
|---|---|
| `fail2ban.actions … NOTICE  [sshd] Ban 203.0.113.7` | `fail2ban.baneo` (jaula, `restaurado` 0, país) |
| `fail2ban.actions … NOTICE  [sshd] Restore Ban 203.0.113.7` | `fail2ban.baneo` con `restaurado` 1: al arrancar, vuelve uno que ya estaba |
| `fail2ban.jail … INFO    Jail 'sshd' started` / `stopped` | `fail2ban.estado` de la jaula (`arranca` o `para`) |
| `fail2ban.server … INFO    Starting Fail2ban v1.1.0` / `Exiting Fail2ban` | `fail2ban.estado` de todo fail2ban |

Lo demás (`Found`, `Unban`, `Ignore`, la configuración que escribe al arrancar) no da eventos. Los `Unban` no dicen
nada útil: al parar, fail2ban desbanea todo de golpe.

**Cómo evita las líneas falsificadas (R3).** El fichero solo lo escribe fail2ban, que corre como root (`root:adm
0640`). Lo que viene del atacante (la IP y, con `loglevel = DEBUG`, trozos de las líneas que fail2ban ha leído) va
siempre en medio de una línea, detrás de la cabecera que pone fail2ban. Por eso se compara la línea entera, anclada
al principio y al final: fecha, registrador (`fail2ban.actions`, `fail2ban.jail` o `fail2ban.server`), pid, nivel
(`NOTICE` o `INFO`) y el mensaje exacto. Un `Exiting Fail2ban` dentro de una línea `fail2ban.filter` no cuenta, y
tampoco uno con otro nivel o con algo detrás. La jaula tiene un formato cerrado (`[A-Za-z0-9_.@-]{1,64}`) y la IP
tiene que ser una IP de verdad; no sale de la fuente, el evento solo lleva el país (R16).

### En el parte

Los baneos nuevos se cuentan por jaula y por país (los restaurados no, que ya se contaron cuando entraron):

```
fail2ban: 6 baneos nuevos (sshd (5), nginx-http-auth (1)).
  Países más baneados: China (4), España (2).
```

En el informe semanal, cada día lleva también sus baneos. Como mucho se guardan 100 jaulas por día; las demás van a
«otras» (R6).

### La regla `fail2ban_parado`

Con todos los eventos de la pasada, mira cómo acaba cada uno:

- **Si fail2ban acaba parado:** un aviso URGENTE, «fail2ban se ha parado», uno solo aunque se paren todas sus jaulas.
- **Si acaba parada una jaula:** «La jaula sshd de fail2ban se ha parado», salvo las de `ignorar_jaulas`.
- **Un reinicio o un `reload`:** no avisa, porque para y arranca en menos de un segundo y acaba arrancado.

Es URGENTE y no CRITICO: tiene cupo, y parar y arrancar fail2ban muchas veces no puede tapar los avisos CRITICO (R7).
El aviso dice qué hacer. Para una jaula es `fail2ban-client reload` y no `fail2ban-client start sshd`, porque está
probado en el laboratorio que después de `stop` la jaula deja de existir.

```ini
[regla.fail2ban_parado]
; jaulas que se paran a propósito
ignorar_jaulas = recidive
```

### Probado en el laboratorio (2026-12-29, lab-debian)

- **El baneo:** seis intentos con usuarios que no existen desde lab-ubuntu acaban en un baneo real (fail2ban ve los
  mensajes de `sshd-session` de OpenSSH 10). El recolector como root y el analizador como `atalaya` lo cuentan en el
  estado como `{"sshd": 1}`, sin IP en el estado ni en `salida/`.
- **Parar fail2ban:** `systemctl stop fail2ban` da el aviso URGENTE «fail2ban se ha parado». Al arrancarlo otra vez,
  no sale ningún aviso.
- **Parar una jaula:** `fail2ban-client stop sshd` da «La jaula sshd de fail2ban se ha parado».
- **El registro antiguo:** la primera pasada lo lee entero, con cinco reinicios, y no da ningún aviso.

## Por qué

- **Leer el registro, no preguntar a fail2ban:** `fail2ban-client status` necesita root y el socket de fail2ban. El
  recolector solo copia (R19) y el analizador no es root. El registro ya está y no hay que darle nada más a nadie.
- **Pocos mensajes, comparados enteros:** cada mensaje que se entiende es una puerta para una línea falsificada.
  Estos cuatro bastan para el parte y para el aviso.
- **Los baneos no avisan:** en un servidor con SSH abierto hay decenas al día, y avisar de cada uno gastaría el cupo
  sin decir nada nuevo. Lo que importa es que fail2ban siga funcionando.

## Alternativas descartadas

- **Avisar de cada baneo, o de muchos baneos en poco tiempo:** sería ruido. El parte ya dice cuántos hay y de dónde
  vienen. Si hiciera falta, una regla propia del cliente puede hacerlo con los mismos eventos.
- **Mirar en la foto del sistema si fail2ban está en marcha:** la foto va cada día o cuando cambia, y un proceso
  parado entre dos fotos no se vería. El registro lo dice en el momento.
- **La IP baneada en el aviso, para desbanearla si era un cliente:** rompe R16. Para eso está `fail2ban-client
  status sshd` en el propio servidor.
- **Leer fail2ban también desde journald:** solo hace falta con `logtarget = SYSTEMD-JOURNAL`, que no es lo que traen
  Debian ni Ubuntu. Se hará cuando un cliente lo use, con las líneas reales delante.

## Compromiso

- **La fecha del registro no lleva zona:** se le pone la zona de ahora. En el cambio de hora, las líneas de esa hora
  pueden salir con una hora de diferencia. Pasa igual con `auth.log` en el formato tradicional.
- **Un reinicio partido entre dos pasadas avisa:** si el analizador pasa justo entre el «para» y el «arranca» (menos
  de un segundo, con pasadas cada dos minutos), sale un aviso de más. Es raro, y el aviso dice la hora.
- **Si fail2ban muere sin escribir `Exiting Fail2ban`** (`kill -9`, falta de memoria), no hay línea y no hay aviso.
  Eso lo cubrirá la vigilancia de servicios de H2 (que systemd diga que una unidad ha fallado).
- **Solo el formato de registro por defecto:** si un cliente cambia `logtarget` o el formato, la fuente no entiende
  sus líneas y no da eventos. `atalaya comprobar` avisa de una entrada que da datos y ningún evento
  ([ADR 0013](0013-atalaya-comprobar.md)).
