# 0017. El cupo de avisos: los críticos no lo gastan y cada fichero tiene el suyo

Fecha: 2026-12-30 · Estado: propuesta

El freno de los avisos (R7, [ADR 0007](0007-analizador.md)) pone a los URGENTE un cupo diario por tipo
(`avisos_por_tipo`, 10), para que un ataque ruidoso no llene el correo. Los CRITICO no tienen cupo.

La batería del laboratorio ([ADR 0016](0016-laboratorio-ataca.md)) encontró que ese cupo calla avisos que importan
(H-3 del [informe del H3](../informe-h3.md)). Al repetir el escenario endurecido el mismo día, el cupo de
`sistema.fichero` ya estaba gastado. Atalaya calló los cambios de `/etc/passwd` y `/etc/shadow`, y después una tarea
de cron nueva. Los tres solo contaron en el parte como frenados. Había tres causas:

- **Los CRITICO también gastaban el cupo.** No tenían cupo ellos, pero el freno contaba todos los avisos mandados de
  un tipo, y los URGENTE se comparaban con esa cuenta. Los tres avisos de `/etc/ld.so.preload` contaron.
- **Un tipo junta cosas muy distintas.** `sistema.fichero` es a la vez `/etc/passwd`, `/etc/shadow`,
  `/etc/ssh/sshd_config` y una tarea de cron. Crear un usuario cambia cuatro ficheros de cuentas a la vez y deja
  cuatro avisos de ese tipo. Con borrarlo, son ocho.
- **Las tareas de cron eran URGENTE**, aunque son una forma típica de quedarse (MITRE ATT&CK T1053.003), como
  `sudoers` o `/etc/ld.so.preload`, que ya eran CRITICO.

Lo mismo le pasaría a un administrador que trabaja un día en el servidor: después de sus propios cambios, Atalaya ya
no avisaría de la tarea de cron de un atacante.

Los requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

1. **Solo los URGENTE mandados gastan el cupo.** El freno los cuenta aparte, en un contador nuevo del día
   (`urgentes`). `enviados` sigue contando todos los avisos mandados, para el parte.
2. **`/etc/crontab` y lo que hay en `/etc/cron.d` son CRITICO,** como `sudoers` y `sudoers.d`.
3. **El cupo es por grupo, y el grupo es el tipo salvo que el aviso diga otra cosa.** El contrato `Aviso` tiene un
   campo nuevo, opcional, `grupo`. Vacío, vale el tipo, así que los módulos que ya existen no cambian. Si se pone,
   tiene que ser el tipo y algo más, separado por `:`. Un módulo puede partir el cupo de su tipo, pero no gastar el
   de otro: si no empieza por su tipo, el `Aviso` no llega a crearse.
4. **`sistema_cambios` da a cada fichero su propio grupo** (`sistema.fichero:/etc/passwd`). Crear un usuario gasta
   uno del cupo de cada fichero de cuentas, no cuatro del mismo. Los puertos, las claves, los usuarios y nftables
   siguen con un cupo por tipo.
5. **Los grupos de un día tienen un máximo (R6):** 300. Los que pasan de ahí cuentan en el grupo de su tipo, que ya
   existe y no crece.
6. **Lo frenado se sigue contando por tipo** en el parte, que dice: «Frenados por el cupo diario (10 avisos urgentes
   de cada tipo o fichero): sistema.fichero (4)».

## Por qué

- **Un CRITICO no debe abrir hueco para callar un URGENTE.** Cuantos más críticos hay, más motivos para mirar el
  resto; con la cuenta de antes, era justo al revés.
- **Por fichero, y no por tipo, porque los ficheros vigilados son pocos y los pone Atalaya, no el atacante.** La foto
  vigila una lista fija de ficheros y, como mucho, 200 por carpeta, en carpetas de root. El cupo por tipo de los
  puertos sí hace falta: un atacante puede abrir cientos.
- **El grupo lo decide la regla, que sabe qué es lo mismo y qué no.** El freno no debería saber nada de rutas.
- **El contrato obliga a que el grupo empiece por el tipo** para que se cumpla lo que promete el ADR 0007: un
  atacante que llena el cupo de un tipo con ruido no silencia los demás. Eso vale también para los módulos de cada
  cliente.
- **Sin cambiar la versión de la API de módulos (sigue la 1):** el campo es opcional y un módulo que no lo usa
  funciona igual.
- **Sin cambiar la versión del estado.** `urgentes` es un contador nuevo del día y empieza vacío, así que un estado
  de antes se lee bien. El día de la actualización, el cupo vuelve a empezar: como mucho, ese día llegan algunos
  avisos más.

## Alternativas descartadas

- **Subir el cupo (a 30, por ejemplo).** Retrasa el problema sin quitarlo. Dos o tres usuarios creados el mismo día
  bastarían para volver a callar el cron, y un cupo más alto deja pasar más ruido de puertos.
- **Quitar el cupo a `sistema.fichero`.** Los ficheros vigilados son pocos, pero `/etc/ssh/sshd_config.d` puede tener
  hasta 200 y cada uno puede aparecer, cambiar y desaparecer. Con un cupo por fichero sigue habiendo un límite.
- **Que el freno parta el cupo por la clave del aviso.** La clave lleva el cambio (`:cambiado`, `:aparecido`). Cada
  cambio tendría su cupo y el límite sería tres veces mayor sin motivo.
- **Partir el tipo en tipos nuevos** (`sistema.cuentas`, `sistema.cron`). Cambiaría la lista cerrada de tipos de
  evento y el estado de cada servidor, y los ficheros de cuentas seguirían compartiendo cupo entre ellos.

## Compromiso

- **Un atacante que ya es root puede mandar más avisos al día que antes:** hasta 10 por fichero vigilado. No es
  nuevo: los CRITICO nunca tuvieron cupo, y la salida no guarda más de 200 mensajes pendientes. Un atacante con root
  puede, además, parar Atalaya. Lo que importa es que el primer aviso llegue, y llega.
- **Hacer CRITICO el cron avisa también de los cambios del administrador,** como ya pasa con `sudoers`. Si en un
  servidor se cambia a menudo, `ignorar_ficheros` lo calla para esa ruta, sabiendo lo que se pierde.
- **Un aviso con grupo propio necesita una ruta de 200 caracteres como mucho.** Las rutas más largas se recortan, y
  dos rutas largas que empiezan igual comparten cupo.
