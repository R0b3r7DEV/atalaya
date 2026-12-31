# 0003. Modelo de amenazas

Fecha: 2026-12-28 · Estado: aceptada · Modifica: [ADR 0001](0001-base-del-proyecto.md) (usuario del envío)

Atalaya corre en servidores ajenos y una parte como root. Antes de escribir el código, este ADR fija qué protege,
de quién y cómo. Cada medida es un requisito con número (**R1**, **R2**…) que el código tiene que cumplir y que se
comprueba con una prueba: en la CI o, si necesita systemd o un atacante de verdad, en el laboratorio (hito H3).

## Decisión

### Qué se protege

1. **El servidor.** Atalaya no puede ser la puerta de entrada: ningún fallo suyo debe dar a nadie más permisos de
   los que ya tenía.
2. **Que los avisos sean verdad.** Un atacante no puede inventar avisos falsos ni, sobre todo, callar los
   verdaderos.
3. **La privacidad** de quien visita o ataca el servidor: ninguna IP sale del servidor ni se guarda en el estado.
4. **La clave del correo**, la única credencial que maneja Atalaya.
5. **El funcionamiento del servidor:** Atalaya no puede llenar el disco, comerse la CPU ni tumbar un servicio.
6. **Lo que se instala:** que el paquete que llega al servidor sea el que sale de este repositorio.

### Piezas y fronteras de confianza

```text
  registros del sistema ──► [1. Recolector] ──► carpeta de entrada ──► [2. Analizador] ──► avisos ──► [3. Envío] ──► SMTP
  (texto del atacante)        root, sin red       root:atalaya 2770      atalaya, sin red              atalaya-envio
                              solo copia                                 valida y decide               solo red al SMTP
```

Hay una frontera en cada flecha: lo que entra en una pieza no se cree solo porque lo haya escrito la anterior.

### Quién ataca, qué puede intentar y qué lo frena

#### A. Atacante remoto que escribe en los registros

Es el caso normal y el más importante: controla parte del texto de los registros (el usuario que prueba por SSH, la
URL, el User-Agent, la cabecera Host).

| Amenaza | Medida |
| --- | --- |
| Explotar un fallo al interpretar el texto | **R1.** El texto del atacante solo se interpreta en el analizador, sin privilegios y sin red. El recolector solo copia bytes y calcula huellas: nunca analiza una línea (salvo el cursor de journald: [ADR 0005](0005-recolector.md)). |
| Expresiones regulares que tardan una eternidad (ReDoS) | **R2.** Cada línea se corta a 4 KB antes de analizarla. Las expresiones van ancladas y sin repeticiones anidadas; cada una tiene una prueba con una línea hostil de 4 KB que tiene que acabar en milisegundos. |
| Línea falsa dentro de otra: un usuario llamado `x Accepted publickey for root from …` | **R3.** Los campos se leen por posición fija, no buscando texto en toda la línea. En journald se usan los campos del propio journald (`_SYSTEMD_UNIT`, `_PID`), que el atacante no controla. Cada formato tiene una prueba con líneas falsificadas. |
| Inyección en el correo (cabeceras, HTML, enlaces) | **R4.** Correo solo en texto plano, montado con `email.message`. Ningún texto del atacante va en una cabecera. En el cuerpo se quitan los caracteres de control y se cortan los campos largos. |
| Secuencias de escape para la terminal (en `atalaya simular` o en los registros propios) | **R5.** Todo lo que se muestra pasa por la misma función que quita los caracteres de control (incluido `ESC`). |
| Inundar los registros para llenar el disco o la memoria | **R6.** Límites en todo: bytes leídos por pasada, líneas guardadas, usuarios distintos por día y días de historial. Lo que pasa del límite se cuenta, no se guarda. |
| **Agotar el cupo de avisos con ruido para que el ataque de verdad no avise** | **R7.** El cupo diario es por tipo de aviso, no uno común. Los avisos críticos (entrada por SSH con éxito, clave o usuario nuevo, sudo nuevo) no tienen cupo: como mucho se agrupan. El parte diario dice cuántos avisos se frenaron. |
| Contraseñas escritas por error en el campo del usuario | **R8.** Los usuarios inexistentes que se prueban por SSH solo se cuentan; nunca salen en un correo ni se guardan con su nombre. Solo se nombran las cuentas que existen en el sistema. |

#### B. Usuario local sin privilegios (o una web comprometida, como `www-data`)

| Amenaza | Medida |
| --- | --- |
| Enlaces simbólicos o duros en las carpetas compartidas para que root escriba donde no debe | **R9.** Ninguna pieza abre por nombre nada dentro de una carpeta en la que pueda escribir otro usuario. Se crea en una carpeta propia y se mueve con `rename`. Se lee con `O_NOFOLLOW`, comprobando que es un fichero normal, y los permisos se ponen con `fchmod` sobre el descriptor (la lección del 2026-12-28 en el vigilante de fireteanu.dev). |
| Dejar datos falsos en la carpeta de entrada | **R10.** La entrada es `root:atalaya 2770`: solo escriben root y el analizador. Las demás carpetas de Atalaya son `0700` de su dueño. |
| Cambiar la configuración o los módulos para que Atalaya haga otra cosa | **R11.** Atalaya no arranca si un fichero de configuración, de un módulo o una carpeta que lo contiene no es de root o lo puede escribir otro (igual que `StrictModes` en sshd). El error dice qué fichero es y cómo arreglarlo. |
| Hacer que el recolector lea un fichero secreto por configuración | **R12.** Las rutas vigiladas no pueden estar en `/home`, `/root`, `/etc/shadow`… La lista de rutas prohibidas viene en el código, y la configuración no la puede ampliar. Solo `carpetas_subidas` admite carpetas de una web en `/home`, porque no las abre root sino `nobody` ([ADR 0023](0023-acceso-por-la-web.md)). |
| Leer el estado o los avisos | El estado no tiene IP (**R16**) y las carpetas son `0700`. |

#### C. El analizador comprometido

Si un fallo en el análisis da a un atacante el usuario `atalaya`, el daño tiene que quedarse ahí.

| Amenaza | Medida |
| --- | --- |
| Saltar a root | **R13.** El recolector nunca lee nada que escriba el analizador: solo su propio estado, en una carpeta de root. Las unidades de systemd del analizador: sin capacidades, `NoNewPrivileges`, `PrivateNetwork`, `ProtectSystem=strict` y un filtro de llamadas al sistema. |
| Robar la clave del correo | **R14. Cambio sobre la ADR 0001:** el envío corre como un usuario aparte, `atalaya-envio`, no como `atalaya`. La clave llega solo a su unidad con `LoadCredential=` desde un fichero `root:root 0400`. Con el mismo usuario, el analizador podría leerla. |
| Mandar datos fuera o correos a otra dirección | **R15.** El envío trata los avisos como datos no fiables: formato fijo, tamaño máximo, y el destinatario y el servidor SMTP salen de la configuración, nunca del aviso. Su unidad solo tiene red hacia el SMTP (`IPAddressAllow=` cuando se pueda resolver; si no, se documenta). Lo peor que puede hacer un analizador comprometido es mandar avisos falsos a la dirección de siempre. |

#### D. Quien mira el camino del correo

| Amenaza | Medida |
| --- | --- |
| Lo que ve el proveedor de correo | **R16.** Ninguna IP en los avisos, solo el país, calculado en local con DB-IP Lite. Se documenta que el proveedor ve el tipo de ataque, la hora y el país. |
| Leer o cambiar el correo en la red | **R17.** SMTP con TLS siempre (implícito en el 465 o STARTTLS obligatorio), con el certificado comprobado contra los del sistema. Si falla el TLS, no se manda: nunca se baja a texto plano. |

#### E. La cadena de suministro

| Amenaza | Medida |
| --- | --- |
| Una dependencia comprometida | Ninguna: solo la biblioteca estándar (ADR 0001). |
| Una Action o una imagen cambiada | Todo fijado por SHA y digest, con permisos mínimos y zizmor (ADR 0002). |
| Una PR con código malicioso | Todo entra por PR con los 6 checks obligatorios. Las PR de fuera nunca corren con secretos: solo `pull_request`, nunca `pull_request_target`. |
| Un paquete falso o cambiado | **R18.** El `.deb` va firmado y se construye de forma reproducible: cualquiera puede compilarlo y comparar. La clave de firma nunca está en el repositorio ni en los secretos de Actions; se decide cómo guardarla en la ADR del paquete (H2). |
| Módulos de terceros para un cliente | **R19.** Un módulo es código: solo se cargan desde carpetas de root (las del paquete y `/etc/atalaya/modulos`, con R11). **El recolector no carga módulos**: lo que vigila se configura con datos (rutas y fuentes de una lista fija), nunca con código. |

#### F. Atalaya contra el propio servidor

| Amenaza | Medida |
| --- | --- |
| Llenar el disco o comerse la CPU o la memoria | **R6**, y en cada unidad `MemoryMax`, `CPUQuota`, `TasksMax` y `Nice`. Los ficheros propios se borran a los 15 días. |
| Tumbar un servicio o bloquear a un usuario legítimo | **R20.** Atalaya no bloquea, no mata procesos y no toca el cortafuegos: solo observa y avisa. Un bloqueo activo, si algún día llega, tendrá su propia ADR. |

#### G. Una configuración equivocada

Cada cliente tiene su configuración, y una configuración mala puede dejar un servidor sin vigilar sin que nadie lo
sepa.

| Amenaza | Medida |
| --- | --- |
| Un error de escritura desactiva una fuente sin avisar | **R21.** La configuración se valida entera al arrancar. Una clave desconocida, un valor fuera de rango o una ruta que no existe paran Atalaya con un mensaje claro, en vez de seguir vigilando a medias. |
| No saber qué está vigilando de verdad | **R22.** `atalaya simular` enseña, con la configuración real, qué fuentes lee, qué reglas aplica y a quién avisaría, sin tocar nada. |

#### H. Root ya dentro

Un atacante que ya es root puede apagar Atalaya, borrar sus avisos o cambiar su código. **Evitarlo queda fuera del
alcance**: ningún programa del propio servidor puede protegerse de root. Lo que sí se busca:

- **Avisar al entrar:** el aviso de una entrada por SSH sale en el mismo ciclo en que se ve, antes de que el
  atacante tenga tiempo de tocar nada.
- **Verlo antes de que sea root:** quien entra por la web empieza con el usuario del servidor web. Una shell, un programa
  en una carpeta temporal o un `sudo` fallido suyos se avisan en un par de minutos, y un `.php` en las subidas, en 15
  ([ADR 0023](0023-acceso-por-la-web.md)).
- **R23. El silencio también avisa:** el parte diario funciona como latido. Si un día no llega, algo pasa.
  Además, sale un correo cuando paran Atalaya o se apaga el servidor, y un servicio de fuera avisa si deja de recibir
  el latido de cada minuto ([ADR 0022](0022-latido.md)).

### Fuera del alcance

- Un atacante que ya es root (salvo lo dicho en H).
- Fallos del núcleo de Linux, de systemd, de Python o de OpenSSL: se mitigan manteniendo el sistema al día.
- Ataques al buzón de quien recibe los avisos.
- Que Atalaya detecte todos los ataques. Detecta lo que dicen sus reglas, y las reglas salen de lo medido.

## Por qué

- **Antes del código:** cambiar una frontera de confianza cuando ya hay código es caro. Por ejemplo, el usuario
  aparte para el envío (R14) es una línea ahora y un cambio de permisos en servidores de clientes después.
- **Requisitos numerados y comprobables:** «seguro» no se puede revisar; «R9 tiene una prueba con un enlace
  simbólico a `/etc/shadow`», sí. Cada PR que toque una de estas piezas dice qué requisitos cumple.
- **Adaptable sin abrir agujeros:** el proyecto tiene que adaptarse a cada cliente, y lo que se adapta (la
  configuración y los módulos) es justo lo que puede usar un atacante local. R11, R12, R19 y R21 permiten adaptar
  sin dar esa vía.
- **R7 y R8** salen de pensar como el atacante: el ruido para gastar el cupo y la contraseña escrita en el campo del
  usuario son trucos conocidos que un diseño ingenuo no ve.

## Alternativas descartadas

- **STRIDE completo, tabla por pieza y por categoría:** más exhaustivo, pero repetitivo para tres piezas. Se usa
  como lista de comprobación al revisar (suplantación, cambio, negación, fuga, caída, más permisos) sin escribir las
  seis columnas.
- **Una herramienta de modelado (OWASP Threat Dragon, Microsoft Threat Modeling Tool):** guarda el modelo en un
  formato propio, fuera del flujo de PR. En Markdown se revisa y se versiona como el código.
- **Mismo usuario para el análisis y el envío (como decía la ADR 0001):** más simple, pero un fallo en el análisis
  daría la clave del correo (ver C).
- **Cupo de avisos único:** más fácil de explicar, pero permite callar un ataque con ruido (ver A).

## Compromiso

- **Dos usuarios de sistema** (`atalaya` y `atalaya-envio`) y tres unidades de systemd: más piezas que instalar y
  desinstalar. El paquete se encarga.
- **Las rutas prohibidas (R12) y la validación estricta (R21)** quitan flexibilidad: un cliente con los registros en
  un sitio raro tendrá que moverlos o pedir una excepción revisada. Se prefiere así.
- **Leer por posición fija (R3)** obliga a un analizador por formato de registro, en vez de una búsqueda general. Es
  más código, con más pruebas.
- **Este modelo se revisa** con cada hito y cada vez que entra una fuente, una salida o un tipo de módulo nuevo. Si
  una PR cambia una frontera de confianza, actualiza este ADR en la misma PR.
