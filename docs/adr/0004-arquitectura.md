# 0004. Arquitectura: núcleo, fuentes, reglas y salidas

Fecha: 2026-12-28 · Estado: propuesta · Modifica: [ADR 0001](0001-base-del-proyecto.md) (lenguaje del recolector)

Atalaya tiene que adaptarse a cada servidor (otros registros, otros servicios, otros umbrales, otros avisos) sin
que cada adaptación sea un cambio en el núcleo ni un agujero. Este ADR fija cómo se divide el código y qué contrato
cumple cada parte. Los requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

### Cuatro tipos de pieza

```text
            recolector (root)              analizador (atalaya)                       envío (atalaya-envio)
  ┌──────────────────────────────┐  ┌──────────────────────────────────────────┐  ┌─────────────────────┐
  │ entradas: fichero, journald, │  │ FUENTES ──► Evento ──► REGLAS ──► Aviso  │  │ SALIDAS: correo,    │
  │ fotos del sistema            │─►│ (una por formato)     (una por ataque)   │─►│ fichero…            │
  │ solo datos, sin módulos      │  │            núcleo: estado, cupos, partes │  │                     │
  └──────────────────────────────┘  └──────────────────────────────────────────┘  └─────────────────────┘
        lote de líneas en bruto                                                      aviso.json validado
```

1. **El núcleo** (`atalaya/nucleo/`): lo que todas las piezas necesitan y nadie más reimplementa.
   - Lectura y escritura seguras (R9): `leer_seguro()` con `O_NOFOLLOW`, comprobación de fichero normal y límite de
     bytes; `escribir_atomico()` en carpeta propia, `fchmod` y `os.replace`.
   - Texto (R2, R5): cortar a 4 KB y quitar los caracteres de control. Ninguna otra pieza muestra texto sin pasar
     por aquí.
   - Configuración (más abajo), estado sin IP (R16), cupos de avisos por tipo (R7), partes diario y semanal, y el
     cargador de módulos.
2. **Fuentes** (`atalaya/fuentes/`): convierten las líneas de un formato de registro en `Evento`s. Una fuente por
   formato: `ssh_authlog`, `ssh_journald`, `fail2ban`, `nginx_combined`… Son las únicas piezas que leen texto del
   atacante, y lo leen por posición fija (R3).
3. **Reglas** (`atalaya/reglas/`): reciben `Evento`s y deciden qué es un ataque y qué merece un `Aviso`. Una regla
   por cosa que vigilar: `ssh_entrada`, `ssh_fuerza_bruta`, `clave_nueva`, `web_no_bloqueado`… Nunca leen
   registros: solo eventos ya validados.
4. **Salidas** (`atalaya/salidas/`): entregan los avisos. Corren en el proceso de envío, el único con red (R14, R15).
   La primera, `correo`; después, otras según lo que pida quien lo use.

**El recolector no es modular** (R19). Lo que vigila se describe con datos: entradas de un tipo de una lista fija
(`fichero`, `journald`, `foto`) con sus rutas o unidades. No carga código de nadie, y una prueba de la CI comprueba
que `atalaya.recolector` no importa nada de `fuentes`, `reglas` ni `salidas`.

### Los contratos

Son la parte estable del proyecto: un módulo escrito contra la versión 1 sigue funcionando mientras no cambie la
versión.

```python
@dataclass(frozen=True)
class Evento:
    tipo: str              # de una lista cerrada: "ssh.entrada", "ssh.fallo", "web.peticion", "sistema.clave"…
    momento: datetime      # siempre con zona horaria
    fuente: str            # nombre de la fuente que lo creó
    datos: Mapping[str, str | int]   # campos con nombre fijo por tipo, ya validados y cortados
    pais: str = "ZZ"       # código ISO; la IP se convierte aquí y no sale de la fuente (R16)

@dataclass(frozen=True)
class Aviso:
    tipo: str              # "ssh.entrada", "web.no_bloqueado"…: el cupo va por tipo (R7)
    gravedad: Gravedad     # CRITICO (sin cupo), URGENTE, PARTE (solo en el parte diario)
    titulo: str            # texto limpio, sin datos del atacante sin validar
    cuerpo: str
    clave: str             # para no repetir el mismo aviso en una hora
```

Cada módulo es un fichero de Python con estos nombres:

```python
API = 1                      # versión del contrato
NOMBRE = "ssh_authlog"
OPCIONES = {                 # sus opciones, con tipo, valor por defecto y rango (R21)
    "ruta": Opcion(Ruta, "/var/log/auth.log"),
}
def leer(lineas, opciones, contexto) -> Iterator[Evento]: ...         # fuente
def evaluar(eventos, opciones, contexto) -> Iterator[Aviso]: ...      # regla
def enviar(aviso, opciones, contexto) -> None: ...                    # salida
```

- **Funciones puras siempre que se pueda:** una fuente recibe líneas y devuelve eventos; no abre ficheros ni toca
  la red. El `contexto` da lo que necesite (la hora, la base de países, el estado de esa regla) y es lo único que
  cambia en las pruebas.
- **Errores aislados:** si un módulo falla con una línea, esa línea se cuenta como rara y se sigue; si falla
  entero, se desactiva en esa pasada y sale un aviso. Un módulo roto no para a los demás.
- Entre procesos, solo ficheros con formato fijo y versión: el lote del recolector (líneas en bruto por entrada y
  las fotos) y el `aviso.json` que lee el envío, que lo vuelve a validar entero (R15).

### Módulos de cada cliente

- Los módulos del proyecto vienen en el paquete. Los de un cliente van en `/etc/atalaya/modulos/{fuentes,reglas,
  salidas}/` y solo se cargan si se activan por su nombre en la configuración y pasan R11 (de root, nadie más
  puede escribirlos).
- Se cargan con `importlib` desde la ruta exacta, sin tocar `sys.path` ni buscar paquetes instalados: nada de
  *entry points* ni de pip.
- Un módulo con otra `API` o sin sus nombres obligatorios no se carga, y el error dice por qué.
- **Lo normal no es escribir un módulo, sino configurar uno.** Un formato de registro propio de un cliente se
  intenta primero con las opciones de una fuente existente; solo si no se puede, se escribe una nueva, idealmente
  aquí, para todos.

### Configuración por capas

Formato INI (`configparser`), en este orden, cada capa encima de la anterior:

1. Los valores por defecto, en el código (los `OPCIONES` de cada módulo).
2. `/etc/atalaya/atalaya.conf`, la del paquete, con comentarios.
3. `/etc/atalaya/conf.d/*.conf`, por orden alfabético: lo de cada cliente, sin tocar la del paquete (así las
   actualizaciones no pisan nada).

```ini
[entrada.ssh]
tipo = journald
unidad = ssh.service
fuente = ssh_journald

[regla.ssh_fuerza_bruta]
intentos = 20
ventana = 10m

[salida.correo]
servidor = smtp.ejemplo.org:465
para = avisos@ejemplo.org
```

- **Validación entera al arrancar** (R21): sección o clave desconocida, tipo equivocado, valor fuera de rango o
  módulo que no existe paran Atalaya con el fichero, la línea y el porqué.
- `atalaya config` enseña la configuración final y de qué fichero sale cada valor. `atalaya simular` (R22) enseña
  qué haría con ella.

### Programa y carpetas

```text
src/atalaya/
  __main__.py, cli.py     atalaya recoger | analizar | enviar | simular | config | comprobar
  nucleo/                 ficheros, texto, config, estado, avisos, partes, modulos, contratos
  recolector/             entradas (fichero con rotación, journald) y fotos del sistema
  fuentes/  reglas/  salidas/
tests/
  contrato/               pruebas que se aplican solas a todos los módulos
  nucleo/  fuentes/  reglas/  salidas/  recolector/
  datos/                  registros reales anonimizados y líneas hostiles
```

Un solo programa, `atalaya`, con una orden por pieza. Cada unidad de systemd llama a la suya con su usuario (R13,
R14).

### Las pruebas de contrato

Es lo que hace que ampliar no rompa la seguridad: al añadir un módulo, estas pruebas lo cubren sin escribir nada.

- Toda fuente acaba en menos de 50 ms con una línea hostil de 4 KB (R2), no da eventos con líneas falsificadas
  (R3) y nunca deja una IP en un `Evento` (R16).
- Todo `Aviso` sale con texto limpio (R4, R5), y ningún usuario inexistente aparece en él (R8).
- Toda opción tiene tipo y rango, y un valor fuera de rango da error (R21).
- `atalaya.recolector` no importa módulos (R19).

### Lenguaje del recolector

**Cambio sobre la ADR 0001:** el recolector también se escribe en Python, no en Bash. Las primitivas de R9
(`O_NOFOLLOW`, `fchmod` sobre el descriptor, `os.replace`) no existen bien en Bash. En el vigilante de fireteanu.dev
hubo que darle la vuelta con `mv -fT` y carpetas intermedias, y ahí estuvo el fallo del 2026-12-28. Bash queda para
los scripts del laboratorio y de la CI.

## Por qué

- **Adaptable a cada cliente sin tocar el núcleo:** casi todo lo que cambia de un servidor a otro es configuración
  (rutas, umbrales, destinatario). Lo que no, es un módulo con un contrato pequeño. El núcleo, que es lo que más
  cuesta revisar, cambia poco.
- **Seguro al ampliar:** las pruebas de contrato y el cargador hacen que un módulo nuevo herede los requisitos de
  seguridad sin que su autor tenga que acordarse de ellos.
- **Fácil de probar:** fuentes y reglas como funciones puras se prueban con líneas de texto, sin systemd ni
  servidor. El laboratorio queda para lo que de verdad lo necesita.
- **Sale del vigilante de fireteanu.dev**, que ya tiene estas piezas mezcladas en un fichero: `leer_ssh` y
  `leer_web` son fuentes; `analizar_ssh` y `analizar_sistema`, reglas; `correo`, una salida; `Avisos` y `partes`,
  el núcleo. Separarlas es portar, no inventar.

## Alternativas descartadas

- **Un solo fichero como el vigilante:** bien para un servidor, imposible de adaptar a varios sin `if` por cliente.
- **Paquetes de Python con *entry points*** (como los plugins de pytest): permite instalar módulos con pip, que es
  justo lo que no se quiere en un servidor (cadena de suministro, R19).
- **Reglas en un lenguaje propio (YAML con condiciones, como Sigma o las de fail2ban):** cómodo para casos simples,
  pero es un intérprete más, que lee configuración que a veces escribe un cliente. Las reglas se escriben en Python,
  con pruebas. Si algún día hace falta, se puede leer Sigma con una regla que lo traduzca.
- **TOML para la configuración:** `tomllib` está en la biblioteca estándar desde 3.11, pero solo lee. INI es lo que
  ya conoce cualquier administrador (fail2ban, systemd, sshd usan formatos parecidos) y admite `conf.d` sin más.
- **El recolector en Bash, como decía la ADR 0001:** ver «Lenguaje del recolector».

## Compromiso

- **El contrato pesa:** cambiar `Evento` o `Aviso` obliga a subir `API` y a adaptar todos los módulos. Por eso se
  piensa ahora y se cambia poco.
- **Más ficheros** que el vigilante: decenas de módulos pequeños en vez de uno grande. Se compensa con nombres
  claros y un módulo por cosa.
- **Los módulos de un cliente corren con el usuario `atalaya`**, con sus mismos límites. No se aíslan más entre
  ellos. Un módulo malicioso de un cliente es un riesgo que asume quien lo instala como root (R11 asegura que solo
  root puede).
- **La lista de tipos de evento es cerrada:** un tipo nuevo es un cambio en el núcleo, con su PR. Así las reglas
  saben siempre qué campos trae cada evento.
