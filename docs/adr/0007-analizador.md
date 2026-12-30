# 0007. El analizador

Fecha: 2026-12-29 · Estado: aceptada

El analizador es la pieza que lee lo que deja el recolector, lo interpreta con las fuentes, decide con las reglas
qué merece un aviso y deja los avisos y el parte diario para el envío. Corre como el usuario `atalaya`, sin red y
sin privilegios (R1, R13). Los requisitos R1 a R23 son los del [modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

### Una pasada

1. **Lotes.** Lee los lotes de `entrada/` por orden de nombre (llevan la hora), como mucho 30 por pasada. Cada lote
   se abre con `dir_fd` y `O_NOFOLLOW`, tiene que ser de root, y su `lote.json` se valida entero: versión, nombres
   de entrada, tamaños (64 MB por lote) y notas. Lo que no encaja se descarta con un problema en el parte.
2. **Fuentes.** Las líneas de cada entrada se cortan a 4 KB (R2) y pasan por la fuente de su `[entrada.*]` **de una
   en una**: si la fuente falla con una línea (o intenta crear un `Evento` con una IP, R16), esa línea se cuenta
   como rara y se sigue. Con 1000 líneas raras en una pasada, la fuente se apaga hasta la siguiente.
3. **Foto.** El analizador compara la `foto.txt` del lote con la anterior y convierte cada diferencia en un `Evento`
   de un tipo nuevo de la lista cerrada: `sistema.fichero`, `sistema.usuario`, `sistema.grupo`, `sistema.clave`,
   `sistema.puerto` y `sistema.nftables`. La primera foto solo se guarda como punto de partida. Así la foto pasa por
   las reglas como cualquier otro evento, y un cliente puede cambiar cómo se avisa sin tocar el núcleo.
4. **Reglas.** Todos los eventos de la pasada van a cada regla activa. Las del paquete están activas salvo
   `[regla.X] activa = no`; las de un cliente, solo si tienen su sección (ADR 0004). Una regla que falla se apaga en
   esa pasada y sale como problema; las demás siguen.
5. **Freno (R7)** y **salida**, ver abajo.
6. **Estado y borrado.** Se guarda el estado y después se borran los lotes leídos. Si algo falla entre medias, el
   estado recuerda qué lotes ya contó y no los cuenta dos veces.

### El freno de los avisos (R7)

- **CRITICO** (entrada por SSH rara, usuario o clave nueva, sudo nuevo): sin cupo. Si se repite el mismo aviso (la
  misma `clave`) antes de `repetir_tras` (1 h), no se manda otra vez: se cuenta, y el siguiente dice cuántas veces
  se repitió.
- **URGENTE:** lo mismo, y además un cupo diario **por tipo** (`avisos_por_tipo`, 10). Un atacante que llena el
  cupo de un tipo con ruido no silencia los demás. (Afinado en la [ADR 0017](0017-cupo-de-avisos.md): los críticos
  no gastan cupo y cada fichero vigilado tiene el suyo.)
- **PARTE:** no se manda; solo cuenta en el parte diario.
- El parte diario dice cuántos avisos se repitieron y cuántos frenó el cupo, de qué tipo.

### Lo que deja para el envío

Cada aviso y cada parte es un `.json` con formato fijo y versión (`version`, `clase`, `tipo`, `gravedad`, `titulo`,
`cuerpo`, `momento`), creado en la carpeta propia del analizador (`analizador/`, 0700) y movido con `os.rename` y
`dir_fd` a `salida/` (`atalaya:atalaya-envio 2770`). Pasa por el contrato `Aviso` antes de escribirse: sin
caracteres de control ni IPs (R4, R5, R16). El envío lo volverá a validar entero (R15). Como mucho 200 pendientes:
si el envío está parado, lo que no cabe se cuenta en el parte.

Los ficheros van con permisos 0644 dentro de una carpeta 2770: solo el analizador y el envío pueden entrar en ella,
y así el analizador no necesita estar en el grupo del envío.

### El estado, sin IPs (R16) y con límites (R6)

`analizador/estado.json` (0600) guarda, por día y durante 15 días: cuántos eventos de cada tipo, intentos de SSH
(las cuentas que existen, con su nombre; las que no, solo contadas, R8), como mucho 300 cuentas y 50 entradas por
día, países (código, nunca la IP), los avisos mandados y los frenados, y los problemas. Además, la última foto ya
interpretada, cuándo llegó, los avisos de la última hora y los lotes ya contados.

### El parte diario y el latido (R23)

- A partir de `hora_parte` (las 8), el analizador deja el parte del día anterior: SSH, países, otros eventos,
  avisos mandados y frenados, problemas y la salud de Atalaya (revisiones, lotes y última foto). El primer día no
  hay parte: no se vigiló entero.
- Si la foto del sistema, que el recolector manda al menos una vez al día (ADR 0006), lleva más de `cada` + 2 h sin
  llegar, sale un aviso URGENTE, una sola vez por cada silencio: el recolector no está funcionando.
- Si el que se para es el analizador, deja de llegar el parte: eso es el latido para quien lo recibe.

```ini
[atalaya]
; hora a partir de la que se deja el parte del día anterior
hora_parte = 8
; cupo diario de avisos URGENTE de cada tipo
avisos_por_tipo = 10
; el mismo aviso no se repite antes
repetir_tras = 1h
; cada lunes, el informe de la semana anterior
informe_semanal = sí
```

### El informe semanal (ampliación del 2026-12-29)

Los lunes, a partir de `hora_parte`, el analizador deja el informe de la semana anterior, de lunes a domingo: los
siete días sumados, una línea por día (intentos, entradas, avisos y revisiones) para ver de un vistazo qué día fue
raro, y la salud de Atalaya en la semana. Sale una sola vez por semana (el estado guarda la última, «2026-S53»), con
`clase` «semanal». Como con el parte, la primera semana no se vigila entera y no tiene informe. Si el cuerpo no cabe
en las 40 líneas del contrato, se corta, pero la atribución de DB-IP (ADR 0008) va siempre al final.

### Lo que queda para después

- **El estado propio de cada regla** (para `ssh_fuerza_bruta`, que necesita contar en una ventana de tiempo) llega
  con las reglas que lo usan. El país de cada IP ya llegó con el [ADR 0008](0008-pais-de-cada-ip.md).

### Probado en el laboratorio (2026-12-29, lab-debian)

El recolector como root y el analizador como `atalaya`: un usuario nuevo con sudo, una puerta en `sudoers.d`, una
clave, un puerto y una tabla de nftables salen como avisos CRITICO o URGENTE en `salida/`; los intentos de SSH se
cuentan sin el nombre de las cuentas que no existen; ni el estado ni los avisos tienen IPs, y un usuario sin
privilegios no puede leer ninguno de los dos. La prueba encontró un fallo (se exigía que las carpetas de arriba
fueran del analizador y no de root), ya corregido y con su prueba.

## Por qué

- **La foto como eventos:** las reglas no leen registros ni ficheros, solo eventos validados (ADR 0004). Si el
  núcleo decidiera los avisos de la foto, cambiar uno sería tocar el núcleo.
- **Línea a línea:** un generador que lanza una excepción ya no da más eventos. Llamando a la fuente con cada
  línea, una línea hostil solo se lleva a sí misma.
- **Cupo por tipo y sin cupo para lo crítico:** es R7 tal cual. El vigilante de fireteanu.dev tenía un cupo común de
  10 al día: un escaneo de puertos podía gastarlo antes de una entrada por SSH.
- **Borrar después de guardar el estado:** si la pasada se corta, se vuelve a leer lo mismo y no se pierde nada; la
  lista de lotes contados evita contarlos dos veces.

## Alternativas descartadas

- **Un fichero de avisos que crece:** el envío tendría que recordar por dónde iba, y una línea a medias rompería el
  formato. Un fichero por aviso se crea entero o no existe.
- **Que el envío lea el estado del analizador:** juntaría dos fronteras de confianza (R13, R14).
- **Mandar el parte aunque no haya pasado el día entero:** un parte del primer día a medias daría números falsos.

## Compromiso

- **Un lote mal formado se descarta entero.** Lo escribe root, así que no debería pasar; si pasa, sale en el parte.
- **El mismo aviso repetido dentro de `repetir_tras` no llega al momento**, solo contado en el siguiente. Para una
  entrada por SSH rara, la primera llega siempre al momento.
- **Mientras no haya envío (H4), los avisos se quedan en `salida/`**, como mucho 200.
