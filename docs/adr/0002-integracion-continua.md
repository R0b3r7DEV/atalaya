# 0002. Integración continua

Fecha: 2026-12-28 · Estado: aceptada

## Decisión

La CI corre en GitHub Actions (`.github/workflows/ci.yml`), en cada PR y en cada push a `main`, con tres trabajos:

1. **Pruebas** en contenedores de los cuatro sistemas de la ADR 0001: Debian 12 y 13 y Ubuntu 24.04 y 26.04
   (`ci/pruebas.sh`). Cada uno instala el `python3` del propio sistema, comprueba que es 3.11 o superior y pasa las
   pruebas con `-I -W error`.
2. **Revisiones:** ShellCheck en todos los `.sh`; la configuración de cloud-init del laboratorio validada por el
   propio cloud-init (`ci/cloud-init.sh`); Semgrep (`p/default` y `p/github-actions`); zizmor para la seguridad de
   los propios workflows.
3. **Secretos:** gitleaks sobre todo el historial, no solo sobre el último commit.

Reglas del workflow:

- **Todo fijado:** las Actions por SHA del commit (con la versión en un comentario) y las imágenes por digest. Una
  etiqueta (`v7`, `latest`) la puede mover quien controle el repositorio de origen; un SHA o un digest, no.
- **Permisos mínimos:** `permissions: {}` arriba y `contents: read` en cada trabajo. `persist-credentials: false`
  en el checkout, para que el token no se quede en `.git/config`.
- **Las herramientas, en contenedores**, sin red cuando no la necesitan (`--network none`) y con el código montado
  en solo lectura. Solo hay una Action de terceros: `actions/checkout`.
- **Dependabot** mantiene al día las Actions, con 7 días de espera para no coger una versión recién publicada (que
  es cuando se suelen colar las versiones comprometidas).

## Por qué

- **Probar en los cuatro sistemas con su Python** es lo que pide la ADR 0001: el paquete `.deb` usará el `python3`
  de cada sistema, y Debian 12 trae el 3.11, el mínimo. Si algo usa una función de una versión más nueva, falla aquí
  y no en el servidor de alguien.
- **Atalaya corre como root en servidores ajenos:** la cadena que lo construye tiene que ser tan cuidadosa como el
  programa. Fijar por SHA y digest y dar los permisos mínimos son las medidas que piden la guía de seguridad de
  GitHub Actions y OpenSSF Scorecard.
- **Los mismos contenedores en el Mac y en GitHub:** cada paso se puede repetir en local con el mismo `docker run`
  antes de subir nada.
- **El repositorio es público**, así que los minutos de Actions no tienen coste.

## Alternativas descartadas

- **`setup-python` y una matriz de versiones de Python:** prueba versiones de Python, no los sistemas en los que se
  va a instalar. Lo que importa es el Python que trae cada distribución.
- **Las Actions de cada herramienta** (`gitleaks-action`, `semgrep-action`, `shellcheck`…): cada una es código de
  terceros más con acceso al trabajo. Con el contenedor oficial se consigue lo mismo.
- **CodeQL:** útil, pero con poco código y solo la biblioteca estándar, Semgrep basta por ahora. Se puede añadir
  cuando el código crezca.
- **Renovate**, que también actualiza digest: otra integración con permisos de escritura en el repositorio. Para
  ocho imágenes, basta revisarlas a mano.

## Compromiso

- **Las imágenes no se actualizan solas.** Hay que revisar los digest una vez al mes y en cada aviso de seguridad
  de una de ellas (`docker buildx imagetools inspect <imagen>:<etiqueta>`, como explica el propio workflow).
- **Semgrep descarga sus reglas del registro** en cada ejecución. Si el registro cambia una regla, el resultado
  puede cambiar sin que cambie el código. Se acepta: son reglas, no código que se ejecute.
- Las pruebas instalan `python3` con `apt` en cada ejecución: unos segundos más, a cambio de usar exactamente lo que
  publica cada sistema.
