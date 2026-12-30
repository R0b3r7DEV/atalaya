#!/usr/bin/env bash
# Pruebas dentro de un contenedor de Debian o Ubuntu (la CI lo lanza en los cuatro sistemas de la ADR 0001).
# Usa el python3 del propio sistema, que es el que tendrá el paquete .deb: si una prueba pasa aquí, pasa allí.
#
#   docker run --rm -v "$PWD:/r:ro" -w /r debian:13 ci/pruebas.sh
set -Eeuo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# openssl: solo para las pruebas, que crean los certificados del servidor de correo de mentira.
apt-get install -qq -y --no-install-recommends python3 openssl >/dev/null

# shellcheck source=/dev/null
. /etc/os-release
echo "Sistema: $PRETTY_NAME · $(python3 --version)"
python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else "Atalaya necesita Python 3.11 o superior")'

if [ -d tests ]; then
  # -W error: un aviso (un fichero sin cerrar, algo obsoleto) también hace fallar la prueba.
  python3 -I -W error -m unittest discover -s tests -t . -v
else
  echo "Todavía no hay pruebas (llegan con el hito H1)."
fi
