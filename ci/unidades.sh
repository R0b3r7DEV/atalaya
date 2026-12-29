#!/usr/bin/env bash
# Comprueba las unidades de systemd con el systemd de cada sistema (la CI lo lanza en los cuatro de la ADR 0001).
# Falla con cualquier línea de aviso, no solo con los errores: una opción que este systemd no conoce solo da un aviso
# y se ignora, y eso sería un aislamiento que se cae sin que nadie lo vea (ADR 0012).
#
#   docker run --rm -v "$PWD:/r:ro" -w /r debian:13 ci/unidades.sh
set -Eeuo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -qq -y --no-install-recommends python3 systemd >/dev/null

# shellcheck source=/dev/null
. /etc/os-release
echo "Sistema: $PRETTY_NAME · $(systemctl --version | head -n 1)"

# Las unidades se copian donde las pondrá el paquete, para que «verify» encuentre los temporizadores con su servicio.
install -m 0644 systemd/atalaya-* /usr/lib/systemd/system/

fallos=0
for unidad in /usr/lib/systemd/system/atalaya-*; do
  salida=$(systemd-analyze verify --man=no "$unidad" 2>&1 | grep -F "$unidad" || true)
  if [ -n "$salida" ]; then
    printf '%s\n' "$salida"
    fallos=1
  else
    echo "Bien: $(basename "$unidad")"
  fi
done
exit "$fallos"
