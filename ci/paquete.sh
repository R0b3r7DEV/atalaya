#!/usr/bin/env bash
# Construye el paquete .deb (ADR 0014) dos veces y exige que salgan iguales byte a byte: reproducible.
# La segunda vez, en otra carpeta, con otras fechas en los ficheros y otra umask.
# Deja el .deb en <salida> y pasa lintian.
#
#   docker run --rm -v "$PWD:/r:ro" -v "$PWD/salida:/salida" -w /r debian:13 ci/paquete.sh /salida
set -Eeuo pipefail

salida=${1:?Uso: ci/paquete.sh <carpeta de salida>}

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# Las dependencias de debian/control más make y dpkg-dev; sin build-essential (gcc…): aquí no se compila nada.
apt-get install -qq -y --no-install-recommends debhelper dh-python python3 openssl make dpkg-dev lintian >/dev/null

# shellcheck source=/dev/null
. /etc/os-release
echo "Construido en: $PRETTY_NAME · debhelper $(dpkg-query -W -f='${Version}' debhelper)"

# Lo que entra en el paquete, sin nada que haya dejado una prueba (como __pycache__).
copiar() {
  mkdir -p "$1"
  cp -a src systemd debian paquete tests LICENSE README.md "$1/"
  find "$1" -name __pycache__ -prune -exec rm -rf {} +
}

construir() {
  (cd "$1" && dpkg-buildpackage --build=binary --no-sign --no-check-builddeps >"$1.registro" 2>&1) || {
    tail -n 60 "$1.registro"
    return 1
  }
}

copiar /tmp/uno/atalaya
construir /tmp/uno/atalaya

copiar /tmp/otra/ruta/distinta/atalaya
find /tmp/otra -exec touch -d '2030-01-02 03:04:05' {} +
(umask 0002 && construir /tmp/otra/ruta/distinta/atalaya)

primero=$(echo /tmp/uno/atalaya_*_all.deb)
segundo=$(echo /tmp/otra/ruta/distinta/atalaya_*_all.deb)
if ! cmp -s "$primero" "$segundo"; then
  echo "El paquete no es reproducible: dos construcciones dan .deb distintos." >&2
  sha256sum "$primero" "$segundo" >&2
  exit 1
fi
echo "Reproducible: $(sha256sum "$primero" | cut -d' ' -f1)"

# La versión del paquete tiene que ser la del código.
version=$(dpkg-deb -f "$primero" Version)
codigo=$(PYTHONPATH=src python3 -I -c 'import sys; sys.path.insert(0, "src"); import atalaya; print(atalaya.VERSION)')
if [ "$version" != "$codigo" ]; then
  echo "debian/changelog dice $version y src/atalaya/__init__.py dice $codigo." >&2
  exit 1
fi

# Como root avisa de que no es lo recomendado: en un contenedor de un solo uso da igual.
lintian --fail-on error,warning --tag-display-limit 0 "$primero" 2>&1 | { grep -v "^running with root privileges" || true; }

dpkg-deb --info "$primero"
dpkg-deb --contents "$primero"
cp "$primero" "$salida/"
