#!/usr/bin/env bash
# Valida la configuración de cloud-init del laboratorio con el propio cloud-init, en un contenedor de Ubuntu.
# Junta los ficheros igual que laboratorio/crear.sh, con una clave y unas IPs de ejemplo.
#
#   docker run --rm -v "$PWD:/r:ro" -w /r ubuntu:26.04 ci/cloud-init.sh
set -Eeuo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -qq -y --no-install-recommends cloud-init >/dev/null

trabajo=$(mktemp -d)
trap 'rm -rf "$trabajo"' EXIT
clave="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEjemploDeClaveNoRealParaValidarElFormato000 ejemplo"
for sistema in debian ubuntu; do
  {
    cat "laboratorio/$sistema.yaml"
    echo
    sed "s|__CLAVE__|$clave|" laboratorio/comun.yaml
  } | sed "s|__IGNORAR__|192.0.2.1 |" > "$trabajo/$sistema"
  ! grep -q '__[A-Z]*__' "$trabajo/$sistema" || { echo "$sistema: queda una marca sin sustituir" >&2; exit 1; }
  echo "== $sistema"
  cloud-init schema --config-file "$trabajo/$sistema"
done
