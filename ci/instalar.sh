#!/usr/bin/env bash
# Instala el .deb, lo comprueba, lo reinstala, lo desinstala y lo purga (ADR 0014). Al final, el sistema tiene que
# quedar exactamente como estaba antes de instalarlo: mismos ficheros, mismos permisos, mismos usuarios.
# En un contenedor no corre systemd: las unidades se activan (enlaces), pero no arrancan. Eso se prueba en el
# laboratorio.
#
#   docker run --rm -v "$PWD/salida:/paquete:ro" debian:13 /paquete/instalar.sh /paquete/atalaya_0.0.1_all.deb
set -Eeuo pipefail

deb=${1:?Uso: ci/instalar.sh <paquete .deb>}

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# Las dependencias primero: se quedan al purgar (son de otros paquetes), así que la foto de «antes» ya las lleva.
apt-get install -qq -y --no-install-recommends python3 systemd >/dev/null

# shellcheck source=/dev/null
. /etc/os-release
echo "Sistema: $PRETTY_NAME"

foto() {
  # Lo que cambia solo al instalar cualquier paquete (las listas de dpkg y apt, sus registros) no cuenta. Tampoco las
  # copias que dejan useradd y userdel (/etc/passwd- y compañía).
  find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp \
    -o -path /var/lib/dpkg -o -path /var/lib/apt -o -path /var/cache -o -path /var/log -o -path /paquete \
    -o -path /etc/passwd- -o -path /etc/group- -o -path /etc/shadow- -o -path /etc/gshadow- \) -prune \
    -o -printf '%p %y %m %u %g\n' | LC_ALL=C sort
  sha256sum /etc/passwd /etc/group /etc/shadow /etc/gshadow
}

falla() {
  echo "FALLA: $*" >&2
  exit 1
}

modo() {
  stat -c '%a %U:%G' "$1"
}

foto >/tmp/antes

echo "== Instalar"
apt-get install -qq -y "$deb" >/dev/null
[[ "$(getent passwd atalaya)" == *:/var/lib/atalaya:/usr/sbin/nologin ]] || falla "el usuario atalaya no está como debe"
[ "$(modo /var/lib/atalaya)" = "755 root:root" ] || falla "/var/lib/atalaya: $(modo /var/lib/atalaya)"
[ "$(modo /var/lib/atalaya/recogida)" = "700 root:root" ] || falla "recogida: $(modo /var/lib/atalaya/recogida)"
[ "$(modo /var/lib/atalaya/entrada)" = "2770 root:atalaya" ] || falla "entrada: $(modo /var/lib/atalaya/entrada)"
[ "$(modo /var/lib/atalaya/analizador)" = "700 atalaya:atalaya" ] || falla "analizador: $(modo /var/lib/atalaya/analizador)"
[ "$(modo /var/lib/atalaya/salida)" = "2770 atalaya:atalaya" ] || falla "salida: $(modo /var/lib/atalaya/salida)"
[ "$(modo /var/lib/atalaya/paises)" = "755 atalaya:atalaya" ] || falla "paises: $(modo /var/lib/atalaya/paises)"
for parte in recoger sistema analizar paises; do
  [ "$(systemctl is-enabled "atalaya-$parte.timer")" = "enabled" ] || falla "atalaya-$parte.timer no está activado"
done
atalaya version
atalaya config >/dev/null || falla "atalaya config: la configuración del paquete no vale"
# Sin systemd en marcha, comprobar dirá que algo está mal (código 2); lo que importa es que corre y no se rompe.
codigo=0
atalaya comprobar >/tmp/comprobar || codigo=$?
if [ "$codigo" -gt 2 ] || ! grep -q "^  bien   Usuario y grupo «atalaya»" /tmp/comprobar; then
  cat /tmp/comprobar
  falla "atalaya comprobar (código $codigo)"
fi
grep -E "^  (mal|aviso)" /tmp/comprobar || true
# Una pasada de verdad de cada parte, como lo harían las unidades.
# En el contenedor no corre systemd y loginctl no funciona: ese problema, y solo ese, es de esperar (ADR 0020).
codigo=0
atalaya recoger --parte sistema >/tmp/recoger || codigo=$?
otros=$(grep -E "^  - " /tmp/recoger |
  grep -vx "  - sesiones: loginctl no ha funcionado; no se sabe quién está conectado" || true)
if [ "$codigo" -gt 1 ] || { [ "$codigo" -eq 1 ] && [ -n "$otros" ]; }; then
  cat /tmp/recoger
  falla "atalaya recoger --parte sistema"
fi
setpriv --reuid=atalaya --regid=atalaya --clear-groups atalaya analizar || falla "atalaya analizar"
# simular, con el estado que acaba de dejar el analizador: corre, ve su foto y no cambia nada (ADR 0015).
find /var/lib/atalaya /etc/atalaya -printf '%p %s %T@\n' | sort >/tmp/antes-simular
codigo=0
atalaya simular --horas 1 >/tmp/simular || codigo=$?
if [ "$codigo" -gt 1 ] || ! grep -q "foto del sistema: comparada" /tmp/simular; then
  cat /tmp/simular
  falla "atalaya simular (código $codigo)"
fi
find /var/lib/atalaya /etc/atalaya -printf '%p %s %T@\n' | sort | diff -u /tmp/antes-simular - || falla "atalaya simular ha cambiado algo"

echo "== Reinstalar"
apt-get install -qq -y --reinstall "$deb" >/dev/null
[ -s /var/lib/atalaya/analizador/estado.json ] || falla "reinstalar ha borrado el estado"

echo "== Desinstalar sin purgar"
apt-get remove -qq -y atalaya >/dev/null
[ -f /etc/atalaya/atalaya.conf ] || falla "remove ha borrado la configuración"
[ -d /var/lib/atalaya/analizador ] || falla "remove ha borrado los datos"
getent passwd atalaya >/dev/null || falla "remove ha borrado el usuario"

echo "== Purgar"
apt-get purge -qq -y atalaya >/dev/null
foto >/tmp/despues
if ! diff -u /tmp/antes /tmp/despues; then
  falla "apt purge no deja el sistema como estaba"
fi
echo "Bien: tras apt purge, el sistema está como antes de instalar."
