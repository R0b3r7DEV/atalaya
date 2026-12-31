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
apt-get install -qq -y --no-install-recommends python3 ca-certificates systemd >/dev/null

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

# Los permisos de cada carpeta y lo que no puede hacer cada usuario (ADR 0021).
permisos() {
  local datos=/var/lib/atalaya conf=/etc/atalaya carpeta esperado
  while read -r carpeta esperado; do
    [ "$(modo "$carpeta")" = "$esperado" ] || falla "$carpeta: $(modo "$carpeta"), y tiene que ser $esperado"
  done <<FIN
$datos 711 root:root
$datos/recogida 700 root:root
$datos/entrada 2770 root:atalaya
$datos/analizador 700 atalaya:atalaya
$datos/salida 2770 atalaya:atalaya-envio
$datos/envio 700 atalaya-envio:atalaya-envio
$datos/paises 755 atalaya:atalaya
$conf 750 root:atalaya-conf
$conf/conf.d 750 root:atalaya-conf
$conf/credenciales 700 root:root
FIN
  [ "$(id -nG atalaya)" = "atalaya atalaya-conf" ] || falla "grupos de atalaya: $(id -nG atalaya)"
  [ "$(id -nG atalaya-envio)" = "atalaya-envio atalaya-conf" ] || falla "grupos de atalaya-envio: $(id -nG atalaya-envio)"
  como atalaya cat $conf/atalaya.conf >/dev/null || falla "el analizador no lee su configuración"
  como atalaya-envio cat $conf/atalaya.conf >/dev/null || falla "el envío no lee su configuración"
  no_puede www-data cat $conf/atalaya.conf
  # Sin permiso, un error claro: ni los valores por defecto como si fueran los de verdad, ni un volcado de Python.
  if como www-data atalaya config >/tmp/sin-permiso 2>&1; then
    falla "atalaya config funciona sin permiso para leer la configuración"
  fi
  if ! grep -q "usa sudo" /tmp/sin-permiso || grep -q Traceback /tmp/sin-permiso; then
    cat /tmp/sin-permiso
    falla "atalaya config sin permiso no dice qué hacer"
  fi
  no_puede www-data ls $datos
  no_puede atalaya-envio touch $datos/entrada/x
  no_puede atalaya-envio ls $datos/analizador
  no_puede atalaya ls $datos/envio
  install -m 0400 /dev/null $conf/credenciales/correo
  no_puede atalaya cat $conf/credenciales/correo
  no_puede atalaya-envio cat $conf/credenciales/correo
  install -m 0400 /dev/null $conf/credenciales/latido
  no_puede atalaya cat $conf/credenciales/latido
  no_puede atalaya-envio cat $conf/credenciales/latido
  rm $conf/credenciales/latido
}

como() {
  local quien=$1
  shift
  setpriv --reuid="$quien" --regid="$(id -g "$quien")" --init-groups "$@"
}

no_puede() {
  if como "$@" >/dev/null 2>&1; then
    falla "$1 puede hacer «${*:2}»"
  fi
}

foto >/tmp/antes

echo "== Instalar"
apt-get install -qq -y "$deb" >/dev/null
[[ "$(getent passwd atalaya)" == *:/var/lib/atalaya:/usr/sbin/nologin ]] || falla "el usuario atalaya no está como debe"
# Sin carpeta personal: la suya de datos está tapada en las unidades del recolector, y la foto la contaría como ilegible
# (seis avisos críticos y una cadena de ataque falsa al actualizar, visto en el laboratorio).
[[ "$(getent passwd atalaya-envio)" == *:/nonexistent:/usr/sbin/nologin ]] || falla "el usuario atalaya-envio"
permisos
for parte in recoger sistema procesos analizar paises latido; do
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
como atalaya atalaya analizar || falla "atalaya analizar"
# simular, con el estado que acaba de dejar el analizador: corre, ve su foto y no cambia nada (ADR 0015).
find /var/lib/atalaya /etc/atalaya -printf '%p %s %T@\n' | sort >/tmp/antes-simular
codigo=0
atalaya simular --horas 1 >/tmp/simular || codigo=$?
if [ "$codigo" -gt 1 ] || ! grep -q "foto del sistema: comparada" /tmp/simular; then
  cat /tmp/simular
  falla "atalaya simular (código $codigo)"
fi
find /var/lib/atalaya /etc/atalaya -printf '%p %s %T@\n' | sort | diff -u /tmp/antes-simular - || falla "atalaya simular ha cambiado algo"

echo "== El correo (ADR 0021)"
grep -q "No hay correo configurado" /tmp/simular || falla "simular no dice que falta el correo"
grep -q "los avisos no salen del servidor" /tmp/comprobar || falla "comprobar no dice que falta el correo"
codigo=0
atalaya probar-correo >/tmp/probar || codigo=$?
if [ "$codigo" -ne 2 ] || ! grep -qF "[salida.correo]" /tmp/probar; then
  cat /tmp/probar
  falla "probar-correo sin configurar (código $codigo)"
fi
printf '[salida.correo]\nservidor = smtp.ejemplo.org:465\nusuario = a@ejemplo.org\nde = a@ejemplo.org\npara = b@ejemplo.org\n' \
  >/etc/atalaya/conf.d/correo.conf
printf 'clave-de-prueba\n' >/etc/atalaya/credenciales/correo
# Sin systemd en marcha nadie lo recoge: lo dice y no deja la prueba esperando.
codigo=0
atalaya probar-correo >/tmp/probar || codigo=$?
if [ "$codigo" -ne 1 ] || ! grep -q "no ha recogido la prueba" /tmp/probar; then
  cat /tmp/probar
  falla "probar-correo sin systemd (código $codigo)"
fi
if grep -rq '"clase": "prueba"' /var/lib/atalaya; then
  falla "la prueba se ha quedado en la cola"
fi
atalaya comprobar >/tmp/comprobar || true
grep -q "^  bien   Los avisos salen por correo a b@ejemplo.org" /tmp/comprobar || falla "comprobar no ve el correo"
if grep -q "clave-de-prueba" /tmp/probar /tmp/comprobar; then
  falla "la clave sale por pantalla"
fi
rm /etc/atalaya/conf.d/correo.conf

echo "== El latido y la guardia (ADR 0022)"
# La guardia la arrancan los temporizadores (Wants=), no el arranque del sistema.
[ "$(systemctl is-enabled atalaya-guardia.service)" = "static" ] || falla "atalaya-guardia.service no es «static»"
# Al actualizar, el paquete no para la guardia: mandaría un correo de que están parando Atalaya.
if grep -h "invoke stop" /var/lib/dpkg/info/atalaya.preinst | grep -q "guardia"; then
  falla "actualizar el paquete para la guardia"
fi
# Sin lo que les da systemd, dicen qué falta: ni un volcado de Python ni nada a medias.
for orden in latir despedir; do
  codigo=0
  como atalaya-envio atalaya "$orden" >/tmp/orden 2>&1 || codigo=$?
  if [ "$codigo" -ne 2 ] || grep -q Traceback /tmp/orden || ! grep -q "/etc/atalaya/credenciales/" /tmp/orden; then
    cat /tmp/orden
    falla "atalaya $orden sin credencial (código $codigo)"
  fi
done

codigo=0
atalaya probar-latido >/tmp/probar || codigo=$?
if [ "$codigo" -ne 2 ] || ! grep -q "Falta la dirección del latido" /tmp/probar; then
  cat /tmp/probar
  falla "probar-latido sin dirección (código $codigo)"
fi
grep -q "Nadie de fuera se entera" /tmp/comprobar || falla "comprobar no dice que falta el latido"
printf 'https://latidos.ejemplo.org/direccion-de-mentira\n' >/etc/atalaya/credenciales/latido
chmod 0400 /etc/atalaya/credenciales/latido
codigo=0
atalaya probar-latido >/tmp/probar || codigo=$?
atalaya comprobar >/tmp/comprobar || true
if [ "$codigo" -ne 1 ] || ! grep -q "journalctl -u atalaya-latido" /tmp/probar; then
  cat /tmp/probar
  falla "probar-latido sin systemd (código $codigo)"
fi
if grep -q "direccion-de-mentira" /tmp/probar /tmp/comprobar; then
  falla "la dirección del latido sale por pantalla"
fi

echo "== Reinstalar"
apt-get install -qq -y --reinstall "$deb" >/dev/null
[ -s /var/lib/atalaya/analizador/estado.json ] || falla "reinstalar ha borrado el estado"

echo "== Actualizar desde los permisos de antes del ADR 0021"
chmod 0755 /etc/atalaya /etc/atalaya/conf.d /var/lib/atalaya
chgrp root /etc/atalaya /etc/atalaya/conf.d
chgrp atalaya /var/lib/atalaya/salida
gpasswd -d atalaya atalaya-conf >/dev/null
apt-get install -qq -y --reinstall "$deb" >/dev/null
permisos
como atalaya atalaya analizar || falla "atalaya analizar, tras actualizar"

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
