#!/usr/bin/env bash
# Crea (o rehace) un servidor del laboratorio en UTM a partir de la imagen cloud oficial y cloud-init.
# Ver docs/laboratorio.md. Uso:
#
#   laboratorio/crear.sh debian|ubuntu        crea lab-debian o lab-ubuntu (si ya existe, para)
#   laboratorio/crear.sh debian --rehacer     borra la máquina y la vuelve a crear desde cero
#
# Requisitos: UTM 5 (con su AppleScript y utmctl), Docker (para qemu-img), la clave ~/.ssh/laboratorio_atalaya y la
# imagen ya descargada y verificada en ~/Downloads/laboratorio/cloud-<sistema>/ (docs/laboratorio.md, paso 1).
# Nada de esto usa sudo en el Mac.
#
# Pasos: 1) disco de 20 GB a partir de la imagen; 2) disco de cloud-init (CIDATA) con la configuración y la clave;
# 3) máquina QEMU en red compartida (la instalación necesita internet); 4) espera a que cloud-init termine;
# 5) la pasa a la red «solo anfitrión» y pone la IP del Mac en el ignoreip de fail2ban.
set -Eeuo pipefail

SISTEMA=${1:-}
REHACER=${2:-}
case "$SISTEMA" in
  debian) IMAGEN=~/Downloads/laboratorio/cloud-debian/debian-13-genericcloud-arm64.qcow2 ;;
  ubuntu) IMAGEN=~/Downloads/laboratorio/cloud-ubuntu/ubuntu-26.04-server-cloudimg-arm64.img ;;
  *) echo "uso: $0 debian|ubuntu [--rehacer]" >&2; exit 2 ;;
esac
NOMBRE="lab-$SISTEMA"
AQUI=$(cd "$(dirname "$0")" && pwd)
CLAVE=~/.ssh/laboratorio_atalaya
UTMCTL=/Applications/UTM.app/Contents/MacOS/utmctl
# Fuera de Descargas: macOS la protege y Docker no tiene (ni necesita) permiso para ella.
TRABAJO=~/.local/share/laboratorio-atalaya/$NOMBRE
QEMU_IMG_IMAGEN="laboratorio-atalaya/qemu-img"
SSH=(ssh -i "$CLAVE" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$HOME/.ssh/known_hosts_laboratorio")

paso() { printf '\n== %s\n' "$*"; }
fallo() { echo "ERROR: $*" >&2; exit 1; }

[ -f "$IMAGEN" ] || fallo "falta $IMAGEN: descárgala y verifícala antes (docs/laboratorio.md, paso 1)"
[ -f "$CLAVE.pub" ] || fallo "falta la clave $CLAVE (ssh-keygen -t ed25519 -f $CLAVE)"
[ -x "$UTMCTL" ] || fallo "no encuentro UTM en /Applications"

estado() { "$UTMCTL" status "$NOMBRE" 2>/dev/null || echo ninguna; }

# IP de la máquina: primero por el agente de QEMU (qemu-guest-agent); si no responde, por las concesiones DHCP que
# guarda macOS para las redes de UTM (las lee cualquier usuario y llevan el nombre de la máquina). La más reciente.
ip_de() {
  local ip
  ip=$("$UTMCTL" ip-address "$NOMBRE" 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | grep -v '^127\.' | head -1 || true)
  [ -n "$ip" ] || ip=$(awk -v n="$NOMBRE" '
      /^\{/ { nombre = ""; dir = "" } /name=/ { sub(/.*name=/, ""); nombre = $0 } /ip_address=/ { sub(/.*ip_address=/, ""); dir = $0 }
      /^\}/ && nombre == n { ultima = dir } END { print ultima }' /var/db/dhcpd_leases 2>/dev/null || true)
  echo "$ip"
}

if [ "$(estado)" != ninguna ]; then
  [ "$REHACER" = --rehacer ] || fallo "$NOMBRE ya existe (para rehacerla: $0 $SISTEMA --rehacer)"
  paso "Borrando la máquina anterior $NOMBRE"
  [ "$(estado)" = stopped ] || "$UTMCTL" stop "$NOMBRE" --force
  "$UTMCTL" delete "$NOMBRE"
fi

# Las IPs del Mac en las redes de UTM (la .1 de cada puente) van al ignoreip de fail2ban, para no banearse a sí mismo.
ips_del_mac() { ifconfig 2>/dev/null | awk '/^bridge[0-9]+:/ { b = 1; next } /^[a-z]/ { b = 0 } b && /inet / { print $2 }'; }

paso "1. Disco de $NOMBRE (20 GB) a partir de $(basename "$IMAGEN")"
mkdir -p "$TRABAJO"
cp "$IMAGEN" "$TRABAJO/disco.qcow2"
# qemu-img, en una imagen local que se prepara una vez (con red, desde Debian); el disco se amplía después sin red.
if ! docker image inspect "$QEMU_IMG_IMAGEN" >/dev/null 2>&1; then
  printf 'FROM debian:13\nRUN apt-get update && apt-get install -y --no-install-recommends qemu-utils && rm -rf /var/lib/apt/lists/*\n' |
    docker build -q -t "$QEMU_IMG_IMAGEN" - >/dev/null || fallo "no se ha podido preparar la imagen con qemu-img"
fi
docker run --rm --network none -v "$TRABAJO:/d" "$QEMU_IMG_IMAGEN" sh -c \
  'qemu-img resize -q /d/disco.qcow2 20G && qemu-img info /d/disco.qcow2 | grep "virtual size"' \
  || fallo "no se ha podido ampliar el disco"

paso "2. Configuración de cloud-init"
mkdir -p "$TRABAJO/cidata"
{
  cat "$AQUI/$SISTEMA.yaml"
  echo
  sed "s|__CLAVE__|$(cat "$CLAVE.pub")|" "$AQUI/comun.yaml"
} | sed "s|__IGNORAR__|$(ips_del_mac | tr '\n' ' ')192.168.64.1|" > "$TRABAJO/cidata/user-data"
printf 'instance-id: %s-%s\nlocal-hostname: %s\n' "$NOMBRE" "$(date +%s)" "$NOMBRE" > "$TRABAJO/cidata/meta-data"
rm -f "$TRABAJO/cidata.iso"
hdiutil makehybrid -quiet -iso -joliet -default-volume-name cidata -o "$TRABAJO/cidata.iso" "$TRABAJO/cidata"

# El disco de cloud-init va por VirtIO, no como USB extraíble: el kernel «cloud» de Debian no trae controladores USB
# y no lo vería (arrancaría como «localhost», sin red ni configuración).
paso "3. Máquina $NOMBRE en UTM (QEMU, 2 núcleos, 2 GB, red compartida)"
osascript - "$NOMBRE" "$TRABAJO/disco.qcow2" "$TRABAJO/cidata.iso" <<'EOF'
on run argv
  set nombre to item 1 of argv
  set disco to POSIX file (item 2 of argv)
  set semilla to POSIX file (item 3 of argv)
  tell application "UTM"
    make new virtual machine with properties {backend:qemu, configuration:{name:nombre, architecture:"aarch64", ¬
      memory:2048, cpu cores:2, hypervisor:true, uefi:true, ¬
      drives:{{interface:VirtIO, source:disco}, {interface:VirtIO, raw:true, source:semilla}}, ¬
      network interfaces:{{mode:shared}}, displays:{{hardware:"virtio-gpu-pci"}}}}
  end tell
end run
EOF
"$UTMCTL" start "$NOMBRE"

paso "4. Esperando a que cloud-init instale y configure (unos minutos)"
ip=""
for _ in $(seq 1 120); do
  ip=$(ip_de)
  if [ -n "$ip" ] && "${SSH[@]}" "lab@$ip" 'test -f /var/lib/laboratorio-listo' 2>/dev/null; then break; fi
  ip=""
  sleep 10
done
[ -n "$ip" ] || fallo "$NOMBRE no ha terminado en 20 minutos (mira su ventana en UTM)"
"${SSH[@]}" "lab@$ip" 'cloud-init status --long | head -3; systemctl is-active ssh fail2ban nginx avahi-daemon | tr "\n" " "; echo'

paso "5. A la red «solo anfitrión» (sin internet)"
"${SSH[@]}" "lab@$ip" 'sudo poweroff' 2>/dev/null || true
for _ in $(seq 1 30); do [ "$(estado)" = stopped ] && break; sleep 2; done
[ "$(estado)" = stopped ] || "$UTMCTL" stop "$NOMBRE" --force
osascript - "$NOMBRE" <<'EOF'
on run argv
  tell application "UTM"
    set vm to virtual machine named (item 1 of argv)
    set cfg to configuration of vm
    set red to item 1 of network interfaces of cfg
    set mode of red to host
    set network interfaces of cfg to {red}
    update configuration of vm with cfg
  end tell
end run
EOF
"$UTMCTL" start "$NOMBRE"
ip=""
for _ in $(seq 1 30); do
  ip=$(ip_de)
  [ -n "$ip" ] && "${SSH[@]}" "lab@$ip" true 2>/dev/null && break
  ip=""
  sleep 5
done
[ -n "$ip" ] || fallo "$NOMBRE no responde en la red interna"
mac=$(ips_del_mac | tr '\n' ' ')
"${SSH[@]}" "lab@$ip" "sudo sed -i 's|^ignoreip = .*|ignoreip = 127.0.0.1/8 ::1 $mac|' /etc/fail2ban/jail.local && sudo systemctl restart fail2ban"

paso "Listo: $NOMBRE en $ip (red interna)"
echo "Entrar: ssh -i $CLAVE lab@$ip   (o «ssh ${NOMBRE}» con la entrada de ~/.ssh/config de la guía)"
