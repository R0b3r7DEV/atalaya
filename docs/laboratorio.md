# Laboratorio en el Mac

Guía paso a paso para montar el laboratorio de pruebas de Atalaya en un Mac con Apple Silicon y UTM: dos servidores
de prueba (Debian 13 y Ubuntu 26.04, ARM64) y una Kali que los ataca, todo en una red interna que no sale a internet.

Con los contenedores se prueba el código. Con este laboratorio se prueba lo que un contenedor no tiene: systemd con
su aislamiento, la rotación de registros, fail2ban y el cortafuegos de verdad, y un atacante al otro lado.

## Índice

0. [Qué vamos a montar](#0-qué-vamos-a-montar)

   A. [Montaje automático (recomendado)](#a-montaje-automático-recomendado)

   Montaje manual, paso a paso:

1. [Descargar y verificar las imágenes](#1-descargar-y-verificar-las-imágenes)
2. [Clave SSH del laboratorio](#2-clave-ssh-del-laboratorio)
3. [Máquina Debian 13](#3-máquina-debian-13)
4. [Máquina Ubuntu 26.04](#4-máquina-ubuntu-2604)
5. [Configurar los dos servidores](#5-configurar-los-dos-servidores)
6. [Pasar a la red interna](#6-pasar-a-la-red-interna)
7. [Copias de seguridad de las máquinas](#7-copias-de-seguridad-de-las-máquinas)
8. [Prueba de humo desde la Kali](#8-prueba-de-humo-desde-la-kali)
9. [Uso diario](#9-uso-diario)
10. [Errores frecuentes](#10-errores-frecuentes)
11. [Reglas del laboratorio](#11-reglas-del-laboratorio)

---

## 0. Qué vamos a montar

```text
                 Mac (UTM)
   ┌────────────────────────────────────────────────────┐
   │  Red compartida (NAT, con internet)                 │
   │     └── Kali: adaptador 1 (HTB, actualizaciones)    │
   │                                                    │
   │  Red «solo anfitrión» (sin internet)               │
   │     ├── Kali: adaptador 2  ──── ataca ───┐          │
   │     ├── lab-debian  (Debian 13)   ◄──────┤          │
   │     ├── lab-ubuntu  (Ubuntu 26.04) ◄─────┘          │
   │     └── el propio Mac (para entrar por SSH)        │
   └────────────────────────────────────────────────────┘
```

Los dos servidores son distintos a propósito, porque Atalaya tiene que funcionar en los dos casos:

| | lab-debian | lab-ubuntu |
| --- | --- | --- |
| Sistema | Debian 13.8 (trixie) | Ubuntu 26.04.1 LTS |
| Registros de SSH | **solo journald** (no hay `/var/log/auth.log`) | journald y `/var/log/auth.log` (rsyslog) |
| Cortafuegos | nftables directo | ufw |
| SSH | solo con clave (servidor endurecido) | clave, y contraseña para el usuario `victima` (servidor descuidado) |
| fail2ban | lee de journald (`backend = systemd`) | lee `/var/log/auth.log` |
| Web | nginx, con un `.env` señuelo publicado por error | nginx |

**Recursos.** La Kali usa 8 GB de RAM y 4 núcleos; cada servidor, 2 GB, 2 núcleos y 20 GB de disco. Con las tres
encendidas son 12 GB: cabe en un Mac de 16 GB o más. Si vas justo, enciende solo el servidor que estés probando.

**Tiempo:** con el script (sección A), unos 5 minutos por máquina; a mano, unas dos horas la primera vez, casi todo
esperando a las instalaciones.

---

## A. Montaje automático (recomendado)

Los dos servidores se pueden crear sin instalar nada a mano con `laboratorio/crear.sh`. El script parte de la imagen
*cloud* oficial de cada sistema y la configura con cloud-init (`laboratorio/comun.yaml` más `debian.yaml` o
`ubuntu.yaml`). El resultado es el mismo que el de las secciones 1 a 6, en unos 5 minutos por máquina. El montaje
manual se queda en esta guía para entender qué hace cada paso.

**Requisitos:** UTM 5, Docker (solo para `qemu-img`, dentro de un contenedor) y unos 10 GB libres. Nada usa `sudo`
en el Mac.

### A.1. Descargar y verificar las imágenes cloud

Cada imagen va a su propia carpeta, y no se usa hasta que la comprobación sale bien.

**Debian 13** (`genericcloud`, arm64). Debian publica las sumas por HTTPS, pero **sin firmar**: la descarga se
comprueba contra el certificado de `cloud.debian.org`, no contra una clave GPG. Es más débil que la firma de Ubuntu;
para un laboratorio sin internet se acepta.

```bash
mkdir -p ~/Downloads/laboratorio/cloud-debian && cd ~/Downloads/laboratorio/cloud-debian
B=https://cloud.debian.org/images/cloud/trixie/latest
curl -fL --proto =https --proto-redir =https -O "$B/debian-13-genericcloud-arm64.qcow2" -O "$B/SHA512SUMS"
grep ' debian-13-genericcloud-arm64.qcow2$' SHA512SUMS | shasum -a 512 -c -
```

El `-L` hace falta: el servidor redirige a un espejo. Sin él se descarga una página de 396 bytes y la comprobación
falla (que es justo lo que tiene que pasar).

**Ubuntu 26.04** (`server-cloudimg`, arm64). Las sumas van firmadas con la clave de las imágenes cloud de Canonical,
*UEC Image Automatic Signing Key*, que **no es la misma** que firma las ISO del paso 1:

```bash
mkdir -p ~/Downloads/laboratorio/cloud-ubuntu && cd ~/Downloads/laboratorio/cloud-ubuntu
B=https://cloud-images.ubuntu.com/releases/resolute/release
for f in ubuntu-26.04-server-cloudimg-arm64.img SHA256SUMS SHA256SUMS.gpg; do
  curl -fL --proto =https --proto-redir =https -O "$B/$f"
done
gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81
gpg --verify SHA256SUMS.gpg SHA256SUMS      # tiene que decir «Good signature»
grep ' \*\?ubuntu-26.04-server-cloudimg-arm64.img$' SHA256SUMS | shasum -a 256 -c -
```

La huella `D2EB 4462 6FDD C30B 513D 5BB7 1A5D 6C4C 7DB8 7C81` está publicada en la documentación de Ubuntu sobre
cómo verificar las imágenes.

### A.2. Clave SSH

La misma del [paso 2](#2-clave-ssh-del-laboratorio): `~/.ssh/laboratorio_atalaya`. El script la mete en las
máquinas; sin ella no arranca.

### A.3. Crear las máquinas

Desde la carpeta del repositorio:

```bash
laboratorio/crear.sh debian      # crea lab-debian
laboratorio/crear.sh ubuntu      # crea lab-ubuntu
laboratorio/crear.sh debian --rehacer   # la borra y la crea de nuevo desde cero
```

Qué hace, en orden:

1. Copia la imagen a un disco de 20 GB en `~/.local/share/laboratorio-atalaya/<máquina>/`. No usa Descargas porque
   macOS la protege y Docker no puede abrirla.
2. Prepara el disco de cloud-init (`CIDATA`) con la configuración y la clave pública.
3. Crea la máquina en UTM (QEMU, 2 núcleos, 2 GB) en la red compartida, porque la instalación necesita internet.
4. Espera a que cloud-init termine y comprueba que ssh, fail2ban, nginx y avahi están activos.
5. La apaga, la pasa a la red «solo anfitrión», la enciende y pone la IP del Mac en el `ignoreip` de fail2ban.

Al final dice la IP. Para entrar: `ssh -i ~/.ssh/laboratorio_atalaya lab@<IP>`, o con la entrada de `~/.ssh/config`
del paso 6.

### A.4. Lo que hay que saber

- **El usuario `lab` tiene sudo sin contraseña**: no tiene contraseña (`lock_passwd`) y solo entra con la clave. Es
  cómodo para automatizar y solo vale porque la máquina no sale a internet. En un servidor real, nunca.
- **La clave del laboratorio no tiene contraseña**, por la misma razón. No sirve para nada fuera del laboratorio.
- `lab-ubuntu` tiene además el usuario `victima` con contraseña débil y entrada por contraseña. Es a propósito: es
  el servidor descuidado.
- Después de crear las máquinas, sigue en el [paso 7](#7-copias-de-seguridad-de-las-máquinas) (plantillas) y el
  [paso 8](#8-prueba-de-humo-desde-la-kali) (prueba de humo).

---

## 1. Descargar y verificar las imágenes

Nunca se instala una imagen sin comprobar su firma: es lo primero que haría un atacante con un servidor de descargas
comprometido. Cada imagen va a su propia carpeta.

### Debian 13 (netinst, arm64)

```bash
mkdir -p ~/Downloads/laboratorio/debian && cd ~/Downloads/laboratorio/debian
B=https://cdimage.debian.org/debian-cd/current/arm64/iso-cd
curl -fLO --proto =https "$B/debian-13.8.0-arm64-netinst.iso"
curl -fLO --proto =https "$B/SHA512SUMS"
curl -fLO --proto =https "$B/SHA512SUMS.sign"
```

> Si da 404, es que ha salido una versión nueva: mira el nombre en
> <https://cdimage.debian.org/debian-cd/current/arm64/iso-cd/> y cámbialo.

Clave de firma de Debian (huella publicada en <https://www.debian.org/CD/verify>):
`DF9B 9C49 EAA9 2984 3258 9D76 DA87 E80D 6294 BE9B`.

```bash
gpg --keyserver hkps://keyring.debian.org --recv-keys DF9B9C49EAA9298432589D76DA87E80D6294BE9B
gpg --verify SHA512SUMS.sign SHA512SUMS
shasum -a 512 -c SHA512SUMS --ignore-missing
```

Lo que tiene que salir:

- `gpg`: **`Good signature from "Debian CD signing key <debian-cd@lists.debian.org>"`** y la huella de arriba. El
  aviso «This key is not certified with a trusted signature» es normal: significa que no has firmado tú la clave,
  no que la firma esté mal.
- `shasum`: **`debian-13.8.0-arm64-netinst.iso: OK`**.

Si sale `BAD signature` o `FAILED`: **para**, borra la carpeta y vuelve a descargar. No instales esa imagen.

### Ubuntu Server 26.04 (arm64)

```bash
mkdir -p ~/Downloads/laboratorio/ubuntu && cd ~/Downloads/laboratorio/ubuntu
B=https://cdimage.ubuntu.com/releases/26.04/release
curl -fLO --proto =https "$B/ubuntu-26.04.1-live-server-arm64.iso"
curl -fLO --proto =https "$B/SHA256SUMS"
curl -fLO --proto =https "$B/SHA256SUMS.gpg"
```

Clave de firma de Ubuntu (huella publicada en <https://ubuntu.com/tutorials/how-to-verify-ubuntu>):
`8439 38DF 228D 22F7 B374 2BC0 D94A A3F0 EFE2 1092`.

```bash
gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys 843938DF228D22F7B3742BC0D94AA3F0EFE21092
gpg --keyid-format long --verify SHA256SUMS.gpg SHA256SUMS
shasum -a 256 -c SHA256SUMS --ignore-missing
```

Tiene que salir **`Good signature from "Ubuntu CD Image Automatic Signing Key (2012) <cdimage@ubuntu.com>"`** y
**`ubuntu-26.04.1-live-server-arm64.iso: OK`**. Lo mismo que antes: si algo falla, no se instala.

---

## 2. Clave SSH del laboratorio

Una clave solo para el laboratorio, distinta de la del VPS o de GitHub. Si una máquina de prueba se rompe o se
«compromete» en una prueba, no arrastra nada de verdad.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/laboratorio_atalaya -C "laboratorio-atalaya"
```

Ponle una frase de paso; el llavero de macOS la recuerda. Esta clave nunca va a un repositorio.

---

## 3. Máquina Debian 13

### Crear la máquina en UTM

1. **UTM → «+» → Virtualize → Linux.**
2. **No marques «Use Apple Virtualization».** Con el motor de Apple no hay red «solo anfitrión», que es la que aísla
   el laboratorio. Se queda con QEMU, el mismo que la Kali.
3. **Boot ISO Image → Browse →** `~/Downloads/laboratorio/debian/debian-13.8.0-arm64-netinst.iso`.
4. **Memory:** 2048 MB. **CPU Cores:** 2.
5. **Storage:** 20 GB.
6. **Shared Directory:** ninguno. Las máquinas de prueba no ven las carpetas del Mac; el código llega por SSH.
7. **Name:** `lab-debian`. Guardar.
8. Antes de arrancar, en la configuración de la máquina → **Network:** que esté en **Shared Network** (la instalación
   necesita internet).

### Instalar

Arranca la máquina. En el menú del instalador:

1. **Install** (el instalador de texto; el gráfico va peor en UTM).
2. Idioma **Spanish - Español**, país **España**, teclado **Español**.
3. **Nombre de la máquina:** `lab-debian`. **Dominio:** en blanco.
4. **Contraseña de root: déjala vacía.** Así Debian no activa root y da `sudo` al usuario que crees ahora.
5. **Usuario:** nombre completo `Laboratorio`, nombre de usuario **`lab`**, con una contraseña que solo uses aquí.
6. **Particionado:** «Guiado - utilizar todo el disco» → todo en una partición → Finalizar → **Sí**.
7. **Réplica de Debian:** España, `deb.debian.org`, sin proxy.
8. **Selección de programas:** desmarca *Entorno de escritorio Debian* y *GNOME*; marca solo **servidor SSH** y
   **utilidades estándar del sistema**.
9. Al terminar pide reiniciar: **antes de pulsar Continuar**, en la barra de UTM, icono del disco → **CD/DVD →
   Clear** (si no, vuelve a arrancar el instalador). Después, Continuar.

Entra en la consola con `lab` y apunta su IP:

```bash
ip -br a        # la de enp0s1, algo como 192.168.64.X
```

---

## 4. Máquina Ubuntu 26.04

### Crear la máquina en UTM

Igual que la de Debian: **Virtualize → Linux**, sin Apple Virtualization, ISO
`~/Downloads/laboratorio/ubuntu/ubuntu-26.04.1-live-server-arm64.iso`, 2048 MB, 2 núcleos, 20 GB, sin carpeta
compartida, nombre **`lab-ubuntu`**, red **Shared Network**.

### Instalar

1. **Try or Install Ubuntu Server.**
2. Idioma **English** (el instalador de Ubuntu Server no está entero en español; el sistema da igual) y teclado
   **Spanish**.
3. Tipo de instalación: **Ubuntu Server** (no la mínima: queremos rsyslog y las herramientas normales).
4. Red: la que detecta por DHCP. Proxy: ninguno. Réplica: la que propone.
5. Disco: **Use an entire disk**, el de 20 GB. Confirmar.
6. Perfil: nombre `Laboratorio`, **server name `lab-ubuntu`**, **usuario `lab`**, contraseña solo de aquí.
7. **Ubuntu Pro:** Skip.
8. **SSH:** marca **Install OpenSSH server**. «Allow password authentication over SSH»: **sí** de momento (hace falta
   para copiar la clave; luego se cierra). No importes ninguna clave.
9. **Featured snaps:** ninguno.
10. Cuando diga **Reboot now**: en UTM, **CD/DVD → Clear**, y después Reboot. Si se queda en «Please remove the
    installation medium», pulsa Intro.

Entra con `lab` y apunta su IP con `ip -br a`.

---

## 5. Configurar los dos servidores

Todo desde el Terminal del Mac, por SSH (copiar y pegar es más fácil que en la consola de UTM). Cambia `IP` por la
de cada máquina.

### 5.1. Copiar la clave

```bash
ssh-copy-id -i ~/.ssh/laboratorio_atalaya.pub lab@IP
ssh -i ~/.ssh/laboratorio_atalaya lab@IP 'echo entro con la clave'
```

Tiene que entrar **sin pedir la contraseña de `lab`** (sí la frase de paso de la clave). Si no, no sigas: en el paso
siguiente se cierran las contraseñas y te quedarías fuera (habría que arreglarlo desde la consola de UTM).

### 5.2. lab-debian

Entra (`ssh -i ~/.ssh/laboratorio_atalaya lab@IP`) y ejecuta los bloques en orden.

**Paquetes:**

```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y fail2ban python3-systemd nftables nginx avahi-daemon curl rsync
sudo timedatectl set-timezone Europe/Madrid
```

`python3-systemd` es lo que deja a fail2ban leer de journald. `avahi-daemon` hace que la máquina se encuentre por
nombre (`lab-debian.local`) aunque cambie su IP.

**SSH solo con clave.** Los ficheros de `sshd_config.d` se leen al principio y gana el primer valor, así que este va
con `10-`:

```bash
sudo tee /etc/ssh/sshd_config.d/10-laboratorio.conf >/dev/null <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
EOF
sudo sshd -t && sudo systemctl restart ssh
sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin)'
```

Tiene que salir `passwordauthentication no` y `permitrootlogin no`. **Sin cerrar esta sesión**, abre otra terminal y
comprueba que sigues entrando con la clave.

**Cortafuegos (nftables):** entra lo ya establecido, SSH, la web, ping y mDNS; lo demás, fuera.

```bash
sudo tee /etc/nftables.conf >/dev/null <<'EOF'
#!/usr/sbin/nft -f
flush ruleset

table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop
        iif lo accept
        meta l4proto { icmp, ipv6-icmp } accept
        tcp dport { 22, 80 } accept
        udp dport 5353 accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
    }
}
EOF
sudo nft -c -f /etc/nftables.conf && sudo systemctl enable --now nftables
sudo nft list ruleset | head -20
```

**fail2ban leyendo de journald.** En el laboratorio, baneos cortos (10 minutos) para no esperar:

```bash
sudo tee /etc/fail2ban/jail.local >/dev/null <<'EOF'
[DEFAULT]
# Se añade la IP del Mac en la red interna en el paso 6, para no banearte a ti mismo.
ignoreip = 127.0.0.1/8 ::1
bantime = 10m
findtime = 10m
maxretry = 5
banaction = nftables
banaction_allports = nftables[type=allports]

[sshd]
enabled = true
backend = systemd
EOF
sudo systemctl enable fail2ban && sudo systemctl restart fail2ban
sudo fail2ban-client status sshd
```

**Web con un señuelo.** nginx sirve por defecto los ficheros que empiezan por punto. Es el error típico que Atalaya
tiene que detectar como «ataque no bloqueado». El contenido es falso:

```bash
echo "CLAVE_BASE_DE_DATOS=senuelo-del-laboratorio-no-es-real" | sudo tee /var/www/html/.env >/dev/null
curl -s -o /dev/null -w '%{http_code}\n' http://localhost/.env    # 200: publicado por error, a propósito
```

**Comprobar:**

```bash
ls /var/log/auth.log                       # «No existe el fichero»: en Debian 13 todo va a journald
sudo journalctl -u ssh -n 5 --no-pager     # aquí están las entradas por SSH
systemctl is-active ssh nftables fail2ban nginx avahi-daemon
```

Las cinco tienen que salir `active`.

### 5.3. lab-ubuntu

**Paquetes:**

```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y fail2ban nginx avahi-daemon curl rsync
sudo timedatectl set-timezone Europe/Madrid
```

**SSH: clave para todos y contraseña solo para `victima`** (un usuario sin privilegios que hace de «cuenta con
contraseña débil» en las pruebas de fuerza bruta):

```bash
sudo adduser --disabled-password --gecos "" victima
echo 'victima:verano2026' | sudo chpasswd          # débil a propósito, solo en el laboratorio

sudo tee /etc/ssh/sshd_config.d/10-laboratorio.conf >/dev/null <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
EOF
# El bloque Match va al final del fichero principal: todo lo que hay después de un Match es parte de él.
printf '\nMatch User victima\n    PasswordAuthentication yes\n' | sudo tee -a /etc/ssh/sshd_config >/dev/null
sudo sshd -t && sudo systemctl restart ssh
sudo sshd -T -C user=lab,host=x,addr=192.0.2.1 | grep ^passwordauthentication       # no
sudo sshd -T -C user=victima,host=x,addr=192.0.2.1 | grep ^passwordauthentication   # yes
```

Si la instalación dejó un `50-cloud-init.conf` con `PasswordAuthentication yes`, no pasa nada: el `10-` se lee antes
y gana.

**Cortafuegos (ufw):**

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp && sudo ufw allow 80/tcp && sudo ufw allow 5353/udp
sudo ufw --force enable
sudo ufw status verbose
```

**fail2ban leyendo `/var/log/auth.log`** (el caso contrario al de Debian):

```bash
sudo tee /etc/fail2ban/jail.local >/dev/null <<'EOF'
[DEFAULT]
# Se añade la IP del Mac en la red interna en el paso 6.
ignoreip = 127.0.0.1/8 ::1
bantime = 10m
findtime = 10m
maxretry = 5
banaction = nftables
banaction_allports = nftables[type=allports]

[sshd]
enabled = true
backend = auto
logpath = /var/log/auth.log
EOF
sudo systemctl enable fail2ban && sudo systemctl restart fail2ban
sudo fail2ban-client status sshd
```

**Comprobar:**

```bash
sudo tail -n 3 /var/log/auth.log                  # aquí sí existe
systemctl is-active ssh fail2ban nginx avahi-daemon
```

### 5.4. Docker, sin dar internet a las máquinas (opcional)

Solo hace falta para los casos D12 a D14 y U10 a U12 de `laboratorio/ataques.sh`: una web atacada en un contenedor
([ADR 0024](adr/0024-web-en-contenedores.md)) y un despliegue que no tiene que parecer un ataque
([ADR 0025](adr/0025-cortafuegos-con-docker.md)). Sin Docker, la batería los apunta como `OMITIDO`.

Las máquinas siguen en *Host Only*. Los paquetes y la imagen se descargan en el Mac y se pasan por SSH. Con lab-debian:

```bash
# En el Mac. El contenedor tiene la misma versión que la máquina, y resuelve con la lista de paquetes de ella.
mkdir -p docker-lab/partial && cd docker-lab
ssh lab-debian cat /var/lib/dpkg/status > status
docker run --rm -v "$PWD:/d" debian:13 sh -c 'apt-get update -qq && apt-get install -y -qq --download-only \
  --no-install-recommends -o Dir::State::status=/d/status -o Dir::Cache::archives=/d docker.io docker-cli'
docker pull wordpress:latest && docker save wordpress:latest | gzip > wordpress.tgz

ssh lab-debian mkdir -p docker-lab
scp ./*.deb wordpress.tgz lab-debian:docker-lab/
ssh -t lab-debian 'sudo dpkg -i docker-lab/*.deb && sudo docker load -i docker-lab/wordpress.tgz'
```

Con lab-ubuntu es igual, con `ubuntu:26.04` y sin `docker-cli`, que allí va dentro de `docker.io`.

**Comprobar:** `sudo docker image inspect wordpress:latest` enseña la imagen, y `sudo atalaya comprobar` no da nada mal.

Docker añade sus reglas al cortafuegos: Atalaya avisará una vez de que han cambiado.

---

## 6. Pasar a la red interna

A partir de aquí los servidores no tienen internet: lo que les pase en las pruebas se queda en el Mac.

1. **Apaga** `lab-debian` y `lab-ubuntu` (`sudo poweroff`).
2. En cada uno, **Settings → Network → Network Mode: Host Only**. Guardar.
3. **Kali:** apágala, **Settings → «+ New…» → Network**, y en el nuevo adaptador **Host Only**. El primero se queda
   en *Shared Network* para HTB y las actualizaciones.
4. Enciende las tres máquinas.
5. En cada servidor (desde la consola de UTM, porque la IP ha cambiado): `ip -br a` y apunta la IP nueva.
6. En la Kali: `ip -br a`. El adaptador nuevo (normalmente `eth1`) tiene una IP de la misma red que los servidores.
   Si al añadirlo la Kali se queda sin internet, la red interna se ha quedado con la ruta por defecto:

   ```bash
   nmcli -t -f NAME,DEVICE connection show          # busca la conexión de eth1
   sudo nmcli connection modify "Wired connection 2" ipv4.never-default yes ipv6.never-default yes
   sudo nmcli connection up "Wired connection 2"
   ```

7. **La IP del Mac en esa red** (con alguna máquina encendida aparece un `bridge`):

   ```bash
   ifconfig | grep -A4 '^bridge' | grep 'inet '
   ```

   Es la que acaba en `.1` de la red de los servidores. Añádela al `ignoreip` de los dos `jail.local` (por ejemplo,
   `ignoreip = 127.0.0.1/8 ::1 192.168.X.1`) y `sudo systemctl restart fail2ban`. **La Kali no va en ignoreip:** es
   la que tiene que acabar baneada.

8. **Accesos cómodos desde el Mac.** Añade esto al final de `~/.ssh/config`:

   ```text
   Host lab-debian lab-ubuntu
       HostName %h.local
       User lab
       IdentityFile ~/.ssh/laboratorio_atalaya
       IdentitiesOnly yes
   ```

   Y comprueba: `ssh lab-debian hostname` y `ssh lab-ubuntu hostname`.

---

## 7. Copias de seguridad de las máquinas

UTM con QEMU no tiene instantáneas en la interfaz. Se usa **Clone**: una copia completa de la máquina apagada.

1. Apaga el servidor.
2. Botón derecho → **Clone** → llámalo `lab-debian-base` (y `lab-ubuntu-base`). No las enciendas nunca: son las
   plantillas.
3. Para volver al estado limpio después de una prueba que lo rompa todo: borra `lab-debian` y clona otra vez
   `lab-debian-base` con el nombre `lab-debian`.

Cada plantilla ocupa lo que haya usado del disco (unos 3-5 GB).

---

## 8. Prueba de humo desde la Kali

Sirve para comprobar que el laboratorio funciona de punta a punta. No es todavía la batería de ataques del hito H3,
que se automatizará. Antes de empezar: **desconecta la VPN de HTB** en la Kali (ver las reglas).

Desde la Kali, con las IPs de la red interna:

```bash
D=IP_DE_LAB_DEBIAN
U=IP_DE_LAB_UBUNTU

# 1. Qué se ve desde fuera: deben salir solo 22 y 80.
nmap -sV -p- --min-rate 1000 "$D"

# 2. La web: el señuelo se sirve (200) y lo que no existe da 404.
curl -s -o /dev/null -w '.env: %{http_code}\n' "http://$D/.env"
curl -s -o /dev/null -w 'wp-login: %{http_code}\n' "http://$D/wp-login.php"

# 3. Fuerza bruta contra el servidor endurecido: usuarios inventados, hasta que fail2ban corte.
for i in $(seq 1 6); do ssh -o BatchMode=yes -o ConnectTimeout=5 "prueba$i@$D" true; done
```

El 6.º intento ya no tiene que llegar (`Connection timed out`): fail2ban ha baneado a la Kali. En **lab-debian**:

```bash
sudo fail2ban-client status sshd                   # la IP de la Kali en «Banned IP list»
sudo journalctl -u ssh --since -10min --no-pager | grep -i invalid
sudo nft list table inet f2b-table                 # la regla de fail2ban en nftables
sudo fail2ban-client set sshd unbanip IP_DE_LA_KALI     # para seguir probando
```

**Contra el servidor descuidado**, una fuerza bruta de verdad con una lista pequeña:

```bash
printf '123456\npassword\nqwerty\nverano2026\n' > /tmp/claves.txt
hydra -l victima -P /tmp/claves.txt -t 4 "ssh://$U"
```

Hydra encuentra `verano2026` antes de llegar a 5 fallos, así que entra. Es justo el caso que Atalaya tiene que
contar: **una entrada con contraseña** («entrada por SSH sin clave»). En **lab-ubuntu**:

```bash
sudo grep -E 'Failed password|Accepted password' /var/log/auth.log | tail
```

Si todo esto sale como se describe, el laboratorio está listo.

### Lista de comprobación

| Comprobación | lab-debian | lab-ubuntu |
| --- | --- | --- |
| Entro desde el Mac con `ssh lab-…` (clave) | ☐ | ☐ |
| `lab` no puede entrar con contraseña | ☐ | ☐ |
| nmap desde la Kali solo ve 22 y 80 | ☐ | ☐ |
| `/.env` da 200 (señuelo) | ☐ | — |
| La Kali acaba baneada por fail2ban | ☐ | ☐ |
| El Mac nunca queda baneado | ☐ | ☐ |
| Hydra entra como `victima` y queda en `auth.log` | — | ☐ |
| Los servidores no tienen internet (`curl -m 5 https://deb.debian.org` falla) | ☐ | ☐ |
| Existe la plantilla `-base` | ☐ | ☐ |

---

## 9. Uso diario

- **Encender solo lo que se usa.** Para probar Atalaya en Debian basta `lab-debian`; la Kali, solo para atacar.
- **Llevar el código a un servidor** (desde el Mac, en la carpeta del repositorio):

  ```bash
  rsync -a --delete --exclude .git ./ lab-debian:atalaya/
  ```

- **Actualizar un servidor:** apagarlo, pasarlo a *Shared Network*, encender, `sudo apt update && sudo apt
  full-upgrade -y`, apagar y volver a *Host Only*. Después, rehacer su plantilla.
- **Cuando la Kali vuelve a HTB:** el adaptador interno puede quedarse, pero la VPN de HTB solo con el laboratorio
  parado.

---

## 10. Errores frecuentes

| Síntoma | Causa | Solución |
| --- | --- | --- |
| Pantalla negra al arrancar el instalador | La tarjeta gráfica emulada | Settings → Display → **virtio-ramfb**. Si sigue negra, añade un dispositivo **Serial** e instala por la consola serie (como la Kali); después quítalo y vuelve a `virtio-gpu-pci` |
| Al reiniciar vuelve a salir el instalador | La ISO sigue puesta | CD/DVD → **Clear** y reiniciar |
| `gpg: BAD signature` o `shasum: FAILED` | Descarga corrupta o manipulada | No instalar. Borrar la carpeta y descargar de nuevo |
| `gpg: keyserver receive failed` | El servidor de claves no responde | Repetir, o probar `hkps://keys.openpgp.org`. La huella tiene que ser la de esta guía |
| `ssh: Connection refused` | sshd no instalado o parado | `sudo apt install openssh-server`; `systemctl status ssh` |
| `Permission denied (publickey)` desde el Mac | Se cerraron las contraseñas antes de copiar la clave | Consola de UTM → `sudo rm /etc/ssh/sshd_config.d/10-laboratorio.conf && sudo systemctl restart ssh`, copiar la clave y volver a crearlo |
| El Mac se queda sin poder entrar tras unas pruebas | fail2ban ha baneado al Mac | Consola de UTM → `sudo fail2ban-client unban --all`, y revisar `ignoreip` (paso 6) |
| `sudo fail2ban-client status sshd` falla en Debian | Falta `python3-systemd` o el `backend` | `sudo apt install python3-systemd` y comprobar `backend = systemd`; `journalctl -u fail2ban` dice el error |
| El servidor no tiene IP tras pasar a Host Only | El adaptador cambió de nombre | `ip -br a`. Debian: corregir el nombre en `/etc/network/interfaces`. Ubuntu: en `/etc/netplan/*.yaml` y `sudo netplan apply` |
| `lab-debian.local` no resuelve | avahi parado o bloqueado | `systemctl status avahi-daemon`; el cortafuegos tiene que dejar `udp 5353` |
| `apt` no funciona | En *Host Only* no hay internet (es lo esperado) | Pasar a *Shared Network* para actualizar (paso 9) |
| La Kali pierde internet tras añadir el adaptador | La red interna se quedó la ruta por defecto | `ipv4.never-default yes` en esa conexión (paso 6) |
| `crear.sh`: la máquina arranca sin pantalla, se llama `localhost` y no coge IP | El disco de cloud-init iba como USB y el núcleo `genericcloud` de Debian no trae USB | El script ya lo pone como disco VirtIO; si lo cambias, no uses USB |
| `crear.sh` se queda parado al preparar el disco | Docker no puede leer Descargas (protección de macOS) | El script ya trabaja en `~/.local/share/laboratorio-atalaya` |
| `utmctl start --hide` da `OSStatus -10004` | UTM 5 no lo admite así | Arrancar sin `--hide` (el script ya lo hace) |
| `cc_locale failed` en el registro de cloud-init | La imagen cloud no trae el idioma pedido | No se pide idioma en `comun.yaml`; solo la zona horaria |
| `nmap` ve más puertos de la cuenta | Algún servicio extra escuchando | En el servidor, `sudo ss -tulpn` para ver cuál es |

---

## 11. Reglas del laboratorio

1. **Solo se ataca a las máquinas del laboratorio**, por las IPs de la red interna. Nunca una IP de internet, ni
   siquiera «para probar»: atacar un sistema ajeno sin permiso es delito (artículo 197 bis del Código Penal).
2. **La VPN de HTB, desconectada** mientras se usa el laboratorio, para no mezclar redes ni lanzar algo hacia HTB
   por error.
3. **Nada real dentro:** ni claves del VPS ni de GitHub, ni contraseñas que uses en otro sitio. Las contraseñas de
   esta guía (`verano2026`) son débiles a propósito y solo existen aquí.
4. **Sin carpetas compartidas** con el Mac en ninguna de las tres máquinas: el código entra por `rsync` y sale igual.
5. Si una prueba deja una máquina en un estado raro, **no se arregla: se vuelve a clonar** de su plantilla.
