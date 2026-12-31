# Enterarte de que Atalaya se ha parado

Si Atalaya se rompe o el servidor se cae, no llega ningún aviso, y **no recibir nada parece que todo va bien**. Hay dos
piezas para evitarlo. Las razones de cada decisión están en el [ADR 0022](adr/0022-latido.md).

- **El correo de parada** ya funciona si has [puesto el correo](correo.md). No hay que hacer nada más.
- **El latido** hay que ponerlo: cada minuto, Atalaya visita la dirección de un servicio externo. Si las visitas dejan
  de llegar, te avisa ese servicio.

## 1. Crea el latido en un servicio externo

Vale cualquiera que avise cuando deja de recibir visitas. Este ejemplo es con
[Healthchecks.io](https://healthchecks.io), que tiene plan gratuito y es de código abierto: también puedes instalarlo
en otro servidor tuyo.

1. Crea una cuenta y un *check* para este servidor. Uno por servidor.
2. Pon el periodo (*Period*) en **1 minuto** y el margen (*Grace Time*) en **5 minutos**. Si el servidor tarda mucho
   en arrancar, más margen: si no, cada reinicio dará una falsa alarma.
3. Elige por dónde te avisa. **Que no dependa de este servidor**, y mejor que sea otro canal distinto del de los
   correos de Atalaya: si falla el correo, por el correo no te vas a enterar.
4. Copia la dirección del *check*. Empieza por `https://`.

**La dirección es un secreto.** Quien la tenga puede hacer las visitas en lugar del servidor, y nadie se enteraría de
que está parado. No la mandes por correo ni la pongas en un repositorio.

## 2. Guárdala en el servidor

En un fichero que solo lee root, **en una línea**. Créalo primero vacío y con sus permisos, y escríbela después:

```bash
sudo install -m 0400 /dev/null /etc/atalaya/credenciales/latido
sudoedit /etc/atalaya/credenciales/latido
```

## 3. Pruébalo

```bash
sudo atalaya probar-latido
```

Hace una visita y enseña lo que contesta el servicio. Si va bien, deja el latido en marcha, una vez por minuto.

**Lee la respuesta y mira en la página del servicio que ha llegado.** Healthchecks.io contesta `OK` si todo está bien,
y `OK (not found)` si esa dirección no existe: ahí la has copiado mal.

## Qué sale del servidor

Solo la visita, sin nombre, avisos ni versión. El servicio ve la IP del servidor y a qué hora llega cada visita, como
cualquier página.

## Qué hacer cuando avisa

| Qué te llega | Qué puede ser | Qué hacer |
| --- | --- | --- |
| Correo «Están parando Atalaya» | Alguien con permisos de root la ha parado o desinstalado | Si no has sido tú ni nadie de tu equipo, trátalo como un ataque: entra desde un equipo de confianza y mira quién está dentro con `who` y `last` |
| Correo «se está reiniciando» o «se está apagando» | Mantenimiento, o alguien que no debería | Si no lo esperabas, pregunta a quien administre el servidor |
| Aviso del servicio externo, sin correo | El servidor se ha caído, no tiene red o Atalaya falla | Si puedes entrar, `sudo atalaya comprobar`. Si no, el panel de tu proveedor |
| Los dos, el correo y el aviso externo | Se paró y no ha vuelto | Lo mismo |

`comprobar` dice cuándo fue el último latido y por qué se ha callado. Se calla, a propósito, si:

- alguno de los temporizadores está parado;
- la última pasada de alguna parte falló o es demasiado vieja;
- hay avisos que llevan más de una hora sin salir por correo, o no se puede mirar si los hay;
- la configuración tiene errores. En ese caso **tampoco sale el correo de parada**: tras cambiarla, lanza siempre
  `sudo atalaya comprobar`.

Vuelve a latir solo en cuanto se arregla. La parte `procesos` pasa una vez por hora: si falla, para no esperar a la
siguiente, `sudo systemctl start atalaya-procesos`.

## Cambios

- **No quiero un correo en cada reinicio.** En un fichero de `/etc/atalaya/conf.d/`:

  ```ini
  [atalaya]
  avisar_reinicio = no
  ```

  El de «Están parando Atalaya» sale siempre.
- **He cambiado la clave del correo.** Lanza `sudo atalaya probar-correo`: además de probarla, hace que el correo de
  parada use la nueva.
- **He cambiado la dirección del latido.** Lanza `sudo atalaya probar-latido`.
- **Ya no quiero latido.** Borra primero el *check* en el servicio, para que no avise, y después
  `sudo systemctl stop atalaya-latido.timer` y `sudo rm /etc/atalaya/credenciales/latido`.

## Lo que no puede evitar

Quien ya es root, sabe que esto existe y va con cuidado puede leer la dirección y latir él, o matar los procesos sin
pararlos bien. Estas dos piezas se lo ponen más difícil; no lo impiden.
