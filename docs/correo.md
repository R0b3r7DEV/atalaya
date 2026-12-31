# Recibir los avisos por correo

Sin esto, los avisos se quedan dentro del servidor, donde un atacante con root puede borrarlos. Con esto, salen a los
dos o tres minutos de lo que ha pasado. Las razones de cada decisión están en el [ADR 0021](adr/0021-correo.md).

## 1. Prepara la cuenta que manda

Atalaya entra en un servidor de correo con usuario y clave, como un programa de correo. Vale casi cualquier proveedor.
**No uses la contraseña de tu correo personal.** Por orden de preferencia:

1. Una cuenta solo para esto, como `avisos@tudominio.es`.
2. Una **contraseña de aplicación** de una cuenta que ya tengas: una clave aparte, que se puede anular sin cambiar la
   de siempre. Suele pedir que la cuenta tenga activada la verificación en dos pasos.

Busca en la ayuda de tu proveedor dos datos: el **servidor SMTP** y el **puerto**. Atalaya admite el 465 (TLS desde el
principio) y el 587 (STARTTLS). El 25 no, porque puede ir sin cifrar. Los proveedores que solo dejan entrar con OAuth
no valen.

## 2. Di a quién mandarlos

```bash
sudoedit /etc/atalaya/conf.d/correo.conf
```

```ini
[salida.correo]
servidor = smtp.ejemplo.org:465
usuario = avisos@ejemplo.org
de = avisos@ejemplo.org
para = tu@ejemplo.org
```

`para` admite hasta 5 direcciones separadas por comas. Mejor que alguna no dependa del servidor que se vigila: si el
correo de la empresa está en él y se cae, el aviso se cae con él.

## 3. Pon la clave

Va en un fichero aparte que solo lee root, **en una línea y sin comillas**. Créalo primero vacío y con sus permisos, y
escríbela después. Así no pasa ni un momento a la vista de otros ni se queda en el historial de la terminal:

```bash
sudo install -m 0400 /dev/null /etc/atalaya/credenciales/correo
sudoedit /etc/atalaya/credenciales/correo
```

systemd se la da solo a la unidad que manda el correo. El resto de Atalaya no puede leerla.

## 4. Pruébalo

```bash
sudo atalaya probar-correo
```

Manda un correo por el mismo camino que los avisos de verdad y dice si ha salido. **Si no lo ves en la bandeja de
entrada, busca en el correo no deseado** y márcalo como bueno. Mejor descubrirlo hoy que el día del ataque.

Desde ese momento sale también un correo si alguien para Atalaya o se apaga el servidor. Para enterarte además de que se
ha caído, pon [el latido](latido.md).

No hay que reiniciar nada. El primer correo de verdad puede traer un resumen de lo que llevaba más de un día esperando.

## Qué llega

- **Al momento**, lo grave. Si hay varios avisos a la vez, van juntos en un correo, primero los más graves.
- **Una vez al día**, el parte. **Una vez a la semana**, el informe.

Nunca llevan una IP, ni enlaces para pinchar: los dominios salen como `ejemplo[.]com` (si copias una orden, quita los corchetes). Si un correo «de Atalaya» te pide entrar en una página, no es de Atalaya.

Tu proveedor de correo sí ve el contenido: qué ha pasado, a qué hora, desde qué país y con qué cuenta.

## Si algo falla

`sudo atalaya comprobar` dice cuándo salió el último correo y cuál fue el último problema. Los detalles, en
`sudo journalctl -u atalaya-envio.service`.

| Qué pasa | Qué mirar |
| --- | --- |
| No acepta el usuario o la clave | Si hace falta una contraseña de aplicación, y que la clave esté en una sola línea |
| No contesta, o no se puede conectar | El nombre y el puerto. Algunos proveedores de VPS cierran la salida al 465 y al 587 hasta que se pide abrirlos |
| El certificado no vale | Que el nombre sea el que da el proveedor, y que la hora del servidor esté bien |
| Dice que ha salido sin el texto | El proveedor lo ha tomado por correo basura. El texto está en el servidor: `sudo ls /var/lib/atalaya/envio/rechazados` |
| Ha salido, pero no llega | El correo no deseado. Si el dominio de `de` es tuyo, sus registros SPF y DKIM |

Mientras el correo falla no se pierde nada: los avisos esperan y se reintenta a los 2, 4, 8… minutos, como mucho cada
hora. Solo caben 200: a partir de ahí, los nuevos no se guardan, y se dice cuántos han sido.

Tras 10 correos en una hora, los avisos se juntan y sale uno cada 15 minutos.
