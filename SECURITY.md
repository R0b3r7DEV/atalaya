# Seguridad

Atalaya corre en servidores, una parte como root. Un fallo de seguridad en él es grave, así que se agradece mucho
que se avise **en privado** antes de publicarlo.

## Qué cuenta como vulnerabilidad

Todo lo que rompa uno de los requisitos del [modelo de amenazas](docs/adr/0003-modelo-de-amenazas.md) (R1 a R23):
por ejemplo, que el texto de un registro haga ejecutar algo, que un usuario local consiga que Atalaya escriba o lea
donde no debe, que una IP salga del servidor o que se pueda callar un aviso crítico.

## Cómo avisar

Usa el aviso privado de vulnerabilidades de GitHub: pestaña **Security** → **Report a vulnerability**. No abras una
issue pública.

Cuenta qué versión, qué sistema y los pasos para reproducirlo. La respuesta llega en unos días; el arreglo, según la
gravedad. Se reconoce a quien avisa en las notas de la versión, si lo desea.

## Versiones con soporte

Todavía no hay ninguna versión publicada.
