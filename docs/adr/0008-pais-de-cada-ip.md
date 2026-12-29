# 0008. El país de cada IP

Fecha: 2026-12-29 · Estado: propuesta

Los avisos dicen desde qué país llega un ataque, nunca la IP (R16). Para saberlo hace falta una base de rangos de
direcciones, y el analizador, que es quien la necesita, no tiene red (R13). Este ADR fija de dónde sale la base, cómo
llega al servidor y cómo la usa el analizador. Los requisitos R1 a R23 son los del
[modelo de amenazas](0003-modelo-de-amenazas.md).

## Decisión

### La base: DB-IP Lite

La base gratuita de países de [DB-IP](https://db-ip.com) (*IP to Country Lite*), con licencia CC BY 4.0. Sale cada
mes, es un CSV comprimido («inicio,fin,país», unos 711 000 rangos de IPv4 e IPv6) y se descarga sin cuenta ni clave.
Es la misma que usa el vigilante de fireteanu.dev. La licencia pide citar la fuente: el parte la lleva al final y
cada mensaje para el envío lleva un campo `atribucion`, que el envío pondrá al pie de cada correo (H4).

### La descarga: `atalaya paises`, aparte del analizador

- Una orden propia, `atalaya paises`, que correrá una vez al mes en su propia unidad de systemd (H2), como el usuario
  `atalaya`, con red, y que solo puede escribir en `/var/lib/atalaya/paises`. El analizador no la importa: una prueba
  de contrato comprueba que `atalaya analizar` no carga ni `urllib`, ni `ssl`, ni `http.client` (R13).
- La dirección es fija, del código: `https://download.db-ip.com/free/dbip-country-lite-AAAA-MM.csv.gz`, la del mes o,
  si todavía no ha salido, la del anterior. La configuración no la puede cambiar.
- Solo HTTPS, con el certificado comprobado contra los del sistema (`ssl.create_default_context`), y ninguna
  redirección que no sea HTTPS.
- **Límites (R6):** 100 MB descargados, 1 GB descomprimidos (una bomba de gzip no llena la memoria) y 5 minutos.
- **Se valida entera antes de usarla:** cada línea con su formato, direcciones válidas, rangos ordenados y sin
  solaparse, códigos de país conocidos (los demás pasan a ZZ) y más de 100 000 rangos. Solo entonces sustituye a la
  anterior, con `os.replace`. Si algo falla, se sigue con la que había.

### El índice: rápido de leer y sin red

`atalaya paises` convierte la base en un índice binario (`paises.idx`, unos 15 MB): una cabecera con versión, los
códigos y los rangos en columnas de enteros, ordenados. El analizador lo lee en cada pasada (unos 6 ms) sin
seguir enlaces, comprueba que el tamaño cuadra con la cabecera y busca cada IP con una búsqueda binaria. La IP no sale
del proceso: la fuente pide `contexto.pais(ip)` y solo recibe el código.

- Sin índice (todavía no se ha descargado, o está roto), los países salen como «un país desconocido» y el parte
  cuenta cuántas revisiones fueron así.
- Los nombres de los países, en español, salen de una tabla generada con los datos CLDR de Unicode.

### Probado de verdad (2026-12-29, en un contenedor de Debian 13)

Con la base real de diciembre: 711 243 rangos, 3,7 s y 73 MB de memoria para construir el índice; 6 ms para leerlo.
8.8.8.8 sale de Estados Unidos, una IP de Telefónica de España, una de Google en IPv6 de España y una IPv4 mapeada
en IPv6 como la IPv4; una IP de documentación (203.0.113.7) como desconocida.

## Por qué

- **DB-IP Lite y no MaxMind GeoLite2:** GeoLite2 pide una cuenta y una clave de licencia, que habría que guardar en
  cada servidor; DB-IP Lite no pide nada. Y su formato es un CSV que se lee con la biblioteca estándar, sin el lector
  de `.mmdb` (una dependencia, ADR 0001).
- **Una orden aparte:** el analizador lee texto del atacante y no debe tener red (R13). Si la descarga estuviera
  dentro, un fallo al interpretar una línea tendría a mano el código para salir a internet.
- **Un índice y no el CSV:** leer y validar el CSV cuesta unos segundos; el analizador corre cada 2 minutos. El
  índice se lee en milisegundos y la validación cara se hace una vez al mes.
- **Columnas de enteros y no tuplas:** con 711 000 rangos, las tuplas de Python pasarían de 100 MB.

## Alternativas descartadas

- **Preguntar el país a un servicio web:** la IP saldría del servidor (R16).
- **Incluir la base en el paquete:** se quedaría vieja entre versiones, y el `.deb` pesaría 10 MB más.
- **Descargarla como root, en el recolector:** el recolector no tiene que tener red ni hacer nada más que copiar
  (R1, R19).

## Compromiso

- **Una base gratuita se equivoca a veces:** el país es una pista, no una prueba. Los avisos lo dicen como «desde».
- **Mientras no haya unidades de systemd (H2), `atalaya paises` se lanza a mano.**
- **La descarga necesita salida a `download.db-ip.com` por HTTPS.** Si el servidor no la tiene, los países salen
  como desconocidos y el parte lo dice.
