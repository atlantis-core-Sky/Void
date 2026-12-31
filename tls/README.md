# void v199 — reproducibilidad limpia, fuzz adversarial, endurecimiento flake ECDSA 2002, endurecimiento cripto tiempo constante, endurecimiento anti-replay persistente, handshake general + cadena/vigencia/CRL/OCSP combinados en signos, 0-RTT TLS en signos con anti-replay fail-closed, reanudacion/NST propio TLS en signos, PSK externo + KeyUpdate TLS en signos, firma OCSP dentro del proceso signos, HelloRetryRequest TLS en signos, Ed25519 TLS en signos, secp384r1 TLS en signos, AES-256-GCM/SHA-384 TLS en signos, AES-GCM TLS en signos, handshake TLS general en signos, OCSP por red en signos, matriz de bloqueos actualizada, negociacion TLS general, descarga CRL en signos, status_request_v2, revocacion en el ciclo del handshake, CRL/OCSP por red, stapling y signos

Contra el sub-bloqueo stapling/delegado
de C13 sin fingir TLS de produccion:
`tls/stapling.py` construye y valida, solo
con la biblioteca estandar, la extension
cliente `status_request` (tipo 5, RFC 6066
y RFC 8446 4.2.2) en un ClientHello
TLS 1.3 y el mensaje Certificate del
servidor (RFC 8446 4.4.2) cuya hoja trae
la respuesta OCSP grapada en su
CertificateEntry, reusando el validador
DER de `tls/ocsp.py` (v151, ahora con
responder delegado). Desde v153 el
stapling tambien vive en el handshake
real en signos (pareja
`eco/tls-cliente-ocsp` y
`eco/tls-servidor-ocsp`, ver abajo).
Desde v154 `tls/ocsp_red.py` hace OCSP
por red de verdad, desde v155
`tls/crl_red.py` descarga y valida la
CRL por red, desde v156
`tls/revocacion.py` amarra ambas al
ciclo del handshake con politica
fail-closed, desde v157
`tls/status_v2.py` suma
status_request_v2 y desde v158
`eco/descarga-revocacion` descarga la
CRL dentro del proceso signos (ver
abajo) y desde v161
`eco/ocsp-red-signos` hace OCSP por
red dentro del proceso signos (ver
abajo) y aun asi no cierra C13.

```bash
python3 tls/stapling.py client-hello \
  --salida ch.bin --sni localhost
python3 tls/stapling.py valida-solicitud \
  --client-hello ch.bin
python3 tls/stapling.py construye \
  --hoja hoja.pem --respuesta resp.der \
  --salida certificado.bin
python3 tls/stapling.py valida \
  --certificado certificado.bin \
  --hoja hoja.pem --emisora ca.pem \
  --exige-good --exige-must-staple
python3 tls/ocsp.py verifica \
  --respuesta resp.der --hoja hoja.pem \
  --emisora ca.pem --exige-good
python3 tls/ocsp_red.py consulta \
  --hoja hoja.pem --emisora ca.pem \
  --desde-aia --exige-good
python3 tls/ocsp_red.py consulta \
  --hoja hoja.pem --emisora ca.pem \
  --url http://127.0.0.1:8080/ocsp \
  --exige-good
python3 tls/crl_red.py consulta \
  --hoja hoja.pem --emisora ca.pem \
  --desde-cdp --exige-good
python3 tls/crl_red.py consulta \
  --hoja hoja.pem --emisora ca.pem \
  --url http://127.0.0.1:8080/crl.der \
  --exige-good
python3 tls/revocacion.py compuerta \
  --politica ambas \
  --hoja hoja.pem --emisora inter.pem \
  --cert-intermedia inter.pem \
  --emisora-intermedia raiz.pem \
  --cwd-cliente dir-cli \
  --cwd-servidor dir-srv \
  --ocsp-url http://127.0.0.1:8080/ocsp \
  --crl-url http://127.0.0.1:8080/crl.der \
  --crl-intermedia-url \
    http://127.0.0.1:8080/crl-inter.der \
  --max-edad-ocsp-seg 3600 \
  --max-edad-crl-seg 86400 \
  --si-red-falla veto
python3 tls/status_v2.py client-hello \
  --salida ch.bin --sni localhost \
  --tipo ocsp-multi
python3 tls/status_v2.py valida-solicitud \
  --client-hello ch.bin
python3 tls/status_v2.py construye \
  --hoja hoja.pem --intermedia inter.pem \
  --respuesta-hoja resp-hoja.der \
  --respuesta-intermedia resp-inter.der \
  --raiz raiz.pem --salida certificado.bin
python3 tls/status_v2.py valida \
  --certificado certificado.bin \
  --hoja hoja.pem --intermedia inter.pem \
  --raiz raiz.pem --client-hello ch.bin \
  --exige-good --exige-must-staple
python3 eco/verifica_v180.py
python3 eco/verifica_v180.py --publico
```

Que verifica stapling, fail-closed
(exit 9 si algo no calza, JSON siempre):

- ClientHello TLS 1.3 (registro handshake
  unico o handshake crudo): largos exactos
  sin basura, extensiones sin duplicar,
  `supported_versions` con 0304 y
  `status_request(5)` con status_type
  ocsp(1), responder_id_list y
  request_extensions parseados estrictos.
  `status_request_v2(17)` se reporta y no
  cuenta como solicitud v1: sin la 5 sale
  9 aqui; la v2 se valida en
  `tls/status_v2.py` (abajo).
- Certificate de servidor: contexto vacio,
  lista de entradas con largos exactos, la
  hoja byte a byte la hoja dada y con
  exactamente una extension
  `status_request(5)` cuyo dato es el
  OCSPResponse DER en opaque
  <1..2^24-1>. Grapada en una intermedia,
  duplicada, truncada o con basura: 9.
- La respuesta grapada pasa el validador
  OCSP completo contra hoja+emisora (ver
  abajo), con `--exige-good`,
  `--nonce-hex`, `--ahora` y
  `--exige-must-staple` (la hoja trae TLS
  Feature `status_request(5)`, RFC 7633;
  sin el y exigido, 9).

Que verifica OCSP (`tls/ocsp.py`, v151 +
delegado v152):

- DER estricto: largos minimales, sin
  indefinido, INTEGER/OID/BIT STRING
  canonicos, SET ordenado, sin basura al
  final. `OCSPResponse` successful con
  `id-pkix-ocsp-basic`; otro estado o
  tipo sale 9.
- Firma del `BasicOCSPResponse` por la
  emisora o por un responder delegado
  unico: certificado en `certs` emitido y
  firmado por la emisora, vigente, con
  EKU `id-kp-OCSPSigning`, keyUsage con
  digitalSignature si viene y
  basicConstraints no CA (RFC 6960
  4.2.2.2). Sin EKU, de otra CA, vencido
  o cadena de mas de un certificado: 9.
  OCSP NoCheck se reporta, no se exige
  (SHOULD en el RFC). Parejas fijas:
  RSA-2048/SHA-256 PKCS#1 v1.5 o ECDSA
  P-256/SHA-256 consistente con la clave
  firmante; otro algoritmo sale 9.
- La emisora es CA y firmo la hoja; ambas
  vigentes. `responderID` byName o byKey
  exacto contra el firmante (emisora o
  delegado). CertID exacto contra
  hoja+emisora, certStatus
  good/revoked/unknown con `--exige-good`
  vetando revoked y unknown,
  thisUpdate/nextUpdate/producedAt contra
  reloj de pared, extensiones criticas
  desconocidas rechazadas, nonce exacta
  si se exige, una sola SingleResponse.

Medido contra OpenSSL real, no solo
estructura propia: la insignia
`tls_stapling` de `confianza/valida.py`
en ambas corridas genera CA, hoja
must-staple y delegado con claves frescas
en un temporal (nunca en el arbol ni en
el manifiesto), captura el ClientHello
de `openssl s_client -status -tls1_3` y
lo valida aqui, y corre handshake real
`openssl s_server -status_file` +
`s_client -status` TLS 1.3 con el mismo
DER grapado de emisora y de delegado
(successful, good, Verification OK).
C21 cumple solo medido ahi; sin OpenSSL
en la maquina la insignia no puede
medirse.

Limites honestos:

- En TLS 1.3 el Certificate viaja cifrado:
  este validador Python no descifra el
  cable; quien valida la grapada en el
  cable es el cliente de signos v153,
  que descifra el vuelo y valida antes
  de CertificateVerify/aplicacion.
- En stapling v1, una sola respuesta
  grapada y solo en la hoja, contexto de
  Certificate de cliente no soportado;
  status_request_v2 va en
  `tls/status_v2.py` (abajo).
  Sigue dentro de C13 junto con CRL por
  red, suites/grupos/firmas generales,
  HRR/PSK/KeyUpdate, cadena de largo
  variable, rotacion en produccion y
  ECDSA en tiempo constante. Verificar
  ECDSA en Python no es tiempo constante.

## Handshake de signos v153

Pareja `eco/tls-cliente-ocsp` y
`eco/tls-servidor-ocsp` (127.0.0.1:18465,
id llave 153): cadena RSA
hoja+intermedia+raiz con SNI/ALPN,
vigencia y CRL DER propias
(`tls-crl-ocsp-*.der` en el cwd del
cliente), hoja must-staple. El cliente
manda `status_request(5)`; el servidor
lee `tls-ocsp.der` del cwd antes de
escuchar (ausente sale 2020 sin abrir
puerto) y grapa solo si lo piden. El
cliente valida en signos successful,
BasicOCSPResponse, CertID SHA-1/SHA-256,
good, tiempos contra pared y firma RSA
de emisora o delegado unico
id-kp-OCSPSigning, responderID byName o
byKey. Todo descalce sale 2020 sin
aplicacion. Interop OpenSSL en ambas
direcciones e insignia
`tls_ocsp_signos` en valida; C22 cumple
solo medido, C13 sigue no_cumple sin
nonce pedido en el handshake (la red
se mide en v154 y status_request_v2
en v157).

Recibo en `RECIBO.md` v153, verificacion
en `eco/verifica_v153.py`.

## OCSP por red v154

`tls/ocsp_red.py` (solo stdlib) construye
el `OCSPRequest` DER aqui: un solo
`Request` con CertID SHA-256 por defecto
o SHA-1 (`--hash sha1`) contra
hoja+emisora y nonce de 16 B de azar en
`requestExtensions` (extnValue envuelve
el DER OCTET STRING, RFC 6960 4.4.1;
`--nonce-hex` la fija, `--sin-nonce` la
omite y entonces una nonce en la
respuesta sale 9). Lo manda por HTTP/1.1
POST `application/ocsp-request` al
destino clavado: `--url` explicita o la
unica URI OCSP del AIA de la hoja con
`--desde-aia` (cero o dos URIs sale 9).
Solo http (OCSP viaja en claro por
diseno y la firma manda; https sale 9,
no se finge), sin userinfo ni fragmento,
sin redirecciones ni reintento, status
200 exacto, `Content-Type:
application/ocsp-response` exacto,
cuerpo por Content-Length o chunked
estricto con tope
(`--max-respuesta-bytes`, 262144 por
defecto), sin basura tras el cuerpo y
plazo total duro (`--timeout-seg`).
La respuesta pasa el validador completo
de `tls/ocsp.py` contra hoja+emisora
(emisora o delegado unico
id-kp-OCSPSigning, good/revoked/unknown
con `--exige-good` vetando los dos
ultimos, vigencia contra pared) y
ademas se exige la nonce exacta pedida
y el mismo hash de CertID pedido.
`--guarda-peticion` escribe los bytes
propios antes de mandar;
`--guarda-respuesta` solo escribe una
respuesta autentica. Exit 0 autentica y
vigente, 9 si algo no calza, 2 de uso,
JSON siempre con el bloque `red`
(url, ip, http_estado, bytes, nonce).

Medido contra OpenSSL real, no solo
estructura propia: la insignia
`tls_ocsp_red` de `confianza/valida.py`
en ambas corridas genera CA, hoja con
AIA y delegado con claves frescas en un
temporal y corre el responder real de
OpenSSL (`openssl ocsp -port`) en puerto
efimero; el cliente conecta a 127.0.0.1
y eso se exige en la salida (la CLI de
OpenSSL no clava loopback al escuchar,
limite declarado). Good por AIA con
nonce, SHA-1, sin nonce, revoked de
delegado, unknown, chunked estricto y
vetos exit 9 (delegado sin EKU, vencida
contra reloj inyectado, https, userinfo,
redireccion, Content-Type ajeno, basura
tras el cuerpo, firma alterada servida
por HTTP, nonce ajena). C23 cumple solo
medido ahi; sin OpenSSL en la maquina la
insignia no puede medirse.

Limites honestos de la red: responder
medido en loopback, no un responder
publico de produccion; sin
CRL por red medida aparte,
sin proxy/cache/descubrimiento, una sola
hoja por peticion y parejas de firma
fijas RSA-2048/SHA-256 o ECDSA
P-256/SHA-256 del validador. Sigue
dentro de C13 junto con suites/grupos/
firmas generales, HRR/PSK/KeyUpdate,
cadena de largo variable, rotacion en
produccion y ECDSA en tiempo constante.

Recibo en `RECIBO.md` v154, verificacion
en `eco/verifica_v154.py`.

## CRL por red v155

`tls/crl_red.py` descarga la CRL DER por
HTTP/1.1 GET `application/pkix-crl` del
destino clavado por URL explicita o por
la unica URI del CRL Distribution Points
de la hoja (`--desde-cdp`), solo http,
sin userinfo/fragmento/redirecciones,
status y Content-Type exactos, cuerpo
por Content-Length o chunked estricto
con tope y plazo duro. Valida estricta:
CertificateList v2, emisor exacto,
thisUpdate/nextUpdate obligatorio contra
reloj (inyectable `--ahora`), firma
RSA-2048/SHA-256 o ECDSA P-256/SHA-256
de la emisora, extensiones criticas
desconocidas rechazadas, estado
good/revoked (`--exige-good` veta
revoked), exit 9 con JSON si algo no
calza; `--guarda-crl` solo escribe CRL
autentica. Medido en la insignia
`tls_crl_red` de valida en ambas
corridas contra `openssl ca
-gencrl/-revoke` en loopback, RSA y EC,
y en `eco/verifica_v155.py`. C24 cumple
solo medido; CRL en loopback, no
publica de produccion, sin
sin delta ni IDP particionado:
C13 sigue no_cumple.
Recibo en `RECIBO.md` v155,
verificacion en `eco/verifica_v155.py`.

## Revocacion en el ciclo del handshake v156

`tls/revocacion.py` es la compuerta
previa al handshake de la pareja signos
v153 con politica coherente fail-closed
y solo biblioteca estandar. La politica
se declara explicita y sin defaults que
degraden: `--politica ocsp|crl|ambas`
exige OCSP stapled good y/o CRL fresca,
`--max-edad-ocsp-seg` /
`--max-edad-crl-seg` fijan la ventana
maxima de frescura desde thisUpdate por
evidencia exigida, y `--si-red-falla
veto` es el unico comportamiento
aceptado si la red o la validacion
fallan (pedir degradar sale 9). Fuentes
clavadas por URL explicita o por la
unica URI del AIA/CDP de la hoja
(`--ocsp-desde-aia`, `--crl-desde-cdp`),
mas la CRL de la intermedia con
`--cert-intermedia`,
`--emisora-intermedia` y
`--crl-intermedia-url`. Refresca por
red reusando `tls/ocsp_red.py` (sin
nonce a proposito: la respuesta va
grapada y el cliente signos rechaza
nonce no pedida) y `tls/crl_red.py`,
valida todo good y dentro de la ventana
de politica antes de escribir nada
(evidencia vieja dentro de nextUpdate
pero fuera de ventana veta igual), y
solo entonces escribe atomico el
conjunto DER que consume el handshake
(`tls-ocsp.der` en el cwd del servidor,
`tls-crl-ocsp-hoja.der` y
`tls-crl-ocsp-intermedia.der` en el del
cliente; `--cwd` fija ambos) y permite
el handshake con exit 0 y
`permite_handshake` verdadero. Todo
fallo es veto exit 9 sin handshake, sin
conjunto parcial y con la evidencia
objetivo anterior borrada del cwd pa'
que ni cliente ni servidor sigan con la
copia vieja; nunca se degrada a cache.
Medido en la insignia `tls_revocacion`
de valida en ambas corridas con cadena
fresca propia: politica ambas por red
contra responder/CRL de OpenSSL en
loopback y handshake signos completo
tras la compuerta, mas vetos de
evidencia vieja fuera de ventana, red
caida con evidencia anterior, CRL
alterada tras OCSP good, CRL revoked y
politica incoherente. C25 cumple solo
medido; la descarga no vive dentro del
proceso signos, sin nonce pedido ni
responder publico
de produccion, y lo no exigido por la
politica queda a la validacion signos
de siempre, declarado: C13 sigue
no_cumple. Recibo en `RECIBO.md` v156,
verificacion en `eco/verifica_v156.py`.

## status_request_v2 v157

`tls/status_v2.py` (solo stdlib, RFC 6961
extension 17) construye y valida la
extension cliente en ClientHello TLS 1.3:
CertificateStatusRequestListV2 con un
solo item (perfil declarado) de
status_type ocsp(1) u ocsp_multi(2), cada
uno con responder_id_list y
request_extensions estrictos; lista
vacia, tipo desconocido, item duplicado,
ocsp+ocsp_multi a la vez y
status_request(5)+status_request_v2(17)
en el mismo ClientHello salen 9. Y
construye y valida el Certificate del
servidor segun lo pedido: ocsp exige la
hoja grapada con status_request(5) y
veta v2 en la intermedia; ocsp_multi
exige hoja con 5 e intermedia con
status_request_v2(17) (un item
ocsp_multi con un OCSPResponseList de
una respuesta, el de esa intermedia);
ninguno veta cualquier grapada. La raiz
en el mensaje no grapa. Cada respuesta
pasa el validador completo de
`tls/ocsp.py` contra su certificado y su
emisora (emisora o delegado unico
id-kp-OCSPSigning, good/revoked con
`--exige-good`, vigencia, must-staple
con `--exige-must-staple`: hoja TLS
Feature 5 e intermedia TLS Feature 17).
Vetos exit 9: no pedido pero grapado,
pedido y ausente, duplicado,
certificado equivocado o ajeno,
status_type desconocido,
lista vacia/malformada, truncado,
basura y revoked. Medido en la insignia
`tls_status_v2` de valida en ambas
corridas con cadena fresca
hoja+intermedia+raiz RSA y respuestas
DER reales de `openssl ocsp`; OpenSSL
s_client no soporta status_request_v2
de forma util, asi que el ClientHello y
el Certificate se construyen con el
propio modulo, declarado. C26 cumple
solo medido; sin descarga CRL/OCSP
dentro del proceso signos, suites
generales, HRR/PSK/KeyUpdate, cadena de
largo variable, rotacion en produccion,
ECDSA en tiempo constante ni responder
publico: C13 sigue no_cumple. Recibo en
`RECIBO.md` v157, verificacion en
`eco/verifica_v157.py`.

## Descarga CRL dentro del proceso signos v158

`eco/descarga-revocacion` (signos, sin op
nuevo) con llave EXTERNA destino clavado
127.0.0.1:18466 id 158 y llave
archivo.escribir hace HTTP/1.1 GET
/revocacion.crl y parsea en signos:
status 200 exacto, Content-Type
application/pkix-crl exacto,
Content-Length 1..65536, sin chunked,
redireccion, Content-Encoding ni
cabeceras duplicadas, total exacto con
EOF. Solo si todo calza escribe el DER
byte a byte en `tls-crl-descargada.der`
del cwd y sale [1, bytes] exit 0; al
arrancar trunca la evidencia vieja, asi
que todo descalce sale [0, 2021] exit 9
con el archivo en 0 B. Descargar no es
confiar: no valida firma, emisor ni
vigencia dentro de signos; eso lo hace
despues `tls/crl_red.py` valida_crl o el
handshake. HTTP sin TLS porque la firma
de la CRL es la confianza. Medido en la
insignia `tls_descarga_signos` de valida
en ambas corridas contra CRL real de
OpenSSL en loopback (good byte-identica
y validada despues, revocada descargada
pero rechazada al validar, vetos 404/
redireccion/content-type/truncado/
enorme/basura/chunked/puerto cerrado).
C27 cumple solo medido; destino loopback,
no repositorio publico, sin OCSP por red
en signos ni TLS general: C13 sigue
no_cumple. Recibo en `RECIBO.md` v158,
verificacion en `eco/verifica_v158.py`.

## Negociacion TLS 1.3 general v159

`tls/general.py` solo stdlib, fail-closed
exit 9 con JSON siempre: valida
ClientHello, ServerHello,
HelloRetryRequest y EncryptedExtensions
ya descifrado contra el perfil declarado
suites 1301/1302/1303, grupos x25519/
secp256r1/secp384r1 y firmas 0403/0804/
0807, con SNI/ALPN/PSK/GREASE y
consistencia cliente-servidor. Medido
en la insignia tls_general de valida en
ambas corridas: sinteticos 45/45 y
captura real OpenSSL por proxy loopback
con flujo HRR real. C28 cumple solo
medido; no descifra el cable ni es el
handshake general en signos, C13 sigue
no_cumple. Recibo en `RECIBO.md` v159,
verificacion en `eco/verifica_v159.py`.

## Matriz de bloqueos v160

v160 no suma TLS nuevo: actualiza la
matriz C08..C13 con la evidencia
acumulada v151..v159 de este README
y la verifica fail-closed en
`estable/matriz.py` (insignia
matriz_bloqueos de valida, C29 cumple
solo medido). C13 sigue no_cumple sin
handshake general en signos, OCSP por
red dentro del proceso signos ni
repositorio publico. Recibo en
`RECIBO.md` v160, verificacion en
`eco/verifica_v160.py`.

## OCSP por red en signos v161

v161 lleva el OCSP por red dentro del
proceso signos: `eco/ocsp-red-signos`
lee la peticion DER preparada en
tls-ocsp-peticion.der del cwd con
archivo.leer (1..65536 B, abre 0x30),
hace HTTP/1.1 POST /ocsp contra
127.0.0.1:18467 clavado en la llave
EXTERNA id 161 con Content-Type
application/ocsp-request y
Content-Length exacto, parsea en
signos (200 exacto en HTTP/1.0 o 1.1,
Content-Type
application/ocsp-response exacto,
Content-Length 1..65536, sin
chunked/redireccion/duplicadas, total
exacto con EOF) y escribe el DER en
tls-ocsp-descargada.der solo si todo
calza; evidencia vieja truncada al
arrancar y vetos [0, 2022] exit 9 con
el archivo en 0 B. Medido en la
insignia tls_ocsp_red_signos de valida
en ambas corridas contra el responder
real de OpenSSL en loopback: DER
byte-identico validado good despues
con tls/ocsp.py, revoked descargada
pero rechazada al validar y vetos.
C30 cumple solo medido; destino
loopback clavado, peticion preparada
fuera, sin validar firma dentro de
signos ni plazo de lectura, C13 sigue
no_cumple. Recibo en `RECIBO.md` v161,
verificacion en `eco/verifica_v161.py`.


## Handshake TLS general en signos v162

Pareja eco/tls-cliente-general y
eco/tls-servidor-general en
127.0.0.1:18468 (llave EXTERNA id 162
en el cliente): negocia grupos
x25519/secp256r1 con ambos key_share
ofrecidos y ECDH P-256 en signos
(punto del par validado en curva),
firmas rsa_pss_rsae_sha256 y
ecdsa_secp256r1_sha256 con cert unico
fijado por pin SPKI segun tipo y
claves del servidor solo en el cwd
(tls-general-rsa-clave.pem y
tls-general-ec-clave.pem, ajena 2011
antes de escuchar), suite unica
declarada TLS_CHACHA20_POLY1305_SHA256
(0x1303), SNI void.local y ALPN
void/1, preferencia declarada del
servidor secp256r1 y ECDSA, eco 4 B.
Vetos fail-closed: negociacion 2023
(grupo/firma/suite no ofrecidos,
duplicados, punto fuera de curva, HRR
recibido; el servidor nunca emite
HRR), SNI 2015, ALPN 2016, cert ajeno
2001, firma ajena/cruzada 2002.
Medido en la insignia
tls_general_signos de valida en ambas
corridas con certs frescos e interop
OpenSSL forzando grupo x firma en
ambas direcciones. Sin AES-GCM,
secp384r1, Ed25519, PSK/KeyUpdate ni
cadena/vigencia/CRL/OCSP en esta
pareja, sin tiempo constante; C31
cumple solo medido y C13 sigue
no_cumple.


## AES-GCM TLS en signos v163

Pareja eco/tls-cliente-aesgcm y
eco/tls-servidor-aesgcm en
127.0.0.1:18469 (llave EXTERNA id 163
en el cliente): negocia de verdad
entre TLS_AES_128_GCM_SHA256 (0x1301)
y TLS_CHACHA20_POLY1305_SHA256
(0x1303) con preferencia declarada
del servidor por AES-128-GCM, sobre
grupos x25519/secp256r1, firmas
rsa_pss_rsae_sha256 y
ecdsa_secp256r1_sha256, SNI
void.local y ALPN void/1 de v162.
AES-128 (S-box, expansion de llave y
rondas) y GHASH implementados en
signos, HKDF-SHA256 con llave de
registro 16 B en AES y 32 B en
ChaCha, record layer AEAD
despachando por suite elegida en
corrida, eco 4 B. Vetos fail-closed:
negociacion 2023 (suite no ofrecida
o duplicada, grupo/firma no
ofrecidos, HRR recibido; el servidor
nunca emite HRR), SNI 2015, ALPN
2016, cert ajeno 2001, tag GCM
alterado 2004. Medido en la insignia
tls_aesgcm_signos de valida en ambas
corridas con certs frescos e interop
OpenSSL forzando ambas suites en
ambas direcciones. Sin AES-256-GCM/
SHA384, secp384r1, Ed25519,
PSK/KeyUpdate ni cadena/vigencia/
CRL/OCSP en esta pareja, AES/GHASH
sin tiempo constante; C32 cumple
solo medido y C13 sigue no_cumple.

## AES-256-GCM/SHA-384 TLS en signos v164

Pareja eco/tls-cliente-aes256 y
eco/tls-servidor-aes256 en
127.0.0.1:18470 (llave EXTERNA id 164
en el cliente): negocia de verdad
entre TLS_AES_256_GCM_SHA384 (0x1302),
TLS_AES_128_GCM_SHA256 (0x1301) y
TLS_CHACHA20_POLY1305_SHA256 (0x1303)
con preferencia declarada del
servidor por AES-256-GCM, sobre
grupos x25519/secp256r1, firmas
rsa_pss_rsae_sha256 y
ecdsa_secp256r1_sha256, SNI
void.local y ALPN void/1 de v162.
AES-256 (llave 32 B, expansion Nk=8,
14 rondas) y GHASH implementados en
signos; con 1302, HKDF/HMAC/
transcript/Finished SHA-384 de 48 B
en signos, llave de registro 32 B e
iv 12 B; con 1301/1303, SHA-256 de
32 B como v163. Eco 4 B. Vetos
fail-closed: negociacion 2023 (suite
no ofrecida, duplicada o no
soportada, grupo/firma no ofrecidos,
HRR recibido; el servidor nunca emite
HRR), SNI 2015, ALPN 2016, cert ajeno
2001, tag GCM alterado 2004. Medido
en la insignia tls_aes256_signos de
valida en ambas corridas con certs
frescos e interop OpenSSL forzando
1302 en grupo x firma en ambas
direcciones y regresion 1301/1303.
Sin secp384r1, Ed25519, HRR emitido,
PSK, KeyUpdate ni 0-RTT, cert unico
sin cadena/vigencia/CRL/OCSP
combinados en esta pareja, loopback,
cripto sin tiempo constante; C33
cumple solo medido y C13 sigue
no_cumple.

## secp384r1 TLS en signos v165

Pareja eco/tls-cliente-secp384 y
eco/tls-servidor-secp384 en
127.0.0.1:18471 (llave EXTERNA id 165
en el cliente): handshake TLS 1.3 en
signos que negocia de verdad los
grupos x25519 (0x001d), secp256r1
(0x0017) y secp384r1 (0x0018) con los
tres key_share ofrecidos y
preferencia declarada del servidor
secp384r1 sobre secp256r1 sobre
x25519, sobre suites 1302/1301/1303
con preferencia AES-256, firmas
rsa_pss_rsae_sha256 y
ecdsa_secp256r1_sha256, SNI
void.local y ALPN void/1 de v164.
ECDH P-384 implementado en signos:
Montgomery de 12 miembros de 32
bits, Jacobiano a=-3, punto del par
validado en la curva y compartido X
de 48 B al HKDF de la suite. Eco 4 B.
Vetos fail-closed: negociacion 2023
(grupo no soportado o no ofrecido,
share duplicado, punto fuera de
curva, suite no ofrecida/duplicada/
no soportada, HRR recibido; el
servidor nunca emite HRR), SNI 2015,
ALPN 2016, cert ajeno 2001, tag GCM
alterado 2004. Medido en la insignia
tls_secp384_signos de valida en ambas
corridas con certs frescos e interop
OpenSSL forzando secp384r1 en suite x
firma en ambas direcciones y
regresion x25519/secp256r1. Sin
Ed25519, HRR emitido, PSK, KeyUpdate
ni 0-RTT, cert unico sin cadena/
vigencia/CRL/OCSP combinados en esta
pareja, loopback, cripto sin tiempo
constante; C34 cumple solo medido y
C13 sigue no_cumple.

## Ed25519 TLS en signos v166

Pareja eco/tls-cliente-ed25519 y
eco/tls-servidor-ed25519 en
127.0.0.1:18472 (llave EXTERNA id 166
en el cliente): handshake TLS 1.3 en
signos que negocia de verdad las
firmas rsa_pss_rsae_sha256 (0x0804),
ecdsa_secp256r1_sha256 (0x0403) y
ed25519 (0x0807) con preferencia
declarada del servidor Ed25519 sobre
ECDSA sobre RSA-PSS, sobre grupos
x25519/secp256r1/secp384r1, suites
1302/1301/1303 con preferencia
AES-256, SNI void.local y ALPN void/1
de v165. Ed25519 implementado en
signos en eco/hace_ed25519.py:
SHA-512 propio, campo mod 2^255-19,
punto Edwards extendido, firma RFC
8032 en el servidor desde la semilla
PKCS#8 del cwd derivando la publica
en signos y exigiendo calce con el
cert antes de escuchar o veto 2011,
y verificacion estricta en el cliente
[S]B = R + [H(R||A||M)]A con S < L,
codificaciones canonicas, punto en
la curva y veto de orden chico. Eco
4 B. Vetos fail-closed: negociacion
2023 (firma no soportada o no
ofrecida, grupo/suite heredados, HRR
recibido; el servidor nunca emite
HRR), SNI 2015, ALPN 2016, cert ajeno
2001, CV alterada 2002, clave Ed
ajena/malformada 2011, tag alterado
2004. Medido en la insignia
tls_ed25519_signos de valida en ambas
corridas con certs frescos
RSA/EC/Ed25519 e interop OpenSSL
forzando Ed25519 en suite x grupo en
ambas direcciones y regresion RSA/EC.
Sin HRR emitido, PSK, KeyUpdate ni
0-RTT, cert unico sin cadena/
vigencia/CRL/OCSP combinados en esta
pareja, loopback, cripto sin tiempo
constante; C35 cumple solo medido y
C13 sigue no_cumple.

## HelloRetryRequest TLS en signos v167

Pareja eco/tls-cliente-hrr y
eco/tls-servidor-hrr en
127.0.0.1:18473 (llave EXTERNA id 167
en el cliente): handshake TLS 1.3 en
signos sobre grupos/suites/firmas/
SNI/ALPN de v166 donde el cliente
ofrece x25519, secp256r1 y secp384r1
en supported_groups con un solo
key_share x25519. El servidor
prefiere secp384r1 sobre secp256r1
sobre x25519; si el preferido esta
ofrecido sin share emite
HelloRetryRequest real con random
magico, grupo pedido y cookie de
32 B de azar, salta el CCS del
cliente y exige CH2 con unico share
del grupo pedido, cookie exacta,
mismo random/SID y misma oferta,
suite y firma que CH1. El cliente
acepta HRR una sola vez, tambien sin
cookie como emite OpenSSL (CH2 va
sin cookie en ese caso), manda CCS
y CH2 con el share pedido y la
cookie exacta si vino. El transcript
de ambos pasa a message_hash de CH1,
HRR, CH2 y ServerHello segun
RFC 8446. Eco 4 B. Vetos
fail-closed 2023: segundo HRR,
grupo ya con share o no ofrecido,
suite no ofrecida, cookie duplicada
o mal formada, ServerHello con suite
o grupo distinto al HRR, cookie en
CH1, CH2 sin cookie o alterada,
share extra o de grupo distinto y
random/SID/oferta cambiados, mas
SNI 2015, ALPN 2016, cert ajeno 2001
y tag alterado 2004 heredados.
Medido en la insignia
tls_hrr_signos de valida en ambas
corridas con certs frescos
RSA/EC/Ed25519, proxy void-void que
captura HRR, cookie y CH2 e interop
OpenSSL s_client forzando HRR
secp384 con cookie y s_server
forzando HRR secp384/secp256 sin
cookie, mas directo x25519. Sin PSK,
KeyUpdate ni 0-RTT, cert unico sin
cadena/vigencia/CRL/OCSP combinados
en esta pareja, loopback, cripto sin
tiempo constante; C36 cumple solo
medido y C13 sigue no_cumple.

## Firma OCSP dentro del proceso signos v168

Programa eco/ocsp-valida-signos: lee
tls-ocsp-descargada.der del cwd (la
evidencia que descarga v161
eco/ocsp-red-signos) con llave
archivo.leer y valida en signos, sin
Python ni compuerta externa, la cadena
hoja+intermedia+raiz fijada en el grafo
(encadenado, ancla raiz
sujeto/modulo/pin SPKI, vigencia contra
pared con llave tiempo, extensiones con
must-staple en la hoja y firmas RSA) y
la respuesta OCSP entera reusando la
validacion v153: successful,
BasicOCSPResponse, CertID SHA-1 o
SHA-256 contra hoja+emisora, good,
thisUpdate/nextUpdate/producedAt contra
pared, firma RSA PKCS#1 SHA-256 de la
emisora o de un delegado unico
id-kp-OCSPSigning validado contra la
emisora, responderID byName o byKey y
nonce no pedido veta. Exito [1, bytes]
exit 0; todo descalce [0, 2024] exit 9
fail-closed. Sin red, sin azar y sin
EXTERNA: solo archivo.leer+tiempo, sin
alguna no compila x86 ni ARM. Medido en
la insignia tls_ocsp_valida_signos de
valida en ambas corridas con cadena
fresca: pipeline v161 descarga contra
responder -> v168 valida en signos de
la misma evidencia, emisora y delegado
good, y vetos firma/tbs alterados,
respuesta de otra cadena, truncada,
basura, vacia, ausente y enorme 2024.
Cadena fija RSA-2048 de 3 certs en el
grafo, un solo SingleResponse, sin
nonce pedido ni OCSP por red en este
proceso, cripto sin tiempo constante;
C37 cumple solo medido y C13 sigue
no_cumple.

## PSK externo + KeyUpdate TLS en signos v169

Pareja eco/tls-cliente-psk
(30316 nodos, signos 318691 B, ELF
x86 182763 B, ARM 336472 B) y
eco/tls-servidor-psk (52949 nodos,
signos 562054 B, ELF x86 320146 B,
ARM 583732 B) en 127.0.0.1:18474
(llave EXTERNA id 169 en el
cliente): handshake TLS 1.3 en
signos con suite ChaCha20-Poly1305
1303 y grupos x25519/secp256r1. El
PSK es externo, de 32 B exactos,
leido de tls-psk.bin del cwd con
archivo.leer en ambos lados;
identidad void-psk-169 con edad 0,
solo psk_dhe_ke(1), pre_shared_key
como ultima extension del
ClientHello con binder ext calculado
sobre el ClientHello parcial y Early
Secret HKDF-Extract(0,PSK). Con PSK
aceptado no viajan Certificate ni
CertificateVerify; el servidor manda
EncryptedExtensions con ALPN void/1
y Finished. Tras el eco void el
cliente manda KeyUpdate pedido(1),
el servidor responde KeyUpdate(0),
ambos rotan sus llaves de aplicacion
con traffic upd y el eco void sigue
bajo las llaves nuevas; el servidor
tambien acepta datos de aplicacion
sin KeyUpdate previo. Medido en la
insignia tls_psk_signos de valida en
ambas corridas con interop OpenSSL
s_client -psk y s_server -nocert
-psk, y vetos fail-closed 2025: PSK
distinto, ausente, corto o largo,
identidad otra, modo psk_ke, binder
alterado, ServerHello sin
pre_shared_key o con identidad no 0
y KeyUpdate malformado. Sin
reanudacion/NST propio, 0-RTT,
psk_ke ni HelloRetryRequest en esta
pareja; identidad, edad y modo
exactos y un solo binder; loopback,
cripto sin tiempo constante y certs
general fijados validados por
herencia aunque el vuelo PSK no los
usa; C38 cumple solo medido y C13
sigue no_cumple.

## Reanudacion/NST propio TLS en signos v170

Pareja eco/tls-cliente-reanuda
(40133 nodos, signos 425107 B, ELF
x86 244301 B, ARM 443888 B) y
eco/tls-servidor-reanuda (54396
nodos, signos 577682 B, ELF x86
328598 B, ARM 599876 B) en
127.0.0.1:18475 (llave EXTERNA id
170 en el cliente): handshake TLS
1.3 en signos con suite
ChaCha20-Poly1305 1303 y grupos
x25519/secp256r1. Sin
tls-ticket.bin handshake completo
con certificado; el servidor deriva
resumption_master_secret (res
master) y PSK con
HKDF-Expand-Label resumption +
nonce, emite NewSessionTicket tras
Finished con ticket sellado de 85 B
(clave de ticket de 32 B de
tls-ticket-clave.bin del cwd,
validada antes de escuchar,
lifetime 3600) y el cliente guarda
ticket/PSK en tls-ticket.bin con
archivo.leer/escribir antes del
eco, aceptando tickets variables
como el de 192 B de OpenSSL. La
segunda conexion ofrece
pre_shared_key ultima extension
identidad=ticket, edad ofuscada con
age_add, binder res binder y solo
psk_dhe_ke(1); el servidor valida
MAC, emitido, lifetime, edad contra
pared (tolerancia 10 s) y binder
antes de responder y reanuda sin
Certificate ni CertificateVerify,
con NST nuevo que rota el ticket.
Medido en la insignia
tls_reanuda_signos de valida en
ambas corridas: void-void completo/
reanudado/rotado y contra servidor
con otros certs, interop OpenSSL
s_client sess_out/sess_in Reused y
cliente void contra s_server
-naccept con un solo Certificate en
tres conexiones, y vetos
fail-closed 2026 ticket alterado,
PSK/binder, edad, expirado en
cliente y servidor, identidad otra
y modo psk_ke. Sin 0-RTT ni early
data, ticket reutilizable sin cache
anti-replay, sin HRR en esta
pareja, una identidad/binder,
loopback, cripto sin tiempo
constante; C39 cumple solo medido
y C13 sigue no_cumple.

## 0-RTT TLS en signos v171

Pareja eco/tls-cliente-cero /
eco/tls-servidor-cero sobre
127.0.0.1:18476 id externa 171,
suite ChaCha20-Poly1305 1303 y
grupos x25519/secp256r1. El NST
anuncia early_data max 1024 y el
cliente guarda VOID171 con el max;
al reanudar ofrece early_data
antes de pre_shared_key, manda un
registro early void con c e
traffic seq 0 y EndOfEarlyData
early seq 1, y exige aceptacion
en EncryptedExtensions sin
fallback. El servidor valida
ticket/MAC/edad/binder y marca
sha256(ticket) en
tls-early-replay.bin con flock,
fsync y relectura antes de
responder; replay, reinicio,
cache corrupta o llena vetan 2027.
Eco early + normal 8 B y
rotacion. Medido en la insignia
tls_cero_signos en ambas corridas
con interop OpenSSL s_client
-early_data aceptado y replay
rechazado y cliente void contra
s_server -max_early_data
-early_data con un solo
Certificate en tres. Un solo
registro early, cache local sin
poda, loopback, cripto sin tiempo
constante; C40 cumple solo medido
y C13 sigue no_cumple.

## Handshake general + cadena/CRL/OCSP v172

Pareja eco/tls-cliente-completa /
eco/tls-servidor-completa sobre
127.0.0.1:18477 id externa 172: negocia
suites 1302/1301/1303 y grupos
x25519/secp256r1/secp384r1 con los tres
key_share, SNI void.local, ALPN void/1 y
firmas 0804/0403/0807 ofrecidas, con
status_request en el ClientHello general.
El cliente valida en signos, antes de
CertificateVerify, la cadena
hoja+intermedia+raiz fijada, la vigencia
contra reloj de pared, las CRL DER de
hoja e intermedia del cwd y el OCSP
grapado good de la emisora o de un
delegado. La hoja RSA-2048 deja solo
rsa_pss_rsae_sha256 elegible (2028 sin
0804 ofrecido); no hay cadena EC/Ed25519
con OCSP en esta pareja. El servidor
exige status_request (2020), lee solo la
privada de la hoja y tls-ocsp.der del cwd
antes de escuchar. Medido en la insignia
tls_completa_signos en ambas corridas con
interop OpenSSL s_client -status y
s_server -status_file forzando suites y
grupos y vetos 2015/2016/2017/2018/2019/
2020/2028. Sin HRR/PSK/KeyUpdate/0-RTT en
esta pareja, cadena fija de 3 RSA-2048,
loopback, cripto tiempo constante v175 sin prueba formal;
C41 cumple solo medido y C13 sigue
no_cumple.

## Anti-replay persistente v174

Sin caracteristicas nuevas: la cache
0-RTT tls-early-replay.bin del servidor
en signos (v171) ya marcaba con
flock+fsync+relectura y vetaba cache
corrupta/llena, pero borrarla o
restaurarla a un snapshot viejo
resucitaba tickets porque el servidor la
crea si falta. Desde v174 la guardia del
operador tls/antireplay.py espeja el
prefijo de la cache (registros + sha256,
HMAC con clave propia 0600, dir espejo
0700 separado, escritura atomica) y
corre antes de arrancar el servidor:
cache restaurada, editada o borrada
veta exit 7 sin arrancar, crecimiento
append-only se re-espeja y cola rota
tras el espejo (caida a mitad de append,
registro nunca aceptado) se trunca. El
testigo de confianza suma el mismo
espejo de cabeza (--espejo). Medido en
la insignia antireplay_restauracion de
valida en ambas corridas; C43 cumple
solo medido. Honesto: restaurar cache
y espejo al mismo snapshot sigue
indetectable en la misma maquina (C09)
y sin la guardia en el arranque el
servidor solo todavia crea cache
ausente: cwd 0700 del uid del servicio
y guardia fail-closed.

## Cripto tiempo constante v175

Sin caracteristicas nuevas: AES S-box
aritmetica sin tabla indexada por
secreto, GHASH/comparaciones por
mascara, escalares X25519/Ed25519/
P-256/P-384 siempre operan y eligen,
Montgomery por mascara y RSA exponente
siempre cuadrado+multiplica+elige sin
ventana por d ni filas cero saltadas.
Medido en cripto_tiempo_constante de
valida en ambas corridas (estructural,
vectores diferenciales Ed25519/P-256/
P-384, interop OpenSSL de la misma
corrida y timing grueso P-256); C44
cumple solo medido. Honesto: sin prueba
formal de canal lateral, compilador sin
garantia a nivel maquina, privadas en
archivos sin HSM y C13 sigue no_cumple.

## Flake ECDSA 2002 v176

Sin caracteristicas nuevas: DER
minimo completo en toda rama de
CertificateVerify ECDSA. La raiz era
rechazar INTEGER 00||magnitud de 31 B
con bit alto en la pareja v142 y
general sin aes256, firma valida que
salia 2002 ~1/256. Reproducido antes
4 fallos en 1329 conexiones; medido
en ecdsa_der_flake de valida en ambas
corridas con vectores DER y 2000
conexiones pareja ECDSA sin fallos;
C45 cumple solo medido. Honesto:
muestreo, no prueba formal, DER no
minimo sigue vetado y C13 sigue
no_cumple.

## Fuzz adversarial v177

Sin cambio TLS ni programas signos
nuevos. Insignia fuzz_adversarial de
valida en ambas corridas: 124634 casos,
0 discrepancias, mutaciones contra
signos/voidc-auto y memoria borde.
C46 cumple solo medido. Honesto: fuzz
de caja negra, no auditoria externa;
memoria cruda sin aislamiento interno.

## Reproducibilidad limpia v178

Sin cambio TLS ni programas signos
nuevos. Insignia
reproducibilidad_limpia de valida en
ambas corridas: paquetes byte a byte
sin privadas, dos arboles limpios,
catalogo 168 (167 ELF + 1 veto) y punto fijo.
C47 cumple solo medido. Honesto:
misma maquina/python/openssl, sin
auditoria externa; C13 sigue no_cumple.

v179 integracion Emerson/auditor: siete
parches (SCIM, testigos fijados,
manifiesto cobertura total 961 con
epoca/frescura, JWT JSON estricto y
s bajo, GPU flock/recibo firmado,
IdP marcador/plazos, enlazador sin
evasiones), minas lee_llave,
PUBLICO.json y es256 cerradas,
candidata 0.179-rc1, signos
26715681 B en 168 programas + 30
fragmentos, C48 cumple solo medido,
C08..C13 siguen no_cumple. Limites:
IdP auth cliente op1/op4 sin cerrar,
enlazador firmado sin paridad en
signos, recibo GPU sin consumidor
verificador, anti-rollback exige
fijacion externa epoca 2/frescura 90.
