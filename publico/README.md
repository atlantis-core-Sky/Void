# void v199 — paquete publico sin privadas

Este es el paquete que si se puede compartir.
El zip completo v131 llevaba las claves privadas
demo del operador; esas claves se tratan como
compartidas y ya no son las vigentes:

- aprobador, IdP, testigo y TLS se regeneraron;
  los signos y ELF que fijan sus publicas se
  recompilaron x86 y ARM.
- el manifiesto de confianza roto a la epoca 2;
  la epoca 1 quedo revocada en la cadena.
- ninguna privada viaja en este zip, ni la
  vigente ni las retiradas ni las de cliente
  1/2 del testigo autenticado v135 ni la
  privada de la hoja TLS cadena v137 (las
  publicas raiz/intermedia/hoja si viajan y
  van en el manifiesto; el despliegue genera
  cadena fresca propia) ni la privada EC de
  la pareja TLS ECDSA v142 (el certificado
  publico si viaja y va en el manifiesto; el
  despliegue genera cert/clave EC frescos
  propios y recompila la pareja) ni la
  privada de la hoja de la cadena EC v143
  (publicas y CRL EC si viajan y van en el
  manifiesto; el despliegue genera cadena+
  CRL EC frescas propias y recompila la
  pareja) ni token SCIM ni privadas del
  adaptador iam-real v144 (el operador pone
  base URL y token de su tenant fuera del
  paquete) ni privadas del paquete auditor
  v147 en `auditoria-externa/` (guia,
  alcance, comandos, plantilla de
  hallazgos, SBOM de hashes y verificador
  fail-closed; preparacion de auditoria
  externa, no auditoria realizada) ni
  privadas de la spec congelada v148 en
  `estable/` (congelado y verificador
  publicos, sin material privado) ni
  privadas de la ceremonia raiz offline
  v149 en `raiz-offline/` (protocolo y
  verificador publicos; el ensayo genera
  claves frescas fuera del paquete) ni
  privadas de la candidata estable
  final v150 en `estable/` (matriz de
  bloqueos y verificador publicos, sin
  material privado; listo_para_1_0
  falso dentro del paquete) ni privadas
  de OCSP v151, de stapling v152, de
  la cadena OCSP en signos v153 ni de
  OCSP por red v154, de CRL por red
  v155 ni de la compuerta de
  revocacion v156, status_request_v2
  v157 en `tls/` ni la descarga CRL en
  signos v158, la matriz de bloqueos
  v160 en `estable/`, el OCSP por red
  en signos v161 ni el recibo ARM
  nativo de DK en `arm-nativo/`
  (publico, con procedencia declarada)
  (validadores y cliente publicos; las
  insignias generan CA/hoja/delegado
  frescos en temporal con OpenSSL, el
  responder de red vive en loopback
  durante la corrida y ninguna clave
  viaja).
  Las nuevas viven solo en el arbol local
  del operador, 0600.

## Comprobar sin privadas

```bash
python3 estable/congela.py
python3 estable/candidata.py
python3 confianza/valida.py --publico
```

Verifica cadena de rotacion y firma del
manifiesto, hashes de archivos clave, cadena
signos -> grafo -> voidc-auto con fib 75025,
rechazos fail-closed y punto fijo x86 byte a
byte. No corre las insignias IAM/IdP/TLS/
testigo: esas necesitan claves propias, y sin
ellas el modo publico lo declara en el JSON en
vez de fingir. Pa' correrlas, el despliegue
propio de abajo (cierre C14).

`PUBLICO.json` en la raiz del zip lista cada
archivo incluido con bytes y sha256, y nombra
las rutas privadas excluidas. Contrastar el
sha256 del zip o la huella raiz del manifiesto
por un canal aparte sigue siendo lo que da
autenticidad; el paquete solo prueba
consistencia interna.

## Reconstruir el zip

```bash
python3 eco/hace_paquete_publico.py
python3 eco/verifica_v199.py --publico
```

El constructor es determinista (orden, fecha y
permisos fijos), excluye por nombre y audita el
contenido incluido: un bloque PEM privado real
o un campo `d=` RSA largo en un archivo incluido
detiene la construccion sin empaquetar.

## Despliegue propio con insignias (C14)

```bash
python3 publico/despliega.py DESTINO
python3 DESTINO/confianza/valida.py
```

Desde el arbol extraido, `despliega.py` copia
a DESTINO (nuevo o vacio) sin ninguna privada,
genera claves propias frescas (aprobador, IdP,
testigo y clientes 1/2, TLS y manifiesto
raiz+vigente),
recompila los signos y ELF x86/ARM64 que fijan
esas publicas con los `hace_*.py` de la copia,
crea la cadena de confianza propia epoca 1 en
la copia (huella raiz nueva, unico cambio en
su `valida.py`; la privada raiz se destruye
tras firmar la rotacion) y corre `valida.py`
completo ahi: las 5 insignias IAM/IdP que el
modo publico declara omitidas. Las 7 privadas
generadas quedan 0600 solo en DESTINO y nunca
entran a este paquete ni al manifiesto; copiar
una privada ajena no es el camino. La huella
raiz propia que imprime hay que fijarla por un
canal aparte pa' autenticidad.

Limites honestos: claves demo locales sin HSM,
ARM nativo medido con el recibo real de
DK incorporado (C07 cerrado, procedencia
de salida pegada declarada), sin auditoria
externa ni GPU real, proveedor IAM real
pendiente.

## Auditoria prep y criterios 1.0

```bash
python3 auditoria/audita.py --publico
python3 auditoria/audita.py --publico --con-despliegue
python3 auditoria/audita.py --estricto-1.0
```

`auditoria/` trae el modelo de amenazas, los
criterios 1.0 y `audita.py`, y
`auditoria-externa/` el paquete determinista
pa' el auditor externo con SBOM y
verificador propio. `audita.py` mide este
arbol sin privadas y declara los bloqueos
1.0 (proveedor IAM real, ancla otra
maquina/TPM/HSM, claves de produccion,
auditoria externa, GPU real, TLS de
produccion; C07 cerro con el recibo ARM
nativo de DK). C14, insignias desde paquete
publico, se cerro en v134 y solo cuenta
`cumple` medido con `--con-despliegue` sobre
el extraido. No es auditoria externa ni 1.0
todavia: la compuerta estricta sale 1 a
proposito.


v162 suma la pareja de handshake TLS
general en signos
(eco/tls-cliente-general y
eco/tls-servidor-general, signos, ELF
x86 y ARM) sin privadas: las claves
del servidor general viven solo en el
cwd de quien lo corre y la insignia
tls_general_signos genera certs/claves
frescos propios en temporal en ambas
corridas de valida. C31 cumple solo
medido; C13 sigue no_cumple y
listo_para_1_0 falso.

v163 suma la pareja AES-GCM TLS en
signos (eco/tls-cliente-aesgcm y
eco/tls-servidor-aesgcm, signos, ELF
x86 y ARM) sin privadas: negocia
suites 1301/1303 con AES-128 y GHASH
en signos, las claves del servidor
viven solo en el cwd de quien lo
corre y la insignia tls_aesgcm_signos
genera certs/claves frescos propios
en temporal en ambas corridas de
valida. C32 cumple solo medido; C13
sigue no_cumple y listo_para_1_0
falso.

v164 suma la pareja AES-256-GCM/
SHA-384 TLS en signos
(eco/tls-cliente-aes256 y
eco/tls-servidor-aes256, signos, ELF
x86 y ARM) sin privadas: negocia
suites 1302/1301/1303 con AES-256,
GHASH y SHA-384 en signos, las
claves del servidor viven solo en el
cwd de quien lo corre y la insignia
tls_aes256_signos genera certs/claves
frescos propios en temporal en ambas
corridas de valida. C33 cumple solo
medido; C13 sigue no_cumple y
listo_para_1_0 falso.

v165 suma la pareja secp384r1 TLS en
signos (eco/tls-cliente-secp384 y
eco/tls-servidor-secp384, signos, ELF
x86 y ARM) sin privadas: negocia
grupos x25519/secp256r1/secp384r1
con ECDH P-384 en signos sobre
suites/firmas de v164, las claves
del servidor viven solo en el cwd de
quien lo corre y la insignia
tls_secp384_signos genera
certs/claves frescos propios en
temporal en ambas corridas de
valida. C34 cumple solo medido; C13
sigue no_cumple y listo_para_1_0
falso.

v166 suma la pareja Ed25519 TLS en
signos (eco/tls-cliente-ed25519 y
eco/tls-servidor-ed25519, signos, ELF
x86 y ARM, cert publico Ed25519) sin
privadas: negocia firmas RSA-PSS/
ECDSA/Ed25519 con SHA-512 y Edwards
en signos sobre grupos/suites de
v165, las claves del servidor viven
solo en el cwd de quien lo corre y la
insignia tls_ed25519_signos genera
certs/claves frescos propios en
temporal en ambas corridas de
valida. C35 cumple solo medido; C13
sigue no_cumple y listo_para_1_0
falso.

v167 suma la pareja
HelloRetryRequest TLS en signos
(eco/tls-cliente-hrr y
eco/tls-servidor-hrr, signos, ELF
x86 y ARM) sin privadas: cliente
ofrece grupos con un solo share
x25519, servidor emite HRR con
grupo preferido y cookie y CH2 con
unico share pedido, las claves del
servidor viven solo en el cwd de
quien lo corre y la insignia
tls_hrr_signos genera certs/claves
frescos propios en temporal en
ambas corridas de valida. C36
cumple solo medido; C13 sigue
no_cumple y listo_para_1_0 falso.

v168 suma el programa firma OCSP
dentro del proceso signos
(eco/ocsp-valida-signos, signos, ELF
x86 y ARM) sin privadas: lee
tls-ocsp-descargada.der del cwd y
valida en signos cadena fijada y
respuesta OCSP entera de emisora o
delegado, y la insignia
tls_ocsp_valida_signos genera cadena
fresca propia en temporal y mide el
pipeline v161 descarga -> v168 valida
en ambas corridas de valida. C37
cumple solo medido; C13 sigue
no_cumple y listo_para_1_0 falso.

v169 suma la pareja PSK externo +
KeyUpdate TLS en signos
(eco/tls-cliente-psk y
eco/tls-servidor-psk, signos, ELF
x86 y ARM) sin privadas ni PSK: el
PSK externo de 32 B vive solo en
tls-psk.bin del cwd de quien lo
corre, identidad void-psk-169, solo
psk_dhe_ke, binder ext, sin
Certificate/CV con PSK, KeyUpdate
pedido/respuesta con rotacion
traffic upd, y la insignia
tls_psk_signos genera PSK y certs
frescos propios en temporal y mide
interop OpenSSL -psk y vetos 2025
en ambas corridas de valida. C38
cumple solo medido; C13 sigue
no_cumple y listo_para_1_0 falso.

v170 suma la pareja reanudacion/
NST propio TLS en signos
(eco/tls-cliente-reanuda y
eco/tls-servidor-reanuda, signos,
ELF x86 y ARM) sin privadas ni
tickets: la clave de ticket de 32 B
y el tls-ticket.bin guardado viven
solo en el cwd de quien lo corre,
NST sellado de 85 B, binder res
binder, solo psk_dhe_ke, sin
Certificate/CV al reanudar,
rotacion, y la insignia
tls_reanuda_signos genera certs y
clave de ticket frescos propios en
temporal y mide interop OpenSSL
ambas direcciones y vetos 2026 en
ambas corridas de valida. C39
cumple solo medido; C13 sigue
no_cumple y listo_para_1_0 falso.

v171 suma la pareja 0-RTT TLS en
signos (eco/tls-cliente-cero y
eco/tls-servidor-cero, signos, ELF
x86 y ARM) sin privadas, tickets
ni cache: la clave de ticket, el
tls-ticket.bin y la cache
tls-early-replay.bin viven solo en
el cwd de quien lo corre, NST
early_data max 1024, VOID171,
registro early c e traffic, EOED
early, anti-replay persistente
fail-closed, y la insignia
tls_cero_signos genera certs y
clave frescos en temporal y mide
interop OpenSSL -early_data y
vetos 2027 en ambas corridas de
valida. C40 cumple solo medido;
C13 sigue no_cumple y
listo_para_1_0 falso.

v172 suma la pareja handshake
general + cadena/vigencia/CRL/OCSP
combinados en signos
(eco/tls-cliente-completa y
eco/tls-servidor-completa, signos,
ELF x86 y ARM) sin privadas: la
privada de la hoja, tls-ocsp.der y
las CRL viven solo en el cwd de
quien lo corre, suites 1302/1301/
1303, grupos x25519/secp256r1/
secp384r1, status_request en el CH
general, cadena fijada, vigencia,
CRL y OCSP grapado antes de
CertificateVerify, y la insignia
tls_completa_signos genera la
cadena fresca en temporal y mide
interop OpenSSL forzando suites/
grupos y vetos 2015/2016/2017/
2018/2019/2020/2028 en ambas
corridas de valida. C41 cumple
solo medido; C13 sigue no_cumple y
listo_para_1_0 falso.

v173 suma endurecimiento bypass
compuerta IA sin privadas ni
programas signos nuevos:
politica/despliega_servicio.py y
eco/verifica_v173.py dentro del
paquete, despliegue con uid_servicio
dedicado, socket solo 0660, arbol
0700 y supervisor root minimo; la
insignia aislamiento_ia lo mide en
el despliegue propio con ataques
directos EACCES como uid IA. C42
cumple solo medido; C13 sigue
no_cumple y listo_para_1_0 falso.

v174 suma endurecimiento anti-replay
persistente (espejo del testigo y
guardia tls/antireplay.py de la cache
0-RTT, eco/verifica_v175.py dentro del
paquete); la insignia
antireplay_restauracion lo mide en
ambas corridas sin privadas. C43
cumple solo medido; C13 sigue
no_cumple y listo_para_1_0 falso.

v175 suma endurecimiento cripto tiempo
constante (eco/verifica_v175.py dentro
del paquete); la insignia
cripto_tiempo_constante lo mide en
ambas corridas sin privadas. C44 cumple
solo medido, sin prueba formal de canal
lateral; C13 sigue no_cumple y
listo_para_1_0 falso.

v176 suma endurecimiento flake ECDSA
2002 (eco/verifica_v176.py dentro del
paquete); la insignia ecdsa_der_flake
lo mide en ambas corridas sin
privadas con 2000 conexiones sin
fallos. C45 cumple solo medido; C13
sigue no_cumple y listo_para_1_0 falso.

v177 suma endurecimiento fuzz
adversarial (eco/verifica_v177.py dentro
del paquete): espejo exacto, mutaciones,
memoria borde y JSON estricto, 124634
casos, 0 discrepancias. C46 cumple solo
medido; C08..C13 siguen no_cumple.

v178 suma endurecimiento
reproducibilidad entorno limpio
(eco/verifica_v198.py dentro del
paquete): paquetes deterministas sin
privadas, dos arboles limpios,
catalogo 168 (167 ELF + 1 veto) y punto fijo
byte a byte. C47 cumple solo medido;
C08..C13 siguen no_cumple.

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

v180 frontera seguridad real: compuerta
corre sandbox obligatorio
bwrap+seccomp+prlimit fail-closed,
namespace de red si el host lo permite
y si no seccomp sin socket declarado,
READFILE confinado a /work, seccomp
exacto por capacidades, despliegue
root 0750/0640 no escribible por
uid_servicio, candidata 0.180-rc1,
signos 26715681 B en 168 programas +
30 fragmentos, C49 cumple solo medido,
C08..C13 siguen no_cumple.


v181 matriz definitiva: 62 filas PASS/PARTIAL/FAIL/UNVERIFIED/NOT APPLICABLE en auditoria/MATRIZ-DEFINITIVA.md, C50 solo medido en valida; bloqueos auditor X01-X06 en copia no integrados, benchmark LLM X07 UNVERIFIED, candidata 0.181-rc1, C08..C13 siguen no_cumple.

v182 integra bloqueos auditor X01-X06: ARM indice 4,
nodos 99999, TLS DER/SNI/duplicados/stapling/
frescura, salida acotada y presupuesto fusionados
con sandbox v180, banderas regla B. Candidata
0.182-rc1, signos 26717724 B en 168 programas +
30 fragmentos, matriz 63 filas PASS 10 PARTIAL 43
FAIL 8 UNVERIFIED 1 NOT APPLICABLE 1. C51 cumple
solo medido en valida; X07 benchmark UNVERIFIED;
C08..C13 siguen no_cumple, listo_para_1_0=false.
