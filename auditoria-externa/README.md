# void v199 — paquete pa' auditor externo

Esto es la preparacion final pa' una
auditoria externa independiente y una
candidata estable congelada pa' revisar.
No es una auditoria externa, nadie externo
ha revisado void todavia, y no es 1.0:
`listo_para_1_0` sigue falso con bloqueos
C08 a C13 abiertos (C07 cerro en
v157 con el recibo ARM nativo real de
DK verificado, procedencia de
salida pegada declarada; v158 suma
descarga CRL en signos, C27, v159
negociacion TLS 1.3 general, C28, v160
actualiza la matriz de bloqueos
C08..C13 con evidencia v151..v160
verificable, C29, y v161 suma OCSP por
red dentro del proceso signos, C30,
sin cerrar C13 ni ningun bloqueo). Quien reciba este
paquete no tiene que creer el recibo:
tiene guia, alcance, modelo de amenazas,
criterios, comandos reproducibles,
plantilla de hallazgos, inventario SBOM
con hashes y una herramienta que audita
el paquete y el arbol sin privadas,
fail-closed.

## Contenido del zip

```text
void-auditoria/
  README.md                  este indice
  GUIA.md                    ruta de revision
  ALCANCE.md                 dentro/fuera
  COMANDOS.md                reproducibles
  MODELO-AMENAZAS.md         amenazas
  CRITERIOS-1.0.md           compuerta 1.0
  PLANTILLA-HALLAZGOS.md     severidades
  SBOM.json                  inventario
  MANIFIESTO-AUDITORIA.json  hashes del zip
  audita-paquete.py          verificador
```

El zip es determinista: orden, fecha y
permisos fijos, sin claves privadas, sin
token y sin material de operador. Se
construye desde el arbol publico con:

```bash
python3 eco/hace_paquete_auditoria.py
python3 eco/hace_paquete_auditoria.py \
  --audita ../void-auditoria-v181.zip
```

## Primer paso del auditor

```bash
python3 audita-paquete.py
python3 audita-paquete.py --arbol RUTA_VOID
```

Sin `--arbol` verifica este paquete solo:
hashes contra `MANIFIESTO-AUDITORIA.json`,
estructura y bloqueos del `SBOM.json`,
marcadores obligatorios de la guia,
alcance, comandos y plantilla, y escaneo
de material privado. Con `--arbol` cruza
cada entrada del SBOM contra el arbol
publico extraido (bytes y sha256) y exige
que el arbol no tenga archivos publicos
fuera del inventario, salvo las
exclusiones declaradas en el SBOM.
Salida: un JSON. Exit 0 si calza, 9
fail-closed si algo no calza, 2 si el uso
esta mal. Ningun hash de este paquete se
imprime en la documentacion del arbol a
proposito: el SBOM lista el hash de esos
documentos y meter el hash del zip o del
SBOM adentro seria circular. Los hashes
exactos los imprime la corrida.

## Que se entrega junto

- El paquete publico determinista sin
  privadas (`eco/hace_paquete_publico.py`),
  con `PUBLICO.json` de hashes por archivo.
- Este paquete auditor determinista.
- Los paquetes de hardware/proveedor ya
  existentes cuando aplique: ARM v145,
  GPU v146 y el adaptador SCIM v144, cada
  uno con su manifiesto y su limite.

La autenticidad no sale del paquete solo:
hay que contrastar por un canal aparte el
sha256 de los zip, la huella raiz del
manifiesto firmado o el sha256 de
`confianza/MANIFIESTO.json`. Sin canal
aparte, todo esto prueba consistencia
interna, no origen. Eso esta declarado
como limite y como bloqueo C10/C11, no
escondido.


v162 suma handshake TLS general en
signos, C31 cumple solo medido en la
insignia tls_general_signos de valida
(pareja tls-cliente-general/tls-
servidor-general negocia x25519+
secp256r1 y RSA-PSS+ECDSA, suite 1303
declarada, interop OpenSSL y vetos);
sin AES-GCM/secp384r1/HRR declarados,
C13 sigue no_cumple y esto sigue sin
ser una auditoria externa.

v163 suma AES-GCM TLS en signos, C32
cumple solo medido en la insignia
tls_aesgcm_signos de valida (pareja
tls-cliente-aesgcm/tls-servidor-
aesgcm negocia suites 1301/1303 con
AES-128 y GHASH en signos, interop
OpenSSL forzando ambas suites y
vetos); sin AES-256-GCM/secp384r1/
HRR declarados, C13 sigue no_cumple
y esto sigue sin ser una auditoria
externa.

v164 suma AES-256-GCM/SHA-384 TLS en
signos, C33 cumple solo medido en la
insignia tls_aes256_signos de valida
(pareja tls-cliente-aes256/tls-
servidor-aes256 negocia suites
1302/1301/1303 con AES-256/GHASH y
SHA-384 en signos, interop OpenSSL
forzando 1302 en grupo x firma,
regresion 1301/1303 y vetos); sin
secp384r1/HRR declarados, C13 sigue
no_cumple y esto sigue sin ser una
auditoria externa.

v165 suma secp384r1 TLS en signos,
C34 cumple solo medido en la insignia
tls_secp384_signos de valida (pareja
tls-cliente-secp384/tls-servidor-
secp384 negocia grupos x25519/
secp256r1/secp384r1 con ECDH P-384
en signos, interop OpenSSL forzando
secp384r1 en suite x firma, regresion
de grupos y vetos); sin Ed25519/HRR
emitido declarados, C13 sigue
no_cumple y esto sigue sin ser una
auditoria externa.

v166 suma Ed25519 TLS en signos,
C35 cumple solo medido en la insignia
tls_ed25519_signos de valida (pareja
tls-cliente-ed25519/tls-servidor-
ed25519 negocia firmas RSA-PSS/ECDSA/
Ed25519 con SHA-512 y Edwards en
signos, interop OpenSSL forzando
Ed25519 en suite x grupo, regresion
RSA/EC y vetos); sin HRR emitido
declarado, C13 sigue no_cumple y esto
sigue sin ser una auditoria externa.

v167 suma HelloRetryRequest TLS en
signos, C36 cumple solo medido en la
insignia tls_hrr_signos de valida
(pareja tls-cliente-hrr/tls-
servidor-hrr: cliente ofrece grupos
con un solo share x25519, servidor
emite HRR con grupo preferido y
cookie, transcript message_hash y
CH2 con unico share pedido, interop
OpenSSL forzando HRR en ambas
direcciones y vetos); sin
PSK/KeyUpdate declarados, C13 sigue
no_cumple y esto sigue sin ser una
auditoria externa.

v168 suma firma OCSP validada dentro
del proceso signos, C37 cumple solo
medido en la insignia
tls_ocsp_valida_signos de valida
(eco/ocsp-valida-signos valida cadena
fijada y respuesta OCSP entera de
emisora o delegado, pipeline v161
descarga -> v168 valida y vetos 2024);
sin PSK/KeyUpdate declarados, C13
sigue no_cumple y esto sigue sin ser
una auditoria externa.

v169 suma PSK externo + KeyUpdate TLS
en signos, C38 cumple solo medido en
la insignia tls_psk_signos de valida
(pareja tls-cliente-psk/tls-servidor-
psk, PSK externo 32 B de tls-psk.bin,
identidad void-psk-169, solo
psk_dhe_ke, binder ext, sin
Certificate/CV con PSK, KeyUpdate
pedido/respuesta con rotacion traffic
upd, interop OpenSSL -psk y vetos
2025); sin reanudacion/NST propio,
0-RTT, psk_ke declarados, C13 sigue
no_cumple y esto sigue sin ser una
auditoria externa.

v170 suma reanudacion/NST propio
TLS en signos, C39 cumple solo
medido en la insignia
tls_reanuda_signos de valida
(pareja tls-cliente-reanuda/tls-
servidor-reanuda, NST sellado de
85 B, binder res binder, solo
psk_dhe_ke, sin Certificate/CV al
reanudar, rotacion, interop
OpenSSL ambas direcciones y vetos
2026); sin 0-RTT, psk_ke
declarados, C13 sigue no_cumple y
esto sigue sin ser una auditoria
externa.

v171 suma 0-RTT TLS en signos con
anti-replay fail-closed, C40
cumple solo medido en la insignia
tls_cero_signos de valida (pareja
tls-cliente-cero/tls-servidor-cero,
NST early_data max 1024, VOID171,
registro early c e traffic, EOED
early, cache persistente, interop
OpenSSL -early_data y vetos 2027);
sin cadena variable, psk_ke
declarados, C13 sigue no_cumple y
esto sigue sin ser una auditoria
externa.

v172 suma handshake general +
cadena/vigencia/CRL/OCSP
combinados en signos, C41 cumple
solo medido en la insignia
tls_completa_signos de valida
(pareja tls-cliente-completa/
tls-servidor-completa, suites
1302/1301/1303, grupos x25519/
secp256r1/secp384r1,
status_request en el CH general,
cadena fijada, vigencia, CRL del
cwd, OCSP grapado good, interop
OpenSSL forzando suites/grupos y
vetos 2015/2016/2017/2018/2019/
2020/2028); sin cadena EC/Ed con
OCSP, cadena variable, psk_ke
declarados, C13 sigue no_cumple y
esto sigue sin ser una auditoria
externa.

v173 suma endurecimiento bypass
compuerta IA, C42 cumple solo medido
en el despliegue endurecido de
valida/audita (uid_servicio dedicado,
socket 0660, arbol 0700, supervisor
root minimo, 20 ataques directos
EACCES como uid IA y arranques malos
exit 9); C16 actualizado a ese
despliegue, C08..C13 siguen
no_cumple y esto sigue sin ser una
auditoria externa.

v174 suma endurecimiento anti-replay
persistente, C43 cumple solo medido en
antireplay_restauracion de valida en
ambas corridas (espejo del testigo y
guardia de la cache 0-RTT contra
restauracion, borrado, snapshots y
caidas); restaurar ambos lados al
mismo snapshot sigue indetectable aqui
(C09), C08..C13 siguen no_cumple y
esto sigue sin ser una auditoria
externa.

v175 suma endurecimiento cripto tiempo
constante, C44 cumple solo medido en
cripto_tiempo_constante de valida en
ambas corridas (estructural, vectores
diferenciales y timing grueso); sin
prueba formal de canal lateral, C08..C13
siguen no_cumple y esto sigue sin ser
una auditoria externa.

v176 suma endurecimiento flake ECDSA
2002, C45 cumple solo medido en
ecdsa_der_flake de valida en ambas
corridas (vectores DER y 2000
conexiones pareja ECDSA sin fallos,
reproducido antes 4/1329); C08..C13
siguen no_cumple y esto sigue sin ser
una auditoria externa.

v177 suma endurecimiento fuzz
adversarial, C46 cumple solo medido en
fuzz_adversarial de valida con 124634
casos y 0 discrepancias; memoria cruda
sin aislamiento interno declarado.

v178 suma endurecimiento
reproducibilidad entorno limpio, C47
cumple solo medido en
reproducibilidad_limpia de valida en
ambas corridas; C08..C13 siguen
no_cumple y esto sigue sin ser una
auditoria externa.


v181 matriz definitiva: 62 filas PASS/PARTIAL/FAIL/UNVERIFIED/NOT APPLICABLE en auditoria/MATRIZ-DEFINITIVA.md, C50 solo medido en valida; bloqueos auditor X01-X06 en copia no integrados, benchmark LLM X07 UNVERIFIED, candidata 0.181-rc1, C08..C13 siguen no_cumple.
