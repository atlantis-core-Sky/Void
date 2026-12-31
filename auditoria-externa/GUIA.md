# void v199 — guia pa' el auditor externo

Ruta corta pa' revisar sin creer nada de
la prosa. Cada afirmacion de esta guia se
mide con un comando de `COMANDOS.md` o se
declara bloqueo. Si un numero de un
documento no calza con la corrida, manda
la corrida y eso ya es un hallazgo.

## Orden de revision

1. Integridad del paquete: corre
   `audita-paquete.py` y, con el arbol
   publico extraido, `--arbol`. Despues
   `confianza/valida.py --publico` y
   `auditoria/audita.py --publico` en el
   arbol. Evidencia esperada en
   `COMANDOS.md`.
2. Alcance y amenazas: `ALCANCE.md` y
   `MODELO-AMENAZAS.md`. Lo que esta fuera
   de alcance esta nombrado fuera; un
   hallazgo fuera de alcance se reporta
   igual, marcado como tal, no se descarta
   en silencio.
3. Compuerta 1.0: `CRITERIOS-1.0.md`.
   Cumplen medidos C01 a C05 y, solo en la
   corrida que lo prueba con despliegue,
   C14, C15 y C16, y con valida --publico
   C07 y C17 a C28. C06 es punto fijo ARM
   en simulador y no bloquea solo.
   Bloquean C08 a C13.
4. Codigo y signos: catalogo de 146
   programas, cuenta de signos exacta en
   `COMANDOS.md`, punto fijo x86
   `voidc-auto` byte a byte y ARM
   gen1=gen2=gen3 en simulador. La fuente
   de verdad son los signos y los
   binarios medidos, no el recibo.
5. Hallazgos: usa `PLANTILLA-HALLAZGOS.md`
   con severidad, evidencia reproducible,
   criterio afectado y forma de cierre.
   Un hallazgo sin reproduccion va como
   observacion, no como hecho.

## Bloqueos abiertos C08 a C13

Estos bloqueos son el centro honesto de
la candidata: el paquete esta listo pa'
que un externo los ataque, no cerrados.

- C07 ARM nativo cerro en v157: recibo
  real de DK en Termux Android
  aarch64 incorporado y verificado
  contra el manifiesto ARM (6 hashes,
  fib/demo/compilado exactos); solo
  cuenta medido en la corrida que lo
  verifica y su procedencia es salida
  pegada, no canal aparte.
- C08 proveedor IAM real: hay JWT ES256
  en signos y adaptador SCIM 2.0 probado
  contra referencia local; falta tenant
  Keycloak/Entra/Okta real con
  credenciales del operador.
- C09 ancla monotona en otra maquina,
  TPM o HSM: el testigo autenticado vive
  en la misma maquina; restaurar su
  cadena o leer una privada de cliente
  lo derrota.
- C10 claves de produccion con raiz
  offline o HSM: las privadas son demo
  locales 0600 sin HSM y la autenticidad
  exige huella por canal aparte.
- C11 auditoria externa independiente:
  este paquete es la preparacion; la
  auditoria es el trabajo del externo y
  sus hallazgos cerrados.
- C12 kernel GPU real ejecutado: hay
  paquete GPU v146 determinista con
  corredor Vulkan fail-closed; falta el
  recibo de dispatch en hardware real.
- C13 TLS de produccion general: hay
  cadena RSA y EC con SNI, ALPN,
  vigencia y CRL en signos contra
  OpenSSL, validacion OCSP DER local
  tls/ocsp.py (C20) y stapling TLS 1.3
  con responder delegado
  tls/stapling.py (C21, handshake real
  OpenSSL con grapada), stapling en el
  handshake de signos (C22), OCSP por
  red tls/ocsp_red.py (C23, responder
  real de OpenSSL en loopback), CRL
  por red tls/crl_red.py (C24, openssl
  ca -gencrl/-revoke en loopback) y
  revocacion en el ciclo del handshake
  tls/revocacion.py (C25, compuerta
  previa con politica fail-closed y
  handshake signos completo tras
  pasar) y status_request_v2
  tls/status_v2.py (C26, extension 17,
  hoja/intermedia grapadas contra cada
  emisora, DER real de openssl ocsp) y
  descarga CRL dentro del proceso
  signos eco/descarga-revocacion (C27) y
  negociacion TLS general tls/general.py
  (C28,
  GET /revocacion.crl a 127.0.0.1:18466
  clavado en llave EXTERNA id 158,
  parseo estricto en signos, veto 2021,
  DER validado good despues);
  falta OCSP por red dentro del
  proceso signos, cobertura general
  de suites, grupos y firmas, y firma en
  tiempo constante.

## Candidata estable, que significa

Significa superficie congelada pa'
revisar: version, manifiesto firmado
epoca 2, paquete publico determinista,
paquete auditor determinista, SBOM con
hashes y comandos que reproducen la
evidencia. No significa estable de
produccion, no significa 1.0 y no
significa auditado. Cambiar un archivo
clave despues de entregar el paquete
invalida hashes y manifiesto: eso se
detecta, no se maquilla.

## Que no promete void hoy

- No es 10x contra C en general.
- No tiene auditoria externa ni prueba
  formal.
- No corre GPU real en esta maquina;
  ARM nativo es el recibo de DK
  incorporado, no una corrida aqui.
- No habla con un proveedor IAM real.
- No tiene raiz offline, TPM ni HSM.
- Su TLS es parejas fijas medidas, no
  TLS general de produccion.
- Firmar en Python y ECDSA en signos no
  se declara tiempo constante.

Valoracion interna sin inflar, pa'
contrastar y no pa' creer: velocidad
8/10, seguridad y llaves 9/10 interna,
facilidad pa' LLM 8/10, ecosistema 8/10,
humano 2/10 a proposito, madurez
industrial 4-5/10.


v163: revisa C32 en la salida de
audita (AES-GCM TLS en signos medido
via tls_aesgcm_signos) y que C13 siga
no_cumple sin AES-256-GCM, secp384r1
ni HRR; la candidata es 0.163-rc1
sobre la spec congelada 0.148-rc1,
catalogo 151 programas y cuenta
16049329 B.

v164: revisa C33 en la salida de
audita (AES-256-GCM/SHA-384 TLS en
signos medido via tls_aes256_signos)
y que C13 siga no_cumple sin
secp384r1 ni HRR; la candidata es
0.164-rc1 sobre la spec congelada
0.148-rc1, catalogo 153 programas y
cuenta 17093230 B.

v165: revisa C34 en la salida de
audita (secp384r1 TLS en signos
medido via tls_secp384_signos) y que
C13 siga no_cumple sin Ed25519 ni HRR
emitido; la candidata es 0.165-rc1
sobre la spec congelada 0.148-rc1,
catalogo 155 programas y cuenta
18375929 B.

v166: revisa C35 en la salida de
audita (Ed25519 TLS en signos medido
via tls_ed25519_signos) y que C13
siga no_cumple sin HRR emitido; la
candidata es 0.166-rc1 sobre la spec
congelada 0.148-rc1, catalogo 157
programas y cuenta 20144157 B.

v167: revisa C36 en la salida de
audita (HelloRetryRequest TLS en
signos medido via tls_hrr_signos) y
que C13 siga no_cumple sin
PSK/KeyUpdate; la candidata es
0.167-rc1 sobre la spec congelada
0.148-rc1, catalogo 159 programas y
cuenta 21926938 B.

v168: revisa C37 en la salida de
audita (firma OCSP validada dentro del
proceso signos medida via
tls_ocsp_valida_signos) y que C13 siga
no_cumple sin PSK/KeyUpdate; la
candidata es 0.168-rc1 sobre la spec
congelada 0.148-rc1, catalogo 160
programas y cuenta 22275384 B.

v169: revisa C38 en la salida de
audita (PSK externo + KeyUpdate TLS
en signos medido via tls_psk_signos)
y que C13 siga no_cumple sin
reanudacion/NST propio, 0-RTT ni
psk_ke; la candidata es 0.169-rc1
sobre la spec congelada 0.148-rc1,
catalogo 162 programas y cuenta
23156129 B.

v170: revisa C39 en la salida de
audita (reanudacion/NST propio TLS
en signos medido via
tls_reanuda_signos) y que C13 siga
no_cumple sin 0-RTT ni psk_ke; la
candidata es 0.170-rc1 sobre la
spec congelada 0.148-rc1, catalogo
164 programas y cuenta 24158918 B.

v171: revisa C40 en la salida de
audita (0-RTT TLS en signos con
anti-replay fail-closed medido via
tls_cero_signos) y que C13 siga
no_cumple sin cadena variable ni
psk_ke; la candidata es 0.171-rc1
sobre la spec congelada 0.148-rc1,
catalogo 166 programas y cuenta
25188999 B.

v172: revisa C41 en la salida de
audita (handshake general + cadena/
vigencia/CRL/OCSP combinados en
signos medido via
tls_completa_signos) y que C13 siga
no_cumple sin cadena EC/Ed con
OCSP, cadena variable ni psk_ke;
la candidata es 0.172-rc1 sobre la
spec congelada 0.148-rc1, catalogo
168 programas y cuenta
26568851 B.

v173: revisa C42 y C16 en la salida
de audita --con-despliegue
(endurecimiento bypass compuerta IA
medido via aislamiento_ia: despliegue
uid_servicio dedicado, socket 0660,
arbol 0700, ataques directos EACCES
como uid IA) y que C08..C13 sigan
no_cumple; la candidata es 0.173-rc1
sobre la spec congelada 0.148-rc1,
catalogo 168 programas y cuenta
26568851 B.

v174: revisa C43 en la salida de valida
--publico (antireplay_restauracion:
espejo testigo y guardia cache 0-RTT,
restaurar/borrar/truncar vetan, cola
rota recupera) y que C08..C13 sigan
no_cumple; la candidata es 0.174-rc1
sobre la spec congelada 0.148-rc1,
catalogo 168 programas y cuenta
26568851 B.

v175: revisa C44 en la salida de valida
--publico (cripto_tiempo_constante:
estructural AES/GHASH/escalares/RSA,
vectores diferenciales Ed25519/P-256/
P-384 y timing grueso P-256) y que
C08..C13 sigan no_cumple; la candidata
es 0.175-rc1 sobre la spec congelada
0.148-rc1, catalogo 168 programas y
cuenta 26715681 B.

v176: revisa C45 en la salida de valida
--publico (ecdsa_der_flake: raiz DER
00||magnitud 31 B bit alto, vectores
y 2000 conexiones pareja ECDSA sin
fallos, reproducido antes 4/1329) y
que C08..C13 sigan no_cumple; la
candidata es 0.176-rc1 sobre la spec
congelada 0.148-rc1, catalogo 168
programas y cuenta 26508893 B.

v177: revisa C46 en la salida de valida
(fuzz_adversarial, 124634 casos, 0
discrepancias) y ataca el espejo,
parser, compilador y memoria con
programas hostiles propios; candidata
0.177-rc1 sobre spec 0.148-rc1 con
errata de hashes del espejo/parser.

v178: revisa C47 en la salida de valida
(reproducibilidad_limpia: paquetes
deterministas sin privadas, dos arboles
limpios, catalogo 168 (167 ELF + 1 veto) y
punto fijo byte a byte) y que C08..C13
sigan no_cumple; candidata 0.179-rc1
sobre spec 0.148-rc1, cuenta 26715681 B.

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
