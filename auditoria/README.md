# void v199 — preparacion de auditoria

Bro, esto no es una auditoria externa. Es el
paquete pa' que un auditor que no cree nada
del recibo pueda empezar sin leer miles de
lineas, y la compuerta honesta de que falta
pa' decir 1.0 sin fingir.

## Comandos

```bash
python3 auditoria/audita.py
python3 auditoria/audita.py --publico
python3 auditoria/audita.py --estricto-1.0
python3 confianza/valida.py --publico
python3 auditoria/audita.py --publico --con-despliegue
python3 eco/verifica_v199.py
python3 eco/verifica_v199.py --publico
python3 eco/hace_paquete_auditoria.py
```

- `audita.py` sin modo: arbol del operador.
  Las privadas locales pueden existir, quedan
  excluidas del inventario publico y se exige
  que esten en 0600.
- `--publico`: arbol extraido del zip publico.
  Si aparece una privada, falla.
- `--estricto-1.0`: exit 1 mientras quede un
  bloqueo 1.0. Hoy falla a proposito: void
  todavia no es 1.0.
- `--sin-valida`: solo inventario, manifiesto
  y catalogo; los criterios que mide valida
  quedan `no_verificado_aqui`, no `cumple`.
- `--raiz RUTA`: auditar otro arbol extraido.
- `--con-despliegue`: cierre C14 medido. Corre
  `publico/despliega.py` desde este arbol a un
  temporal (claves propias frescas, signos/ELF
  recompilados, valida completa con las 5
  insignias en la copia) y solo marca C14
  `cumple` si el origen no tenia privadas.
  Sin la bandera, C14 va `no_verificado_aqui`.

Salida: un JSON. `ok_prep` dice si la
preparacion pasa. `listo_para_1_0` es otra
cosa y hoy es falso, con `bloqueos_1_0`
nombrando cada criterio que falta.

## Que mide audita.py en esa corrida

Solo biblioteca estandar de Python. No importa
`voidc` ni `hace_*` y no lee `RECIBO.md`.

1. Inventario del arbol publico: archivos,
   bytes, huella sha256 sobre rutas y hashes
   en orden, conteo de signos, ELF x86-64 y
   ARM64 por `e_machine`, y archivos Python.
2. Escaneo fail-closed de material privado en
   lo incluido: bloque PEM privado real o
   campo `d=` RSA largo detiene la corrida.
   Las privadas se excluyen por nombre y en
   modo operador se les exige 0600.
3. Enlaces simbolicos en el arbol: rechazo.
4. Hashes y tamanos de cada archivo clave de
   `confianza/MANIFIESTO.json`, sin privadas
   en la lista y con los archivos de
   `auditoria/` adentro.
5. `eco/catalogo.eco` contra los signos en
   disco: cada entrada calza en bytes y
   sha256-16.
6. Salvo `--sin-valida`,
   `confianza/valida.py --publico` como proceso
   separado: rotacion epoca 2, firma del
   manifiesto, hashes, cadena
   signos -> grafo -> voidc-auto, rechazos
   fail-closed, punto fijo x86 y las 5
   insignias omitidas declaradas. Con
   `--con-despliegue`, ademas el despliegue
   propio desde este arbol y C14 medido.
7. Criterios 1.0 en `CRITERIOS-1.0.md`, con
   estado por criterio. Lo que esta maquina
   no puede cerrar va `no_cumple`, no se
   maquilla.

## Alcance pa' el auditor

Empieza por `MODELO-AMENAZAS.md`: activos,
fronteras de confianza, atacantes dentro y
fuera de alcance, y que evidencia caza cada
amenaza. Despues `CRITERIOS-1.0.md`: la
compuerta completa con como cerrar cada
bloqueo. El recibo historico sigue en
`RECIBO.md`, pero ningun numero de ahi se
cree sin medirlo: `audita.py`, `valida.py` y
`eco/verifica_v176.py` miden en la corrida.

## Limites honestos

- Preparacion no es auditoria: nadie externo
  ha revisado esto todavia (bloqueo C11).
- Sin credenciales externas no hay proveedor
  IAM real que probar; no se finge (C08).
- ARM nativo: el recibo real de DK
  (Termux Android aarch64) va incorporado
  y solo cuenta C07 cumple medido en la
  corrida que lo verifica contra el
  manifiesto ARM; procedencia de salida
  pegada declarada, no canal aparte.
- Las claves son demo locales sin HSM y la
  autenticidad exige contrastar huella raiz,
  vigente o del manifiesto por canal aparte
  (C10).
- El paquete publico solo no corre las
  insignias IAM/IdP: hacen falta claves
  propias, y desde v134 el despliegue
  reproducible las genera (en v135 tambien
  las de cliente 1/2 del testigo autenticado)
  y recompila los signos en una copia (C14
  cerrado medido desde el zip, no de prosa).
- El ancla v135 autentica clientes y reserva
  el reto, pero sigue en la misma maquina
  sin TPM/HSM (C09): leer la privada de un
  cliente o restaurar la cadena del testigo
  lo derrota.

- v140 suma C16 aislamiento IA/compuerta:
  servicio socket Unix SO_PEERCRED + sandbox;
  cumple solo medido en despliegue con uid IA
  distinto del servicio.
- v141 suma IAM ES256 en signos
  (eco/iam-es256 contra OpenSSL); C08 sigue
  no_cumple: verificar el token de un IdP
  real no es tener Keycloak/tenant.
- v142 suma TLS ECDSA P-256 en signos
  (pareja cliente/servidor 0x0403 contra
  OpenSSL en ambas direcciones); C13 sigue
  no_cumple: falta cobertura TLS general,
  OCSP y firma en tiempo constante.
- v143 suma cadena EC hoja+intermedia+raiz
  con SNI/ALPN, vigencia y CRL EC en signos
  contra OpenSSL; C13 sigue no_cumple:
  falta OCSP, CRL por red/stapling,
  cobertura general y firma ECDSA en tiempo
  constante.
- v144 suma adaptador SCIM 2.0 iam-real/
  listo pa' Entra/Okta con aprobacion
  firmada, PATCH, GET y recibo, probado
  contra referencia local; C08 sigue
  no_cumple sin tenant/credenciales.
- v145 suma paquete ARM determinista pa'
  Termux con corredor fail-closed; C07
  sigue no_cumple sin recibo nativo.
- v146 suma paquete GPU determinista con
  corredor Vulkan fail-closed; C12 sigue
  no_cumple sin dispatch en hardware.
- v147 suma el paquete pa' auditor
  externo determinista en
  `auditoria-externa/`: guia, alcance,
  comandos reproducibles, plantilla de
  hallazgos con severidades, SBOM con
  hashes de cada archivo publico y
  verificador fail-closed sin privadas.
  Es preparacion final y candidata
  congelada pa' revisar; C11 sigue
  no_cumple y 1.0 sigue bloqueado.

- v148 suma candidata estable: spec
  congelada 0.148-rc1 en `estable/` con
  ops 1..83, FORMA, VOID2, huella y
  canonico verificados fail-closed
  contra el compilador real (C17 medido
  en la corrida); no es 1.0, C07..C13
  siguen bloqueando.

- v149 suma ceremonia raiz offline
  verificable en `raiz-offline/`:
  protocolo VOID-ROOT1 con ensayo medido
  (raiz+epoca+2 testigos, Shamir 3-de-5,
  transcripcion encadenada, vetos exit 9);
  C18 cumple solo medido en la corrida y
  C10 sigue no_cumple sin ceremonia real
  offline/HSM del operador.

- v151 suma OCSP local verificable en
  `tls/ocsp.py`: DER estricto solo stdlib,
  good/revoked/unknown RSA y EC firmados
  por la emisora contra OpenSSL, CertID y
  nonce exactos, vetos exit 9; C20 cumple
  solo medido en la corrida.
- v152 suma OCSP stapling TLS 1.3 en
  `tls/stapling.py` y responder delegado
  id-kp-OCSPSigning en `tls/ocsp.py`:
  status_request en ClientHello propio y
  capturado de OpenSSL, Certificate con
  grapada must-staple, handshake real
  s_server -status_file TLS 1.3, vetos
  exit 9; C21 cumple solo medido en la
  corrida.
- v153 suma OCSP stapling en el
  handshake real en signos (pareja
  tls-cliente-ocsp/tls-servidor-ocsp):
  status_request(5), grapada en hoja
  validada en signos antes de CV,
  emisora/delegado, 2020 fail-closed e
  interop OpenSSL ambas direcciones;
  C22 cumple solo medido en la corrida.
- v154 suma OCSP por red en
  `tls/ocsp_red.py`: peticion DER con
  nonce por HTTP POST al responder real
  de OpenSSL en loopback (URL o AIA),
  respuesta validada emisora/delegado
  good/revoked/unknown, vetos exit 9;
  C23 cumple solo medido en la corrida
  y C13 sigue no_cumple sin TLS
  general.
- v155 suma CRL por red en
  `tls/crl_red.py`: CRL DER de openssl
  ca -gencrl/-revoke por HTTP GET en
  loopback (URL o CDP de la hoja), RSA
  y EC, validacion estricta emisor/
  ventana/firma, good/revoked, vetos
  exit 9; C24 cumple solo medido en la
  corrida.
- v156 suma revocacion en el ciclo del
  handshake de signos en
  `tls/revocacion.py`: compuerta previa
  a la pareja v153 con politica
  explicita fail-closed (OCSP stapled
  good y/o CRL fresca, ventana de
  frescura thisUpdate, red caida = veto
  sin degradar), refresco OCSP/CRL por
  red validado antes de escribir
  atomico el conjunto DER del cwd y
  handshake signos completo solo tras
  pasar; vetos exit 9 sin handshake y
  con evidencia objetivo borrada. C25
  cumple solo medido en la corrida y
  C13 sigue no_cumple sin TLS general,
  la descarga no vive dentro del
  proceso signos.

- v150 suma la candidata estable final
  verificable 0.150-rc1 sobre la spec
  congelada 0.148-rc1: matriz final de
  bloqueos C07 a C13 con evidencia, ruta
  de cierre y comando en
  `estable/CANDIDATA.json`, verificada
  por `estable/candidata.py` contra
  catalogo/cuenta, manifiesto v150,
  inventario sin privadas y punto fijo
  x86; C19 cumple solo medido en la
  corrida y `listo_para_1_0` sigue falso.

- v157 suma status_request_v2 en
  `tls/status_v2.py` (extension 17
  ocsp/ocsp_multi, hoja grapada
  status_request(5) e intermedia
  grapada status_request_v2(17) contra
  cada emisora, DER real de openssl
  ocsp, cadena fresca RSA, vetos exit
  9; s_client no lo soporta de forma
  util, declarado) y el recibo ARM
  nativo real de DK incorporado y
  verificado contra el manifiesto ARM.
  C26 y C07 cumplen solo medidos en la
  corrida; bloqueos C08..C13 y C13
  sigue no_cumple sin descarga dentro
  del proceso signos ni TLS general.

- v158 suma descarga de revocacion
  dentro del proceso signos
  `eco/descarga-revocacion` (GET
  /revocacion.crl a 127.0.0.1:18466
  clavado en llave EXTERNA id 158,
  parseo HTTP estricto en signos, DER
  real de OpenSSL byte a byte validado
  good despues, revocada rechazada al
  validar, vetos 2021 con evidencia
  vieja truncada). C27 cumple solo
  medido en la corrida; bloqueos
  C08..C13 y C13 sigue no_cumple sin
  TLS general ni repositorio publico.

- v159 suma negociacion TLS 1.3 general
  verificable (tls/general.py: perfil
  suites/grupos/firmas, SNI/ALPN/PSK/
  GREASE, consistencia cliente-servidor
  y HRR; sinteticos 45/45 y captura real
  OpenSSL por proxy loopback con flujo
  HRR real). C28 cumple solo medido en
  la insignia tls_general; no descifra
  el cable ni es el handshake general en
  signos, C13 sigue no_cumple.

- v160 actualiza la matriz de bloqueos
  C08 a C13 con la evidencia acumulada
  v151 a v159 y la verifica fail-closed
  (estable/matriz.py: ruta de cierre y
  comando concreto por bloqueo, vetos
  exit 9 al maquillar listo_para_1_0,
  cerrar un bloqueo o vaciar la
  matriz). C29 cumple solo medido en
  la insignia matriz_bloqueos de
  valida; ningun bloqueo se cierra.

- v161 suma OCSP por red dentro del
  proceso signos verificable
  (eco/ocsp-red-signos: peticion DER
  preparada del cwd, POST /ocsp a
  127.0.0.1:18467 clavado en llave
  EXTERNA id 161, parseo estricto en
  signos, veto 2022 con evidencia en
  0 B). C30 cumple solo medido en la
  insignia tls_ocsp_red_signos de
  valida contra el responder real de
  OpenSSL; descargar no es confiar y
  C13 sigue no_cumple.


- v162 suma handshake TLS general en
  signos verificable (pareja
  tls-cliente-general/tls-servidor-
  general negocia x25519+secp256r1 y
  RSA-PSS+ECDSA, suite 1303, SNI/ALPN,
  interop OpenSSL ambas direcciones y
  vetos 2023/2015/2016/2001). C31
  cumple solo medido en la insignia
  tls_general_signos de valida; sin
  AES-GCM/secp384r1/HRR declarados y
  C13 sigue no_cumple.

- v163 suma AES-GCM TLS en signos
  verificable (pareja tls-cliente-
  aesgcm/tls-servidor-aesgcm negocia
  suites 1301 AES-128-GCM y 1303
  ChaCha con AES-128 y GHASH en
  signos, preferencia AES, interop
  OpenSSL forzando ambas suites y
  vetos 2023/2004). C32 cumple solo
  medido en la insignia
  tls_aesgcm_signos de valida; sin
  AES-256-GCM/secp384r1/HRR
  declarados y C13 sigue no_cumple.

- v164 suma AES-256-GCM/SHA-384 TLS
  en signos verificable (pareja
  tls-cliente-aes256/tls-servidor-
  aes256 negocia suites 1302
  AES-256-GCM, 1301 AES-128-GCM y
  1303 ChaCha con AES-256/GHASH y
  SHA-384 en signos, preferencia
  AES-256, interop OpenSSL forzando
  1302 en grupo x firma, regresion
  1301/1303 y vetos 2023/2004). C33
  cumple solo medido en la insignia
  tls_aes256_signos de valida; sin
  secp384r1/HRR declarados y C13
  sigue no_cumple.

- v165 suma secp384r1 TLS en signos
  verificable (pareja tls-cliente-
  secp384/tls-servidor-secp384
  negocia grupos x25519/secp256r1/
  secp384r1 con ECDH P-384 en signos,
  preferencia secp384r1, sobre suites
  1302/1301/1303 y firmas RSA-PSS/
  ECDSA, interop OpenSSL forzando
  secp384r1 en suite x firma,
  regresion de grupos y vetos
  2023/2004). C34 cumple solo medido
  en la insignia tls_secp384_signos
  de valida; sin Ed25519/HRR emitido
  declarados y C13 sigue no_cumple.

- v166 suma Ed25519 TLS en signos
  verificable (pareja tls-cliente-
  ed25519/tls-servidor-ed25519 negocia
  firmas RSA-PSS/ECDSA/Ed25519 con
  SHA-512, campo mod 2^255-19, Edwards
  y verificacion estricta en signos,
  preferencia Ed25519, sobre grupos/
  suites de v165, interop OpenSSL
  forzando Ed25519 en suite x grupo,
  regresion RSA/EC y vetos
  2023/2011/2001/2002/2004). C35
  cumple solo medido en la insignia
  tls_ed25519_signos de valida; sin
  HRR emitido declarado y C13 sigue
  no_cumple.

- v167 suma HelloRetryRequest TLS en
  signos verificable (pareja
  tls-cliente-hrr/tls-servidor-hrr:
  cliente ofrece grupos x25519/
  secp256r1/secp384r1 con un solo
  share x25519, servidor emite HRR
  con grupo preferido y cookie,
  transcript message_hash y CH2 con
  unico share pedido, interop OpenSSL
  forzando HRR en ambas direcciones
  y vetos 2023). C36 cumple solo
  medido en la insignia
  tls_hrr_signos de valida; sin
  PSK/KeyUpdate declarados y C13
  sigue no_cumple.

- v168 suma firma OCSP validada dentro
  del proceso signos verificable
  (eco/ocsp-valida-signos lee
  tls-ocsp-descargada.der del cwd y
  valida en signos cadena fijada y
  respuesta OCSP entera de emisora o
  delegado, pipeline v161 descarga ->
  v168 valida y vetos 2024). C37 cumple
  solo medido en la insignia
  tls_ocsp_valida_signos de valida; sin
  PSK/KeyUpdate declarados y C13 sigue
  no_cumple.

- v169 suma PSK externo + KeyUpdate
  TLS en signos verificable (pareja
  tls-cliente-psk/tls-servidor-psk en
  127.0.0.1:18474, PSK externo 32 B de
  tls-psk.bin del cwd, identidad
  void-psk-169, solo psk_dhe_ke,
  binder ext, sin Certificate/CV con
  PSK, KeyUpdate pedido/respuesta con
  rotacion traffic upd, interop
  OpenSSL s_client -psk y s_server
  -nocert -psk y vetos 2025). C38
  cumple solo medido en la insignia
  tls_psk_signos de valida; sin
  reanudacion/NST propio, 0-RTT,
  psk_ke declarados y C13 sigue
  no_cumple.

- v170 suma reanudacion/NST propio
  TLS en signos verificable (pareja
  tls-cliente-reanuda/tls-servidor-
  reanuda en 127.0.0.1:18475, NST
  sellado de 85 B, PSK de RMS
  resumption+nonce, ticket/PSK en
  tls-ticket.bin, binder res binder,
  solo psk_dhe_ke, sin Certificate/
  CV al reanudar, rotacion, interop
  OpenSSL s_client sess_out/sess_in
  Reused y cliente void contra
  s_server -naccept y vetos 2026).
  C39 cumple solo medido en la
  insignia tls_reanuda_signos de
  valida; sin 0-RTT, psk_ke
  declarados y C13 sigue no_cumple.

- v171 suma 0-RTT TLS en signos con
  anti-replay fail-closed
  verificable (pareja
  tls-cliente-cero/tls-servidor-cero
  en 127.0.0.1:18476, NST early_data
  max 1024, VOID171, registro early
  c e traffic, EOED early, cache
  persistente flock/fsync/relectura,
  interop OpenSSL s_client
  -early_data y cliente void contra
  s_server -max_early_data
  -early_data y vetos 2027). C40
  cumple solo medido en la insignia
  tls_cero_signos de valida; sin
  cadena variable, psk_ke
  declarados y C13 sigue no_cumple.

- v172 suma handshake general +
  cadena/vigencia/CRL/OCSP
  combinados en signos verificable
  (pareja tls-cliente-completa/
  tls-servidor-completa en
  127.0.0.1:18477, suites
  1302/1301/1303, grupos x25519/
  secp256r1/secp384r1,
  status_request en el CH general,
  cadena hoja+intermedia+raiz
  fijada, vigencia pared, CRL del
  cwd, OCSP grapado good antes de
  CertificateVerify, interop
  OpenSSL forzando suites/grupos y
  vetos 2015/2016/2017/2018/2019/
  2020/2028). C41 cumple solo
  medido en la insignia
  tls_completa_signos de valida;
  sin cadena EC/Ed con OCSP, cadena
  variable, psk_ke declarados y C13
  sigue no_cumple.

- v173 suma endurecimiento bypass
  compuerta IA verificable: despliegue
  politica/despliega_servicio.py con
  config v2, uid_servicio dedicado
  distinto del uid IA, socket solo
  0660 grupo gid_ia, arbol servicio
  0700, compilador/signos 0700,
  config/politica/publica 0600 y
  hashes de despliegue; supervisor
  root minimo que no lee politica ni
  cliente e hijo uid_servicio que
  atiende la compuerta. C42 cumple
  solo medido en el despliegue con
  20 ataques directos EACCES como uid
  IA y arranques malos exit 9; C16
  actualizado a ese despliegue y
  C08..C13 siguen no_cumple.

- v174 suma endurecimiento anti-replay
  persistente verificable: testigo con
  espejo de cabeza en dir separado y
  guardia tls/antireplay.py de la cache
  0-RTT con espejo de prefijo contra
  restauracion, borrado, snapshots y
  caidas de escritura. C43 cumple solo
  medido en antireplay_restauracion de
  valida en ambas corridas; restaurar
  ambos lados al mismo snapshot sigue
  indetectable en la misma maquina y
  C08..C13 siguen no_cumple.

- v175 suma endurecimiento cripto
  tiempo constante verificable: AES
  S-box aritmetica, GHASH/comparaciones
  por mascara, escalares siempre operan
  y eligen, RSA sin ventana por d ni
  filas cero saltadas. C44 cumple solo
  medido en cripto_tiempo_constante de
  valida en ambas corridas; sin prueba
  formal de canal lateral y C08..C13
  siguen no_cumple.

- v176 suma endurecimiento flake
  ECDSA 2002 verificable: DER minimo
  completo en toda rama CV ECDSA,
  raiz 00||magnitud 31 B bit alto
  rechazado, reproducido antes 4/1329.
  C45 cumple solo medido en
  ecdsa_der_flake de valida en ambas
  corridas con 2000 conexiones sin
  fallos; C08..C13 siguen no_cumple.

- v177 suma endurecimiento fuzz
  adversarial verificable: espejo
  void_ia exacto, mutaciones,
  memoria borde y JSON estricto.
  C46 cumple solo medido en
  fuzz_adversarial de valida en ambas
  corridas con 124634 casos y 0
  discrepancias; C08..C13 siguen
  no_cumple.

- v178 suma endurecimiento
  reproducibilidad entorno limpio
  verificable: paquetes deterministas
  sin privadas, dos arboles limpios,
  catalogo 168 (167 ELF + 1 veto) y punto
  fijo byte a byte. C47 cumple solo
  medido en reproducibilidad_limpia
  de valida en ambas corridas;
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
v182 integracion bloqueos auditor X01-X06: matriz 63 filas, C51 solo medido en valida, X07 benchmark UNVERIFIED, candidata 0.182-rc1, C08..C13 siguen no_cumple. VERIFICACION v182 OK
