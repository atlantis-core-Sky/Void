# void — criterios 1.0

Estado v205: compuerta historica v182, criterios medidos hasta C74 v205; listo_para_1_0=false.

Compuerta de v182. `listo_para_1_0` solo es
verdadero cuando todo criterio bloqueante
esta en `cumple` medido en una corrida, no
declarado en prosa. Hoy no: quedan bloqueos
y `auditoria/audita.py --estricto-1.0` sale 1
a proposito. Bajar un criterio pa' pasar la
compuerta es trampa; cerrarlo es trabajo con
recibo.

## Cumplen, medidos

- C01 paquete publico sin claves privadas.
  Escaneo fail-closed de lo incluido,
  privadas excluidas por nombre y contenido.
  Evidencia: `audita.py`, `verifica_v137.py`
  sobre el zip extraido.
- C02 manifiesto firmado y rotacion vigente.
  Cadena desde la huella raiz, epoca 2
  vigente, epocas anteriores revocadas.
  Evidencia: `confianza/valida.py --publico`.
- C03 punto fijo x86 voidc-auto byte a byte.
  El compilador en void se recompila a si
  mismo. Evidencia: `valida.py --publico` y
  `verifica_v137.py`.
- C04 rechazos fail-closed huella y llaves.
  Signos invalidos, huella alterada, basura
  al compilador y efecto sin su llave no
  compilan ni tocan el centinela.
  Evidencia: `valida.py --publico`.
- C05 catalogo contra signos en disco. Cada
  entrada de `eco/catalogo.eco` calza en
  bytes y sha256-16. Evidencia: `audita.py`.
- C06 punto fijo ARM gen1=gen2=gen3 en
  simulador. No bloquea por si solo; lo
  mide `eco/verifica_v161.py`, no
  `audita.py`.
- C07 ARM nativo en hardware real. v145
  deja el paquete determinista
  void-arm-v145.zip con manifiesto y
  corredor fail-closed, y en v157 el
  recibo real de DK quedo
  incorporado en
  `arm-nativo/RECIBO-ARM-GEOVANY.json`:
  corrida en Termux en su telefono
  Android aarch64 el 24 dic 2026 20:53
  CST, nativo=true sin ejecutor, los 6
  hashes exactos contra
  `MANIFIESTO-ARM.json`, fib 75025, demo
  IAM exacta y compilado en sitio 424 B
  exacto. Procedencia honesta: salida
  exacta de corre-arm.py pegada por
  DK, no un archivo devuelto por
  canal aparte ni firma del telefono.
  Solo cuenta `cumple` medido en la
  corrida que lo verifica contra el
  manifiesto (insignia arm_nativo via
  valida --publico o
  `arm-nativo/verifica-recibo.py`); sin
  esa verificacion va
  `no_verificado_aqui`. Sale de los
  bloqueos: quedan C08 a C13.
- C14 insignias IAM/IdP desde paquete
  publico. Cerrado en v134 medido, no
  declarado: `publico/despliega.py DESTINO`
  desde el arbol extraido sin privadas genera
  claves propias frescas (aprobador, IdP,
  testigo y clientes 1/2, TLS, manifiesto
  raiz+vigente),
  recompila signos/ELF x86 y ARM64 que fijan
  esas publicas, crea la cadena propia epoca
  1 en la copia y corre `valida.py` completo
  ahi con las 5 insignias. Solo cuenta
  `cumple` en la corrida que lo prueba:
  `audita.py --publico --con-despliegue`
  sobre el extraido o `eco/verifica_v137.py`;
  sin despliegue, `audita.py` lo deja
  `no_verificado_aqui`. Las privadas del
  despliegue quedan 0600 en la copia y nunca
  entran al zip ni al manifiesto.
- C16 aislamiento IA/compuerta servicio
  endurecido. Despliegue
  politica/despliega_servicio.py con config
  v2, uid_servicio dedicado distinto de todo
  uid IA, socket solo 0660 grupo gid_ia con
  identidad SO_PEERCRED mapeada a agente,
  arbol servicio 0700, compilador/signos
  0700, config/politica/publica 0600 y
  hashes de despliegue; supervisor root
  minimo que no lee politica ni cliente e
  hijo uid_servicio que atiende la
  compuerta, sin accion compila (ELF nunca
  sale) y sandbox bubblewrap+seccomp sin
  arbol del operador ni privadas. Solo
  cuenta `cumple` medido en ese despliegue;
  misma cuenta, bundle legible o sin bwrap
  va `no_verificado_aqui`.
- C15 politica externa de capacidades IA.
  La llave declarada en el grafo no autoriza:
  el operador firma la politica fuera del
  programa y politica/compuerta.py veta exit 7
  capacidad/destino/agente no otorgado sin
  tocar la salida. Solo cuenta `cumple`
  medido en despliegue con valida completa
  (clave fresca propia) o verifica_v136;
  en audita sin despliegue va
  `no_verificado_aqui`.

- C17 spec congelada candidata estable.
  v148 congela la spec 0.148-rc1 en
  `estable/SPEC-CONGELADA.json`: ops
  1..83 con signo, FORMA 1/2/3, VOID2,
  huella, canonico y llaves, con hashes
  de los archivos de spec. Solo cuenta
  `cumple` medido en la corrida que corre
  `estable/congela.py` (via valida
  --publico en audita); descongelar sin
  version nueva sale 9. Candidata estable
  no es 1.0.

- C18 ceremonia raiz offline verificable.
  v149 deja el protocolo VOID-ROOT1 en
  `raiz-offline/ceremonia.py`: ensayo con
  raiz+epoca+2 testigos frescos, delegacion
  firmada, reparto Shamir 3-de-5 y
  transcripcion encadenada verificada
  contra huella de canal aparte, con vetos
  exit 9. Solo cuenta `cumple` medido en
  la corrida que corre la insignia
  raiz_offline via valida --publico; sin
  valida va `no_verificado_aqui`. El ensayo
  no cierra C10.


- C19 candidata estable final verificable.
  v150 deja la candidata (hoy 0.160-rc1) sobre
  la spec congelada 0.148-rc1 en
  `estable/CANDIDATA.json` con la matriz
  final de bloqueos C08 a C13 (evidencia,
  ruta de cierre y comando por bloqueo,
  todos `no_cumple`; C07 salio en v157
  con el recibo ARM nativo) y
  `estable/candidata.py` la verifica
  contra el arbol: spec congelada
  intacta (su lista de bloqueos es la
  foto historica v148 con C07 abierto),
  catalogo/cuenta, manifiesto v160,
  inventario sin privadas y punto fijo
  x86. Solo cuenta `cumple` medido en
  la corrida que corre la insignia
  candidata_final via valida --publico;
  sin valida va `no_verificado_aqui`.
  Candidata final no es 1.0 y no cierra
  ningun bloqueo C08 a C13.

- C20 OCSP local verificable.
  v151 deja `tls/ocsp.py`: validador DER
  estricto solo stdlib de una respuesta
  OCSP ya obtenida, firmada directamente
  por la emisora RSA-2048/SHA-256 o ECDSA
  P-256/SHA-256, con CertID exacto contra
  hoja+emisora, good/revoked/unknown,
  thisUpdate/nextUpdate/producedAt contra
  reloj de pared, extensiones criticas
  desconocidas rechazadas y nonce exacta
  si se exige. Solo cuenta `cumple`
  medido en la corrida que corre la
  insignia tls_ocsp via valida --publico
  (OpenSSL real, claves frescas); sin
  valida va `no_verificado_aqui`. Es
  validacion DER local; red y signos se
  miden aparte y no cierra C13.

- C21 OCSP stapling TLS 1.3 verificable.
  v152 deja `tls/stapling.py` y el
  responder delegado en `tls/ocsp.py`:
  status_request(5) en ClientHello
  TLS 1.3 propio y capturado de OpenSSL
  s_client, Certificate con la respuesta
  grapada en la hoja (emisora o delegado
  id-kp-OCSPSigning, must-staple) y
  handshake real s_server -status_file +
  s_client -status TLS 1.3 con el mismo
  DER, vetos exit 9. Solo cuenta
  `cumple` medido en la corrida que
  corre la insignia tls_stapling via
  valida --publico (OpenSSL real, claves
  frescas); sin valida va
  `no_verificado_aqui`. Signos y red se
  miden aparte: no cierra C13.

- C22 OCSP stapling en handshake de
  signos verificable. v153 deja la
  pareja tls-cliente-ocsp y
  tls-servidor-ocsp: status_request(5),
  grapada en la hoja validada en signos
  antes de CertificateVerify/aplicacion
  (CertID SHA-1/SHA-256, good, tiempos
  contra pared, firma de emisora o
  delegado id-kp-OCSPSigning, 2020
  fail-closed) e interop OpenSSL en
  ambas direcciones. Solo cuenta
  `cumple` medido en la corrida que
  corre la insignia tls_ocsp_signos via
  valida --publico (cadena fresca); sin
  valida va `no_verificado_aqui`.
  status_request_v2 se mide aparte
  (C26): no cierra C13.

- C23 OCSP por red verificable. v154
  deja `tls/ocsp_red.py`: construye el
  OCSPRequest DER (CertID SHA-256/SHA-1,
  nonce de 16 B de azar) y lo manda por
  HTTP/1.1 POST al destino clavado por
  URL explicita o por la unica URI OCSP
  del AIA de la hoja, sin
  redirecciones, Content-Type exacto,
  cuerpo por Content-Length o chunked
  estricto con tope y plazo duro; la
  respuesta se valida con `tls/ocsp.py`
  (emisora o delegado
  id-kp-OCSPSigning, good/revoked/
  unknown, vigencia, nonce exacta,
  mismo hash pedido), exit 9 si algo no
  calza. Solo cuenta `cumple` medido en
  la corrida que corre la insignia
  tls_ocsp_red via valida --publico
  (responder real de OpenSSL en
  loopback, claves frescas); sin valida
  va `no_verificado_aqui`. Responder
  medido en loopback, no publico de
  produccion; CRL por red y
  status_request_v2 se miden aparte
  (C24/C26): no cierra C13.

- C24 CRL por red verificable. v155
  deja `tls/crl_red.py`: descarga la CRL
  DER por HTTP/1.1 GET
  application/pkix-crl del destino
  clavado por URL explicita o por la
  unica URI del CRL Distribution Points
  de la hoja, sin redirecciones,
  Content-Type exacto, cuerpo por
  Content-Length o chunked estricto con
  tope y plazo duro; la CRL se valida
  estricta (CertificateList v2, emisor
  exacto, thisUpdate/nextUpdate
  obligatorio contra reloj, firma
  RSA-2048/SHA-256 o ECDSA P-256/SHA-256
  de la emisora, criticas desconocidas
  rechazadas, good/revoked), exit 9 si
  algo no calza. Solo cuenta `cumple`
  medido en la corrida que corre la
  insignia tls_crl_red via valida
  --publico (openssl ca -gencrl/-revoke
  real en loopback, claves frescas RSA
  y EC); sin valida va
  `no_verificado_aqui`. CRL medida en
  loopback, no publica de produccion;
  sin status_request_v2, sin delta ni
  IDP particionado, compuerta previa al
  handshake medida aparte (C25): no
  cierra C13.

- C25 revocacion en el ciclo del
  handshake de signos verificable. v156
  deja `tls/revocacion.py`: compuerta
  previa a la pareja signos v153 con
  politica explicita fail-closed
  (`--politica ocsp|crl|ambas` exige OCSP
  stapled good y/o CRL fresca, ventana
  maxima de frescura thisUpdate
  declarada por evidencia, red caida =
  veto sin degradar a cache ni a
  evidencia vieja). Refresca por red con
  `tls/ocsp_red.py` (sin nonce, pa'
  grapada) y/o `tls/crl_red.py` (CRL de
  la hoja y de la intermedia), valida
  good y frescura antes de escribir
  atomico el conjunto DER que consume el
  handshake en el cwd
  (tls-ocsp.der del servidor,
  tls-crl-ocsp-hoja/intermedia.der del
  cliente) y solo entonces permite el
  handshake; evidencia vieja dentro de
  nextUpdate pero fuera de la ventana de
  politica veta igual. Veto exit 9 sin
  handshake y con la evidencia objetivo
  borrada, sin conjunto parcial. Solo
  cuenta `cumple` medido en la corrida
  que corre la insignia tls_revocacion
  via valida --publico (OpenSSL real,
  claves frescas, handshake signos
  completo tras la compuerta); sin
  valida va `no_verificado_aqui`. La
  descarga CRL en signos medida aparte
  (C27), sin nonce pedido ni responder
  publico, status_request_v2 medido
  aparte (C26): no cierra C13.

- C26 status_request_v2 verificable.
  v157 deja `tls/status_v2.py`: extension
  cliente status_request_v2(17) RFC 6961
  en ClientHello TLS 1.3 con items
  ocsp(1)/ocsp_multi(2), responder_id_list
  y request_extensions estrictos, y
  mensaje Certificate con la hoja grapada
  status_request(5) y la intermedia
  grapada status_request_v2(17)
  ocsp_multi segun lo pedido, cada
  OCSPResponse validado con
  `tls/ocsp.py` contra su certificado y
  su emisora (emisora o delegado
  id-kp-OCSPSigning, good/revoked,
  vigencia, must-staple en ambas). Vetos
  exit 9: no pedido pero grapado, pedido
  y ausente, duplicado, certificado
  equivocado, status_type desconocido,
  lista vacia/malformada, truncado,
  basura, revoked con exige-good y
  hoja/intermedia ajenas. Solo cuenta
  `cumple` medido en la corrida que corre
  la insignia tls_status_v2 via valida
  --publico (cadena fresca
  hoja+intermedia+raiz RSA, respuestas
  DER reales de openssl ocsp;
  ClientHello/Certificate construidos
  con el modulo porque OpenSSL s_client
  no soporta status_request_v2 de forma
  util, declarado); sin valida va
  `no_verificado_aqui`. Descarga CRL
  en signos medida aparte (C27), sin
  suites generales, HRR/PSK/KeyUpdate,
  cadena variable, rotacion produccion,
  ECDSA tiempo constante ni responder
  publico: no cierra C13.

- C27 descarga de revocacion dentro del
  proceso signos verificable.
  v158 deja `eco/descarga-revocacion`:
  HTTP/1.1 GET /revocacion.crl contra
  127.0.0.1:18466 clavado en la llave
  EXTERNA id 158 con archivo.escribir,
  parseo estricto en signos (200 exacto,
  Content-Type application/pkix-crl
  exacto, Content-Length 1..65536, sin
  chunked/redireccion/duplicadas, total
  exacto con EOF) y escritura del DER
  en tls-crl-descargada.der solo si
  todo calza; evidencia vieja truncada
  al arrancar y vetos [0, 2021] exit 9
  con el archivo en 0 B. Solo cuenta
  `cumple` medido en la corrida que
  corre la insignia tls_descarga_signos
  via valida --publico (CRL real de
  OpenSSL en loopback byte-identica y
  validada good despues con
  tls/crl_red.py, revocada descargada
  pero rechazada al validar, vetos 404/
  redireccion/content-type/truncado/
  enorme/basura/chunked/puerto
  cerrado); sin valida va
  `no_verificado_aqui`. Destino
  loopback, no repositorio publico,
  HTTP sin TLS porque la firma CRL
  manda, sin validar firma dentro de
  signos ni OCSP por red en signos: no
  cierra C13.

- C28 negociacion TLS 1.3 general
  verificable. v159 deja
  `tls/general.py`: parsea y valida
  ClientHello, ServerHello,
  HelloRetryRequest y
  EncryptedExtensions ya descifrado
  contra el perfil declarado suites
  1301/1302/1303, grupos x25519/
  secp256r1/secp384r1 y firmas 0403/
  0804/0807, con SNI/ALPN/PSK/GREASE,
  extensiones duplicadas o en mensaje
  equivocado vetadas y consistencia
  cliente-servidor (suite y grupo
  elegidos ofrecidos, ALPN elegido
  ofrecido, cookie HRR repetida byte a
  byte, un solo HRR). Solo cuenta
  `cumple` medido en la corrida que
  corre la insignia tls_general via
  valida --publico (sinteticos 45/45 y
  captura real OpenSSL por proxy
  loopback AES-256/secp384, ChaCha/
  x25519, AES-128/secp256 y flujo HRR
  real x25519 a secp384r1, ALPN void/1;
  ClientHello real vetado en estricta
  por extras); sin valida va
  `no_verificado_aqui`. No descifra el
  cable ni verifica Certificate/
  Finished y no es el handshake general
  en signos: no cierra C13.

- C29 matriz de bloqueos 1.0 actualizada
  verificable. v160 deja
  `estable/matriz.py`: la candidata
  0.171-rc1 trae C08 a C13 `no_cumple`
  con la evidencia acumulada v151 a
  v171 (OCSP local, stapling, stapling
  en signos, OCSP por red, CRL por red,
  revocacion en el ciclo,
  status_request_v2, descarga CRL
  dentro de signos, negociacion TLS
  1.3 general, OCSP por red dentro de
  signos, handshake general, AES-GCM,
  AES-256-GCM/SHA-384, secp384r1,
  Ed25519, HelloRetryRequest, firma
  OCSP dentro del proceso signos y
  PSK externo + KeyUpdate en signos,
  reanudacion/NST propio en signos y
  0-RTT en signos),
  ruta de cierre y
  comando
  concreto por bloqueo, y los archivos
  de evidencia citados existen en el
  arbol. Maquillar `listo_para_1_0`,
  cerrar un bloqueo, vaciar o reordenar
  la matriz o borrar evidencia, ruta o
  comando sale 9 fail-closed. Solo
  cuenta `cumple` medido en la corrida
  que corre la insignia matriz_bloqueos
  via valida --publico (vetos de
  maquillaje en temporal); sin valida va
  `no_verificado_aqui`. Actualizar la
  matriz no cierra ningun bloqueo
  C08 a C13 ni declara 1.0.

- C30 OCSP por red dentro del proceso
  signos verificable. v161 deja
  `eco/ocsp-red-signos`: lee la peticion
  OCSPRequest DER preparada por el
  operador/compuerta en
  tls-ocsp-peticion.der del cwd con
  archivo.leer (1..65536 B, abre 0x30),
  HTTP/1.1 POST /ocsp contra
  127.0.0.1:18467 clavado en la llave
  EXTERNA id 161 con Content-Type
  application/ocsp-request y
  Content-Length exacto, parseo
  estricto en signos (200 exacto en
  HTTP/1.0 o 1.1, Content-Type
  application/ocsp-response exacto,
  Content-Length 1..65536, sin
  chunked/redireccion/duplicadas,
  total exacto con EOF) y escritura
  del DER en tls-ocsp-descargada.der
  solo si todo calza; evidencia vieja
  truncada al arrancar y vetos
  [0, 2022] exit 9 con el archivo en
  0 B. Solo cuenta `cumple` medido en
  la corrida que corre la insignia
  tls_ocsp_red_signos via valida
  --publico (responder real de OpenSSL
  en loopback, respuesta byte-identica
  validada good despues con
  tls/ocsp.py, revoked descargada pero
  rechazada al validar, vetos 404/
  redireccion/content-type/truncado/
  enorme/basura/chunked/puerto
  cerrado/peticion ausente/no-DER/
  enorme); sin valida va
  `no_verificado_aqui`. Destino
  loopback clavado, peticion preparada
  fuera, HTTP sin TLS porque la firma
  OCSP manda, sin validar firma dentro
  de signos ni plazo de lectura: no
  cierra C13.

- C31 handshake TLS general en signos
  verificable. v162 deja la pareja
  eco/tls-cliente-general y
  eco/tls-servidor-general negociando
  grupos x25519/secp256r1 (ECDH P-256
  en signos) y firmas RSA-PSS/ECDSA
  P-256, suite 1303 declarada, SNI/
  ALPN, medido en la insignia
  tls_general_signos de valida en
  ambas corridas con interop OpenSSL
  forzando grupo x firma y vetos
  2023/2015/2016/2001. Cumple solo
  medido; sin AES-GCM/secp384r1/HRR
  en esa pareja y C13 sigue no_cumple.

- C32 AES-GCM TLS en signos verificable.
  v163 deja la pareja
  eco/tls-cliente-aesgcm y
  eco/tls-servidor-aesgcm negociando
  suites TLS_AES_128_GCM_SHA256
  (0x1301) y TLS_CHACHA20_POLY1305_
  SHA256 (0x1303) con preferencia
  declarada por AES-128-GCM, AES-128
  y GHASH en signos, HKDF-SHA256 y
  record layer despachando por suite
  en corrida, sobre grupos/firmas/
  SNI/ALPN de v162, medido en la
  insignia tls_aesgcm_signos de valida
  en ambas corridas con interop
  OpenSSL forzando ambas suites y
  vetos 2023/2015/2016/2001/2004.
  Cumple solo medido; sin AES-256-
  GCM/SHA384, secp384r1, HRR emitido,
  PSK ni KeyUpdate, AES/GHASH sin
  tiempo constante y C13 sigue
  no_cumple.

- C33 AES-256-GCM/SHA-384 TLS en signos
  verificable. v164 deja la pareja
  eco/tls-cliente-aes256 y
  eco/tls-servidor-aes256 negociando
  suites TLS_AES_256_GCM_SHA384
  (0x1302), TLS_AES_128_GCM_SHA256
  (0x1301) y TLS_CHACHA20_POLY1305_
  SHA256 (0x1303) con preferencia
  declarada por AES-256-GCM, AES-256
  (llave 32 B, Nk=8, 14 rondas) y
  GHASH en signos, HKDF/HMAC/
  transcript/Finished SHA-384 de 48 B
  en signos con 1302 (llave registro
  32 B, iv 12 B) y SHA-256 de 32 B con
  1301/1303, sobre grupos/firmas/
  SNI/ALPN de v162, medido en la
  insignia tls_aes256_signos de valida
  en ambas corridas con interop
  OpenSSL forzando 1302 en grupo x
  firma, regresion 1301/1303 y vetos
  suite no ofrecida/duplicada/no
  soportada, SNI/ALPN, cert ajeno, HRR
  y tag alterado 2023/2015/2016/2001/
  2004. Cumple solo medido; sin
  secp384r1, Ed25519, HRR emitido,
  PSK, KeyUpdate ni 0-RTT, cert unico
  sin cadena/vigencia/CRL/OCSP
  combinados en esta pareja, loopback,
  cripto sin tiempo constante y C13
  sigue no_cumple.

- C34 secp384r1 TLS en signos
  verificable. v165 deja la pareja
  eco/tls-cliente-secp384 y
  eco/tls-servidor-secp384 negociando
  grupos x25519 (0x001d), secp256r1
  (0x0017) y secp384r1 (0x0018) con
  los tres key_share ofrecidos y
  preferencia declarada del servidor
  secp384r1, ECDH P-384 en signos con
  punto del par validado en la curva
  y compartido de 48 B al HKDF de la
  suite, sobre suites/firmas/SNI/ALPN
  de v164, medido en la insignia
  tls_secp384_signos de valida en
  ambas corridas con interop OpenSSL
  forzando secp384r1 en suite x firma,
  regresion x25519/secp256r1 y vetos
  grupo no soportado/no ofrecido,
  share duplicado, punto fuera de
  curva, suite, SNI/ALPN, cert ajeno,
  HRR y tag alterado 2023/2015/2016/
  2001/2004. Cumple solo medido; sin
  Ed25519, HRR emitido, PSK, KeyUpdate
  ni 0-RTT, cert unico sin cadena/
  vigencia/CRL/OCSP combinados en
  esta pareja, loopback, cripto sin
  tiempo constante y C13 sigue
  no_cumple.

- C35 Ed25519 TLS en signos
  verificable. v166 deja la pareja
  eco/tls-cliente-ed25519 y
  eco/tls-servidor-ed25519 negociando
  firmas rsa_pss_rsae_sha256 (0x0804),
  ecdsa_secp256r1_sha256 (0x0403) y
  ed25519 (0x0807) con preferencia
  declarada Ed25519, SHA-512, campo
  mod 2^255-19, punto Edwards y
  verificacion estricta [S]B =
  R + [H(R||A||M)]A con S < L,
  codificaciones canonicas y veto de
  orden chico en signos, servidor que
  lee la clave Ed25519 PKCS#8 del cwd,
  deriva la publica en signos y exige
  calce con el cert antes de escuchar
  o veto 2011, sobre grupos/suites/
  SNI/ALPN de v165, medido en la
  insignia tls_ed25519_signos de
  valida en ambas corridas con interop
  OpenSSL forzando Ed25519 en suite x
  grupo, regresion RSA/EC y vetos
  firma no soportada/no ofrecida,
  grupo/suite heredados, SNI/ALPN,
  cert ajeno, CV alterada, clave Ed
  ajena/malformada, HRR y tag alterado
  2023/2015/2016/2001/2002/2011/2004.
  Cumple solo medido; sin HRR
  emitido, PSK, KeyUpdate ni 0-RTT,
  cert unico sin cadena/vigencia/CRL/
  OCSP combinados en esta pareja,
  loopback, cripto sin tiempo
  constante y C13 sigue no_cumple.

- C36 HelloRetryRequest TLS en signos
  verificable. v167 deja la pareja
  eco/tls-cliente-hrr y
  eco/tls-servidor-hrr: el cliente
  ofrece grupos x25519/secp256r1/
  secp384r1 con un solo key_share
  x25519, el servidor prefiere
  secp384r1 sobre secp256r1 sobre
  x25519 y emite HRR real con random
  magico, grupo pedido y cookie de
  32 B de azar si el preferido esta
  ofrecido sin share, el transcript
  pasa a message_hash de CH1, HRR y
  CH2 con unico share pedido y cookie
  exacta, sobre grupos/suites/firmas/
  SNI/ALPN de v166, medido en la
  insignia tls_hrr_signos de valida
  en ambas corridas con proxy
  void-void que captura HRR, cookie y
  CH2, interop OpenSSL s_client
  forzando HRR secp384 con cookie y
  s_server forzando HRR secp384/
  secp256 sin cookie como emite
  OpenSSL, directo x25519 y vetos
  segundo HRR, cookie alterada/
  ausente/duplicada, grupo ya con
  share o no ofrecido, share extra o
  de grupo distinto y ServerHello con
  suite o grupo distinto 2023.
  Cumple solo medido; sin PSK,
  KeyUpdate ni 0-RTT, cert unico sin
  cadena/vigencia/CRL/OCSP
  combinados en esta pareja,
  loopback, cripto sin tiempo
  constante y C13 sigue no_cumple.

## Bloquean 1.0, no cumplen todavia

- C08 proveedor IAM real Keycloak/Entra/Okta.
  V141 verifica en signos el JWT ES256 de un
  IdP real contra OpenSSL y v144 suma el
  adaptador SCIM 2.0 iam-real/scim.py listo
  pa' Entra/Okta: propuesta, aprobacion y
  politica firmadas, GET, reserva anti-replay,
  PATCH real, GET verificado y recibo
  firmado, probado contra la referencia local
  iam-real/servidor_referencia.py (subset
  RFC 7644 declarado). Avance real, pero sin
  tenant ni credenciales externas no se finge
  proveedor; la referencia local tampoco lo
  es. Cierre: tenant o Keycloak real con
  credenciales del operador y el mismo flujo
  completo contra el.
- C09 ancla monotona otra maquina/TPM/HSM.
  El testigo-ancla v135 autentica clientes
  con firma RSA en signos y reserva el reto
  atomicamente (hallazgos GPT de v131
  cerrados), pero vive en la misma maquina;
  restaurar tambien su cadena o leer la
  privada de un cliente derrota el
  anti-replay. Cierre: testigo fuera del
  snapshot o TPM/HSM.
- C10 claves de produccion raiz offline/HSM.
  v149 deja la ceremonia VOID-ROOT1
  verificable con ensayo medido (C18),
  pero la raiz de produccion sigue sin
  generarse offline: privadas demo locales
  0600 sin HSM y autenticidad exige huella
  por canal aparte. Cierre: ceremonia real
  offline (partes separadas, privada
  completa destruida, huella publicada por
  canal aparte, epoca firmada como
  vigente) o HSM.
- C11 auditoria externa independiente. v147
  deja el paquete auditor determinista con
  guia, alcance, modelo de amenazas,
  comandos reproducibles, plantilla de
  hallazgos, SBOM de hashes y verificador
  fail-closed, pero es preparacion y
  compuerta, no auditoria de un tercero.
  Cierre: auditor externo con este paquete
  y hallazgos cerrados.
- C12 kernel GPU real ejecutado. v146 deja
  paquete determinista void-gpu-v146.zip con
  kernels SPIR-V/PTX emitidos por void,
  manifiesto de hashes y corredor Vulkan
  fail-closed (rechaza CPU/software, simulado
  declarado gpu_real=false), pero aqui sin
  GPU ningun kernel corrio en hardware real.
  Cierre: recibo-gpu.json gpu_real=true de
  Iris Xe/Adreno real con hashes que calcen
  el manifiesto y resultados exactos.
- C13 TLS de produccion cadena/SNI/ALPN.
  v139 mide cadena hoja+intermedia+raiz fijada,
  SNI void.local y ALPN void/1 negociados,
  vigencia contra reloj de pared (2018) y
  revocacion CRL DER en signos (2019) contra
  OpenSSL, v142 suma CertificateVerify
  ECDSA P-256 0x0403 cliente/servidor en
  signos con interop OpenSSL en ambas
  direcciones, y v143 suma cadena EC
  hoja+intermedia+raiz con SNI/ALPN,
  vigencia y CRL EC en signos, v151
  suma validacion OCSP DER local
  (tls/ocsp.py, C20) y v152 suma
  stapling TLS 1.3 con responder
  delegado (tls/stapling.py, C21) y v153
  stapling en el handshake real en
  signos (C22), v154 OCSP por red
  (tls/ocsp_red.py, C23) contra el
  responder real de OpenSSL en
  loopback, v155 CRL por red
  (tls/crl_red.py, C24) contra openssl
  ca -gencrl/-revoke en loopback y v156
  revocacion en el ciclo del handshake
  (tls/revocacion.py, C25: compuerta
  previa con politica fail-closed,
  refresco OCSP/CRL validado y conjunto
  DER atomico antes del handshake signos
  completo) y v157 suma
  status_request_v2 (tls/status_v2.py,
  C26: extension 17 ocsp/ocsp_multi,
  hoja grapada status_request(5) e
  intermedia grapada
  status_request_v2(17) contra cada

- C37 firma OCSP dentro del proceso
  signos verificable. v168 deja el
  programa eco/ocsp-valida-signos: lee
  tls-ocsp-descargada.der del cwd con
  archivo.leer y valida en signos, sin
  Python ni compuerta externa, la
  cadena hoja+intermedia+raiz fijada
  en el grafo y la respuesta OCSP
  entera (CertID SHA-1/SHA-256, good,
  tiempos contra pared con llave
  tiempo, firma RSA de la emisora o de
  un delegado id-kp-OCSPSigning,
  responderID byName/byKey, nonce no
  pedido veta), medido en la insignia
  tls_ocsp_valida_signos de valida en
  ambas corridas con cadena fresca,
  pipeline v161 descarga -> v168
  valida, emisora y delegado good y
  vetos firma/tbs alterados, otra
  cadena, truncada, basura, vacia,
  ausente y enorme 2024. Cumple solo
  medido; cadena fija RSA-2048 de 3
  certs, un solo SingleResponse, sin
  nonce pedido ni OCSP por red en este
  proceso, cripto sin tiempo constante
  y C13 sigue no_cumple.

- C38 PSK externo + KeyUpdate TLS en
  signos verificable. v169 deja la
  pareja eco/tls-cliente-psk y
  eco/tls-servidor-psk en
  127.0.0.1:18474 (llave EXTERNA id
  169): suite ChaCha20-Poly1305 1303,
  grupos x25519/secp256r1, PSK externo
  de 32 B exactos leido de
  tls-psk.bin del cwd con
  archivo.leer, identidad void-psk-169
  edad 0, solo psk_dhe_ke(1),
  pre_shared_key como ultima extension
  con binder ext sobre el ClientHello
  parcial, Early Secret
  HKDF-Extract(0,PSK), sin
  Certificate/CertificateVerify con
  PSK, EncryptedExtensions ALPN void/1
  + Finished, KeyUpdate cliente
  pedido(1) y respuesta servidor(0)
  con rotacion traffic upd y eco void
  bajo llaves nuevas, y servidor que
  acepta app sin KeyUpdate, medido en
  la insignia tls_psk_signos de valida
  en ambas corridas con interop
  OpenSSL s_client -psk y s_server
  -nocert -psk y vetos PSK
  distinto/ausente/corto/largo,
  identidad otra, psk_ke, binder
  alterado, ServerHello sin
  pre_shared_key o identidad no 0 y
  KeyUpdate malformado 2025. Cumple
  solo medido; sin reanudacion/NST
  propio, 0-RTT, psk_ke ni HRR en esta
  pareja, identidad/edad/modo exactos,
  un solo binder, loopback, cripto sin
  tiempo constante, certs general
  fijados validados por herencia
  aunque el vuelo PSK no los usa, y
  C13 sigue no_cumple.

- C39 reanudacion/NST propio TLS en
  signos verificable. v170 deja la
  pareja eco/tls-cliente-reanuda y
  eco/tls-servidor-reanuda en
  127.0.0.1:18475 (llave EXTERNA id
  170): suite ChaCha20-Poly1305
  1303, grupos x25519/secp256r1, sin
  ticket handshake completo con
  certificado, servidor deriva
  resumption_master_secret (res
  master) y PSK HKDF-Expand-Label
  resumption + nonce, emite
  NewSessionTicket tras Finished con
  ticket sellado de 85 B (clave de
  ticket 32 B del cwd validada antes
  de escuchar, lifetime 3600),
  cliente guarda ticket/PSK en
  tls-ticket.bin con archivo.leer/
  escribir, segunda conexion
  pre_shared_key ultima extension
  identidad=ticket, edad ofuscada
  con age_add, binder res binder,
  solo psk_dhe_ke(1), servidor
  valida MAC/emitido/lifetime/edad/
  binder y reanuda sin Certificate
  ni CertificateVerify con rotacion,
  medido en la insignia
  tls_reanuda_signos de valida en
  ambas corridas con interop OpenSSL
  s_client sess_out/sess_in Reused y
  cliente void contra s_server
  -naccept, y vetos ticket alterado,
  PSK/binder, edad, expirado en
  cliente y servidor, identidad otra
  y modo psk_ke 2026. Cumple solo
  medido; sin 0-RTT ni early data,
  ticket reutilizable sin cache
  anti-replay, sin HRR en esta
  pareja, una identidad/binder,
  loopback, cripto sin tiempo
  constante, y C13 sigue no_cumple.

  emisora, cadena fresca RSA y DER real
  de openssl ocsp) y v158 suma
  descarga CRL dentro del proceso
  signos (eco/descarga-revocacion,
  C27: GET /revocacion.crl a
  127.0.0.1:18466 clavado en llave
  EXTERNA id 158, parseo estricto en
  signos, veto 2021, DER validado good
  despues) y v159 suma negociacion TLS
  1.3 general (tls/general.py, C28:
  suites 1301/1302/1303, grupos x25519/
  secp256r1/secp384r1, firmas 0403/
  0804/0807, SNI/ALPN/PSK/GREASE, HRR,
  sinteticos 45/45 y captura real
  OpenSSL) y v161 suma OCSP por red
  dentro del proceso signos
  (eco/ocsp-red-signos, C30: peticion
  DER preparada en
  tls-ocsp-peticion.der, POST /ocsp a
  127.0.0.1:18467 clavado en llave
  EXTERNA id 161, parseo estricto en
  signos, veto 2022, DER del responder
  real validado good despues), v162
  suma handshake TLS general en signos
  (C31), v163 suma AES-GCM TLS en
  signos (C32), v164 suma
  AES-256-GCM/SHA-384 TLS en signos
  (C33), v165 suma secp384r1 TLS en
  signos (C34), v166 suma Ed25519 TLS
  en signos (C35), v167 suma
  HelloRetryRequest TLS en signos
  (C36: cliente ofrece grupos con un
  solo share x25519, servidor emite
  HRR con grupo preferido y cookie,
  transcript message_hash y CH2 con
  unico share pedido, interop OpenSSL
  ambas direcciones) y v168 suma firma
  OCSP validada dentro del proceso
  signos (C37: eco/ocsp-valida-signos
  valida cadena fijada y respuesta
  entera de emisora o delegado,
  pipeline v161 descarga -> v168
  valida, vetos 2024) y v169 suma PSK
  externo + KeyUpdate TLS en signos
  (C38: pareja tls-cliente-psk/tls-
  servidor-psk, identidad void-psk-169,
  solo psk_dhe_ke, binder ext, sin
  Certificate/CV con PSK, KeyUpdate
  pedido/respuesta con rotacion
  traffic upd, interop OpenSSL -psk,
  vetos 2025) y v170 suma
  reanudacion/NST propio TLS en
  signos (C39: pareja tls-cliente-
  reanuda/tls-servidor-reanuda, NST
  sellado de 85 B, binder res binder,
  solo psk_dhe_ke, sin Certificate/
  CV al reanudar, rotacion, interop
  OpenSSL ambas direcciones, vetos
  2026) y v171 suma 0-RTT TLS en
  signos (C40: pareja tls-cliente-
  cero/tls-servidor-cero, NST
  early_data max 1024, VOID171,
  registro early c e traffic, EOED
  early, cache anti-replay
  persistente, interop OpenSSL
  -early_data, vetos 2027) y v172
  suma handshake general + cadena/
  vigencia/CRL/OCSP combinados en
  signos (C41: pareja tls-cliente-
  completa/tls-servidor-completa,
  suites 1302/1301/1303, grupos
  x25519/secp256r1/secp384r1,
  status_request en el CH general,
  cadena hoja+intermedia+raiz
  fijada, vigencia pared, CRL del
  cwd, OCSP grapado good antes de
  CertificateVerify, interop
  OpenSSL forzando suites/grupos,
  vetos 2015/2016/2017/2018/2019/
  2020/2028), pero falta cadena
  EC/Ed25519 con OCSP, nonce
  pedido en el
  handshake, responder/CRL publicos
  de produccion, psk_ke, cadena de
  largo variable, rotacion en
  produccion y tiempo constante.
  Cierre: cobertura TLS de
  produccion completa probada:
  psk_ke, cadena variable y
  responder publico.

- C40 0-RTT TLS en signos con
  anti-replay fail-closed
  verificable. v171 deja la pareja
  eco/tls-cliente-cero y
  eco/tls-servidor-cero en
  127.0.0.1:18476 (llave EXTERNA id
  171): suite ChaCha20-Poly1305
  1303, grupos x25519/secp256r1,
  NST early_data max 1024, cliente
  guarda VOID171 con el max, al
  reanudar ofrece early_data antes
  de pre_shared_key, manda un
  registro early void con c e
  traffic seq 0 y EndOfEarlyData
  early seq 1 y exige aceptacion en
  EncryptedExtensions, servidor
  valida ticket/MAC/edad/binder y
  marca sha256(ticket) en
  tls-early-replay.bin con flock,
  fsync y relectura antes de
  responder, ecoa early + normal y
  rota el ticket, medido en la
  insignia tls_cero_signos de valida
  en ambas corridas con interop
  OpenSSL s_client -early_data
  aceptado y replay rechazado y
  cliente void contra s_server
  -max_early_data -early_data, y
  vetos replay, reinicio, cache
  corrupta o llena, sin early al
  reanudar y duplicada 2027 y early
  tras pre_shared_key 2026. Cumple
  solo medido; un solo registro
  early, cache local sin poda, sin
  HRR en esta pareja, una
  identidad/binder, loopback,
  cripto sin tiempo constante, y
  C13 sigue no_cumple.

- C41 handshake general + cadena/
  vigencia/CRL/OCSP combinados en
  signos verificable. v172 deja la
  pareja eco/tls-cliente-completa y
  eco/tls-servidor-completa en
  127.0.0.1:18477 (llave EXTERNA id
  172): suites 1302/1301/1303,
  grupos x25519/secp256r1/secp384r1
  con los tres key_share, SNI
  void.local, ALPN void/1, firmas
  0804/0403/0807 ofrecidas y
  status_request en el ClientHello
  general; el cliente valida en
  signos, antes de CertificateVerify
  y de aplicacion, la cadena
  hoja+intermedia+raiz fijada, la
  vigencia contra reloj de pared,
  las CRL DER de hoja e intermedia
  del cwd y el OCSP grapado good de
  la emisora o de un delegado; la
  hoja RSA-2048 deja solo
  rsa_pss_rsae_sha256 elegible
  (2028 sin 0804); medido en la
  insignia tls_completa_signos de
  valida en ambas corridas con
  interop OpenSSL s_client -status
  y s_server -status_file forzando
  suites/grupos, y vetos cadena
  ajena 2017, expirado 2018, CRL
  revocado 2019, OCSP revocado/
  ausente/alterado 2020, SNI 2015 y
  ALPN 2016. Cumple solo medido;
  sin cadena EC/Ed25519 con OCSP,
  cadena fija de 3 RSA-2048, sin
  HRR/PSK/KeyUpdate/0-RTT en esta
  pareja, loopback, cripto tiempo
  constante v175 sin prueba formal,
  y C13 sigue
  no_cumple.

- C42 sin bypass directo de la compuerta
  por permisos SO. v173 cierra el hueco
  v140 (servicio root, bundle 0755/0644,
  socket 0666): como uid IA, ejecutar
  voidc-auto/signos directo o por symlink,
  leer compilador/signos/config/politica/
  publica/servicio/compuerta/manifiesto,
  escribir politica/config/compilador/
  servicio, atravesar/listar/stat el arbol
  0700 y conectar fuera del grupo IA todo
  EACCES, y los arranques malos (config v1,
  socket 0666, uid_servicio igual a la IA o
  root, politica escribible o de la IA,
  compilador ejecutable por otros, config
  legible, dir socket abierto, arranque
  como IA) salen exit 9 sin escuchar. Solo
  cuenta `cumple` medido en el despliegue
  endurecido de valida/audita; sin root pa'
  desplegar va `no_verificado_aqui`, sin
  fingir. Limite honesto: en esta VM el
  user namespace no-root falla y queda un
  supervisor root minimo; produccion pide
  cuenta dedicada y HSM C10.

- C43 anti-replay persistente contra
  restauracion, borrado, snapshots y
  caidas de escritura verificable. v174
  espeja la cabeza del testigo
  (confianza/testigo.py --espejo DIR, dir
  separado 0700, clave propia 0600, HMAC,
  escritura atomica tras cada anota) y la
  cache 0-RTT con la guardia
  tls/antireplay.py (espejo de prefijo en
  otro dir, corre antes de arrancar el
  servidor). Restaurar ancla, espejo o
  cache a un snapshot viejo, truncar la
  cadena, borrar cadena/clave/espejo/
  cache, editar el prefijo espejado o
  re-inicializar encima veta fail-closed
  (exit 7 restauracion/borrado); caidas
  reales de escritura (cola rota sin
  espejar, espejo exactamente una entrada
  atras, cola rota de cache tras el
  espejo) se recuperan sin resucitar
  retos ni tickets. Medido en la insignia
  antireplay_restauracion de valida en
  ambas corridas sin privadas, con el
  espejo integrado en el flujo real
  antireplay_persistente. Cumple solo
  medido; restaurar ambos lados al mismo
  snapshot o borrar ambos y re-init sigue
  indetectable en la misma maquina (C09),
  el espejo debe vivir fuera del snapshot
  del ancla/servidor y sin la guardia en
  el arranque el servidor 0-RTT solo
  todavia crea cache ausente.

- C44 cripto tiempo constante endurecida
  verificable. v175 quita los saltos y
  accesos por secreto medidos en los
  generadores: AES S-box aritmetica
  (inverso GF(2^8) por exponente fijo +
  afin) sin tabla indexada por secreto,
  GHASH y comparaciones de secretos por
  mascara, campo e inverso X25519 y campo/
  escalar/reduccion Ed25519 siempre
  operan y eligen por mascara, escalar
  P-256/P-384 homogeneo completo
  (Renes-Costello-Batina a=-3) siempre
  dobla+suma+elige sin excepciones de
  punto, Montgomery cola/submod/powmod
  por mascara, low-s ECDSA por mascara y
  RSA exponente privado siempre
  cuadrado+multiplica+elige sin tabla
  ventana indexada por d ni filas cero
  saltadas en mulmont/cuadmont/reduccion.
  Se mide en la insignia
  cripto_tiempo_constante de valida en
  ambas corridas: estructural sobre los
  generadores, vectores diferenciales
  Ed25519/P-256/P-384 contra referencia
  Python independiente, interop
  AES-GCM/AES-256/X25519/RSA-PSS contra
  OpenSSL en las insignias TLS de la
  misma corrida y timing grueso P-256
  (escalar casi todo ceros contra casi
  todo unos, mediana de 5, razon < 1.5).
  Cumple solo medido en ese alcance; no
  es prueba formal de canal lateral ni
  auditoria externa, el compilador no
  garantiza tiempo constante a nivel
  maquina, las privadas siguen en
  archivos sin HSM, exito/fallo y
  rechazo k/r/s=0 son observables y las
  longitudes publicas saltan como
  siempre. C13 sigue no_cumple.

- C45 flake ECDSA 2002 DER minimo
  cazado verificable. La raiz era el
  parser DER de CertificateVerify
  ECDSA: solo aceptaba cero delantero
  si cadena o aes256, y la pareja
  v142/general sin aes256 rechazaba
  el INTEGER minimo valido
  00||magnitud de 31 B con bit alto
  con 2002 (~1/256 por firma).
  Reproducido antes del parche: 4
  fallos en 1329 conexiones pareja
  ECDSA. Se mide en la insignia
  ecdsa_der_flake de valida en ambas
  corridas: estructural rama DER
  unificada, 9 vectores DER validos e
  invalidos y 2000 conexiones pareja
  ECDSA reales en paralelo sin
  fallos (esperados sin parche ~7.8).
  Cumple solo medido en ese alcance;
  muestreo, no prueba formal, DER no
  minimo sigue vetado fail-closed.
  C13 sigue no_cumple.

- C46 fuzz adversarial compilador/
  memoria/parser/verificador
  verificable. v177 ataca con
  programas hostiles: diferencial
  espejo ia/void_ia.py contra
  voidc.check (grilla ops/operandos,
  con llaves, combos de prohibicion
  y azar con semilla), mutaciones de
  bytes contra signos/voidc-auto
  reales, memoria borde contenida
  con limites y JSON de politica
  estricto. Hallazgos cerrados:
  espejo aceptaba paquetes/llaves/
  plantillas que voidc veta y
  tronaba con op/nodo/numero hostil;
  politica aceptaba JSON duplicado/
  NaN y bool como entero. Se mide
  en fuzz_adversarial de valida en
  ambas corridas: 124634 casos, 0
  discrepancias. Cumple solo medido
  en ese alcance; fuzz determinista
  de caja negra, no auditoria externa
  ni prueba formal, memoria cruda
  nativa sin aislamiento interno
  (frontera compuerta+sandbox), ARM
  no fuzz-eado aqui. C08..C13 siguen
  no_cumple.

- C47 reproducibilidad entorno limpio
  byte a byte sin privadas verificable.
  v178 construye paquete publico y de
  auditor dos veces byte a byte, extrae
  el publico a dos arboles limpios con
  rutas, mtimes, permisos y entornos
  distintos, cruza PUBLICO.json y el
  manifiesto firmado hash a hash, corre
  SBOM/candidata/matriz/congela con
  python -I -B y entorno minimo,
  recompila los 168 programas del
  catalogo (167 ELF + 1 veto esperado
  sin humano) signos->grafo->ELF x86 y el
  punto fijo byte a byte entre arboles
  y contra ELF embarcados, y reconstruye
  el paquete desde el extraido. Hallazgo
  cerrado: 5 ELF embarcados viejos
  recompilados. Se mide en
  reproducibilidad_limpia de valida en
  ambas corridas. Cumple solo medido en
  ese alcance; misma maquina y python/
  openssl del sistema, ARM simulador en
  regresion, sin auditoria externa.
  C08..C13 siguen no_cumple.

- C48 integracion siete parches
  Emerson/auditor verificable. v179 integra
  SCIM, testigos fijados, manifiesto
  cobertura total con epoca/frescura,
  JWT JSON estricto y s bajo, GPU flock
  y recibo firmado, IdP marcador/plazos
  y enlazador sin evasiones, con las
  minas lee_llave/PUBLICO.json/es256
  cerradas. Se mide en
  integracion_emerson de valida en ambas
  corridas. Cumple solo medido; IdP auth
  cliente op1/op4 sin cerrar, enlazador
  firmado sin paridad en signos, recibo
  GPU sin consumidor verificador y
  anti-rollback con fijacion externa.
  C08..C13 siguen no_cumple.

- C49 frontera seguridad real. v180:
  compuerta corre sandbox obligatorio
  bwrap+seccomp+prlimit fail-closed,
  namespace de red si el host lo permite
  y si no seccomp sin socket declarado,
  READFILE confinado a /work, seccomp
  exacto por capacidades, despliegue
  root 0750/0640 no escribible por
  uid_servicio. Cumple solo medido en
  frontera_seguridad de valida completa.
  Limites: READFILE/WRITEFILE confinado
  por sandbox no por tipo, destino con
  capacidad sigue politica exacta.
  C08..C13 siguen no_cumple.

- C50 matriz definitiva verificable. v181
  clasifica 62 filas PASS/PARTIAL/FAIL/
  UNVERIFIED/NOT APPLICABLE en
  auditoria/MATRIZ-DEFINITIVA.json con
  evidencia, comando, limite y ruta.
  Cumple solo medido en matriz_definitiva
  de valida en ambas corridas, con vetos
  exit 9 si se maquilla listo_para_1_0,
  un bloqueo C08..C13 pasa o el benchmark
  LLM sin corridas se marca PASS.
  Bloqueos auditor X01-X06 siguen en copia,
  no integrados; X07 benchmark UNVERIFIED.
  C08..C13 siguen no_cumple.

- C51 integracion bloqueos auditor X01-X06 verificable. v182
  integra indice4-arm, limite-nodos-99999, TLS
  DER/SNI/duplicados/stapling/frescura, salida
  acotada servicio/compuerta fusionada con
  sandbox v180, presupuesto deadline pared y
  banderas regla B, regenerando signos/ELF/ARM/
  catalogo. Cumple solo medido en
  integracion_hast_bloqueos de valida en ambas
  corridas. Limites: ARM sin hardware en esta
  integracion, H-05/H-06 fuera, FORMA 3 sin
  presupuesto declarado, X07 benchmark
  UNVERIFIED, C08..C13 siguen no_cumple.

- C52 integracion caza total auditor v183.
  Cumple solo medido en integracion_v183.
- C53 residuales v184: X02 entrada 2MiB
  WASM/ARM, X03 SNI LDH/NUL oraculo,
  X05 pared FORMA3 politica v2, seccomp
  BPF argumentos + Landlock, replay
  manifiesto epoca/secuencia, principal/
  granting y memoria/stack prlimit.
  Cumple solo medido en residuales_v184.
  Limites: ARM sin hardware en corrida,
  SNI NUL signos dinamico pendiente,
  memoria cruda interna sigue sandbox,
  C08..C13 no_cumple.

- C54 v185 medida: SNI NUL/control dinamico
  contra servidor TLS general en signos,
  grafo firmado por el principal politica
  v3, contencion memoria/stack/terminacion
  en sandbox, conformidad x86/WASM
  ejecutada y ARM emitido determinista,
  diagnostico nodo/causa. Cumple solo
  medido en v185_medida; ARM sin hardware
  y C08..C13 siguen no_cumple.

- C55 v186 medida: conformidad efectos/
  bordes fallo, emisores WASM/ARM en signos
  contra oraculos, clave grafo separada del
  operador politica v4, memoria contenida
  y autoria/diagnostico con sugerencia.
  Cumple solo medido en v186_medida;
  ALLOC enorme y caida sin EXIT divergen
  x86/WASM, ARM sin hardware, C08..C13
  siguen no_cumple.

- C56 v187 medida: ALLOC cero/enorme y
  caida sin EXIT codigo 255 conformidad
  x86/WASM, emisores signos contra
  oraculos, servicio cablea clave grafo
  v4 publica_grafo, autoria compacta
  medida proxy local y conformidad
  efectos ampliada. Cumple solo medido
  en v187_medida; ARM ALLOC sin chequeo
  espejo/hardware, benchmark LLM
  UNVERIFIED, C08..C13 no_cumple.

- C57 v188 medida: arena acumulada
  ARENA_TOTAL=66846720 huella align8
  (maximo, mitades, mitades+1, huella,
  cero/enorme 255) x86/WASM ejecutado y
  ARM emitido e_machine 183 con ALLOC
  espejo, emisores signos contra oraculos,
  servicio grafo v4 despliegue root medido
  en vivo (legitimo corre, operador/ajena/
  misma clave/expirado vetan, compat v1) y
  red/archivo/DNS frente (ARCHIVO -18,
  RED solo 127.0.0.1, EXTERNA exacto,
  READFILE/WRITEFILE solo /work, DNS
  qname/TC/Z/opcode), autoria 18 tareas
  compacto 2169/verboso 4409 ratio 0.4919
  y 23/23 errores detectados/reparados
  guionizado. Cumple solo medido en
  v188_medida; ARM sin hardware, puerto
  RED runtime se recorta u16 (IP clavada,
  puerto no), benchmark LLM UNVERIFIED,
  C08..C13 no_cumple.

- C58 v189 medida: puerto RED clavado
  0..65535 (runtime >65535 o negativo u64
  en ESCUCHA/CONECTA/ESCUCHA6 devuelve
  -22 sin socket/bind/connect, x86
  dinamico y ARM emitido espejo),
  conformidad efectos/red/archivo/DNS
  ampliada (seccomp red.leer sin socket/
  connect/bind/listen x86 y ARM64,
  ARCHIVO confinado -18, EXTERNA destino
  exacto, DNS clase/TXT 3004 y puntero a
  si mismo 3003), autoria 23 tareas
  compacto 2660/verboso 5322 ratio 0.4998
  y 29/29 errores detectados/reparados
  guionizado, memoria tipada escalas
  indexadas/ADD64X wrap/borde arena/
  LOAD64 no alineado x86/WASM con ARM
  emitido. Cumple solo medido en
  v189_medida; ARM sin hardware, memoria
  cruda FORMA3 contenida por sandbox/
  arena no tipos internos, benchmark LLM
  UNVERIFIED, C08..C13 no_cumple.

- C59 v190 medida: conformidad ampliada
  memoria tipada (store8x trunca, load8x
  cero-extiende, add64x escala2, push/pop
  y call/ret x86/WASM con ARM emitido),
  autoria 28 tareas compacto 3264/verboso
  6515 ratio 0.501 y 32/32 errores
  detectados/reparados guionizado con
  diagnostico de nodos ajenos anclado a
  nodo_entrada, frente red/archivo/DNS
  ampliado (DNS QR/id 3001, rcode 3005,
  ancount mayor/rdlen truncado 3003,
  ancount cero 3004, qdcount cero/qtype
  ajeno 3002; ARCHIVO vacia -2,
  no-directorio -20, doble barra y /./
  dentro ok, directorio lee -21). Cumple
  solo medido en v190_medida; ARM sin
  hardware, memoria cruda FORMA3
  contenida por sandbox/arena no tipos
  internos, benchmark LLM UNVERIFIED,
  C08..C13 no_cumple.

- C60 v191 medida: conformidad/memoria/
  descriptor (efectos/seccomp delta
  exacto x86_64 y ARM64, descriptor
  bounds 7 validas/13 rechazadas por
  oraculo estatico, memoria tipada disp
  negativo/escala4 solape/store64 no
  alineado/borde arena/indice grande
  x86/WASM con ARM emitido), autoria 37
  tareas compacto 4027/verboso 8069
  ratio 0.4991, 63/63 errores y
  capacidades minimas 16/16, frente
  red/archivo/DNS sockaddr (pack externa
  canonico sin solape, destinos politica
  canonicos, plantilla clava destino).
  Cumple solo medido en v191_medida; ARM
  sin hardware, seccomp no filtra
  sockaddr, memoria cruda FORMA3
  contenida por sandbox/arena no tipos
  internos, benchmark LLM UNVERIFIED,
  C08..C13 no_cumple.

- C61 v192 medida: conformidad/memoria
  (store8 borde arena, escala2 solape,
  add64x disp negativo, push/call con
  memoria, load8 indice grande x86/WASM
  con ARM emitido), descriptor bounds en
  enlazador en signos con pin RSA fresco
  (2 validas enlazan, 3 invalidas veto 9
  paquete intacto), autoria 42 tareas
  compacto 4551/verboso 9108 ratio
  0.4997, 71/71 errores y nombre exacto
  canonico, ARCHIVO inode hardlink
  regular st_nlink>1 -18 leer/escribir/
  agregar sin truncar fuera, despliegue
  vivo root con servicio uid dedicado.
  Cumple solo medido en v192_medida; ARM
  sin hardware, hardlink legitimo dentro
  tambien -18, seccomp no filtra
  sockaddr, memoria cruda sin tipos
  internos, benchmark LLM UNVERIFIED,
  C08..C13 no_cumple.

- C62 v193 medida: conformidad/memoria
  (store64x escala8 disp16, add64x cruza
  byte, push/pop doble, dos allocs
  aislados, store8x disp positivo x86/WASM
  con ARM emitido), familia sockaddr
  clavada en socket() por BPF domain
  escalar (AF_UNIX/AF_NETLINK EPERM,
  red=AF_INET, red6=AF_INET6 dinamico),
  servicio ARM64 bundle cruzado
  signos-arm64+voidc-arm64 e_machine 183
  stageado, hardlink ARCHIVO -18 y
  seccomp sin linkat, autoria 50 tareas
  compacto 5348/verboso 10712 ratio
  0.4993, 83/83 errores, subconjunto v192
  exacto, secuencia enlazador 193.
  Cumple solo medido en v193_medida; ARM
  sin hardware, puntero sockaddr no
  inspeccionado, hardlink legitimo dentro
  tambien -18, memoria cruda sin tipos
  internos, benchmark LLM UNVERIFIED,
  C08..C13 no_cumple.

## Regla de la compuerta

Un criterio nuevo entra solo con su forma de
medirlo. Un criterio se cierra solo con la
corrida que lo prueba en el recibo de esa
version. Si el entorno no da pa' medirlo
(sin credenciales, sin GPU, sin hardware),
queda `no_cumple` nombrando el bloqueo.

- C63 v194 medida: conformidad/autoria/memoria/red,
  familia clave allowlist, servicio ARM64 bundle
  e_machine 183, autoria 58 tareas ratio 0.4973 y
  87/87 errores. Cumple solo medido en
  v194_medida; ARM hardware, puntero sockaddr,
  tipos internos memoria y benchmark LLM
  pendientes, C08..C13 no_cumple.

- C64 v195 medida: familia clave contenedor magic, excepcion ruta+sha256 y esquema publica/cert; cumple solo medido en v195_medida; candidata no cerrada hasta re-ataque auditor sin golpe nuevo; C08..C13 no_cumple.
- C65 v196 medida: procedencia fd por rangos en plantilla/voidc-auto/ARM (co-otorgar compila, fd ajeno -9, poll/epoll vetan externa/archivo), DNS rebinding IP no global 3006 y TTL>2^31-1 3003, conformidad/autoria medidas; cumple solo medido en v196_medida; candidata no cerrada hasta re-ataque auditor sin golpe nuevo; C08..C13 no_cumple.
- C66 v197 medida: puerta clave fuente unica eco/puerta.py importada sin copias (sincroniza_puerta --verifica), corpus auditor 571 materializado 570 ok 0 escapes 0 falsos 1 no-stagear CLAVE-051, variantes 56/56, regresion 36/36, materializador viaja en manifiesto/SBOM/paquete, reconstruccion paquete byte-identica y ELF poll embarcados recompilados, poll TOCTOU copia pollfd en marco plantilla x86/ARM readiness 0/12000 semilla y voidc-auto; cumple solo medido en v197_medida; candidata no cerrada hasta re-ataque auditor sin golpe nuevo; ARM sin hardware, poll puntero malo nfds>0 segfault residual, C08..C13 no_cumple.
- C67 v198 medida: memoria FORMA3 sin tipos ni bounds internos (5 casos x86=WASM, ARM emitido; divergencia antes-ALLOC/puntero cero x86 -11 contra WASM [0]; ALLOC fail-closed 255), autoria 70 tareas razon 0.5027 y 2.2832 contra Python, errores 97/97, capacidades 32/32, subconjunto v196 exacto; carril red bloqueado sin parche (sockaddr puntero, DNS sin plazo, poll puntero malo residuales declarados); cumple solo medido en v198_medida; candidata no cerrada hasta re-ataque auditor sin golpe nuevo; ARM sin hardware, benchmark LLM UNVERIFIED, C08..C13 no_cumple.
- C68 v199 medida: sockaddr destino acotado por escalares seccomp (familia/tipo/protocolo, longitudes exactas 16/28, sendto sin destino, setsockopt/getsockopt/accept/listen/shutdown/fcntl/poll/process_vm acotados; IP/puerto dentro del puntero no se leen por TOCTOU y bind 0.0.0.0 queda residual declarado), externa/DNS con plazo 1.5 s por operacion (resolver lento 4 s da 0 11 en ~1.5 s, normal exacto; goteo lento total residual), poll puntero malo nfds>0 da -14 con process_vm y semantica fd preservada, avisos def-use en ia sin cambiar valido; cumple solo medido en v199_medida; candidata no cerrada hasta re-ataque auditor sin golpe nuevo; ARM emitido sin hardware, benchmark LLM UNVERIFIED, C08..C13 no_cumple.
