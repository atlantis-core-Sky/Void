# void v199 — alcance de la auditoria

## Dentro de alcance

- Compilador y cadena signos -> grafo ->
  ELF x86-64: huella, forma, campos
  canonicos, llaves como capacidades,
  minimo privilegio y rechazos
  fail-closed sin tocar el centinela.
- Punto fijo x86 de `voidc-auto` byte a
  byte y punto fijo ARM gen1=gen2=gen3
  en simulador, con sus limites.
- Manifiesto firmado, cadena de rotacion
  desde huella raiz, epoca 2 vigente,
  revocadas y verificacion de firma antes
  de hashes e insignias.
- Paquete publico sin privadas, paquete
  auditor determinista, SBOM e inventario
  con hashes y exclusiones declaradas.
- Despliegue propio desde el paquete
  publico con claves frescas y las 5
  insignias IAM/IdP en la copia (C14),
  politica externa de capacidades (C15)
  y aislamiento IA/compuerta medido con
  uid distinto (C16).
- Aprobacion humana firmada de un solo
  uso, anti-replay persistente, testigo-
  ancla autenticado con reserva atomica,
  destino externo clavado y revocacion
  fail-closed.
- TLS 1.3 en signos en parejas fijas:
  cadena RSA y EC, SNI, ALPN, vigencia,
  CRL DER y CertificateVerify RSA-PSS y
  ECDSA P-256 contra OpenSSL. OCSP DER
  local, stapling TLS 1.3 con responder
  delegado, grapada en el handshake de
  signos, OCSP por red, CRL por red y
  compuerta de revocacion previa al
  handshake, status_request_v2 en
  tls/ y descarga CRL dentro del
  proceso signos eco/descarga-
  revocacion contra OpenSSL real (C20,
  C21, C22, C23, C24, C25, C26, C27 y C28),
  sin cerrar
  C13. Recibo ARM nativo real de
  DK incorporado y verificado
  contra el manifiesto ARM (C07, con
  procedencia de salida pegada).
- IAM en signos y adaptador SCIM 2.0
  contra referencia local, con propuesta,
  aprobacion firmada, PATCH, GET y recibo.
- Paquete ARM v145 con el recibo nativo
  real de DK incorporado (C07) y
  paquete GPU v146 como artefacto
  determinista con corredor fail-closed,
  no como hardware probado.
- Entrada hostil a conversor, compilador,
  escaneres y formatos binarios: fuzz con
  semilla y rechazo sin salida parcial.

## Fuera de alcance, declarado

- Compromiso de la maquina entera o
  lectura de privadas demo locales sin
  HSM, incluida la de un cliente del
  testigo. Bloqueos C09 y C10.
- Restaurar todo el estado incluido el
  testigo sin ancla fuera del snapshot o
  TPM/HSM. Bloqueo C09.
- Clave vieja comprometida antes de
  rotar: rotar no deshace el compromiso
  previo. Bloqueo C10.
- Autenticidad sin canal aparte: un
  arbol entero fabricado con su propia
  raiz prueba solo consistencia interna.
- IA con shell en la misma cuenta que el
  servicio o con el compilador en su
  cuenta: misma cuenta no es frontera;
  C16 solo cumple con uid distinto.
- Proveedor IAM real, GPU real y TLS
  general de produccion como
  capacidades actuales: bloqueos C08,
  C12 y C13.
- Rendimiento como promesa general: los
  bench son de esta maquina y de las
  cargas nombradas; no hay promesa 10x
  contra C.
- Auditoria externa y prueba formal como
  hecho cumplido: bloqueo C11. Este
  paquete es evidencia reproducible.

## Reglas pa' el auditor

- No se entrega ninguna privada, token ni
  credencial de operador. Si un paso las
  pide, ese paso es del operador o del
  despliegue con claves frescas, y se
  declara omitido en modo publico.
- Todo hallazgo lleva reproduccion,
  severidad de la plantilla, criterio
  C01 a C40 afectado si aplica y que
  evidencia lo cerraria.
- Lo no medido se marca no verificado,
  nunca cumple de prosa.
- Bajar un criterio pa' pasar la
  compuerta es trampa; cerrarlo es
  trabajo con recibo.
- Handshake TLS general en signos
  v162 (C31): negociacion de grupos
  x25519/secp256r1 y firmas RSA-PSS/
  ECDSA con suite 1303, SNI/ALPN,
  interop OpenSSL y vetos; fuera de
  alcance declarado AES-GCM,
  secp384r1, HRR emitido, PSK y
  cadena/vigencia/CRL/OCSP en esa
  pareja.
- AES-GCM TLS en signos v163 (C32):
  negociacion de suites 1301
  AES-128-GCM y 1303 ChaCha con
  AES-128 y GHASH en signos,
  preferencia AES, interop OpenSSL
  forzando ambas suites y vetos;
  fuera de alcance declarado AES-256-
  GCM/SHA384, secp384r1, HRR emitido,
  PSK y cadena/vigencia/CRL/OCSP en
  esa pareja.

- AES-256-GCM/SHA-384 TLS en signos
  v164 (C33): negociacion de suites
  1302 AES-256-GCM, 1301 AES-128-GCM
  y 1303 ChaCha con AES-256/GHASH y
  SHA-384 en signos, preferencia
  AES-256, interop OpenSSL forzando
  1302 en grupo x firma, regresion
  1301/1303 y vetos; fuera de alcance
  declarado secp384r1, Ed25519, HRR
  emitido, PSK, KeyUpdate, 0-RTT y
  cadena/vigencia/CRL/OCSP
  combinados en esa pareja, loopback
  y cripto sin tiempo constante.

- secp384r1 TLS en signos v165 (C34):
  negociacion de grupos x25519,
  secp256r1 y secp384r1 con ECDH
  P-384 en signos, punto validado,
  preferencia secp384r1, sobre suites
  1302/1301/1303 y firmas RSA-PSS/
  ECDSA, interop OpenSSL forzando
  secp384r1 en suite x firma,
  regresion de grupos y vetos; fuera
  de alcance declarado Ed25519, HRR
  emitido, PSK, KeyUpdate, 0-RTT y
  cadena/vigencia/CRL/OCSP
  combinados en esa pareja, loopback
  y cripto sin tiempo constante.

- Ed25519 TLS en signos v166 (C35):
  negociacion de firmas RSA-PSS,
  ECDSA y Ed25519 con SHA-512, campo
  mod 2^255-19, Edwards y
  verificacion estricta en signos,
  preferencia Ed25519, sobre grupos/
  suites de v165, interop OpenSSL
  forzando Ed25519 en suite x grupo,
  regresion RSA/EC y vetos; fuera de
  alcance declarado HRR emitido, PSK,
  KeyUpdate, 0-RTT y cadena/vigencia/
  CRL/OCSP combinados en esa pareja,
  loopback y cripto sin tiempo
  constante.

- HelloRetryRequest TLS en signos
  v167 (C36): cliente ofrece grupos
  x25519/secp256r1/secp384r1 con un
  solo share x25519, servidor emite
  HRR con grupo preferido y cookie,
  transcript message_hash y CH2 con
  unico share pedido, interop OpenSSL
  forzando HRR en ambas direcciones y
  vetos; fuera de alcance declarado
  PSK, KeyUpdate, 0-RTT y
  cadena/vigencia/CRL/OCSP
  combinados en esa pareja, loopback
  y cripto sin tiempo constante.

- Firma OCSP dentro del proceso signos
  v168 (C37): eco/ocsp-valida-signos
  lee tls-ocsp-descargada.der del cwd
  y valida en signos cadena fijada y
  respuesta OCSP entera de emisora o
  delegado, pipeline v161 descarga ->
  v168 valida y vetos 2024; fuera de
  alcance declarado PSK, KeyUpdate,
  nonce pedido, cadena de largo
  variable, responder publico y cripto
  sin tiempo constante.

- PSK externo + KeyUpdate TLS en
  signos v169 (C38): pareja
  tls-cliente-psk/tls-servidor-psk en
  127.0.0.1:18474, PSK externo 32 B de
  tls-psk.bin del cwd, identidad
  void-psk-169, solo psk_dhe_ke,
  binder ext, sin Certificate/CV con
  PSK, KeyUpdate pedido/respuesta con
  rotacion traffic upd, interop
  OpenSSL -psk y vetos 2025; fuera de
  alcance declarado reanudacion/NST
  propio, 0-RTT, psk_ke, HRR en esta
  pareja, cadena de largo variable,
  responder publico y cripto sin
  tiempo constante.

- Reanudacion/NST propio TLS en
  signos v170 (C39): pareja
  tls-cliente-reanuda/tls-servidor-
  reanuda en 127.0.0.1:18475, NST
  sellado de 85 B, PSK de RMS
  resumption+nonce, ticket/PSK en
  tls-ticket.bin, binder res binder,
  solo psk_dhe_ke, sin Certificate/
  CV al reanudar, rotacion, interop
  OpenSSL ambas direcciones y vetos
  2026; fuera de alcance declarado
  0-RTT, psk_ke, HRR en esta pareja,
  cadena de largo variable,
  responder publico y cripto sin
  tiempo constante.

- 0-RTT TLS en signos con
  anti-replay fail-closed v171
  (C40): pareja
  tls-cliente-cero/tls-servidor-cero
  en 127.0.0.1:18476, NST early_data
  max 1024, VOID171, registro early
  c e traffic, EOED early, cache
  persistente flock/fsync/relectura,
  interop OpenSSL -early_data y
  vetos 2027; fuera de alcance
  declarado un solo registro early,
  cache local sin poda, psk_ke, HRR
  en esta pareja, cadena de largo
  variable, responder publico y
  cripto sin tiempo constante.

- Handshake general + cadena/
  vigencia/CRL/OCSP combinados en
  signos v172 (C41): pareja
  tls-cliente-completa/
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
  2020/2028; fuera de alcance
  declarado cadena EC/Ed25519 con
  OCSP, cadena de largo variable,
  psk_ke, HRR/PSK/KeyUpdate/0-RTT
  en esta pareja, responder publico.

- Endurecimiento bypass compuerta IA
  v173 (C42, C16 actualizado):
  despliegue politica/
  despliega_servicio.py con config v2,
  uid_servicio dedicado distinto de la
  IA, socket solo 0660 grupo gid_ia,
  arbol servicio 0700,
  compilador/signos 0700,
  config/politica/publica 0600,
  hashes de despliegue, supervisor
  root minimo que no lee politica ni
  cliente e hijo uid_servicio que
  atiende la compuerta; ataques
  directos como uid IA todo EACCES y
  arranques malos exit 9 medidos en
  valida/audita despliegue; fuera de
  alcance declarado cuenta de servicio
  de produccion ya creada y HSM C10.

- v174 (C43): endurecimiento anti-replay
  persistente dentro de alcance:
  espejo de cabeza del testigo en dir
  separado y guardia tls/antireplay.py
  de la cache 0-RTT con espejo de
  prefijo; restaurar, truncar o borrar
  un lado veta fail-closed y las caidas
  de escritura se recuperan sin
  resucitar retos/tickets, medido en
  antireplay_restauracion de valida en
  ambas corridas; fuera de alcance
  declarado restaurar ambos lados al
  mismo snapshot (C09, ancla fuera del
  snapshot/TPM/HSM).
- v175 (C44): endurecimiento cripto
  tiempo constante dentro de alcance:
  AES S-box aritmetica, GHASH/
  comparaciones por mascara, escalares
  X25519/Ed25519/P-256/P-384 siempre
  operan y eligen, Montgomery por
  mascara y RSA sin ventana por d ni
  filas cero saltadas, medido en
  cripto_tiempo_constante de valida en
  ambas corridas; fuera de alcance
  declarado prueba formal de canal
  lateral, garantia del compilador a
  nivel maquina y HSM.

- v176 (C45): endurecimiento flake
  ECDSA 2002 dentro de alcance: DER
  minimo completo en toda rama CV
  ECDSA, raiz INTEGER 00||magnitud
  31 B bit alto rechazado en v142/
  general sin aes256, medido en
  ecdsa_der_flake de valida en ambas
  corridas con 2000 conexiones sin
  fallos; fuera de alcance declarado
  prueba formal y auditoria externa.

- v177 (C46): endurecimiento fuzz
  adversarial compilador/memoria/
  parser/verificador, espejo exacto,
  mutaciones, memoria borde y JSON
  estricto; sin auditoria externa
  todavia y memoria cruda sin
  aislamiento interno.

- v178 (C47): endurecimiento
  reproducibilidad entorno limpio:
  paquetes dos veces byte a byte sin
  privadas, dos arboles limpios
  entornos distintos, catalogo 168
  recompilado y punto fijo byte a
  byte; fuera de alcance declarado
  otra maquina/python y auditoria
  externa.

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
