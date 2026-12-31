# void — modelo de amenazas pa' auditoria

Alcance de v166: que se protege, de quien, y
que evidencia lo caza. Lo que queda fuera se
nombra fuera, no se esconde.

## Activos

- Integridad del compilador: `signos`,
  `voidc-auto` y su fuente en signos, con
  punto fijo x86 byte a byte y ARM en
  simulador.
- Llaves como capacidades: sin llave en el
  grafo no hay efecto de disco, red, hilo,
  archivo, externa ni azar; minimo privilegio
  se verifica al compilar. Y declarar la llave
  no autoriza: la politica externa firmada por
  el operador (v136) decide que capacidades y
  destinos puede pedir cada agente; lo no
  otorgado veta exit 7 antes de compilar.
- Aprobacion humana firmada RSA-2048 de un
  solo uso pa' acciones IAM, con reto efimero,
  anti-replay persistente y ancla monotona en
  signos autenticada por cliente con reserva
  atomica del reto, en la misma maquina.
- Manifiesto de confianza firmado con cadena
  de rotacion desde una huella raiz fijada,
  epoca vigente y revocadas.
- Paquete publico sin claves privadas, zip
  determinista con hashes por archivo, y
  despliegue propio desde el zip con claves
  frescas y signos recompilados (C14).
- Paquete pa' auditor externo determinista
  v147 con SBOM de hashes y exclusiones
  declaradas por circularidad; maquillar
  bloqueos C08 a C13 o fingir auditoria
  externa en ese paquete lo caza su
  verificador fail-closed (C11 sigue
  abierto: preparacion no es auditoria).
- Directorio IdP semilla y sus recibos y
  fotos firmados en el flujo de la compuerta.

## Fronteras de confianza

- Signos -> grafo -> ELF: el conversor y el
  compilador verifican huella, forma, campos
  canonicos y llaves; lo invalido no compila
  y no toca el archivo centinela.
- Operador contra paquete publico: las
  privadas demo viven solo en el arbol local
  0600; el zip publico no las lleva, el modo
  publico declara las insignias omitidas y el
  despliegue propio genera claves frescas en
  su copia sin copiar ninguna ajena.
- Compuerta contra servidor: la aprobacion se
  firma en un cwd separado; el servidor
  consume el reto una vez; el testigo solo
  acepta peticiones firmadas por el cliente
  1/2 con nonce creciente (sin autenticar
  codigo 11 sin anclar) y ancla foto, reserva
  atomica y ejecucion fuera del snapshot del
  servidor, misma maquina. La privada de
  cliente vive 0600 en la compuerta; su
  publica va fijada en el grafo.
- Destino externo clavado en la llave
  EXTERNA con revocacion fail-closed y pin
  SPKI/modulo: la config no puede mover el
  destino.

## Atacantes dentro de alcance

- Entrada hostil a conversor, compilador,
  escaneres y formatos binarios: fuzz con
  semilla y rechazos fail-closed sin salida
  parcial (v120/v121, valida.py).
- Replay de aprobacion, rollback del cwd del
  servidor y concurrencia de compuertas:
  reto de un solo uso, candado multiproceso
  en signos y testigo-ancla autenticado con
  reserva atomica (v128/v129/v131/v135).
  Proceso local sin la privada de cliente
  anclando foto_seq enorme o reservando el
  reto ajeno: codigo 11/12 sin efecto.
- Manipulacion del manifiesto, la cadena de
  rotacion o un archivo clave sin las
  privadas que tocan: firma verificada antes
  de hashes e insignias (v126/v127).
- Fuga de privadas en el paquete que se
  comparte: exclusion por nombre, escaneo de
  contenido y claves regeneradas tras la
  exposicion de v131 (v132).
- Certificado o pin equivocado en TLS:
  pin SPKI/modulo, doble pin de transicion y
  recarga en caliente fail-closed.

## Fuera de alcance, declarado

- IA con shell en la misma cuenta que el
  servicio o con el compilador en su cuenta:
  v140 da el servicio aislado SO_PEERCRED +
  sandbox y C16 solo cumple con uid distinto,
  pero desplegar cuentas separadas es del
  operador; misma cuenta no es frontera.
- Compromiso de la maquina entera o lectura
  de las privadas demo locales sin HSM,
  incluida la de un cliente del testigo:
  quien la lea se hace pasar por ese cliente.
- Restaurar todo el estado incluido el
  testigo: sin ancla fuera del snapshot o
  TPM/HSM es imposible resistirlo (C09).
- Clave vieja comprometida antes de rotar:
  puede firmar una rotacion falsa; rotar no
  deshace el compromiso previo (C10).
- Autenticidad sin canal aparte: un arbol
  entero fabricado con su propia raiz prueba
  solo consistencia interna.
- Proveedor IAM real, GPU real y TLS de
  produccion: bloqueos C08, C12 y C13, no
  capacidades actuales. ARM nativo cerro
  C07 en v157 con el recibo real de
  DK incorporado; su limite es la
  procedencia: salida pegada desde
  Termux, no archivo por canal aparte ni
  firma del telefono, y solo cuenta
  medido en la corrida que lo verifica
  contra el manifiesto ARM. La
  el stapling en signos v153 no caza un
  responder delegado comprometido (su
  certificado es la confianza delegada)
  ni una respuesta vieja re-presentada
  dentro de su nextUpdate sin nonce
  pedida; la frescura manda nextUpdate
  (ventana del operador 730 dias). La
  consulta fresca por red v154 exige
  nonce exacta por defecto y la CRL por
  red v155 valida firma/ventana/emisor
  de la CRL descargada por CDP o URL.
  Desde v156 la compuerta previa
  tls/revocacion.py amarra ambas al
  ciclo del handshake con politica
  fail-closed: evidencia vieja dentro
  de nextUpdate pero fuera de la
  ventana de frescura declarada veta,
  y red caida veta sin degradar a la
  copia anterior (se borra). Queda
  fuera: la descarga CRL en signos
  v158 no valida firma dentro de
  signos (descarga no es confianza: la
  valida despues la compuerta) ni
  cubre OCSP por red en signos ni
  repositorio publico, el handshake no
  pide nonce, status_request_v2 v157 se
  mide en estructura propia con DER real
  de OpenSSL (s_client no lo soporta de
  forma util) y no en el handshake de
  signos, un
  responder comprometido firma lo que
  quiera dentro de su delegacion, y
  quien ignore el exit 9 de la
  compuerta y lance el handshake a
  mano con evidencia puesta por su
  cuenta esta fuera del modelo.
- Auditoria externa y prueba formal: no
  existen todavia (C11). Esto es evidencia
  reproducible, no un certificado.

## Evidencia por amenaza

```bash
python3 auditoria/audita.py
python3 confianza/valida.py --publico
python3 confianza/valida.py
python3 eco/verifica_v166.py
```

`audita.py` mide inventario, privadas,
manifiesto y catalogo, y corre valida
publico. La corrida completa del operador y
el punto fijo ARM en simulador viven en
`valida.py` sin modo y `verifica_v166.py`.

- v159 valida la negociacion TLS 1.3 en
  claro contra un perfil declarado; un
  ClientHello/ServerHello/HRR fuera de
  perfil o inconsistente veta, pero no
  descifra el cable ni verifica
  Certificate/Finished: no sustituye el
  handshake de signos ni cierra C13.
- v160 verifica la matriz de bloqueos
  contra maquillaje: declarar 1.0,
  cerrar un bloqueo sin su evidencia
  externa o borrar evidencia/ruta/
  comando sale 9; la matriz honesta no
  sustituye el hardware, las
  credenciales, la ceremonia ni el
  auditor que faltan.
- v161 descarga la respuesta OCSP
  dentro del proceso signos con destino
  clavado y parseo estricto, pero no
  valida su firma ahi: una respuesta
  revoked o ajena descarga igual y solo
  se rechaza al validar despues con
  tls/ocsp.py; la peticion se prepara
  fuera y no hay plazo de lectura.
- v162 negocia el handshake TLS en
  signos entre dos grupos y dos firmas
  con suite ChaCha declarada: grupo,
  firma o suite no ofrecidos, HRR
  recibido, punto fuera de curva, cert
  ajeno y firma cruzada vetan
  fail-closed, pero sin AES-GCM,
  secp384r1, HRR emitido, PSK ni
  cadena/vigencia/CRL/OCSP en esta
  pareja y sin tiempo constante; no
  sustituye un TLS de produccion ni
  cierra C13.
- v163 negocia suites AES-128-GCM y
  ChaCha en signos con AES-128 y
  GHASH propios: suite no ofrecida o
  duplicada, ServerHello con suite
  1302 y tag GCM alterado vetan
  fail-closed, pero sin AES-256-GCM/
  SHA384, secp384r1, HRR emitido, PSK
  ni cadena/vigencia/CRL/OCSP en esta
  pareja y AES/GHASH sin tiempo
  constante (S-box por tabla); no
  sustituye un TLS de produccion ni
  cierra C13.

- v164 negocia suites AES-256-GCM,
  AES-128-GCM y ChaCha en signos con
  AES-256/GHASH y SHA-384 propios:
  suite no ofrecida, duplicada o no
  soportada, ServerHello con suite no
  ofrecida/HRR y tag GCM alterado
  vetan fail-closed, pero sin
  secp384r1, HRR emitido, PSK,
  KeyUpdate, 0-RTT ni cadena/
  vigencia/CRL/OCSP combinados en
  esta pareja, loopback y cripto sin
  tiempo constante (S-box por tabla);
  no sustituye un TLS de produccion
  ni cierra C13.

- v165 negocia grupos x25519,
  secp256r1 y secp384r1 en signos con
  ECDH P-384 propio: grupo no
  soportado o no ofrecido, share
  duplicado, punto fuera de curva,
  ServerHello con grupo no soportado/
  punto fuera de curva/HRR y tag GCM
  alterado vetan fail-closed, pero sin
  Ed25519, HRR emitido, PSK, KeyUpdate,
  0-RTT ni cadena/vigencia/CRL/OCSP
  combinados en esta pareja, loopback
  y cripto sin tiempo constante; no
  sustituye un TLS de produccion ni
  cierra C13.

- v166 negocia firmas RSA-PSS, ECDSA
  y Ed25519 en signos con SHA-512,
  campo mod 2^255-19, Edwards y
  verificacion estricta propia: firma
  no soportada o no ofrecida, cert
  ajeno, CV alterada, clave Ed ajena o
  malformada, ServerHello con suite/
  grupo/punto/HRR fuera de perfil y
  tag alterado vetan fail-closed, pero
  sin HRR emitido, PSK, KeyUpdate,
  0-RTT ni cadena/vigencia/CRL/OCSP
  combinados en esta pareja, loopback
  y cripto sin tiempo constante; no
  sustituye un TLS de produccion ni
  cierra C13.

- v175 endurece la cripto de secretos a
  tiempo constante en los generadores:
  AES S-box aritmetica sin tabla por
  secreto, GHASH/comparaciones por
  mascara, escalares X25519/Ed25519/
  P-256/P-384 siempre operan y eligen,
  Montgomery por mascara y RSA exponente
  siempre cuadrado+multiplica+elige sin
  ventana por d ni filas cero saltadas.
  Medido estructural/diferencial/timing
  grueso en cripto_tiempo_constante;
  las menciones "sin tiempo constante"
  de v162-v166 arriba son la foto de
  esas versiones. Limite: sin prueba
  formal de canal lateral, compilador
  sin garantia a nivel maquina, privadas
  en archivos sin HSM; no sustituye un
  TLS de produccion ni cierra C13.

- v176 caza el flake ECDSA 2002: el
  parser DER de CertificateVerify
  rechazaba INTEGER minimo valido
  00||magnitud 31 B con bit alto en
  rama v142/general sin aes256
  (disponibilidad, no aceptacion de
  firma mala: vetaba firma buena
  fail-closed). DER minimo completo
  en toda rama, medido en
  ecdsa_der_flake con 2000 conexiones
  sin fallos; DER no minimo sigue
  vetado. No sustituye un TLS de
  produccion ni cierra C13.

- v177 fuzz adversarial: programas
  hostiles contra compilador, parser,
  verificador y memoria. El espejo
  void_ia ya no acepta lo que voidc
  veta ni trona con entrada hostil;
  la politica rechaza JSON duplicado/
  NaN y bool como entero. Memoria
  cruda sigue nativa sin aislamiento
  interno: div0/load/store/ret pueden
  dar senal y la frontera real es
  compuerta + sandbox + uid separado.
  C46 cumple solo medido.

- v178 reproducibilidad limpia: el
  paquete publico/auditor se construye
  dos veces byte a byte sin privadas y
  dos arboles extraidos con entornos
  distintos recompilan el catalogo 168
  y el punto fijo identicos. Cierra ELF
  embarcados viejos (emisor, fib,
  iam-general, lector, primos). Limite:
  misma maquina/python/openssl, sin
  auditoria externa. C47 cumple solo
  medido.
