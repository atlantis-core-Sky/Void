# void v199 — paquete de confianza

Confianza sobre cantidad. V158 suma
eco/descarga-revocacion al manifiesto:
insignia tls_descarga_signos en valida
en ambas corridas (CRL real de OpenSSL
en loopback 127.0.0.1:18466 clavado en
llave EXTERNA id 158, parseo HTTP
estricto en signos, DER byte-identico
validado good despues, revocada
descargada pero rechazada al validar,
vetos 2021 con evidencia vieja
truncada); C27 cumple solo medido y C13
sigue bloqueando sin TLS general ni
repositorio publico, bloqueos C08..C13.
Base v157 suma tls/status_v2.py y el
recibo ARM nativo de DK (C26 y C07
cumplen solo medidos). Base
v156 suma
tls/revocacion.py al manifiesto:
insignia tls_revocacion en valida en
ambas corridas con claves frescas en
temporal (compuerta previa al handshake
signos con politica explicita
fail-closed, refresco OCSP/CRL por red
en loopback validado good/fresco,
conjunto DER atomico en cwd, handshake
completo solo tras pasar, vetos exit 9
sin handshake); C25 cumple solo medido
y C13 sigue bloqueando sin
status_request_v2 ni TLS general, la
descarga no vive dentro del proceso
signos. Base v155 suma
tls/crl_red.py al manifiesto: insignia
tls_crl_red en ambas corridas; C24
cumple solo medido. Base v154 suma
tls/ocsp_red.py al manifiesto: insignia
tls_ocsp_red en valida en ambas corridas
con claves frescas en temporal (peticion
DER con nonce por HTTP POST al responder
real de OpenSSL en loopback, respuesta
validada emisora/delegado, vetos exit
9); C23 cumple solo medido y C13 sigue
bloqueando sin status_request_v2, CRL
por red ni TLS general. Base v153 suma
la grapada en el handshake de signos;
C22 cumple solo medido. Base v152 suma
tls/stapling.py al manifiesto: insignia
tls_stapling en valida en ambas corridas
con claves OpenSSL frescas en temporal
(status_request en ClientHello propio y
capturado de s_client, Certificate con
grapada de emisora y de delegado
id-kp-OCSPSigning must-staple, handshake
real s_server -status_file TLS 1.3,
vetos exit 9); C21 cumple solo medido y
C13 sigue bloqueando sin OCSP por red ni
handshake de signos. Base v151 suma
tls/ocsp.py al manifiesto: insignia
tls_ocsp en ambas corridas; C20 cumple
solo medido. Base v150 suma
la candidata estable final al
manifiesto: matriz de bloqueos C07 a
C13 verificada en valida en ambas
corridas (candidata 0.150-rc1 sobre
spec congelada 0.148-rc1); C19 cumple
solo medido y listo_para_1_0 sigue
falso. Base v149 suma
raiz-offline al manifiesto: ceremonia
VOID-ROOT1 verificable con ensayo de
claves frescas en valida en ambas
corridas (raiz+epoca+2 testigos, Shamir
3-de-5); C18 cumple solo medido y C10
sigue bloqueando sin ceremonia real
offline/HSM. Base v148 suma
estable al manifiesto: spec congelada
0.148-rc1 con ops 1..83 y hashes de spec
verificados en valida en ambas corridas;
candidata estable no es 1.0 y C07..C13
siguen bloqueando. Base v147 suma
auditoria-externa al manifiesto: paquete
pa' auditor externo determinista con guia,
alcance, comandos, plantilla de hallazgos,
SBOM de hashes y verificador fail-closed;
C11 sigue bloqueando sin auditoria de un
tercero y 1.0 sigue bloqueado. Base v146
suma gpu-real al manifiesto: paquete GPU
determinista con kernels SPIR-V/PTX
emitidos por void y corredor Vulkan
fail-closed que solo declara gpu_real tras
dispatch en hardware real; C12 sigue
bloqueando sin ese recibo. Base v145 suma
arm-nativo al manifiesto: paquete ARM
determinista pa' Termux con corredor
fail-closed que solo declara nativo en
aarch64/arm64 real; C07 sigue bloqueando
sin recibo de hardware. Base v144 suma
iam-real SCIM 2.0: adaptador
listo pa' Entra/Okta con aprobacion firmada
y recibo, insignia iam_scim con claves
frescas propias en valida en ambas corridas
contra la referencia local; C08 sigue
bloqueando sin proveedor real. Base v143
cadena EC SNI/ALPN/vigencia/CRL en signos.
Base v142 suma la
pareja TLS ECDSA P-256 al manifiesto:
CertificateVerify ECDSA en signos, insignia
con cert/clave EC frescos propios en valida
en ambas corridas; C13 sigue bloqueando.
Base v141 suma
`eco/iam-es256` al manifiesto: verifica en
signos el JWT ES256 de un IdP real (ECDSA
P-256 en signos, insignia con clave fresca
propia en valida en ambas corridas; C08
sigue bloqueando sin proveedor real).
Base v140: servicio aislado IA/compuerta.
Base v139 CRL y v137 suma la
pareja TLS cadena/SNI/ALPN al manifiesto
(58 archivos clave; la privada de la hoja
nunca viaja y el despliegue genera cadena
fresca propia). Base v136, que suma la
politica externa de capacidades: la llave
declarada en el grafo no autoriza, el
operador firma la politica y la compuerta
veta lo no otorgado (insignia en la corrida
completa; en --publico va declarada omitida
sin privada). Base v135, que autentica
el ancla remota y reserva el reto
atomicamente (hallazgos GPT de v131
cerrados). Base v134, que cierra C14:
despliegue reproducible desde el paquete
publico con claves propias frescas y las 5
insignias completas en la copia
(`publico/despliega.py`). Base v133,
preparacion de auditoria y criterios 1.0 en
auditoria/, sobre el paquete publico sin
privadas de v132: las claves demo del zip
completo v131 se trataron como compartidas y
se regeneraron aprobador, IdP, testigo y TLS
(signos/ELF recompilados), con el manifiesto
rotado a epoca 2. Deja que alguien que no cree
nada del recibo compruebe lo esencial en menos
de un minuto, con un solo comando y sin leer
miles de lineas.

```bash
python3 confianza/valida.py --publico
python3 confianza/valida.py
```

El modo `--publico` no necesita ninguna
privada: verifica rotacion, firma, hashes,
cadena, rechazos y punto fijo, y declara las
insignias IAM/IdP omitidas. La corrida sin
modo es la completa del operador, con sus
privadas locales 0600. Desde el zip, la
completa con claves propias es
`python3 publico/despliega.py DESTINO` y
luego `python3 DESTINO/confianza/valida.py`.

Salida: un JSON. Exit 0 solo si todo calza.
Solo biblioteca estandar de Python; `valida.py`
no importa `voidc` ni `hace_*`, no lee
`RECIBO.md` y no cree ningun numero del recibo.
Todo lo que afirma lo midio en esa corrida, en
un directorio temporal que se borra al salir.

## Que comprueba

1. **Cadena de rotacion y firma del
   manifiesto, primero.** La huella raiz es la
   clave dedicada v126, fijada en `valida.py`
   y ya revocada: ya no firma manifiestos.
   `ROTACION.json` trae la cadena (epoca
   monotonica desde 1, sin saltos ni reuso de
   clave); cada entrada, con huellas sha256 y
   publicas de la clave vieja y la nueva y
   ventana de vigencia de la nueva, va firmada
   en `ROTACION.firmas` por la vieja **y** por
   la nueva (prueba de posesion) sobre
   `VOID-ROT1` + JSON canonico de la entrada,
   RSA-2048/SHA-256 PKCS#1 v1.5.
   `REVOCADAS.json` lista toda clave
   reemplazada y va firmada por la vigente
   sobre `VOID-REV1` + sus bytes exactos, en
   la epoca vigente. Solo despues se verifica
   `MANIFIESTO.firma`, firmado por la vigente
   (publica `eco/clave-manifiesto-publica.txt`
   en el manifiesto) sobre `VOID-MAN1` + los
   bytes exactos de `MANIFIESTO.json`, con su
   epoca y los sha256 de rotacion/revocadas
   amarrados. Todo antes de hashes e
   insignias, fail-closed: rotacion sin firma
   vieja o nueva, epoca repetida/retroceso o
   replay, huella que no calza, clave
   revocada, manifiesto firmado por la clave
   vieja tras la rotacion, y firma
   alterada/ausente salen 1 nombrando la causa
   sin correr nada mas. El JSON imprime
   `huella_raiz`, `huella_vigente`,
   `epoca_vigente`, `manifiesto_sha256` y
   `firma_sha256` pa' contrastarlos por un
   canal aparte (ver limites). Las privadas
   quedan fuera del manifiesto, con 0600,
   demo local sin HSM; la vieja queda
   archivada marcada RETIRADA fuera del
   manifiesto y su firma se rechaza.
2. **Hashes.** Cada archivo clave de
   `MANIFIESTO.json` (conversor `signos`,
   compilador `voidc-auto` y su fuente en signos,
   `fib.signos`, la insignia IAM y sus signos,
   el IdP TLS y su cliente con sus signos,
   claves publicas incluida la vigente de
   manifiesto, catalogo, este README, el
   propio validador, `ROTACION.json`,
   `ROTACION.firmas`, `REVOCADAS.json`,
   `REVOCADAS.firma` y
   `confianza/testigo.py`,
   `eco/idp-tls-par` y sus signos,
   `eco/iam-idp-tls-externo` y sus signos,
   `eco/proxy-externo.py`,
   `eco/verifica_v130.py`,
   `eco/testigo-ancla` y sus signos,
   `eco/clave-testigo-publica.txt`,
   `eco/verifica_v131.py`,
   `eco/hace_paquete_publico.py`,
   `eco/verifica_v132.py`,
   `publico/README.md`, `auditoria/audita.py`,
   `auditoria/README.md`,
   `auditoria/CRITERIOS-1.0.md`,
   `auditoria/MODELO-AMENAZAS.md`,
   `eco/verifica_v133.py`,
   `publico/despliega.py`,
   `eco/verifica_v134.py`,
   `eco/clave-cliente-testigo-publica.txt`,
   `eco/clave-cliente2-testigo-publica.txt` y
   `eco/verifica_v135.py`)
   calza en tamano y sha256.
3. **Cadena real.** `fib.signos` pasa por
   `signos` -> grafo -> `voidc-auto` -> ELF
   nativo x86-64 y al correr imprime `75025`.
4. **Rechazos fail-closed.** Texto que no son
   signos no convierte, un fib con la huella
   alterada convierte a grafo pero el compilador
   lo caza y no compila, basura directa al
   compilador no compila, y un efecto
   `READFILE` sin su llave `disco.leer` (con
   huella valida, pa' que el rechazo sea por la
   llave y no por la huella) no compila. En los
   cuatro casos el archivo centinela queda byte a
   byte igual.
5. **Punto fijo x86.** `ejemplos/voidc.signos`
   se recompila con la cadena real y el ELF
   resultante es byte a byte el `voidc-auto`
   que hizo la compilacion (192237 B). El
   compilador en void se reproduce a si mismo.
6. **Insignia IAM efimera real.** Con un CSV de
   9 usuarios en el temporal, `eco/iam-efimero`
   propone 7 acciones (2/2/3 por tipo) y veta
   sin aprobacion (exit 7, reto `VOID-AI2` de
   320 B con nonce de 128 bits y ventana de
   300000 ms, recibo intacto; veto repetido no
   rota el reto). `eco/aprueba-efimero` firma
   ese reto exacto con la clave privada local
   de demostracion (copiada al temporal con
   0600). Con la aprobacion vigente,
   `iam-efimero` la verifica en signos, la
   consume y ejecuta simulado (exit 0, recibo
   `VOID-IAC` de 320 B que calza propuesta a
   propuesta con el reto y cuyo FNV-1a64 se
   recalcula aqui). La misma aprobacion otra
   vez es replay: veta (exit 7), rota a reto
   fresco y el recibo queda intacto. El JSON
   trae token, sha256 y FNV del recibo y los
   tiempos de cada etapa.
7. **Insignia IdP TLS real.** La historia
   completa junta: `eco/idp-tls` escucha solo en
   `127.0.0.1:18447` en su propio directorio
   (privadas del IdP y TLS con 0600),
   `eco/iam-idp-tls` propone desde el mismo CSV
   sin ninguna privada y `eco/aprueba-efimero`
   firma en otro directorio con solo la suya.
   TCP en claro contra el puerto TLS cuenta
   veto y no cambia el directorio; la lista de
   revocacion EXTERNA con el id 99 veta en el
   cliente (exit 9, codigo 1002) sin conectar.
   Consulta inicial con foto `VOID-IDS` firmada,
   veto con reto `VOID-AI2`, firma de ese reto
   exacto, ejecucion **real** en el directorio
   del servidor (recibo `VOID-IDR` de 752 B
   firmado por el IdP, verificado aqui con la
   publica `eco/clave-idp-publica.txt`), foto
   aplicada que prueba desactivar usuario,
   bajar privilegio y revocar sesiones, replay
   de la misma aprobacion rechazado en el
   servidor (codigo 3) y consulta final sin
   cambio. Resumen del servidor y tiempos por
   etapa en el JSON.

8. **Anti-replay persistente (v128).**
   `confianza/testigo.py` es la compuerta del
   operador con ancla **fuera** del snapshot
   del servidor: cadena append-only con
   secuencia monotonica propia y HMAC-SHA256
   (clave en el ancla, 0600) que ancla la foto
   `VOID-IDS` firmada por el IdP (secuencia +
   sha256), el recibo firmado y la huella del
   reto ejecutado. Bajo `flock` que abarca
   comprobar + ejecutar + anclar: consulta la
   foto y la compara contra el ancla antes de
   mandar la aprobacion; rollback (secuencia
   menor que la maxima anclada o misma con
   otra huella) y reto ya anclado vetan sin
   ejecutar (exit 7). La insignia prueba con
   procesos reales: reto pendiente que
   sobrevive al reinicio del IdP y se consume
   una vez por la compuerta (foto secuencia
   1 -> 2 anclada), replay directo tras otro
   reinicio rechazado en el servidor (codigo
   3, recibo intacto), rollback del cwd del
   servidor al snapshot pre-ejecucion cazado
   por el testigo (foto secuencia 1 contra
   maxima anclada 2, directorio sin aplicar),
   reto efimero pendiente que sobrevive entre
   procesos, 6 compuertas efimeras
   concurrentes con la misma aprobacion que
   ejecutan exactamente una vez (5 vetadas
   por reto anclado) y rollback efimero
   vetado por el ancla con recibo centinela
   intacto. La concurrencia servidor-servidor
   la da `eco/idp-tls-par` (pool + seqlock
   v102) y se prueba en `eco/verifica_v128.py`
   con 6 ejecuciones simultaneas de la misma
   aprobacion: una ejecuta, cinco ven replay
   codigo 3.
9. **Candado multiproceso en signos (v129).**
   `ARCHIVO` sub-op 12 `CANDADO` es
   `flock(fd, LOCK_EX)` bloqueante con llave
   `archivo.escribir` (sin llave o con
   `SIN_DISCO` no compila, sub-op 13+ no
   existe) en semilla, `voidc-auto` y ARM
   gen0/gen1. `eco/iam-efimero` abre
   `iam-efimero-candado.bin` con
   `ABRE_AGREGAR` y toma el candado al
   inicio, antes de leer estado/propuesta/
   aprobacion, retenido hasta salir (el
   kernel lo suelta al salir o con kill -9);
   abrir o flock fallido sale `0 4008`
   exit 9 sin tocar recibo ni estado. La
   insignia efimera ahora ejecuta con 8
   procesos directos simultaneos sobre el
   mismo cwd y la misma aprobacion:
   exactamente 1 exit 0 y 7 exit 7, cerrando
   el hueco directo que v128 demostro.
10. **IAM fuera de loopback, entorno de
    prueba (v130).** `eco/iam-idp-tls-externo`
    destino `198.19.0.2:18460` id 130 clavado
    en la llave EXTERNA con revocacion
    fail-closed y pin SPKI/modulo, contra
    `eco/proxy-externo.py` passthrough sin
    descifrar hacia `idp-tls` en
    `127.0.0.1:18447`: revocacion id 130 sin
    conectar, TCP en claro vetado, consulta
    foto firmada, veto, firma en cwd
    separado, ejecucion real, recibo firmado
    verificado, foto aplicada y replay
    codigo 3, cliente sin privadas. El
    gateway de esta maquina intercepta
    connect no-loopback incluso a la propia
    IP: la insignia prueba escucha real en
    `198.19.0.2:18460` y entrega el flujo a
    `127.0.0.2:18460` con shim ptrace solo de
    prueba que registra el connect exacto
    del syscall; sin intercept va directo.

11. **Ancla monotona en signos (v131),
    autenticada con reserva (v135).**
    `eco/testigo-ancla` es un servidor testigo
    en signos en proceso/cwd separados (RED
    solo `127.0.0.1`) con cadena `VOID-TAE`
    v2 firmada RSA-2048 en signos, seq
    monotonica, prev enlazado, fsync antes de
    responder y validacion de la cadena entera
    (firma, nonce por cliente y maquina de
    reserva) al arrancar. Cada peticion
    `VOID-TAQ` v2 va firmada por el cliente
    1/2 (publica fijada en el grafo, privada
    0600 solo en la compuerta) con nonce
    creciente anti-replay, verificada en
    signos: sin autenticar codigo 11 y nonce
    replay 13, respuesta en cero sin anclar
    ni firmar. La intencion ahora **reserva**
    el reto atomicamente (segunda reserva
    codigo 12 anotado, ejecucion solo contra
    reserva valida del mismo cliente/reto/
    foto, libera autenticada o expiracion por
    ttl sin resucitar replay). La compuerta
    `confianza/testigo.py --ancla-remota
    --cliente-testigo 1|2` ancla consulta,
    reserva y ejecucion, verificando la firma
    de cada entrada antes de creerla. La
    insignia restaura el cwd del IdP **y** el
    ancla local v128 al snapshot
    pre-ejecucion y el testigo caza el
    rollback sin aplicar, y en un segundo
    testigo prueba ataque sin autenticar,
    doble reserva, ejecucion ajena/sin
    reserva y libera/re-reserva. Keycloak
    real no se fingio: sin credenciales.

12. **Paquete publico sin privadas (v132).**
    `eco/hace_paquete_publico.py` construye el
    zip publico determinista excluyendo las
    privadas por nombre y auditando el
    contenido incluido fail-closed (bloque PEM
    privado real o campo `d=` RSA largo detiene
    la construccion), con `PUBLICO.json` de
    hashes y rutas excluidas. Las publicas
    vigentes ya no calzan con las del zip v131
    y la epoca vigente del manifiesto es 2.

13. **Preparacion de auditoria (v133).**
    `auditoria/audita.py` mide inventario
    publico con huella, escaneo de privadas
    fail-closed, permisos 0600, hashes del
    manifiesto y `catalogo.eco` contra signos,
    corre este `valida.py --publico` y declara
    los bloqueos 1.0 sin fingirlos. No es
    auditoria externa ni 1.0 todavia:
    `--estricto-1.0` sale 1 a proposito.
14. **Despliegue propio desde el zip (v134,
    cierre C14).** `publico/despliega.py`
    copia el arbol extraido sin privadas,
    genera claves frescas (aprobador, IdP,
    testigo, TLS, manifiesto raiz+vigente),
    recompila signos/ELF x86 y ARM64 que fijan
    esas publicas, crea la cadena propia epoca
    1 en la copia (huella raiz nueva, unico
    cambio en su `valida.py`, privada raiz
    destruida tras firmar) y corre este
    `valida.py` completo ahi con las 5
    insignias (en v135 genera tambien las
    claves de cliente 1/2 del testigo: 7
    privadas 0600 solo en la copia).
    `audita.py --publico --con-despliegue`
    solo marca C14 `cumple` medido en esa
    corrida desde un origen sin privadas.
    Manifiesto v137 de 58 archivos clave,
    epoca 2 del operador.

## Limites honestos

- La cadena no crea autenticidad de la nada.
  Si el arbol entero (incluido `valida.py` con
  la huella raiz fijada) viene de una sola
  fuente, quien lo fabrica puede generar su
  raiz, fijar su huella y rotar a su clave:
  la cadena solo prueba consistencia desde la
  raiz incluida. Pa' autenticidad hay que
  contrastar por un canal aparte la huella
  raiz, la vigente o la del manifiesto
  firmado (el JSON de salida trae las tres).
  Lo que si caza sin canal aparte: tocar
  manifiesto, cadena, revocadas, un archivo
  clave o una firma sin las privadas que
  tocan, reusar/repetir una epoca, y seguir
  firmando con la clave vieja tras rotar.
- Compromiso antes de rotar: si la clave
  vieja ya estaba comprometida, quien la
  tenga puede firmar una rotacion falsa a su
  propia clave y la cadena la acepta; rotar
  no deshace un compromiso previo. Y revocar
  la vigente con su propia firma solo sirve
  pa' retiro planeado: contra compromiso no
  basta, porque el atacante omite la lista o
  firma otra. Eso pide una clave raiz
  separada guardada fuera/HSM o una rotacion
  pre-firmada guardada fuera; v127 no lo
  tiene y lo declara.
- Las privadas de manifiesto (vigente
  `eco/clave-manifiesto-privada.txt` y la
  retirada archivada marcada RETIRADA) son
  demo local sin HSM, con 0600 y fuera del
  manifiesto; quien lea la vigente puede
  refirmar un manifiesto alterado y rotar a
  su clave. La retirada se conserva solo pa'
  auditoria de esta demo: en produccion se
  destruye o se guarda offline tras verificar
  la rotacion. Ninguna es clave de
  produccion. La vigente expira en su ventana
  (un ano en esta demo): vencida, `valida.py`
  falla hasta rotar.
- `RECIBO.md` queda fuera del manifiesto a
  proposito: este paquete existe pa' no tener
  que creerle.
- La clave privada de demostracion
  (`eco/clave-privada.txt`) tampoco va en el
  manifiesto: es local, sin HSM, y si no calza
  con la publica fijada en el grafo la insignia
  veta sola. No es una clave de produccion.
- La insignia efimera sigue siendo simulada;
  la del IdP TLS si ejecuta de verdad, pero
  sobre un directorio semilla en un temporal,
  solo loopback y puerto fijo 18447 (si esta
  ocupado, el paquete falla nombrando el
  puerto). La insignia externa v130 sale a
  la IP no-loopback de esta maquina via
  proxy passthrough, pero el servidor sigue
  loopback detras del proxy y la entrega
  literal a esa IP la intercepta el gateway
  del sandbox (shim ptrace de prueba, ver
  punto 10). No es un IdP de produccion ni
  una integracion con un proveedor real
  (Entra/Okta/Keycloak pendientes, sin
  credenciales no se fingen). Pa otra IP:
  `IP_IDP_TLS_EXTERNO` en `eco/hace_tls.py`
  y regenerar signos/ELF/ARM.
- Anti-replay y rollback: el testigo da
  prevencion **solo en el flujo de la
  compuerta**. Quien hable directo con un
  servidor restaurado sin pasar por el
  testigo todavia resucita el replay, y si
  re-ejecuta hasta el mismo estado el ancla
  no lo distingue despues. Restaurar tambien
  el ancla (cadena + clave) derrota al
  testigo: sin un ancla monotona externa al
  snapshot (TPM/HSM/testigo fuera de la foto)
  es imposible resistir restaurar **todo** el
  estado, y v128 no lo finge. Truncar la cola
  de la cadena no se caza sin fijar la cabeza
  por canal aparte (`testigo.py verifica
  --cabeza HEX`; el JSON de valida la
  imprime). El avance del servidor fuera de
  la compuerta se ancla al consultarlo: el
  testigo protege lo que vio. El
  `iam-efimero` directo multiproceso sobre
  el mismo cwd ya se serializa con el
  candado v129, pero `flock` es advisory:
  un proceso que no toma el candado puede
  saltarlo y tocar los archivos igual, y
  restaurar todo el cwd resucita el replay
  sin ancla externa. Las claves privadas de
  demostracion (aprobador, IdP y TLS) son
  locales sin HSM y no van en el manifiesto.
- El ancla autenticada sigue en la misma
  maquina: leer la privada de un cliente
  (0600 local, sin HSM) permite hacerse
  pasar por ese cliente, y liberar o dejar
  expirar una reserva solo es seguro si el
  operador verifico que la ejecucion no
  ocurrio. Cadena v1 no arranca en v135:
  migracion es cadena/cwd nuevos.
- ARM nativo: el recibo real de DK
  (Termux Android aarch64) va incorporado
  y se verifica contra el manifiesto ARM
  en la insignia arm_nativo; procedencia
  de salida pegada, no canal aparte. El
  punto fijo ARM gen1=gen2=gen3 sigue en
  simulador en `eco/verifica_v157.py`.
- Sin auditoria externa ni prueba formal. Esto
  es evidencia reproducible, no un certificado.

## Mantener el paquete

Si un archivo clave cambia a proposito:

```bash
python3 confianza/valida.py --escribe-manifiesto
python3 confianza/valida.py
python3 eco/verifica_v180.py
```

`--escribe-manifiesto` regenera
`MANIFIESTO.json` y lo firma en el mismo paso
con la privada vigente (antes verifica la
cadena entera; exige 0600 y que calce con la
vigente, la clave vieja/revocada no firma).
`--firma-manifiesto` solo refirma el
manifiesto actual sin regenerar hashes.

Rotar la clave de manifiesto: genera una
clave RSA-2048 nueva dedicada y dejala en
`eco/clave-manifiesto-nueva-publica.txt` y
`eco/clave-manifiesto-nueva-privada.txt`
(formato `n=`/`e=`/`d=` hex, privada 0600),
y corre:

```bash
python3 confianza/valida.py --rota-clave-manifiesto
python3 confianza/valida.py
```

Eso pre-valida todo, firma la entrada de la
epoca siguiente con la vieja y la nueva,
revoca la vieja en `REVOCADAS.json` firmado
por la nueva, archiva la privada vieja
marcada RETIRADA fuera del manifiesto
(0600), cambia la vigente, consume los
archivos `nueva-*` y regenera+firma el
manifiesto con la nueva. Revisa el diff de
`ROTACION.json`/`REVOCADAS.json` antes de
publicar: la firma solo dice que quien tenia
ambas privadas aprobo esa rotacion.
Regenerar y refirmar sin revisar el cambio
anula su valor: el diff del manifiesto es la
revision, y la firma solo dice que quien
tiene la privada aprobo ese diff.

v159 suma la insignia tls_general en
ambas corridas: negociacion TLS 1.3
general verificable con sinteticos
45/45 y captura real OpenSSL por proxy
loopback con flujo HRR real. C28 cumple
solo medido; C13 sigue no_cumple.

v160 suma estable/matriz.py y
eco/verifica_v160.py al manifiesto
(172 archivos clave, epoca 2) y la
insignia matriz_bloqueos en ambas
corridas: matriz C08..C13 actualizada
con evidencia v151..v159, ruta y
comando por bloqueo, vetos exit 9 al
maquillar listo_para_1_0, cerrar un
bloqueo o vaciar la matriz. C29 cumple
solo medido; bloqueos abiertos.

v161 suma eco/ocsp-red-signos,
eco/hace_ocsp_red.py y
eco/verifica_v161.py al manifiesto
(176 archivos clave, epoca 2) y la
insignia tls_ocsp_red_signos en ambas
corridas: OCSP por red dentro del
proceso signos contra el responder
real de OpenSSL en loopback, DER
byte-identico validado good despues,
revoked rechazada al validar y vetos
2022 con evidencia truncada. C30
cumple solo medido; bloqueos abiertos.


v162 suma eco/tls-cliente-general,
eco/tls-servidor-general (signos y
ELF) y eco/verifica_v162.py al
manifiesto (181 archivos clave, epoca
2) y la insignia tls_general_signos
en ambas corridas: handshake TLS
general en signos con certs RSA y EC
frescos, interop OpenSSL forzando
grupo x firma en ambas direcciones y
vetos 2023/2015/2016/2001. C31 cumple
solo medido; bloqueos abiertos.

v163 suma eco/tls-cliente-aesgcm,
eco/tls-servidor-aesgcm (signos y
ELF) y eco/verifica_v163.py al
manifiesto (186 archivos clave, epoca
2) y la insignia tls_aesgcm_signos
en ambas corridas: AES-GCM TLS en
signos con certs RSA y EC frescos,
interop OpenSSL forzando suites
1301/1303 en ambas direcciones y
vetos 2023/2015/2016/2001/2004. C32
cumple solo medido; bloqueos
abiertos.

v164 suma eco/tls-cliente-aes256,
eco/tls-servidor-aes256 (signos y
ELF) y eco/verifica_v164.py al
manifiesto (191 archivos clave, epoca
2) y la insignia tls_aes256_signos
en ambas corridas: AES-256-GCM/
SHA-384 TLS en signos con certs RSA
y EC frescos, interop OpenSSL
forzando 1302 en grupo x firma en
ambas direcciones, regresion
1301/1303 y vetos
2023/2015/2016/2001/2004. C33
cumple solo medido; bloqueos
abiertos.

v165 suma eco/tls-cliente-secp384,
eco/tls-servidor-secp384 (signos y
ELF) y eco/verifica_v165.py al
manifiesto (196 archivos clave, epoca
2) y la insignia tls_secp384_signos
en ambas corridas: secp384r1 TLS en
signos con certs RSA y EC frescos,
interop OpenSSL forzando secp384r1
en suite x firma en ambas
direcciones, regresion de grupos y
vetos 2023/2015/2016/2001/2004. C34
cumple solo medido; bloqueos
abiertos.

v166 suma eco/tls-cliente-ed25519,
eco/tls-servidor-ed25519 (signos y
ELF), eco/tls-ed25519-cert.pem y
eco/verifica_v166.py al manifiesto
(202 archivos clave, epoca 2) y la
insignia tls_ed25519_signos en ambas
corridas: Ed25519 TLS en signos con
certs RSA, EC y Ed25519 frescos,
interop OpenSSL forzando Ed25519 en
suite x grupo en ambas direcciones,
regresion RSA/EC y vetos
2023/2015/2016/2011/2001/2002/2004.
C35 cumple solo medido; bloqueos
abiertos.

v167 suma eco/tls-cliente-hrr,
eco/tls-servidor-hrr (signos y ELF)
y eco/verifica_v167.py al manifiesto
(207 archivos clave, epoca 2) y la
insignia tls_hrr_signos en ambas
corridas: HelloRetryRequest TLS en
signos con certs RSA, EC y Ed25519
frescos, proxy void-void que captura
HRR, cookie y CH2, interop OpenSSL
forzando HRR en ambas direcciones y
vetos 2023. C36 cumple solo medido;
bloqueos abiertos.

v168 suma eco/ocsp-valida-signos
(signos y ELF) y eco/verifica_v169.py
al manifiesto (210 archivos clave,
epoca 2) y la insignia
tls_ocsp_valida_signos en ambas
corridas: firma OCSP validada dentro
del proceso signos con cadena fresca,
pipeline v161 descarga -> v168 valida,
emisora y delegado good y vetos 2024.
C37 cumple solo medido; bloqueos
abiertos.

v169 suma eco/tls-cliente-psk,
eco/tls-servidor-psk (signos y ELF)
y eco/verifica_v169.py al manifiesto
(215 archivos clave, epoca 2) y la
insignia tls_psk_signos en ambas
corridas: PSK externo + KeyUpdate
TLS en signos con PSK y certs
frescos, identidad void-psk-169,
solo psk_dhe_ke, binder ext, sin
Certificate/CV con PSK, KeyUpdate
pedido/respuesta con rotacion
traffic upd, interop OpenSSL -psk
y vetos 2025. C38 cumple solo
medido; bloqueos abiertos.

v170 suma eco/tls-cliente-reanuda,
eco/tls-servidor-reanuda (signos y
ELF) y eco/verifica_v170.py al
manifiesto (220 archivos clave,
epoca 2) y la insignia
tls_reanuda_signos en ambas
corridas: reanudacion TLS 1.3 con
NewSessionTicket propio en signos
con certs y clave de ticket
frescos, NST sellado de 85 B, PSK
de RMS resumption+nonce, ticket/
PSK en tls-ticket.bin, binder res
binder, solo psk_dhe_ke, sin
Certificate/CV al reanudar,
rotacion, interop OpenSSL ambas
direcciones y vetos 2026. C39
cumple solo medido; bloqueos
abiertos.

v171 suma eco/tls-cliente-cero,
eco/tls-servidor-cero (signos y
ELF) y eco/verifica_v171.py al
manifiesto (225 archivos clave,
epoca 2) y la insignia
tls_cero_signos en ambas
corridas: 0-RTT TLS 1.3 en signos
con anti-replay fail-closed, NST
early_data max 1024, VOID171,
registro early c e traffic, EOED
early, cache persistente con
flock/fsync/relectura, interop
OpenSSL -early_data y vetos 2027.
C40 cumple solo medido; bloqueos
abiertos.

v172 suma eco/tls-cliente-completa,
eco/tls-servidor-completa (signos y
ELF) y eco/verifica_v172.py al
manifiesto (230 archivos clave,
epoca 2) y la insignia
tls_completa_signos en ambas
corridas: handshake general +
cadena/vigencia/CRL/OCSP
combinados en signos con cadena
fresca propia, suites 1302/1301/
1303, grupos x25519/secp256r1/
secp384r1, status_request en el CH
general, cadena hoja+intermedia+
raiz fijada, vigencia pared, CRL
del cwd y OCSP grapado good antes
de CertificateVerify, interop
OpenSSL forzando suites/grupos y
vetos 2015/2016/2017/2018/2019/
2020/2028. C41 cumple solo medido;
bloqueos abiertos.

v173 suma politica/despliega_servicio.py
y eco/verifica_v173.py al manifiesto
(232 archivos clave, epoca 2) y
endurece la insignia aislamiento_ia:
despliegue con uid_servicio dedicado
distinto de la IA, socket solo 0660
grupo gid_ia, arbol servicio 0700,
compilador/signos 0700,
config/politica/publica 0600, hashes
de despliegue, supervisor root minimo
que no lee politica/cliente e hijo
uid_servicio que atiende la compuerta;
20 ataques directos como uid IA todo
EACCES y arranques malos exit 9. C42
cumple solo medido y C16 queda
actualizado a ese despliegue; sin
programas signos nuevos, catalogo 168
y cuenta 26568851 B intactos, bloqueos
C08..C13 abiertos.

v174 suma tls/antireplay.py y
eco/verifica_v175.py al manifiesto
(234 archivos clave, epoca 2) y la
insignia antireplay_restauracion en
ambas corridas: testigo con espejo de
cabeza en dir separado y guardia de la
cache 0-RTT con espejo de prefijo;
restaurar, truncar o borrar un lado
veta fail-closed, cola rota sin espejar
y espejo una entrada atras se recuperan.
El espejo va integrado en el flujo real
antireplay_persistente. C43 cumple solo
medido; sin programas signos nuevos,
catalogo 168 y cuenta 26568851 B
intactos, bloqueos C08..C13 abiertos.
Restaurar ambos lados al mismo snapshot
sigue indetectable aqui (C09).

v175 suma eco/verifica_v175.py al
manifiesto (235 archivos clave, epoca 2)
y la insignia cripto_tiempo_constante
en ambas corridas: estructural AES/
GHASH/escalares/RSA/comparaciones,
vectores diferenciales Ed25519/P-256/
P-384 y timing grueso P-256. C44 cumple
solo medido, sin prueba formal de canal
lateral; catalogo 168 y cuenta 26507515 B
(61336 B menos que v174), bloqueos
C08..C13 abiertos.

v176 suma eco/verifica_v176.py al
manifiesto (236 archivos clave, epoca 2)
y la insignia ecdsa_der_flake en ambas
corridas: raiz DER 00||magnitud 31 B
bit alto rechazado 2002, reproducido
antes 4/1329, vectores DER y 2000
conexiones pareja ECDSA sin fallos.
C45 cumple solo medido; catalogo 168
y cuenta 26508893 B, bloqueos
C08..C13 abiertos.

v177 suma eco/verifica_v177.py al
manifiesto (237 archivos clave, epoca 2)
y la insignia fuzz_adversarial en ambas
corridas: diferencial espejo void_ia
contra voidc.check, mutaciones contra
signos/voidc-auto, memoria borde y JSON
estricto, 124634 casos, 0 discrepancias.
C46 cumple solo medido; catalogo 168
y cuenta 26508894 B, bloqueos
C08..C13 abiertos.

v178 suma eco/verifica_v180.py al
manifiesto (238 archivos clave, epoca 2)
y la insignia reproducibilidad_limpia
en ambas corridas: paquetes dos veces
byte a byte sin privadas, dos arboles
limpios entornos distintos, catalogo
168 recompilado x86 y punto fijo byte
a byte. C47 cumple solo medido;
catalogo 168 y cuenta 26508894 B
intacta, bloqueos C08..C13 abiertos.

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
