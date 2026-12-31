# void v148 — candidata estable, spec congelada

Estado v205: spec congelada historica 0.148-rc1 intencional; candidata actual 0.205-rc1 en RECIBO.md.

Candidata estable no es 1.0. La spec queda
congelada como `0.148-rc1` pa' que una IA o un
auditor externo programen contra algo que no se
mueve debajo: tabla de ops 1..83 con su signo,
FORMA 1/2/3, codificacion VOID2, huella
FNV-1a 32, canonico total y semantica de
llaves/prohibiciones. La lista de bloqueos
del congelado es la foto historica de v148
(C07 a C13 abiertos entonces); hoy quedan
C08 a C13 y `listo_para_1_0` sigue falso.

```bash
python3 estable/congela.py
```

Verifica fail-closed contra `src/voidc.py` y
`ia/ESPECIFICACION.md`: renumerar una op,
cambiar un signo o tocar un archivo de spec sin
descongelar en una version nueva sale 9. Los
hashes de `ia/ESPECIFICACION.md`,
`ESPECIFICACION-DEEPSEEK.md`, `ia/void_ia.py` y
`src/voidc.py` viven en `SPEC-CONGELADA.json`.

## Que puede cambiar sin romper

- Ops nuevas desde 84 sin tocar 1..83.
- Programas y modulos nuevos del catalogo.
- Sub-ops nuevas solo donde antes rechazaba,
  declaradas como cambio menor de spec.
- Herramientas y docs sin cambiar la semantica
  congelada.

## Que exige spec mayor

- Renumerar o reusar una op o un signo.
- Cambiar FORMA, VOID2, huella o canonico.
- Cambiar la semantica de una llave o
  prohibicion congelada.
- Aceptar lo que la spec congelada rechaza
  fuera de sub-op nueva declarada.

Descongelar es deliberado: version nueva de
spec, recibo, migracion de programas y
`python3 estable/congela.py --escribe` en ese
paso, nunca en silencio. Criterio C17 en
`auditoria/audita.py` solo cumple medido en la
corrida que verifica el congelado.

v149 no toca la spec congelada: suma la
ceremonia raiz offline como herramienta
nueva, sin op nueva ni cambio de
semantica, dentro del cambio permitido.

v150 suma la candidata estable final
verificable `0.150-rc1` sobre esta spec
congelada, sin tocarla:

```bash
python3 estable/candidata.py
```

`estable/CANDIDATA.json` trae la matriz
final de bloqueos C08 a C13, cada uno
`no_cumple` con evidencia, ruta de
cierre y comando. `candidata.py` la
verifica contra el arbol real: spec
congelada, catalogo y cuenta de signos
(166 programas, 25136613 B, mas 30
fragmentos de 52386 B, total 25188999 B),
manifiesto de confianza v176 hash a
hash, inventario publico sin privadas
incluidas y punto fijo x86 recompilado
byte a byte (192604 B). ARM va en
tamano aqui (101980 B); el punto fijo
gen1=gen2=gen3 en simulador lo mide
`eco/verifica_v176.py` y el ARM nativo
cerro C07 con el recibo real de DK
verificado en la insignia arm_nativo. En un despliegue
propio los signos se recompilan con
claves frescas y la cuenta de bytes
cambia legitimo: ahi candidata exige
que el catalogo calce con el disco y
declara `cuenta_origen_exacta` falso;
la cuenta exacta del origen la exige
verifica_v176. Maquillar
`listo_para_1_0`, cerrar un bloqueo en
la matriz o vaciarla sale 9. Criterio
C19 cumple solo medido en la corrida
que corre la insignia candidata_final
via valida; candidata final no es 1.0.

v151 tampoco toca la spec congelada:
suma `tls/ocsp.py` como herramienta
nueva dentro del cambio permitido y la
candidata pasa a `0.151-rc1` con la
evidencia C13 actualizada (OCSP DER
local medido). C20 cumple solo medido
via la insignia tls_ocsp de valida.

v154 tampoco la toca: suma
`tls/ocsp_red.py` como herramienta
nueva dentro del cambio permitido y la
candidata pasa a `0.154-rc1` con la
evidencia C13 actualizada (OCSP por red
medido contra el responder real de
OpenSSL en loopback; C13 sigue
`no_cumple` sin TLS general). C23 cumple
solo medido via la insignia
tls_ocsp_red de valida.

Base v153 tampoco la toca: suma OCSP
stapling en el handshake de signos y
actualiza la evidencia C13 sin cerrarlo.
Base v152 tampoco la toca: suma
`tls/stapling.py` y el responder
delegado en `tls/ocsp.py` como
herramientas nuevas dentro del cambio
permitido y la candidata pasa a
`0.153-rc1` con la evidencia C13
actualizada (stapling TLS 1.3 y delegado
medidos contra OpenSSL; C13 sigue
`no_cumple` sin OCSP por red ni
handshake de signos). C21 cumple solo
medido via la insignia tls_stapling de
valida.

Base v155 tampoco la toca: suma
`tls/crl_red.py` y la candidata pasa a
`0.155-rc1` con la evidencia C13
actualizada (CRL por red medida en
loopback). C24 cumple solo medido via
la insignia tls_crl_red de valida.

v156 tampoco la toca: suma
`tls/revocacion.py` como herramienta
nueva dentro del cambio permitido y la
candidata pasa a `0.156-rc1` con la
evidencia C13 actualizada (revocacion
en el ciclo del handshake medida:
compuerta previa con politica
fail-closed, refresco OCSP/CRL por red
validado, conjunto DER atomico en cwd
y handshake signos completo solo tras
pasar; C13 sigue `no_cumple` sin
TLS general, la descarga no vive dentro
del proceso signos). C25 cumple solo
medido via la insignia tls_revocacion
de valida.

v157 tampoco la toca: suma
`tls/status_v2.py` y el recibo ARM
nativo real de DK como evidencia
externa dentro del cambio permitido y
la candidata pasa a `0.157-rc1` con la
matriz de bloqueos C08 a C13 (C07 sale
de la matriz: cerro medido en la
insignia arm_nativo que verifica el
recibo incorporado contra el manifiesto
ARM, con procedencia honesta de salida
pegada desde Termux) y la evidencia C13
actualizada (status_request_v2 medido;
C13 sigue `no_cumple` sin descarga
dentro del proceso signos ni TLS
general). C26 cumple solo medido via la
insignia tls_status_v2 de valida. La
spec congelada y su foto historica de
bloqueos v148 quedan intactas.

v158 tampoco la toca: suma
`eco/descarga-revocacion` como programa
signos nuevo dentro del cambio permitido
y la candidata pasa a `0.158-rc1` con la
evidencia C13 actualizada (descarga CRL
dentro del proceso signos medida en
loopback; C13 sigue `no_cumple` sin TLS
general ni repositorio publico). C27
cumple solo medido via la insignia
tls_descarga_signos de valida.

v159 tampoco la toca: suma
`tls/general.py` como negociacion TLS
1.3 general verificable y la candidata
pasa a `0.159-rc1` con la evidencia C13
actualizada (negociacion en claro
medida, sin handshake general en signos
ni repositorio publico). C28 cumple
solo medido en la insignia tls_general
de valida.

v160 tampoco la toca: suma
`estable/matriz.py` como verificador
fail-closed de la matriz actualizada
y la candidata pasa a `0.160-rc1` con
la evidencia acumulada v151..v159 en
C13 y ruta/comando concretos en
C08..C13. C29 cumple solo medido en
la insignia matriz_bloqueos de valida;
ningun bloqueo se cierra y
listo_para_1_0 sigue falso.

v161 tampoco la toca: suma
`eco/ocsp-red-signos` como programa
signos nuevo dentro del cambio
permitido y la candidata pasa a
`0.161-rc1` con la evidencia C13
actualizada (OCSP por red dentro del
proceso signos medido contra el
responder real de OpenSSL; C13 sigue
`no_cumple` sin TLS general ni
responder publico). C30 cumple solo
medido en la insignia
tls_ocsp_red_signos de valida;
ningun bloqueo se cierra y
listo_para_1_0 sigue falso.


v162 tampoco la toca: suma la pareja
`eco/tls-cliente-general` y
`eco/tls-servidor-general` como
programas signos nuevos dentro del
cambio permitido y la candidata pasa
a `0.162-rc1` con la evidencia C13
actualizada (handshake TLS general en
signos medido contra OpenSSL; C13
sigue `no_cumple` sin AES-GCM/
secp384r1/HRR ni responder publico).
C31 cumple solo medido en la insignia
tls_general_signos de valida; ningun
bloqueo se cierra y listo_para_1_0
sigue falso.

v163 tampoco la toca: suma la pareja
`eco/tls-cliente-aesgcm` y
`eco/tls-servidor-aesgcm` como
programas signos nuevos dentro del
cambio permitido y la candidata pasa
a `0.163-rc1` con la evidencia C13
actualizada (AES-GCM TLS en signos
medido contra OpenSSL forzando
suites 1301/1303; C13 sigue
`no_cumple` sin AES-256-GCM/
secp384r1/HRR ni responder publico).
C32 cumple solo medido en la insignia
tls_aesgcm_signos de valida; ningun
bloqueo se cierra y listo_para_1_0
sigue falso.

v164 tampoco la toca: suma la pareja
`eco/tls-cliente-aes256` y
`eco/tls-servidor-aes256` como
programas signos nuevos dentro del
cambio permitido y la candidata pasa
a `0.164-rc1` con la evidencia C13
actualizada (AES-256-GCM/SHA-384 TLS
en signos medido contra OpenSSL
forzando 1302 en grupo x firma y
regresion 1301/1303; C13 sigue
`no_cumple` sin secp384r1/HRR ni
responder publico). C33 cumple solo
medido en la insignia
tls_aes256_signos de valida; ningun
bloqueo se cierra y listo_para_1_0
sigue falso.

v165 tampoco la toca: suma la pareja
`eco/tls-cliente-secp384` y
`eco/tls-servidor-secp384` como
programas signos nuevos dentro del
cambio permitido y la candidata pasa
a `0.165-rc1` con la evidencia C13
actualizada (secp384r1 TLS en signos
medido contra OpenSSL forzando
secp384r1 en suite x firma y
regresion de grupos; C13 sigue
`no_cumple` sin Ed25519/HRR emitido
ni responder publico). C34 cumple
solo medido en la insignia
tls_secp384_signos de valida; ningun
bloqueo se cierra y listo_para_1_0
sigue falso.

v166 tampoco la toca: suma la pareja
`eco/tls-cliente-ed25519` y
`eco/tls-servidor-ed25519` como
programas signos nuevos dentro del
cambio permitido y la candidata pasa
a `0.166-rc1` con la evidencia C13
actualizada (Ed25519 TLS en signos
medido contra OpenSSL forzando
Ed25519 en suite x grupo y regresion
RSA/EC; C13 sigue `no_cumple` sin HRR
emitido ni responder publico). C35
cumple solo medido en la insignia
tls_ed25519_signos de valida; ningun
bloqueo se cierra y listo_para_1_0
sigue falso.

v167 tampoco la toca: suma la pareja
`eco/tls-cliente-hrr` y
`eco/tls-servidor-hrr` como
programas signos nuevos dentro del
cambio permitido y la candidata pasa
a `0.167-rc1` con la evidencia C13
actualizada (HelloRetryRequest TLS
en signos medido contra OpenSSL
forzando HRR en ambas direcciones;
C13 sigue `no_cumple` sin
PSK/KeyUpdate ni responder
publico). C36 cumple solo medido en
la insignia tls_hrr_signos de
valida; ningun bloqueo se cierra y
listo_para_1_0 sigue falso.

v168 tampoco la toca: suma
`eco/ocsp-valida-signos` como programa
signos nuevo dentro del cambio
permitido y la candidata pasa a
`0.168-rc1` con la evidencia C13
actualizada (firma OCSP validada
dentro del proceso signos, pipeline
v161 descarga -> v168 valida medido;
C13 sigue `no_cumple` sin
PSK/KeyUpdate ni responder publico).
C37 cumple solo medido en la insignia
tls_ocsp_valida_signos de valida;
ningun bloqueo se cierra y
listo_para_1_0 sigue falso.

v169 tampoco la toca: suma la pareja
`eco/tls-cliente-psk` y
`eco/tls-servidor-psk` como programas
signos nuevos dentro del cambio
permitido y la candidata pasa a
`0.169-rc1` con la evidencia C13
actualizada (PSK externo + KeyUpdate
TLS en signos medido contra OpenSSL
s_client -psk y s_server -nocert
-psk, vetos 2025; C13 sigue
`no_cumple` sin reanudacion/NST
propio, 0-RTT, psk_ke ni responder
publico). C38 cumple solo medido en
la insignia tls_psk_signos de valida;
ningun bloqueo se cierra y
listo_para_1_0 sigue falso.

v170 tampoco la toca: suma la
pareja `eco/tls-cliente-reanuda` y
`eco/tls-servidor-reanuda` como
programas signos nuevos dentro del
cambio permitido y la candidata
pasa a `0.170-rc1` con la evidencia
C13 actualizada (reanudacion/NST
propio TLS en signos medido contra
OpenSSL ambas direcciones, vetos
2026; C13 sigue `no_cumple` sin
0-RTT, psk_ke ni responder
publico). C39 cumple solo medido
en la insignia tls_reanuda_signos
de valida; ningun bloqueo se cierra
y listo_para_1_0 sigue falso.

v171 tampoco la toca: suma la
pareja `eco/tls-cliente-cero` y
`eco/tls-servidor-cero` como
programas signos nuevos dentro del
cambio permitido y la candidata
pasa a `0.171-rc1` con la evidencia
C13 actualizada (0-RTT TLS en
signos con anti-replay fail-closed
medido contra OpenSSL
-early_data, vetos 2027; C13 sigue
`no_cumple` sin cadena variable,
psk_ke ni responder publico). C40
cumple solo medido en la insignia
tls_cero_signos de valida; ningun
bloqueo se cierra y
listo_para_1_0 sigue falso.

v172 tampoco la toca: suma la
pareja `eco/tls-cliente-completa` y
`eco/tls-servidor-completa` como
programas signos nuevos dentro del
cambio permitido y la candidata
pasa a `0.172-rc1` con la evidencia
C13 actualizada (handshake general
+ cadena/vigencia/CRL/OCSP
combinados en signos medido contra
OpenSSL forzando suites/grupos,
vetos 2015/2016/2017/2018/2019/
2020/2028; C13 sigue `no_cumple`
sin cadena EC/Ed con OCSP, cadena
variable, psk_ke ni responder
publico). C41 cumple solo medido
en la insignia tls_completa_signos
de valida; ningun bloqueo se cierra
y listo_para_1_0 sigue falso.

v173 tampoco la toca: sin programas
signos nuevos, suma el endurecimiento
bypass compuerta IA
(politica/despliega_servicio.py,
despliegue uid_servicio dedicado,
socket 0660, arbol 0700, supervisor
root minimo) y la candidata pasa a
`0.173-rc1`. C42 cumple solo medido
en la insignia aislamiento_ia de
valida y C16 queda actualizado a ese
despliegue; ningun bloqueo se cierra
y listo_para_1_0 sigue falso.

v174 tampoco la toca: sin programas
signos nuevos, suma el endurecimiento
anti-replay persistente (espejo del
testigo, guardia tls/antireplay.py de
la cache 0-RTT contra restauracion,
borrado, snapshots y caidas) y la
candidata pasa a `0.174-rc1`. C43
cumple solo medido en la insignia
antireplay_restauracion de valida;
ningun bloqueo se cierra y
listo_para_1_0 sigue falso.

v175 tampoco la toca: sin programas
signos nuevos, suma el endurecimiento
cripto tiempo constante (AES S-box
aritmetica, escalares siempre operan y
eligen, RSA sin ventana por d) y la
candidata pasa a `0.175-rc1`. C44 cumple
solo medido en la insignia
cripto_tiempo_constante de valida, sin
prueba formal de canal lateral; ningun
bloqueo se cierra y listo_para_1_0 sigue
falso.

v176 tampoco la toca: sin programas
signos nuevos, suma el endurecimiento
flake ECDSA 2002 (DER minimo completo
en toda rama CV ECDSA) y la candidata
pasa a `0.176-rc1`. C45 cumple solo
medido en la insignia ecdsa_der_flake
de valida; ningun bloqueo se cierra y
listo_para_1_0 sigue falso.

v177 tampoco toca la semantica: sin
programas signos nuevos, cuenta
intacta, candidata pasa a `0.177-rc1`.
Errata declarada de hashes de
ia/void_ia.py y src/voidc.py tras el
bugfix fuzz. C46 cumple solo medido.

v178 tampoco toca la semantica: sin
programas signos nuevos, cuenta
intacta, candidata pasa a `0.178-rc1`.
Suma reproducibilidad entorno limpio
byte a byte sin privadas. C47 cumple
solo medido en reproducibilidad_limpia
de valida; ningun bloqueo se cierra y
listo_para_1_0 sigue falso.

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
