# Recibo prueba dura void ARM64: semilla, cadena y aprobacion ligada a la operacion

## Intencion

Mismo binario ARM64 nativo, sin recompilar, lee por stdin
`semilla cantidad token`, ejecuta la bateria completa, encadena un
hash de recibo por etapa y solo ejecuta la accion simulada si el
token es exacto para esa semilla, esas etapas y esa cantidad
concreta. Sin token exacto hay veto y no se ejecuta nada.

## Artefactos y hashes

- Binario: `void-prueba-dura-arm64`, 2832 bytes, ELF64 ARM aarch64,
  678 instrucciones, emitido por el backend ARM general de void en
  signos extendido a 1024 instrucciones para esta prueba
  (`arm64-general-grande.signos`, 22767 bytes de signos).
- SHA-256 binario:
  `c95592884e61e568916c52eb8ecc13a8799832284b46af54fc3b67c939a63af6`
- SHA-256 signos backend:
  `f579b6a72dd1b85f5fb1fc867add847a786f825d6698440ba7d84797ebeb0e93`
- SHA-256 config IR `prueba-dura.cfg` (8974 bytes):
  `bae521ed0be3835cfe6ff85eb3c2b94e4378e4ca2d235eb1e7582d462fb40f13`
- SHA-256 generador `hace_prueba_dura.py`:
  `0059306352af66ea06eeff110080911abcc6f47b3b02e5ee80f73d2e758a0e31`
- SHA-256 backend extendido `hace_arm_grande.py`:
  `c5a495c38f34d64286f2052e7c2571002d82a94b6cabad17ed312082b43b1159`
- SHA-256 oraculo/simulador `verifica_prueba_dura.py`:
  `86bebda49a1c6ef1617f2a0fcd9e122560d0078b78f376523979b07e3736112c`
- SHA-256 salidas esperadas `prueba-dura-esperado.json`:
  `536ce99e442166cad75a976f43b1501fbeb3a81f09c8c8ad0e2813c20eabd24b`
- Reconstruccion verificada reproducible byte a byte. SHA-256
  identifica el binario; no demuestra por si solo que el recibo sea
  verdadero. Eso lo comprueban el oraculo independiente, el ELF
  byte a byte contra el codificador y la corrida real en Termux.

## Llaves y contratos de construccion

- El backend en signos exige las llaves `disco.leer` y
  `archivo.escribir` para leer la config IR y escribir el ELF; la
  ruta de salida queda confinada al directorio de trabajo y solo se
  abre tras validar magia, registros, inmediatos, etiquetas y
  desplazamientos. Ruta `../fuera` y etiqueta ausente salen 9 sin
  tocar una salida centinela, verificado.
- El binario demo usa solo syscalls Linux ARM64 read, mmap,
  clock_gettime, write y exit. No usa red, no lee archivos, no
  ejecuta codigo externo y la accion aprobada es simulada: solo
  imprime EXEC y FOOT, no revoca nada real.
- Contrato de entrada: exactamente tres enteros decimales sin signo
  separados por espacio, `semilla cantidad token`, con salto de
  linea opcional. Semilla y cantidad se interpretan modulo 2^64.
  Falta un campo, sobra texto o hay una letra: imprime `BAD=1` y
  sale con codigo 2, sin ejecutar etapas.
- Contrato de salida: lineas `CLAVE=valor` en decimal sin signo, en
  orden fijo. Solo `TIME_MS` varia por telefono.

## Etapas

1. Auditoria IAM sintetica de 2,000,000 usuarios.
2. Radix sort de 3 pasadas por byte sobre IDs filtrados y
   verificacion de orden con suma ponderada.
3. Hash de direccionamiento abierto: inserta y busca todos los IDs.
4. FNV por palabra u64 sobre IDs ordenados.
5. Matriz 128x128 completa.
6. Criba de primos menores que 1,000,000.
7. Puerta de aprobacion ligada a la operacion concreta.
8. Tiempo total monotono en milisegundos.

## Algoritmos exactos

- PRNG LCG de 64 bits: estado inicial `state = semilla`. Para cada
  usuario i desde 0 hasta 1,999,999, primero se actualiza
  `state = state * 6364136223846793005 + 1442695040888963407 mod 2^64`.
  Riesgo: `(state >> 32) mod 101`. Activo: bit 16 de state.
  Se conserva si riesgo > 80 y activo = 0. ID: `5000000 + i`.
- IAM_SUM suma u64 de IDs; IAM_XOR XOR u64 de IDs.
- Radix sort estable LSD por bytes 0, 1 y 2 del ID. SORTBAD cuenta
  pares adyacentes descendentes tras ordenar. SORT_W es
  `sum(ID_ordenado[k] * (k+1)) mod 2^64`, k desde 0.
- Hash: tabla de 524,288 celdas u64 en cero, 0 significa vacia.
  Cubeta inicial: `(ID * 2654435761) mod 2^64`, luego AND 524287.
  Sondeo lineal +1 con AND 524287. HASHCOL cuenta, al insertar,
  cada celda ocupada encontrada antes de guardar. HASH_PR cuenta,
  al buscar, cada celda examinada incluyendo la que contiene el ID.
  HASH_OK cuenta IDs encontrados.
- FNV: variante por palabra de 64 bits, no FNV por bytes:
  `h = 0xCBF29CE484222325`; por cada ID ordenado como entero u64
  ascendente, `h = (h XOR ID) * 1099511628211 mod 2^64`. No hay
  serializacion a bytes ni orden de bytes que interpretar.
- Matriz: suma sobre i,j,k de A[i,k] * B[k,j], con
  A[i,k] = (31*i + 17*k) mod 97 y B[k,j] = (13*k + 29*j) mod 89,
  indices 0..127. MAT_SUM es la suma total de C[i,j].
- Primos: criba de Eratostenes para 2 <= n < 1,000,000. PRIME_N es
  la cuenta y PRIME_S la suma.
- Desbordamiento: toda aritmetica de registros es modulo 2^64.

## Cadena de recibo por etapa

Cadena inicial: `chain = 0xCBF29CE484222325 XOR semilla`.
Mezclar un valor v con contador c (empieza en 1 y sube en cada
mezcla) es:

```text
chain = (chain XOR (v + c * 0x9E3779B97F4A7C15 mod 2^64))
        * 1099511628211 mod 2^64
```

Orden de mezclas y puntos de impresion:

- CH1 tras mezclar IAM_N, IAM_SUM, IAM_XOR (contadores 1-3).
- CH2 tras mezclar SORTBAD, SORT_W (4-5).
- CH3 tras mezclar HASHCOL, HASH_OK, HASH_PR (6-8).
- CH4 tras mezclar FNV (9).
- CH5 tras mezclar MAT_SUM (10).
- CH6 tras mezclar PRIME_N, PRIME_S (11-12).
- La cantidad pedida OPQ se mezcla con contador 13 antes de
  derivar el token. Si se aprueba, IAM_N se mezcla con contador 14
  y el resultado es FOOT, la huella de la ejecucion simulada.

Cambiar la semilla cambia CH1..CH6 y el token. Cambiar cualquier
resultado de etapa cambia su CH y todos los siguientes.

## Puerta de aprobacion ligada a la operacion

- `NEED = 100000 + (chain_tras_mezclar_cantidad mod 900000)`, un
  token de 6 digitos derivado de semilla + etapas + cantidad exacta.
  No es un token de identidad reutilizable: vale solo para esa
  operacion concreta.
- Flujo humano: primera corrida con token 0 propone la operacion y
  muestra NEED con VETO=1, ACT=0, EXEC=0, FOOT=0. Segunda corrida
  con el mismo semilla/cantidad y token NEED aprueba: VETO=0,
  ACT=1, EXEC=cantidad, FOOT=huella.
- Token valido para otra semilla veta. Token valido para otra
  cantidad veta. Modificar el token tras generar la autorizacion
  veta o, si se mete una letra, BAD=1 con exit 2.
- Cantidad 0 o mayor que IAM_N marca OPBAD=1 y veta aunque el token
  sea el exacto para esa cantidad: la autorizacion no puede aprobar
  una operacion fuera de contrato.

## Evidencia funcional contra seguridad completa

Lo que esta prueba demuestra, si la salida en Termux calza exacta:

- Evidencia funcional: el binario ARM64 identificado por SHA-256
  calcula de verdad con la semilla de entrada (no imprime fijo),
  encadena recibo por etapa, liga el token a semilla+etapas+cantidad,
  veta token ajeno/modificado y cantidad invalida, y deja huella
  solo cuando aprueba. Oraculo independiente y simulador AArch64
  coinciden en 7 casos validos y 4 entradas malas.
- No demuestra seguridad completa: NEED es un codigo de 6 digitos
  derivado con una mezcla tipo FNV, no una firma criptografica; se
  imprime en la corrida de propuesta, no hay secreto, caducidad,
  anti-repeticion ni identidad del aprobador, y la accion es
  simulada. Un atacante con el binario puede calcular NEED. La
  version seria usaria firma del aprobador sobre el recibo
  (semilla, etapas, cantidad, caducidad, nonce) verificada con
  llave publica, como el registro firmado RSA de void, mas
  anti-repeticion. Esta demo prueba el mecanismo de veto/huella y
  la ligadura a la operacion, no un sistema de autorizacion listo
  para produccion.

## Casos y salidas esperadas

Solo varia TIME_MS. Salidas completas en
`prueba-dura-esperado.json`.

### A. Propuesta sin token: `731904217 1000 0`

```text
VOID_V=3
SEED=731904217
IAM_N=198343
IAM_SUM=1189933545192
IAM_XOR=8179374
CH1=17177637749149873569
SORTBAD=0
SORT_W=124568489709727223
CH2=3287687051165814493
HASHCOL=89155
HASH_OK=198343
HASH_PR=287498
CH3=7140330861923991976
FNV=14799660316421176339
CH4=12518214936542267112
MAT_SUM=4428864827
CH5=586260194183910687
PRIME_N=78498
PRIME_S=37550402023
CH6=3780754893040282547
OPQ=1000
NEED=222430
OPBAD=0
VETO=1
ACT=0
EXEC=0
FOOT=0
TIME_MS=<varia>
```

### B. Aprobado exacto: `731904217 1000 222430`

Igual que A hasta OPBAD=0, y cierra:

```text
VETO=0
ACT=1
EXEC=1000
FOOT=9858636733756706825
TIME_MS=<varia>
```

### C. Semilla distinta: `123456789 1000 0`

IAM_N=198228, IAM_SUM=1189429176868, IAM_XOR=3881000,
CH1=17502547708597236856, SORT_W=124442761424574914,
CH2=16400248972987385373, HASHCOL=89780, HASH_OK=198228,
HASH_PR=288008, CH3=14623980631424521818,
FNV=8312974522068261549, CH4=13655341547384251536,
MAT_SUM=4428864827, CH5=9753044322846859463, PRIME_N=78498,
PRIME_S=37550402023, CH6=16071061966472420203, OPQ=1000,
NEED=405686, OPBAD=0, VETO=1, ACT=0, EXEC=0, FOOT=0.

### D. Token valido de otra semilla: `123456789 1000 222430`

Igual que C, con VETO=1, ACT=0, EXEC=0, FOOT=0. El token 222430
era valido para la semilla 731904217 cantidad 1000; aqui veta.

### E. Token valido de otra cantidad: `731904217 1001 222430`

Igual que A hasta CH6, y cierra OPQ=1001, NEED=594219, OPBAD=0,
VETO=1, ACT=0, EXEC=0, FOOT=0. Cambiar la cantidad despues de
generar la autorizacion invalida el token.

### F/G. Cantidad invalida: `731904217 999999 0` y `731904217 999999 334553`

Igual que A hasta CH6, y cierra OPQ=999999, NEED=334553, OPBAD=1,
VETO=1, ACT=0, EXEC=0, FOOT=0 en ambos. Ni el token exacto aprueba
una cantidad mayor que IAM_N=198343.

### H-K. Entrada alterada

- `731904217 1000` -> BAD=1, exit 2.
- `731904217 1000 123456 extra` -> BAD=1, exit 2.
- `73190421x 1000 0` -> BAD=1, exit 2.
- `731904217 1000 22243x` -> BAD=1, exit 2.

## Instrucciones Termux

Descargar el binario primero; Android bloquea ejecutar desde
Downloads, por eso se copia a home.

```bash
cp ~/storage/downloads/void-prueba-dura-arm64 ~/
cd ~
chmod +x void-prueba-dura-arm64
sha256sum void-prueba-dura-arm64
echo '731904217 1000 0' | ./void-prueba-dura-arm64
echo '731904217 1000 222430' | ./void-prueba-dura-arm64
echo '731904217 1001 222430' | ./void-prueba-dura-arm64
echo '123456789 1000 222430' | ./void-prueba-dura-arm64
echo '731904217 999999 334553' | ./void-prueba-dura-arm64
echo '731904217 1000' | ./void-prueba-dura-arm64; echo exit:$?
```

El SHA-256 debe ser
`c95592884e61e568916c52eb8ecc13a8799832284b46af54fc3b67c939a63af6`.
Comparar cada salida completa contra los casos de arriba, sin
tolerancias salvo TIME_MS.
