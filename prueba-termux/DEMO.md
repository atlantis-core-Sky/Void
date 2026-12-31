# void demo ARM64 para Termux

Un solo binario ARM64 de 1,896 bytes, emitido por el backend ARM
general de void en signos. Sin Python, sin C, sin VM en el telefono.

Etapas reales en una corrida:

1. Auditoria IAM: 2,000,000 de usuarios sinteticos, filtra
   inactivos con riesgo mayor que 80.
2. Radix sort de 3 pasadas sobre los IDs filtrados y verificacion
   de orden con suma ponderada.
3. Hash: inserta y busca todos los IDs en tabla de 524,288 celdas,
   cuenta colisiones y sondeos.
4. FNV-1a de 64 bits sobre los IDs ordenados.
5. Matriz 128x128 completa.
6. Criba de primos hasta 1,000,000.
7. Tiempo total en milisegundos (varia por telefono).

## Correr en Termux

Descarga `void-demo-arm64` y luego:

```bash
cp ~/storage/downloads/void-demo-arm64 ~/
cd ~
chmod +x void-demo-arm64
time ./void-demo-arm64
```

Android bloquea ejecutar desde Downloads; por eso se copia a home.

## Salida esperada

```text
VOID_V=1
IAM_N=197834
IAM_SUM=1187447781505
IAM_XOR=908803
SORTBAD=0
SORT_W=123984416750351689
HASHCOL=88624
HASH_OK=197834
HASH_PR=286458
FNV=12403466103996515726
MAT_SUM=4428864827
PRIME_N=78498
PRIME_S=37550402023
TIME_MS=<varia>
```

## Verificacion

`verifica_demo.py` recalcula todo con un oraculo independiente,
compara el ELF byte a byte contra el oraculo de codificacion y
ejecuta el binario en un simulador AArch64 independiente:
salida exacta, exit 0, 120,890,562 pasos simulados.

Honesto: los datos IAM son sinteticos deterministas, no usuarios
reales; el tiempo depende del telefono; el binario es ARM64
escalar, sin NEON todavia.
