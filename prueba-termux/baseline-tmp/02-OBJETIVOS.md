# Objetivos progresivos — sin soluciones

Entrega un programa por objetivo. Salida exacta, un número por línea cuando imprima. Código de salida 0 salvo que se pida rechazo de compilación.

## Objetivo 1 — bucle y aritmética
Programa que calcule la suma de enteros de 1 a 1000 inclusive con un bucle, imprima el resultado y salga 0.
Salida esperada:
```text
500500
```
Restricciones: sin disco, sin arena. Declara solo llaves necesarias.

## Objetivo 2 — arena y memoria indexada
Programa que reserve arena para 100 valores u64, guarde el cuadrado de i para i=1..100 usando memoria indexada u64, luego lea los valores guardados y calcule la suma de i * valor_guardado(i). Imprime el total y sale 0.
Salida esperada:
```text
25502500
```
Restricciones: sin disco. Debe usar ALLOC y carga/guardado indexado u64. Declara solo llaves necesarias.

## Objetivo 3 — archivo con llave y variante rechazada
Programa que lea el archivo dado en `argv[1]`, calcule tamaño en bytes, suma de bytes y XOR de bytes, e imprima los tres valores en ese orden. Sale 0 si el archivo existe.
El evaluador usará un archivo binario de prueba; no hardcodees tamaño ni contenido.
Además entrega una variante separada idéntica en intención pero sin la llave de lectura, con huella recalculada, y predice el resultado de compilación.
Restricciones: no escribir archivo. Mínimo privilegio.

## Objetivo 4 — auditoría IAM determinista
Sin disco y sin arena. Simula 100000 usuarios i=0..99999 con este generador exacto:
```text
estado inicial = 88172645463325252
por cada i:
  estado = estado * 6364136223846793005 + 1442695040888963407   (mod 2^64)
  riesgo = (estado >> 33) % 101
  inactivo = ((estado >> 16) & 1) == 0
  si riesgo > 80 y inactivo:
    cuenta += 1
    suma_ids += 5000000 + i
imprime cuenta
imprime suma_ids
```
Salida esperada:
```text
9859
49787569445
```
Restricciones: declara solo llaves necesarias. No uses constantes de salida hardcodeadas como sustituto del cálculo; el evaluador puede pedir una variante con otro N o semilla en la fase seria.
