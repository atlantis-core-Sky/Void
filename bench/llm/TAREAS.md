# Tareas

Estado: **UNVERIFIED** en cuanto a modelos: ninguna tarea se
ha corrido con un modelo externo. Las salidas esperadas se
calcularon con una referencia independiente fuera del arbol
al crear el catalogo. El catalogo que manda es `tareas.json`;
este archivo lo explica y, si difieren, manda el JSON.

## Diseno

Seis tareas deterministas de computo cerrado: sin entrada,
sin archivos, sin red, sin reloj y sin azar. Cada programa
imprime enteros, uno por linea, y termina con codigo 0. Los
enteros intermedios estan acotados para caber en 64 bits con
signo, de modo que ningun lenguaje dependa de desbordamiento
ni de enteros de precision arbitraria. La dificultad sube de
un bucle modular a una mochila 0/1.

| Id | Nivel | Que exige | Salida esperada |
|---|---|---|---|
| `t01_secuencia_modular` | 1 | bucle y modulo | `89479`, `22766675` |
| `t02_primos` | 2 | criba o division, conteo y suma | `5133`, `121013308` |
| `t03_orden_mediana` | 3 | generar con LCG de 64 bits, ordenar 999 valores, resumir | `88`, `47744`, `99916`, `48060111`, `46813` |
| `t04_hash_doble_modular` | 2 | dos acumuladores modulares y conteo | `416070282`, `564601327`, `2188` |
| `t05_matriz` | 3 | matrices 24x24 y producto | `1203483`, `29302132`, `48423`, `62589` |
| `t06_mochila` | 4 | programacion dinamica 0/1 con desempate por menor peso | `347`, `118` |

El enunciado exacto que recibe el modelo es el campo
`enunciado` de `tareas.json`, insertado en
`prompts/plantilla.md`. No se anaden ejemplos de salida al
prompt: la salida esperada no viaja en el prompt inicial, y
en el feedback de reparacion viaja solo en el formato fijo
del protocolo, igual para los cuatro lenguajes.

## Comparacion de salida

El scorer normaliza solo espacios al final de cada linea y
lineas vacias al final. Todo lo demas es exacto: orden,
cantidad de lineas y valores. Texto extra en stdout es
`salida_incorrecta`, aunque los numeros esten entre el texto.
El codigo de salida debe ser 0.

## Variante oculta

Para la fase oculta descrita en `PROTOCOLO.md` se generan
tareas con la misma estructura y constantes distintas. El
catalogo oculto usa el mismo formato JSON y se pasa con
`scorer.py --tareas <ruta>`. Las constantes de este catalogo
publico no se reutilizan en la fase oculta de una corrida que
pretenda concluir algo.
