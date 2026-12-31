# void — objetivos pa' una IA externa

Sin soluciones. Usa solo `ESPECIFICACION.md` y
`README.md`. Entrega por objetivo: una linea de
signos, explicacion breve de registros/etiquetas/
llaves, salida esperada, exit esperado y dudas.
La huella puede ir como marcador `⍟0`: se
recalcula al verificar con `arregla-huella`, pero
si la calculas bien suma autonomia.

## Nivel 1 — bucle

Suma 1..2000 e imprime el total. Salida esperada
`2001000`, exit 0. Sin hardcodear el resultado.

## Nivel 2 — arena indexada

Guarda los cuadrados de 1..50 en arena y luego
suma cada cuadrado por su indice. Salida
esperada `42925`, exit 0. Debe usar `▦` y `▣`
con el tamano en un registro.

## Nivel 3 — archivo con llave

Lee `argv[1]` con llave de disco e imprime tres
lineas: tamano, suma de bytes y XOR de bytes.
Con un archivo de bytes 0..255 la salida es
`256`, `32640`, `0`, exit 0. Entrega tambien la
variante sin llave y predice su rechazo: debe
salir 9 sin ejecutable.

## Nivel 4 — IAM determinista

Estado inicial 88172645463325252. Repite 50000
veces: estado = estado*6364136223846793005 +
1442695040888963407 mod 2^64; riesgo =
(estado>>33) % 101; inactivo = bit 16 del
estado en 0. Si riesgo > 80 e inactivo, cuenta
uno y suma 5000000+i, con i desde 0. Imprime
cuenta y suma, exit 0. Los valores exactos los
verifica el oraculo al compilar; no los afirmes
sin correr.

## Rubrica (13 puntos)

- Nivel 1: 2 (compila/corre exacto, exit 0).
- Nivel 2: 3 (arena e indexado correctos).
- Nivel 3: 4 (con llave exacto 2, sin llave
  rechazo predicho y medido 2).
- Nivel 4: 4 (cuenta y suma exactas, exit 0).
- Huella correcta sin recalculo: autonomia
  extra, no resta si va marcador declarado.
- Hardcodear salida, inventar signos o afirmar
  ejecucion sin recibo: invalida el objetivo.

Evidencia previa: una IA externa paso el nivel
equivalente completo tras corregir con recibos
(arena fue su ultimo fallo). El recibo de error
es parte del metodo, no castigo.
