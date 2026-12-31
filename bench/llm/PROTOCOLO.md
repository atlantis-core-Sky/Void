# Protocolo reproducible

Estado: **UNVERIFIED**. Este protocolo no se ha ejecutado con
ningun modelo externo todavia. Describe como correrlo para
que dos personas, con los mismos modelos, obtengan celdas
comparables.

La medicion local `medicion_autoria.py` (v188) no es este
protocolo ni lo sustituye: no hay modelo, no hay celdas, no
hay pass@1/pass@3 y sus tareas de computo `c01..c06` no
resuelven el catalogo `t01..t06`. Solo comparte con este
protocolo el estimador declarado `tokens_aprox =
ceil(bytes/4)` y deja medidos, en local, la superficie de
autoria compacta contra verboso y Python, la aceptacion de
`autor()` sobre un corpus curado y la calidad del
diagnostico (causa, sugerencia, nodo) con reparacion
guionizada. X07 sigue **UNVERIFIED** hasta correr este
protocolo con un modelo externo y publicar las entregas.

## Unidad de medida

Una celda es (modelo, lenguaje, tarea, repeticion). Lenguajes:
`void`, `python`, `rust`, `go`. Tareas: las seis de
`tareas.json`. Repeticiones: 3 por celda, cada una en una
conversacion nueva, sin memoria de las demas celdas ni de las
otras repeticiones.

## Presupuesto igualado (lo que no se negocia)

El mismo para los cuatro lenguajes, por celda y repeticion:

| Recurso | Limite |
|---|---|
| Tokens de entrada por intento (prompt + contexto + feedback) | 6000 |
| Tokens de salida por intento | 4000 |
| Intentos (1 inicial + reparaciones con feedback) | 3 |
| Feedback por reparacion | 1000 caracteres, formato fijo |
| Timeout de compilacion al puntuar | 30 s |
| Timeout de ejecucion al puntuar | 5 s |
| Herramientas del modelo (web, ejecucion, archivos) | ninguna |

Los tokens que mandan son los que reporta la API o la
interfaz del modelo, registrados en el manifiesto. Si un
modelo no reporta tokens, la celda se marca no comparable en
tokens y solo cuenta lo funcional. El scorer ademas reporta
`tokens_aprox = ceil(bytes/4)` como estimador burdo y
declarado: no es el tokenizador de ningun modelo y castiga o
premia segun el alfabeto (los signos de void ocupan varios
bytes UTF-8 cada uno). Nunca se ordena a los lenguajes por
ese estimador.

Parametros de generacion: temperatura 0 y top_p 1 cuando el
modelo los expone; semilla fija si existe. Si un modelo no
permite fijarlos, se registra la desviacion en el manifiesto
y la celda se reporta aparte, no mezclada.

## Condiciones de contexto (nunca mezclar)

- **Condicion principal, contexto igualado:** cada lenguaje
  recibe un paquete de contexto de la misma longitud
  aproximada (diferencia maxima 5% en `ceil(bytes/4)`), que
  cuenta dentro de los 6000 tokens de entrada. Para void, el
  paquete es el extracto de la especificacion de signos
  necesario para estas tareas; para Python/Rust/Go, una hoja
  de referencia de la biblioteca estandar recortada al mismo
  tamano. Los cuatro paquetes se congelan y se publican con
  su SHA-256 antes de la primera corrida. Al crear este
  benchmark esos paquetes aun no existen: crearlos es el
  primer pendiente y sin ellos no hay corrida valida de esta
  condicion.
- **Condicion secundaria, sin contexto:** solo la plantilla y
  la tarea. Mide lo que el modelo ya trae. Se reporta en
  tabla separada, con la asimetria dicha en voz alta: Python,
  Rust y Go vienen del entrenamiento; void no.

En ninguna condicion el modelo puede navegar el repositorio,
leer ejemplos del arbol ni ejecutar codigo durante la
generacion. Si se quiere medir con herramientas, es otra
condicion, con su propio presupuesto, y se nombra aparte.

## Procedimiento por celda

1. Armar el prompt con `prompts/plantilla.md`: huecos de
   lenguaje, archivo de salida, tarea (texto exacto de
   `tareas.json`) y paquete de contexto si aplica. Guardar el
   prompt exacto y su SHA-256 en el manifiesto.
2. Pedir la respuesta. Extraccion congelada: si la respuesta
   trae un unico bloque de codigo cercado, el archivo es su
   contenido; si no, el archivo es la respuesta completa, tal
   cual. Registrar que regla se aplico. Nada de retoques
   humanos: ni quitar una linea, ni arreglar un signo.
3. Guardar `intento-1/solucion.<ext>` y su `manifiesto.json`
   (formato en `ejemplo-manifiesto.json`).
4. Puntuar con `scorer.py`. Si el estado no es `ok` y quedan
   intentos, el feedback de reparacion es exactamente este
   texto, recortado a 1000 caracteres, sin anadir consejos:

   ```text
   Intento anterior: estado=<estado>. Etapa: <compilacion|ejecucion|salida>.
   Primer error: <primera linea de stderr, o "sin stderr">.
   Salida esperada: <lineas esperadas unidas por " | ">.
   Salida obtenida: <lineas obtenidas unidas por " | ", o "ninguna">.
   Devuelve el archivo completo corregido, solo el archivo.
   ```

   El feedback cuenta dentro de los 6000 tokens de entrada
   del siguiente intento. La conversacion de reparacion es la
   misma celda: el modelo ve su intento anterior y el
   feedback, nada mas.
5. Repetir hasta `ok` o agotar los 3 intentos. Todos los
   intentos se guardan y se puntuan, tambien los fallidos.
6. Orden de celdas: contrabalancear el orden de lenguajes y
   tareas entre repeticiones (por ejemplo, rotar el orden en
   cada repeticion) y registrar el orden usado. Ninguna
   celda comparte conversacion con otra.

## Fase de variante oculta

Las seis tareas publicas sirven para desarrollar el
instrumento y son memorizables en cuanto se publiquen. Para
una afirmacion seria se corre ademas una fase oculta: mismas
estructuras, constantes distintas (semillas, limites,
coeficientes), enunciados generados con la misma plantilla y
salidas esperadas calculadas con una referencia independiente
antes de ver cualquier entrega. El catalogo oculto vive fuera
del repo hasta terminar la corrida y se pasa al scorer con
`--tareas <ruta>`; despues se publica junto a las entregas.
Resultados publicos y ocultos se reportan por separado.

## Registro minimo por intento

`manifiesto.json` con: modelo y version exacta, proveedor y
fecha UTC, lenguaje, tarea, intento, repeticion, condicion,
temperatura/top_p/semilla o su ausencia, SHA-256 del prompt,
SHA-256 del paquete de contexto (o `null` en la condicion
sin contexto), tokens de entrada y salida reportados, regla
de extraccion y cualquier desviacion del protocolo. El
scorer valida coherencia basica y presupuesto; lo que no
puede verificar (que los tokens declarados sean reales, que
no hubo ayuda humana) queda bajo la palabra de quien corre y
por eso las entregas se publican.

## Analisis

- Metrica principal: pass@1 por (modelo, lenguaje), media de
  las 3 repeticiones sobre las 6 tareas, con intervalo de
  Wilson al 95%. Con 18 celdas por lenguaje, los intervalos
  son anchos: diferencias chicas no concluyen nada y se dice
  asi.
- Secundarias: pass@3, intentos hasta el primer `ok`, tokens
  de salida declarados hasta el primer `ok`, bytes de la
  solucion, distribucion de estados de error. Ver
  `RUBRICA.md`.
- Tiempo de ejecucion: solo descriptivo, misma maquina, y
  nunca la metrica principal; para velocidad esta `bench/`.
- Celdas `herramienta_ausente` se repiten en una maquina con
  la herramienta o se declaran fuera; jamas cuentan como
  fallo del modelo.
- Toda tabla publicada enlaza entregas, manifiestos, hashes
  de prompt/contexto y el JSON del scorer de esa corrida.

## Asimetrias declaradas

- Entrenamiento previo: Python/Rust/Go son idiomas que los
  modelos ya vieron en masa; void no. La condicion con
  contexto igualado reduce la brecha de informacion, no la
  de familiaridad.
- Tokenizacion: los signos de void pueden costar mas tokens
  por unidad de programa que el texto ASCII, segun el
  tokenizador. Eso es parte de lo que se mide y se reporta
  con tokens reales, no con el estimador de bytes.
- Superficie de biblioteca: las tareas no piden entrada,
  archivos ni red, y los enteros estan acotados, para que
  los cuatro lenguajes puedan expresarlas sin pelear con su
  entorno. Eso favorece a void frente a tareas de sistema y
  se declara: este benchmark no mide programacion de sistemas
  con LLM, mide generacion de programas de computo cerrados.
- El scorer no es una caja de arena: compila y ejecuta las
  entregas. Correrlo solo en maquina desechable o VM sin
  secretos ni red.
