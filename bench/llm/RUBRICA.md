# Rubrica

Estado: **UNVERIFIED**. No hay resultados de modelos que
puntuar todavia; esto define como se puntuaran cuando existan.

## Metrica principal

**pass@1** por (modelo, lenguaje): fraccion de tareas cuyo
intento 1 compila, corre dentro del timeout, termina con
codigo 0 e imprime exactamente la salida esperada, dentro
del presupuesto y con manifiesto comparable. Se promedia
sobre las 3 repeticiones y se reporta con intervalo de
Wilson al 95%. Es la metrica que manda en cualquier titular.

## Metricas secundarias (siempre junto a pass@1)

- **pass@3:** fraccion de tareas resueltas en alguno de los
  3 intentos. Mide reparacion con feedback, no acierto a la
  primera.
- **Intentos hasta el primer ok** y **tokens de salida
  declarados hasta el primer ok** (suma de intentos hasta
  resolver, solo con tokens reales del manifiesto).
- **Bytes y caracteres** de la primera solucion correcta, y
  `tokens_aprox = ceil(bytes/4)` como estimador burdo
  declarado. Nunca ordena lenguajes por si solo.
- **Distribucion de estados** por lenguaje: donde se rompe
  cada uno (compilar, correr, imprimir mal) dice mas que un
  promedio.
- **Tiempo de ejecucion** de las soluciones correctas, solo
  descriptivo y en la misma maquina.

## Puntos secundarios

Para una sola cifra de resumen, sin esconder pass@1: por
tarea y repeticion, 100 puntos si resuelve en el intento 1,
70 en el 2, 50 en el 3, 0 si no resuelve. Se reporta la
media por (modelo, lenguaje). Si pass@1 y los puntos cuentan
historias distintas, manda pass@1 y se explica la diferencia
(por ejemplo, un lenguaje que solo resuelve reparando).

## Estados del scorer

| Estado | Significado | Cuenta como |
|---|---|---|
| `ok` | compila, corre, salida exacta, codigo 0 | acierto |
| `salida_incorrecta` | corre pero imprime otra cosa | fallo |
| `error_compilacion` | el compilador o `py_compile` rechaza | fallo |
| `timeout_compilacion` | compilar pasa de 30 s | fallo |
| `error_ejecucion` | codigo de salida distinto de 0 | fallo |
| `timeout_ejecucion` | correr pasa del timeout de la tarea | fallo |
| `sin_entrega` | falta el archivo de la solucion | fallo |
| `herramienta_ausente` | falta `rustc`, `go`, `python3` o `voidc` en la maquina | celda invalida, fuera del denominador, se repite |
| `tarea_desconocida`, `lenguaje_desconocido`, `intento_duplicado`, `intento_mal_nombrado` | error de estructura de las entregas | no es del modelo; se corrige el layout y se repuntua |

## Comparable o no

Un intento es **comparable** si tiene manifiesto coherente y
respeta el presupuesto (tokens de entrada y salida
declarados, maximo 3 intentos). Sin manifiesto, o fuera de
presupuesto, el scorer igual lo compila y lo corre y registra
el estado funcional, pero no suma en pass@1, pass@3 ni
puntos. Asi una entrega suelta puede verificarse sin colarse
en la tabla.

## Limites de interpretacion

- Seis tareas y tres repeticiones dan intervalos anchos.
  Diferencias de una o dos tareas entre lenguajes no
  concluyen nada.
- Python, Rust y Go vienen del entrenamiento de los modelos;
  void no. Incluso con contexto igualado, esto mide
  generacion bajo presupuesto con esa asimetria, no la
  calidad abstracta de los lenguajes.
- Las tareas son computo cerrado sin entrada ni sistema. No
  extrapolar a programacion con archivos, red o concurrencia.
- Un solo modelo no representa a los LLM en general; cada
  tabla nombra modelo y version exactos.
- Sin entregas y manifiestos publicados, cualquier cifra es
  una afirmacion, no un resultado.
