# void v119 — benchmark Python / JSON / WASM

Estado v205: benchmark historico v119; autoria experta medida hasta v199, benchmark LLM frio UNVERIFIED.

Benchmark honesto y reproducible de void contra
Python y contra WASM (C compilado con clang
`--target=wasm32 -O2`, corrido en Node). No es
void compilado a WASM: ese backend no existe.

```bash
python3 bench/corre_bench.py            # completo
python3 bench/corre_bench.py --rapido   # menos reps
python3 eco/verifica_v119.py            # verificacion
```

Resultados de la corrida registrada en
`bench/RESULTADOS.md` y `bench/RESULTADOS.json`
(una maquina, medianas; corre el tuyo).

## Tareas equivalentes, salida exacta igual

- `fib(25)` recursivo ingenuo: void
  `ejemplos/fib`, Python `tareas.fib`, WASM
  `fib` en `tareas.c`. Salida 75025.
- Primos: criba hasta 10 millones. Python usa
  asignacion por rebanada de `bytearray` (bucle
  en C); void y WASM marcan byte a byte en su
  propio bucle. Salida 664579.
- IAM: LCG de 64 bits con xor-shift, 10
  millones, cuenta `x % 101 >= 81` y suma el
  indice. Salida 1979259 y 9898183943636.
- JSON: arreglo de 50000 objetos
  `{id, riesgo, activo}` (1951103 B), parsear y
  agregar cuenta, suma de `id` con `activo` y
  `riesgo > 80`, y suma de `riesgo`. Salida
  50000, 164990927, 2499973.

## JSON: subconjunto, no parser general

Python usa `json` de la biblioteca estandar:
parser general en C. void (`bench/json.signos`,
812 nodos, autor `bench/hace_json.py`, llave
`disco.leer`, x86 `bench/json` y ARM
`bench/json-arm64`) y WASM (`json_scan` en
`tareas.c`) escanean el mismo subconjunto:
arreglo de objetos planos, claves exactas
`id`/`riesgo` (entero sin signo) y `activo`
(`true`/`false`), cualquier orden, espacios,
duplicada = ultima gana, ausente = 0. Fuera del
subconjunto (clave desconocida, flotante,
negativo, cadena como valor, anidado, `null`,
escapes, comas mal puestas, truncado) salen
exit 9 / codigo 9 sin imprimir resultados.
Serializar JSON solo se mide en Python
(`json.dumps`, referencia); void y WASM no
serializan en este benchmark. Representacion:
1951103 B de JSON contra 800000 B empaquetados
a 16 B/registro, 2.44x.

## Metodologia y asimetrias

- void: proceso entero por corrida (exec +
  trabajo + imprimir), mediana. La linea base
  de lanzar `/bin/true` se mide y se reporta;
  ese costo va dentro de void.
- Python: funcion en proceso caliente, sin
  arranque del interprete.
- WASM: export en proceso Node caliente, sin
  arranque de Node ni compilacion del modulo;
  compilar con clang e instantiate se reportan
  aparte y no van en la tabla.

La comparacion carga contra void el exec y
regala el arranque a Python/WASM: es la foto de
"correr la tarea", no de laboratorio aislado.
Una maquina, sin fijar CPU ni aislar ruido:
medianas, no promesas. Reps por tarea en
`RESULTADOS.json`.

## Lectura honesta de la corrida registrada

Contra Python, void gana en las cuatro tareas
aun cargando exec: fib 12.26x, primos 1.87x
(la rebanada de `bytearray` es C y se defiende),
IAM 80.38x, JSON 6.61x contra el parser general
en C. Contra WASM de C -O2, void pierde fib
(0.23x, el exec domina una tarea de 0.24 ms),
primos (0.56x) y JSON (0.67x), y empata IAM
(0.96x). Conclusion: void ya es nativo de
verdad, al nivel de C/WASM en el bucle IAM,
pero no es mas rapido que C -O2 en general y
este benchmark no afirma lo contrario.

## Nota v124: void a WASM estructurado

Desde v122 void si compila a WASM
(eco/voidc-wasm, subconjunto escalar FORMA=3
sin importaciones) y desde v124 con flujo
estructurado por bloques basicos en vez de
dispatch por nodo. Bench Node caliente de
eco/verifica_v124.py: fib 1.085 ms, primos
94.202 ms, IAM 112.409 ms, salida exacta igual
que arriba; WASM de C -O2 de la tabla v119
sigue ganando las tres. JSON no entra: el
escaner bench/json pide disco.leer y el
backend WASM no importa nada del anfitrion.
