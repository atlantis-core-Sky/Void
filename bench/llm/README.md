# Benchmark LLM: void vs Python / Rust / Go

Estado v205: UNVERIFIED frio; autoria experta 70 tareas medida aparte, no pass@1 de modelo externo.

Estado: **UNVERIFIED**. Al 2026-12-26 no se ha corrido ningun
modelo externo con este benchmark, no hay tabla de resultados
de modelos y nada de lo que sigue afirma que un LLM rinda
mejor o peor en void que en Python, Rust o Go. Este directorio
deja el instrumento listo: tareas, protocolo, rubrica y
scorer. Los numeros llegan cuando alguien corra el protocolo
completo y publique las entregas con sus manifiestos.

## Que pregunta responde, cuando se corra

Con el mismo presupuesto de tokens de entrada, tokens de
salida por intento, numero de intentos y feedback de error,
¿con que frecuencia un modelo dado produce un programa
correcto en void (signos) frente a Python, Rust y Go, en las
mismas seis tareas deterministas?

No responde si void es mas rapido (eso es `bench/` de al lado),
ni si void es mejor lenguaje en general. Seis tareas chicas
miden una cosa estrecha: generar programas correctos bajo
presupuesto fijo, con las asimetrias declaradas en
`PROTOCOLO.md` (los modelos traen Python/Rust/Go de su
entrenamiento; void no).

## Piezas

- `tareas.json` — catalogo que manda: seis tareas, salidas
  esperadas exactas y presupuesto. `TAREAS.md` lo explica.
- `PROTOCOLO.md` — procedimiento reproducible: condiciones,
  presupuesto igualado, feedback, repeticiones, registro y
  limites de interpretacion.
- `RUBRICA.md` — metricas (pass@1 manda), puntos secundarios
  y taxonomia de errores.
- `prompts/plantilla.md` — plantilla unica de prompt con
  huecos por lenguaje y tarea.
- `ejemplo-manifiesto.json` — formato del manifiesto por
  intento. Es un ejemplo de formato, no una corrida.
- `scorer.py` — valida entregas, compila/corre con timeout,
  cuenta bytes y tokens aproximados declarados, clasifica
  errores y resume por modelo y lenguaje. Solo biblioteca
  estandar de Python 3.
- `medicion_autoria.py` — medicion local v188 de superficie
  de autoria y de diagnostico/reparacion guionizada. No es
  una corrida de modelo (ver seccion siguiente).

## Medicion local de autoria (v188, no es corrida LLM)

`python3 -B bench/llm/medicion_autoria.py` mide, sin red y
reproducible, 18 tareas curadas a mano: 6 de computo y 12 de
efectos/capacidades/prohibiciones (solo EXIT sin capacidad,
PRINT, ALLOC, ARCHIVO leer/escribir, RED, TIEMPO, AZAR,
READFILE, WRITEFILE, prohibiciones SIN_* e HILO). Por tarea
reporta bytes y tokens proxy `ceil(bytes/4)` de la entrada
compacta de `autor()`, del JSON verboso equivalente (un
objeto por nodo, definicion v187) y de un Python equivalente
escrito a mano, mas capacidades/prohibiciones declaradas.
El Python de computo se ejecuta y su salida se contrasta con
un simulador minimo de las ops (6/6 coincide); el de efectos
solo pasa `compile()`, con equivalencia aproximada declarada
por tarea: las llaves y prohibiciones void no tienen
equivalente declarativo en Python. EXTERNA/EXTERNA6/RED6 no
estan cubiertas (destino clavado en la llave).

Numeros v188 (bytes compacto / verboso / Python / signos;
tokens proxy compacto / verboso / Python):

| clase | tareas | bytes | tokens proxy | compacto/verboso | compacto/Python |
|---|---|---|---|---|---|
| computo | 6 | 1223 / 2517 / 307 / 831 | 307 / 632 / 78 | 0.4859 | 3.9837 |
| efecto | 12 | 946 / 1892 / 531 / 698 | 242 / 478 / 136 | 0.5000 | 1.7815 |
| total | 18 | 2169 / 4409 / 838 / 1529 | 549 / 1110 / 214 | 0.4919 | 2.5883 |

Lectura honesta: lo compacto gana contra el JSON verboso
(0.4919) y pierde contra Python idiomatico (2.5883x los
bytes; solo 3 de 18 tareas quedan bajo Python). El
subconjunto de computo conserva las ops v187 byte a byte
(1223 contra 2517, 0.4859) pa' continuidad, pero esas tareas
ya no se llaman t01..t06: son bucles juguete `c01..c06` que
NO resuelven el catalogo `tareas.json`, y el nombre anterior
maquillaba eso. Cada fila guarda su `id_v187`.

Primer intento y reparacion, tambien locales: `autor()`
acepta 18/18 tareas del corpus curado al primer intento
(mide aceptacion del autor, no pass@1 de un modelo) y los
23 errores sembrados (20 via `autor()`: etiqueta, registro,
nombre, llaves que faltan, conflictos SIN_*, sin EXIT, forma,
paquetes, READFILE a==b, etc.; 3 via `diagnostica()` sobre
texto signos: signo desconocido, cero a la izquierda, huella)
se detectan 23/23 con causa esperada, sugerencia especifica
(no la generica) y nodo correcto 23/23, y la reparacion
guionizada siguiendo la sugerencia valida 23/23 al segundo
intento. Esa reparacion la escribe el propio archivo de
medicion: no es pass@3 ni evidencia de que un modelo siga la
sugerencia. El feedback de diagnostico suma 4798 B en los 23
casos (1211 tokens proxy, ~209 B por caso). X07 sigue
**UNVERIFIED**: nada de esto es una corrida externa.

## Como se puntua una entrega

```bash
python3 bench/llm/scorer.py --listar-tareas
python3 bench/llm/scorer.py \
  --entregas bench/llm/entregas \
  --salida bench/llm/resultados.json
```

Layout de entregas:

```text
entregas/<modelo>/<lenguaje>/<tarea>/intento-1/solucion.signos
entregas/<modelo>/<lenguaje>/<tarea>/intento-1/manifiesto.json
entregas/<modelo>/<lenguaje>/<tarea>/intento-2/...
```

`<lenguaje>` es `void`, `python`, `rust` o `go`; el archivo
es `solucion.signos`, `solucion.py`, `solucion.rs` o
`solucion.go`. Sin subcarpeta de intento, una solucion suelta
en la carpeta de la tarea cuenta como intento 1.

Compilacion por lenguaje: void con `../../src/voidc.py`
(sobreescribible con `--voidc` o la variable `VOIDC`), Rust
con `rustc -O --edition=2021`, Go con `go build`, Python con
`py_compile` y corrida directa. Si falta una herramienta, el
estado es `herramienta_ausente` y la celda sale del
denominador: no cuenta como fallo del modelo.

Seguridad: el scorer compila y ejecuta codigo de las
entregas. No es una caja de arena. Entregas no confiables se
puntuan solo en una maquina desechable o VM sin secretos ni
red.

## Verificacion hecha al crearlo (humo, no resultados LLM)

El scorer se probo con soluciones de referencia temporales
fuera del arbol (`/tmp`), escritas a mano para el humo: las
seis tareas en Python, un programa void ya existente del
repo contra una tarea temporal equivalente, y casos de
salida incorrecta, error de compilacion y timeout. En la
maquina de creacion no habia `rustc` ni `go`, asi que esas
rutas quedaron verificadas solo en su estado
`herramienta_ausente`; compilar Rust/Go de verdad queda
pendiente de una maquina con esas herramientas. Nada de ese
humo es una corrida de un modelo ni se guarda como resultado
en el repo.

## Pendientes antes de una corrida real

1. Crear y congelar el paquete de contexto por lenguaje de la
   condicion principal (ver `PROTOCOLO.md`), con su hash.
   Sin ese paquete, void compite sin su especificacion y la
   comparacion no es la disenada.
2. Fijar modelos, versiones y parametros, y registrarlos en
   cada manifiesto.
3. Correr en una maquina con `rustc` y `go`, o declarar que
   esas celdas quedaron fuera.
4. Publicar entregas, manifiestos y el JSON del scorer junto
   a cualquier tabla. Una tabla sin entregas no vale.
