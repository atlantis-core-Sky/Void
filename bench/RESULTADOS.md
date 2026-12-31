# void v119 — resultados del benchmark

Fecha: 2026-12-24 19:12:22 UTC. CPU: AMD EPYC 9D25 126-Core Processor. Python 3.12.3, Node v24.22.1, Ubuntu clang version 23.1.8 (++20261201074025+07d1eed783f3-1~exp1~20261201194036.104).

Metodologia: void proceso entero (exec+trabajo+imprimir); Python y WASM en proceso caliente sin arranque; mediana de reps; salidas exactas iguales en las tres.
Linea base lanzar /bin/true: 0.940 ms mediana (ese costo va dentro de void).

| tarea | salida | void proceso ms | Python en proceso ms | WASM en proceso ms | Python/void | WASM/void |
|---|---|---|---|---|---|---|
| fib | 75025 | 1.025 | 12.564 | 0.240 | 12.26x | 0.23x |
| primos | 664579 | 48.632 | 90.869 | 27.431 | 1.87x | 0.56x |
| iam | 1979259 9898183943636 | 38.247 | 3074.409 | 36.610 | 80.38x | 0.96x |
| json | 50000 164990927 2499973 | 5.359 | 35.417 | 3.576 | 6.61x | 0.67x |

JSON: 50000 registros, 1951103 B de texto contra 800000 B empaquetados a 16 B/registro (2.44x). Serializar en Python: 22.245 ms mediana (1951103 B); void y WASM no serializan en este benchmark.
WASM: modulo 3071 B, clang -O2 compila en 200.3 ms, instantiate 0.576 ms; ninguno de los dos va en la tabla.

Limites:

- Python json es parser general en C; void/WASM escanean el subconjunto id/riesgo/activo.
- void carga exec por corrida; Python y WASM no cargan arranque.
- serializar JSON solo se mide en Python.
- una maquina, sin fijar CPU ni aislar ruido; medianas, no promesas.
- WASM es C compilado con clang -O2, no void compilado a WASM (no existe ese backend).
