# void — especificación ligera FORMA 1/2/3

Para una LLM externa. No es el compilador: es la tabla real de signos/ops y la semántica suficiente para leer programas `.signos` y escribir FORMA=3. Si un signo no está aquí, no inventes semántica.

Aviso de codificación: al pasar signos por PDF, la extracción de texto corrompe glifos. Ejemplo: el fib real empieza `◈3·⧗·◆0:25·⤴1·⎙·◆7·⏻7·⚑1...` y termina `⍟1463312743`. Si ves `Θ`, `⇌`, `▲`, `♂`, `■■`, `√`, `∪`, `X`, `♀`, `□`, `♦`, `→` en un PDF de void, son glifos corruptos al extraer, no signos void. Los signos reales son los de la tabla de abajo. Lee void desde texto UTF-8, no desde extracción PDF.

## 1. Nodo y grafo

Programa = una línea de nodos separados por `·`. Nodo = `signo`, `signo<a>` o `signo<a>:<b>`, enteros decimales no negativos exactos hasta 2^64-1 (pasar de u64 es error, no envoltura). Si `a=b=0`, solo el signo. Si `a=0,b!=0`, `signo0:<b>`. El último nodo es huella `⍟h`.

Grafo binario VOID2: bytes `[0xA7,0x02] + varint(n_nodos_con_huella)`, luego por nodo `varint(op)+varint(a)+varint(b)`. Varint base128 little-endian canónico: máximo 10 bytes, el décimo <= 1 (valor u64 sin envoltura) y grupo final no cero salvo un solo byte; sobre-largo u overflow rechaza exit 9 sin tocar el archivo. Huella = FNV-1a 32 sobre esa codificación sin el nodo huella: inicio 2166136261, por byte `h=((h XOR byte)*16777619) mod 2^32`.

Compilación: `signos` convierte `.signos` a grafo in-place; `voidc-auto` valida huella/llaves/contratos y emite ELF nativo in-place; rechazo = exit 9 sin ejecutable válido. Hay compilador x86 y ARM, ambos escritos en void FORMA=3, punto fijo byte a byte.

## 1.1 Canónico total (v121)

Ningún campo que el compilador ignora lleva valor: otra escritura del mismo programa no convierte ni compila. Texto: una sola línea, un LF final opcional, sin espacios/tabs/CR, decimal sin cero a la izquierda, UTF-8 mínimo (sin sobre-largo ni surrogates) y omisión exacta: `a=b=0` solo el signo, `b=0,a>0` solo `a`, `b>0` exige `signo<a>:<b>` con `a` explícito aunque sea 0; cero explícito solo y `b=0` tras `:` rechazan.

FORMA=3: `◈3` y huella `⍟h` con `b=0`; declaración de presencia con `a=b=0` (ops 4,5,12,14,18,20,57,65,68,70,72,73,77,78,83; LLAVE_EXTERNA/6/6B 75/80/81 sí llevan destino/caducidad en `a/b`); PRESUPUESTO_MS 6 no vive en FORMA=3 (su valor se ignoraba); `b=0` en JMP/JEQ/JNE/JB/JAE/JL/JGE/LABEL/PRINT/EXIT/CALL/RET/PUSH/POP (34,37-43,49-54); RET también `a=0`; VEC UPPER y ANCHO UPPER (`b=15`) y HILO BARRERA (`b=7`) con `a=0`; etiqueta `a<2^63`. Los paquetes VEC/ANCHO/HILO/RED/RED6/TIEMPO/ARCHIVO/EXTERNA/AZAR e indexadas ya rechazaban bits sobrantes.

FORMA=1/2: `b=0` en todo nodo; declaración de presencia con `a=0` (ops 2,3,4,5,10,11,12,14,15,16,17,18,19,20); solo FORMA 1, PRESUPUESTO 6, PRUEBA 7, N 8, REPS 9 y HUELLA 13 llevan valor en `a`; huella, si vive, es el último nodo; caza cerrada a ops 1..15 y revoca a su conjunto exacto; sin duplicados.

Lo que sigue sin ser único, honesto: orden de declaraciones, declaración duplicada o tardía tras código en FORMA=3, llave declarada sin uso, código inalcanzable y equivalencias semánticas. Eso no es campo ignorado.

## 2. Las tres formas

`◈` es op 1 FORMA; su operando `a` elige forma. No hay tres alfabetos: hay un solo alfabeto y tres formas de programa.

- FORMA=1 `◈1`: plantilla declarativa de caza de datos. Nodos de declaración, no instrucciones: flujo, llaves, prohibiciones, arena, presupuesto, prueba, N, reps, fuente. El compilador emite la plantilla columnar SIMD. Ejemplo completo caza: `◈1·⟁·⚷·∅·⊘·▦·◷50·✓80·№10000000·↻20·⍟1500403767` = flujo caza, llave red.leer, sin disco, sin red enviar, arena, presupuesto 50 ms, umbral riesgo 80, N=10,000,000, reps=20.
- FORMA=2 `◈2`: plantilla declarativa IAM revoca simulada. Ejemplo: `◈2·⦸·⚸·⍰·◐·⚿·⊘·▦·◷50·✓80·▤·↻1·⧗·⍟1168074219` = acción revoca, llave sesion.revocar, humano.aprueba, sombra, llave disco.leer, sin red enviar, arena, presupuesto 50, umbral 80, fuente archivo, reps 1, registro. Sin humano/llave no ejecuta: veto/sombra.
- FORMA=3 `◈3`: cómputo general. Nodos en orden de ejecución salvo saltos/llamadas; duplicados permitidos; 8 registros u64 `r0..r7` que nacen en 0; aritmética mod 2^64; etiquetas enteras definidas una vez; al menos un `⏻`. Todo programa grande real (compilador, TLS, IAM, enlazador) es FORMA=3.

FORMA=1/2 son plantillas cerradas: solo aceptan sus nodos declarativos requeridos; caza cerrada a ops 1..15, un nodo general ahí no compila. FORMA=3 acepta ops generales y declaraciones de llave/presencia (4,5,12,14,18,20,57,65,68,70,72,73,75,77,78,80,81,83; HUMANO_APRUEBA 18 sí vive en FORMA=3); los nodos de plantilla 2,3,6,7,8,9,10,11,15,16,17,19 no son instrucciones FORMA=3.

## 3. Tabla completa signo → op

```text
1 ◈ FORMA          2 ⟁ FLUJO_CAZA     3 ⚷ LLAVE_RED_LEER  4 ∅ SIN_DISCO
5 ▦ ARENA          6 ◷ PRESUPUESTO_MS 7 ✓ PRUEBA_RIESGO   8 № N
9 ↻ REPS          10 ⌫ EFECTO_DISCO  11 ⇪ EFECTO_RED_ENVIAR
12 ⊘ SIN_RED_ENVIAR 13 ⍟ HUELLA       14 ⚿ LLAVE_DISCO_LEER
15 ▤ FUENTE_ARCHIVO 16 ⦸ ACCION_REVOCA_SIM
17 ⚸ LLAVE_SESION_REVOCAR 18 ⍰ HUMANO_APRUEBA 19 ◐ SOMBRA
20 ⧗ REGISTRO     21 ◆ CONST        22 ⇄ MOV           23 ⊕ ADD
24 ⊖ SUB          25 ⊗ MUL          26 ∕ DIV           27 % MOD
28 ∧ AND          29 ∨ OR           30 ⊻ XOR           31 ≪ SHL
32 ≫ SHR          33 ≟ CMP          34 ↪ JMP           35 ◌ JZ
36 ● JNZ          37 = JEQ          38 ≠ JNE           39 < JB
40 ≥ JAE          41 ≺ JL           42 ≽ JGE           43 ⚑ LABEL
44 ↓ LOAD8        45 ↑ STORE8       46 ⇓ LOAD64        47 ⇑ STORE64
48 ▣ ALLOC        49 ⎙ PRINT        50 ⏻ EXIT          51 ⤴ CALL
52 ⤵ RET          53 ⇩ PUSH         54 ⇧ POP           55 ⇥ READFILE
56 ⇤ WRITEFILE    57 ⚶ LLAVE_DISCO_ESCRIBIR
58 { LOAD8X       59 } STORE8X      60 [ LOAD64X       61 ] STORE64X
62 + ADD64X       63 ~ VEC          64 @ HILO          65 § LLAVE_HILO
66 ≋ ANCHO        67 ⌁ RED          68 ⚴ LLAVE_RED     69 ⏱ TIEMPO
70 ⌛ LLAVE_TIEMPO 71 ▥ ARCHIVO      72 ⚹ LLAVE_ARCHIVO_LEER
73 ⚺ LLAVE_ARCHIVO_ESCRIBIR
74 ⌖ EXTERNA      75 ⚳ LLAVE_EXTERNA 76 ⚄ AZAR         77 ⚅ LLAVE_AZAR
78 ⊝ SIN_AZAR     79 ⬡ EXTERNA6     80 ⬢ LLAVE_EXTERNA6
81 ⬣ LLAVE_EXTERNA6B 82 ⬤ RED6      83 ⬥ LLAVE_RED6
```

## 4. Semántica FORMA=3, ops escalares

Registros en `a`/`b` deben ser 0..7 salvo donde se diga etiqueta/constante/paquete.

- `◆a:b` r[a]=b; `◆a` r[a]=0. `⇄a:b` r[a]=r[b]; `⇄a` r[a]=r0.
- `⊕⊖⊗∕%∧∨⊻≪≫ a:b` r[a] op= r[b]; DIV/MOD u64, divisor 0 es error de ejecución; corrimientos usan `r[b]&63`, SHR lógico.
- `≟a:b` compara r[a] con r[b], deja banderas para el salto condicional siguiente. `↪a` salta a etiqueta a. `=≠<≥≺≽ a` saltan según CMP: igual, distinto, menor u64, mayor-igual u64, menor con signo, mayor-igual con signo. `◌a:b` salta a b si r[a]==0; `●a:b` si r[a]!=0. `⚑a` define etiqueta a.
- `↓a:b` r[a]=byte en dirección r[b]; `↑a:b` byte en r[a]=r[b]&255 (direccion en a); `⇓a:b` r[a]=u64 en r[b]; `⇑a:b` u64 en r[a]=r[b] (direccion en a).
- `▣a:b` r[a]=puntero a arena nueva de r[b] bytes; exige declaración `▦`.
- `⎙a` imprime r[a] decimal + newline; `⎙` imprime r0; exige `⧗`.
- `⏻a` termina código r[a]&255; `⏻` termina con r0.
- `⤴a` llama etiqueta a; `⤵` retorna. `⇩a` push r[a] (`⇩` push r0); `⇧a` pop a r[a] (`⇧` pop a r0).
- `⇥a:b` READFILE: lee `argv[1]` solo lectura, r[a]=base, r[b]=tamaño, a!=b; exige `⚿`; fallo exit 3.
- `⇤a:b` WRITEFILE: escribe r[b] bytes desde r[a] a `argv[1]`, crea/trunca; exige `⚶`; fallo exit 3.

Indexada `{ } [ ] +`: `a` es valor/destino y `b` empaqueta dirección: `b = base | indice<<3 | log2(escala)<<6 | zig(disp)<<8`, escala en {1,2,4,8}, indice!=4, dirección = r[base]+r[indice]*escala+disp, disp i32 con zigzag. `{` carga byte, `}` guarda byte, `[` carga u64, `]` guarda u64, `+` suma u64 en memoria.

## 5. Ops con sub-op empaquetada y llaves

Declarar llave no ejecuta efecto; usar efecto sin su llave no compila. Prohibiciones `∅` sin disco, `⊘` sin red enviar, `⊝` sin azar vetan aunque haya llave. Mínimo privilegio: no declares llaves sin uso.

- `~` VEC op63: SIMD AVX2, 8 ymm, sub-op en b[0:4], a=registro vec 0..7 o escalar en reducción. Sub-ops: cero, carga/guarda 32 B, suma u64x4/u32x8, broadcast, reducción, vzeroupper y afines; el paquete exacto de memoria usa el empaque indexado desplazado.
- `≋` ANCHO op66: AVX-512 zmm 64 B, sub-op en b[0:5], 17 sub-ops. DETECTA=16 deja 1/0 en a según CPUID+XCR0 y es obligatoria antes del primer nodo zmm; sin despacho no compila; el fallback AVX2 lo escribe el programa. En ARM, ANCHO se emula con NEON y DETECTA deja 1.
- `@` HILO op64, llave `§` op65: sub-op en b[0:4]: lanza etiqueta<<4, espera/futex, atómicos fetch-add/CAS con dirección/valor empaquetados, salida. Sin `§` no hay hilo.
- `⌁` RED op67, llave `⚴` op68: TCP solo 127.0.0.1; la dirección vive en la plantilla y no se expresa otra. Sub-ops escucha/acepta/conecta/lee/escribe/cierra/puerto/espera poll/apaga/suelta y epoll; resultado o -errno en a; escribe con MSG_NOSIGNAL. `⊘` lo prohíbe.
- `⏱` TIEMPO op69, llave `⌛` op70: sub-op en b[0:4]: 0 AHORA reloj monotónico ms, 1 duerme, 2..5 timerfd crea/arma/lee/cierra (el fd se vigila con epoll de RED) y 6 PARED reloj de pared en segundos unix (v138, b=6 exacto, misma llave; sin llave o sub 7+ no compila). AHORA pa' ventanas, PARED pa' vigencia civil; la pared puede saltar si el sistema mueve su reloj.
- `▥` ARCHIVO op71, llaves `⚹` leer op72 y `⚺` escribir op73 separadas: abre por nombre confinado al cwd, ruta relativa sin `..`, openat2 RESOLVE_BENEATH; absoluta/`..`/symlink fuera = -18. Sub-ops 0..12: abre-leer/escribir/agregar, lee, escribe, cierra, tamaño, busca, sincroniza, pread/pwrite, trunca y candado (12, v129: `flock(fd, LOCK_EX)` bloqueante empaquetado `b=12|fd<<4`, llave escribir; el kernel lo suelta al cerrar el fd o salir el proceso, incluido kill -9; es advisory, un proceso que no lo toma puede saltarlo). Cada sub-op exige su llave (candado exige escribir, sin ella o con `∅` no compila; sub-op 13+ no existe); `∅` lo prohíbe.
- `⌖` EXTERNA op74, llave `⚳` op75: salida TCP a destino único clavado en la llave, no en registros: llave a=ipv4|puerto<<32, b=caducidad_unix|id<<32. Exactamente una llave. Caducidad y revocación fail-closed antes de conectar/leer/escribir; recibo de 64 B. TCP en claro; TLS se construye encima en signos.
- `⚄` AZAR op76, llave `⚅` op77, prohibición `⊝` op78: getrandom(buf,largo,0), flags clavados; b=buf<<4|largo<<7; bytes o -errno en a.
- `⬡` EXTERNA6 op79, llave en dos nodos `⬢` op80 dirección hi/lo y `⬣` op81 puerto/caducidad/id: destino IPv6 único clavado, pareja completa o no compila; sin ::, multicast, link/site-local ni v4-mapeada salvo ::1; misma revocación fail-closed; recibo VOIDEXT2 96 B.
- `⬤` RED6 op82, llave `⬥` op83: servidor solo ::1 V6ONLY; sub-ops escucha/acepta/lee/escribe/cierra/puerto/apaga/suelta; conecta/poll/epoll no existen en RED6.

## 6. Contratos de módulos

Además de llaves, el enlazador en signos verifica módulos versionados por huella: firma de registros entrada>salida!pisa con tipos, parte vectorial tras `~`, descriptor de memoria con layout/acceso/largos/rangos, cuerpo probado (solo escribe salida/pisa, salida definida en todo camino, pila balanceada, sin llaves escondidas), resolución con backtracking, aprendizaje de conflictos y DAG de derivación verificable. Si el contrato no calza, no enlaza, exit 9, archivo intacto. Las guardas de descriptor también corren al entrar al módulo: violación exit 29 sin ejecutar el cuerpo.

## 7. Cómo leer un programa real

1. Mira `◈a`: forma. 2. Lee declaraciones de llave tras la forma: dicen qué efectos puede tocar. 3. En FORMA=3 sigue registros/etiquetas; `◆` constante, `⚑` etiqueta, saltos a etiquetas, `⤴/⤵` función. 4. Ops 58-83 llevan sub-op/paquete en b: sin el paquete exacto no afirmes el detalle fino, pero sí la capacidad y su llave. 5. La huella final amarra todo: si cambias un nodo, recalcula.

Ejemplo fib completo y correcto en UTF-8:
```text
◈3·⧗·◆0:25·⤴1·⎙·◆7·⏻7·⚑1·◆1:2·≟0:1·<2·⇩·◆1:1·⊖0:1·⤴1·⇄2·⇧·⇩2·◆1:2·⊖0:1·⤴1·⇧2·⊕0:2·⚑2·⤵·⍟1463312743
```
Imprime 75025, exit 0. Nota `⏻7` tras `◆7`: sale con r7=0, no con el resultado en r0. La huella no es un nodo `⊕`: es `⍟1463312743`.

## 8. Herramientas (v118)

Kit en `ia/`: `README.md` orden de lectura,
`OBJETIVOS.md` prueba por niveles sin soluciones,
`PLANTILLA.md` formato de entrega y
`void_ia.py` herramienta de biblioteca estandar:
`tabla`, `valida` sin ejecutar (forma, huella,
etiquetas, registros, efecto con su llave; exit
0/9), `huella`, `arregla-huella` reescribe solo
el nodo final, `compila` con la cadena real
signos -> voidc-auto sobre copia, `corre` con
recibo JSON de nodos/huella/salida/exit/ms y
`recibo` de metadatos. Ejemplos verificados en
`ia/ejemplos/`: fib 75025, suma 500500, arena
25502500, archivo 256/32640/0 sobre bytes
0..255, iam 9859 y 49787569445, caza FORMA=1.
El compilador en void sigue siendo la autoridad
final; la herramienta revisa la superficie.

## 9. Backend WASM (v122)

`eco/voidc-wasm` compila en signos un grafo
FORMA=3 escalar a `programa.wasm`: declaraciones
REGISTRO/ARENA/SIN_DISCO/SIN_RED_ENVIAR/SIN_AZAR,
ops 21..54 e indexadas 58..62, PRINT exige
REGISTRO y ALLOC exige ARENA. Efectos con llave
ajena (disco/red/hilos/SIMD/tiempo/archivo/
externa/azar) rechazan 6002 sin tocar la salida.
Módulo sin importaciones, memoria exportada de
1024 páginas, `main () -> i32`, registros en
locales i64, dispatch por nodo y PRINT
amortiguado en memoria (cuenta en 0, valores
desde 4096). Subconjunto escalar, sin optimizador
de flujo estructurado todavía.
