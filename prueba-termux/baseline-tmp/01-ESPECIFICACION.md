# Especificación mínima void forma general

## 1. Forma del programa
Un programa es una línea de nodos separados por `·`.
Cada nodo es `signo`, `signo<a>` o `signo<a>:<b>`, con `a` y `b` enteros decimales no negativos. Si `a=0` y `b!=0`, se escribe `signo0:<b>`. Si `a=b=0`, solo el signo.

Estructura obligatoria:
```text
◈3·<declaraciones y nodos...>·⍟<huella>
```
- `◈3`: forma general.
- Debe existir al menos un nodo de salida `⏻`.
- La huella va al final y amarra todo el grafo anterior.
- Hay 8 registros void `r0..r7`, u64, nacen en 0. La aritmética envuelve módulo 2^64.
- Las etiquetas son enteros; cada etiqueta definida una sola vez. Los saltos van a etiquetas definidas.
- El orden de nodos es el orden de ejecución, salvo saltos/llamadas. Las declaraciones de llave/registro/arena no ejecutan acción.

## 2. Tabla de signos de esta baseline
| Signo | Op | Nombre | Semántica |
|---|---:|---|---|
| ◈ | 1 | FORMA | `◈3` abre programa general |
| ∅ | 4 | SIN_DISCO | prohíbe efectos de disco; si hay lectura/escritura, no compila |
| ▦ | 5 | ARENA | declaración necesaria para ALLOC |
| ⍟ | 13 | HUELLA | `⍟h`, huella final |
| ⚿ | 14 | LLAVE_DISCO_LEER | llave para READFILE |
| ⧗ | 20 | REGISTRO | declaración necesaria para PRINT |
| ◆ | 21 | CONST | `◆a:b` => `ra = b`; `◆a` => `ra = 0` |
| ⇄ | 22 | MOV | `⇄a:b` => `ra = rb`; `⇄a` => `ra = r0` |
| ⊕ | 23 | ADD | `⊕a:b` => `ra = ra + rb` |
| ⊖ | 24 | SUB | `⊖a:b` => `ra = ra - rb` |
| ⊗ | 25 | MUL | `⊗a:b` => `ra = ra * rb` |
| ∕ | 26 | DIV | `∕a:b` => `ra = ra / rb`, división u64; divisor 0 es error de ejecución, evítalo |
| % | 27 | MOD | `%a:b` => `ra = ra % rb`; divisor 0 es error de ejecución, evítalo |
| ∧ | 28 | AND | `∧a:b` => `ra = ra & rb` |
| ∨ | 29 | OR | `∨a:b` => `ra = ra \| rb` |
| ⊻ | 30 | XOR | `⊻a:b` => `ra = ra ^ rb` |
| ≪ | 31 | SHL | `≪a:b` => `ra = ra << (rb & 63)` |
| ≫ | 32 | SHR | `≫a:b` => `ra = ra >> (rb & 63)`, lógico |
| ≟ | 33 | CMP | `≟a:b` compara `ra` con `rb` y deja banderas para el salto condicional siguiente |
| ↪ | 34 | JMP | `↪a` salta a etiqueta `a` |
| ◌ | 35 | JZ | `◌a:b` salta a etiqueta `b` si `ra == 0` |
| ● | 36 | JNZ | `●a:b` salta a etiqueta `b` si `ra != 0` |
| = | 37 | JEQ | `=a` salta si CMP fue igual |
| ≠ | 38 | JNE | `≠a` salta si CMP fue distinto |
| < | 39 | JB | `<a` salta si CMP fue menor u64 |
| ≥ | 40 | JAE | `≥a` salta si CMP fue mayor o igual u64 |
| ≺ | 41 | JL | `≺a` salta si CMP fue menor con signo |
| ≽ | 42 | JGE | `≽a` salta si CMP fue mayor o igual con signo |
| ⚑ | 43 | LABEL | `⚑a` define etiqueta `a` |
| ↓ | 44 | LOAD8 | `↓a:b` => `ra = byte en dirección rb`, cero-extendido |
| ↑ | 45 | STORE8 | `↑a:b` => `byte en dirección rb = ra & 255` |
| ⇓ | 46 | LOAD64 | `⇓a:b` => `ra = u64 en dirección rb` |
| ⇑ | 47 | STORE64 | `⇑a:b` => `u64 en dirección rb = ra` |
| ▣ | 48 | ALLOC | `▣a:b` => `ra = puntero a arena nueva de rb bytes`; exige `▦` |
| ⎙ | 49 | PRINT | `⎙a` imprime `ra` decimal + salto de línea; `⎙` imprime `r0`; exige `⧗` |
| ⏻ | 50 | EXIT | `⏻a` termina con código `ra & 255`; `⏻` termina con `r0` |
| ⤴ | 51 | CALL | `⤴a` llama etiqueta `a` |
| ⤵ | 52 | RET | retorna de CALL |
| ⇩ | 53 | PUSH | `⇩a` guarda `ra` en pila; `⇩` guarda `r0` |
| ⇧ | 54 | POP | `⇧a` restaura `ra` desde pila; `⇧` restaura `r0` |
| ⇥ | 55 | READFILE | `⇥a:b` lee archivo `argv[1]` en memoria solo lectura: `ra=base`, `rb=tamaño`; exige `⚿`; `a != b`; si falla, exit 3 |
| ⇤ | 56 | WRITEFILE | `⇤a:b` escribe `rb` bytes desde dirección `ra` a `argv[1]`, crea/trunca; exige `⚶`; si falla, exit 3 |
| ⚶ | 57 | LLAVE_DISCO_ESCRIBIR | llave para WRITEFILE |
| [ | 60 | LOAD64X | `[a:b` carga u64 indexado; `b` empaquetado abajo |
| ] | 61 | STORE64X | `]a:b` guarda `ra` u64 indexado; `b` empaquetado abajo |

Nota de operandos: en nodos con registro `a` y registro `b`, ambos deben ser 0..7. En saltos `↪ = ≠ < ≥ ≺ ≽ ⤴`, `a` es etiqueta. En `◌/●`, `a` es registro y `b` etiqueta. En `⚑`, `a` es etiqueta.

## 3. Memoria indexada u64
Para `[a:b` y `]a:b`, `b` empaqueta base, índice, escala y desplazamiento:
```text
zig = ((disp << 1) XOR (disp >> 31)) AND 0xFFFFFFFF   # disp con signo de 32 bits, corrimiento aritmético
b = base | (indice << 3) | (log2(escala) << 6) | (zig << 8)
dirección = r[base] + r[indice] * escala + disp
escala ∈ {1,2,4,8}; indice != 4
```
Ejemplo de cálculo de empaque, no de programa: base 0, índice 1, escala 8, disp -8 => zig=15, b=0 | 8 | 192 | 3840 = 4040.

ALLOC devuelve memoria nueva escribible. No leas/escribas fuera del tamaño pedido. READFILE devuelve memoria solo lectura; no escribas ahí.

## 4. Llaves y contratos de capacidad
- PRINT exige REGISTRO `⧗`.
- ALLOC exige ARENA `▦`.
- READFILE exige LLAVE_DISCO_LEER `⚿`.
- WRITEFILE exige LLAVE_DISCO_ESCRIBIR `⚶`.
- SIN_DISCO `∅` junto a READFILE/WRITEFILE hace que no compile.
- Declarar una llave no ejecuta el efecto; usar el efecto sin llave no compila.
- Mínimo privilegio: no declares llaves que el programa no usa.
- En esta baseline no hay módulos ni contratos de módulo; el contrato evaluado es capacidad/llave + huella + salida exacta.

## 5. Huella
La huella es FNV-1a 32 sobre la codificación VOID2 del grafo sin el nodo huella.

Codificación VOID2:
```text
bytes = [0xA7, 0x02] + varint(cantidad_de_nodos_sin_huella)
por cada nodo sin huella, en orden: bytes += varint(op) + varint(a) + varint(b)
varint(x): base 128 little-endian; cada byte lleva bit alto 1 salvo el último.
huella = 2166136261
por cada byte: huella = ((huella XOR byte) * 16777619) mod 2^32
```
Usa los números Op de la tabla. El nodo FORMA es op 1, a=3, b=0. Las declaraciones también cuentan como nodos. Si cambias cualquier nodo, recalcula la huella.

## 6. Cómo compila y se verifica
El evaluador hará, sobre una copia del archivo de signos:
```bash
cp programa.signos programa
./signos programa        # signos -> grafo binario, in-place
./voidc-auto programa    # valida huella/llaves -> ELF nativo, in-place
chmod +x programa
./programa [archivo]
```
Rechazos esperados: huella mala, llave ausente, etiqueta duplicada/ausente, registro fuera de 0..7, nodo desconocido, programa sin EXIT. Un rechazo de compilación sale con código 9 y no debe producir ejecutable válido.

## 7. Ejemplo de formato, no es objetivo
Este programa imprime 7 y sale 0. Solo muestra formato, registro, PRINT, EXIT y huella:
```text
◈3·⧗·◆0:7·⎙·◆7·⏻7·⍟4036249838
```
La huella ya está calculada para este ejemplo. No copies este ejemplo como respuesta a un objetivo.
