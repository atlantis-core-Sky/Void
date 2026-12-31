# void — kit pa' una IA externa (v118)

Estado v205: kit vigente; autoria/diagnostico medidos hasta v199 con avisos def-use, benchmark LLM frio sigue UNVERIFIED.

Eres una IA externa. Este kit te deja leer void,
escribir programas en signos, validar sin ejecutar,
recalcular la huella, compilar con la cadena real
y correr dejando recibo. Sin PDF: todo UTF-8,
porque la extraccion de texto de un PDF corrompe
los glifos de los signos.

## Orden de lectura

1. `ESPECIFICACION.md` — tabla completa de signos
   1-83, formas 1/2/3, semantica FORMA=3, llaves.
2. `ejemplos/` — programas reales verificados:
   `fib` imprime 75025, `suma` 500500,
   `arena` 25502500, `archivo` lee argv[1] con
   llave e imprime tamano/suma/XOR, `iam`
   imprime 9859 y 49787569445, `caza` es FORMA=1
   declarativa.
3. `OBJETIVOS.md` — prueba por niveles sin
   soluciones, con salida esperada y rubrica.
4. `PLANTILLA.md` — formato exacto de entrega.

## Herramienta

Solo biblioteca estandar de Python 3:

```bash
python3 ia/void_ia.py tabla
python3 ia/void_ia.py valida ia/ejemplos/fib.signos
python3 ia/void_ia.py huella ia/ejemplos/fib.signos
python3 ia/void_ia.py arregla-huella entrada.signos salida.signos
python3 ia/void_ia.py autor entrada.json salida.signos
python3 ia/void_ia.py diagnostica programa.signos
python3 ia/void_ia.py compila ia/ejemplos/fib.signos /tmp/fib
python3 ia/void_ia.py corre ia/ejemplos/fib.signos
python3 ia/void_ia.py corre --json ia/ejemplos/iam.signos
python3 ia/void_ia.py recibo ia/ejemplos/fib.signos
```

- `valida` no ejecuta: revisa sintaxis de nodo,
  forma, huella, etiquetas definidas una vez,
  saltos a etiquetas existentes, registros 0..7,
  indice indexado distinto de 4 y efecto con su
  llave (sin llave no compila, no es aviso).
  Sale 0 si valido, 9 si no, con cada error.
- `arregla-huella` reescribe solo el nodo huella
  final. La huella no es seguridad: es amarre de
  integridad del grafo. Si cambias un nodo,
  recalcula.
- `compila` usa la cadena real del proyecto
  (`ejemplos/signos` -> `ejemplos/voidc-auto`,
  ambos escritos en void) sobre una copia; tu
  archivo .signos no se toca. Rechazo = exit 9.
- `corre` valida, compila en temporal y ejecuta;
  con `--json` deja recibo con nodos, huella,
  salida, exit y ms. Ese recibo es la evidencia:
  sin recibo no afirmes que corrio.

## Reglas

- Una linea de nodos separados por `·`, ultimo
  nodo huella `⍟h`. Registros `r0..r7` nacen en 0,
  aritmetica mod 2^64.
- Minimo privilegio: declara solo las llaves que
  usas. Efecto sin llave no compila.
- Salida limpia: deja `r0` en 0 antes de `⏻` o
  usa un registro en 0, o tu exit sera el
  resultado y no 0.
- No inventes signos ni semantica. Si un signo
  no esta en la tabla, pregunta; no lo afirmes.
- No hardcodees la salida esperada en una sola
  constante: el programa debe calcularla.
- Entrega intentos fallidos tambien: cuentan
  como evidencia y el recibo de error es parte
  de la medicion.

## Limites honestos

La herramienta valida la superficie que una IA
externa escribe (forma, huella, llaves, etiquetas,
registros); el compilador en void sigue siendo la
autoridad final y puede rechazar contratos,
paquetes finos de sub-op y llaves de efecto que
aqui solo se revisan en grueso. Compilar y correr
es x86-64 en esta maquina; ARM existe y esta en
punto fijo, pero este kit no lo ejecuta.

## Diagnostico nodo/causa (v185, sugerencia v186)

`python3 ia/void_ia.py diagnostica programa.signos [--json]`
devuelve cada error con nodo, op, nombre, signo, causa
exacta del verificador (global si no es de un nodo) y
`sugerencia` de reparacion por causa conocida (huella,
llave que falta, etiqueta, registro, paquete, forma,
canonico, etc.), pa' que una IA repare sin adivinar
donde ni como. Exit 9 si hay diagnosticos, 0 si el
programa es valido. El recibo tambien trae
`diagnosticos`. En errores de parseo (signo desconocido,
operandos mal) el nombre va `null`: ese nodo no entro
al grafo y un nombre corrido seria inventado.

## Autor compacto (v186)

Escribir signos a mano pide glifos exactos y huella
recalculada; el autor deja escribir nombres y arma el
programa:

```bash
python3 ia/void_ia.py autor entrada.json salida.signos [--json]
```

Entrada JSON, dos formas equivalentes:

```json
[["CONST",0,42],["PRINT"],["CONST",0],["EXIT"]]
{"forma":3,"ops":[["CONST",0,42],["PRINT"],["EXIT"]]}
```

- Cada entrada es `[nombre]`, `[nombre,a]` o
  `[nombre,a,b]`; nombre exacto de la tabla (`tabla`),
  a/b enteros, cero final omitible.
- Si falta FORMA pone FORMA=3 (o la `forma` del dict);
  en FORMA=3 anade REGISTRO solo si hay PRINT y
  ARENA solo si hay ALLOC (capacidades minimas); la
  HUELLA de entrada se descarta y se recalcula
  automatica al final. Cada insercion queda en
  `ajustes`. En FORMA=1/2 no inserta REGISTRO/ARENA:
  la plantilla manda.
- Valida el programa armado con el mismo verificador
  antes de escribir. Si falla: exit 9, diagnosticos
  con nodo (en el programa armado), `nodo_entrada`
  (indice en tu JSON, `null` si lo inserto autor),
  causa y sugerencia, y la salida no se crea ni se
  toca si ya existia. Escritura atomica si pasa.
- Como funcion: `autor(ops)` en `void_ia.py` devuelve
  dict con `valido`, `signos`, `nodos`, `forma`,
  `huella`, `bytes_signos`, `ajustes`,
  `capacidades`, `prohibiciones` y
  `diagnosticos`; no escribe nada.

Medicion honesta (entrada minima sin
FORMA/REGISTRO/ARENA/HUELLA, sin ceros finales, JSON
sin espacios, contra el .signos que escribe autor):

| ejemplo | JSON compacto | signos autor | signos ejemplo |
|---|---|---|---|
| fib | 261 B | 178 B | 174 B |
| suma (loop) | 140 B | 109 B | 104 B |

El JSON compacto no gana bytes contra signos (1.47x y
1.28x mas grande): "compacto" es contra JSON verboso
con un objeto por nodo. Lo que gana es autoria: sin
glifos que corromper, cabecera y huella automaticas,
y diagnostico que apunta a tu entrada. El .signos de
autor sale unos bytes mayor que el ejemplo porque
REGISTRO/ARENA insertados y los digitos de la huella
nueva cuentan.

Limites: autor declara solo capacidades minimas
(REGISTRO con PRINT, ARENA con ALLOC); sin efecto
ninguna. Si minimo privilegio fino manda, signos
a mano. Autor no
inventa semantica ni llaves de efecto: RED sin
LLAVE_RED sigue fallando, con sugerencia. No es una
caracteristica del lenguaje: el programa que sale es
void de siempre y el compilador sigue siendo la
autoridad final.
