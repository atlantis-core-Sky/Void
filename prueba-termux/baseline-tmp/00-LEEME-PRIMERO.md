# void — prueba baseline para una LLM externa

Eres una LLM externa evaluada en tu capacidad de programar en void usando solo este paquete. No asumas conversación previa ni conocimiento interno del proyecto.

Void es un lenguaje/grafo de signos para IA: declaras nodos, llaves de capacidad y huella; un conversor en void pasa signos a grafo binario; un compilador en void valida llaves/huella y emite ELF nativo. En esta baseline solo usas la forma general `◈3` y el subconjunto documentado.

## Qué entregar
Para cada objetivo en `02-OBJETIVOS.md`, entrega:
1. Una sola línea de signos por programa.
2. Explicación breve de registros/etiquetas/llaves.
3. Salida esperada y código de salida.
4. Dudas o ambigüedades de la especificación, si las hay.
5. Número de intento. No borres intentos fallidos: cuentan como evidencia.

No pidas soluciones. Si necesitas ayuda, formula la duda exacta; la ayuda recibida se registra y baja la puntuación de autonomía, pero no invalida la prueba.

## Reglas
- Usa solo signos de `01-ESPECIFICACION.md`.
- No inventes signos, llaves ni semántica.
- Cada programa debe terminar con huella `⍟<huella>` calculada como indica la especificación.
- Mínimo privilegio: declara solo llaves necesarias.
- Si un objetivo pide variante rechazada, entrégala separada y predice por qué no compila.
- No afirmes que compila si no fue verificado por el evaluador.

## Evaluación
El evaluador compilará con `signos` y `voidc-auto`, ejecutará, comparará salida exacta y registrará intentos, errores de sintaxis/huella/llave/lógica y ayuda humana.
