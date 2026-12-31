# void — paquete curado para GPT

Estado v66: signos 1,637,496 B en 71 programas + 30 fragmentos.
Velocidad 8/10, seguridad/llaves 9/10 interno, facilidad LLM 8/10, ecosistema 6/10, humano 2/10 a propósito.

## Estructura
void/
  RECIBO.md PLANO.md VISIBLE.md
  src/        autoría y semilla histórica
  ejemplos/   programas .signos y binarios x86-64
  eco/        catálogo, módulos, enlazador, registro, verificadores
    mod/      fragmentos de módulos y manifiesto firmado
  prueba-termux/ demos ARM64 y recibos de desafío

## Muestras
- caza.signos: forma especializada IAM con llave.
- fib.signos: propósito general, recursión.
- verifica-dag.signos: verificador independiente del DAG.
- enlaza.signos: 452,134 B, demasiado grande para chat; se comparte catálogo y recibo, no cocina completa todavía.

## Límites honestos
Sin TLS/red externa ni GPU todavía. ARM64 emite y corrió en Termux; voidc corriendo en ARM es siguiente golpe. No es PubGrub completo ni 10x contra C en general.
