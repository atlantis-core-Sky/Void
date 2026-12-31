# void v163 — plantilla de hallazgos

Un hallazgo por bloque. Sin reproduccion
no hay hecho: va como observacion con
severidad informativa hasta reproducirlo.
La severidad se juzga por impacto sobre
los activos del modelo de amenazas y por
que frontera cruza, no por lo feo que se
vea el codigo.

## Severidades

- critica: rompe una frontera central
  sin la privada que toca. Ejemplos:
  efecto sin llave, aprobacion reusada,
  privada en el paquete publico, firma
  aceptada de clave revocada, punto fijo
  falso declarado verdadero, compuerta
  1.0 en verde con bloqueos abiertos.
- alta: cruza una frontera con
  condiciones alcanzables o deja un
  bloqueo C08 a C13 peor de lo declarado.
  Ejemplos: replay con concurrencia,
  destino externo movible por config,
  TLS que acepta cadena o pin equivocado,
  SCIM que manda PATCH sin aprobacion.
- media: debilita evidencia, limites o
  fail-closed sin cruzar solo la
  frontera. Ejemplos: error que deja
  salida parcial, limite no aplicado en
  una ruta, documento que afirma mas de
  lo medido, SBOM incompleto sin declarar
  la exclusion.
- baja: defecto local sin impacto de
  frontera demostrado. Ejemplos: mensaje
  confuso, bench no reproducible en otra
  maquina, conteo de prosa desactualizado
  que la corrida corrige.
- informativa: observacion, pregunta o
  mejora sin defecto demostrado. Incluye
  lo fuera de alcance declarado y lo no
  reproducido todavia.

## Plantilla por hallazgo

```text
id: H-001
titulo:
severidad: critica|alta|media|baja|informativa
estado: abierto|confirmado|corregido|aceptado|no-reproducido
criterio: C01..C26 o ninguno
componente: ruta o programa signos
version y paquete: v161, sha256 del zip revisado
frontera: que frontera cruza o debilita
descripcion:
reproduccion: comandos exactos y entrada minima
evidencia: exit codes, JSON, hashes, salida
esperado:
observado:
impacto:
alcance: dentro|fuera declarado|nuevo
cierre: que cambio y que corrida lo prueba
re-test: comando y evidencia esperada tras corregir
```

## Reglas de cierre

- Corregido exige re-test corrido, no
  solo diff: el comando de la plantilla
  sale con la evidencia esperada y la
  verificacion de la version sigue verde.
- Aceptado exige nombrar el riesgo y el
  bloqueo que lo contiene; un critico o
  alto aceptado sin bloqueo declarado
  reabre la compuerta 1.0.
- Un hallazgo contra un bloqueo abierto
  no lo cierra: C08 a C13 solo cierran
  con su evidencia propia de proveedor,
  ancla, raiz, auditor externo, GPU o
  TLS general (C07 cerro con el recibo
  ARM nativo de DK verificado).
- Si la correccion toca un archivo clave,
  el manifiesto se regenera y refirma
  epoca 2 y el SBOM se reconstruye; el
  auditor contrasta el diff, no solo la
  firma.


En v163, un hallazgo sobre AES-GCM
TLS en signos cita C32 y la
combinacion suite x grupo x firma
probada; C13 sigue no_cumple.
