# Veredicto void v208

Creador: DK
Fecha: 30 dic 2026
Decision: solucion DK, sin repetir audita ni discusion en loop.

## Veredicto

v208 candidata experimental de primera entrega, NO cerrada por medicion independiente completa. No es 1.0. listo_para_1_0=false. Valida/audita son medicion interna no independiente en este paquete.
No es 1.0. listo_para_1_0=false.

## Artefacto exacto

- Archivo: void-publico-v208.zip
- Bytes: 15227487
- SHA-256: 51b15d058864d7066aca0699908ca846d3707caf8579caf080d0f02829da4efd
- Entradas: 1105
- Auditoria: void-auditoria-v208.zip, 169484 bytes,
  SHA-256 5f3d25653067ac8ddb8999fc18a6543eccbdb63711e764daa4cc3844cd3c14d7,
  11 entradas
- Principal zip sin tocar en este cierre. Hash re-verificado al cerrar.

## Evidencia medida, sin heredar v207

1. Barra adversarial v208 sobre hash 51b15d05 exacto: 6380 casos,
   63 familias, escapes 0 fuera de clave descriptor
   (38 solo clave descriptor), FP102 fuera.
2. Valida secciones: 65/65 rc0, arbol_mutado=false.
3. Equivalencia medida en copia (.v208-equivalencia):
   valida completa sin checkpoint, ningun resultado reusado,
   65/65 ok rc0 en 575 s cap2, 0 fallas, arbol_mutado=false,
   corrida 29f6fddbe99f33c3bccb84b842402d3c.
4. Audita con checkpoint firmado de esa corrida: ok_prep=true,
   secciones 65/65, valida_recorrida=false, criterios 73
   (cumple 55, no_verificado_aqui 12, no_cumple 6), 4.1 s.
   Audita sin checkpoint: fail-closed rc1, ok_prep=false.
   No inventa verde.
5. Equivalencia 65 secciones checkpoint previo vs sin checkpoint:
   estado ok ambas 65/65; normalizando solo campos volatiles
   (ms/tiempos/timing/reintentos, puerto efimero), 65/65 identico.
6. Matriz 86: PASS10, PARTIAL66, FAIL8, UNVERIFIED1, NA1.
   Registro binarios 367/367 + 1 control. Pins 2706.

## Upload privada

Lista: zip exacto v208 + recibo de pruebas, solo DK como creador.
Sin LICENSE dentro de este zip: agregarla cambia el hash y exige
lote nuevo. Licencia decidida lote siguiente: AGPLv3 nucleo +
comercial, titular DK. GitHub publico tambien lote siguiente.
Nada subido ni publicado en este cierre; upload privada espera
solo el si de DK al destino.

## Residuales honestos

- listo_para_1_0=false. Bloqueos C08-C13, mas C14/C15/C16/C42 en
  audita cliente.
- FP102 medido contra esperado 90 +1 visible. fd 41 aguanta /
  6 parcial / 1 no-ejecutable.
- Sin LICENSE en este zip. Procedencia ELF 0/264 y signos 0/206
  sin atestar: bloquea publicacion completa, no esta upload
  privada exacta.
- Runner nuevo vive en copia, no integrado; integrarlo cambia
  hash y exige lote v209 con LICENSE y re-proceso completo.
- Checkpoint local mismo uid forjable, cgroup/seccomp/Landlock
  degradados declarados, swap/root/ptrace fuera de alcance.
- Audita en serie monolito vieja no_verificada por visibilidad;
  sustituida por runner con checkpoint firmado y equivalencia
  medida 65/65. No se repite la corrida ciega.

## Siguiente paso

Upload privada del zip exacto con este veredicto y recibo DK.
Despues, lote v209: runner integrado + LICENSE AGPLv3, hash
nuevo, re-proceso completo sin heredar.
Valida/equivalencia/audita 65/65 y ok_prep=true son medicion interna DK sobre v208; no veredicto de cierre adversarial independiente.
