# Plantilla unica de prompt

Se usa la misma plantilla para los cuatro lenguajes. Solo
cambian los huecos entre llaves y el paquete de contexto de
la condicion. El prompt exacto enviado se guarda y su
SHA-256 va en el manifiesto. Este archivo es la plantilla,
no un prompt ya enviado a ningun modelo.

Huecos:

- `{lenguaje}`: `void (signos)`, `Python 3`, `Rust` o `Go`.
- `{archivo}`: `solucion.signos`, `solucion.py`,
  `solucion.rs` o `solucion.go`.
- `{contexto}`: paquete de contexto congelado del lenguaje,
  o vacio en la condicion sin contexto.
- `{enunciado}`: campo `enunciado` exacto de `tareas.json`.

```text
Escribe un programa completo en {lenguaje}, en un solo
archivo llamado {archivo}.

{contexto}

Tarea:
{enunciado}

Reglas:
- Solo biblioteca estandar o el lenguaje base; sin paquetes
  externos, sin red, sin leer archivos y sin leer entrada.
- El programa imprime solo lo que pide la tarea, un entero
  por linea, y termina con codigo de salida 0.
- Debe terminar en menos de 5 segundos.
- Devuelve unicamente el contenido completo del archivo,
  sin explicaciones y sin texto antes o despues.
```
