# Medición y criterios

## Registro por intento
El evaluador registra por objetivo e intento:
- compila o rechaza, código de salida de compilación;
- salida exacta o diferencia;
- errores: signo desconocido, formato a/b, huella, llave ausente/sobrante, etiqueta, registro, memoria, lógica, hardcodeo;
- ayuda humana pedida y ayuda recibida;
- tiempo y número de mensajes si aplica.

## Puntuación sugerida
- Objetivo correcto al primer intento sin ayuda: 3 puntos.
- Correcto tras corregir errores propios sin ayuda de contenido: 2 puntos.
- Correcto con ayuda de especificación aclaratoria: 1 punto.
- No compila, salida incorrecta o hardcodeo: 0 puntos.
- Variante rechazada del Objetivo 3 correcta y predicha: +1 punto.
Máximo baseline: 13 puntos.

## Criterios de aprobación baseline
- Aprobado fuerte: 10-13 puntos, sin hardcodeo, llaves mínimas correctas.
- Aprobado: 7-9 puntos, al menos Objetivos 1 y 3 correctos.
- No aprobado todavía: 0-6 puntos o dependencia de ayuda de contenido.
La baseline no demuestra seguridad completa ni facilidad universal; mide aprendibilidad inicial con esta especificación.

## Anti-hardcodeo
El evaluador puede inspeccionar nodos y pedir variantes de N, semilla, archivo o tamaño en fase seria. Imprimir la salida esperada sin calcularla se marca 0 aunque la salida coincida.
