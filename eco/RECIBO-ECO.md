# void — recibo ecosistema v2 modulos con version y huella

Golpe bro: el ecosistema sube otro escalon. Ya no es solo
catalogo + integridad (v1): desde v20 hay modulos
componibles en signos con manifiesto de version y
dependencias verificadas por huella.

Que significa: cada modulo vive en `eco/mod/` como
fragmento de signos mas entrada en `manifiesto.eco`
(version semver, huella FNV-1a 64, capacidades,
dependencias con rango, exporta, externos, contrato de
registros). La app declara llaves y dependencias en su
`.app`; el enlazador resuelve versiones con transitivas,
verifica la huella de cada modulo, rechaza capacidad no
otorgada, conflicto, ciclo o dependencia ausente, y emite
el programa compuesto en signos. Compilar y verificar
huellas corre en void (signos -> grafo -> voidc-auto ->
ELF y `paquete` recalculando huellas); el enlazador es
autoria en `eco/modulos.py`, dicho honesto.

Medido (`eco/verifica_v20.py`, exit 0, mas regresion
`eco/verifica_eco.py` y `ejemplos/verifica_v19.py`
completos verdes):

- audita enlaza conteo 1.0.0 + huella64 1.2.0 transitiva
  via mezcla 2.0.0: 61 nodos, 623 B ELF, exacto contra
  Python en 5 entradas hasta voidc.signos entero.
- resumen fija huella64 1.1.0: suma 0 en la salida prueba
  que enlazo la version vieja, no la mas nueva.
- Variante nunca vista desde copia del registro, umbral 0:
  exacta. Rechazos duros en 5 casos sin emitir programa.
- Punto fijo doble identico a v19: voidc 113823 B,
  signos 6757 B, gen1 == gen2 byte a byte.
- audita sobre 220304 B: void 1.33 ms, Python 33.67 ms,
  25.4x con proceso incluido, mediana de 15.

Cuenta de codigo: la imprime `eco/verifica_v20.py` y vive
en `eco/CATALOGO.md`; al cierre de v20, signos 280466 B
en 42 programas + 6 fragmentos, autoria src 330506 B,
autoria eco 28167 B, pruebas 183875 B.

Honesto: registro local sin firmas ni remoto, biblioteca
chica de 4 modulos y enlazador en autoria. Ecosistema
void sube de 3 a 4 sobre 10: ya hay descubrimiento,
integridad, versiones, dependencias transitivas y minimo
privilegio al componer; falta registro firmado/remoto,
biblioteca grande y enlazador dentro de void. Siguiente
golpe de ecosistema: enlazador en void o registro
firmado. Recibo completo en `RECIBO.md` v20.
