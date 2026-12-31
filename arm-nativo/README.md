# void v157 — paquete ARM nativo pa' Termux y recibo real de DK

Bro, esto es pa' cerrar C07 con recibo real,
no con simulador: el zip `void-arm-v145.zip`
trae binarios ARM64 de void, su manifiesto de
hashes y un corredor que solo declara
`nativo: true` en aarch64/arm64 real.

## En el telefono (Termux)

Descomprime en el home de Termux, no en
Downloads (Android bloquea ejecutar desde
almacenamiento compartido):

```bash
cd ~
unzip -o void-arm-v145.zip
cd void-arm
python3 corre-arm.py
```

Salida esperada: JSON con `"ok": true`,
`"nativo": true`, fib `75025`, demo IAM
exacta y el compilador en signos compilando
`fib.void` en el sitio. Deja `recibo-arm.json`
con maquina, hashes y tiempos mediana; ese
archivo es el recibo pa' mandar de vuelta.

## Honesto

- En x86 sin `--ejecutor` sale 9 sin fingir
  corrida ARM. Con simulador el recibo dice
  `nativo: false` y no cierra C07.
- C07 se cerro en v157 con el recibo
  nativo real de DK incorporado
  (abajo), cuyos hashes calzan con
  `MANIFIESTO-ARM.json`.
- Sin privadas ni red: fib, demo y voidc-arm
  no piden llaves de disco/red pa' esto.

## Recibo real incorporado (v157, cierre C07)

El 24 dic 2026 20:53 CST DK corrio
este paquete en Termux en su telefono
Android aarch64 y pego la salida exacta
de `corre-arm.py`: `nativo: true` sin
ejecutor, fib 75025, demo IAM exacta,
compilador en signos compilando
`fib.void` en el sitio (424 B) y los 6
hashes exactos contra
`MANIFIESTO-ARM.json`. Esa salida quedo
incorporada en `RECIBO-ARM-GEOVANY.json`
con su procedencia declarada y se
verifica fail-closed con:

```bash
python3 arm-nativo/verifica-recibo.py
```

C07 cumple solo medido en la corrida que
verifica ese recibo incorporado
(insignia arm_nativo de
`confianza/valida.py` en ambas
corridas); sin esa verificacion va
`no_verificado_aqui`. Limite honesto de
procedencia: es la salida pegada por
DK en el chat, no un archivo
`recibo-arm.json` devuelto por un canal
aparte ni una firma del telefono. Lo
verificable aqui es hashes y resultados
exactos; un recibo alterado o simulado
(`nativo: false`, con ejecutor, otra
maquina, hash o resultado distinto)
sale 9.
