# void v149 — ceremonia de raiz offline

Contra C10, sin fingir HSM ni raiz de
produccion: la raiz que firma las epocas
del manifiesto sigue sin generarse offline.
Lo que v149 deja es el protocolo completo
VOID-ROOT1, su verificador fail-closed y
el ensayo medido con claves frescas, pa'
que la ceremonia real sea correrlo en una
maquina sin red y publicar solo la
transcripcion. C10 se cierra con esa
corrida real del operador (o un HSM), no
con el ensayo; C18 cumple solo medido.

```bash
# Ensayo (claves frescas, destino nuevo):
python3 raiz-offline/ceremonia.py ensayo \
  --destino /ruta/fuera-del-arbol
# Verificar contra huellas de canal aparte
# (raiz y cada testigo; sin fijar testigos
# no verifica, S-19):
python3 raiz-offline/ceremonia.py verifica \
  --transcripcion /ruta/transcripcion.json \
  --huella-raiz <sha256 por canal aparte> \
  --huella-testigo <sha256 testigo 1> \
  --huella-testigo <sha256 testigo 2>
# Reconstruir la raiz con 3 de 5 partes:
python3 raiz-offline/ceremonia.py reconstruye \
  --parte parte-1.txt --parte parte-3.txt \
  --parte parte-5.txt --salida raiz.txt \
  --huella-raiz <sha256>
```

Que hace la ceremonia:

1. Genera raiz RSA-2048, clave de epoca y
   2 testigos, todo fresco en el destino
   (directorio 0700, privadas 0600, nunca
   en el arbol ni en la transcripcion).
2. La raiz firma la delegacion de la epoca
   (publica, vigencia, proposito: la raiz
   solo firma epocas) y la epoca firma
   posesion sobre la misma delegacion.
3. La privada raiz se reparte Shamir
   GF(256) 3-de-5; cada parte va 0600 y su
   compromiso sha256 queda en la
   transcripcion. Con 2 partes no se
   reconstruye: sale 9 sin escribir.
4. Cada testigo firma el hash de la
   transcripcion sin testigos; los pasos
   van encadenados por hash y los bloqueos
   C08..C13 con es_1_0 falso van dentro
   (C07 cerro en v157 con el recibo ARM
   nativo real de DK):
   maquillarlos sale 9.
5. `verifica` exige la huella raiz y las
   huellas de los testigos por canal
   aparte (`--huella-testigo` repetible,
   minimo 2, todos los testigos de la
   transcripcion deben estar fijados).
   Una clave de testigo dentro de la
   transcripcion no atestigua nada: sin
   fijacion externa cualquiera refirma
   con testigos propios. `ensayo` devuelve
   `testigos_huellas` para publicarlas por
   ese canal; tomarlas del mismo papel
   que se verifica no es fijacion. Sin
   contrastarlas, la transcripcion solo
   prueba consistencia interna, igual que
   el manifiesto. Tambien exige campos
   exactos sin claves JSON duplicadas,
   proposito exacto y epoca en vigencia.

Ceremonia real (cierre de C10): maquina
sin red, destino en medio removible, las
5 partes separadas con custodios
distintos, la privada raiz completa
destruida tras el reparto, huellas de
raiz y testigos publicadas por canal
aparte y la epoca firmada pasa a ser la
vigente del manifiesto. Hasta que eso conste, C10
sigue no_cumple y listo_para_1_0 falso.

Limites honestos: firmar en Python no es
tiempo constante, no hay HSM ni atestacion
de hardware, el ensayo corre en esta
maquina con red y no prueba aislamiento, y
reconstruir junta la raiz en memoria de la
maquina que lo corre. Sin emojis.
