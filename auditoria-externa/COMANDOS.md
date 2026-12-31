# void v199 — comandos reproducibles

Extrae el zip conservando permisos +x
(unzip, no zipfile.extractall de Python:
perder +x mata valida con exit 1).
Solo biblioteca estandar de Python salvo
donde el propio arbol ya usa openssl y
herramientas del sistema pa' compilar el
simulador ARM. Corre desde la raiz del
arbol publico extraido, salvo el primer
bloque, que corre en este paquete. Los
tiempos varian por maquina; los exit
codes, conteos y campos de abajo no.

## 1. Paquete auditor solo

```bash
python3 audita-paquete.py
python3 audita-paquete.py --arbol RUTA_VOID
python3 audita-paquete.py --zip void-auditoria-v199.zip
```

Evidencia esperada: exit 0, JSON con
`ok` verdadero, `version` 199,
`listo_para_1_0` falso,
`auditoria_externa_realizada` falso y
`bloqueos_1_0` de C08 a C13 en audita-paquete; en audita.py la lista trae ademas los criterios bloqueantes medidos/no verificados de la corrida (10 ids), no solo C08..C13. Hash
alterado, privada presente, SBOM que no
cruza con el arbol o marcador de guia
ausente: exit 9 fail-closed. Uso malo:
exit 2.

## 2. Arbol publico extraido

```bash
python3 estable/congela.py
python3 estable/candidata.py
python3 confianza/valida.py --publico
python3 auditoria/audita.py --publico
python3 auditoria/audita.py --publico --con-despliegue
python3 auditoria/audita.py --publico --sin-valida --estricto-1.0
```

Evidencia esperada:

- `estable/congela.py`: exit 0, spec
  `0.148-rc1` congelada, 83 ops contra el
  compilador real, `es_1_0` falso.
- `estable/candidata.py`: exit 0,
  candidata `0.199-rc1` sobre spec
  `0.148-rc1`, matriz C08 a C13 con
  evidencia, ruta de cierre y comando,
  `listo_para_1_0` falso.
- `valida.py --publico`: exit 0, version
  199, rotacion epoca vigente 2, firma
  del manifiesto verificada antes de
  hashes, punto fijo x86 `voidc-auto`
  de 248228 B byte a byte, 5 insignias
  omitidas declaradas sin privadas.
- `audita.py --publico`: exit 0,
  `ok_prep` verdadero, `listo_para_1_0`
  falso, bloqueos C08 a C13, catalogo
  de 168 programas contra signos en
  disco, sin privadas en el inventario.
- Con `--con-despliegue`: ademas C07,
  C14, C15, C16, C17, C18, C19, C20,
  C21, C22, C23, C24, C25, C26, C27, C28,
  C29, C30, C31, C32, C33, C34, C35, C36, C37, C38, C39, C40, C41, C42, C43 y C44 en `cumple` medidos
  en esa
  corrida, con las 5 insignias en la
  copia de claves frescas. Sin despliegue
  van `no_verificado_aqui`, no `cumple`.
- `--estricto-1.0`: exit 1 a proposito
  mientras queden bloqueos. Que salga 0
  hoy seria un hallazgo grave.

## 3. Verificacion de la version

```bash
python3 eco/verifica_v199.py
python3 eco/verifica_v199.py --publico
```

La segunda forma corre sobre el arbol
extraido del zip publico. Evidencia
esperada: exit 0 y linea final
`VERIFICACION v199 OK`, con sockaddr
escalares seccomp, externa/DNS plazo
1.5 s por operacion, poll puntero malo
-14 y avisos def-use ia; residuales
IP/puerto sockaddr, goteo DNS total y
process_vm pid declarados; catalogo de
168 programas, cuenta real 27297274 B
de signos: 27244888 B en 168 programas
mas 30 fragmentos de 52386 B
(sin fantasma +52386), sin pareja
signos nueva en v176 (endurecimiento
cripto tiempo constante, C44 medido en
cripto_tiempo_constante),
candidata estable final 0.199-rc1 con
matriz de
bloqueos y vetos de maquillaje exit 9
(C19, sin cerrar C08 a C13), ceremonia
raiz offline VOID-ROOT1 medida (C18,
sin cerrar C10), spec congelada
0.148-rc1 verificada y descongelada
rechazada, punto fijo x86
de 248228 B, voidc-arm de
135824 B, paquete auditor
determinista construido dos veces byte a
byte y auditado extraido, paquete publico
determinista sin privadas y audita
extraido con C07, C14, C15, C16, C17,
C18, C19, C20, C21, C22, C23, C24, C25,
C26 a C60 medidos en sus insignias
(C49 a C60 solo medidos en valida;
con --sin-valida audita los declara
no_verificado_aqui aunque otra corrida
valida los haya medido, no es subreporte:
es el alcance de esa corrida. Vocabulario:
matriz definitiva PARTIAL es clasificacion
de madurez; cumple medido en audita es
el criterio medido en su insignia). OCSP local, stapling
TLS 1.3 con delegado, grapada en
signos, OCSP por red, CRL por red,
compuerta de revocacion previa al
handshake, status_request_v2 y descarga
CRL dentro del proceso signos y OCSP
por red dentro del proceso signos
medidos contra OpenSSL (C20 a C38, sin
cerrar C13: sin reanudacion/NST
propio, 0-RTT, psk_ke en signos ni
repositorio publico), y recibo ARM
nativo de DK verificado (C07).
Los hashes y tamanos de los zip los
imprime esta corrida; no van en la prosa
pa' no circular con el SBOM.

## 4. Reconstruir paquetes

```bash
python3 eco/hace_paquete_auditoria.py
python3 eco/hace_paquete_publico.py
python3 eco/hace_paquete_arm.py
python3 eco/hace_paquete_gpu.py
```

Evidencia esperada: cada constructor
imprime version, archivos, bytes y
sha256 de su zip, y construir dos veces
da el mismo sha256. Ningun zip lleva
privadas: nombre privado o contenido PEM
privado o campo `d=` RSA largo detiene
la construccion fail-closed.

## 5. Lo que no debe salir

- Ninguna privada, token ni credencial
  en zip, SBOM, manifiesto o JSON.
- `listo_para_1_0` verdadero.
- C08, C09, C10, C11, C12 o C13 en
  `cumple` sin su evidencia de
  proveedor, ancla, raiz, auditor
  externo, GPU o TLS general.
- GPU real declarado desde modo
  simulado, o C07 sin verificar el
  recibo incorporado contra el
  manifiesto ARM en esa corrida.

Notas historicas (versiones anteriores, no evidencia vigente):

v178: `VERIFICACION v178 OK`, catalogo
168 programas, cuenta 26508894 B, candidata 0.179-rc1, C47
fuzz_adversarial con 124634 casos.


v181 matriz definitiva: 62 filas PASS/PARTIAL/FAIL/UNVERIFIED/NOT APPLICABLE en auditoria/MATRIZ-DEFINITIVA.md, C50 solo medido en valida; bloqueos auditor X01-X06 en copia no integrados, benchmark LLM X07 UNVERIFIED, candidata 0.181-rc1, C08..C13 siguen no_cumple.
v182 integracion bloqueos auditor X01-X06: matriz 63 filas, C51 solo medido en valida, X07 benchmark UNVERIFIED, candidata 0.182-rc1, C08..C13 siguen no_cumple. VERIFICACION v182 OK

v188 arena/servicio/red/autoria: matriz 69 filas, C57 solo medido en valida, X07 UNVERIFIED, candidata 0.188-rc1, C08..C13 siguen no_cumple. VERIFICACION v188 OK

v189 puerto RED clavado/efectos/red/archivo/DNS/autoria/memoria: matriz 70 filas, C58 solo medido en valida, X07 UNVERIFIED, candidata 0.189-rc1, C08..C13 siguen no_cumple. VERIFICACION v189 OK

v190 conformidad/autoria/diagnostico/memoria/red/archivo/DNS: matriz 71 filas, C59 solo medido en valida, X07 UNVERIFIED, candidata 0.190-rc1, C08..C13 siguen no_cumple. VERIFICACION v190 OK

v194 conformidad/autoria/memoria/red familia sockaddr socket() BPF/servicio ARM64 bundle cruzado/hardlink: matriz 75 filas, C63 solo medido en valida, X07 UNVERIFIED, candidata 0.195-rc1, C08..C13 siguen no_cumple. VERIFICACION v195 OK
v196 procedencia fd por rangos/DNS rebinding TTL/conformidad/autoria: matriz 77 filas, C65 solo medido en valida, X07 UNVERIFIED, candidata 0.196-rc1, C08..C13 siguen no_cumple. VERIFICACION v196 OK
v197 puerta clave fuente unica/corpus completo/poll TOCTOU: matriz 78 filas, C66 solo medido en valida, X07 UNVERIFIED, candidata 0.197-rc1, C08..C13 siguen no_cumple. VERIFICACION v197 OK
v198 memoria FORMA3 sin tipos/conformidad/autoria 70 razon 0.5027, red bloqueada sin parche residuales declarados: matriz 79 filas, C67 solo medido en valida, X07 UNVERIFIED, candidata 0.198-rc1, C08..C13 siguen no_cumple. VERIFICACION v198 OK
v199 sockaddr escalares/DNS plazo/poll puntero/avisos ia: matriz 80 filas, C68 solo medido en valida, X07 UNVERIFIED, candidata 0.199-rc1, C08..C13 siguen no_cumple. VERIFICACION v199 OK
