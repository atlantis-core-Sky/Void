# Matriz definitiva void v208

Re-emision corregida void v207 sobre arbol void v205, candidata 0.205-rc1, spec 0.148-rc1, listo_para_1_0=false.

Filas 86: PASS 10, PARTIAL 66, FAIL 8, UNVERIFIED 1, NOT APPLICABLE 1.

## C01 PASS - paquete publico sin claves privadas

- Evidencia: auditoria/CRITERIOS-1.0.md C01; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 auditoria/audita.py --publico --sin-valida`
- Limite: pasa en el alcance del criterio; no implica 1.0
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C02 PASS - manifiesto firmado y rotacion vigente

- Evidencia: auditoria/CRITERIOS-1.0.md C02; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: pasa en el alcance del criterio; no implica 1.0
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C03 PASS - punto fijo x86 voidc-auto byte a byte

- Evidencia: auditoria/CRITERIOS-1.0.md C03; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: pasa en el alcance del criterio; no implica 1.0
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C04 PASS - rechazos fail-closed huella y llaves

- Evidencia: auditoria/CRITERIOS-1.0.md C04; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: pasa en el alcance del criterio; no implica 1.0
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C05 PASS - catalogo contra signos en disco

- Evidencia: auditoria/CRITERIOS-1.0.md C05; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 auditoria/audita.py --publico --sin-valida`
- Limite: pasa en el alcance del criterio; no implica 1.0
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C06 PARTIAL - punto fijo ARM gen1=gen2=gen3 en simulador

- Evidencia: auditoria/CRITERIOS-1.0.md C06; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C07 PARTIAL - ARM nativo en hardware real

- Evidencia: auditoria/CRITERIOS-1.0.md C07; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C08 FAIL - proveedor IAM real Keycloak/Entra/Okta

- Evidencia: auditoria/CRITERIOS-1.0.md C08; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: bloqueo externo abierto: sin recibo de tenant/hardware/ceremonia/auditor/GPU/TLS produccion no cierra
- Ruta cierre: cerrar con recibo externo reproducible y re-correr valida completa

## C09 FAIL - ancla monotona otra maquina/TPM/HSM

- Evidencia: auditoria/CRITERIOS-1.0.md C09; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: bloqueo externo abierto: sin recibo de tenant/hardware/ceremonia/auditor/GPU/TLS produccion no cierra
- Ruta cierre: cerrar con recibo externo reproducible y re-correr valida completa

## C10 FAIL - claves de produccion raiz offline/HSM

- Evidencia: auditoria/CRITERIOS-1.0.md C10; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: bloqueo externo abierto: sin recibo de tenant/hardware/ceremonia/auditor/GPU/TLS produccion no cierra
- Ruta cierre: cerrar con recibo externo reproducible y re-correr valida completa

## C11 FAIL - auditoria externa independiente

- Evidencia: auditoria/CRITERIOS-1.0.md C11; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: bloqueo externo abierto: sin recibo de tenant/hardware/ceremonia/auditor/GPU/TLS produccion no cierra
- Ruta cierre: cerrar con recibo externo reproducible y re-correr valida completa

## C12 FAIL - kernel GPU real ejecutado

- Evidencia: auditoria/CRITERIOS-1.0.md C12; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: bloqueo externo abierto: sin recibo de tenant/hardware/ceremonia/auditor/GPU/TLS produccion no cierra
- Ruta cierre: cerrar con recibo externo reproducible y re-correr valida completa

## C13 FAIL - TLS de produccion cadena/SNI/ALPN

- Evidencia: auditoria/CRITERIOS-1.0.md C13; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: bloqueo externo abierto: sin recibo de tenant/hardware/ceremonia/auditor/GPU/TLS produccion no cierra
- Ruta cierre: cerrar con recibo externo reproducible y re-correr valida completa

## C14 PARTIAL - insignias IAM/IdP desde paquete publico

- Evidencia: auditoria/CRITERIOS-1.0.md C14; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C15 PARTIAL - politica externa de capacidades IA

- Evidencia: auditoria/CRITERIOS-1.0.md C15; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C16 PARTIAL - aislamiento IA/compuerta servicio endurecido

- Evidencia: auditoria/CRITERIOS-1.0.md C16; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C17 PASS - spec congelada candidata estable

- Evidencia: auditoria/CRITERIOS-1.0.md C17; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: pasa en el alcance del criterio; no implica 1.0
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C18 PARTIAL - ceremonia raiz offline verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C18; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C19 PASS - candidata estable final verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C19; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: pasa en el alcance del criterio; no implica 1.0
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C20 PARTIAL - OCSP local verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C20; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C21 PARTIAL - OCSP stapling TLS 1

- Evidencia: auditoria/CRITERIOS-1.0.md C21; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C22 PARTIAL - OCSP stapling en handshake de signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C22; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C23 PARTIAL - OCSP por red verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C23; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C24 PARTIAL - CRL por red verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C24; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C25 PARTIAL - revocacion en el ciclo del handshake de signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C25; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C26 PARTIAL - status_request_v2 verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C26; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C27 PARTIAL - descarga de revocacion dentro del proceso signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C27; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C28 PARTIAL - negociacion TLS 1

- Evidencia: auditoria/CRITERIOS-1.0.md C28; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C29 PASS - matriz de bloqueos 1

- Evidencia: auditoria/CRITERIOS-1.0.md C29; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: pasa en el alcance del criterio; no implica 1.0
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C30 PARTIAL - OCSP por red dentro del proceso signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C30; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C31 PARTIAL - handshake TLS general en signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C31; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C32 PARTIAL - AES-GCM TLS en signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C32; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C33 PARTIAL - AES-256-GCM/SHA-384 TLS en signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C33; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C34 PARTIAL - secp384r1 TLS en signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C34; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C35 PARTIAL - Ed25519 TLS en signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C35; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C36 PARTIAL - HelloRetryRequest TLS en signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C36; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C37 PARTIAL - firma OCSP dentro del proceso signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C37; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C38 PARTIAL - PSK externo + KeyUpdate TLS en signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C38; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C39 PARTIAL - reanudacion/NST propio TLS en signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C39; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C40 PARTIAL - 0-RTT TLS en signos con anti-replay fail-closed verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C40; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C41 PARTIAL - handshake general + cadena/ vigencia/CRL/OCSP combinados en signos verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C41; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C42 PARTIAL - sin bypass directo de la compuerta por permisos SO

- Evidencia: auditoria/CRITERIOS-1.0.md C42; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C43 PARTIAL - anti-replay persistente contra restauracion, borrado, snapshots y caidas de escritura verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C43; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C44 PARTIAL - cripto tiempo constante endurecida verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C44; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C45 PARTIAL - flake ECDSA 2002 DER minimo cazado verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C45; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C46 PARTIAL - fuzz adversarial compilador/ memoria/parser/verificador verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C46; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C47 PARTIAL - reproducibilidad entorno limpio byte a byte sin privadas verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C47; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C48 PARTIAL - integracion siete parches Emerson/auditor verificable

- Evidencia: auditoria/CRITERIOS-1.0.md C48; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C49 PARTIAL - frontera seguridad real

- Evidencia: auditoria/CRITERIOS-1.0.md C49; insignia o verificador citado ahi, medido solo en su alcance declarado
- Comando: `python3 confianza/valida.py --publico`
- Limite: alcance medido parcial: no es garantia general de produccion ni auditoria formal
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C50 PASS - matriz definitiva PASS/PARTIAL/FAIL/UNVERIFIED/NOT APPLICABLE

- Evidencia: auditoria/matriz_definitiva.py verifica esta matriz fail-closed con vetos de maquillaje
- Comando: `python3 auditoria/matriz_definitiva.py`
- Limite: pasa en el alcance del criterio; no implica 1.0
- Ruta cierre: mantener regresion; ampliar alcance solo con evidencia nueva medida

## C51 PASS - integracion bloqueos auditor X01-X06

- Evidencia: v182 diffs auditor integrados orden X01-X07 con fusion sandbox v180 y regresion cruzada valida
- Comando: `python3 eco/verifica_v182.py --publico`
- Limite: pasa en el alcance del criterio; X07 benchmark UNVERIFIED y C08..C13 no_cumple
- Ruta cierre: mantener regresion; cerrar limites X01-X06 con evidencia nueva

## C52 PARTIAL - integracion caza total auditor v183

- Evidencia: caza total, auth IdP, enlazador firmado signos, lanzador GPU y seccomp fino integrados arbol principal
- Comando: `python3 eco/verifica_v183.py --publico`
- Limite: ARM sin hardware, GPU simulada, C08-C13 abiertos; replay cerrado v184
- Ruta cierre: recibos externos y regresion cruzada auditor

## C53 PARTIAL - residuales v184 X02/X03/X05 seccomp replay granting memoria

- Evidencia: insignia residuales_v184 dinamica WASM/seccomp/Landlock/replay/granting
- Comando: `python3 eco/verifica_v184.py --publico`
- Limite: ARM hardware y SNI NUL signos dinamico pendientes; C08-C13 abiertos
- Ruta cierre: recibos ARM/SNI y regresion auditor

## C54 PARTIAL - v185 SNI NUL, grafo firmado, contencion, conformidad, diagnostico, seccomp fall-through

- Evidencia: insignia v185_medida dinamica: SNI NUL signos, grafo firmado v3, contencion sandbox, conformidad x86/WASM/ARM, diagnostico y seccomp fall-through auditor sonda cruda compuerta+ayudante
- Comando: `python3 eco/verifica_v185.py --publico`
- Limite: ARM sin ejecutar hardware, memoria cruda interna sigue contenida por sandbox no tipos, C08-C13 abiertos
- Ruta cierre: recibo ARM real, handles/tipos memoria, recibos externos C08-C13

## C55 PARTIAL - v186 conformidad efectos/bordes, emisores signos, clave grafo separada, autoria

- Evidencia: insignia v186_medida dinamica: efectos/seccomp conformes, div/mod cero y shift/exit x86-WASM, emisores voidc-wasm/voidc-arm signos igual oraculos, politica v4 clave grafo separada pin, autor compacto con sugerencia
- Comando: `python3 eco/verifica_v186.py --publico`
- Limite: ALLOC/caida alineados v187 y arena acumulada v188, servicio v4 cableado v187 y medido en despliegue v188; ARM sin ejecutar hardware, C08-C13 abiertos
- Ruta cierre: recibo ARM real, recibos externos C08-C13, mantener conformidad ALLOC entre backends

## C56 PARTIAL - v187 ALLOC/caida servicio grafo autoria efectos

- Evidencia: medido en v187_medida: ALLOC 0/enorme y caida 255 x86/WASM, emisores signos=oraculos, servicio publica_grafo v4, autoria compacta proxy 0.4859, efectos ampliada
- Comando: `python3 eco/verifica_v187.py --publico`
- Limite: ARM ALLOC espejo v188 sin hardware; benchmark LLM UNVERIFIED; C08..C13 no_cumple
- Ruta cierre: hardware ARM, corridas LLM externas

## C57 PARTIAL - v188 arena acumulada ARM ALLOC servicio/red/archivo/DNS autoria

- Evidencia: medido en v188_medida: arena acumulada ARENA_TOTAL=66846720 huella align8 maximo/mitades/mitades+1/huella/cero/enorme 255 x86/WASM ejecutado y ARM emitido e_machine 183 espejo, emisores signos=oraculos en caso acumulado, frente eco/verifica_v188_frente.py servicio grafo v4 root en vivo + ARCHIVO -18 + RED solo 127.0.0.1 + EXTERNA exacto + READFILE/WRITEFILE solo /work + DNS qname/TC/Z/opcode, autoria 18 tareas 2169/4409 ratio 0.4919 y 23/23 errores
- Comando: `python3 eco/verifica_v188.py --publico`
- Limite: ARM emitido sin hardware; puerto RED runtime se recorta u16 (IP clavada, puerto no); benchmark LLM X07 UNVERIFIED; C08..C13 no_cumple
- Ruta cierre: hardware ARM real, puerto RED exacto sin recorte u16, corridas LLM externas, recibos C08-C13

## C58 PARTIAL - puerto RED clavado, conformidad efectos/red/archivo/DNS, autoria y memoria tipada v189

- Evidencia: v189_medida: puerto runtime >65535 o negativo u64 en ESCUCHA/CONECTA/ESCUCHA6 devuelve -22 sin socket/bind/connect x86 dinamico y ARM emitido espejo; frente servicio grafo v4, ARCHIVO confinado, RED/EXTERNA destino exacto y DNS ampliado clase/TXT 3004 y puntero a si mismo 3003; efectos/seccomp red.leer sin socket/connect/bind/listen x86 y ARM64; memoria tipada escalas indexadas, ADD64X wrap, borde arena y LOAD64 no alineado x86/WASM con ARM emitido; autoria 23 tareas compacto 2660 B vs verboso 5322 B ratio 0.4998 y 29/29 errores guionizado
- Comando: `python3 eco/verifica_v189.py --publico`
- Limite: ARM puerto emitido sin hardware; memoria cruda FORMA3 contenida por sandbox/arena, no tipos internos; benchmark LLM externo UNVERIFIED; C08..C13 siguen no_cumple
- Ruta cierre: recibo ARM hardware, tipos internos de memoria y benchmark externo multi-modelo; no bloquea 1.0 por si solo

## C59 PARTIAL - conformidad ampliada, autoria/diagnostico, memoria tipada y red/archivo/DNS v190

- Evidencia: v190_medida: memoria tipada store8x trunca 0x1AB a 171 y load8x cero-extiende, add64x escala2, push/pop y call/ret coinciden x86 ejecutado y WASM node con ARM emitido determinista; efectos/seccomp red.leer sin socket/connect/bind/listen x86 y ARM64; autoria 28 tareas compacto 3264 B vs verboso 6515 B ratio 0.501 y 32/32 errores guionizado con diagnostico de nodos ajenos anclado a nodo_entrada; frente DNS QR/id 3001, rcode 3005, ancount mayor/rdlen truncado 3003, ancount cero 3004, qdcount cero/qtype ajeno 3002 y ARCHIVO vacia -2, no-directorio -20, doble barra y /./ dentro ok, directorio lee -21; auditor v189: audita lista blanca C50..C59, familia clave por nombre, privadas_excluidas canonicas, puerta arch en sirve() y salto despliegue con stderr
- Comando: `python3 eco/verifica_v190.py --publico`
- Limite: ARM emitido sin hardware; seccomp no filtra sockaddr (plantilla+politica clavan destino); memoria cruda FORMA3 contenida por sandbox/arena, no tipos internos; benchmark LLM externo UNVERIFIED; C08..C13 siguen no_cumple
- Ruta cierre: recibo ARM hardware, tipos internos de memoria y benchmark externo multi-modelo; no bloquea 1.0 por si solo

## C60 PARTIAL - conformidad/memoria/descriptor, autoria 37 y red/archivo/DNS sockaddr v191

- Evidencia: v191_medida: conformidad efectos/seccomp delta exacto x86_64 y ARM64, descriptor bounds 7 validas/13 rechazadas por oraculo estatico valida_firma, memoria tipada disp negativo/escala4 solape/store64 no alineado/borde arena add64x/indice grande coinciden x86 ejecutado y WASM node con ARM emitido determinista; autoria 37 tareas compacto 4027 B vs verboso 8069 B ratio 0.4991, 63/63 errores detectados/causa/nodo/reparados guionizado, capacidades minimas 16/16 y subconjunto v190 exacto; frente red/archivo/DNS sockaddr: pack externa/externa6 canonico sin solape de campos, destinos de politica solo canonicos ip:puerto:id, plantilla clava RED 127.0.0.1/RED6 ::1/EXTERNA destino de llave, ARCHIVO confinado al cwd y DNS bordes fail-closed; chequeo auditor v190 REPORT-8aa396b4 corregido: familia llave.pem y publica+privada cazadas en audita/despliega/paquete/audita-paquete/candidata y manifiesto, frescura con piso baked epoca 2/92 dias que el pin solo aprieta, audita c60 en lista blanca, toolchain ARM64 e_machine 183 emitido
- Comando: `python3 eco/verifica_v191.py --publico`
- Limite: ARM emitido sin hardware ni toolchain ARM64 ejecutado en hardware; despliegue servicio root vivo no medido sin root (salto declarado); descriptor bounds solo oraculo estatico; seccomp no filtra sockaddr (plantilla+politica clavan destino, con capacidad red un proceso crudo bajo el filtro puede conectar a otra IP local); ARCHIVO confina por ruta no por inode (hardlink dentro se lee); memoria cruda FORMA3 contenida por sandbox/arena, no tipos internos; benchmark LLM externo UNVERIFIED; C08..C13 siguen no_cumple
- Ruta cierre: recibo ARM hardware, tipos internos de memoria, mediacion sockaddr en kernel y benchmark externo multi-modelo; no bloquea 1.0 por si solo

## C61 PARTIAL - conformidad/autoria/memoria/red descriptor signos ARCHIVO inode despliegue vivo v192

- Evidencia: v192_medida: memoria tipada store8 borde/escala2/add64x disp negativo/push-call/load8 indice grande x86/WASM y ARM emitido; descriptor bounds en enlazador en signos pin RSA fresco 2 validas enlazan 3 invalidas veto 9 intacto; autoria 42 tareas ratio 0.4997 y 71/71 errores nombre canonico; ARCHIVO hardlink inode -18 sin truncar fuera; despliegue vivo root servicio uid dedicado fib 75025 y grafo distinto veto; auditor v191 familia clave 6 puertas cerrada y despliegue publica/stageo veto
- Comando: `python3 eco/verifica_v192.py --publico`
- Limite: ARM sin hardware y servicio ARM64 inexistente (toolchain x86 fijo); hardlink legitimo dentro tambien -18 fail-closed; sockaddr/familia fuera de seccomp; memoria cruda sin tipos internos; benchmark LLM UNVERIFIED; C08..C13 no_cumple
- Ruta cierre: hardware ARM, sockaddr en seccomp o namespace destino, tipos internos memoria, benchmark LLM externo y bloqueos C08..C13 con recibo externo

## C62 PARTIAL - conformidad/autoria/memoria/red familia sockaddr servicio ARM64 hardlink v193

- Evidencia: v193_medida: memoria tipada store64x escala8 disp16/add64x cruza byte/push-pop doble/dos allocs/store8x disp x86/WASM y ARM emitido; familia sockaddr clavada en socket() BPF domain escalar AF_UNIX/AF_NETLINK EPERM red=AF_INET red6=AF_INET6 externa/externa6 dinamico; servicio ARM64 bundle cruzado signos-arm64+voidc-arm64 e_machine 183 stageado ejecutable_en_host=false; hardlink ARCHIVO -18 y seccomp sin linkat/symlinkat/mknodat/renameat2 x86/ARM64; autoria 50 tareas ratio 0.4993 y 83/83 errores subconjunto v192 exacto; secuencia enlazador 193 piso baked; auditor v192 REPORT-ae4590a5 familia clave allowlist nombre/contenido 5 puertas+manifiesto+despliegue (PGP/JSON private_key/DER cifrado/OpenSSH/b64 64/dirs/homografos) y travesia uid omitida declarada
- Comando: `python3 eco/verifica_v193.py --publico`
- Limite: ARM sin hardware en esta corrida; puntero sockaddr bind/connect no inspeccionado, familia clavada al crear y destino plantilla+politica; hardlink legitimo dentro tambien -18 fail-closed; memoria cruda sin tipos internos; benchmark LLM UNVERIFIED; C08..C13 no_cumple
- Ruta cierre: hardware ARM real con servicio desplegado, tipos internos memoria, benchmark LLM externo y bloqueos C08..C13 con recibo externo

## C63 PARTIAL - v194 conformidad/autoria/memoria/red familia clave allowlist servicio ARM64

- Evidencia: v194_medida: conformidad/memoria x86/WASM ARM emitido, familia clave allowlist 5 puertas manifiesto despliegue, sockaddr socket BPF, servicio ARM64 bundle 183, autoria 58 ratio 0.4973 errores 87/87
- Comando: `python3 eco/verifica_v194.py --publico`
- Limite: ARM sin hardware, puntero sockaddr no inspeccionado, memoria sin tipos internos, benchmark LLM UNVERIFIED, C08..C13 no_cumple
- Ruta cierre: hardware ARM, tipos internos, benchmark externo y recibos C08..C13

## C64 PARTIAL - v195 familia clave contenedor magic excepcion hash esquema

- Evidencia: v195_medida: datos.json zip deflated privada veta magic 6 puertas, zip doble/gzip/xz/bz2/b64/hex PEM wrap-32, excepcion ruta+sha256, esquema publica/cert, envoltorios symlink/FIFO/trailing/colisiones; candidata no cerrada hasta re-ataque auditor
- Limite: re-ataque auditor pendiente; ARM hardware, sockaddr, tipos internos, benchmark LLM; C08..C13 no_cumple
- Comando: `python3 eco/verifica_v195.py --publico`

## C65 PARTIAL - v196 procedencia fd por rangos DNS rebinding TTL conformidad autoria

- Evidencia: v196_medida: fd por rangos plantilla/voidc-auto/ARM, co-otorgar compila, fd externa revocado via archivo/red -9 sin bytes, poll/epoll vetan externa/archivo, DNS IP no global 3006 y TTL>2^31-1 3003, conformidad/autoria medidas; candidata no cerrada hasta re-ataque auditor
- Limite: re-ataque auditor corpus completo pendiente; ARM sin hardware, DNS sin plazo bloqueante, sockaddr puntero, tipos internos, benchmark LLM; C08..C13 no_cumple
- Comando: `python3 eco/verifica_v196.py --publico`

## C66 PARTIAL - v197 puerta clave fuente unica corpus completo poll TOCTOU

- Evidencia: v197_medida: puerta unica eco/puerta.py importada sin copias sincroniza_puerta --verifica, corpus 571 materializado 570 ok 0 escapes 0 falsos 1 no-stagear CLAVE-051, variantes auditor 56/56, regresion 36/36, materializador viaja manifiesto/SBOM/paquete, reconstruccion paquete byte-identica y ELF poll embarcados, poll TOCTOU copia pollfd readiness 0/12000 semilla y voidc-auto; candidata no cerrada hasta re-ataque auditor
- Limite: re-ataque auditor pendiente; ARM sin hardware, poll puntero malo nfds>0 segfault residual, sockaddr puntero, DNS sin plazo, memoria sin tipos internos, benchmark LLM UNVERIFIED; C08..C13 no_cumple
- Comando: `python3 eco/verifica_v197.py --publico`

## C67 PARTIAL - v198 memoria FORMA3 sin tipos conformidad autoria red bloqueada

- Evidencia: v198_medida: FORMA3 sin tipos ni bounds internos, 5 casos x86=WASM ARM emitido, divergencia antes-ALLOC/puntero cero x86 -11 WASM [0], ALLOC fail-closed 255, autoria 70 tareas 7852/15620/3439 B razon 0.5027 y 2.2832 contra Python, errores 97/97, capacidades 32/32, subconjunto v196 exacto; candidata no cerrada hasta re-ataque auditor
- Limite: red bloqueada sin parche: sockaddr puntero, DNS sin plazo bloqueante y poll puntero malo nfds>0 segfault residuales declarados; re-ataque auditor pendiente; ARM sin hardware, memoria sin tipos internos, benchmark LLM UNVERIFIED; C08..C13 no_cumple
- Comando: `python3 eco/verifica_v198.py --publico`
- Ruta cierre: parche red medido sockaddr/DNS plazo/poll puntero, re-ataque auditor sin golpe nuevo, hardware ARM, benchmark externo y recibos C08..C13

## C68 PARTIAL - v199 sockaddr DNS plazo poll puntero avisos ia puerta auditor v197/v198 regresiones 302/55

- Evidencia: v199_medida: seccomp familia/tipo/protocolo, longitudes sockaddr 16/28 exactas, sendto sin destino y escalares de red acotados; externa/DNS plazo 1.5 s por operacion, resolver lento 0 11 y normal exacto; poll puntero malo nfds>0 -14 con semantica fd preservada; avisos def-use ia sin cambiar valido con hub RET solo a continuaciones CALL alcanzables; puerta mnemonico caso/separador/envoltorio, esquema politica cerrado en fuente unica, JSON array/partido/agrupado/b64, opacos parseados con PNG texto escaneado, lineal sin DoS, sin sombra; corpus 571 570/0/0 + normalizacion302 301/0/0 1 reclasificado + opacos55 51/0/0 4 reclasificados; candidata no cerrada hasta re-ataque auditor
- Limite: IP/puerto dentro del sockaddr no se leen por TOCTOU, bind 0.0.0.0 residual; goteo DNS lento total y process_vm pid sin clavar a self en BPF residuales; re-ataque auditor pendiente; ARM sin hardware, memoria sin tipos internos, benchmark LLM UNVERIFIED; C08..C13 no_cumple
- Comando: `python3 eco/verifica_v199.py --publico`
- Ruta cierre: re-ataque auditor sin golpe nuevo, destino sockaddr con frontera sin TOCTOU, plazo DNS total, hardware ARM, benchmark externo y recibos C08..C13

## C69 PARTIAL - v200 allowlist contenido anti-loop valida progreso audita pycache

- Evidencia: medido en v200_medida: allowlist veto extra datos, familias compartidas escapes 1000 a 39 final v1+v2+v3 FP0 (46 fue etapa v2), corpus571 570/0/0, anti-loop puerta21/61, valida progreso, audita dont_write_bytecode; re-procesamiento auditor v200 no cerrada escapes84 falsos173 lotes62/63 fd48 timeout
- Comando: `python3 confianza/valida.py --publico (seccion v200_medida)`
- Limite: candidata v200 no cerrada; FP subio 93 a 173 por pin-o-veto sin registro real; listo_para_1_0=false
- Ruta cierre: v201 causa raiz y re-procesamiento auditor completo sin golpe nuevo

## C70 PARTIAL - v201 puerta wordlist canonicas muestra PEM contenedor fd48 plazo

- Evidencia: medido en v201_medida: v2/v3 con wordlist BIP39, formas canonicas exactas, muestra cabeza+cola, PEM publico parseado, contenedor zip/gzip/bz2/lzma parseado colision/symlink veto, familias compartidas 2257 escapes0 falsos2, corpus571 570/0/0, fd48 inventario48 plazo por caso declarado
- Comando: `python3 confianza/valida.py --publico (seccion v201_medida)`
- Limite: candidata no cerrada hasta re-procesamiento auditor completo barra v21; mimic canonico residual, registro pins real pendiente, fd48 dinamico en via auditor; listo_para_1_0=false
- Ruta cierre: re-procesamiento auditor v201 sin golpe nuevo y valida/audita serie en su via

## C71 PARTIAL

insignia v202_medida: payload AP dif1 16+ bytes hex/b64/b64 partido fuera docs/ y cfg seed:/opcode alto secuencial vetan antes de pins; 8 escapes auditor v201 RFP-025 PR-001 PR-002 PR-006 PR-009 PR-012 SRF-014 SRF-015 reproducidos antes y vetados despues; 226 casos 3 familias escapes0, falsos acepta sin subir; corpus571 570/0/0

Limite: candidata no cerrada hasta re-procesamiento auditor completo barra v21 sin golpe nuevo; falsos79 y fd48 39/7/2 residuales; vector AP desde 0 y checksums multi-linea pasan por diseno; listo_para_1_0=false

## C72 PARTIAL

insignia v203_medida: supervisor dedicado 432 lineas hijo ajeno vivo, bisnieto setsid y salida normal con nieto sin marca; registro pins version206 3202 pins sin_etiqueta247 ausentes0/3202 desviacion emision excepcion hash exacto parche-fd7; zip anidados 4 manifiestos internos verifican 18/18 originales intactos; FD-043-POLL/FD-043-REV renombre sin colision; corpus571 en corrida candidata

Limite: candidata no cerrada hasta re-procesamiento auditor completo barra v21 sin golpe nuevo; FP89 residual (79+10 nuevos) promovidos0, fd48 39/7/2 parcial fd7 sin integrar, firma pins HMAC prototipo C10 pendiente, supervisor muerto nieto setsid sobrevive veredicto fail-closed, bwrap no_verificado caja auditor, listo_para_1_0=false

## C73 PARTIAL

insignia v204_medida: PIN-001 manipulado no pinea firma falsa marca, zip nombres 11/11 controles 6/6, DOS ventana1MiB 8MiB benigno pasa semilla borde veta, cache tipos str, modos sin /proc 36/36 nunca ok, hardlinks arbol0 veto, progreso symlink no sigue, CLI canonico duplicado y tope18 rc2, concurrencia O_NOFOLLOW, fd7 modulos eco/red + cableado FD-033/034 rangos loopback exacto si privada/doc/traductor no destino firmado exacto, FD-022 ProcedenciaFd, FD-031/032 politica loopback; pins207 2706 ausentes literal0 reconciliados

Limite: candidata no cerrada hasta re-procesamiento auditor completo barra v21 sin golpe nuevo; FP103 medido v206, v207 esperado102 esperado90 +1, fd48 41/6/1, FD-035/045 consumidor bloqueo, FD-031/032 kernel BPF/netns bloqueo, FD-022 token fuera grafo/dup barrera bloqueo, C10 HMAC prototipo, listo_para_1_0=false

## C74 PARTIAL

insignia v205_medida: secretos2/3, compresion acotada, json enlace acotado, memoria cache, ELF/ZIPHDR, procedencia binaria BIN-002..016 ruta+sha256+formato, accesibilidad, senales preserva destino, i18n, compatibilidad, valida flake/puertos/sleeps/bwrap/timeout/resultado + runner secciones, privacidad sin ruta operador, licencias AGPLv3 nucleo+comercial publicacion pendiente

Limite: candidata no cerrada hasta re-procesamiento auditor completo barra v21 sin golpe nuevo; FP103 medido v206, v207 esperado102 esperado90 +1, fd48 41/6/1, FD-035/045 consumidor bloqueo, FD-031/032 kernel BPF/netns bloqueo, FD-022 token fuera grafo/dup barrera bloqueo, C10 HMAC prototipo, listo_para_1_0=false

## X01 PARTIAL - ARM indice 4 ops X integrado

- Evidencia: v182 indice4-arm.diff integrado: dos validadores ARM rechazan indice 4, voidc-arm regenerado 102220 B
- Comando: `python3 eco/verifica_v182.py --publico`
- Limite: sin hardware ARM probado en esta integracion; oraculo y signos proxy
- Ruta cierre: probar en ARM real y mantener conformidad

## X02 PARTIAL - nodos igualados 99999 integrado

- Evidencia: v184 entrada comun 2MiB: WASM emite >1MiB y veta >2MiB, ARM gen0/signos IN_CAP 2097152
- Comando: `python3 eco/verifica_v184.py --publico`
- Limite: ARM >1MiB sin hardware/simulator en corrida; ejecucion ARM no medida
- Ruta cierre: recibo ARM real entrada >1MiB

## X03 PARTIAL - TLS DER/SNI/duplicados/stapling/frescura integrado

- Evidencia: v185 ClientHello crudo SNI NUL/control/underscore contra servidor TLS general signos veto 2015 dinamico; LDH oraculos v184
- Comando: `python3 eco/verifica_v185.py --publico`
- Limite: solo pareja general loopback SNI exacto; TLS produccion C13 abierto
- Ruta cierre: fuzz TLS externo y TLS produccion

## X04 PARTIAL - salida acotada servicio/compuerta integrada

- Evidencia: v182 01+02 fusionados con sandbox v180: kill al exceder salida en servicio y compuerta
- Comando: `python3 eco/verifica_v182.py --publico`
- Limite: cota por flujo 262144 defecto; disco total sin cuota sigue abierto
- Ruta cierre: cuota disco y regresion servicio concurrente

## X05 PARTIAL - presupuesto PRESUPUESTO_MS impuesto integrado

- Evidencia: v184 FORMA3 techo presupuesto politica v2, compilacion cuenta pared compuerta/servicio, CPU prlimit
- Comando: `python3 eco/verifica_v184.py --publico`
- Limite: sin politica v2 manda timeout operador; pared no CPU exacto
- Ruta cierre: politica v2 obligatoria despliegue

## X06 PARTIAL - banderas regla B cadena CMP integrada

- Evidencia: v182 todos-fuente.diff banderas B: verificador 7 sitios, 34 TLS corregidos, compiladores regenerados punto fijo
- Comando: `python3 eco/verifica_v182.py --publico`
- Limite: ARM sin hardware; regla lineal no de flujo
- Ruta cierre: barrido 216 y bateria 94 en regresion cruzada

## X07 UNVERIFIED - benchmark LLM void vs Python/Rust/Go

- Evidencia: bench/llm protocolo y scorer; proxy local v188 18 tareas compacto 2169/verboso 4409 ratio 0.4919, compacto/Python 2.5883, autor 18/18 y 23/23 errores guionizado; sin corridas de modelos externos
- Comando: `python3 bench/llm/scorer.py --help`
- Limite: tokens aproximados si el proveedor no reporta uso exacto
- Ruta cierre: correr mismos modelos/tareas/tokens/intentos y publicar errores

## X08 PARTIAL - memoria cruda FORMA 3 y pila

- Evidencia: v185 contencion medida sandbox: loop/alloc matados por presupuesto, div0 SIGFPE y recursion SIGSEGV contenidos, prlimit AS/stack8MiB
- Comando: `python3 eco/verifica_v185.py --publico`
- Limite: LOAD/STORE arbitrarios dentro proceso; frontera es sandbox
- Ruta cierre: handles/tipos o sandbox permanente declarado

## X09 PARTIAL - principal y otorgamiento firmado

- Evidencia: v185 politica v3 grafo firmado por principal; v186 clave grafo separada del operador politica v4; v188 despliegue root medido en vivo legitimo corre y operador/ajena/misma clave/expirado vetan fail-closed, compat v1
- Comando: `python3 eco/verifica_v188.py --publico`
- Limite: ancla externa C09 abierta; despliegue medido en esta maquina
- Ruta cierre: ancla externa otra maquina/TPM/HSM

## X10 FAIL - ecosistema externo y adopcion

- Evidencia: sin usuarios externos, paquetes publicos ni segundo mantenedor medidos
- Comando: `revision manual de releases/adopcion con recibos`
- Limite: ecosistema interno no cuenta como externo
- Ruta cierre: publicar con licencia, ejemplos, soporte y usuarios reales

## X11 FAIL - licencia y gobernanza

- Evidencia: sin licencia elegida ni gobernanza publica en el arbol v199; X11 pendiente decision de DK, sin elegir licencia
- Comando: `revision manual del arbol publico`
- Limite: no se puede adoptar legalmente con claridad todavia
- Ruta cierre: elegir licencia, contribucion, seguridad y releases

## X12 NOT APPLICABLE - ergonomia humana directa

- Evidencia: void es para IA/LLM por diseno; humano lee logica y recibos, no signos
- Comando: `ia/ESPECIFICACION.md y RECIBO.md`
- Limite: no aplicar como lenguaje humano general
- Ruta cierre: mantener herramientas de inspeccion para auditor humano
