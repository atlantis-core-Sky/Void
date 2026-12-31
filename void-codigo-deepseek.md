# void recibo completo ligero v1-v109

Lenguaje de signos para IA/LLM: intencion, llaves de capacidad, contratos, grafo verificable, ELF nativo x86/ARM sin VM. Humanos leen logica y recibos, no sintaxis.
Actual v109: 8,355,905 B signos, 113 programas + 30 fragmentos. Velocidad 8/10, seguridad/llaves 9/10 interna, facilidad LLM 8/10, ecosistema 8/10, humano 2/10 a proposito. No 10x contra C general.
Limites: GPU emision PTX/SPIR-V sin kernel real ejecutado, ARM nuevo en simulador, sin auditoria externa, IdP loopback, privada local sin HSM, TLS un cert RSA-2048 sin cadena/SNI/ALPN.
Evidencia externa: DeepSeek nivel3 paso arena, suma, archivo con llave e IAM determinista tras corregir con recibos.

- v1: SIMD AVX2
- v2: signos sin palabras humanas
- v3: archivo real con llave
- v4: IAM con aprobacion humana
- v5: general
- v6: auto-hospedado
- v7: optimizador en void
- v8: LICM + live + if-conversion en void
- v9: signos dentro de void
- v10: FORMA=1/2 dentro de void
- v11: todo: memoria indexada general
- v12: SIMD general en signos
- v13: hilos/canales en signos
- v14: ancho AVX-512 con despacho/fallback
- v15: pool de hilos + canal MPMC en signos
- v16: pool por lote + SIMD de rango en signos
- v17: red con llave en signos
- v18: servidor pool paralelo en signos
- v19: event loop en signos, un obrero muchos clientes
- v20: modulos componibles con version y huella
- v21: pool por lote con despacho AVX-512
- v22: epoll con llave
- v23: timers con llave
- v24: enlazador dentro de void
- v25: epoll edge-triggered con llave
- v26: nodo ARCHIVO con llave + enlaza directo
- v27: registro firmado
- v28: Montgomery en signos
- v29: registro remoto local firmado
- v30: servidor de registro paralelo
- v31: firma del compuesto al enlazar
- v32: tipos/contratos entre modulos
- v33: el fragmento cumple su firma por dentro
- v34: firma vectorial SIMD tipada
- v35: biblioteca SIMD tipada matriz/hash
- v36: biblioteca tipada orden/radix + suma ancha
- v37: biblioteca tipada filtro-columna + pool-lote
- v38: biblioteca tipada filtro-u8 + pool-lote-ancho
- v39: ventana Montgomery de 4 bits al firmar
- v40: compactacion por qword en filtro-u8 2.0.0
- v41: cuadmont + ventana de 6 bits al firmar
- v42: tipos de memoria del descriptor
- v43: resolucion con backtracking
- v44: largos/rangos del descriptor
- v45: guardas en corrida desde el descriptor
- v46: escaneo de contenido en la guarda
- v47: escaneo vectorial u8 en la guarda
- v48: escaneo vectorial u32/u64 en la guarda
- v49: hash-vec 2.0.0 vpisa en inserta/busca
- v50: aprendizaje de conflictos tipo PubGrub
- v51: sondeo hash SIMD en el cuerpo
- v52: sondeo hash AVX-512 bloques de 8
- v53: propagacion unitaria y backjumping
- v54: extraccion de posicion hash
- v55: cubetas hash AVX-512
- v56: alcance ARM64
- v57: backend ARM64 general
- v58: derivacion de incompatibilidades con rangos
- v59: rangos pa' fuentes multiples
- v60: rangos de ciclo
- v61: rangos de marco agotado
- v62: explicacion de conflicto
- v63: arbol de derivacion
- v64: verificador independiente del DAG
- v65: verificador DAG contra registro/app
- v66: re-derivacion del marco causa5
- v67: voidc corriendo en ARM
- v68: disco con llave en ARM
- v69: red 127.0.0.1 con llave en ARM
- v70: epoll con layout traducido en ARM
- v71: timers con llave en ARM
- v72: hilos con llave en ARM
- v73: SIMD VEC en ARM con NEON
- v74: ARCHIVO por nombre con llave en ARM
- v75: limite de nodos ARM 131072, el enlazador entero en ARM
- v76: autocompilacion ARM en signos, punto fijo gen1 = gen2
- v77: autocompilado ARM ampliado: indexadas, ARCHIVO y RED
- v78: autocompilado ARM VEC/HILO/TIEMPO
- v79: ANCHO=66 en ARM con NEON, gen0 y gen1
- v80: red externa segura minima, sin TLS
- v81: EXTERNA en ARM gen0/gen1, sin TLS
- v82: firma de recibos EXTERNA, autenticidad real
- v83: firma de recibos EXTERNA en ARM
- v84: cliente TLS 1.3 real con pin SPKI
- v85: getrandom con llave, TLS sin archivo
- v86: cliente TLS 1.3 en ARM
- v87: DNS con llave sobre EXTERNA
- v88: DNS AAAA con llave sobre EXTERNA
- v89: servidor TLS 1.3 en signos
- v90: EXTERNA6: red externa IPv6 con llave
- v91: cliente TLS 1.3 sobre EXTERNA6 IPv6
- v92: producto IAM: iam-centinela
- v93: IAM CSV con nombres: iam-csv
- v94: recibo IAM firmado RSA: firma-iam
- v95: servidor TLS IPv6: tls-servidor6
- v96: aprobacion IAM firmada RSA: aprueba-iam + iam-csv-firmado
- v97: IAM efimero: nonce + expiracion + revocacion (anti-replay)
- v98: IdP local real: ejecucion con aprobacion efimera
- v99: IdP sobre TLS 1.3: destino clavado y pin SPKI
- v100: GPU: backend PTX en signos
- v101: GPU: backend SPIR-V en signos
- v102: IdP TLS en paralelo en signos
- v103: IdP TLS IPv6 en paralelo en signos
- v104: rotacion de certificado sin recompilar en signos
- v105: doble pin de transicion en signos
- v106: rotacion doble pin IdP TLS en signos
- v107: rotacion IdP TLS IPv6 en signos
- v108: recarga certificado en caliente en signos
- v109: recarga certificado en caliente IPv6 en signos

Resumen ligero para DeepSeek; no sustituye verificacion independiente.

# ejemplos/fib.signos
◈3·⧗·◆0:25·⤴1·⎙·◆7·⏻7·⚑1·◆1:2·≟0:1·<2·⇩·◆1:1·⊖0:1·⤴1·⇄2·⇧·⇩2·◆1:2·⊖0:1·⤴1·⇧2·⊕0:2·⚑2·⤵·⍟1463312743

# ejemplos/caza.signos
◈1·⟁·⚷·∅·⊘·▦·◷50·✓80·№10000000·↻20·⍟1500403767

# eco/iam-csv.signos
◈3·⧗·▦·⚿·⚹·⚺·⍰·⊘·⊝·◆7:8388608·▣0:7·◆6·◆1:105·}1:262192·◆1:97·}1:262704·◆1:109·}1:263216·◆1:45·}1:263728·◆1:99·}1:264240·◆1:115·}1:264752·◆1:118·}1:265264·◆1:45·}1:265776·◆1:97·}1:266288·◆1:112·}1:266800·◆1:114·}1:267312·◆1:117·}1:267824·◆1:101·}1:268336·◆1:98·}1:268848·◆1:97·}1:269360·◆1:46·}1:269872·◆1:116·}1:270384·◆1:120·}1:270896·◆1:116·}1:271408·◆1·}1:271920·◆1:105·}1:278576·◆1:97·}1:279088·◆1:109·}1:279600·◆1:45·}1:280112·◆1:99·}1:280624·◆1:115·}1:281136·◆1:118·}1:281648·◆1:45·}1:282160·◆1:114·}1:282672·◆1:101·}1:283184·◆1:99·}1:283696·◆1:105·}1:284208·◆1:98·}1:284720·◆1:111·}1:285232·◆1:46·}1:285744·◆1:98·}1:286256·◆1:105·}1:286768·◆1:110·}1:287280·◆1·}1:287792·◆1:105·}1:360496·◆1:100·}1:361008·◆1:44·}1:361520·◆1:110·}1:362032·◆1:111·}1:362544·◆1:109·}1:363056·◆1:98·}1:363568·◆1:114·}1:364080·◆1:101·}1:364592·◆1:44·}1:365104·◆1:114·}1:365616·◆1:105·}1:366128·◆1:101·}1:366640·◆1:115·}1:367152·◆1:103·}1:367664·◆1:111·}1:368176·◆1:44·}1:368688·◆1:97·}1:369200·◆1:99·}1:369712·◆1:116·}1:370224·◆1:105·}1:370736·◆1:118·}1:371248·◆1:111·}1:371760·◆1:44·}1:372272·◆1:112·}1:372784·◆1:114·}1:373296·◆1:105·}1:373808·◆1:118·}1:374320·◆1:105·}1:374832·◆1:108·}1:375344·◆1:101·}1:375856·◆1:103·}1:376368·◆1:105·}1:376880·◆1:111·}1:377392·◆1:44·}1:377904·◆1:100·}1:378416·◆1:105·}1:378928·◆1:97·}1:379440·◆1:115·}1:379952·◆1:95·}1:380464·◆1:105·}1:380976·◆1:110·}1:381488·◆1:97·}1:382000·◆1:99·}1:382512·◆1:116·}1:383024·◆1:105·}1:383536·◆1:118·}1:384048·◆1:111·}1:384560·◆1:44·}1:385072·◆1:115·}1:385584·◆1:101·}1:386096·◆1:115·}1:386608·◆1:105·}1:387120·◆1:111·}1:387632·◆1:110·}1:388144·◆1:101·}1:388656·◆1:115·}1:389168·◆7·]7:8240·◆7·]7:16432·◆7·]7:20528·◆7·]7:24624·◆7·]7:28720·◆7·]7:57392·◆7·]7:118832·◆7·]7:122928·◆7·]7:94256·⇥3:4·]3:48·]4:4144·[1:4144·◆7:57·≟1:7·<1·◆7·]7:12336·⚑2·[1:12336·◆7:57·≟1:7·≥3·[5:48·[7:12336·⊕5:7·↓1:5·]1:163888·[7:12336·{1:360504·]1:110640·[1:163888·[2:110640·≟1:2·≠1·[1:12336·◆7:1·⊕1:7·]1:12336·↪2·⚑3·[1:4144·◆7:7600060·≟1:7·≥4·◆7:57·]7:135216·[1:135216·[2:4144·≟1:2·≥5·[5:48·[7:135216·⊕5:7·↓1:5·]1:163888·[1:163888·◆7:10·≟1:7·=6·[1:163888·◆7:13·≟1:7·≠1·[1:135216·◆7:1·⊕1:7·]1:131120·[1:131120·[2:4144·≟1:2·≥1·[1:131120·]1:135216·[5:48·[7:135216·⊕5:7·↓1:5·]1:163888·[1:163888·◆7:10·≟1:7·≠1·⚑6·[1:135216·◆7:1·⊕1:7·]1:135216·[1:135216·[2:4144·≟1:2·≥5·⚑7·◆7·]7:139312·◆7·]7:143408·◆7·]7:147504·◆7·]7:151600·◆7:1