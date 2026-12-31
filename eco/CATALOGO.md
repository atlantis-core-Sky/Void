Estado v205: catalogo vigente 168 programas; la cadena de cabecera es historial hasta v178, v179-v199 en RECIBO.md.

# void — ecosistema v7: catalogo + modulos v20 + enlazador v24/v26 + registro remoto local firmado v29/v30 paralelo + firma del compuesto v31 + contratos tipados v32 + cuerpo verificado v33 + firma vectorial SIMD v34 + biblioteca SIMD tipada v35 + biblioteca tipada v36 + biblioteca tipada v37 + biblioteca tipada v38 + ventana Montgomery v39 + compactacion por qword v40 + cuadmont y ventana de 6 bits v41 + tipos de memoria del descriptor v42 + resolucion con backtracking v43 + largos/rangos del descriptor v44 + guardas en corrida v45 + escaneo de contenido v46 + escaneo vectorial u8 en la guarda v47 + escaneo vectorial u32/u64 en la guarda v48 + hash-vec 2.0.0 vpisa inserta/busca v49 + aprendizaje de conflictos tipo PubGrub v50 + sondeo hash SIMD en el cuerpo v51 + sondeo hash AVX-512 bloques de 8 v52 + propagacion unitaria y backjumping v53 + extraccion de posicion hash v54 + cubetas hash AVX-512 v55 + alcance ARM64 v56 + backend ARM64 general v57 + derivacion de incompatibilidades con rangos v58 + rangos pa' fuentes multiples v59 + rangos de ciclo v60 + rangos de marco agotado v61 + explicacion de conflicto v62 + arbol de derivacion v63 + verificador independiente del DAG v64 + verificador DAG contra registro/app v65 + re-derivacion del marco causa5 v66 + voidc corriendo en ARM v67 + disco con llave en ARM v68 + red 127.0.0.1 con llave en ARM v69 + epoll con layout traducido en ARM v70 + timers con llave en ARM v71 + hilos con llave en ARM v72 + SIMD VEC NEON en ARM v73 + ARCHIVO por nombre con llave en ARM v74 + limite de nodos ARM 131072, enlazador entero en ARM v75 + autocompilacion ARM en signos v76 + autocompilado ARM ampliado indexadas/ARCHIVO/RED v77 + autocompilado ARM VEC/HILO/TIEMPO v78 + ANCHO=66 NEON en ARM gen0/gen1 v79 + red externa segura minima sin TLS v80 + EXTERNA=74 en ARM gen0/gen1 v81 + firma de recibos EXTERNA VOIDEXT1 RSA-2048 con clave publica fijada v82 + firma EXTERNA en ARM gen0/gen1 v83 + cliente TLS 1.3 X25519 ChaCha20-Poly1305 con pin SPKI v84 + getrandom con llave azar y TLS sin archivo de azar v85 + cliente TLS 1.3 en ARM gen0/gen1 v86 + DNS con llave sobre EXTERNA, TXID de AZAR y compresion segura v87 + DNS AAAA con llave sobre EXTERNA, rdlen 16 estricto e IPv6 hi/lo exactos v88 + servidor TLS 1.3 en signos sobre RED 127.0.0.1, clave privada del cwd con archivo.leer y firma PSS autoverificada v89 + red externa IPv6 EXTERNA6=79 con llave en dos nodos 80/81, destino 128 bits clavado, recibo VOIDEXT2 y misma revocacion fail-closed en x86 y ARM gen0/gen1 v90 + cliente TLS 1.3 sobre EXTERNA6 IPv6 con llave en dos nodos, pin SPKI, azar del kernel y recibo VOIDEXT2 en x86 y ARM gen0/gen1 v91 + producto IAM eco/iam-centinela en signos: usuarios binarios de argv[1] con disco.leer, propuestas de revocacion por inactividad/privilegio/sesiones, veto sin token humano exacto ligado a la propuesta y recibo simulado con FNV en x86 y ARM gen0/gen1 v92 + IAM CSV con nombres eco/iam-csv en signos: CSV humano estricto de argv[1] con disco.leer, mismas reglas v92, nombre seguro ligado por huella al token/recibo, veto sin token humano exacto y recibo simulado en x86 y ARM gen0/gen1 v93 + recibo IAM VOID-IAC firmado RSA-2048 SHA-256 en signos con clave publica fijada, firma-iam/verifica-iam en x86 y ARM gen0/gen1 v94 + servidor TLS 1.3 IPv6 eco/tls-servidor6 sobre RED6=82 con llave red6=83: escucha solo ::1 efimero V6ONLY, solo escucha/acepta/lee/escribe/cierra/puerto/apaga/suelta sin conecta ni epoll, SIN_RED_ENVIAR lo prohibe y sin llave no compila en x86 y ARM gen0/gen1 v95 + aprobacion IAM firmada RSA-2048/SHA-256 en signos: eco/aprueba-iam valida la propuesta canonica VOID-AIP exacta y firma con la privada del aprobador fuera del grafo, eco/iam-csv-firmado verifica dentro con publica fijada y veto sin firma/firma de otra propuesta/otra llave con recibo intacto, el token FNV ya no aprueba, en x86 y ARM gen0/gen1 v96 + aprobacion IAM efimera anti-replay en signos sin op nuevo: eco/iam-efimero emite reto VOID-AI2 con nonce 128 bits de AZAR y ventana monotonica exacta 300000 ms con TIEMPO, estado VOID-AIE pendiente/consumida/revocada en el cwd que rota el reto al consumir/revocar/vencer y mata el replay de la misma aprobacion, eco/aprueba-efimero no firma vencida ni futura y eco/revoca-efimero firma el registro VOID-AIR ligado a nonce/ventana/token/huella, ambas firmas RSA-2048/SHA-256 verificadas en signos con publica fijada, en x86 y ARM gen0/gen1 v97 + IdP local real en signos sin op nuevo: eco/idp-local escucha solo 127.0.0.1 con llave RED, mantiene directorio de usuarios/sesiones y estado VOID-IDE firmado persistente que se verifica al arrancar sin caer a semilla, emite el reto efimero VOID-AI2 v97 y solo aplica de verdad revocar sesiones/bajar privilegio/desactivar con aprobacion firmada vigente de un solo uso consumida en el servidor antes de responder, veto sin aprobacion y replay/revocacion/expiracion rechazados en el servidor, recibo VOID-IDR y foto VOID-IDS firmados RSA-2048/SHA-256 con la llave del IdP distinta de la del aprobador que eco/iam-idp verifica contra la publica fijada antes de escribirlos, cliente que propone desde el CSV estricto v93, en x86 y ARM gen0/gen1 v98 + IdP sobre TLS 1.3 en signos sin op nuevo: eco/idp-tls y eco/iam-idp-tls componen el IdP v98 entero con el TLS v84/v89 (X25519, ChaCha20-Poly1305, SHA-256, firma PSS), destino 127.0.0.1:18447 id 99 clavado en la llave EXTERNA con revocacion fail-closed, pin SPKI y modulo del certificado fijados en el cliente, servidor solo 127.0.0.1 con llave RED y clave TLS PEM de la ruta de config validada contra el modulo fijado, peticion/respuesta VOID-IDQ/VOID-IDP v98 exacta fragmentada en registros de aplicacion de hasta 4000 B con sobrante entre cabecera y payload, handshake fresco por conexion, error TLS por conexion cuenta veto sin tumbar el servidor y en el cliente sale 0 <codigo TLS> exit 9 con recibo intacto, interop OpenSSL en ambas direcciones, en x86 y ARM gen0/gen1 v99 + backend GPU en signos sin op nuevo: eco/gpu-ptx valida la especificacion VOID-GPU de argv[1] con disco.leer (suma/saxpy/relu/escala i32, n y bloque acotados, a con signo) y emite PTX sm_80 grid-stride determinista en kernel.ptx con archivo.escribir confinado, error de especificacion sin tocar la salida, en x86 y ARM gen0/gen1 v100 + backend SPIR-V en signos sin op nuevo: eco/gpu-spirv valida la misma especificacion VOID-GPU de argv[1] con disco.leer (suma/saxpy/relu/escala i32, n y bloque acotados, a con signo) y emite SPIR-V 1.3 Shader/GLCompute grid-stride determinista en kernel.spv con archivo.escribir confinado, buffers StorageBuffer x/y/c en set 0 bindings 0/1/2, error de especificacion sin tocar la salida, en x86 y ARM gen0/gen1 v101 + IdP TLS en paralelo sin op nuevo: eco/idp-tls-par pool de obreros 1..8 con llave hilo aceptando en paralelo sobre 127.0.0.1, replica privada de arena por obrero con handshake TLS y proceso IAM/RSA en paralelo, foto seqlock del estado canonico y confirmacion optimista con reintento de la peticion ya leida si la version cambio, persistencia firmada fuera del candado y escrita dentro antes de responder, aprobacion efimera de un solo uso consumida una sola vez bajo contencion, en x86 y ARM gen0/gen1 v102 + IdP TLS IPv6 en paralelo sin op nuevo: eco/idp-tls-par6 es el paralelo v102 sobre RED6=82 ::1 con llave red6=83 (V6ONLY, no acepta IPv4) y eco/iam-idp-tls6 el cliente v99 sobre EXTERNA6=79 con destino ::1:18449 id 103 clavado en la llave en dos nodos 80/81 y la misma revocacion fail-closed, pin SPKI y modulo fijados, mismo pool de obreros 1..8 con llave hilo, foto seqlock, confirmacion optimista y aprobacion de un solo uso consumida una sola vez bajo contencion, en x86 y ARM gen0/gen1 v103 + rotacion de certificado sin recompilar sin op nuevo: eco/tls-servidor-rota lee certificado publico y clave privada de tls-cert-rota.pem/tls-clave-rota.pem en el cwd con archivo.leer confinado, extrae el modulo del SPKI en signos y exige que la clave calce antes de escuchar en 127.0.0.1:18451 con llave red (cert/clave que no coinciden 2011 sin escuchar, cert malo/ausente 2013), eco/tls-cliente-rota lee pin SPKI y modulo de tls-pin-rota.txt VOID-PIN1 exacto en el cwd con archivo.leer y valida antes de conectar al destino 127.0.0.1:18451 id 104 clavado en la llave EXTERNA con revocacion fail-closed (pin archivo malo/ausente 2012 sin conectar, pin viejo contra cert rotado 2001, pin nuevo acepta con el mismo ELF), ningun cert/pin/modulo/clave de catalogo en el grafo y la privada nunca en signos/grafo/catalogo, en x86 y ARM gen0/gen1 v104 + doble pin de transicion sin op nuevo: eco/tls-cliente-doble lee dos pares pin SPKI/modulo de tls-pin-doble.txt VOID-PIN2 exacto de 1166 B en el cwd con archivo.leer confinado y valida ambos antes de conectar al destino 127.0.0.1:18452 id 105 clavado en la llave EXTERNA con revocacion fail-closed (pin no cero, modulo 2048 impar, pares distintos; archivo malo/ausente/duplicado 2012 sin conectar), en el handshake acepta el cert cuyo pin+modulo calce con cualquiera de los dos pares copiando el modulo elegido a N_B y un tercer cert rechaza 2001 sin aplicacion, eco/tls-servidor-doble es el servidor-rota v104 en 127.0.0.1:18452 con los mismos tls-cert-rota.pem/tls-clave-rota.pem del cwd, asi el servidor rota A->B sin corte de cliente ni recompilar con el mismo ELF cliente, ningun pin/modulo/cert/clave de catalogo en el grafo y la privada nunca en signos/grafo/catalogo, en x86 y ARM gen0/gen1 v105 + rotacion doble pin IdP TLS sin op nuevo: eco/idp-tls-rota es el IdP TLS en paralelo v102 con certificado y clave TLS de rutas de config VOID-IDP-TLS-ROTA-PAR1 validados en signos antes de escuchar (cert malo/ausente 2013, clave que no calza 2011, sin escuchar) y eco/iam-idp-tls-doble el cliente v99 con destino 127.0.0.1:18453 id 106 clavado en la llave EXTERNA con revocacion fail-closed y doble pin VOID-PIN2 de tls-pin-doble.txt del cwd validado antes de conectar (malo/ausente/duplicado 2012 sin conectar, tercer cert o par cruzado 2001), asi el IdP rota A->B sin corte de cliente ni recompilar con el mismo ELF y el mismo doble pin, pool/foto seqlock/aprobacion de un solo uso/recibo firmado de v102, ningun cert/pin/modulo/clave TLS en el grafo y la privada nunca en signos/grafo/catalogo, en x86 y ARM gen0/gen1 v106 + rotacion IdP TLS IPv6 sin op nuevo: eco/idp-tls-rota6 es el IdP TLS en paralelo IPv6 v103 sobre RED6=82 ::1 con llave red6=83 (V6ONLY, no acepta IPv4) con certificado y clave TLS de rutas de config VOID-IDP-TLS-ROTA6-PAR1 validados en signos antes de escuchar (cert malo/ausente 2013, clave que no calza 2011, sin escuchar) y eco/iam-idp-tls-doble6 el cliente v99 sobre EXTERNA6=79 con destino ::1:18454 id 107 clavado en la llave en dos nodos 80/81 con revocacion fail-closed y doble pin VOID-PIN2 de tls-pin-doble.txt del cwd validado antes de conectar (malo/ausente/duplicado 2012 sin conectar, tercer cert o par cruzado 2001), asi el IdP IPv6 rota A->B sin corte de cliente ni recompilar con el mismo ELF y el mismo doble pin, pool/foto seqlock/aprobacion de un solo uso/recibo firmado de v102/v103, ningun cert/pin/modulo/clave TLS en el grafo y la privada nunca en signos/grafo/catalogo, en x86 y ARM gen0/gen1 v107 + recarga de certificado en caliente sin op nuevo: eco/idp-tls-caliente es el IdP TLS en paralelo v102/v106 con config VOID-IDP-TLS-CALIENTE-PAR1 que relee y valida certificado y clave TLS de las rutas de config en signos antes de cada handshake, en la replica privada de cada obrero, asi rotar A->B es reemplazar los archivos sin reiniciar ni recompilar y un cert/clave malo a mitad de corrida cierra solo esa conexion fail-closed contando veto mientras el pool sigue y la siguiente conexion buena entra, al arrancar valida antes de escuchar (cert malo/ausente 2013, clave que no calza 2011, sin escuchar), eco/iam-idp-tls-caliente el cliente doble pin VOID-PIN2 con destino 127.0.0.1:18455 id 108 clavado en la llave EXTERNA con revocacion fail-closed, pool/foto seqlock/aprobacion de un solo uso/recibo firmado de v102, ningun cert/pin/modulo/clave TLS en el grafo y la privada nunca en signos/grafo/catalogo, en x86 y ARM gen0/gen1 v108 + recarga de certificado en caliente IPv6 sin op nuevo: eco/idp-tls-caliente6 es el IdP TLS en paralelo IPv6 v103/v107 sobre RED6=82 ::1 con llave red6=83 (V6ONLY, no acepta IPv4) con config VOID-IDP-TLS-CALIENTE6-PAR1 que relee y valida certificado y clave TLS de las rutas de config en signos antes de cada handshake, en la replica privada de cada obrero, asi rotar A->B es reemplazar los archivos sin reiniciar ni recompilar y un cert/clave malo a mitad de corrida cierra solo esa conexion fail-closed contando veto mientras el pool sigue y la siguiente conexion buena entra, al arrancar valida antes de escuchar (cert malo/ausente 2013, clave que no calza 2011, sin escuchar), eco/iam-idp-tls-caliente6 el cliente doble pin VOID-PIN2 con destino ::1:18456 id 109 clavado en la llave EXTERNA6=79 en dos nodos 80/81 con revocacion fail-closed, pool/foto seqlock/aprobacion de un solo uso/recibo firmado de v102/v103, ningun cert/pin/modulo/clave TLS en el grafo y la privada nunca en signos/grafo/catalogo, en x86 y ARM gen0/gen1 v109 + retiro automatico del pin viejo sin op nuevo: eco/iam-idp-tls-retira6 es el cliente doble pin contra el IdP caliente6 v109 con destino ::1:18456 id 110 clavado en la llave EXTERNA6=79 en dos nodos 80/81 con revocacion fail-closed que lee tls-pin-doble.txt del cwd en VOID-PIN2 exacto de 1166 B (par1 viejo, par2 nuevo, orden contrato) o VOID-PIN1 exacto de 588 B ya retirado validado antes de conectar (malo/ausente/duplicado 2012 sin conectar) y solo si el handshake entero calza con el par2 nuevo reescribe el mismo archivo como VOID-PIN1 con solo el par2 antes de mandar aplicacion (trunca, escribe, fsync, cierra y relee byte a byte; si el retiro falla sale 2014 sin aplicacion y un corte a mitad deja archivo rasgado que rechaza 2012, nunca vuelve al viejo), con par1 viejo o tercer cert/cruzado 2001 el archivo queda intacto y ya en VOID-PIN1 el cert viejo rechaza 2001 sin reescribir, ningun pin/modulo/cert/clave TLS en el grafo y la privada nunca en signos/grafo/catalogo, en x86 y ARM gen0/gen1 v110 + kernel GPU con llave de lanzamiento verificable sin op nuevo: eco/gpu-lanza valida la misma especificacion VOID-GPU de argv[1] con disco.leer (suma/saxpy/relu/escala i32, n y bloque acotados, a con signo, mismos errores 5001/5002 que gpu-ptx) y exige HUMANO_APRUEBA con token humano exacto en gpu-aprueba.txt del cwd con archivo.leer confinado (decimal sin signo de la huella FNV-1a64 de los 56 B exactos de la spec, solo o con LF/CRLF; sin token, token de otra spec o basura veto exit 7 sin tocar kernel.lanza), con token calcula grid=ceil(n/bloque) en signos y escribe kernel.lanza recibo binario VOID-GL1 de 72 B (magia, version, op, n, bloque, grid, a, huella y FNV de los 64 B anteriores) con archivo.escribir confinado y fsync e imprime el recibo, llaves minimo privilegio SIN_RED_ENVIAR/SIN_AZAR y sin llaves de efecto no compila, sin fingir GPU real (no hay GPU ni driver, el lanzamiento real sigue pendiente), en x86 y ARM gen0/gen1 v111 + aprobacion GPU firmada RSA-2048/SHA-256 en signos sin op nuevo: eco/aprueba-gpu valida la propuesta canonica VOID-GL1 exacta de 72 B y firma con la privada del aprobador fuera del grafo, eco/gpu-lanza-firmado verifica dentro con publica fijada y veto sin firma/firma de otra spec/otra llave/token txt con kernel.lanza intacto y propuesta escrita en gpu-propuesta.bin, el token FNV ya no aprueba, en x86 y ARM gen0/gen1 v112 + aprobacion GPU efimera anti-replay en signos sin op nuevo: eco/gpu-lanza-efimero emite reto VOID-GL2 de 104 B con nonce 128 bits de AZAR y ventana monotonica exacta 300000 ms con TIEMPO, estado VOID-GLE pendiente/consumida/revocada en el cwd que rota el reto al consumir/revocar/vencer y mata el replay de la misma aprobacion, eco/aprueba-gpu-efimero no firma vencida ni futura y eco/revoca-gpu-efimero firma el registro VOID-GLR ligado a nonce/ventana/huella de la spec y huella de la propuesta, ambas firmas RSA-2048/SHA-256 verificadas en signos con publica fijada, en x86 y ARM gen0/gen1 v113 + GPU f32/matmul/reducciones en signos sin op nuevo: eco/gpu2-ptx y eco/gpu2-spirv validan la especificacion VOID-GPU version 2 de 72 B de argv[1] con disco.leer (op 5..8 elementwise f32 suma/saxpy fma/relu/escala con a bits f32 finito, op 9 matmul f32 C=A*B MxK por KxN fila-mayor un hilo por elemento k ascendente fma, op 10/11 reducciones suma/max f32 con parcial por hilo y arbol en memoria compartida/barreras mismo orden en PTX y SPIR-V, n y dimensiones acotados, bloque potencia de dos, errores 5001/5002 sin tocar la salida) y emiten PTX sm_80 en kernel.ptx y SPIR-V 1.3 Shader/GLCompute en kernel.spv con archivo.escribir confinado, llaves minimo privilegio SIN_RED_ENVIAR/SIN_AZAR y sin llaves de efecto no compila, sin fingir GPU real (no hay GPU, driver, ptxas ni spirv-val; la compuerta de lanzamiento v111-v113 sigue solo pa' la spec v1), en x86 y ARM gen0/gen1 v114 + compuerta de aprobacion pa' la spec GPU v2 f32 en signos sin op nuevo: eco/gpu2-lanza-efimero valida la especificacion VOID-GPU version 2 de 72 B de argv[1] con disco.leer (op 5..11, mismos errores 5001/5002 que gpu2-ptx) y emite reto VOID-G2P de 120 B con nonce 128 bits de AZAR y ventana monotonica exacta 300000 ms con TIEMPO, estado VOID-G2E pendiente/consumida/revocada en el cwd que rota el reto al consumir/revocar/vencer y mata el replay de la misma aprobacion, eco/aprueba-gpu2-efimero no firma vencida ni futura y eco/revoca-gpu2-efimero firma el registro VOID-G2R ligado a nonce/ventana/huella de la spec v2 y huella de la propuesta, ambas firmas RSA-2048/SHA-256 verificadas en signos con publica fijada y recibo VOID-G2L de 88 B en kernel2.lanza solo tras consumir la aprobacion, una aprobacion v1 VOID-GL2 nunca calza en la compuerta v2 ni al reves, sin fingir GPU real (no hay GPU ni driver, nada se lanza de verdad), en x86 y ARM gen0/gen1 v115 + tiling matmul f16/bf16 en signos sin op nuevo de void: eco/gpu3-ptx valida la especificacion VOID-GPU version 3 de 72 B de argv[1] con disco.leer (op 12 matmul f16 y op 13 matmul bf16 C=A*B MxK por KxN fila-mayor con entradas de 16 bits y salida f32, M/N/K 1..4096, trabajo acotado, bloque 256 exacto, errores 5001/5002 sin tocar kernel.ptx) y emite PTX sm_80 tiling 16x16 en kernel.ptx con archivo.escribir confinado (bloque 16x16, grid ceil(N/16) por ceil(M/16), tiles sA/sB de 256 elementos en memoria compartida con relleno cero fuera de rango, bar.sync por tile, conversion exacta f16 con cvt.f32.f16 y bf16 con corrimiento de 16 bits a f32, acumulador f32 con fma.rn en k ascendente, mismo redondeo que el matmul ingenuo v114), llaves minimo privilegio SIN_RED_ENVIAR/SIN_AZAR y sin llaves de efecto no compila, sin fingir GPU real (no hay GPU, driver ni ptxas; la compuerta de lanzamiento v111-v115 sigue solo pa' spec v1/v2 y SPIR-V v3 queda pendiente), en x86 y ARM gen0/gen1 v116 + SPIR-V v3 y compuerta de aprobacion pa' la spec GPU v3 en signos sin op nuevo: eco/gpu3-spirv valida la especificacion VOID-GPU version 3 de 72 B (op 12 matmul f16 y op 13 matmul bf16, bloque 256 exacto, errores 5001/5002 sin tocar kernel.spv) y emite SPIR-V 1.3 Shader/GLCompute tiling 16x16 en kernel.spv con archivo.escribir confinado (LocalSize 16x16, grid ceil(N/16) por ceil(M/16), entradas StorageBuffer u32 empaquetadas dos elementos de 16 bits por palabra NonWritable, tiles sA/sB f32 en memoria Workgroup con relleno cero, OpControlBarrier por tile, conversion exacta f16/bf16 a f32 con aritmetica entera y acumulador f32 Fma en k ascendente) y eco/gpu3-lanza-efimero valida la misma spec v3 y emite reto VOID-G3P de 120 B con nonce 128 bits de AZAR y ventana monotonica exacta 300000 ms con TIEMPO, estado VOID-G3E pendiente/consumida/revocada que rota al consumir/revocar/vencer y mata el replay, eco/aprueba-gpu3-efimero no firma vencida ni futura y eco/revoca-gpu3-efimero firma el registro VOID-G3R, ambas firmas RSA-2048/SHA-256 verificadas en signos con publica fijada y recibo VOID-G3L de 88 B en kernel3.lanza solo tras consumir, una aprobacion v1/v2 nunca calza en la compuerta v3 ni al reves, sin fingir GPU real (no hay GPU, driver ni spirv-val; nada se ejecuta), en x86 y ARM gen0/gen1 v117 + docs y herramientas pa' IA externa sin op nuevo ni programa de catalogo nuevo: kit ia/ con especificacion ligera FORMA 1/2/3, objetivos por niveles sin soluciones, plantilla de entrega, ejemplos verificados fib/suma/arena/archivo/iam/caza y void_ia.py de biblioteca estandar (tabla 83 ops contra voidc, valida sin ejecutar forma/huella/etiquetas/registros/efecto con su llave exit 0/9, arregla-huella, compila con la cadena real signos -> voidc-auto sobre copia, corre con recibo JSON), catalogo sigue 130 programas y 9205655 B de v117, el compilador en void sigue siendo la autoridad final v118 + benchmark reproducible Python/JSON/WASM sin op nuevo ni programa de catalogo nuevo: bench/ con tareas equivalentes fib(25)/criba 10M/IAM LCG 10M/JSON 50000 objetos {id,riesgo,activo} con salida exacta igual en void, Python y WASM (C con clang wasm32 -O2 en Node, no void a WASM), escaner JSON de subconjunto en signos bench/json.signos 812 nodos con llave disco.leer en x86 y ARM gen0/gen1/oraculo que rechaza fuera del subconjunto exit 9 igual que el escaner WASM mientras Python usa json general en C, metodologia declarada void proceso entero contra Python/WASM en proceso caliente sin arranque, serializar JSON solo medido en Python y representacion 1951103 B JSON contra 800000 B empaquetados, correccion STORE8/64 [r[a]]=r[b] en la especificacion, catalogo sigue 130 programas y 9205655 B v119 + seguridad hostil/fuzz v120 sin op nuevo ni programa de catalogo nuevo: eco/verifica_v120.py mutaciones deterministas con semilla contra conversor signos, voidc-auto x86 grafo VOID2, voidc ARM gen0/gen1 en simulador, escaner JSON bench, CSV IAM, especificaciones GPU v1/v2/v3 y compuerta gpu-lanza, pin VOID-PIN1/2, revocacion EXTERNA/EXTERNA6, recibo IAM firmado, reto efimero, enlazador y verificador DAG, oraculo fail-closed rechazo con codigo esperado sin salida parcial sin tocar archivo previo ni centinela sin crash ni hang y ningun efecto sin llave compila; caza y arregla en el autor tres envolturas silenciosas: varint VOID2 en voidc x86 (2^64+25 compilaba como 25, ahora canonico estricto como ARM maximo 10 bytes decimo <= 1 grupo final no cero, punto fijo x86 nuevo 191382 B), numero decimal en el conversor signos (2^64+25 convertia a 25, ahora error 9 intacto) y numero JSON bench (pasar de u64, cero a la izquierda y suma que desborda u64 ahora exit 9, espejo WASM en bench/tareas.c, json.signos 867 nodos), espejos Python voidc.leer_varint/de_signos y void_ia.parsea rechazan pasar de u64, catalogo sigue 130 programas y cuenta signos 9206289 B + 30 fragmentos 52386 B, ARM gen1==gen2==gen3 100512 B intacto, sin fingir auditoria externa ni GPU real v120 + canonico total de campos ignorados v121 sin op nuevo ni programa de catalogo nuevo: ningun campo que el compilador ignora lleva valor en x86, ARM gen0/gen1, conversor signos y espejos Python/spec (FORMA/HUELLA b=0, declaracion de presencia a=b=0, PRESUPUESTO fuera de FORMA=3, b=0 en salto/etiqueta/PRINT/EXIT/CALL/RET/PUSH/POP, RET a=0, VEC/ANCHO UPPER y HILO BARRERA a=0, etiqueta <2^63; plantilla 1/2 b=0 en todo nodo, presencia a=0, huella al final y caza cerrada a ops 1..15; texto signos una linea sin espacios, sin cero a la izquierda, omision exacta y UTF-8 minimo), eco/verifica_v121.py 841 casos con fuzz semilla 121121 de campo ignorado con huella recalculada y texto mutado que nunca convierten ni compilan, punto fijo x86 nuevo 191999 B, conversor 7297 B, ARM gen1==gen2==gen3 nuevo 101376 B, catalogo sigue 130 programas y cuenta signos 9210979 B + 30 fragmentos 52386 B, honesto orden/duplicada/tardia de declaraciones, llave sin uso y codigo inalcanzable siguen sin ser unicos, ARM simulador, sin auditoria externa ni GPU real v121 + backend WASM en signos sin op nuevo: eco/voidc-wasm lee grafo VOID2 FORMA=3 de argv[1] con disco.leer, valida huella canonica y subconjunto escalar (declaraciones REGISTRO/ARENA/SIN_DISCO/SIN_RED_ENVIAR/SIN_AZAR, ops 21..54 e indexadas 58..62, PRINT exige REGISTRO y ALLOC exige ARENA, etiquetas unicas y destinos vivos, campos ignorados cero) y emite programa.wasm en el cwd con archivo.escribir confinado, modulo sin importaciones con memoria exportada de 1024 paginas y main exportado () -> i32, registros void en locales i64, dispatch br_table por nodo, PRINT amortiguado en memoria (cuenta en 0, valores desde 4096, maximo 8192), pila y arena ALLOC con chequeo de capacidad en 64 MiB, carga/guarda con chequeo de direccion y DIV/MOD por cero que atrapa; efectos disco/red/hilos/SIMD/tiempo/archivo/externa/azar rechazan 6002 sin tocar la salida porque WASM no finge llaves que el anfitrion no otorgo, grafo malo 6001 y salida 6003 exit 9, en x86 y ARM gen0/gen1 v122 + paquete de confianza e insignia IAM v123 sin op nuevo ni programa de catalogo nuevo: confianza/ ligero UTF-8 sin PDF con README, MANIFIESTO.json de sha256/tamanos de archivos clave y valida.py solo biblioteca estandar que sin confiar en RECIBO.md comprueba hashes, compila fib signos->voidc-auto y ejecuta 75025, rechaza invalido y efecto sin llave sin tocar centinela, verifica punto fijo x86 byte a byte y corre la insignia IAM efimera real eco/iam-efimero+aprueba-efimero veto->aprobacion firmada->ejecucion simulada->replay rechazado con recibo VOID-IAC en temporal y salida JSON; catalogo sigue 131 programas y 9247239 B de signos, honesto manifiesto sin firma no prueba autenticidad sin hash por canal aparte, ejecucion IAM simulada con estado en el cwd y clave privada local de demostracion sin HSM, ARM en simulador en eco/verifica_v123.py + WASM estructurado por bloques basicos v124 sin op nuevo ni programa de catalogo nuevo: eco/voidc-wasm deja el dispatch br_table por nodo de v122, lideres son el nodo 0, cada LABEL y el nodo tras salto/CALL/RET/EXIT, dentro del bloque los nodos van en linea como instrucciones WASM, caer al bloque siguiente es flujo natural gratis y solo hay br a un loop con br_table por bloque cuando el destino no es el siguiente, mismo subconjunto escalar FORMA=3 (ops 21..54 e indexadas 58..62, PRINT exige REGISTRO, ALLOC exige ARENA, efectos con llave ajena rechazan 6002 sin tocar salida, cero importaciones, memoria exportada 1024 paginas y main () -> i32, PRINT amortiguado en memoria), fib 26 nodos a 8 bloques 486 B, IAM 35 a 6 bloques 408 B y primos 36 a 9 bloques 451 B con salida exacta en Node y estructura validada independiente, bench Node caliente fib 1.085 ms e IAM 112.409 ms contra dispatch v122 3.360/223.0 ms y WASM C -O2 v119 0.240/36.610 ms que sigue ganando, JSON bench fuera por disco.leer sin importaciones, catalogo sigue 131 programas y 9250350 B de signos, honesto bloques basicos no es relooper ni optimizador y ARM en simulador en eco/verifica_v124.py + insignia IAM IdP TLS real en el paquete de confianza v125 sin op nuevo ni programa de catalogo nuevo: confianza/valida.py suma a la insignia efimera simulada la historia completa junta con eco/idp-tls solo 127.0.0.1:18447 en su cwd (privadas IdP/TLS 0600), eco/iam-idp-tls sin ninguna privada y aprueba-efimero en otro cwd con solo la suya; TCP en claro contra el puerto TLS cuenta veto sin cambiar el directorio, revocacion EXTERNA id 99 veta en el cliente exit 9 codigo 1002 sin conectar, consulta foto VOID-IDS firmada, veto reto VOID-AI2, firma exacta, ejecucion real en el directorio del servidor con recibo VOID-IDR 752 B firmado por el IdP verificado en valida.py con la publica clave-idp-publica.txt, foto aplicada que prueba desactivar/bajar privilegio/revocar sesiones, replay codigo 3 y consulta final sin cambio, resumen servidor [7, 7, 3, 2, 9]; manifiesto v125 con 18 archivos clave incluidos idp-tls/iam-idp-tls y sus signos, catalogo sigue 131 programas y 9250350 B de signos, honesto manifiesto sin firma, IdP semilla en temporal solo loopback puerto fijo, claves privadas locales sin HSM fuera del manifiesto, ARM en simulador en eco/verifica_v125.py + IAM fuera de loopback en entorno de prueba sin op nuevo: eco/iam-idp-tls-externo es el cliente v99 con destino 198.19.0.2:18460 id 130 clavado en la llave EXTERNA con revocacion fail-closed y pin SPKI/modulo fijados y config VOID-IAM-IDP-TLS-EXTERNO1, contra eco/proxy-externo.py que escucha en esa IP no-loopback de esta maquina y reenvia TCP crudo sin descifrar TLS a eco/idp-tls en 127.0.0.1:18447, flujo completo consulta foto firmada, veto reto, firma en cwd separado, ejecucion real, recibo firmado, foto aplicada, replay codigo 3, revocacion id 130 sin conectar y TCP en claro vetado, en x86 y ARM gen0/gen1, honesto el servidor sigue loopback detras del proxy, la IP es del entorno de prueba (pa otra IP cambiar IP_IDP_TLS_EXTERNO en hace_tls.py y regenerar) y proveedor IAM real Entra/Okta/Keycloak sigue pendiente sin credenciales, no se finge v130 + ancla monotona en signos eco/testigo-ancla servidor testigo separado con cadena VOID-TAE firmada RSA-2048 en signos y compuerta --ancla-remota que caza rollback aunque se restaure IdP y ancla local, misma maquina no TPM/HSM v131 + paquete publico sin privadas v132 sin op nuevo ni programa de catalogo nuevo: claves demo del zip completo v131 tratadas como compartidas y regeneradas (aprobador, IdP, testigo, TLS con signos/ELF x86 y ARM recompilados que fijan las publicas nuevas, manifiesto rotado a epoca 2 con epoca 1 revocada), eco/hace_paquete_publico.py construye zip determinista excluyendo privadas por nombre y auditando contenido incluido fail-closed con PUBLICO.json de hashes y rutas excluidas, confianza/valida.py --publico verifica rotacion/firma/hashes/cadena/rechazos/punto fijo sin privadas y declara las insignias omitidas, catalogo sigue 133 programas + preparacion de auditoria y criterios 1.0 v133 sin op nuevo ni programa de catalogo nuevo: auditoria/audita.py solo biblioteca estandar mide inventario del arbol publico con huella, escaneo de privadas fail-closed, permisos 0600, hashes del manifiesto y catalogo.eco contra signos, corre confianza/valida.py --publico y declara los bloqueos 1.0 (ARM nativo, proveedor IAM real, ancla otra maquina/TPM/HSM, claves de produccion, auditoria externa, GPU real, TLS de produccion, insignias desde paquete publico) sin fingirlos, catalogo sigue 133 programas + despliegue desde paquete publico v134 sin op nuevo ni programa nuevo: publico/despliega.py genera claves propias frescas en la copia, recompila signos/ELF que fijan esas publicas, cadena de manifiesto propia epoca 1 y valida completo con las 5 insignias, cierra C14 medido desde el zip, bloqueos C07..C13 siguen + ancla remota autenticada con reserva atomica v135 sin op nuevo ni programa nuevo: eco/testigo-ancla (10012 nodos) verifica en signos la firma RSA-2048 de cada peticion VOID-TAQ v2 del cliente 1/2 (publica fijada en el grafo, privada 0600 en la compuerta) con nonce anti-replay, sin autenticar codigo 11 sin anclar, la intencion reserva el reto atomicamente (segunda reserva codigo 12, ejecucion solo contra reserva valida del mismo cliente/reto/foto, libera autenticada o expiracion por ttl sin resucitar replay), cadena VOID-TAE v2 validada entera al arrancar, catalogo sigue 133 programas y cuenta 9622792 B + politica externa de capacidades v136 sin op nuevo ni programa nuevo: la llave declarada en el grafo no autoriza (una IA que escribe el grafo declara LLAVE_ARCHIVO_ESCRIBIR y el compilador solo la acepta), el operador firma la politica fuera del programa RSA-2048/SHA-256 y politica/compuerta.py verifica la firma contra eco/clave-publica.txt y veta exit 7 capacidad/destino externa exacto/agente no otorgado sin tocar la salida, exit 9 politica alterada/vencida/otra clave, corre solo tras permitir en cwd temporal; criterio C15 cumple medido en despliegue con valida completa, catalogo sigue 133 programas y cuenta 9622792 B + TLS 1.3 cadena/SNI/ALPN sin op nuevo: eco/tls-cliente-cadena manda SNI void.local y ALPN void/1,h2 al destino 127.0.0.1:18461 id 137 clavado en la llave EXTERNA con revocacion fail-closed, exige ALPN void/1 en EncryptedExtensions (2016) y valida en signos la cadena exacta hoja+intermedia+raiz RSA-2048 SHA-256 (DER estricto, BC/KU/EKU/SAN, emisor=sujeto, raiz fijada por pin SPKI+modulo+sujeto, firmas PKCS1 v1.5 verificadas con Montgomery, nombre 2015 cadena 2017) antes de CertificateVerify contra la hoja; eco/tls-servidor-cadena escucha solo 127.0.0.1:18461 con llave red, exige SNI void.local (2015) y ALPN void/1 (2016), manda EE ALPN + cadena de 3 y lee la privada de la hoja del cwd con archivo.leer (no calza 2011 sin escuchar), interop OpenSSL s_server/s_client en ambas direcciones y rechazos nombre/ALPN/cadena ajena o incompleta, programas TLS viejos byte a byte identicos, privada de hoja 0600 nunca en grafo/catalogo/paquete y despliegue genera cadena fresca propia, en x86 y ARM gen0/gen1, honesto sin vigencia temporal por falta de reloj de pared ni revocacion OCSP/CRL ni suites/grupos/firmas mas alla de ChaCha20/X25519/RSA-PSS ni HRR/PSK/KeyUpdate, C13 sigue bloqueando, catalogo 135 programas y cuenta 10299773 B + reloj de pared con llave y vigencia TLS v138: TIEMPO PARED=6 segundos unix CLOCK_REALTIME con la misma llave tiempo (sin llave/sub 7..15/paquete sobrante no compila x86/ARM gen0/gen1/oraculo), ejemplos/reloj-pared en catalogo, tls-cliente-cadena lee la pared una vez y exige notBefore <= pared <= notAfter en hoja/intermedia/raiz en signos (UTCTime/GeneralizedTime estrictos con bisiesto, vencido/futuro/malformado 2018, hoja 2055 GeneralizedTime pasa, cadenas reales openssl ca), programas TLS viejos y servidor cadena byte a byte identicos, honesto pared del sistema sin fuente autenticada ni revocacion OCSP/CRL ni suites/grupos/firmas mas alla de ChaCha20/X25519/RSA-PSS ni HRR/PSK/KeyUpdate, C13 sigue bloqueando, catalogo 136 programas y cuenta 10317141 B + revocacion CRL en signos v139: eco/tls-cliente-cadena-crl y eco/tls-servidor-cadena-crl pareja nueva 127.0.0.1:18462 id 139 con cadena propia hoja+intermedia+raiz (la cadena v137 no tiene privadas de emisora pa' firmar CRL, programas viejos byte a byte), el cliente suma archivo.leer y lee tls-crl-hoja.der y tls-crl-intermedia.der del cwd antes de conectar (ausente o mayor de 4096 B 2019 sin conectar) y tras cadena y vigencia valida en signos cada CRL X.509 DER real de openssl ca -gencrl (version 2, sha256WithRSAEncryption adentro y afuera, emisor exacto intermedia/raiz, thisUpdate <= pared <= nextUpdate obligatorio, firma PKCS1 v1.5 SHA-256 con el modulo de la emisora validada, extensiones conocidas con critica desconocida/delta/IDP/certificateIssuer rechazados y serial de hoja/intermedia no revocado) antes de CertificateVerify y aplicacion: serial revocado, CRL alterada, otra emisora, vencida o futura 2019 fail-closed sin aplicacion, interop OpenSSL y openssl verify -crl_check_all, en x86 y ARM gen0/gen1, honesto sin OCSP ni CRL por red/stapling (las CRL las pone el operador en el cwd y la frescura manda nextUpdate), solo ChaCha20/X25519/RSA-PSS sin HRR/PSK/KeyUpdate, C13 sigue bloqueando, catalogo 138 programas y cuenta 11069857 B + aislamiento IA/compuerta v140 sin op ni programa nuevo: politica/servicio.py socket Unix con identidad SO_PEERCRED mapeada a agente, politica firmada fijada por el operador, solicitud de campos exactos sin accion compila y sandbox bubblewrap+seccomp+prlimit sin arbol del operador ni privadas, C16 cumple solo medido en despliegue con uid IA distinto, catalogo sigue 138 programas + IAM ES256 en signos v141 sin op nuevo: eco/iam-es256 verifica el JWT ES256 que emite un IdP real (Keycloak con firma ES256 no cabe en esta maquina sin Java ni Docker y no se finge) con ECDSA P-256 y SHA-256 enteros en signos (Montgomery CIOS 8x32 mod p y mod n, Jacobiano con adicion mixta e infinito/igual/opuesto, inversos por Fermat), base64url estricto, un solo alg ES256 y typ JWT, iss unico exacto de config VOID-ES256-1, exp unico mayor que el reloj de pared con llave tiempo y nbf opcional no futuro, clave publica X||Y de 64 B e iss en archivos del cwd con archivo.leer, r/s en [1,n), Q en la curva, codigos 4101..4107 fail-closed, interop OpenSSL genpkey/dgst en x86 y ARM gen0/gen1, honesto una sola clave sin JWKS/kid/rotacion doble ni aud/roles, JSON estricto por subcadena exacta, sin revocacion de token y proveedor Keycloak real sigue pendiente C08, catalogo 139 programas y cuenta 11194263 B + TLS ECDSA P-256 en signos v142 sin op nuevo: eco/tls-cliente-ecdsa y eco/tls-servidor-ecdsa pareja nueva 127.0.0.1:18463 id 142 con certificado unico EC P-256 autofirmado fijado en el cliente por pin SHA-256 del SPKI y Q X||Y en el grafo, el cliente ofrece solo ecdsa_secp256r1_sha256 (0x0403) en signature_algorithms, exige el SPKI ecPublicKey/prime256v1 exacto de 91 B con la Q fijada (pin/SPKI/Q 2001) y verifica CertificateVerify ECDSA DER estricto en signos reusando la pieza v141 (algoritmo o firma mala 2002) antes de aplicacion; eco/tls-servidor-ecdsa escucha solo 127.0.0.1:18463 con llave red, exige 0x0403 en signature_algorithms, lee la privada PKCS#8 EC de tls-ecdsa-clave.pem del cwd con archivo.leer (BEGIN PRIVATE KEY exacto, OIDs P-256, d de 32 B, opcionales [0]/[1] y fin exacto), exige que d*G calce con la Q fijada antes de escuchar (ausente, ajena o RSA 2011 sin escuchar) y firma CertificateVerify ECDSA P-256 en signos con k fresco de azar del kernel por intento, rechazo si k fuera de [1,n) o r/s cero con tope de intentos, s bajo y autoverificacion antes de mandar el vuelo, interop OpenSSL s_server/s_client en ambas direcciones con Peer signature type ECDSA, programas TLS viejos byte a byte, privada 0600 nunca en grafo/catalogo/paquete y despliegue genera cert/clave EC frescos propios, en x86 y ARM gen0/gen1, honesto firmar no es tiempo constante (k/d secretos, mismo nivel declarado que PSS v89, sin HSM), certificado unico sin cadena/SNI/ALPN/vigencia/CRL en esta pareja, solo ChaCha20/X25519/ECDSA P-256 sin HRR/PSK/KeyUpdate, C13 sigue bloqueando, catalogo 141 programas y cuenta 11881653 B
Ecosistema bro: catalogo de programas mas modulos
componibles en signos con version y dependencias
verificadas por huella. Todo programa vive en el
catalogo con forma, nodos, bytes, huella FNV-1a 64,
sha256 corto y capacidades. Un LLM busca en
`catalogo.eco`, declara dependencias con rango de
version en su app (`eco/mod/*.app`) y el enlazador
EN void (`eco/enlaza`, signos) resuelve versiones,
verifica la huella de cada modulo contra el manifiesto,
rechaza capacidades no otorgadas y emite el programa
compuesto en signos. Compilar sigue sin idioma humano:
signos -> grafo -> voidc-auto -> ELF, y `paquete`
recalcula huellas en void.

Uso: `./paquete ejemplos/fib.signos` imprime bytes,
huella y suma. Enlazar directo (v26): config de rutas
VOID-ENLACE-DIRECTO1 con app, main, manifiesto,
prefijo de modulos y salida, y correr
`./enlaza-directo config` desde el directorio de
trabajo: abre todo por nombre confinado al cwd y
escribe el compuesto por nombre, o sale 9 sin tocar
la salida si algo no verifica. El paquete de un
archivo de v24 (`./enlaza paquete-enlace`) sigue.

Programas en catalogo: 168
Codigo en signos: 27297274 bytes (168 programas + 30 fragmentos de modulo/app, 52386 bytes)
Autoria src: 510400 bytes; autoria eco: 2766877 bytes; pruebas: 3176807 bytes; docs PLANO+RECIBO+VISIBLE: 1249250 bytes

Biblioteca por capacidad: azar 60; red-externa 27; red-externa6 6; red 39; red6 5; hilos 22; tiempo 40; archivo.leer 76; archivo.escribir 58; disco.leer 70; disco.escribir 6; simd-avx2 17; simd-avx512 8; humano.aprueba 27; iam-revoca 2; archivo-datos 3; memoria-indexada 102; caza-columnar 2

| programa | forma | nodos | bytes | fnv1a64 | capacidades |
|---|---|---|---|---|---|
| archivo-copia | 3 | 169 | 1318 | c4d60dd8cf1a8177 | archivo.leer,archivo.escribir |
| bordes-ancho | 3 | 126 | 1047 | 62ee0a9a03c6202b | simd-avx512 |
| bordes-archivo | 3 | 490 | 4201 | 245147f514668361 | archivo.leer,archivo.escribir,memoria-indexada |
| bordes-epoll-et | 3 | 431 | 3483 | d581a55c3f2ba043 | red |
| bordes-epoll | 3 | 227 | 1780 | 73368ca81c1149ea | red |
| bordes-evento | 3 | 160 | 1242 | 95df5021ffa6675d | red |
| bordes-hilo | 3 | 90 | 657 | 434a15adb19c56b1 | hilos |
| bordes-red | 3 | 51 | 382 | f8ca8213630181fa | red |
| bordes-tiempo | 3 | 91 | 677 | fc3ca560211212bb | tiempo |
| bordes-vec | 3 | 116 | 869 | 0d6513992e10aa0b | simd-avx2 |
| bordes-x | 3 | 59 | 487 | dc93a708af612241 | memoria-indexada |
| canal-mpmc | 3 | 348 | 2823 | dcc05bc88f26e4dd | hilos |
| canal | 3 | 114 | 845 | 81ad4e53c8da62f7 | hilos |
| caza | 1 | 11 | 79 | 26e1f66b9ac8717a | caza-columnar |
| contador-par | 3 | 83 | 640 | e99e79c4ebe748be | hilos |
| datos | 1 | 10 | 64 | 2dac3bcb12448db6 | disco.leer,archivo-datos,caza-columnar |
| emisor | 3 | 689 | 5344 | 7bb8783970867f52 | disco.escribir |
| externa | 3 | 62 | 511 | f4182a26449e8754 | red-externa |
| externa6 | 3 | 69 | 553 | 26b4503880498306 | red-externa6 |
| fib | 3 | 26 | 174 | d9d6c54d207bd233 | - |
| hash | 3 | 87 | 805 | 3bfd1ae40e7b8720 | - |
| iam-general | 3 | 35 | 317 | 32131cf6d73b66b1 | - |
| lanza-tareas | 3 | 197 | 1551 | 6e88a3b9543f92b7 | hilos |
| lector | 3 | 22 | 152 | 41f9a1885cf13da7 | disco.leer |
| matriz-ancha | 3 | 200 | 1696 | efa9a22712833997 | simd-avx2,simd-avx512,memoria-indexada |
| matriz-vec | 3 | 132 | 1100 | c7731ac095312a0b | simd-avx2,memoria-indexada |
| matriz | 3 | 95 | 772 | 9ca15b9115355de2 | - |
| ordena | 3 | 174 | 1540 | d780e61a45cbb616 | - |
| pool-lote-ancho | 3 | 363 | 2917 | cc56edfe9d75d46d | hilos,simd-avx2,simd-avx512 |
| pool-lote | 3 | 286 | 2253 | f169a423589b24a0 | hilos,simd-avx2 |
| pool | 3 | 423 | 3467 | 17e62250dbdc6c25 | hilos |
| primos | 3 | 36 | 265 | 248955d07e0b9a2d | - |
| red-epoll-et | 3 | 607 | 4871 | d5e5f4d06bc58ff1 | red |
| red-epoll | 3 | 535 | 4212 | 312c1519ec330e7d | red |
| red-evento | 3 | 464 | 3759 | c04e59e6b082f6a1 | red |
| red-pool | 3 | 199 | 1533 | 8e2d6ef7771e04f0 | red,hilos |
| red-servidor | 3 | 86 | 625 | 06a28d6034d3d888 | red |
| red-sistema | 3 | 176 | 1297 | 1909e4c3bb0a7985 | red,hilos |
| red-timer | 3 | 602 | 4716 | 69bdd30533d28ba1 | red,tiempo |
| red6-servidor | 3 | 86 | 625 | 658ff0805f60a7ad | red6 |
| reloj-pared | 3 | 11 | 75 | 94e75a7ede55f648 | tiempo |
| revoca-sin-humano | 2 | 13 | 80 | 46576cf01b192ff6 | disco.leer,iam-revoca,archivo-datos |
| revoca | 2 | 14 | 85 | d92aaa3ae2e9e6e9 | disco.leer,humano.aprueba,iam-revoca,archivo-datos |
| signos | 3 | 2320 | 17841 | 8413719cf4a03c80 | disco.leer,disco.escribir |
| suma-ancha-par | 3 | 191 | 1680 | 74e8761d115071dc | hilos,simd-avx2,simd-avx512 |
| suma-ancha | 3 | 133 | 1065 | d6a1c3fce651d255 | simd-avx2,simd-avx512 |
| suma-par | 3 | 85 | 731 | 59c2989815a47934 | hilos |
| suma-vec-par | 3 | 121 | 1023 | 920519dae4baf7e4 | hilos,simd-avx2 |
| suma-vec | 3 | 77 | 579 | 3b8669475b94a61b | simd-avx2 |
| suma-vieja | 3 | 48 | 362 | 877e268c086a053a | - |
| suma-x | 3 | 43 | 324 | 53888a55a0657280 | - |
| voidc | 3 | 54752 | 442356 | 509991fb69839339 | disco.leer,disco.escribir |
| eco/paquete | 3 | 27 | 221 | 6682d5a450ea019e | disco.leer |
| eco/audita | 3 | 61 | 501 | 3c83585dbfe9439c | disco.leer |
| eco/resumen | 3 | 29 | 241 | 49b6653e00a4555d | disco.leer |
| eco/suma-vec | 3 | 58 | 434 | 3c65c71cf1129fb4 | disco.leer,simd-avx2 |
| eco/matriz-vec | 3 | 367 | 3076 | a3474bc4d756b18e | simd-avx2 |
| eco/hash-vec | 3 | 2009 | 16779 | 697f190b1115eb3a | simd-avx2,simd-avx512 |
| eco/ordena-radix | 3 | 372 | 3092 | 6184edc427e66507 | - |
| eco/suma-ancha | 3 | 232 | 1846 | 219618d2faef1556 | simd-avx2,simd-avx512 |
| eco/filtro-columna | 3 | 580 | 4844 | 8de33a0da5b6e0cc | simd-avx2 |
| eco/pool-lote | 3 | 468 | 3730 | 1c63edfcac97b785 | hilos,simd-avx2 |
| eco/filtro-u8 | 3 | 733 | 6201 | 60ace0ca2916a1c9 | simd-avx2,memoria-indexada |
| eco/pool-lote-ancho | 3 | 554 | 4451 | 86f4c8dee8972e63 | hilos,simd-avx2,simd-avx512 |
| eco/enlaza | 3 | 64978 | 526840 | f086771e2bdd93ea | disco.leer,disco.escribir,memoria-indexada |
| eco/enlaza-directo | 3 | 68335 | 557905 | 819ee727f46dc5e6 | archivo.leer,archivo.escribir,disco.leer,disco.escribir,memoria-indexada |
| eco/firma | 3 | 1902 | 17795 | 09f17b2fde28879d | disco.leer,memoria-indexada |
| eco/registro-servidor | 3 | 350 | 3021 | b185f441bfe643a5 | red,archivo.leer,disco.leer |
| eco/registro-servidor-par | 3 | 514 | 4421 | a95bbfc01c718fe1 | red,hilos,archivo.leer,disco.leer |
| eco/registro-cliente | 3 | 2582 | 24272 | 0fc6517e9033b474 | red,archivo.escribir,disco.leer,memoria-indexada |
| eco/firma-compuesto | 3 | 3116 | 29162 | 8e2fabb6a10d7126 | archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/firma-externa | 3 | 3098 | 28893 | d1a03a0f81cb5b74 | archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/verifica-externa | 3 | 1999 | 19388 | b87f751be807c8be | disco.leer,memoria-indexada |
| eco/tls-cliente | 3 | 20133 | 213251 | 2d3cccb786d5909a | azar,red-externa,memoria-indexada |
| eco/tls-cliente6 | 3 | 20164 | 213489 | a368e1a2a9cb3ba8 | azar,red-externa6,memoria-indexada |
| eco/tls-servidor | 3 | 24933 | 263652 | 1132c1335deba906 | azar,red,archivo.leer,memoria-indexada |
| eco/tls-servidor6 | 3 | 24933 | 263653 | 7c586026208f7cae | azar,red6,archivo.leer,memoria-indexada |
| eco/tls-cliente-rota | 3 | 20399 | 215546 | 0e3818f48533a190 | azar,red-externa,archivo.leer,memoria-indexada |
| eco/tls-servidor-rota | 3 | 21679 | 229470 | 01a32c0ef74d3060 | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-doble | 3 | 20737 | 219137 | 5960fd84246943c5 | azar,red-externa,archivo.leer,memoria-indexada |
| eco/tls-servidor-doble | 3 | 21679 | 229470 | f413866c40519461 | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-cadena | 3 | 28486 | 303978 | 96b46959077d5fd2 | azar,red-externa,tiempo,memoria-indexada |
| eco/tls-servidor-cadena | 3 | 37842 | 398330 | be19ecf18acd6acd | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-cadena-crl | 3 | 34253 | 365918 | 74236ced409667fa | azar,red-externa,tiempo,archivo.leer,memoria-indexada |
| eco/tls-servidor-cadena-crl | 3 | 37592 | 395789 | 70df622c35450598 | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-ecdsa | 3 | 28577 | 303525 | 4d26cf6035d5d0ea | azar,red-externa,memoria-indexada |
| eco/tls-servidor-ecdsa | 3 | 37233 | 396154 | 71959a5cdbe4d813 | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-cadena-ec | 3 | 76974 | 829840 | 868b9ef2ec6d926f | azar,red-externa,tiempo,archivo.leer,memoria-indexada |
| eco/tls-servidor-cadena-ec | 3 | 43742 | 463698 | 1a56d2ae3650ef7a | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-ocsp | 3 | 42724 | 458240 | 579c21ba1e406e2e | azar,red-externa,tiempo,archivo.leer,memoria-indexada |
| eco/tls-servidor-ocsp | 3 | 38408 | 404678 | 48af2add78e52edd | azar,red,archivo.leer,memoria-indexada |
| eco/descarga-revocacion | 3 | 3163 | 28524 | cbfb2fd5af0461d9 | red-externa,archivo.escribir,memoria-indexada |
| eco/ocsp-red-signos | 3 | 3812 | 35005 | 883fbe2c0fdd658d | red-externa,archivo.leer,archivo.escribir,memoria-indexada |
| eco/ocsp-valida-signos | 3 | 33037 | 349120 | 41e6559944c2dc47 | tiempo,archivo.leer,memoria-indexada |
| eco/tls-cliente-general | 3 | 37028 | 394059 | 15d77f52f10a21e4 | azar,red-externa,memoria-indexada |
| eco/tls-servidor-general | 3 | 51137 | 544078 | 148bf4cfba0e3394 | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-aesgcm | 3 | 39542 | 420400 | 72162ae1248f2712 | azar,red-externa,memoria-indexada |
| eco/tls-servidor-aesgcm | 3 | 53685 | 570783 | 415a1bae16f2d7ae | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-aes256 | 3 | 40747 | 434311 | 6c0b348675bef402 | azar,red-externa,memoria-indexada |
| eco/tls-servidor-aes256 | 3 | 54876 | 584589 | fb0dc130de3deb8e | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-secp384 | 3 | 52228 | 555319 | fb03458606315a59 | azar,red-externa,memoria-indexada |
| eco/tls-servidor-secp384 | 3 | 64935 | 691969 | cfa7ffbd2819d5d3 | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-ed25519 | 3 | 71217 | 766513 | 1894fb82f4f1733f | azar,red-externa,memoria-indexada |
| eco/tls-servidor-ed25519 | 3 | 92637 | 1000135 | 161d84b877263723 | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-hrr | 3 | 71338 | 768779 | e77bf961080ee923 | azar,red-externa,memoria-indexada |
| eco/tls-servidor-hrr | 3 | 93771 | 1012211 | 3c1730f123229e5c | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-psk | 3 | 30804 | 324810 | 0dbb39ad002ba9a3 | azar,red-externa,archivo.leer,memoria-indexada |
| eco/tls-servidor-psk | 3 | 52255 | 555916 | a08abd249dca2224 | azar,red,archivo.leer,memoria-indexada |
| eco/tls-cliente-reanuda | 3 | 40440 | 429703 | 37e77174b5ff5fcf | azar,red-externa,tiempo,archivo.leer,archivo.escribir,memoria-indexada |
| eco/tls-servidor-reanuda | 3 | 53702 | 571485 | 66fb8386b61e6ee8 | azar,red,tiempo,archivo.leer,memoria-indexada |
| eco/tls-cliente-cero | 3 | 42030 | 446880 | 17e76fb3ed11b638 | azar,red-externa,tiempo,archivo.leer,archivo.escribir,memoria-indexada |
| eco/tls-servidor-cero | 3 | 54649 | 581429 | c99fadd4017184a2 | azar,red,tiempo,archivo.leer,archivo.escribir,memoria-indexada |
| eco/tls-cliente-completa | 3 | 66218 | 708083 | 7dcea585df695bcc | azar,red-externa,tiempo,archivo.leer,memoria-indexada |
| eco/tls-servidor-completa | 3 | 60709 | 643035 | 257442a6c6150494 | azar,red,archivo.leer,memoria-indexada |
| eco/dns-cliente | 3 | 1018 | 9414 | 0fcdf1987be02f3d | azar,red-externa,memoria-indexada |
| eco/dns-aaaa | 3 | 1122 | 10429 | 01796acda2248d2a | azar,red-externa,memoria-indexada |
| eco/iam-centinela | 3 | 1028 | 9286 | 7cbee7eab0f0b699 | archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/iam-csv | 3 | 1520 | 13828 | 7b5fa765f66bb49a | archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/firma-iam | 3 | 3199 | 29781 | 21647cbb60b18ffc | archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/verifica-iam | 3 | 2104 | 20304 | da607cadcad0952e | disco.leer,memoria-indexada |
| eco/aprueba-iam | 3 | 3386 | 31649 | 6f7b4521a93b7daf | archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/iam-csv-firmado | 3 | 3517 | 35216 | f80586783c4c0e4b | archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/aprueba-efimero | 3 | 3467 | 32408 | ea03640a5add1dfa | tiempo,archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/revoca-efimero | 3 | 3498 | 32786 | 52ffd11bd25a415c | archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/iam-efimero | 3 | 6000 | 61589 | e1758fbee4bf73f2 | azar,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/idp-local | 3 | 12072 | 127201 | 36712a3105781e74 | azar,red,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/iam-idp | 3 | 9331 | 97846 | 97166deb414f3625 | red,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/idp-tls | 3 | 36286 | 387037 | 0b17e5a1036d227e | azar,red,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/iam-idp-tls | 3 | 28718 | 305780 | 1a177af9d50a62b0 | azar,red-externa,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/idp-tls-par | 3 | 37114 | 394915 | 2bd9c32ce3f1fcbf | azar,red,hilos,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/idp-tls-par6 | 3 | 37123 | 394996 | 0127da21920cf368 | azar,red6,hilos,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/iam-idp-tls6 | 3 | 28737 | 305942 | 898b9592fc25d363 | azar,red-externa6,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/idp-tls-rota | 3 | 33943 | 359911 | 401147310c4c3aa5 | azar,red,hilos,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/iam-idp-tls-doble | 3 | 29375 | 312125 | 24d8b1a36032f905 | azar,red-externa,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/idp-tls-rota6 | 3 | 33952 | 359992 | 222c62659c7205e1 | azar,red6,hilos,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/iam-idp-tls-doble6 | 3 | 29394 | 312287 | b0c77ab6b50a7bf0 | azar,red-externa6,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/idp-tls-caliente | 3 | 35567 | 376605 | 30bbfcf32fcc09ae | azar,red,hilos,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/iam-idp-tls-caliente | 3 | 29375 | 312125 | f60210989acaa052 | azar,red-externa,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/idp-tls-caliente6 | 3 | 35576 | 376686 | bd16b11759d5d7b4 | azar,red6,hilos,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/iam-idp-tls-caliente6 | 3 | 29394 | 312287 | fec044433a370f9a | azar,red-externa6,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/iam-idp-tls-retira6 | 3 | 30101 | 319803 | 53b0bd95d62c54c1 | azar,red-externa6,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/iam-idp-tls-externo | 3 | 28790 | 306426 | 54c011ca35039322 | azar,red-externa,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/testigo-ancla | 3 | 10141 | 107567 | 4c409a62482503d4 | red,tiempo,archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/iam-es256 | 3 | 14305 | 148674 | 37c9aadd53608d7c | tiempo,archivo.leer,memoria-indexada |
| eco/gpu-ptx | 3 | 1489 | 15753 | 9a77f1547b7a8681 | archivo.escribir,disco.leer,memoria-indexada |
| eco/gpu-spirv | 3 | 1388 | 14349 | 10cc26e15966283a | archivo.escribir,disco.leer,memoria-indexada |
| eco/gpu-lanza | 3 | 569 | 4971 | 21e5fb1397e30928 | archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/aprueba-gpu | 3 | 3195 | 29719 | 5f48309a6fa6a64f | archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/gpu-lanza-firmado | 3 | 2416 | 24393 | b4a7fc8c8eaaba1d | archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/aprueba-gpu-efimero | 3 | 3253 | 30270 | f3ae3ecf002639ed | tiempo,archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/revoca-gpu-efimero | 3 | 3308 | 30895 | 8e8a08b0e333e53c | archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/gpu-lanza-efimero | 3 | 4836 | 49545 | 05275f91f8b01a18 | azar,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/gpu2-ptx | 3 | 3349 | 37400 | 63941017f590b38d | archivo.escribir,disco.leer,memoria-indexada |
| eco/gpu2-spirv | 3 | 4323 | 49214 | 56ed6feea8347651 | archivo.escribir,disco.leer,memoria-indexada |
| eco/aprueba-gpu2-efimero | 3 | 3341 | 31043 | 5979dcaddc36d169 | tiempo,archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/revoca-gpu2-efimero | 3 | 3396 | 31670 | 3921ebdb631bd79c | archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/gpu2-lanza-efimero | 3 | 4962 | 50698 | 2d4c816f0caf82df | azar,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/gpu3-ptx | 3 | 2436 | 28130 | ffb33e928cb72390 | archivo.escribir,disco.leer,memoria-indexada |
| eco/gpu3-spirv | 3 | 2263 | 25736 | 5211b90b799e93bf | archivo.escribir,disco.leer,memoria-indexada |
| eco/aprueba-gpu3-efimero | 3 | 3259 | 30371 | 156e0f6b17714a28 | tiempo,archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/revoca-gpu3-efimero | 3 | 3314 | 30997 | 86cba098beac24a4 | archivo.leer,archivo.escribir,disco.leer,memoria-indexada |
| eco/gpu3-lanza-efimero | 3 | 4886 | 50033 | 602c971d2518a3ee | azar,tiempo,archivo.leer,archivo.escribir,disco.leer,humano.aprueba,memoria-indexada |
| eco/voidc-wasm | 3 | 4520 | 40059 | 55b2487a38a04203 | archivo.escribir,disco.leer,memoria-indexada |
| eco/arm64 | 3 | 1451 | 14095 | f776b53de5bd7fb2 | archivo.escribir,disco.leer |
| eco/arm64-general | 3 | 2754 | 26716 | 45608d37aed43477 | archivo.escribir,disco.leer |
| eco/verifica-dag | 3 | 3220 | 29276 | 12e1271ef4c10ff1 | disco.leer |
| eco/verifica-dag-fuente | 3 | 13205 | 128554 | fe7aa3da1ea73769 | disco.leer |
| eco/voidc-arm | 3 | 16487 | 162189 | 589cc2d5ad6bf052 | disco.leer,disco.escribir |

## Modulos componibles (eco/mod/manifiesto.eco)

| modulo | version | nodos | bytes | fnv1a64 | capacidades | dependencias | exporta |
|---|---|---|---|---|---|---|---|
| huella64 | 1.1.0 | 18 | 155 | 7d0c8489d6d69076 | - | - | huella@0p1u>3h6u!2457 |
| huella64 | 1.2.0 | 19 | 163 | 5d5e8910393beae3 | - | - | huella@0p1u>3h6s!2457 |
| conteo | 1.0.0 | 19 | 128 | dfabb5f66fb36b32 | - | - | cuenta_mayores@0p1u2u>3c!457 |
| mezcla | 2.0.0 | 7 | 69 | 89b7e888590a327a | - | huella64>=1.2.0,<2.0.0 | mezcla@0p1u>3m6s!2457 |
| suma-vec | 1.0.0 | 46 | 325 | 213964097859d879 | - | - | suma@0p1u>3s!2457~>!01234567 |
| matriz-vec | 1.0.0 | 127 | 969 | 8c1e683c4fae3961 | - | - | multiplica@0p>3s!124567~>!01234567#0R4:c3*c4/1R4:c3*c4/2W4:c3*c4/3U0-*/4U16-*%16>=c3 |
| hash-vec | 1.0.0 | 189 | 1526 | b74a55baa795bcf8 | - | - | cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,inserta@0p>3c!124567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,busca@0p>3c6c!12457#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1 |
| hash-vec | 2.0.0 | 189 | 1526 | b74a55baa795bcf8 | - | - | cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,inserta@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,busca@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1 |
| hash-vec | 2.1.0 | 545 | 4475 | bf03160879c533f0 | - | - | cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,inserta@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,busca@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1 |
| hash-vec | 2.2.0 | 923 | 7676 | 63db81d077fe9a6e | - | - | cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,inserta@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,busca@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1 |
| hash-vec | 2.3.0 | 1139 | 9304 | a8963c169db8cbe7 | - | - | cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,inserta@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,busca@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1 |
| hash-vec | 2.4.0 | 1176 | 9636 | 972b3e93900e2416 | - | - | cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,inserta@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,busca@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1 |
| ordena-radix | 1.0.0 | 199 | 1512 | c28b0c7428af0059 | - | - | ordena@0p>3s6h!12457#0X8:c3=0-4294967295/1X8:c3/2X8:65536/3U0-* |
| suma-ancha | 1.0.0 | 140 | 1066 | d4d102f0a3a9fdc1 | - | - | suma@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-* |
| filtro-columna | 1.0.0 | 130 | 1019 | c9df170fba67b24e | - | - | filtra@0p>3c6s!12457~>!01234567#0R8:c5/1R8:c5=0-100/2R8:c5=0-1/3W8:c5/4X8:c5/5U0-*/6U0-100 |
| pool-lote | 1.0.0 | 281 | 2105 | 417526bea68d202a | hilos | - | suma_lote@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*/3U0-*/4U1-*/5U1-*/6W8:c4/7X8:4 |
| filtro-u8 | 1.0.0 | 141 | 1125 | db78882ad3f88cc1 | - | - | filtra@0p>3c6s!12457~>!01234567#0R8:c5/1R1:c5=0-100/2R1:c5=0-1/3W8:c5/4X1:64/5U0-*/6U0-100 |
| filtro-u8 | 2.0.0 | 298 | 2380 | aba20e648d110da0 | - | - | filtra@0p>3c6s!12457~>!01234567#0R8:c5/1R1:c5=0-100/2R1:c5=0-1/3W8:c5/4X1:64/5U0-*/6U0-100 |
| pool-lote-ancho | 1.0.0 | 360 | 2757 | 4daf1a713d65f0aa | hilos | - | suma_lote@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*/3U0-*/4U1-*/5U1-*/6W8:c4/7X8:5 |

Apps compuestas: audita enlaza conteo 1.0.0, huella64 1.2.0, mezcla 2.0.0; resumen enlaza huella64 1.1.0; suma-vec enlaza suma-vec 1.0.0; matriz-vec enlaza matriz-vec 1.0.0; hash-vec enlaza hash-vec 2.4.0; ordena-radix enlaza ordena-radix 1.0.0; suma-ancha enlaza suma-ancha 1.0.0; filtro-columna enlaza filtro-columna 1.0.0; pool-lote enlaza pool-lote 1.0.0; filtro-u8 enlaza filtro-u8 2.0.0; pool-lote-ancho enlaza pool-lote-ancho 1.0.0.

Honesto: ya hay versiones, dependencias transitivas,
huella por modulo, minimo privilegio al componer, el
enlazador corre en void (v24) y desde v26 enlaza
directo de disco por nombre confinado al cwd, byte a
byte contra el oraculo Python. Desde v27 el manifiesto
va firmado RSA-2048 PKCS#1 v1.5 + SHA-256
(`eco/mod/manifiesto.firmado`) y `eco/firma` lo
verifica entero en signos: SHA-256 y modoexp en void,
sin idioma humano; desde v28 el modoexp es Montgomery
por escuela base 2^32 en signos, no doble-y-suma bit
a bit. Desde v29 el registro se sirve remoto local:
`eco/registro-servidor` sirve el paquete firmado por
TCP solo 127.0.0.1 con llave red y
`eco/registro-cliente` lo descarga, fija el modulo
RSA esperado en el grafo, verifica en void y solo
tras valido escribe paquete y manifiesto pa'
componer. Desde v30 `eco/registro-servidor-par`
sirve el mismo paquete con pool de obreros en
signos: ticket atomico por cliente, maximo
simultaneo y cortados contados, llaves red + hilo.
Desde v31 `eco/firma-compuesto` firma en signos el
programa compuesto que emite enlaza-directo: SHA-256
+ EM^d mod n Montgomery sobre los 2048 bits de d,
llave privada leida por nombre confinado al cwd y
nunca en el grafo; el paquete VOIDFIR1 resultante lo
verifica `eco/firma` y calza byte a byte con la
firma RSA de referencia. Desde v32 cada exporta e
importador declara contrato tipado denso
entrada>salida!pisa (0p1u>3h6s!2457: ptr8 y u64
entran, huella y suma salen, pisa r2 r4 r5 r7) y el
enlazador en signos valida gramatica y calce exacto
antes de componer; tipado contra legado sin @ no
enlaza. Desde v33 el enlazador en signos verifica
tambien el cuerpo de cada exporta tipado: CFG
alcanzable escribe solo salida|pisa (preserva el
resto, entrada incluida), la salida esta definida
en todo RET y la pila de usuario queda balanceada;
una llave escondida en el fragmento o un CALL
externo sin firma no enlaza, codigo 28. Desde v34
la firma puede declarar la parte vectorial
~ventrada>vsalida!vpisa con tipos y ymm / z zmm:
el enlazador prueba pisa vectorial, salida vectorial
definida en todo RET y lectura vectorial definida
(op=, STORE, RED y CALL externo); sin parte ~ un
VEC/ANCHO alcanzable no enlaza, y vzeroupper pisa
los 8. El modulo suma-vec y su app compuesta viven
en el registro firmado. Desde v35 la biblioteca
SIMD tipada suma matriz-vec (C=A*B u32 por
descriptor, i-k-j con 2 ymm) y hash-vec (cubetas
u32x8 SIMD, inserta/busca por sondeo lineal), con
apps compuestas matriz-vec y hash-vec en el
registro firmado. Desde v36 la biblioteca tipada
suma ordena-radix (radix u32 estable de 2 pasadas
de 16 bits por descriptor [A,B,conteos,n], huella
de orden ponderada+xor) y suma-ancha (descriptor
[base,n,reps], DETECTA en el modulo elige 8 zmm
por bloques de 64 o fallback 8 ymm por bloques de
32, bandera AVX-512 de salida), con apps compuestas
ordena-radix y suma-ancha en el registro firmado.
Desde v37 la biblioteca tipada suma filtro-columna
(filtro IAM columnar SIMD por descriptor
[ids,riesgo,activo,salida,mascara,n,umbral], ids
ordenados) y pool-lote (pool por lote por descriptor
[base,n,reps,tareas,hilos,lote,asas,estado],
capacidad hilos obligatoria), con apps compuestas
filtro-columna y pool-lote en el registro firmado.
Desde v38 la biblioteca tipada suma filtro-u8
(riesgo/activo u8, mascara SIMD por bloques de 32
con sesgo por byte sin acarreo entre bytes, ids
ordenados) y pool-lote-ancho (DETECTA en main deja
la bandera AVX-512 en estado[4]; cada obrero suma
su rango con 8 zmm por bloques de 64 o fallback
8 ymm por bloques de 32, capacidad hilos), con
apps compuestas filtro-u8 y pool-lote-ancho en el
registro firmado. Desde v39 firmar el compuesto
recorre d por ventana fija de 4 bits: tabla de 16
potencias de la base en forma Montgomery en la
arena, 4 cuadrados por nibble y multiplicacion
solo si el nibble no es cero; 2539 mulmont contra
3072 del bit a bit con la llave real. Desde v40
filtro-u8 2.0.0 procesa bloques completos de 128:
4 ymm dejan la mascara y cada qword reune sus 8
bits altos con multiplicacion magica; qword cero
salta 8 ids y solo se copian los marcados, en
orden, resto <128 escalar sin leer fuera de n.
Desde v41 firmar usa cuadmont, cuadrado Montgomery
especializado por simetria i<j (diagonal sin doblar,
2*a_i*a_j fuera de diagonal, reduccion compartida
con mulmont), y ventana de 6 bits con tabla de 64
potencias: 2046 cuadmont + 402 mulmont con la llave
real contra 2044 + 495 de la ventana de 4 bits.
Desde v42 la firma declara tipos de memoria del
descriptor con parte #campo+acceso contigua desde 0
(R lee, W escribe, X lee/escribe, U u64) y exige
r0p: matriz, hash, ordena, suma-ancha, filtros y
pools declaran su layout y el enlazador en signos
valida gramatica y calce exacto antes de componer.
Desde v43 la resolucion de versiones hace
backtracking determinista en signos: primer nombre
sin asignar en orden de descubrimiento, candidatas
de mayor a menor, y si una eleccion arrastra
conflicto, falta o ciclo retrocede a la eleccion
mas reciente en vez de rechazar de una, con
presupuesto duro de 100000 candidatas. Desde v44
el descriptor declara largos y rangos: puntero
elem:largo[=min-max] con factores cN/constante, U
con rango, restriccion %k/^2 y relacion contra
otro campo U (mascara=c4-1, n<c4, stride>=c3);
o todo especificado separado por / o legado
pelado v42. El enlazador en signos prueba
referencias a campos U, rangos sanos y contenido
que cabe en el elemento antes de componer. Desde
v45 el enlazador genera guardas en corrida desde
ese descriptor: envoltura por exporta que prueba
r0, rangos/restricciones/relaciones U y punteros
(largo sin desbordar, no nulo y alineado si largo
> 0) antes del cuerpo; viola -> EXIT 29. Desde v46
la guarda tambien escanea el contenido declarado
=min-max de cada arreglo de entrada R/X (1/2/4/8 B,
2/4 compuesto byte a byte); W es salida y no se
escanea antes de producirse. Desde v47 las
columnas u8 0..hi<=127 con vpisa=01234567 se
escanean AVX2 por bloques de 32 en la guarda;
el resto sigue escalar exacto. Desde v48 las
columnas u32/u64 de rango completo con vpisa
completo y descriptor de al menos 4 campos se
escanean AVX2 por bloques de 32 B con formula de
acarreo por carril; el acumulador se extrae por
scratch de 32 B del descriptor restaurado byte a
byte, y el resto sigue escalar exacto. Desde v49
hash-vec 2.0.0 declara vpisa completo tambien en
inserta/busca, asi sus guardas escanean claves u32
AVX2 como cubetas; 1.0.0 queda en el registro pa'
quien preserva registros vectoriales, porque pisarlos
es contrato mayor. Desde v50 el enlazador aprende
incompatibilidades de ramas muertas y no repite
candidatas que completen un nogood. Desde v51
hash-vec 2.1.0 sondea rachas largas por bloques
de 4 entradas AVX2, y desde v52 hash-vec 2.2.0
usa bloques de 8 zmm si DETECTA confirma AVX-512,
con fallback AVX2 de 4 en el mismo fragmento y
mismo contrato. Desde v53 la resolucion hace
propagacion unitaria (nombre con cero o una
candidata viable antes de ramificar en otro) y
backjumping dirigido por conflicto: cada marco
acumula mascara de asignados responsables y al
agotarse salta al marco culpable mas reciente
desasignando los saltados. Desde v54 hash-vec
2.3.0 extrae la primera posicion candidata del
bloque terminal con marcador ponderado MULLD+REDQ,
sin desenrollar las 4/8 celdas; solo la candidata
se verifica escalar y un falso positivo re-sondea.
Desde v55 hash-vec 2.4.0 calcula cubetas de 16
claves u32 por bloque zmm si DETECTA confirma
AVX-512, con resto AVX2 de 8 y escalar; sin
AVX-512 el mismo fragmento no ejecuta zmm.
Desde v56 alcance ARM64: eco/arm64 es un
ensamblador cruzado en signos que codifica campo
a campo un programa AArch64 fib(N) y lo envuelve
en ELF64 e_machine=183, con llaves disco.leer y
archivo.escribir confinada al cwd.
Desde v57 backend ARM64 general en signos, v58-v61
derivacion de rangos PubGrub, v62 explicacion de
conflicto, v63 arbol de derivacion DAG y v64
verificador independiente del DAG en signos:
eco/verifica-dag lee la salida 6200+6300 con llave
disco.leer y prueba cabeceras, indices, causas,
antecedentes, payloads, derivacion rango-exacta,
sin duplicados y que la explicacion impresa es
exactamente las mas chicas del DAG; valido imprime
6400 con huella, invalido 6401 y sale 9. Desde v65
eco/verifica-dag-fuente lee paquete enlaza exacto
+ dag + salida 6200+6300 con llave disco.leer,
parsea app/modulos en signos saltando main/frag
por largo y re-deriva hojas exactas y terminos de
rango contra registro/app: raiz sin candidata,
falta ausente, fuentes sin candidata, par violado
con violador derivado, ciclo contenido y lo/hi
min/max de falta/fuentes/par/ciclo/equivalentes;
valido imprime 6500 con huella de fuente FNV-1a
del paquete hasta antes de dag y huella DAG,
invalido 6501 y sale 9. Limites: mods<=1024,
requisitos/modulo<=32, requisitos app<=64,
nombre<=128, componente version<2097152. Desde
v66 la exacta causa5 se re-deriva: existe destino
no miembro cuyas candidatas que cumplen app +
miembros estan bloqueadas por nodos anteriores
del DAG, si no error 56. Honesto: no verifica
contenido main/frag ni es PubGrub completo.
Desde v67 voidc corre en ARM: eco/voidc-arm64
(copia en prueba-termux/) es un binario AArch64
nativo que lee grafo VOID2 FORMA=3 por stdin,
valida magia, varints canonicos, huella FNV-1a
32 y llaves (PRINT exige REGISTRO, ALLOC exige
ARENA), rechaza exit 9 sin salida y emite ELF64
ARM64 por stdout pa' CONST..POP e indexadas;
VEC/HILO/ANCHO/RED/TIEMPO/ARCHIVO se rechazan.
El backend general en signos subio a 4096
instrucciones con ops movn/shifts/indexadas
por registro/brk pa' codificarlo. Limites:
entrada <=1 MiB, nodos <=32768. Desde v68 el
subconjunto ARM trae disco con llave:
READFILE solo con LLAVE_DISCO_LEER y WRITEFILE
solo con LLAVE_DISCO_ESCRIBIR (SIN_DISCO
prohibe ambos, sin llave exit 9 sin salida),
semantica exacta x86 sobre argv[1] del programa
emitido: mmap solo lectura a=base b=tamano,
crear/truncar 0644 una escritura y cerrar,
fallo exit 3. Desde v69 el subconjunto ARM trae
red con llave: RED sub-ops 0..9 solo con LLAVE_RED
(SIN_RED_ENVIAR lo prohibe, sin llave exit 9 sin
salida), semantica exacta x86 y direccion 127.0.0.1
escrita en la plantilla, no expresable en el grafo:
escucha/acepta/conecta/lee/escribe/cierra/puerto/
espera(poll)/apaga/suelta, resultado o -errno en el
destino, escribe con MSG_NOSIGNAL. Desde v70
epoll 10..15 con llave y layout traducido: el
epoll_event kernel ARM mide 16 B y el layout void
en arena sigue 12 B como x86; ctl arma 16 B en
pila y espera compacta 16->12 desde un mmap
temporal max*16. Desde v71 timers con llave en
ARM: TIEMPO sub-ops 0..5 solo con LLAVE_TIEMPO,
semantica exacta x86 ahora/duerme/crea/arma/
lee/cierra y timerfd vigilable con epoll v70.
Desde v72 hilos con llave en ARM: HILO sub-ops
0..7 solo con LLAVE_HILO, semantica exacta x86
lanza clone/espera futex/salida/atomicos
ldxr-stxr/futex/barrera dmb ish, EXIT y caida
exit_group con HILO. Desde v73 SIMD VEC en
ARM con NEON: VEC sub-ops 0..15, registro
vec 32 B en par q bajo/alto, semantica
exacta x86 y paquete invalido exit 9 sin
salida; backend general subio a 8192
instrucciones. Desde v74 ARCHIVO por nombre
con llave en ARM: sub-ops 0..11, llaves
leer/escribir separadas por sub-op y neutras
con cualquiera, SIN_DISCO lo prohibe, ruta
confinada al cwd (absoluta, .. o symlink fuera
-18, openat2 RESOLVE_BENEATH), semantica
exacta x86 y sin ARCHIVO bytes de v73. Desde
v75 el limite de nodos del compilador ARM
subio de 32768 a 131072 con el layout de la
arena derivado de MAXN: enlaza-directo
(58103 nodos), enlaza (56418) y voidc
(32778) ya compilan en voidc-arm64 byte a
byte contra el oraculo, y el enlaza-directo
ARM emitido enlaza audita exacto en
simulador. Desde v76 hay autocompilacion
ARM en signos: eco/voidc-arm.signos es un
compilador FORMA=3 que corre en ARM64, lee
el grafo de argv[1] con llave disco, valida
magia, varints canonicos, huella y llaves
del subconjunto escalar 21..56 y emite ELF
ARM64 in-place solo tras validar todo
(rechazo exit 9 sin tocar el archivo).
gen0=voidc-arm64 lo compila a gen1 y gen1
compilando su propio grafo da gen2 byte a
byte igual a gen1; tambien compila fib,
primos, iam-general, lector y el grafo de
voidc entero byte a byte contra el oraculo.
Desde v77 ese autocompilado se amplio:
indexadas 58..62, RED=67 con LLAVE_RED
(escucha/acepta/conecta/lee/escribe/
cierra/puerto/poll/apaga/suelta y epoll
10..15, solo 127.0.0.1 en plantilla) y
ARCHIVO=71 con llaves leer/escribir
separadas por sub-op, neutras con
cualquiera, SIN_DISCO lo prohibe y ruta
confinada al cwd. gen1 compila programas
reales bordes-x/suma-x/ordena/hash/
matriz/bordes-archivo/archivo-copia/
bordes-red/bordes-epoll/red-epoll/
red-evento/red-servidor byte a byte
contra el oraculo y se compila a si
mismo gen2 == gen1. Desde v78 el
autocompilado suma VEC=63 NEON sin llave,
HILO=64 con LLAVE_HILO (LANZA/ESPERA/
SALIDA/atomicos/futex/barrera, EXIT y
caida exit_group) y TIEMPO=69 con
LLAVE_TIEMPO: ya cubre todo lo que
voidc-arm64 v75 compila en ARM. gen1
compila bordes-vec/suma-vec/matriz-vec/
suma-vec-par/bordes-hilo/contador-par/
canal/canal-mpmc/pool/suma-par/
bordes-tiempo/red-timer byte a byte
contra el oraculo y se compila a si
mismo gen2 == gen1. Desde v79 ANCHO=66
compila en ARM en gen0 y gen1: registro
ancho de 64 B en 4 q NEON (ancho r = q2r,
q2r+1, q16+2r, q17+2r; mitad baja = vec r),
DETECTA=1 siempre (NEON base + 4 q) y
obligatorio antes del primer nodo ancho
no-DETECTA como en x86, UPPER ceroa bytes
16..63, ADDQM derrama un q ajeno en pila y
lo restaura. Mezcla VEC/ANCHO: la mitad
baja se comparte, pero escritura VEC no
ceroa la mitad alta ancha, VEC UPPER no
toca q16..31 y VEC RED/ADDQM pisan la
mitad alta de ancho 0 con su scratch
q16/q17 (bytes VEC v73 intactos). gen1
compila bordes-ancho/suma-ancha/
matriz-ancha/pool-lote-ancho byte a byte
contra el oraculo y lo emitido corre
exacto en simulador; gen2 == gen1.
Desde v80 hay red externa segura minima
en x86 y desde v81 tambien en ARM gen0/
gen1, en claro en v80: EXTERNA=74 llave 75
separada de RED, destino IPv4:puerto
clavado en la llave (exactamente una,
validado en compilacion), caducidad e id
en la llave, chequeo de caducidad y
revocacion (lista fija void-externa.revoca
del cwd, fail-closed) antes de conectar/
leer/escribir, y recibo de 64 B escrito
por la plantilla con intencion/destino/
huella/resultado/instante/FNV-1a64. TCP
en claro: sin cifrado ni autenticacion
del par. El enlazador no la deja esconder
en modulos. En ARM el destino/caducidad/
id/huella van como inmediatos movz/movk
fijos en la plantilla, parcheados por
gen0/gen1 desde la llave del grafo.
Desde v82 el recibo EXTERNA de 64 B se firma
con autenticidad real: eco/firma-externa exige
recibo VOIDEXT1 exacto (magia, intencion=1,
FNV de forma), calcula SHA-256 en signos y
firma RSA-2048 PKCS#1 v1.5 con la clave privada
leida de archivo confinado al cwd en corrida
(nunca en grafo ni catalogo); salida recibo 64 B
+ firma 256 B = 320 B, sin modulo en el archivo.
eco/verifica-externa fija la clave publica en el
grafo y rechaza recibo alterado (aun con FNV
rehecho), firma alterada, otra llave y truncado.
Firmar es posterior al recibo: no es TLS ni
autentica el par TCP, y la custodia de la clave
privada es del operador.
Desde v83 los mismos signos de firma compilan
en ARM gen0/gen1 (firma-externa-arm64 38964 B,
verifica-externa-arm64 18148 B, copias en
prueba-termux): recibo sintetico y recibo real
del programa externa ARM firmados y verificados
en simulador AArch64 byte a byte contra
hashlib+pow y OpenSSL, cruce ARM->x86 aceptado,
mutaciones y otra llave rechazadas, sin llaves
no compila en gen0/gen1, punto fijo intacto.
Simulador no es Termux: ARM nativo por medir.
Desde v84 hay cliente TLS 1.3 real en
signos (eco/tls-cliente, x86): X25519 +
ChaCha20-Poly1305 + SHA-256, destino
127.0.0.1:18443 clavado en llave EXTERNA
id 84 con caducidad y revocacion, pin
SHA-256 del SPKI y modulo RSA-2048 fijados
en el grafo, CertificateVerify RSA-PSS y
Finished verificados en void, eco cifrado
contra OpenSSL local. Limites: un suite,
un grupo, una firma, certificado unico sin
cadena, sin SNI/ALPN/PSK/reanudacion/HRR
(TLS en ARM desde v86, servidor en v89).
Desde v85 AZAR=76 pide azar al kernel con
llave 77 separada (minimo privilegio) y
SIN_AZAR=78 lo prohibe: getrandom(buf,
largo,0) una syscall, flags clavados en 0,
bytes o -errno en el destino, parcial
visible; sin llave no compila en x86 ni en
ARM gen0/gen1 (278 aarch64). El cliente TLS
ya no usa archivo de azar ni disco.leer:
llena 64 B del kernel por corrida (random
y efimera frescos, sin reuso del operador),
pin SPKI y revocacion EXTERNA intactos.
Desde v86 los mismos signos del cliente
TLS compilan en ARM gen0/gen1 byte a byte
contra el oraculo: eco/tls-cliente-arm64
216204 B e_machine=183, copia en
prueba-termux, eco cifrado contra OpenSSL
local en simulador AArch64, revocacion
1002, sin lista 1003 y pin SPKI 2001 con
certificado distinto; sin llaves, con
SIN_AZAR/SIN_DISCO o huella alterada no
compila en gen0/gen1. Sin signos nuevos:
es alcance ARM de los de v84/v85.
Desde v87 hay DNS con llave sobre EXTERNA
sin op nuevo (eco/dns-cliente): nombre
example.com y resolver 127.0.0.1:18053
clavados en signos/llave id 87, DNS sobre
TCP con prefijo de 2 B, TXID fresco de AZAR
por corrida, validacion en signos de TXID
exacto, QR, rcode, qdcount, eco de pregunta
byte a byte y parseo de respuestas con
compresion segura (puntero solo a destino
menor que su offset y dentro del mensaje,
sin bucles), solo A/IN/rdlen 4 cuenta,
salida 1 <n> <ip_u32...> o 0 <codigo>
1001-1003/3001-3005, sin disco propio.
Compila x86 y ARM gen0/gen1 byte a byte
contra el oraculo, copia dns-cliente-arm64
en prueba-termux. Limites: TCP no UDP, sin
DNSSEC/DoT/DoH, un nombre y un resolver
clavados, A no AAAA, respuesta <=16384 B.
Desde v88 hay DNS AAAA con llave sobre
EXTERNA sin op nuevo (eco/dns-aaaa): mismo
nombre example.com y resolver 127.0.0.1:18053
clavados, llave id 88 separada de la de A,
qtype 28, TXID fresco de AZAR, la misma
validacion y compresion segura de v87,
solo AAAA/IN cuenta y AAAA/IN con rdlen
distinto de 16 sale 3003 en vez de saltarse;
salida 1 <n> <hi> <lo>... con hi/lo u64
big-endian por direccion, IPv6 exacta
(hi<<64)|lo, sin AAAA 3004, maximo 512.
Compila x86 y ARM gen0/gen1 byte a byte
contra el oraculo, copia dns-aaaa-arm64 en
prueba-termux. Limites: el resolver sigue
IPv4 clavado (sin EXTERNA IPv6 todavia),
TCP no UDP, sin DNSSEC/DoT/DoH, un nombre
y un resolver clavados, respuesta <=16384 B.
Desde v89 hay servidor TLS 1.3 real en
signos (eco/tls-servidor): escucha solo
127.0.0.1 en puerto efimero con llave RED,
imprime el puerto y acepta un cliente;
mismo alcance minimo del cliente (un suite
ChaCha20-Poly1305, X25519, firma
rsa_pss_rsae_sha256), ClientHello parseado
entero en signos, certificado unico
RSA-2048 en el grafo y clave privada leida
en corrida de tls-clave.pem en el cwd con
archivo.leer (PEM PKCS#8/PKCS#1 decodificado
en signos, modulo contra el fijado, firma
PSS con sal fresca de AZAR autoverificada
con e=65537 antes del vuelo; clave ausente,
mala u otra sale 0 2011 sin escuchar o sin
vuelo). Eco cifrado contra OpenSSL/Python
ssl verificando el certificado, contra el
cliente void y contra oraculo crudo que
verifica PSS/Finished y muta Finished/tag/
ClientHello (2003/2004/2005). Compila x86
145107 B y ARM gen0/gen1 byte a byte
contra el oraculo, eco/tls-servidor-arm64
275872 B e_machine=183, copia en
prueba-termux, eco en simulador. Limites:
un cliente por corrida, solo localhost,
sin SNI/ALPN/PSK/reanudacion/HRR/KeyUpdate,
certificado unico incrustado (rotar exige
recompilar), clave en disco 0600 no HSM,
registros <=8192 B y eco total <=1 MiB.
Honesto: sin GPU en el idioma; las llaves
privadas viven en disco local 0600, no en
un HSM; ARM medido en simulador, no en
Termux nativo. Recibo en RECIBO.md v89,
verificacion en `eco/verifica_v89.py`.
Desde v90 hay red externa IPv6 con llave:
EXTERNA6=79 y llave en dos nodos 80/81
(direccion 128 bits hi/lo big-endian +
puerto/caducidad/id), destino clavado en
la llave nunca en registros, misma lista
void-externa.revoca fail-closed y recibo
versionado VOIDEXT2 de 96 B con FNV, sin
tocar el VOIDEXT1 IPv4 de v80. Sin
unspecified/multicast/link-site-local sin
scope ni IPv4-mapeada/compatible; loopback
::1 permitido clavado exacto. Eco real
::1 en x86 partera/voidc-auto y ARM
gen0/gen1 byte a byte contra el oraculo,
ejemplos/externa6 y eco/externa6-arm64
con copia en prueba-termux. Limites: TCP
claro sin TLS (el TLS sigue IPv4), un
destino por llave, sin scope_id, recibo
FNV no firma criptografica, ARM medido en
simulador no Termux nativo. Recibo en
RECIBO.md v90, verificacion en
`eco/verifica_v90.py`.
Desde v91 el cliente TLS 1.3 tambien habla
sobre IPv6 (eco/tls-cliente6): mismos signos
TLS de v84/v85, transporte EXTERNA6 con
destino ::1:18446/caducidad/id 91 clavados en
la llave en dos nodos, pin SPKI y modulo
fijados, azar fresco del kernel y recibo
VOIDEXT2 impreso pa' verificar FNV fuera;
eco cifrado contra OpenSSL en ::1 en x86 y
ARM gen0/gen1 byte a byte contra el oraculo,
copia tls-cliente6-arm64 en prueba-termux.
El cliente IPv4 queda byte a byte intacto.
Limites: un destino clavado, certificado
unico sin cadena/SNI/ALPN/PSK/HRR, servidor
TLS sigue solo 127.0.0.1, ARM en simulador
no Termux nativo. Recibo en RECIBO.md v91,
verificacion en `eco/verifica_v91.py`.
Desde v92 hay producto IAM usable en signos
sin op nuevo (eco/iam-centinela): lee el
archivo binario de usuarios de argv[1] con
llave disco.leer (cabecera VOID-IAM v1 y
registros u64 id/riesgo/activo/privilegio/
dias_inactivo/sesiones, ids crecientes,
n<=100000), propone desactivar inactivos
peligrosos, bajar privilegio excesivo y
revocar sesiones (incluidas las de cuentas
ya inactivas) con motivo por propuesta, y
solo ejecuta simulado si iam-aprueba.txt en
el cwd trae el token decimal exacto de la
huella FNV de esa propuesta (nodo
humano.aprueba, SIN_RED_ENVIAR y SIN_AZAR
declarados); sin token o con token de otra
propuesta sale veto exit 7 con ejecutadas=0
y no toca iam-recibo.bin, y con token exacto
escribe el recibo binario con FNV
recalculable fuera. Compila x86 y ARM
gen0/gen1 byte a byte contra el oraculo,
copia iam-centinela-arm64 en prueba-termux.
Limites: ejecucion simulada, nada real se
revoca; el token es compuerta humana ligada
a la propuesta, no firma ni identidad; el
export tiene que venir ordenado por id y en
el formato binario documentado. Recibo en
RECIBO.md v92, verificacion en
`eco/verifica_v92.py`.
Desde v93 el producto IAM acepta entrada
humana (eco/iam-csv): CSV estricto de
argv[1] con llave disco.leer, cabecera
exacta id,nombre,riesgo,activo,privilegio,
dias_inactivo,sesiones, numeros canonicos,
ids crecientes, n<=100000 y nombre seguro
1..32 [A-Za-z0-9._-] que empieza/termina
alfanumerico y sin .. (sin comillas,
espacios ni formula). Mismas reglas v92;
cada propuesta sale (id, accion, motivo,
fnv_nombre) y el token/recibo ligan el
nombre exacto por huella: cambiar un
nombre invalida la aprobacion. Solo
ejecuta simulado si iam-csv-aprueba.txt en
el cwd trae el token exacto; sin token,
veto exit 7 y no toca iam-csv-recibo.bin.
Compila x86 y ARM gen0/gen1 byte a byte
contra el oraculo, copia iam-csv-arm64 en
prueba-termux. Limites: ejecucion
simulada, nada real se revoca; PRINT solo
imprime numeros (el nombre va por huella,
se cruza por id contra el CSV); CSV
estricto sin comillas ni nombres con
espacios/acentos. Recibo en RECIBO.md
v93, verificacion en `eco/verifica_v93.py`.
Desde v94 el recibo IAM se firma con
autenticidad real (eco/firma-iam y
eco/verifica-iam): firma-iam valida en
signos la forma VOID-IAC exacta (version,
propuestas<=100000, largo, ids crecientes,
accion/motivo/simulado y FNV) y firma
SHA-256 RSA-2048 PKCS#1 v1.5 con la clave
privada leida de archivo confinado al cwd
(nunca en grafo ni catalogo); salida
recibo + firma 256 B. verifica-iam fija la
clave publica en el grafo y rechaza recibo
alterado aun con FNV rehecho, firma
alterada, otra llave y truncado. Compila
x86 y ARM gen0/gen1 byte a byte contra el
oraculo, copias en prueba-termux. Limites:
la firma prueba quien firmo ese recibo
exacto, no que la ejecucion simulada haya
revocado nada real ni identidad de quien
aprobo el token; custodia de la privada
del operador, sin HSM. Recibo en RECIBO.md
v94, verificacion en `eco/verifica_v94.py`.
Desde v95 hay servidor TLS 1.3 IPv6 en
signos (eco/tls-servidor6) sobre la
capacidad nueva RED6=82 con llave
red6=83: escucha solo ::1 en puerto
efimero (sockaddr_in6 y IPV6_V6ONLY en la
plantilla, la direccion no viaja en el
grafo ni se expresa otra), sub-ops solo
servidor escucha/acepta/lee/escribe/
cierra/puerto/apaga/suelta con el paquete
de RED; conecta, espera/poll y epoll no
existen en RED6 y su paquete no compila.
Sin llave red6 no compila y
SIN_RED_ENVIAR lo prohibe aunque haya
llave, en semilla, voidc-auto x86 y ARM
gen0/gen1 byte a byte contra el oraculo.
El servidor es el de v89 espejo nodo a
nodo (mismo alcance minimo, certificado
publico en el grafo, clave privada del
cwd con archivo.leer, eco hasta
close_notify, un cliente por corrida);
ejemplos/red6-servidor prueba el eco TCP
claro ::1 sin TLS. Eco cifrado contra
OpenSSL/Python ssl en ::1, contra el
cliente void tls-cliente6 y en ARM
simulado, copias tls-servidor6-arm64 y
red6-servidor-arm64 en prueba-termux.
Limites: solo ::1, no acepta IPv4 ni es
servidor publico; el certificado de
catalogo tiene SAN solo 127.0.0.1, en ::1
se verifica la cadena pero no el nombre;
sin SNI/ALPN/PSK/reanudacion/HRR/
KeyUpdate, clave en disco 0600 no HSM,
ARM en simulador no Termux nativo.
Recibo en RECIBO.md v95, verificacion en
`eco/verifica_v95.py`.
Desde v96 la aprobacion IAM es firma real
(eco/aprueba-iam y eco/iam-csv-firmado):
iam-csv-firmado, sucesor de iam-csv con el
mismo CSV/reglas/recibo, en veto escribe la
propuesta canonica VOID-AIP exacta y solo
ejecuta simulado si iam-csv-aprueba.bin trae
esa propuesta + firma RSA-2048/SHA-256 del
aprobador verificada en signos contra la
publica fijada en el grafo; aprueba-iam
valida la forma exacta antes de firmar con
la privada leida del cwd (nunca en grafo ni
catalogo). Sin firma, firma de otra
propuesta, otra llave o el token txt v93:
veto exit 7 y recibo intacto. Compila x86 y
ARM gen0/gen1 byte a byte contra el oraculo,
copias en prueba-termux. Limites: ejecucion
simulada, nada real se revoca en un IdP; la
firma prueba la llave del aprobador sobre
esa propuesta, sin nonce/expiracion (replay
de la misma propuesta posible) ni HSM; ARM
en simulador no Termux nativo. Recibo en
RECIBO.md v96, verificacion en
`eco/verifica_v96.py`.
Desde v97 la aprobacion IAM es efimera y
de un solo uso (eco/iam-efimero, eco/
aprueba-efimero y eco/revoca-efimero): el
veto emite reto VOID-AI2 con nonce de 128
bits de AZAR y ventana exacta de 300000 ms
de reloj monotonico (TIEMPO), el estado
VOID-AIE del cwd marca pendiente/consumida/
revocada y consumir, revocar o vencer rota
a reto fresco, asi la misma aprobacion
firmada no ejecuta dos veces ni fuera de
ventana; aprueba-efimero no firma vencida
ni futura y la revocacion VOID-AIR firmada
se verifica en signos ligada a nonce/
ventana/token/huella del reto exacto.
Compila x86 y ARM gen0/gen1 byte a byte
contra el oraculo, copias en prueba-termux.
Limites: ejecucion simulada, nada real en
un IdP; el estado vive en archivos del cwd
y restaurar una foto vieja del cwd entero
resucita el replay, borrar la revocacion
antes de que el ejecutor la vea la pierde,
reloj monotonico sin hora de pared y clave
privada en archivo local sin HSM; ARM en
simulador no Termux nativo. Recibo en
RECIBO.md v97, verificacion en
`eco/verifica_v97.py`.
Desde v98 el IAM toca un IdP local real
(eco/idp-local y eco/iam-idp): el servidor
escucha solo 127.0.0.1 con llave RED,
mantiene directorio de usuarios/sesiones
y estado VOID-IDE firmado persistente que
verifica al arrancar sin caer a la semilla,
emite el reto efimero v97 y solo aplica de
verdad (sesiones a 0, privilegio a 1 o
desactivar) con aprobacion firmada vigente
de un solo uso consumida en el servidor
antes de responder; sin aprobacion veta y
replay, revocacion y expiracion rechazan
en el servidor, no en archivos del cliente.
El cliente propone desde el CSV estricto
v93 y solo escribe recibo VOID-IDR o foto
VOID-IDS tras verificar la firma del IdP,
llave distinta de la del aprobador, contra
la publica fijada en su grafo. Compila x86
y ARM gen0/gen1 byte a byte contra el
oraculo, copias en prueba-termux. Limites:
maximo 10000 usuarios, una conexion a la
vez y conexiones acotadas por config, TCP
local en claro sin TLS (la firma autentica,
no cifra), privada del IdP en archivo
local 0600 sin HSM, escritura de estado no
atomica (crash a mitad corrompe y el
arranque siguiente falla cerrado), reloj
monotonico y ARM en simulador con sockets
del host, no Termux nativo. Recibo en
RECIBO.md v98, verificacion en
`eco/verifica_v98.py`.
Desde v99 el IdP viaja sobre TLS 1.3
(eco/idp-tls y eco/iam-idp-tls): el mismo
directorio, estado VOID-IDE firmado, reto
efimero v97, aprobacion/revocacion firmada
y recibo VOID-IDR/foto VOID-IDS v98, con la
peticion/respuesta exacta fragmentada en
registros de aplicacion de hasta 4000 B.
El cliente clava 127.0.0.1:18447 id 99 en
la llave EXTERNA con revocacion
fail-closed y pin SPKI/modulo del
certificado; el servidor escucha solo
127.0.0.1 con llave RED en el puerto de
config y lee su clave TLS PEM del cwd,
validada contra el modulo fijado. Error
TLS por conexion cuenta veto sin tumbar
el servidor ni cambiar estado; en el
cliente sale 0 <codigo TLS> exit 9 con
recibo intacto. Interop OpenSSL en ambas
direcciones. Compila x86 y ARM gen0/gen1
byte a byte contra el oraculo, copias en
prueba-termux. Limites: un suite/grupo/
firma, certificado unico sin cadena/SNI/
ALPN/PSK/HRR/KeyUpdate, maximo 10000
usuarios, una conexion a la vez y
conexiones acotadas por config, privadas
en archivo local 0600 sin HSM, estado no
atomico, reloj monotonico y ARM en
simulador con sockets del host, no Termux
nativo. Recibo en RECIBO.md v99,
verificacion en `eco/verifica_v99.py`.
Desde v102 el IdP TLS tambien corre en
paralelo (eco/idp-tls-par): pool de
obreros 1..8 con llave hilo aceptando
sobre el mismo 127.0.0.1, replica privada
de arena por obrero, handshake y proceso
IAM/RSA en paralelo, foto seqlock del
estado canonico y confirmacion optimista
con reintento si la version cambio; la
aprobacion de un solo uso se consume una
sola vez bajo contencion y la persistencia
firmada se escribe dentro del candado
antes de responder. Compila x86 y ARM
gen0/gen1 byte a byte contra el oraculo,
copia en prueba-termux. Limites: replica
de arena por obrero, foto de estado por
peticion, reintentos bajo contencion de
mutaciones y los limites TLS de v99.
Recibo en RECIBO.md v102, verificacion en
`eco/verifica_v102.py`.
Desde v103 el IdP TLS en paralelo tambien
corre sobre IPv6 (eco/idp-tls-par6 y
eco/iam-idp-tls6): el servidor escucha
solo ::1 con RED6 y llave red6 (V6ONLY,
no acepta IPv4) y el cliente clava
::1:18449 id 103 en la llave EXTERNA6
en dos nodos con la misma revocacion
fail-closed y pin SPKI. Mismo pool de
obreros, foto seqlock, confirmacion
optimista y protocolo VOID-IDQ/VOID-IDP.
Compila x86 y ARM gen0/gen1 byte a byte
contra el oraculo, copias en
prueba-termux. Limites: solo ::1, no
dual-stack ni servidor publico,
certificado con SAN solo 127.0.0.1 (el
pin manda), replica de arena por obrero,
reintentos bajo contencion y los limites
TLS de v99. Recibo en RECIBO.md v103,
verificacion en `eco/verifica_v103.py`.
Desde v104 el certificado rota sin
recompilar (eco/tls-servidor-rota y
eco/tls-cliente-rota): el servidor lee
tls-cert-rota.pem y tls-clave-rota.pem del
cwd con archivo.leer, extrae el modulo del
SPKI en signos y solo escucha en
127.0.0.1:18451 si la clave calza con el
certificado; el cliente lee pin SPKI y
modulo de tls-pin-rota.txt (VOID-PIN1
exacto) del cwd y valida antes de conectar
al destino clavado id 104 con revocacion
fail-closed. Pin viejo contra cert rotado
rechaza 2001 y pin nuevo acepta con el
mismo ELF; cert/clave que no coinciden
sale 2011 sin escuchar y pin/cert malo o
ausente sale 2012/2013 sin conectar ni
escuchar. Compila x86 y ARM gen0/gen1 byte
a byte contra el oraculo, copias en
prueba-termux. Limites: rotar exige
reiniciar el proceso, sin recarga en
caliente ni doble pin de transicion, un
certificado RSA-2048 sin cadena, privada
en archivo local 0600 sin HSM y los limites
TLS de v84/v89. Recibo en RECIBO.md v104,
verificacion en `eco/verifica_v104.py`.
Desde v105 hay doble pin de transicion
(eco/tls-cliente-doble y
eco/tls-servidor-doble): el cliente lee
dos pares pin SPKI/modulo de
tls-pin-doble.txt (VOID-PIN2 exacto,
1166 B) del cwd con archivo.leer, valida
ambos antes de conectar al destino clavado
127.0.0.1:18452 id 105 con revocacion
fail-closed y acepta cualquiera de los dos
certificados copiando el modulo elegido a
N_B; un tercer cert rechaza 2001 sin
aplicacion y archivo malo/ausente/
duplicado sale 2012 sin conectar. El
servidor es el rota v104 en puerto 18452
con los mismos cert/clave del cwd: rotar
A->B ya no corta al cliente ni exige
recompilar, mismo ELF acepta A y B.
Compila x86 y ARM gen0/gen1 byte a byte
contra el oraculo, copias en
prueba-termux. Limites: reiniciar pa' leer
archivos, sin recarga en caliente, ventana
de confianza doble hasta retirar el pin
viejo, un certificado RSA-2048 sin cadena
y los limites TLS de v84/v89. Recibo en
RECIBO.md v105, verificacion en
`eco/verifica_v105.py`.

Desde v106 la rotacion con doble pin llega
al IdP TLS (eco/idp-tls-rota y
eco/iam-idp-tls-doble): el servidor en
paralelo lee certificado y clave TLS de
rutas de config y los valida en signos
antes de escuchar (cert malo 2013, clave
que no calza 2011) y el cliente lee el
doble pin VOID-PIN2 del cwd antes de
conectar a 127.0.0.1:18453 id 106 (malo
2012 sin conectar, tercero 2001). El IdP
rota A->B sin corte de cliente ni
recompilar, con pool, aprobacion de un
solo uso y recibo firmado de v102.
Compila x86 y ARM gen0/gen1 byte a byte
contra el oraculo, copias en
prueba-termux. Limites: reiniciar pa'
rotar, sin recarga en caliente, ventana
de confianza doble hasta retirar el pin
viejo y los limites TLS de v99. Recibo en
RECIBO.md v106, verificacion en
`eco/verifica_v106.py`.

Desde v107 la rotacion con doble pin
tambien corre en el IdP TLS IPv6
(eco/idp-tls-rota6 y
eco/iam-idp-tls-doble6): el servidor en
paralelo escucha solo ::1 con RED6 y
llave red6 (V6ONLY, no acepta IPv4), lee
certificado y clave TLS de rutas de
config y los valida en signos antes de
escuchar (cert malo 2013, clave que no
calza 2011) y el cliente clava
::1:18454 id 107 en la llave EXTERNA6
en dos nodos con revocacion fail-closed
y lee el doble pin VOID-PIN2 del cwd
antes de conectar (malo 2012 sin
conectar, tercero/cruzado 2001). El IdP
IPv6 rota A->B sin corte de cliente ni
recompilar, con pool, aprobacion de un
solo uso y recibo firmado de v102/v103.
Compila x86 y ARM gen0/gen1 byte a byte
contra el oraculo, copias en
prueba-termux. Limites: reiniciar pa'
rotar, sin recarga en caliente, ventana
de confianza doble hasta retirar el pin
viejo, solo ::1 (no dual-stack ni
publico) y los limites TLS de v99.
Recibo en RECIBO.md v107, verificacion
en `eco/verifica_v107.py`.

Desde v108 el IdP TLS recarga el
certificado en caliente
(eco/idp-tls-caliente y
eco/iam-idp-tls-caliente): cada obrero
relee y valida cert+clave TLS de las
rutas de config en signos antes de cada
handshake, en su replica privada; rotar
A->B es reemplazar los archivos, sin
reiniciar ni recompilar, y un cert/clave
malo a mitad de corrida cierra solo esa
conexion fail-closed contando veto
mientras el pool sigue. Al arrancar
valida antes de escuchar (2013/2011).
El cliente doble pin clava
127.0.0.1:18455 id 108. Compila x86 y
ARM gen0/gen1 byte a byte contra el
oraculo, copias en prueba-termux.
Limites: recarga por conexion (no empuje
ni SIGHUP), ventana de confianza doble
hasta retirar el pin viejo, reemplazo
cert+clave no atomico puede vetar en el
interin y los limites TLS de v99.
Recibo en RECIBO.md v108, verificacion
en `eco/verifica_v108.py`.

Desde v109 la recarga en caliente tambien
corre en el IdP TLS IPv6
(eco/idp-tls-caliente6 y
eco/iam-idp-tls-caliente6): el servidor en
paralelo escucha solo ::1 con RED6 y
llave red6 (V6ONLY, no acepta IPv4) y cada
obrero relee y valida cert+clave TLS de
las rutas de config en signos antes de
cada handshake, en su replica privada;
rotar A->B es reemplazar los archivos, sin
reiniciar ni recompilar, y un cert/clave
malo a mitad de corrida cierra solo esa
conexion fail-closed contando veto
mientras el pool sigue. Al arrancar
valida antes de escuchar (2013/2011).
El cliente doble pin clava ::1:18456
id 109 en la llave EXTERNA6 en dos nodos
con revocacion fail-closed. Compila x86 y
ARM gen0/gen1 byte a byte contra el
oraculo, copias en prueba-termux.
Limites: recarga por conexion (no empuje
ni SIGHUP), ventana de confianza doble
hasta retirar el pin viejo, reemplazo
cert+clave no atomico puede vetar en el
interin, solo ::1 puerto fijo 18456 (no
dual-stack ni publico) y los limites TLS
de v99. Recibo en RECIBO.md v109,
verificacion en `eco/verifica_v109.py`.

Desde v110 el pin viejo se retira solo
(eco/iam-idp-tls-retira6): cliente doble
pin contra el IdP caliente6 v109 con
destino ::1:18456 id 110 en la llave
EXTERNA6 en dos nodos con revocacion
fail-closed. Lee tls-pin-doble.txt del
cwd en VOID-PIN2 de 1166 B (par1 viejo,
par2 nuevo, el orden es el contrato) o
VOID-PIN1 de 588 B ya retirado, validado
antes de conectar (malo 2012). Solo si
el handshake entero calza con el par2
nuevo reescribe el mismo archivo como
VOID-PIN1 con solo el nuevo antes de la
aplicacion: trunca, escribe, fsync,
cierra y relee byte a byte; si falla
sale 2014 sin aplicacion. Con par1
viejo, tercero/cruzado 2001 o
revocacion el archivo queda intacto, y
ya en VOID-PIN1 el cert viejo rechaza
2001 y no se reescribe nada. Compila
x86 y ARM gen0/gen1 byte a byte contra
el oraculo, copia en prueba-termux.
Limites: sin rename un corte a mitad de
reescritura deja archivo rasgado que
rechaza 2012 (fail-closed, redistribuir
el pin), solo ::1 puerto fijo 18456,
limites TLS de v99. Recibo en
RECIBO.md v110, verificacion en
`eco/verifica_v110.py`.

Desde v111 el kernel GPU tiene llave de
lanzamiento verificable (eco/gpu-lanza):
valida la misma especificacion VOID-GPU
de argv[1] que gpu-ptx con disco.leer y
solo con el token humano exacto en
gpu-aprueba.txt del cwd (decimal de la
huella FNV-1a64 de los 56 B de la spec,
archivo.leer confinado, HUMANO_APRUEBA
declarado) calcula grid=ceil(n/bloque)
y escribe kernel.lanza, recibo binario
VOID-GL1 de 72 B con magia, version, op,
n, bloque, grid, a, huella y FNV, con
archivo.escribir confinado y fsync. Sin
token o con token de otra spec, veto
exit 7 sin tocar kernel.lanza. Compila
x86 y ARM gen0/gen1 byte a byte contra
el oraculo, copia en prueba-termux.
Limites: no hay GPU ni driver, nada se
lanza de verdad y el token FNV no es
firma ni identidad (quien escribe el
cwd aprueba); el lanzamiento real pide
una maquina con GPU que verifique este
recibo antes de lanzar. Recibo en
RECIBO.md v111, verificacion en
`eco/verifica_v111.py`.

Desde v112 la aprobacion GPU es firmada
RSA (eco/aprueba-gpu y
eco/gpu-lanza-firmado): la compuerta
recalcula la propuesta VOID-GL1 exacta
desde la spec y solo escribe kernel.lanza
con gpu-aprueba.bin = propuesta 72 B +
firma RSA-2048/SHA-256 256 B verificada
en signos contra la publica fijada en el
grafo. Sin firma, firma de otra spec,
otra llave o el token txt de v111: veto
exit 7, kernel.lanza intacto y propuesta
escrita en gpu-propuesta.bin pa' que el
aprobador la firme con aprueba-gpu
(privada del cwd, nunca en grafo).
Compila x86 y ARM gen0/gen1 byte a byte
contra el oraculo, copias en
prueba-termux. Limites: sin GPU ni
driver nada se lanza de verdad, sin
nonce ni expiracion la misma aprobacion
relanza la misma spec, privada local sin
HSM, ARM simulador. Recibo en
RECIBO.md v112, verificacion en
`eco/verifica_v112.py`.

Desde v113 la aprobacion GPU es efimera
anti-replay (eco/gpu-lanza-efimero,
eco/aprueba-gpu-efimero y
eco/revoca-gpu-efimero): la compuerta
emite reto VOID-GL2 de 104 B con nonce
128 bits de AZAR y ventana monotonica
exacta 300000 ms con TIEMPO, estado
VOID-GLE pendiente/consumida/revocada en
el cwd que rota el reto al consumir,
revocar o vencer y mata el replay de la
misma aprobacion; aprueba-gpu-efimero no
firma vencida ni futura y revoca-gpu-
efimero firma el registro VOID-GLR
ligado a nonce/ventana/huellas, ambas
firmas RSA-2048/SHA-256 verificadas en
signos con publica fijada antes de
escribir kernel.lanza VOID-GL1. Compila
x86 y ARM gen0/gen1 byte a byte contra
el oraculo, copias en prueba-termux.
Limites: sin GPU ni driver nada se lanza
de verdad, el estado vive en archivos
del cwd (restaurar una foto vieja del
cwd entero resucita el replay), privada
local sin HSM, ARM simulador. Recibo en
RECIBO.md v113, verificacion en
`eco/verifica_v113.py`.

Desde v114 la spec GPU es v2 f32
(eco/gpu2-ptx y eco/gpu2-spirv): VOID-GPU
version 2 de 72 B con op 5..8 elementwise
f32 (suma, saxpy fma, relu, escala; a bits
f32 finito), op 9 matmul f32 MxK por KxN
fila-mayor y op 10/11 reducciones suma/max
f32 con arbol en memoria compartida y
barreras, mismo orden en PTX sm_80 y
SPIR-V 1.3. Validacion entera en signos,
error 5001/5002 sin tocar kernel.ptx/.spv.
Compila x86 y ARM gen0/gen1 byte a byte
contra el oraculo, copias en
prueba-termux. Limites: sin GPU, driver,
ptxas ni spirv-val nada se ejecuta ni se
valida con herramienta oficial; matmul sin
tiling, entradas finitas por contrato y la
compuerta v111-v113 sigue solo v1. Recibo
en RECIBO.md v114, verificacion en
`eco/verifica_v114.py`.

Desde v115 la spec GPU v2 f32 tiene
compuerta de aprobacion efimera anti-replay
(eco/gpu2-lanza-efimero,
eco/aprueba-gpu2-efimero y
eco/revoca-gpu2-efimero): reto VOID-G2P de
120 B con nonce 128 bits de AZAR y ventana
monotonica exacta 300000 ms con TIEMPO,
estado VOID-G2E pendiente/consumida/revocada
en el cwd que rota al consumir, revocar o
vencer y mata el replay; firmas RSA-2048/
SHA-256 verificadas en signos con publica
fijada y recibo VOID-G2L de 88 B en
kernel2.lanza solo tras consumir, una
aprobacion v1 nunca calza en la compuerta v2
ni al reves. Compila x86 y ARM gen0/gen1
byte a byte contra el oraculo, copias en
prueba-termux. Limites: sin GPU ni driver
nada se lanza de verdad, el estado vive en
archivos del cwd, privada local sin HSM, ARM
simulador. Recibo en RECIBO.md v115,
verificacion en `eco/verifica_v115.py`.

Desde v116 la spec GPU es v3 tiling matmul
f16/bf16 (eco/gpu3-ptx): VOID-GPU version 3
de 72 B con op 12 matmul f16 y op 13 matmul
bf16 C=A*B MxK por KxN fila-mayor, entradas
de 16 bits y salida f32, M/N/K 1..4096 con
trabajo acotado y bloque 256 exacto. PTX
sm_80 tiling 16x16: bloque 16x16, grid
ceil(N/16) por ceil(M/16), tiles sA/sB en
memoria compartida con relleno cero y
bar.sync por tile, conversion exacta a f32
(cvt.f32.f16 y corrimiento bf16 de 16 bits)
y acumulador f32 fma.rn en k ascendente.
Validacion entera en signos, error 5001/5002
sin tocar kernel.ptx. Compila x86 y ARM
gen0/gen1 byte a byte contra el oraculo,
copias en prueba-termux. Limites: sin GPU,
driver ni ptxas nada se ejecuta ni se valida
con herramienta oficial; entradas finitas por
contrato, la compuerta v111-v115 sigue solo
v1/v2 y SPIR-V v3 queda pendiente. Recibo en
RECIBO.md v116, verificacion en
`eco/verifica_v116.py`.

Desde v117 la spec GPU v3 tiene SPIR-V y
compuerta de aprobacion efimera anti-replay
(eco/gpu3-spirv, eco/gpu3-lanza-efimero,
eco/aprueba-gpu3-efimero y
eco/revoca-gpu3-efimero): SPIR-V 1.3
tiling 16x16 con entradas u32 empaquetadas
dos f16/bf16 por palabra, tiles f32 en
memoria Workgroup y barreras; reto
VOID-G3P de 120 B, estado VOID-G3E que rota
al consumir/revocar/vencer, firmas RSA-2048/
SHA-256 en signos y recibo VOID-G3L en
kernel3.lanza solo tras consumir. Compila
x86 y ARM gen0/gen1 byte a byte contra el
oraculo, copias en prueba-termux. Limites:
sin GPU, driver ni spirv-val nada se
ejecuta ni se valida con herramienta
oficial, entradas finitas por contrato,
estado en archivos del cwd, privada local
sin HSM, ARM simulador. Recibo en
RECIBO.md v117, verificacion en
`eco/verifica_v117.py`.

Desde v118 hay kit pa' IA externa en ia/:
especificacion ligera, objetivos sin
soluciones, plantilla, ejemplos verificados
y void_ia.py (valida sin ejecutar, huella,
arregla-huella, compila cadena real, corre
con recibo JSON). Sin op nuevo ni programa
de catalogo nuevo: catalogo sigue 130
programas y 9205655 B de v117. Limites: la
herramienta revisa la superficie externa;
el compilador en void es la autoridad final,
compila/corre x86 en este kit. Recibo en
RECIBO.md v118, verificacion en
`eco/verifica_v118.py`.

Desde v119 hay benchmark reproducible en
bench/: tareas equivalentes fib(25), criba
10M, IAM LCG 10M y JSON 50000 objetos
{id,riesgo,activo} con salida exacta igual
en void, Python y WASM (C con clang wasm32
-O2 en Node, no void a WASM: ese backend
no existe). bench/json.signos 812 nodos es
escaner JSON de subconjunto con llave
disco.leer en x86 y ARM gen0/gen1/oraculo;
fuera del subconjunto exit 9 igual que el
escaner WASM, mientras Python usa json
general en C. Metodologia declarada: void
proceso entero contra Python/WASM en
proceso caliente sin arranque; serializar
JSON solo se mide en Python; representacion
1951103 B JSON contra 800000 B empaquetados
a 16 B/registro. Correccion STORE8/64
[r[a]]=r[b] en la especificacion. Sin op
nuevo ni programa de catalogo nuevo:
catalogo sigue 130 programas y 9205655 B.
Limites: una maquina, medianas, WASM gana
fib/primos/JSON y empata IAM en la corrida
registrada; no es 10x contra C en general.
Recibo en RECIBO.md v119, verificacion en
`eco/verifica_v119.py`.

Desde v120 hay seguridad hostil/fuzz
reproducible (eco/verifica_v120.py):
mutaciones deterministas con semilla
contra conversor signos, voidc-auto x86,
voidc ARM gen0/gen1, JSON bench, CSV IAM,
specs GPU v1/v2/v3 y compuerta, pin
VOID-PIN1/2, revocacion EXTERNA/6, recibo
IAM firmado, reto efimero, enlazador y
DAG; oraculo fail-closed sin salida
parcial ni tocar centinelas, sin crash ni
hang, efecto sin llave no compila. Caza y
arregla tres envolturas silenciosas:
varint VOID2 x86 canonico estricto como
ARM (punto fijo x86 nuevo 191382 B),
numero decimal del conversor signos y
numero/suma JSON bench con espejo WASM;
pasar de u64 ahora rechaza en las tres.
Sin op nuevo ni programa de catalogo
nuevo: catalogo 130 programas, cuenta
signos 9206289 B + 30 fragmentos
(52386 B), ARM 100512 B intacto. Limites:
fuzz caja negra con semillas, no auditoria
externa ni prueba formal; ARM simulador,
GPU solo emision. Recibo en RECIBO.md
v120, verificacion en
`eco/verifica_v120.py`.

Desde v121 hay canonico total de
campos ignorados (eco/verifica_v121.py):
ningun campo que el compilador ignora
lleva valor en x86, ARM gen0/gen1,
conversor signos y espejos/spec:
FORMA/HUELLA b=0, declaracion de
presencia a=b=0, PRESUPUESTO fuera de
FORMA=3, b=0 en salto/etiqueta/PRINT/
EXIT/CALL/RET/PUSH/POP, RET a=0,
VEC/ANCHO UPPER y HILO BARRERA a=0,
etiqueta <2^63; plantilla 1/2 b=0 en
todo nodo, presencia a=0, huella al
final y caza cerrada a ops 1..15; texto
signos una linea sin espacios, sin cero
a la izquierda, omision exacta y UTF-8
minimo. Fuzz semilla 121121: campo
ignorado con huella recalculada y texto
mutado nunca convierten ni compilan.
Sin op nuevo ni programa de catalogo
nuevo: catalogo 130 programas, cuenta
signos 9210979 B + 30 fragmentos
(52386 B), punto fijo x86 191999 B,
conversor 7297 B, ARM gen1==gen2==gen3
101376 B. Limites: orden/duplicada/
tardia de declaraciones, llave sin uso
y codigo inalcanzable siguen sin ser
unicos; ARM simulador, sin auditoria
externa ni GPU real. Recibo en
RECIBO.md v121, verificacion en
`eco/verifica_v121.py`.

Desde v122 hay backend WASM en signos
(eco/voidc-wasm) sin op nuevo: lee grafo
VOID2 FORMA=3 de argv[1] con disco.leer,
valida huella canonica y subconjunto
escalar (ops 21..54 e indexadas 58..62;
PRINT exige REGISTRO, ALLOC exige ARENA;
efectos disco/red/hilos/SIMD/tiempo/
archivo/externa/azar rechazan 6002 sin
tocar programa.wasm) y emite modulo sin
importaciones con memoria exportada de
1024 paginas y main () -> i32: registros
en locales i64, dispatch br_table por
nodo, PRINT amortiguado en memoria
(cuenta en 0, valores desde 4096, maximo
8192), pila/arena con chequeo en 64 MiB.
Compila x86 y ARM gen0/gen1 byte a byte
contra el oraculo, copia en prueba-termux.
Limites: subconjunto escalar, dispatch por
nodo sin optimizador (no compite con C
-O2 a WASM en bucles calientes), PRINT
amortiguado no es salida del anfitrion y
sin efectos con llave en WASM. Recibo en
RECIBO.md v122, verificacion en
`eco/verifica_v122.py`.

Desde v123 hay paquete de confianza
confianza/ sin op nuevo ni programa de
catalogo nuevo: README, MANIFIESTO.json
con sha256/tamanos de archivos clave y
valida.py solo biblioteca estandar que
sin confiar en RECIBO.md comprueba
hashes, compila fib signos->voidc-auto
y ejecuta 75025, rechaza invalido y
efecto sin llave sin tocar centinela,
verifica punto fijo x86 byte a byte y
corre la insignia IAM efimera real
(iam-efimero + aprueba-efimero: veto ->
aprobacion firmada -> ejecucion
simulada -> replay rechazado, recibo
VOID-IAC) en temporal con salida JSON.
Catalogo sigue 131 programas y 9247239 B.
Limites: manifiesto sin firma,
autenticidad exige hash por canal
aparte; ejecucion IAM simulada, estado
en el cwd, clave privada local sin HSM;
ARM en simulador. Recibo en RECIBO.md
v123, verificacion en
`eco/verifica_v123.py`.

Desde v124 el backend WASM es
estructurado por bloques basicos
(eco/voidc-wasm, 4445 nodos, 39371 B):
fuera el dispatch br_table por nodo de
v122; lideres son el nodo 0, cada LABEL
y el nodo tras salto/CALL/RET/EXIT, los
nodos del bloque van en linea como
instrucciones WASM, caer al bloque
siguiente es flujo natural gratis y solo
hay br a un loop con br_table por bloque
si el destino no es el siguiente. Mismo
subconjunto escalar FORMA=3, cero
importaciones, memoria 1024 paginas,
main () -> i32, PRINT amortiguado.
fib 26 nodos a 8 bloques (486 B), IAM
35 a 6 (408 B), primos 36 a 9 (451 B),
salida exacta en Node y estructura del
modulo validada independiente
(secciones, tipo, memoria, exports).
Bench Node caliente: fib 1.085 ms e IAM
112.409 ms contra dispatch v122
3.360/223.0 ms; WASM C -O2 v119
(0.240/36.610 ms) sigue ganando y JSON
bench queda fuera por disco.leer sin
importaciones. Catalogo sigue 131
programas y 9250350 B. Limites: bloques
basicos no es relooper ni optimizador,
ARM en simulador. Recibo en RECIBO.md
v124, verificacion en
`eco/verifica_v124.py`.

Desde v125 el paquete de confianza corre
la insignia IAM IdP TLS real junta:
eco/idp-tls solo 127.0.0.1:18447 en su cwd,
eco/iam-idp-tls sin privadas y
aprueba-efimero en otro cwd; TCP en claro
vetado, revocacion EXTERNA exit 9 sin
conectar, consulta foto VOID-IDS, veto reto
VOID-AI2, firma, ejecucion real en el
directorio del servidor, recibo VOID-IDR
752 B firmado por el IdP verificado en
valida.py, foto aplicada y replay codigo 3.
Manifiesto v125 de 18 archivos clave.
Catalogo sigue 131 programas y 9250350 B.
Limites: manifiesto sin firma, IdP semilla
en temporal solo loopback puerto fijo,
privadas locales sin HSM, ARM en simulador.
Recibo en RECIBO.md v125, verificacion en
`eco/verifica_v125.py`.

Desde v126 el manifiesto de confianza va
firmado: RSA-2048/SHA-256 PKCS#1 v1.5 en
confianza/MANIFIESTO.firma sobre VOID-MAN1
+ bytes exactos de MANIFIESTO.json, clave
dedicada con publica
eco/clave-manifiesto-publica.txt en el
manifiesto y huella fijada en valida.py,
privada fuera 0600 demo local sin HSM.
valida.py verifica la firma antes de
hashes e insignias, fail-closed, e imprime
huella de clave publica y de manifiesto
pa' contraste por canal aparte.
Manifiesto v126 de 19 archivos clave.
Catalogo sigue 131 programas y 9250350 B.
Limites: con el arbol entero de una fuente
la firma solo prueba consistencia,
autenticidad exige huella por canal
aparte; privada demo sin HSM sin
rotacion/revocacion, ARM en simulador.
Recibo en RECIBO.md v126, verificacion en
`eco/verifica_v126.py`.

Desde v127 la clave de manifiesto rota con
cadena de confianza: la huella raiz v126
sigue fijada en valida.py y esa clave quedo
revocada; confianza/ROTACION.json (epoca
monotonica desde 1) va firmado por la clave
vieja y la nueva sobre VOID-ROT1 + JSON
canonico de cada entrada,
confianza/REVOCADAS.json lista toda clave
reemplazada firmado por la vigente sobre
VOID-REV1 + bytes exactos, y el manifiesto
solo se acepta firmado por la vigente en su
epoca, antes de hashes e insignias,
fail-closed ante rotacion sin firma
vieja/nueva, epoca repetida/retroceso,
huella que no calza, clave revocada y
manifiesto firmado por la clave vieja.
Comando: valida.py --rota-clave-manifiesto
con la clave nueva en eco/clave-manifiesto-
nueva-*.txt; la vieja queda archivada
RETIRADA fuera del manifiesto 0600.
Manifiesto v127 de 23 archivos clave.
Catalogo sigue 131 programas y 9250350 B.
Limites: con el arbol entero de una fuente
la cadena solo prueba consistencia desde la
raiz incluida, autenticidad exige huella
por canal aparte; compromiso de la vieja
antes de rotar no lo caza la cadena y
revocar la vigente con su propia firma no
basta contra compromiso; privadas demo sin
HSM, ARM en simulador.
Recibo en RECIBO.md v127, verificacion en
`eco/verifica_v127.py`.

Desde v128 el anti-replay es persistente
ante reinicio, rollback y concurrencia:
confianza/testigo.py es la compuerta del
operador con ancla fuera del snapshot del
servidor, cadena append-only con secuencia
monotonica y HMAC-SHA256 que ancla foto
VOID-IDS firmada (secuencia+sha256), recibo
firmado y huella del reto ejecutado; bajo
flock comprobar+ejecutar+anclar, rollback
(foto secuencia menor que la maxima
anclada o misma con otra huella) y reto ya
anclado vetan sin ejecutar exit 7. La
insignia en valida.py prueba reto pendiente
que sobrevive reinicio del IdP y se consume
una vez, replay tras reinicio codigo 3,
rollback del cwd del servidor cazado sin
aplicar, 6 compuertas efimeras concurrentes
exactamente una ejecucion y rollback
efimero vetado por el ancla; verifica_v128
suma kill -9, concurrencia idp-tls-par x6
misma aprobacion (una ejecuta, cinco replay
codigo 3) y los limites demostrados.
Manifiesto v128 de 26 archivos clave.
Catalogo sigue 131 programas y 9250350 B.
Limites: prevencion solo en el flujo de la
compuerta, directo sin testigo contra
servidor restaurado el replay resucita;
restaurar tambien el ancla derrota al
testigo y sin ancla monotona externa
(TPM/HSM/fuera del snapshot) resistir
restaurar todo el estado es imposible;
iam-efimero directo multi-proceso no es
seguro, ARM en simulador.
Recibo en RECIBO.md v128, verificacion en
`eco/verifica_v128.py`.

Desde v129 hay candado multiproceso en
signos: ARCHIVO sub-op 12 CANDADO es
flock LOCK_EX bloqueante sobre fd con
llave archivo.escribir (sin llave o con
SIN_DISCO no compila, sub-op 13+ no
existe) en semilla, voidc-auto x86 y ARM
gen0/gen1; el kernel lo suelta al cerrar
o salir el proceso, incluido kill -9.
eco/iam-efimero abre
iam-efimero-candado.bin con ABRE_AGREGAR
y toma el candado al inicio, antes de
leer estado/propuesta/aprobacion,
retenido hasta salir; abrir/flock
fallido es 0 4008 exit 9 sin tocar
recibo/estado. Directo multiproceso
mismo cwd con la misma aprobacion: 8
procesos ejecutan exactamente una vez
(1 exit 0, 7 exit 7), cerrando el hueco
de v128. Manifiesto v129 de 26 archivos
clave refirmado por la vigente epoca 1.
Catalogo sigue 131 programas, cuenta
9251826 B de signos en 131 programas +
30 fragmentos (52386 B). Limites: flock
es advisory, quien no toma el candado
puede saltarlo; restaurar todo el cwd
resucita el replay sin ancla monotona
externa; ARM en simulador.
Recibo en RECIBO.md v129, verificacion en
`eco/verifica_v129.py`.

Desde v130 el IAM sale de loopback en
entorno de prueba: eco/iam-idp-tls-
externo es el cliente v99 con destino
198.19.0.2:18460 id 130 clavado en la
llave EXTERNA con revocacion fail-closed
y pin SPKI/modulo fijados, config
VOID-IAM-IDP-TLS-EXTERNO1, contra
eco/proxy-externo.py que escucha en esa
IP no-loopback de esta maquina y reenvia
TCP crudo sin descifrar TLS a eco/idp-tls
en 127.0.0.1:18447. Flujo completo:
consulta foto VOID-IDS firmada, veto reto
VOID-AI2, firma del aprobador en cwd
separado, ejecucion real, recibo VOID-IDR
firmado verificado, foto aplicada, replay
codigo 3, revocacion id 130 sin conectar
y TCP en claro vetado; cliente sin
privadas. Catalogo 132 programas, cuenta
9510408 B de signos en 132 programas +
30 fragmentos (52386 B). Limites: el
servidor sigue loopback detras del proxy,
la IP es del entorno de prueba (pa otra
IP cambiar IP_IDP_TLS_EXTERNO en
hace_tls.py y regenerar signos/ELF/ARM,
la IP va clavada en la llave no en
config) y proveedor IAM real
Entra/Okta/Keycloak sigue pendiente sin
credenciales, no se finge; el gateway
de esta maquina intercepta connect
no-loopback, verifica_v130 entrega con
shim ptrace de prueba a 127.0.0.2 y
prueba escucha en 198.19.0.2, sin
intercept va directo; ARM en simulador.
Recibo en RECIBO.md v130, verificacion en
`eco/verifica_v130.py`.

Desde v131 hay ancla monotona en signos:
eco/testigo-ancla (6852 nodos, signos
72432 B, x86 41603 B, ARM 73808 B
gen0==gen1==oraculo) es un servidor
testigo separado, proceso y cwd propios,
llave RED solo 127.0.0.1, cadena
append-only VOID-TAE de 136 B + firma
RSA-2048 de 256 B por entrada, seq
monotonica, prev enlazado a la firma
anterior, fsync antes de responder y
validacion de la cadena entera en signos
al arrancar o no arranca. La compuerta
confianza/testigo.py con --ancla-remota
ancla consulta, intencion con huella del
reto y ejecucion; rollback de foto y
replay de reto vetan codigo 7 anotados
en la cadena. Restaurar el cwd del IdP y
el ancla local v128 ya no resucita el
replay mientras el cwd del testigo no se
restaure. Catalogo 133 programas, cuenta
9582840 B de signos en 133 programas +
30 fragmentos (52386 B). Limites: misma
maquina, no TPM/HSM ni otra maquina
fisica ni proveedor IAM real Keycloak/
Entra/Okta; restaurar tambien la cadena
del testigo o leer su privada demo local
lo derrota, truncar la cola solo se caza
fijando la cabeza por canal aparte,
prevencion solo en el flujo de la
compuerta y ARM en simulador.
Recibo en RECIBO.md v131, verificacion en
`eco/verifica_v131.py`.

Desde v132 hay paquete publico sin
privadas: las claves demo del zip completo
v131 se trataron como compartidas y se
regeneraron aprobador, IdP, testigo y TLS,
recompilando signos/ELF x86 y ARM que fijan
las publicas nuevas, y el manifiesto roto
a epoca 2 con la epoca 1 revocada.
eco/hace_paquete_publico.py construye el
zip publico determinista excluyendo
privadas por nombre y auditando el
contenido incluido fail-closed, con
PUBLICO.json de hashes y rutas excluidas;
confianza/valida.py --publico verifica
rotacion, firma, hashes, cadena, rechazos
y punto fijo sin privadas y declara las
insignias IAM/IdP omitidas. Catalogo sigue
133 programas. Limites: privadas demo
locales sin HSM fuera del zip, ARM en
simulador, sin auditoria externa ni GPU
real, proveedor IAM real pendiente.
Recibo en RECIBO.md v132, verificacion en
`eco/verifica_v132.py`.

Desde v133 hay preparacion de auditoria
y criterios 1.0: auditoria/audita.py
mide inventario publico con huella,
escaneo de privadas fail-closed,
permisos 0600, hashes del manifiesto y
catalogo.eco contra signos, corre
valida --publico y declara los bloqueos
1.0 sin fingirlos (ARM nativo, proveedor
IAM real, ancla otra maquina/TPM/HSM,
claves de produccion, auditoria externa,
GPU real, TLS de produccion, insignias
desde paquete publico). No es auditoria
externa ni 1.0 todavia: --estricto-1.0
sale 1 a proposito. Catalogo sigue 133
programas. Recibo en RECIBO.md v133,
verificacion en `eco/verifica_v133.py`.

Desde v135 el ancla remota autentica
clientes y reserva el reto: cada
peticion VOID-TAQ v2 va firmada
RSA-2048 por el cliente 1/2 (publica
fijada en el grafo, privada 0600 solo
en la compuerta) con nonce creciente
anti-replay; sin autenticar codigo 11
sin anclar ni firmar (antes cualquier
proceso local anclaba foto_seq 2^64-2 y
bloqueaba legitimos) y la intencion
reserva atomicamente el reto (segunda
reserva codigo 12 anotado, ejecucion
solo contra reserva valida del mismo
cliente/reto/foto, libera autenticada
o expiracion por ttl sin resucitar
replay). Cadena VOID-TAE v2 de 176 B +
firma, validada entera en signos al
arrancar. Catalogo sigue 133 programas.
Limites: misma maquina, no TPM/HSM;
leer la privada de un cliente o
restaurar la cadena del testigo lo
derrota. Recibo en RECIBO.md v135,
verificacion en `eco/verifica_v135.py`.

Desde v134 el despliegue desde el paquete
publico cierra C14 medido: publico/
despliega.py copia el arbol extraido sin
privadas, genera claves propias frescas
(aprobador, IdP, testigo, TLS, manifiesto
raiz+vigente), recompila signos y ELF x86
y ARM64 que fijan esas publicas, crea la
cadena propia epoca 1 en la copia y corre
valida completo ahi con las 5 insignias
IAM/IdP. audita.py --publico
--con-despliegue solo marca C14 cumple en
la corrida que lo prueba desde el zip;
bloqueos C07..C13 siguen no_cumple.
Catalogo sigue 133 programas. Recibo en
RECIBO.md v134, verificacion en
`eco/verifica_v134.py`.

Desde v136 la llave declarada en el
grafo no autoriza: politica externa de
capacidades firmada por el operador
fuera del programa (RSA-2048 sobre
VOID-POL1 + JSON canonico, privada del
aprobador 0600 nunca en el paquete).
politica/compuerta.py verifica la firma
y extrae lo pedido (declarar la llave ya
es pedirla): capacidad, destino externa
exacto ip:puerto:id o agente no otorgado
veta exit 7 sin compilar ni tocar la
salida; politica alterada, vencida o de
otra clave exit 9. El adversarial que
declara LLAVE_ARCHIVO_ESCRIBIR compila
solo y la compuerta lo veta. Criterio
C15 cumple medido en despliegue con
valida completa y clave fresca propia.
Catalogo sigue 133 programas. Limites:
misma maquina/cuenta puede saltarse la
compuerta llamando voidc-auto directo;
produccion pide cuenta/servicio
separado y clave dedicada HSM (C10).
Recibo en RECIBO.md v136, verificacion
en `eco/verifica_v136.py`.

Desde v137 TLS 1.3 ya no es solo
certificado unico con pin: la pareja
eco/tls-cliente-cadena y eco/tls-
servidor-cadena negocia SNI void.local
y ALPN void/1 y valida en signos la
cadena X.509 RSA-2048 exacta hoja+
intermedia+raiz fijada (DER estricto,
BC/KU/EKU/SAN, emisor=sujeto, pin SPKI
+ modulo + sujeto de la raiz, firmas
PKCS1 v1.5 SHA-256 con Montgomery).
Nombre distinto 2015, ALPN no void/1
2016, cadena ajena/incompleta/alterada
2017, sin aplicacion. Interop OpenSSL
en ambas direcciones. Catalogo 135
programas, cuenta 10299773 B + 30
fragmentos 52386 B. Limites: sin
vigencia temporal (no hay reloj de
pared), sin revocacion OCSP/CRL, solo
ChaCha20/X25519/RSA-PSS, sin HRR/PSK/
KeyUpdate; C13 sigue bloqueando.
Recibo en RECIBO.md v137, verificacion
en `eco/verifica_v137.py`.

Desde v138 hay reloj de pared con
llave: TIEMPO PARED=6 deja segundos
unix CLOCK_REALTIME en a con la misma
llave tiempo que AHORA monotonico
(sin llave, sub 7..15 o paquete
sobrante no compila en x86, ARM
gen0/gen1 ni oraculo); ejemplos/
reloj-pared lo imprime dos veces. El
cliente tls-cliente-cadena lee la
pared una vez por vuelo y exige en
signos notBefore <= pared <= notAfter
en hoja, intermedia y raiz (UTCTime
y GeneralizedTime estrictos, dia
real con bisiesto): vencido, aun no
vigente o fecha malformada 2018 sin
aplicacion, medido contra cadenas
reales openssl ca y hoja notAfter
2055 GeneralizedTime que si pasa.
Catalogo 136 programas. Limites: la
pared es la del sistema (moverla
mueve la vigencia, sin fuente
autenticada), sin revocacion OCSP/
CRL, solo ChaCha20/X25519/RSA-PSS,
sin HRR/PSK/KeyUpdate; C13 sigue
bloqueando. Recibo en RECIBO.md
v138, verificacion en
`eco/verifica_v138.py`.

Desde v139 hay revocacion CRL en
signos: pareja nueva eco/tls-
cliente-cadena-crl y eco/tls-
servidor-cadena-crl en 127.0.0.1:
18462 id 139 con cadena propia (la
v137 no tiene privadas de emisora
pa' firmar CRL; viejos byte a
byte). El cliente lee tls-crl-
hoja.der y tls-crl-intermedia.der
del cwd con archivo.leer antes de
conectar y valida en signos emisor
exacto, thisUpdate <= pared <=
nextUpdate, firma PKCS1 v1.5
SHA-256 de la emisora, extensiones
conocidas y serial no revocado:
revocado, alterada, otra emisora,
vencida o ausente 2019 sin
aplicacion. Catalogo 138
programas, cuenta 11069857 B.
Limites: sin OCSP ni CRL por red
o stapling, solo ChaCha20/X25519/
RSA-PSS, sin HRR/PSK/KeyUpdate;
C13 sigue bloqueando. Recibo en
RECIBO.md v139, verificacion en
`eco/verifica_v139.py`.

Desde v140 hay aislamiento IA/compuerta:
politica/servicio.py es un servicio socket
Unix separado: identidad SO_PEERCRED del
kernel mapeada a agente en config del
operador, solicitud de campos exactos sin
poder nombrar politica/agente/publica, sin
accion compila (el ELF nunca sale), y
compilar/correr en sandbox bubblewrap con
namespaces montaje/pid/ipc/uts, solo
signos/voidc-auto en solo lectura, /work
temporal vacio, sin arbol del operador ni
privadas, caps fuera, prlimit y seccomp
allowlist por capacidades otorgadas; red
con namespace si el entorno lo permite o
syscalls de red bloqueadas por seccomp.
C16 cumple solo medido en despliegue con
uid IA distinto del servicio; misma cuenta
o sin bwrap no se declara. Catalogo sigue
138 programas, cuenta 11069857 B.
Limites: cuenta de servicio dedicada y
que la IA no tenga compilador/privada es
despliegue del operador; sin archivos de
entrada/salida del sandbox; ARM en
simulador. Recibo en RECIBO.md v140,
verificacion en `eco/verifica_v140.py`.

Desde v141 hay IAM ES256 en signos:
eco/iam-es256 verifica el JWT ES256 de
un IdP real con ECDSA P-256 y SHA-256
enteros en signos (Montgomery CIOS
8x32, Jacobiano, inversos por Fermat),
sin biblioteca cripto en el binario.
Lee del cwd con archivo.leer la config
VOID-ES256-1 con el iss esperado, la
clave publica X||Y de 64 B y el token
compacto; exige base64url estricto,
un solo alg ES256 y typ JWT, iss unico
exacto, exp mayor que el reloj de
pared con llave tiempo y nbf opcional
no futuro, r/s en [1,n) y Q en la
curva. Exito 1 <exp>, error 0 <codigo>
4101..4107 exit 9. Keycloak ligero no
cabe aqui (sin Java ni Docker, RAM
justa) y no se finge: C08 sigue
bloqueando sin proveedor real.
Catalogo 139 programas, cuenta
11194263 B. Limites: una sola clave
sin JWKS/kid/rotacion doble, sin
aud/roles, JSON estricto por subcadena
exacta, sin revocacion de token,
pared del sistema, ARM en simulador.
Recibo en RECIBO.md v141, verificacion
en `eco/verifica_v141.py`.

Desde v142 hay TLS ECDSA P-256 en
signos: eco/tls-cliente-ecdsa y
eco/tls-servidor-ecdsa, pareja nueva
127.0.0.1:18463 id 142 con certificado
unico EC autofirmado fijado por pin
SPKI + Q en el cliente. Solo se ofrece
ecdsa_secp256r1_sha256 (0x0403); el
cliente exige el SPKI ecPublicKey/
prime256v1 exacto con la Q fijada y
verifica CertificateVerify ECDSA DER
estricto en signos reusando v141. El
servidor exige 0x0403, lee la privada
PKCS#8 EC de tls-ecdsa-clave.pem del
cwd, exige que d*G calce con la Q
fijada antes de escuchar (2011) y
firma en signos con k fresco de azar
del kernel, s bajo y autoverificacion.
Interop OpenSSL en ambas direcciones.
Catalogo 141 programas, cuenta
11881653 B. Limites: firmar no es
tiempo constante (k/d secretos, sin
HSM), certificado unico sin cadena/
SNI/ALPN/vigencia/CRL en esta pareja,
solo ChaCha20/X25519/ECDSA P-256,
ARM en simulador. Recibo en RECIBO.md
v142, verificacion en
`eco/verifica_v142.py`.

Desde v143 hay cadena EC completa en
signos: eco/tls-cliente-cadena-ec y
eco/tls-servidor-cadena-ec, pareja
nueva 127.0.0.1:18464 id 143 con
hoja+intermedia+raiz EC P-256, SNI
void.local y ALPN void/1. El servidor
manda los 3 certs, exige SNI/ALPN y
0x0403, lee la privada de la hoja del
cwd y firma CertificateVerify ECDSA
en signos. El cliente valida en signos
SAN/BC/KU/EKU, firmas ecdsa-with-
SHA256 encadenadas, raiz fijada por
pin SPKI+Q+sujeto, vigencia contra el
reloj de pared con llave tiempo y CRL
DER EC hoja/intermedia del cwd (emisor,
this/nextUpdate, firma ECDSA, serial
no revocado, critica desconocida 2019)
antes de aplicacion. Privada de la
hoja 0600 fuera de grafo/catalogo/
paquete; privadas de raiz/intermedia
destruidas tras firmar certs+CRL;
despliegue genera cadena+CRL EC
frescas propias. Interop OpenSSL en
ambas direcciones, programas viejos
byte a byte. Catalogo 143 programas,
cuenta 13176532 B. Limites: firmar no
es tiempo constante, sin OCSP ni CRL
por red/stapling, cadena fija de 3 EC
P-256, solo ChaCha20/X25519/ECDSA,
ARM en simulador; C13 sigue
bloqueando. Recibo en RECIBO.md v143,
verificacion en
`eco/verifica_v143.py`.

Desde v144 hay IAM real ligero SCIM
2.0: iam-real/scim.py, adaptador listo
pa' Entra/Okta (base URL y token del
operador, HTTPS fuera de loopback) con
propuesta canonica, aprobacion y
politica RSA-2048 firmadas ligadas al
hash exacto, GET antes, reserva
anti-replay, PATCH real, GET despues
que verifica y recibo firmado.
Operaciones acotadas desactivar/
reactivar/grupo agregar/quitar, denegar
por defecto. iam-real/
servidor_referencia.py es la referencia
local subset RFC 7644 pa' probar el
protocolo, no proveedor real: sin
tenant/credenciales C08 sigue
no_cumple. Sin programa signos nuevo:
catalogo 143 programas, cuenta
13176532 B igual que v143. Recibo en
RECIBO.md v144, verificacion en
`eco/verifica_v144.py`.

Desde v145 hay paquete ARM nativo
pa' Termux: eco/hace_paquete_arm.py
construye void-arm-v145.zip
determinista (binarios ARM64 fib/demo/
voidc-arm, manifiesto de hashes y
arm-nativo/corre-arm.py fail-closed:
solo declara nativo en aarch64/arm64
real, en x86 sale 9 y con simulador
nativo=false). C07 se cierra solo con
recibo-arm.json de hardware real; sin
TPM ni otra maquina aqui no se finge
ancla externa. Sin programa signos
nuevo: catalogo 143 programas, cuenta
13176532 B igual que v144. Recibo en
RECIBO.md v145, verificacion en
`eco/verifica_v145.py`.

Desde v146 hay paquete GPU real
analogo al ARM: eco/hace_paquete_gpu.py
construye void-gpu-v146.zip
determinista (kernels SPIR-V suma i32,
matmul f32 y matmul f16 emitidos por
eco/gpu-spirv, gpu2-spirv y gpu3-spirv,
gemelos PTX, especificaciones VOID-GPU,
manifiesto de hashes y
gpu-real/corre-gpu.py fail-closed:
verifica hashes antes de cargar Vulkan,
rechaza dispositivo CPU/software y solo
declara gpu_real=true tras dispatch
Vulkan real con resultados exactos; sin
GPU sale 9 y --simulado declara
gpu_real=false). C12 se cierra solo con
recibo-gpu.json de hardware real (Iris
Xe o Adreno); aqui sin GPU no se finge.
Sin programa signos nuevo: catalogo 143
programas, cuenta 13176532 B igual que
v145. Recibo en RECIBO.md v146,
verificacion en `eco/verifica_v146.py`.

Desde v147 hay paquete pa' auditor
externo determinista: eco/
hace_paquete_auditoria.py construye
void-auditoria-v147.zip con guia,
alcance, comandos reproducibles,
modelo de amenazas, criterios 1.0,
plantilla de hallazgos con
severidades, SBOM con sha256 de cada
archivo publico y audita-paquete.py
fail-closed sin privadas. Es
preparacion final y candidata
congelada pa' revisar, no auditoria
externa ni 1.0: bloqueos C07 a C13
abiertos. Sin programa signos nuevo:
catalogo 143 programas, cuenta
13176532 B igual que v146. Recibo en
RECIBO.md v147, verificacion en
`eco/verifica_v147.py`.

Desde v148 hay candidata estable con
spec congelada 0.148-rc1: estable/
congela.py verifica fail-closed ops
1..83 con signo, FORMA 1/2/3, VOID2,
huella, canonico y llaves contra
src/voidc.py y la especificacion, con
hashes de los archivos de spec en
estable/SPEC-CONGELADA.json;
renumerar una op o tocar la spec sin
version nueva sale 9. Ops nuevas
desde 84 y sub-ops donde antes
rechazaba son cambio menor declarado;
ruptura exige spec mayor. Candidata
estable no es 1.0: bloqueos C07..C13
abiertos, C17 cumple solo medido en
la corrida. Sin programa signos nuevo:
catalogo 143 programas, cuenta
13176532 B igual que v147. Recibo en
RECIBO.md v148, verificacion en
`eco/verifica_v148.py`.

Desde v149 hay ceremonia raiz offline
verificable contra C10 sin fingir HSM:
raiz-offline/ceremonia.py corre el
protocolo VOID-ROOT1 (raiz RSA-2048,
epoca y 2 testigos frescos, delegacion
firmada por la raiz, posesion de la
epoca, testigos sobre el hash de la
transcripcion encadenada y reparto
Shamir GF(256) 3-de-5 de la privada
raiz con compromisos); verifica exige
huella raiz por canal aparte y vetos
exit 9. Insignia raiz_offline en valida
en ambas corridas; C18 cumple solo
medido y C10 sigue no_cumple hasta
ceremonia real offline/HSM. Spec
congelada 0.148-rc1 intacta. Sin
programa signos nuevo: catalogo 143
programas, cuenta 13176532 B igual que
v148. Recibo en RECIBO.md v149,
verificacion en `eco/verifica_v149.py`.

Desde v150 hay candidata estable
final verificable 0.150-rc1 sobre la
spec congelada 0.148-rc1, sin
tocarla: estable/CANDIDATA.json trae
la matriz final de bloqueos C07 a
C13 con evidencia, ruta de cierre y
comando por bloqueo, y estable/
candidata.py la verifica contra el
arbol (spec congelada, catalogo y
cuenta de signos, manifiesto v150,
inventario sin privadas y punto
fijo x86); maquillar listo_para_1_0
o cerrar un bloqueo en la matriz
sale 9. Insignia candidata_final en
valida en ambas corridas; C19 cumple
solo medido y ningun bloqueo C07 a
C13 se cierra sin su hardware,
credenciales, ceremonia real o
auditor externo. Sin programa signos
nuevo: catalogo 143 programas,
cuenta 13176532 B igual que v149.
Recibo en RECIBO.md v150,
verificacion en `eco/verifica_v150.py`.

Desde v151 hay OCSP local verificable
contra el sub-bloqueo OCSP de C13 sin
fingir TLS de produccion: tls/ocsp.py
valida DER estricto solo stdlib una
respuesta OCSP ya obtenida, firmada
directamente por la emisora RSA-2048/
SHA-256 o ECDSA P-256/SHA-256, con
CertID exacto contra hoja+emisora,
good/revoked/unknown, thisUpdate/
nextUpdate/producedAt contra reloj de
pared, extensiones criticas
desconocidas rechazadas y nonce exacta
si se exige, probado contra OpenSSL
real con claves frescas en la insignia
tls_ocsp de valida en ambas corridas.
C20 cumple solo medido; validacion DER
local no es OCSP por red ni stapling
ni responder delegado, y C13 sigue
no_cumple. Spec congelada 0.148-rc1
intacta, candidata 0.151-rc1. Sin
programa signos nuevo: catalogo 143
programas, cuenta 13176532 B igual que
v150. Recibo en RECIBO.md v151,
verificacion en `eco/verifica_v151.py`.

Desde v152 hay OCSP stapling TLS 1.3
verificable contra el sub-bloqueo
stapling/delegado de C13 sin fingir
TLS de produccion: tls/stapling.py
construye y valida solo stdlib la
extension cliente status_request(5)
en ClientHello TLS 1.3 y el mensaje
Certificate con la respuesta OCSP
grapada en la hoja, reusando el
validador DER de tls/ocsp.py, que
ahora acepta responder delegado
unico id-kp-OCSPSigning firmado por
la emisora. Probado contra OpenSSL
real con claves frescas: ClientHello
capturado de s_client -status,
handshake s_server -status_file +
s_client -status TLS 1.3 con grapada
de emisora y de delegado must-staple,
y vetos exit 9, en la insignia
tls_stapling de valida en ambas
corridas. C21 cumple solo medido;
sin OCSP por red ni handshake de
signos, y C13 sigue no_cumple. Spec
congelada 0.148-rc1 intacta,
candidata 0.152-rc1. Sin programa
signos nuevo: catalogo 143
programas, cuenta 13176532 B igual
que v151. Recibo en RECIBO.md v152,
verificacion en `eco/verifica_v152.py`.

Desde v153 el OCSP stapling vive en
el handshake real en signos: pareja
nueva eco/tls-cliente-ocsp y
eco/tls-servidor-ocsp (127.0.0.1:18465,
id llave 153) sobre cadena RSA +
vigencia + CRL propias, hoja
must-staple. El cliente manda
status_request(5); el servidor lee
tls-ocsp.der del cwd antes de
escuchar (ausente sale 2020 sin
abrir puerto) y grapa solo si lo
piden, en la extension de la hoja
del Certificate. El cliente valida
en signos antes de CertificateVerify
y de aplicacion: successful,
BasicOCSPResponse, CertID SHA-1 o
SHA-256 contra hoja+emisora, good,
thisUpdate/nextUpdate/producedAt
contra reloj de pared y firma RSA
PKCS#1 SHA-256 de la emisora o de
un delegado unico id-kp-OCSPSigning
validado contra la emisora, con
responderID byName o byKey (SHA-1
en signos). Revoked, unknown,
ausente, alterada, vencida, otra
hoja/emisora, grapada en intermedia
o duplicada salen 2020 sin
aplicacion. Interop OpenSSL en
ambas direcciones (s_server
-status_file y s_client -status).
C22 cumple solo medido; sin OCSP
por red, sin status_request_v2 ni
nonce pedido, cadena fija de 3
RSA-2048 y respuesta/CRL que el
operador refresca (ventana 730
dias), y C13 sigue no_cumple. Spec
congelada 0.148-rc1 intacta,
candidata 0.153-rc1. Catalogo 145
programas, cuenta 14030472 B.
Recibo en RECIBO.md v153,
verificacion en `eco/verifica_v153.py`.

Desde v154 hay OCSP por red
verificable contra el sub-bloqueo
OCSP de C13 sin fingir TLS de
produccion: tls/ocsp_red.py
construye solo stdlib el
OCSPRequest DER (CertID SHA-256 o
SHA-1 contra hoja+emisora, nonce de
16 B de azar en requestExtensions)
y lo manda por HTTP/1.1 POST
application/ocsp-request al destino
clavado por URL explicita o por la
unica URI OCSP del AIA de la hoja,
sin redirecciones, con Content-Type
application/ocsp-response exacto,
cuerpo por Content-Length o chunked
estricto con tope y plazo duro. La
respuesta se valida con tls/ocsp.py
(emisora o delegado unico
id-kp-OCSPSigning, good/revoked/
unknown, vigencia contra pared,
nonce exacta y mismo hash pedido),
fail-closed exit 9. Medido en la
insignia tls_ocsp_red de valida en
ambas corridas contra el responder
real de OpenSSL en loopback con
claves frescas: good por AIA,
revoked de delegado, unknown,
chunked y vetos (sin EKU, vencida,
https, redireccion, firma alterada,
nonce ajena). C23 cumple solo
medido; responder medido en
loopback, no publico de produccion,
sin status_request_v2, CRL por red
ni TLS general, y C13 sigue
no_cumple. Spec congelada 0.148-rc1
intacta, candidata 0.154-rc1. Sin
programa signos nuevo: catalogo 145
programas, cuenta 14030472 B igual
que v153. Recibo en RECIBO.md v154,
verificacion en `eco/verifica_v154.py`.

Desde v155 hay CRL por red
verificable contra el sub-bloqueo
CRL de C13 sin fingir TLS de
produccion: tls/crl_red.py descarga
solo stdlib la CRL DER por HTTP/1.1
GET application/pkix-crl del destino
clavado por URL explicita o por la
unica URI del CRL Distribution
Points de la hoja, sin
redirecciones, Content-Type exacto,
cuerpo por Content-Length o chunked
estricto con tope y plazo duro. La
CRL se valida estricta (v2, emisor
exacto, this/nextUpdate obligatorio
contra reloj, firma RSA/ECDSA de la
emisora, criticas desconocidas
rechazadas, good/revoked),
fail-closed exit 9. Medido en la
insignia tls_crl_red de valida en
ambas corridas contra openssl ca
-gencrl/-revoke real en loopback con
claves frescas RSA y EC: good por
CDP y URL, revoked y vetos (firma
alterada, emisor ajeno, vencida,
https, redireccion, CDP ausente o
doble). C24 cumple solo medido; CRL
medida en loopback, no publica de
produccion, sin status_request_v2,
sin delta ni IDP particionado, el
handshake de signos no descarga CRL
por red, y C13 sigue no_cumple.
Spec congelada 0.148-rc1 intacta,
candidata 0.155-rc1. Sin programa
signos nuevo: catalogo 145
programas, cuenta 14030472 B igual
que v154. Recibo en RECIBO.md v155,
verificacion en `eco/verifica_v155.py`.

Desde v156 hay revocacion en el ciclo
del handshake de signos con politica
coherente fail-closed contra el
sub-bloqueo de integracion de C13 sin
fingir TLS de produccion:
tls/revocacion.py compuerta previa a
la pareja v153 con politica explicita
(OCSP stapled good y/o CRL fresca,
ventana maxima de frescura thisUpdate,
red caida = veto sin degradar) que
refresca OCSP/CRL por red validando
antes de escribir atomico el conjunto
DER del cwd, y solo entonces permite
el handshake signos completo;
evidencia vieja dentro de nextUpdate
pero fuera de ventana veta igual, sin
conjunto parcial y con la evidencia
objetivo borrada. Medido en la
insignia tls_revocacion de valida en
ambas corridas con cadena fresca
contra OpenSSL real en loopback:
ambas por red y handshake completo,
vetos vieja/red-caida/alterada/
revoked/politica-incoherente exit 9
sin handshake, y en
`eco/verifica_v156.py` con politica
ocsp/crl sola desde AIA/CDP, OCSP
unknown/revoked y ventana chica. C25
cumple solo medido; la descarga no
vive dentro del proceso signos, sin
status_request_v2 ni nonce pedido ni
responder publico, y C13 sigue
no_cumple. Spec congelada 0.148-rc1
intacta, candidata 0.156-rc1. Sin
programa signos nuevo: catalogo 145
programas, cuenta 14030472 B igual
que v155. Recibo en RECIBO.md v156,
verificacion en `eco/verifica_v156.py`.

Desde v157 hay status_request_v2
verificable y el primer recibo externo
de la matriz: DK corrio el
paquete void-arm-v145.zip en Termux en
su telefono Android aarch64 el 24 dic
2026 y su salida exacta de corre-arm.py
quedo incorporada en arm-nativo/
RECIBO-ARM-GEOVANY.json con procedencia
honesta (pegada por el, no archivo por
canal aparte); arm-nativo/
verifica-recibo.py la verifica contra
MANIFIESTO-ARM.json (6 hashes exactos,
fib/demo/compilado exactos, nativo sin
ejecutor) y C07 cumple solo medido en
la corrida que la verifica, insignia
arm_nativo de valida en ambas
corridas. Y tls/status_v2.py (solo
stdlib, RFC 6961 extension 17)
construye y valida la extension cliente
ocsp(1)/ocsp_multi(2) en ClientHello
TLS 1.3 y el Certificate con la hoja
grapada status_request(5) y la
intermedia grapada
status_request_v2(17) ocsp_multi, cada
respuesta DER real de openssl ocsp
validada contra su certificado y su
emisora (emisora o delegado
id-kp-OCSPSigning, must-staple en
ambas), fail-closed exit 9; OpenSSL
s_client no soporta status_request_v2
de forma util, asi que ClientHello y
Certificate se construyen con el
modulo, declarado. C26 cumple solo
medido en la insignia tls_status_v2;
sin descarga CRL/OCSP dentro del
proceso signos ni TLS general, C13
sigue no_cumple y bloqueos C08..C13.
Spec congelada 0.148-rc1 intacta
(su lista de bloqueos es la foto
historica v148), candidata 0.157-rc1.
Sin programa signos nuevo: catalogo
145 programas, cuenta 14030472 B igual
que v156. Recibo en RECIBO.md v157,
verificacion en `eco/verifica_v157.py`.

Desde v158 la descarga de revocacion
vive dentro del proceso signos:
eco/descarga-revocacion hace HTTP/1.1
GET /revocacion.crl contra el destino
clavado en la llave EXTERNA id 158
(127.0.0.1:18466) con llave
archivo.escribir, parsea en signos
status 200 exacto, Content-Type
application/pkix-crl exacto,
Content-Length 1..65536, sin
chunked/redireccion/Content-Encoding
ni duplicadas y total exacto con EOF
(truncado, enorme o basura tras el
cuerpo vetan), y solo entonces
escribe el DER byte a byte en
tls-crl-descargada.der del cwd. Al
arrancar trunca la evidencia vieja:
todo descalce sale [0, 2021] exit 9
con el archivo en 0 B, nunca CRL
vieja usable ni parcial. Medido en
la insignia tls_descarga_signos de
valida en ambas corridas contra CRL
real de OpenSSL en loopback: DER
byte-identico validado good despues
con tls/crl_red.py, CRL revocada
descargada pero rechazada al validar
(descarga no es confianza) y vetos
404/redireccion/content-type/
truncado/enorme/basura/puerto
cerrado. C27 cumple solo medido;
destino loopback medido, no
repositorio publico, HTTP sin TLS
porque la firma CRL manda, sin
validar firma dentro de signos ni
OCSP por red en signos, C13 sigue
no_cumple y bloqueos C08..C13. Spec
congelada 0.148-rc1 intacta,
candidata 0.158-rc1. Programa signos
nuevo: catalogo 146 programas, cuenta
14058996 B. Recibo en RECIBO.md
v158, verificacion en
`eco/verifica_v158.py`.

Desde v159 la negociacion TLS 1.3
general es verificable:
tls/general.py (solo stdlib,
fail-closed exit 9 con JSON siempre)
parsea y valida ClientHello,
ServerHello, HelloRetryRequest y
EncryptedExtensions ya descifrado
contra el perfil declarado suites
1301/1302/1303, grupos x25519/
secp256r1/secp384r1 y firmas 0403/
0804/0807, con SNI/ALPN/PSK/GREASE,
extensiones duplicadas o en mensaje
equivocado vetadas y consistencia
cliente-servidor (suite y grupo
elegidos ofrecidos, ALPN elegido
ofrecido, cookie HRR repetida byte a
byte, un solo HRR). Medido en la
insignia tls_general de valida en
ambas corridas: sinteticos 45/45 y
captura real OpenSSL por proxy
loopback AES-256/secp384, ChaCha/
x25519, AES-128/secp256 y flujo HRR
real x25519 a secp384r1 con ALPN
void/1; ClientHello real vetado en
estricta por extras ofrecidos. C28
cumple solo medido; no descifra el
cable ni verifica Certificate/
Finished y no es el handshake
general en signos, C13 sigue
no_cumple y bloqueos C08..C13. Spec
congelada 0.148-rc1 intacta,
candidata 0.159-rc1. Sin programa
signos nuevo: catalogo 146
programas, cuenta 14058996 B igual
que v158. Recibo en RECIBO.md
v159, verificacion en
`eco/verifica_v159.py`.

Desde v160 la matriz de bloqueos
1.0 va actualizada y verificable:
estable/matriz.py exige C08..C13
no_cumple con la evidencia
acumulada v151..v159 (OCSP local,
stapling, stapling en signos, OCSP
por red, CRL por red, revocacion
en el ciclo, status_request_v2,
descarga CRL dentro de signos y
negociacion TLS 1.3 general), ruta
de cierre y comando concreto por
bloqueo, fail-closed exit 9 al
maquillar listo_para_1_0, cerrar un
bloqueo, vaciar la matriz o borrar
evidencia/ruta/comando. Medido en
la insignia matriz_bloqueos de
valida en ambas corridas con vetos
de maquillaje. C29 cumple solo
medido; ningun bloqueo C08..C13 se
cierra y listo_para_1_0 sigue
falso. Spec congelada 0.148-rc1
intacta, candidata 0.160-rc1. Sin
programa signos nuevo: catalogo 146
programas, cuenta 14058996 B igual
que v159. Recibo en RECIBO.md
v160, verificacion en
`eco/verifica_v160.py`.

Desde v161 el OCSP por red vive
dentro del proceso signos:
eco/ocsp-red-signos lee la
peticion OCSPRequest DER preparada
por el operador/compuerta en
tls-ocsp-peticion.der del cwd con
archivo.leer (1..65536 B, abre
0x30), hace HTTP/1.1 POST /ocsp
contra el destino clavado en la
llave EXTERNA id 161
(127.0.0.1:18467) con Content-Type
application/ocsp-request y
Content-Length exacto, parsea en
signos status 200 exacto
(HTTP/1.0 o 1.1: el responder
real habla 1.0), Content-Type
application/ocsp-response exacto,
Content-Length 1..65536, sin
chunked/redireccion/Content-
Encoding ni duplicadas y total
exacto con EOF, y solo entonces
escribe el DER byte a byte en
tls-ocsp-descargada.der del cwd.
Al arrancar trunca la evidencia
vieja: todo descalce sale
[0, 2022] exit 9 con el archivo en
0 B, nunca respuesta vieja usable
ni parcial. Medido en la insignia
tls_ocsp_red_signos de valida en
ambas corridas contra el responder
real de OpenSSL en loopback:
respuesta byte-identica validada
good despues con tls/ocsp.py,
revoked descargada pero rechazada
al validar (descarga no es
confianza) y vetos 404/
redireccion/content-type/truncado/
enorme/basura/chunked/puerto
cerrado/peticion ausente/no-DER/
enorme. C30 cumple solo medido;
destino loopback clavado, peticion
preparada fuera, sin validar firma
dentro de signos, sin plazo de
lectura, C13 sigue no_cumple y
bloqueos C08..C13. Spec congelada
0.148-rc1 intacta, candidata
0.161-rc1. Programa signos nuevo:
catalogo 147 programas, cuenta
14094001 B. Recibo en RECIBO.md
v161, verificacion en
`eco/verifica_v161.py`.

Desde v162 el handshake TLS 1.3
general vive en signos: la pareja
nueva eco/tls-cliente-general y
eco/tls-servidor-general negocia de
verdad dentro del handshake grupos
x25519 y secp256r1 (ambos key_share
ofrecidos, ECDH P-256 en signos con
punto validado en curva) y firmas/
certificados rsa_pss_rsae_sha256 y
ecdsa_secp256r1_sha256 (cert unico
fijado por pin SPKI segun tipo),
suite unica declarada
TLS_CHACHA20_POLY1305_SHA256
(0x1303), SNI void.local y ALPN
void/1, preferencia declarada del
servidor secp256r1 y ECDSA, eco 4 B
en 127.0.0.1:18468 con llave EXTERNA
id 162 en el cliente. Medido en la
insignia tls_general_signos de
valida en ambas corridas con certs
RSA y EC frescos: pareja void-void,
interop OpenSSL s_client y s_server
forzando las 4 combinaciones grupo
x firma en ambas direcciones y
vetos servidor grupo/firma/suite
2023, SNI 2015, ALPN 2016 y cliente
cert ajeno 2001, ALPN 2016 y
ServerHello sintetico HRR/suite/
grupo 2023. C31 cumple solo medido;
sin AES-GCM, secp384r1, Ed25519,
HRR emitido, PSK ni KeyUpdate, cert
unico fijado sin cadena/vigencia/
CRL/OCSP en esta pareja y sin tiempo
constante, C13 sigue no_cumple y
bloqueos C08..C13. Spec congelada
0.148-rc1 intacta, candidata
0.162-rc1. Programas signos nuevos:
catalogo 149 programas, cuenta
15033638 B. Recibo en RECIBO.md
v162, verificacion en
`eco/verifica_v162.py`.

Desde v163 AES-GCM vive en el
handshake de signos: la pareja
nueva eco/tls-cliente-aesgcm y
eco/tls-servidor-aesgcm negocia de
verdad entre TLS_AES_128_GCM_
SHA256 (0x1301) y TLS_CHACHA20_
POLY1305_SHA256 (0x1303) sobre los
grupos x25519/secp256r1 y firmas
RSA-PSS/ECDSA de v162, SNI
void.local y ALPN void/1, eco 4 B
en 127.0.0.1:18469 con llave
EXTERNA id 163 en el cliente.
AES-128 y GHASH estan en signos y
el record layer despacha en
corrida por la suite elegida
(llave HKDF-SHA256 de 16 B en
AES, 32 B en ChaCha), preferencia
declarada del servidor AES-128-
GCM, suite no ofrecida o duplicada
2023 y tag GCM alterado 2004.
Medido en la insignia
tls_aesgcm_signos de valida en
ambas corridas con certs RSA y EC
frescos: pareja void-void, interop
OpenSSL s_client y s_server
forzando AES-128-GCM y ChaCha en
ambas direcciones y vetos de
suite/grupo/SNI/ALPN/tag. C32
cumple solo medido; sin AES-256-
GCM/SHA384, secp384r1, Ed25519,
HRR emitido, PSK ni KeyUpdate,
cert unico fijado sin cadena/
vigencia/CRL/OCSP en esta pareja
y AES/GHASH no tiempo constante,
C13 sigue no_cumple y bloqueos
C08..C13. Spec congelada
0.148-rc1 intacta, candidata
0.163-rc1. Programas signos
nuevos: catalogo 151 programas,
cuenta 16049329 B. Recibo en
RECIBO.md v163, verificacion en
`eco/verifica_v163.py`.

Desde v164 AES-256-GCM/SHA-384
vive en el handshake de signos:
la pareja nueva
eco/tls-cliente-aes256 y
eco/tls-servidor-aes256 negocia
de verdad entre TLS_AES_256_GCM_
SHA384 (0x1302), TLS_AES_128_GCM_
SHA256 (0x1301) y TLS_CHACHA20_
POLY1305_SHA256 (0x1303) sobre
los grupos x25519/secp256r1 y
firmas RSA-PSS/ECDSA de v162,
SNI void.local y ALPN void/1,
eco 4 B en 127.0.0.1:18470 con
llave EXTERNA id 164 en el
cliente. AES-256 (llave 32 B,
expansion Nk=8, 14 rondas),
GHASH y SHA-384/HKDF/HMAC/
transcript/Finished de 48 B
estan en signos con 1302 (llave
de registro 32 B, iv 12 B); con
1301/1303 sigue SHA-256 de 32 B.
Preferencia declarada del
servidor AES-256-GCM, suite no
ofrecida, duplicada o no
soportada 2023 y tag GCM
alterado 2004. Medido en la
insignia tls_aes256_signos de
valida en ambas corridas con
certs RSA y EC frescos: pareja
void-void, interop OpenSSL
s_client y s_server forzando
AES-256-GCM en las 4
combinaciones grupo x firma y
regresion AES-128-GCM/ChaCha en
ambas direcciones y vetos de
suite/grupo/SNI/ALPN/cert/tag.
C33 cumple solo medido; sin
secp384r1, Ed25519, HRR
emitido, PSK, KeyUpdate ni
0-RTT, cert unico fijado sin
cadena/vigencia/CRL/OCSP
combinados en esta pareja y
cripto no tiempo constante,
C13 sigue no_cumple y bloqueos
C08..C13. Spec congelada
0.148-rc1 intacta, candidata
0.164-rc1. Programas signos
nuevos: catalogo 153 programas,
cuenta 17093230 B. Recibo en
RECIBO.md v164, verificacion en
`eco/verifica_v164.py`.

Desde v165 secp384r1 vive en el
handshake de signos: la pareja
nueva eco/tls-cliente-secp384 y
eco/tls-servidor-secp384 negocia
de verdad los grupos x25519
(0x001d), secp256r1 (0x0017) y
secp384r1 (0x0018) con los tres
key_share ofrecidos, sobre las
suites 1302/1301/1303 y firmas
RSA-PSS/ECDSA de v164, SNI
void.local y ALPN void/1, eco
4 B en 127.0.0.1:18471 con llave
EXTERNA id 165 en el cliente.
ECDH P-384 esta en signos:
punto del par validado en la
curva y compartido de 48 B al
HKDF de la suite; preferencia
declarada del servidor
secp384r1 sobre secp256r1 sobre
x25519 entre grupo ofrecido con
share. Grupo no soportado o no
ofrecido, share duplicado y
punto fuera de curva 2023.
Medido en la insignia
tls_secp384_signos de valida en
ambas corridas con certs RSA y
EC frescos: pareja void-void,
interop OpenSSL s_client y
s_server forzando secp384r1 en
suite x firma, regresion
x25519/secp256r1 y vetos de
grupo/punto/SNI/ALPN/cert/HRR/
tag. C34 cumple solo medido;
sin Ed25519, HRR emitido, PSK,
KeyUpdate ni 0-RTT, cert unico
fijado sin cadena/vigencia/CRL/
OCSP combinados en esta pareja
y cripto no tiempo constante,
C13 sigue no_cumple y bloqueos
C08..C13. Spec congelada
0.148-rc1 intacta, candidata
0.165-rc1. Programas signos
nuevos: catalogo 155 programas,
cuenta 18375929 B. Recibo en
RECIBO.md v165, verificacion en
`eco/verifica_v165.py`.

Desde v166 Ed25519 vive en el
handshake de signos: la pareja
nueva eco/tls-cliente-ed25519 y
eco/tls-servidor-ed25519 negocia
de verdad las firmas
rsa_pss_rsae_sha256 (0x0804),
ecdsa_secp256r1_sha256 (0x0403)
y ed25519 (0x0807), sobre los
grupos x25519/secp256r1/
secp384r1 y suites 1302/1301/
1303 de v165, SNI void.local y
ALPN void/1, eco 4 B en
127.0.0.1:18472 con llave
EXTERNA id 166 en el cliente.
Cert unico fijado por pin SPKI
segun tipo RSA/EC/Ed25519; el
servidor lee las tres claves
del cwd, la Ed25519 PKCS#8
semilla 32 B, deriva la publica
en signos y exige calce con el
cert antes de escuchar o 2011;
preferencia declarada Ed25519
sobre ECDSA sobre RSA-PSS.
Firma y verificacion Ed25519
estan en signos: SHA-512, campo
mod 2^255-19, punto Edwards,
[S]B = R + [H(R||A||M)]A con
S < L, codificaciones canonicas
y veto de orden chico. Medido
en la insignia
tls_ed25519_signos de valida en
ambas corridas con certs RSA,
EC y Ed25519 frescos: pareja
void-void, interop OpenSSL
s_client y s_server forzando
Ed25519 en suite x grupo,
regresion RSA/EC y vetos de
firma/cert/clave/CV/SNI/ALPN/
grupo/suite. C35 cumple solo
medido; sin HRR emitido, PSK,
KeyUpdate ni 0-RTT, cert unico
fijado sin cadena/vigencia/CRL/
OCSP combinados en esta pareja
y cripto no tiempo constante,
C13 sigue no_cumple y bloqueos
C08..C13. Spec congelada
0.148-rc1 intacta, candidata
0.166-rc1. Programas signos
nuevos: catalogo 157 programas,
cuenta 20144157 B. Recibo en
RECIBO.md v166, verificacion en
`eco/verifica_v166.py`.

Desde v167 HelloRetryRequest vive
en el handshake de signos: la
pareja nueva eco/tls-cliente-hrr
y eco/tls-servidor-hrr negocia
los grupos x25519/secp256r1/
secp384r1, suites 1302/1301/1303
y firmas RSA-PSS/ECDSA/Ed25519
de v166, SNI void.local y ALPN
void/1, eco 4 B en
127.0.0.1:18473 con llave
EXTERNA id 167 en el cliente. El
cliente ofrece los tres grupos
con un solo key_share x25519; el
servidor prefiere secp384r1
sobre secp256r1 sobre x25519 y,
si el preferido esta ofrecido sin
share, emite HRR real con random
magico, grupo pedido y cookie de
32 B de azar; el transcript pasa
a message_hash de CH1, HRR, CH2
con unico share pedido y cookie
exacta, y ServerHello. El cliente
acepta HRR una sola vez, tambien
sin cookie como emite OpenSSL, y
veta segundo HRR, grupo ya con
share o no ofrecido, suite no
ofrecida, cookie duplicada/mal
formada y ServerHello con suite
o grupo distinto al pedido; el
servidor veta cookie en CH1, CH2
sin cookie o alterada, share
extra o de grupo distinto y
random/SID/oferta cambiados,
todo 2023. Medido en la insignia
tls_hrr_signos de valida en ambas
corridas con certs frescos y
proxy void-void que captura HRR,
cookie y CH2, interop OpenSSL
s_client forzando HRR secp384 con
cookie y s_server forzando HRR
secp384/secp256 sin cookie, mas
directo x25519. C36 cumple solo
medido; sin PSK, KeyUpdate ni
0-RTT, cert unico fijado sin
cadena/vigencia/CRL/OCSP
combinados en esta pareja y
cripto no tiempo constante, C13
sigue no_cumple y bloqueos
C08..C13. Spec congelada
0.148-rc1 intacta, candidata
0.167-rc1. Programas signos
nuevos: catalogo 159 programas,
cuenta 21926938 B. Recibo en
RECIBO.md v167, verificacion en
`eco/verifica_v167.py`.

Desde v168 la firma OCSP se
valida dentro del proceso
signos: el programa nuevo
eco/ocsp-valida-signos lee
tls-ocsp-descargada.der del cwd
(la evidencia que descarga v161
eco/ocsp-red-signos) con llave
archivo.leer y valida en signos,
sin Python ni compuerta externa,
la cadena hoja+intermedia+raiz
fijada en el grafo (encadenado,
ancla raiz sujeto/modulo/pin
SPKI, vigencia contra pared con
llave tiempo, extensiones con
must-staple en la hoja y firmas
RSA) y la respuesta OCSP entera
reusando la validacion v153:
successful, BasicOCSPResponse,
CertID SHA-1 o SHA-256 contra
hoja+emisora, good,
thisUpdate/nextUpdate/producedAt
contra pared, firma RSA PKCS#1
SHA-256 de la emisora o de un
delegado unico
id-kp-OCSPSigning validado
contra la emisora, responderID
byName o byKey y nonce no
pedido veta. Exito [1, bytes]
exit 0; todo descalce
[0, 2024] exit 9 fail-closed.
Sin red, sin azar y sin
EXTERNA: solo
archivo.leer+tiempo, sin alguna
no compila x86 ni ARM. Medido
en la insignia
tls_ocsp_valida_signos de valida
en ambas corridas con cadena
fresca: descarga v161 contra
responder y validacion en
signos de la misma evidencia,
emisora y delegado good, y
vetos firma alterada, respuesta
de otra cadena, truncada,
basura, vacia, ausente y
enorme 2024. C37 cumple solo
medido; cadena fija RSA-2048
de 3 certs en el grafo, un solo
SingleResponse, sin nonce
pedido ni OCSP por red en este
proceso y cripto no tiempo
constante, C13 sigue no_cumple
y bloqueos C08..C13. Spec
congelada 0.148-rc1 intacta,
candidata 0.168-rc1. Programas
signos nuevos: catalogo 160
programas, cuenta 22275384 B.
Recibo en RECIBO.md v168,
verificacion en
`eco/verifica_v168.py`.

Desde v169 PSK externo y
KeyUpdate viven en el handshake
signos: pareja nueva
eco/tls-cliente-psk /
eco/tls-servidor-psk sobre
127.0.0.1:18474 id externa 169,
suite ChaCha20-Poly1305 1303,
grupos x25519/secp256r1 y PSK
externo de 32 B exactos leido
de tls-psk.bin del cwd con
archivo.leer antes de conectar/
escuchar (ausente/corto/largo
[0, 2025] exit 9). Identidad
fija void-psk-169, edad 0, solo
psk_dhe_ke(1), pre_shared_key
ultima extension con binder
ext binder sobre el ClientHello
parcial verificado en signos
antes de responder; Early Secret
HKDF-Extract(0, PSK). Con PSK
elegido no hay Certificate ni
CertificateVerify: vuelo
EncryptedExtensions ALPN void/1
+ Finished, y el cliente exige
identidad seleccionada 0 en el
ServerHello. Tras Finished el
cliente manda KeyUpdate(1) con
llaves app viejas, rota su
envio c_ap con traffic upd,
salta NewSessionTicket, exige
KeyUpdate(0) del servidor con
s_ap viejas, rota recepcion y
el eco void corre con llaves
nuevas en ambas direcciones;
el servidor tambien acepta app
normal sin KeyUpdate previo
(OpenSSL s_client -psk) y rota
si llega KeyUpdate valido.
Medido void-void, s_client -psk
contra servidor void y cliente
void contra s_server -nocert
-psk, con vetos PSK distinto,
identidad distinta, modo
psk_ke, binder alterado,
ServerHello sin pre_shared_key
o identidad no 0 y KeyUpdate
malformado, todo 2025
fail-closed. Sin 0-RTT ni
reanudacion/NST emitido, sin
HRR en esta pareja, identidad/
edad/modo exactos, un solo
binder, loopback y cripto no
tiempo constante: C38 cumple
solo medido, C13 sigue
no_cumple y bloqueos C08..C13.
Spec congelada 0.148-rc1
intacta, candidata 0.169-rc1.
Programas signos nuevos:
catalogo 162 programas, cuenta
23156129 B. Recibo en
RECIBO.md v169, verificacion en
`eco/verifica_v169.py`.

Desde v170 la reanudacion TLS 1.3
con NewSessionTicket propio vive
en el handshake signos: pareja
nueva eco/tls-cliente-reanuda /
eco/tls-servidor-reanuda sobre
127.0.0.1:18475 id externa 170,
suite ChaCha20-Poly1305 1303 y
grupos x25519/secp256r1. Sin
tls-ticket.bin el cliente hace
handshake completo con
certificado; el servidor deriva
resumption_master_secret (res
master sobre transcript hasta
Finished cliente) y PSK con
HKDF-Expand-Label resumption +
nonce, emite NST tras Finished
con ticket propio sellado de 85 B
(version, emitido, age_add,
nonce, PSK cifrada y MAC con la
clave de 32 B de
tls-ticket-clave.bin del cwd,
validada antes de escuchar) y el
cliente guarda ticket/PSK en
tls-ticket.bin con archivo.leer/
escribir antes del eco. La
segunda conexion ofrece
pre_shared_key ultima extension
con identidad=ticket, edad
ofuscada con age_add, binder res
binder y solo psk_dhe_ke(1); el
servidor valida MAC, emitido,
lifetime 3600, edad reportada
contra pared (tolerancia 10 s) y
binder antes de responder y
reanuda sin Certificate ni
CertificateVerify, con NST nuevo
que rota el ticket. Medido
void-void completo/reanudado/
rotado y contra servidor con
otros certs, s_client sess_out/
sess_in Reused contra servidor
void y cliente void contra
s_server -naccept con ticket
OpenSSL de 192 B y un solo
Certificate en tres conexiones;
vetos 2026 ticket alterado, PSK/
binder, edad, expirado en
cliente y servidor, identidad
otra y modo psk_ke. Ticket
reutilizable dentro de su
lifetime, sin cache anti-replay
ni un solo uso; sin 0-RTT ni
early data, sin HRR en esta
pareja, una identidad/binder,
loopback y cripto no tiempo
constante: C39 cumple solo
medido, C13 sigue no_cumple y
bloqueos C08..C13. Spec
congelada 0.148-rc1 intacta,
candidata 0.170-rc1. Programas
signos nuevos: catalogo 164
programas, cuenta 24158918 B.
Recibo en RECIBO.md v170,
verificacion en
`eco/verifica_v170.py`.

Desde v171 el 0-RTT TLS 1.3 con
anti-replay fail-closed vive en
el handshake signos: pareja nueva
eco/tls-cliente-cero /
eco/tls-servidor-cero sobre
127.0.0.1:18476 id externa 171,
suite ChaCha20-Poly1305 1303 y
grupos x25519/secp256r1. El NST
anuncia early_data max 1024 y el
cliente guarda VOID171 con el
max junto a ticket/PSK; al
reanudar ofrece early_data vacia
antes de pre_shared_key, manda un
registro early void con c e
traffic seq 0 y EndOfEarlyData
con llaves early seq 1, y exige
aceptacion en EncryptedExtensions
sin fallback silencioso. El
servidor valida ticket/MAC/edad/
binder y marca sha256(ticket) +
expiracion en tls-early-replay.bin
del cwd con flock, fsync y
relectura exacta antes de
responder o tocar el payload;
replay, reinicio, cache corrupta
o llena (4096 registros, sin
poda) vetan 2027 sin responder.
Aceptado el early, ecoa early +
normal (8 B) y rota el ticket.
Medido void-void completo/cero/
rotado, replay y reinicio,
s_client -early_data aceptado y
replay rechazado contra servidor
void y cliente void contra
s_server -max_early_data
-early_data con un solo
Certificate en tres conexiones;
vetos 2027 sin early al reanudar,
duplicada, cache corrupta/llena y
2026 early tras pre_shared_key.
Un solo registro early de hasta
1024 B, cache local de la misma
maquina sin poda, ticket quemado
si el early llega malformado,
loopback y cripto no tiempo
constante: C40 cumple solo
medido, C13 sigue no_cumple y
bloqueos C08..C13. Spec
congelada 0.148-rc1 intacta,
candidata 0.171-rc1. Programas
signos nuevos: catalogo 166
programas, cuenta 25188999 B.
Recibo en RECIBO.md v171,
verificacion en
`eco/verifica_v171.py`.

Desde v172 el handshake TLS
general y la cadena completa
viven combinados en signos:
pareja nueva eco/tls-cliente-
completa / eco/tls-servidor-
completa sobre 127.0.0.1:18477
id externa 172, que negocia
suites 1302/1301/1303 y grupos
x25519/secp256r1/secp384r1 con
los tres key_share, SNI
void.local, ALPN void/1 y
firmas 0804/0403/0807
ofrecidas, con status_request
en el ClientHello general. El
cliente valida en signos, antes
de CertificateVerify y de
cualquier byte de aplicacion,
la cadena hoja+intermedia+raiz
fijada (encadenado, ancla raiz
pin SPKI+modulo+sujeto, SAN,
BC/KU/EKU y must-staple), la
vigencia contra reloj de pared
(2018), las CRL DER de hoja e
intermedia del cwd (2019) y el
OCSP grapado good de la emisora
o de un delegado
id-kp-OCSPSigning (2020). La
hoja es RSA-2048, asi que la
unica firma elegible es
rsa_pss_rsae_sha256: sin 0804
ofrecido el servidor veta 2028
y un CertificateVerify de otro
algoritmo veta 2002; no hay
cadena EC/Ed25519 con OCSP en
esta pareja, declarado. El
servidor exige status_request
(ausente 2020), lee solo la
privada de la hoja y
tls-ocsp.der del cwd antes de
escuchar y grapa en la hoja.
Medido void-void e interop
OpenSSL en ambas direcciones
forzando suites y grupos, con
vetos de cadena ajena,
expirado, CRL revocado de hoja
e intermedia, OCSP revocado/
ausente/alterado y SNI/ALPN.
Sin HRR emitido, PSK,
KeyUpdate ni 0-RTT en esta
pareja, cadena fija de 3
RSA-2048, loopback y cripto no
tiempo constante: C41 cumple
solo medido, C13 sigue
no_cumple y bloqueos C08..C13.
Spec congelada 0.148-rc1
intacta, candidata 0.172-rc1.
Programas signos nuevos:
catalogo 168 programas, cuenta
26568851 B. Recibo en
RECIBO.md v172, verificacion en
`eco/verifica_v172.py`.

Desde v173 el bypass directo de
la compuerta IA queda cerrado por
permisos del SO, sin programas
signos nuevos: despliegue
endurecido con config v2,
uid_servicio dedicado distinto de
la IA, socket solo 0660 grupo
gid_ia, arbol de servicio 0700,
compilador/signos 0700 y
config/politica/publica 0600 con
hashes de despliegue; supervisor
root minimo que no lee politica ni
cliente y solo corre el sandbox de
solicitudes ya autorizadas por el
hijo uid_servicio, y modo directo
solo con user namespace o
fail-closed. Medido con ataques
directos como uid IA todo EACCES
y arranques malos exit 9: C42
cumple solo medido, C16
actualizado, bloqueos C08..C13.
Spec congelada 0.148-rc1
intacta, candidata 0.173-rc1.
Sin programas signos nuevos:
catalogo 168 programas, cuenta
26568851 B. Recibo en
RECIBO.md v173, verificacion en
`eco/verifica_v173.py`.

Desde v174 el anti-replay
persistente resiste restauracion,
borrado, snapshots y caidas de
escritura, sin programas signos
nuevos: espejo de cabeza del
testigo en dir separado y guardia
tls/antireplay.py de la cache
0-RTT con espejo de prefijo;
restaurar, truncar o borrar un
lado veta fail-closed y la cola
rota sin espejar se recupera sin
resucitar retos ni tickets.
Medido en antireplay_
restauracion de valida en ambas
corridas: C43 cumple solo medido,
bloqueos C08..C13; restaurar
ambos lados al mismo snapshot
sigue indetectable aqui (C09).
Spec congelada 0.148-rc1
intacta, candidata 0.174-rc1.
Sin programas signos nuevos:
catalogo 168 programas, cuenta
26568851 B. Recibo en
RECIBO.md v174, verificacion en
`eco/verifica_v174.py`.

Desde v175 la cripto de secretos
esta endurecida a tiempo constante
en los generadores, sin programas
signos nuevos: AES S-box aritmetica
sin tabla indexada por secreto,
GHASH/comparaciones por mascara,
escalares X25519/Ed25519/P-256/
P-384 siempre operan y eligen,
Montgomery por mascara y RSA
exponente siempre cuadrado+
multiplica+elige sin tabla por d
ni filas cero saltadas. Medido en
cripto_tiempo_constante de valida
en ambas corridas (estructural,
vectores diferenciales Ed25519/
P-256/P-384, interop OpenSSL AES/
X25519/RSA-PSS de la misma corrida
y timing grueso P-256): C44 cumple
solo medido, sin prueba formal de
canal lateral, bloqueos C08..C13.
Spec congelada 0.148-rc1 intacta,
candidata 0.175-rc1. Catalogo 168
programas, cuenta 26507515 B
(61336 B menos que v174 por
quitar tablas/ventanas). Recibo en
RECIBO.md v175, verificacion en
`eco/verifica_v175.py`.

Desde v176 el flake ECDSA 2002
esta cazado, sin programas signos
nuevos: DER minimo completo en
toda rama CertificateVerify ECDSA,
el INTEGER 00||magnitud 31 B con
bit alto ya no veta en la pareja
v142 ni general sin aes256.
Reproducido antes 4 fallos en
1329 conexiones; medido en
ecdsa_der_flake de valida en
ambas corridas con vectores DER
y 2000 conexiones pareja ECDSA
sin fallos: C45 cumple solo
medido, bloqueos C08..C13.
Spec congelada 0.148-rc1 intacta,
candidata 0.176-rc1. Catalogo 168
programas, cuenta 26508893 B
(1378 B mas que v175 por la rama
DER unificada). Recibo en
RECIBO.md v176, verificacion en
`eco/verifica_v176.py`.

Desde v177 el fuzzing adversarial
esta medido, sin programas signos
nuevos: espejo void_ia exacto
contra voidc.check, numero gigante
sin crash, JSON de politica
estricto y mutaciones contra
signos/voidc-auto reales. Medido
en fuzz_adversarial de valida en
ambas corridas con 124634 casos y
0 discrepancias: C46 cumple solo
medido, bloqueos C08..C13.
Memoria cruda nativa sin
aislamiento interno; frontera
compuerta+sandbox. Spec 0.148-rc1
semantica intacta con errata de
hashes del espejo/parser,
candidata 0.177-rc1. Catalogo 168
programas, cuenta 26508894 B
(1 B mas que v176 por prologo
REX). Recibo en RECIBO.md
v177, verificacion en
`eco/verifica_v177.py`.

Desde v178 la reproducibilidad en
entorno limpio esta medida, sin
programas signos nuevos: paquetes
publico/auditor dos veces byte a
byte sin privadas, dos arboles
limpios entornos distintos, hashes
cruzados, catalogo 168 (167 ELF + 1 veto)
x86 y punto fijo byte a byte.
Hallazgo cerrado: 5 ELF embarcados
viejos recompilados. Medido en
reproducibilidad_limpia de valida
en ambas corridas: C47 cumple solo
medido, bloqueos C08..C13. Misma
maquina/python/openssl, sin
auditoria externa. Spec 0.148-rc1
intacta, candidata 0.178-rc1.
Catalogo 168 programas, cuenta
26508894 B intacta. Recibo en
RECIBO.md v178, verificacion en
`eco/verifica_v178.py`.
