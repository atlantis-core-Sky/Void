#!/usr/bin/env python3
# void v179: endurecimiento reproducibilidad
# entorno limpio (C47 cumple solo medido en
# reproducibilidad_limpia de valida).
# void v177: endurecimiento fuzzing
# adversarial (C46 cumple solo medido
# en fuzz_adversarial de valida).
# void v176: endurecimiento flake ECDSA
# 2002 verificable (C45 cumple solo medido
# en ecdsa_der_flake de valida: DER minimo
# completo en toda rama CV ECDSA, vectores
# y 2000 conexiones sin fallos; C08..C13
# siguen no_cumple).
# Base v175: endurecimiento cripto tiempo
# constante verificable (C44 cumple solo
# medido en cripto_tiempo_constante de
# valida: estructural AES/GHASH/escalares/
# RSA/comparaciones, vectores diferenciales
# Ed25519/P-256/P-384 y timing grueso
# P-256; sin prueba formal de canal
# lateral, C08..C13 siguen no_cumple).
# Base v174: endurecimiento anti-replay
# persistente verificable (C43 cumple solo
# medido en antireplay_restauracion de
# valida: espejo testigo y guardia cache
# 0-RTT contra restauracion/borrado;
# C08..C13 siguen no_cumple).
# Base v173: endurecimiento bypass
# compuerta IA verificable (C42 cumple
# solo medido en el despliegue con
# aislamiento_ia endurecido: uid_servicio
# dedicado, socket 0660, arbol 0700,
# supervisor root minimo, ataques
# directos EACCES como uid IA; C16
# actualizado a ese despliegue, C08..C13
# siguen no_cumple).
# Base v172: handshake general +
# cadena/vigencia/CRL/OCSP
# combinados en signos verificable
# (C41 cumple solo medido en
# tls_completa_signos, C13 sigue
# no_cumple sin cadena EC/Ed con
# OCSP, cadena variable ni
# responder publico).
# Base v171: 0-RTT TLS en signos con
# anti-replay fail-closed verificable
# (C40 cumple solo medido en
# tls_cero_signos, C13 sigue
# no_cumple sin cadena variable ni
# responder publico).
# Base v170: reanudacion/NST propio
# TLS en signos verificable (C39).
# Base v169: PSK externo + KeyUpdate
# TLS en signos verificable (C38
# cumple solo medido via valida con
# pareja tls-cliente-psk/tls-servidor-
# psk: PSK externo 32 B de
# tls-psk.bin, identidad void-psk-169,
# solo psk_dhe_ke, binder ext, sin
# Certificate/CV con PSK, KeyUpdate
# pedido/respuesta con rotacion
# traffic upd, interop OpenSSL -psk,
# vetos 2025; sin reanudacion/NST
# propio, 0-RTT ni responder publico,
# C13 sigue no_cumple).
# Base v168: firma OCSP validada dentro
# del proceso signos verificable (C37
# cumple solo medido via valida con
# eco/ocsp-valida-signos: lee
# tls-ocsp-descargada.der del cwd,
# valida en signos cadena fijada y
# respuesta OCSP entera de emisora o
# delegado, pipeline v161 descarga ->
# v168 valida, vetos 2024; sin
# PSK/KeyUpdate ni responder publico,
# C13 sigue no_cumple).
# Base v167: HelloRetryRequest TLS en
# signos verificable (C36 cumple solo
# medido via valida con pareja
# tls-cliente-hrr/tls-servidor-hrr:
# cliente ofrece grupos x25519/
# secp256r1/secp384r1 con un solo
# share x25519, servidor emite HRR
# con grupo preferido y cookie,
# transcript message_hash y CH2 con
# unico share pedido, interop
# OpenSSL ambas direcciones y vetos
# 2023; sin PSK/KeyUpdate/0-RTT, C13
# sigue no_cumple).
# Base v166: Ed25519 TLS en signos
# verificable (C35 cumple solo medido
# via valida con pareja
# tls-cliente-ed25519/tls-servidor-
# ed25519 negociando firmas RSA-PSS/
# ECDSA/Ed25519 con SHA-512, campo mod
# 2^255-19, Edwards y verificacion
# estricta en signos, preferencia
# Ed25519, sobre grupos/suites v165,
# interop OpenSSL forzando Ed25519 en
# suite x grupo y regresion RSA/EC,
# vetos 2023/2011/2001/2002/2004; sin
# HRR emitido declarado, C13 sigue
# no_cumple).
# Base v165: secp384r1 TLS en signos
# verificable (C34 cumple solo medido
# via valida con pareja
# tls-cliente-secp384/tls-servidor-
# secp384 negociando grupos x25519/
# secp256r1/secp384r1 con ECDH P-384
# en signos, preferencia secp384r1,
# sobre suites 1302/1301/1303 y firmas
# RSA-PSS/ECDSA, interop OpenSSL
# forzando secp384r1 en suite x firma
# y regresion de grupos, vetos
# 2023/2004; sin Ed25519/HRR emitido
# declarados, C13 sigue no_cumple).
# Base v164: AES-256-GCM/SHA-384 TLS en
# signos verificable (C33 cumple solo
# medido via valida con pareja
# tls-cliente-aes256/tls-servidor-
# aes256 negociando suites 1302/1301/
# 1303, preferencia AES-256, interop
# OpenSSL forzando 1302 en grupo x
# firma y regresion 1301/1303, vetos
# 2023/2004; sin secp384r1/HRR
# declarados, C13 sigue no_cumple).
# Base v163: AES-GCM TLS en signos
# verificable (C32 cumple solo medido
# via valida con pareja tls-cliente-
# aesgcm/tls-servidor-aesgcm
# negociando suites 1301 AES-128-GCM
# y 1303 ChaCha con AES-128 y GHASH
# en signos, preferencia AES, interop
# OpenSSL forzando ambas suites y
# vetos 2023/2004; sin AES-256-GCM/
# secp384r1/HRR declarados, C13 sigue
# no_cumple).
# Base v162: handshake TLS general en
# signos verificable (C31 cumple solo
# medido via valida con pareja
# tls-cliente-general/tls-servidor-
# general negociando x25519+secp256r1
# y RSA-PSS+ECDSA, suite 1303, SNI/
# ALPN, interop OpenSSL ambas
# direcciones y vetos 2023/2015/2016/
# 2001; sin AES-GCM/secp384r1/HRR
# declarados, C13 sigue no_cumple).
# Base v161: OCSP por red dentro del
# proceso signos verificable (C30 cumple
# solo medido via valida con
# eco/ocsp-red-signos contra el responder
# real de OpenSSL en loopback; C13 sigue
# no_cumple sin responder publico ni TLS
# general). Ningun bloqueo se cierra:
# listo_para_1_0 falso.
# Base v160: matriz de bloqueos 1.0
# actualizada y verificable (C29 cumple
# solo medido via valida con estable/
# matriz.py: C08..C13 no_cumple con la
# evidencia acumulada v151..v159, ruta
# de cierre y comando concreto por
# bloqueo, vetos exit 9 al maquillar
# listo_para_1_0, cerrar un bloqueo o
# vaciar la matriz). Ningun bloqueo se
# cierra: listo_para_1_0 falso.
# Base v159: negociacion TLS 1.3 general
# verificable (C28 cumple solo medido
# via valida; C13 sigue no_cumple).
# Base v158: descarga de revocacion
# dentro del proceso signos verificable
# (C27 cumple solo medido via valida).
# Base v157: status_request_v2
# verificable y C07 cerrado con el
# recibo ARM nativo real de DK
# (C26 y C07 cumplen solo medidos).
# Base v156: revocacion en el ciclo del
# handshake de signos (C25 cumple solo
# medido via valida).
# Base v155: CRL por red verificable
# (C24 cumple solo medido via valida).
# Base v154: OCSP por red verificable
# (C23 cumple solo medido via valida).
# Base v153: OCSP stapling en signos
# (C22 cumple solo medido).
# Base v152: OCSP stapling TLS 1.3
# verificable (C21 cumple solo medido via
# valida con tls/stapling.py y delegado
# id-kp-OCSPSigning contra OpenSSL:
# status_request en ClientHello, grapada
# en Certificate y handshake real
# s_server -status_file; sin OCSP por red
# ni handshake de signos, C13 sigue
# no_cumple y listo_para_1_0 falso).
# Base v151: OCSP local verificable
# (C20 cumple solo medido via valida).
# Base v150: candidata estable final verificable
# (C19 cumple solo medido via valida con la
# matriz C07..C13 de estable/candidata.py;
# candidata 0.150-rc1 sobre spec 0.148-rc1,
# listo_para_1_0 falso).
# Base v149: ceremonia raiz offline verificable
# Base v148: candidata estable, spec congelada
# Base v147: paquete pa' auditor externo
# determinista (auditoria-externa con SBOM
# en el manifiesto; C11 sigue no_cumple:
# preparacion final y candidata congelada,
# no auditoria de un tercero ni 1.0).
# Base v146: paquete GPU real Vulkan.
# Base v145: paquete ARM nativo Termux.
# Base v144: iam-real en el manifiesto; C08 sigue
# no_cumple: adaptador listo y referencia
# local probada no es proveedor real).
# Base v143: cadena EC SNI/ALPN/vigencia/
# CRL en signos (pareja cadena-ec en el
# manifiesto; C13 sigue no_cumple: cadena
# EC fija medida no es TLS general).
# Base v142: TLS ECDSA P-256 en signos
# (pareja ECDSA en el manifiesto; C13
# sigue no_cumple: firma ECDSA medida no
# es TLS de produccion general).
# Base v141: IAM ES256 en signos
# (eco/iam-es256 en el manifiesto; C08
# sigue no_cumple sin proveedor real:
# verificar ES256 no es tener Keycloak).
# Base v140: aislamiento IA/compuerta
# (endurecido en v173, ver cabecera).
# Base v139: revocacion CRL en signos.
# Base v138 vigencia, v137 cadena/SNI/ALPN.
# Base v136:
# preparacion de auditoria externa
# con politica externa de capacidades (C15:
# la llave declarada no autoriza; cumple solo
# medido en despliegue con valida completa).
# Base v135: ancla autenticada y reserva
# atomica (hallazgos GPT v131 cerrados;
# C09 sigue no_cumple: misma maquina).
# Base v134: preparacion de auditoria externa
# y criterios 1.0, con C14 cerrado medido: con
# --con-despliegue corre publico/despliega.py
# desde este arbol a un temporal y solo marca
# C14 cumple si el origen no tenia privadas y
# las 5 insignias corrieron con claves propias
# frescas en la copia. Sin esa bandera C14 va
# no_verificado_aqui, no cumple de prosa.
# Esto NO es una auditoria
# externa: es el paquete y la compuerta que un
# auditor independiente puede correr sin creer
# el recibo. Solo biblioteca estandar; no
# importa voidc ni hace_*, no lee RECIBO.md.
# Mide en esta corrida: inventario del arbol
# publico con huella sha256, escaneo de
# material privado incluido fail-closed,
# enlaces simbolicos, permisos 0600 de las
# privadas locales si existen, hashes del
# manifiesto de confianza, catalogo.eco contra
# los signos en disco (bytes y sha256-16 por
# entrada) y, salvo --sin-valida, la corrida
# confianza/valida.py --publico como proceso
# separado (rotacion, firma, hashes, cadena,
# rechazos y punto fijo x86 sin privadas).
# Los criterios 1.0 que esta maquina no puede
# cerrar se declaran no_cumple con su bloqueo,
# nunca se fingen: proveedor IAM real, ARM
# nativo, ancla en otra maquina/TPM/HSM, claves
# de produccion, auditoria externa, GPU real,
# TLS de produccion. Salida: un JSON. Exit 0 si la
# preparacion pasa (aunque 1.0 siga bloqueado);
# con --estricto-1.0 exit 1 mientras falte un
# criterio bloqueante. Sin emojis.
import hashlib, hmac, json, os, re, stat, struct
import secrets, subprocess, sys, tempfile, time

AQUI = os.path.dirname(os.path.abspath(__file__))
VERSION = 205
# Rangos de emoji pictografico; los signos void
# usan simbolos tecnicos y quedan fuera de este
# escaneo, que solo mira auditoria/*.md y este
# archivo.
# Familia clave v192 (auditor v191): escapes
# llave/clave/tls-foo-bar.pem, llave.txt,
# clave.txt, llave.der, cert.pem, .env.local,
# privada/datos.txt, llave.pem.txt y contenido
# PEM cifrado con headers/sin END, DER PKCS8/
# SEC1/PKCS1, base64 sin header de DER privada,
# semilla=/d=/D= hex largo y JSON. Publica
# solo exime .txt sin marca privada y el
# contenido se escanea igual (semilla en
# clave-publica.txt caza). Cert publico
# tls-*-cert.pem y CRL/OCSP DER no cazan:
# DER privada se distingue por estructura.
# Familia clave v194 (auditor v192 REPORT-ae4590a5):
# allowlist, no denylist suelta. Nombre: solo
# eximen publica exacta clave-*-publica.txt y
# cert TLS exacto tls-...-(cert|hoja|intermedia|
# raiz).pem; todo lo demas con marca clave/llave/
# key/secret/credential/token/semilla/private o
# extension de llave (.p8/.pkcs8/.ppk/.kdbx/.ovpn/
# .key/.p12/.pfx/.keystore/.jks) o dir privada/
# llaves/keys/secrets/credentials/.aws/.ssh es
# privada, con homografos normalizados.
# Contenido: PEM/PGP/OpenSSH binario, DER PKCS8
# claro/cifrado/SEC1/PKCS1, base64 DER en lineas
# de 64, campos private_key/clave/semilla/d con
# valor hex/b64 (incl. escapes unicode/hex y
# semilla pegada), hex largo que decodifica a
# marcador privado. Cert/CRL DER publicos no
# cazan: DER privada se distingue por estructura.
# Puerta clave: fuente unica importada
# eco/puerta.py, sin copias sincronizadas.
import importlib.util as _ilu_puerta
# v200: sin bytecode antes de cargar puerta; si no, audita
# genera eco/__pycache__ y se auto-invalida en inventario().
sys.dont_write_bytecode=True
os.environ['PYTHONDONTWRITEBYTECODE']='1'


def _carga_puerta():
    _aqui = os.path.dirname(
        os.path.abspath(__file__))
    for _cand in (
            os.path.join(_aqui, "..", "eco",
                         "puerta.py"),):
        if os.path.isfile(_cand):
            _sp = _ilu_puerta.spec_from_file_location(
                "void_puerta", _cand)
            _mod = _ilu_puerta.module_from_spec(_sp)
            _sp.loader.exec_module(_mod)
            return _mod
    raise ImportError(
        "falta eco/puerta.py (fuente unica)")


_puerta = _carga_puerta()
es_privada = _puerta.es_privada
contenido_privado = _puerta.contenido_privado

RE_EMOJI = re.compile(
    "[\U0001F300-\U0001FAFF\u2600-\u26FF"
    "\u2700-\u27BF]")
RE_SHA = re.compile(r"^[0-9a-f]{64}$")


class Falla(Exception):
    pass


def exige(cond, msg):
    if not cond:
        raise Falla(msg)


# Familia clave/tls v186: clave-*-privada.txt,
# tls-*-clave-privada.pem, tls-clave.pem y variantes
# sin "privada" (tls-clave-rota.pem, tls-*-clave.pem,
# clave-*-privada.pem, guion bajo, mayusculas, .bak).








def inventario(raiz, publico):
    incluidos, privadas = [], []
    for carpeta, dirs, archivos in os.walk(raiz):
        for d in dirs:
            exige(not os.path.islink(
                os.path.join(carpeta, d)),
                "directorio symlink en el arbol: "
                + os.path.relpath(
                    os.path.join(carpeta, d), raiz))
        exige("__pycache__" not in dirs,
              "__pycache__ sin autenticar en el arbol")
        dirs[:] = sorted(dirs)
        for nombre in sorted(archivos):
            exige(not nombre.endswith((".pyc", ".pyo")),
                  "bytecode sin autenticar: " + nombre)
            ruta = os.path.join(carpeta, nombre)
            rel = os.path.relpath(ruta, raiz)
            exige(not os.path.islink(ruta),
                  f"enlace simbolico en el arbol: {rel}")
            exige(stat.S_ISREG(os.lstat(ruta).st_mode),
                  f"archivo no regular: {rel}")
            exige(os.lstat(ruta).st_nlink == 1,
                  f"hardlink en el arbol: {rel}")
            if es_privada(rel):
                privadas.append(rel)
                continue
            if rel == "PUBLICO.json":
                continue
            datos = open(ruta, "rb").read()
            exige(not contenido_privado(datos, rel),
                  f"contenido privado incluido: {rel}")
            incluidos.append((rel, ruta, datos))
    incluidos.sort(key=lambda x: x[0])
    privadas.sort()
    if publico:
        exige(not privadas,
              "modo publico con privadas presentes: "
              + ", ".join(privadas))
    permisos = {}
    for rel in privadas:
        modo = os.stat(os.path.join(raiz, rel)).st_mode & 0o777
        permisos[rel] = oct(modo)
        exige(modo == 0o600,
              f"privada local sin 0600: {rel} {oct(modo)}")
    huella = hashlib.sha256()
    elf = {"x86_64": 0, "arm64": 0, "otro": 0}
    signos = [x for x in incluidos
              if x[0].endswith(".signos")]
    for rel, ruta, datos in incluidos:
        huella.update(rel.encode())
        huella.update(b"\0")
        huella.update(hashlib.sha256(datos).digest())
        if datos[:4] == b"\x7fELF" and len(datos) >= 20:
            maquina = struct.unpack("<H", datos[18:20])[0]
            clave = {62: "x86_64", 183: "arm64"}.get(
                maquina, "otro")
            elf[clave] += 1
    return {
        "archivos_publicos": len(incluidos),
        "bytes_publicos": sum(len(d) for _, _, d in incluidos),
        "huella_arbol_publico": huella.hexdigest(),
        "privadas_excluidas": privadas,
        "permisos_privadas": permisos,
        "signos_archivos": len(signos),
        "signos_bytes_todos": sum(len(d) for _, _, d in signos),
        "elf": elf,
        "python_archivos": sum(
            1 for rel, _, _ in incluidos
            if rel.endswith(".py")),
    }


def comprueba_manifiesto(raiz):
    ruta = os.path.join(raiz, "confianza", "MANIFIESTO.json")
    exige(os.path.isfile(ruta), "falta confianza/MANIFIESTO.json")
    datos = json.load(open(ruta, encoding="utf-8"))
    exige(datos.get("version") == VERSION,
          f"manifiesto no es v{VERSION}")
    rutas = [e["ruta"] for e in datos["archivos"]]
    for clave in ("auditoria/audita.py",
                  "auditoria/README.md",
                  "auditoria/CRITERIOS-1.0.md",
                  "auditoria/MODELO-AMENAZAS.md",
                  "eco/verifica_v133.py",
                  "publico/despliega.py",
                  "eco/verifica_v134.py",
                  "eco/clave-cliente-testigo-publica.txt",
                  "eco/clave-cliente2-testigo-publica.txt",
                  "eco/verifica_v135.py",
                  "politica/servicio.py",
                  "politica/aisla_ayudante.py",
                  "eco/verifica_v140.py",
                  "eco/iam-es256",
                  "eco/iam-es256.signos",
                  "eco/verifica_v141.py",
                  "eco/tls-cliente-ecdsa",
                  "eco/tls-cliente-ecdsa.signos",
                  "eco/tls-servidor-ecdsa",
                  "eco/tls-servidor-ecdsa.signos",
                  "eco/tls-ecdsa-cert.pem",
                  "eco/verifica_v142.py",
                  "eco/tls-cliente-cadena-ec",
                  "eco/tls-cliente-cadena-ec.signos",
                  "eco/tls-servidor-cadena-ec",
                  "eco/tls-servidor-cadena-ec.signos",
                  "eco/tls-cadena-ec-raiz.pem",
                  "eco/tls-cadena-ec-intermedia.pem",
                  "eco/tls-cadena-ec-hoja.pem",
                  "eco/tls-crl-ec-hoja.der",
                  "eco/tls-crl-ec-intermedia.der",
                  "eco/verifica_v143.py",
                  "iam-real/scim.py",
                  "iam-real/servidor_referencia.py",
                  "iam-real/README.md",
                  "eco/verifica_v145.py",
                  "gpu-real/corre-gpu.py",
                  "gpu-real/README.md",
                  "gpu-real/MANIFIESTO-GPU.json",
                  "gpu-real/kernels/suma-i32.spv",
                  "gpu-real/kernels/suma-i32.ptx",
                  "gpu-real/kernels/matmul-f32.spv",
                  "gpu-real/kernels/matmul-f32.ptx",
                  "gpu-real/kernels/matmul-f16.spv",
                  "gpu-real/kernels/matmul-f16.ptx",
                  "gpu-real/specs/suma-i32.bin",
                  "gpu-real/specs/matmul-f32.bin",
                  "gpu-real/specs/matmul-f16.bin",
                  "eco/hace_paquete_gpu.py",
                  "eco/verifica_v146.py",
                  "auditoria-externa/README.md",
                  "auditoria-externa/GUIA.md",
                  "auditoria-externa/ALCANCE.md",
                  "auditoria-externa/COMANDOS.md",
                  "auditoria-externa/PLANTILLA-HALLAZGOS.md",
                  "auditoria-externa/audita-paquete.py",
                  "auditoria-externa/SBOM.json",
                  "auditoria-externa/MANIFIESTO-AUDITORIA.json",
                  "eco/hace_paquete_auditoria.py",
                  "eco/verifica_v147.py",
                  "estable/README.md",
                  "estable/congela.py",
                  "estable/SPEC-CONGELADA.json",
                  "eco/verifica_v148.py",
                  "raiz-offline/README.md",
                  "raiz-offline/ceremonia.py",
                  "eco/verifica_v149.py",
                  "estable/candidata.py",
                  "estable/CANDIDATA.json",
                  "eco/verifica_v150.py",
                  "tls/ocsp.py",
                  "tls/README.md",
                  "eco/verifica_v151.py",
                  "tls/stapling.py",
                  "eco/verifica_v152.py",
                  "eco/tls-cliente-ocsp",
                  "eco/tls-cliente-ocsp.signos",
                  "eco/tls-servidor-ocsp",
                  "eco/tls-servidor-ocsp.signos",
                  "eco/tls-cadena-ocsp-raiz.pem",
                  "eco/tls-cadena-ocsp-intermedia.pem",
                  "eco/tls-cadena-ocsp-hoja.pem",
                  "eco/tls-crl-ocsp-hoja.der",
                  "eco/tls-crl-ocsp-intermedia.der",
                  "eco/tls-ocsp.der",
                  "eco/tls-ocsp-delegado.der",
                  "eco/verifica_v153.py",
                  "tls/ocsp_red.py",
                  "eco/verifica_v154.py",
                  "tls/crl_red.py",
                  "eco/verifica_v155.py",
                  "tls/revocacion.py",
                  "eco/verifica_v156.py",
                  "arm-nativo/RECIBO-ARM-GEOVANY.json",
                  "arm-nativo/verifica-recibo.py",
                  "tls/status_v2.py",
                  "eco/verifica_v157.py",
                  "eco/descarga-revocacion",
                  "eco/descarga-revocacion.signos",
                  "eco/hace_descarga.py",
                  "eco/verifica_v158.py",
                  "tls/general.py",
                  "eco/verifica_v159.py",
                  "estable/matriz.py",
                  "eco/verifica_v160.py",
                  "eco/ocsp-red-signos",
                  "eco/ocsp-red-signos.signos",
                  "eco/hace_ocsp_red.py",
                  "eco/verifica_v161.py",
                  "eco/tls-cliente-general",
                  "eco/tls-cliente-general.signos",
                  "eco/tls-servidor-general",
                  "eco/tls-servidor-general.signos",
                  "eco/verifica_v162.py",
                  "eco/tls-cliente-aesgcm",
                  "eco/tls-cliente-aesgcm.signos",
                  "eco/tls-servidor-aesgcm",
                  "eco/tls-servidor-aesgcm.signos",
                  "eco/verifica_v163.py",
                  "eco/tls-cliente-aes256",
                  "eco/tls-cliente-aes256.signos",
                  "eco/tls-servidor-aes256",
                  "eco/tls-servidor-aes256.signos",
                  "eco/verifica_v164.py",
                  "eco/tls-cliente-secp384",
                  "eco/tls-cliente-secp384.signos",
                  "eco/tls-servidor-secp384",
                  "eco/tls-servidor-secp384.signos",
                  "eco/verifica_v165.py",
                  "eco/tls-cliente-ed25519",
                  "eco/tls-cliente-ed25519.signos",
                  "eco/tls-servidor-ed25519",
                  "eco/tls-servidor-ed25519.signos",
                  "eco/tls-ed25519-cert.pem",
                  "eco/verifica_v166.py",
                  "eco/tls-cliente-hrr",
                  "eco/tls-cliente-hrr.signos",
                  "eco/tls-servidor-hrr",
                  "eco/tls-servidor-hrr.signos",
                  "eco/verifica_v167.py",
                  "eco/ocsp-valida-signos",
                  "eco/ocsp-valida-signos.signos",
                  "eco/verifica_v168.py",
                  "eco/tls-cliente-psk",
                  "eco/tls-cliente-psk.signos",
                  "eco/tls-servidor-psk",
                  "eco/tls-servidor-psk.signos",
                  "eco/verifica_v169.py",
                  "eco/tls-cliente-reanuda",
                  "eco/tls-cliente-reanuda.signos",
                  "eco/tls-servidor-reanuda",
                  "eco/tls-servidor-reanuda.signos",
                  "eco/verifica_v170.py",
                  "eco/tls-cliente-cero",
                  "eco/tls-cliente-cero.signos",
                  "eco/tls-servidor-cero",
                  "eco/tls-servidor-cero.signos",
                  "eco/verifica_v171.py",
                  "eco/tls-cliente-completa",
                  "eco/tls-cliente-completa.signos",
                  "eco/tls-servidor-completa",
                  "eco/tls-servidor-completa.signos",
                  "eco/verifica_v172.py"):
        exige(clave in rutas, f"manifiesto sin {clave}")
    total = 0
    for e in datos["archivos"]:
        rel = e["ruta"]
        exige(not es_privada(rel),
              f"privada en manifiesto: {rel}")
        cuerpo = open(os.path.join(raiz, rel), "rb").read()
        exige(len(cuerpo) == e["bytes"]
              and hashlib.sha256(cuerpo).hexdigest()
              == e["sha256"], f"hash no calza: {rel}")
        exige(not contenido_privado(cuerpo, rel),
              f"contenido privado en clave: {rel}")
        total += len(cuerpo)
    return {"archivos": len(rutas), "bytes": total,
            "manifiesto_sha256": hashlib.sha256(
                open(ruta, "rb").read()).hexdigest()}


def comprueba_catalogo(raiz):
    ruta = os.path.join(raiz, "eco", "catalogo.eco")
    exige(os.path.isfile(ruta), "falta eco/catalogo.eco")
    entradas, total = 0, 0
    for linea in open(ruta, encoding="utf-8"):
        if linea.startswith("#") or not linea.strip():
            continue
        partes = linea.rstrip("\n").split("|")
        exige(len(partes) == 7, f"catalogo mal: {linea!r}")
        nombre, _forma, _nodos, byt, _fnv, sha, _cap = partes
        candidatas = (
            os.path.join(raiz, "ejemplos", nombre + ".signos"),
            os.path.join(raiz, nombre + ".signos"),
            os.path.join(raiz, "eco", nombre + ".signos"))
        archivo = next((c for c in candidatas
                        if os.path.isfile(c)), None)
        exige(archivo, f"catalogo sin signos: {nombre}")
        datos = open(archivo, "rb").read()
        exige(len(datos) == int(byt)
              and hashlib.sha256(datos).hexdigest()[:16] == sha,
              f"catalogo no calza: {nombre}")
        entradas += 1
        total += len(datos)
    return {"programas": entradas, "bytes_signos": total}


def comprueba_sin_emojis(raiz):
    revisados = []
    for carpeta, nombres in (
            ("auditoria",
             ("audita.py", "README.md",
              "CRITERIOS-1.0.md",
              "MODELO-AMENAZAS.md")),
            ("auditoria-externa",
             ("README.md", "GUIA.md",
              "ALCANCE.md", "COMANDOS.md",
              "PLANTILLA-HALLAZGOS.md",
              "audita-paquete.py")),
            ("estable",
             ("README.md", "congela.py",
              "candidata.py")),
            ("tls",
             ("README.md", "ocsp.py",
              "stapling.py", "ocsp_red.py",
              "crl_red.py", "revocacion.py",
              "status_v2.py",
              "general.py")),
            ("arm-nativo",
             ("README.md", "corre-arm.py",
              "verifica-recibo.py"))):
        for nombre in nombres:
            ruta = os.path.join(raiz, carpeta, nombre)
            exige(os.path.isfile(ruta),
                  f"falta {carpeta}/{nombre}")
            texto = open(ruta, encoding="utf-8").read()
            exige(not RE_EMOJI.search(texto),
                  f"emoji en {carpeta}/{nombre}")
            revisados.append(carpeta + "/" + nombre)
    return revisados


_SECCIONES_OK = frozenset(['aislamiento_ia', 'ancla_monotona_signos', 'antireplay_persistente', 'antireplay_restauracion', 'arm_nativo', 'cadena', 'candidata_final', 'cripto_tiempo_constante', 'ecdsa_der_flake', 'firma_manifiesto', 'frontera_seguridad', 'fuzz_adversarial', 'iam_es256', 'iam_scim', 'insignia_iam', 'insignia_idp_tls', 'insignia_idp_tls_externo', 'integracion_emerson', 'integracion_hast_bloqueos', 'integracion_v183', 'manifiesto', 'matriz_bloqueos', 'matriz_definitiva', 'politica_externa', 'punto_fijo_x86', 'raiz_offline', 'reproducibilidad_limpia', 'residuales_v184', 'rotacion_clave', 'spec_congelada', 'tls_aes256_signos', 'tls_aesgcm_signos', 'tls_cadena_ec', 'tls_cero_signos', 'tls_completa_signos', 'tls_crl_red', 'tls_descarga_signos', 'tls_ecdsa', 'tls_ed25519_signos', 'tls_general', 'tls_general_signos', 'tls_hrr_signos', 'tls_ocsp', 'tls_ocsp_red', 'tls_ocsp_red_signos', 'tls_ocsp_signos', 'tls_ocsp_valida_signos', 'tls_psk_signos', 'tls_reanuda_signos', 'tls_revocacion', 'tls_secp384_signos', 'tls_stapling', 'tls_status_v2', 'v185_medida', 'v186_medida', 'v187_medida', 'v188_medida', 'v189_medida', 'v190_medida', 'v191_medida', 'v192_medida', 'v193_medida', 'v194_medida', 'v195_medida', 'v196_medida', 'v197_medida', 'v198_medida', 'v199_medida', 'v200_medida', 'v201_medida', 'v202_medida', 'v203_medida', 'v204_medida', 'v205_medida'])

def _redacta_borde(t):
    # v208 borde exige/error/ventana: tokens12+
    # y rutas fuera antes de log/checkpoint.
    t = re.sub(r"/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]*",
               "[ruta]", t)
    return re.sub(r"[A-Za-z0-9+/=_-]{12,}",
                  "[redactado]", t)

def corre_valida_publico(raiz):
    try:
        __import__("resource").setrlimit(
            __import__("resource").RLIMIT_CORE, (0, 0))
    except Exception:
        pass
    # 3600 s: valida --publico v199 con
    # escaneo puerta medido 1221 s en
    # extraccion limpia (auditor); el plazo
    # no baja ningun chequeo, solo espera.
    _mlock_ok = False
    try:
        _mlock_ok = __import__("ctypes").CDLL(
            None).mlockall(1) == 0
    except Exception:
        _mlock_ok = False
    t0 = time.perf_counter()
    # v208 estructurado: checkpoint temporal fuera
    # del arbol (no muta paquete), audita lee la
    # ultima FALLA del archivo; ventana texto solo
    # respaldo si checkpoint borrado/manipulado.
    _ckdir = tempfile.mkdtemp(prefix="void-ck-")
    os.chmod(_ckdir, 0o700)
    _ckruta = os.path.join(_ckdir, "checkpoint.jsonl")
    _corrida = secrets.token_hex(16)
    _secreto = secrets.token_hex(32)
    _fd = os.open(_ckruta,
                  os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                  0o600)
    os.close(_fd)
    class _Ck: name = _ckruta
    _ck = _Ck()
    try:
        r = subprocess.run(
            [sys.executable, "-B",
             os.path.join(raiz, "confianza", "valida.py"),
             "--publico"],
            capture_output=True, text=True, timeout=3600,
            env={**os.environ,
                 "VOID_VALIDA_CHECKPOINT": _ck.name,
                 "VOID_VALIDA_CORRIDA": _corrida,
                 "VOID_VALIDA_SECRETO": _secreto})
        _causa = ""
        try:
            _st = os.lstat(_ck.name)
            if (os.path.islink(_ck.name)
                    or not stat.S_ISREG(_st.st_mode)
                    or (_st.st_mode & 0o077)):
                raise OSError("checkpoint inseguro")
            _vistas = set(); _tras_falla = False; _n = 0
            for _ln in open(_ck.name, encoding="utf-8"):
                _d = json.loads(_ln)
                if (not isinstance(_d, dict)
                        or _d.get("corrida") != _corrida
                        or not hmac.compare_digest(
                            str(_d.get("firma")), hmac.new(
                            _secreto.encode(), json.dumps(
                                {k: v for k, v in _d.items()
                                 if k != "firma"},
                                sort_keys=True).encode(),
                            hashlib.sha256).hexdigest()[:32])
                        or _d.get("seccion") not in _SECCIONES_OK
                        or (_d.get("seccion") == "rotacion_clave"
                            and _n != 0)
                        or _d.get("seccion") in _vistas
                        or _d.get("n") != _n + 1
                        or _tras_falla):
                    _causa = "checkpoint manipulado/invalido"
                    continue
                _vistas.add(_d.get("seccion")); _n += 1
                if _d.get("mlock_ok") is False:
                    _causa = (_causa + " residual_mlock_false").strip()
                if _d.get("estado") == "FALLA":
                    _tras_falla = True
                if (isinstance(_d, dict)
                        and _d.get("estado") == "FALLA"
                        and isinstance(_d.get("seccion"), str)
                        and isinstance(_d.get("error"), str)):
                    _causa = ("checkpoint seccion=%s clase=%s "
                              "error=%s" % (_d["seccion"][:80],
                              str(_d.get("clase"))[:40],
                              _d["error"][:240]))
                elif not (isinstance(_d, dict)
                          and _d.get("estado") in ("ok", "FALLA")):
                    _causa = "checkpoint manipulado/invalido"
        except Exception:
            _causa = "checkpoint borrado/invalido"
    finally:
        try:
            os.unlink(_ck.name); os.rmdir(_ckdir)
        except OSError:
            pass
    ms = (time.perf_counter() - t0) * 1000
    _salida = r.stdout + r.stderr
    _m = list(re.finditer(
        r"\[\d{2}:\d{2}:\d{2}\] seccion \S+ FALLA", _salida))
    _i = _m[-1].start() if _m else -1
    _ventana = (_salida[max(0, _i - 500):_i + 1500]
                if _i >= 0 else _salida[-4000:])
    exige(r.returncode == 0,
          "valida --publico fallo: "
          + _redacta_borde(_causa)
          + f" | salida_longitud={0 if len(_salida)==0 else 1000 if len(_salida)<=1000 else 10000 if len(_salida)<=10000 else 100000}")
    datos = json.loads(r.stdout)
    exige(datos.get("ok") and datos.get("version") == VERSION,
          "valida --publico no ok v179")
    exige(datos["rotacion_clave"]["epoca_vigente"] == 2,
          "epoca vigente no es 2")
    exige(len(datos["insignias_omitidas"]) == 5,
          "insignias omitidas no declaradas")
    return {"ok": True, "ms": round(ms, 1),
            "epoca_vigente": 2,
            "insignias_omitidas":
                datos["insignias_omitidas"],
            "punto_fijo_x86": datos.get("punto_fijo_x86"),
            "spec_congelada": datos.get(
                "spec_congelada"),
            "raiz_offline": datos.get(
                "raiz_offline"),
            "candidata_final": datos.get(
                "candidata_final"),
            "tls_ocsp": datos.get("tls_ocsp"),
            "tls_stapling": datos.get(
                "tls_stapling"),
            "tls_ocsp_signos": datos.get(
                "tls_ocsp_signos"),
            "tls_ocsp_red": datos.get(
                "tls_ocsp_red"),
            "tls_crl_red": datos.get(
                "tls_crl_red"),
            "tls_revocacion": datos.get(
                "tls_revocacion"),
            "arm_nativo": datos.get(
                "arm_nativo"),
            "tls_status_v2": datos.get(
                "tls_status_v2"),
            "tls_descarga_signos": datos.get(
                "tls_descarga_signos"),
            "tls_general": datos.get(
                "tls_general"),
            "matriz_bloqueos": datos.get(
                "matriz_bloqueos"),
            "tls_ocsp_red_signos": datos.get(
                "tls_ocsp_red_signos"),
            "tls_general_signos": datos.get(
                "tls_general_signos"),
            "tls_aesgcm_signos": datos.get(
                "tls_aesgcm_signos"),
            "tls_aes256_signos": datos.get(
                "tls_aes256_signos"),
            "tls_secp384_signos": datos.get(
                "tls_secp384_signos"),
            "tls_ed25519_signos": datos.get(
                "tls_ed25519_signos"),
            "tls_hrr_signos": datos.get(
                "tls_hrr_signos"),
            "tls_ocsp_valida_signos": datos.get(
                "tls_ocsp_valida_signos"),
            "tls_psk_signos": datos.get(
                "tls_psk_signos"),
            "tls_reanuda_signos": datos.get(
                "tls_reanuda_signos"),
            "tls_cero_signos": datos.get(
                "tls_cero_signos"),
            "tls_completa_signos": datos.get(
                "tls_completa_signos"),
            "antireplay_restauracion": datos.get(
                "antireplay_restauracion"),
            "cripto_tiempo_constante": datos.get(
                "cripto_tiempo_constante"),
            "ecdsa_der_flake": datos.get(
                "ecdsa_der_flake"),
            "fuzz_adversarial": datos.get(
                "fuzz_adversarial"),
            "reproducibilidad_limpia": datos.get(
                "reproducibilidad_limpia"),
            "integracion_emerson": datos.get(
                "integracion_emerson"),
            "frontera_seguridad": datos.get(
                "frontera_seguridad"),
            # auditor v189: sin estas claves c50..c61
            # subreportaban no_verificado_aqui
            # aunque valida las midio en la misma
            # corrida.
            "matriz_definitiva": datos.get(
                "matriz_definitiva"),
            "integracion_hast_bloqueos": datos.get(
                "integracion_hast_bloqueos"),
            "integracion_v183": datos.get(
                "integracion_v183"),
            "residuales_v184": datos.get(
                "residuales_v184"),
            "v185_medida": datos.get("v185_medida"),
            "v186_medida": datos.get("v186_medida"),
            "v187_medida": datos.get("v187_medida"),
            "v188_medida": datos.get("v188_medida"),
            "v189_medida": datos.get("v189_medida"),
            "v190_medida": datos.get("v190_medida"),
            "v191_medida": datos.get("v191_medida"),
            "v192_medida": datos.get("v192_medida"),
            "v193_medida": datos.get("v193_medida"),
            "v194_medida": datos.get("v194_medida"),
            "v195_medida": datos.get("v195_medida"),
            "v196_medida": datos.get("v196_medida"),
            "v197_medida": datos.get("v197_medida"),
            "v198_medida": datos.get("v198_medida"),
            "v199_medida": datos.get("v199_medida"),
            "manifiesto": datos.get("manifiesto")}


def c14(despliegue):
    base = ("C14",
            "insignias IAM/IdP desde paquete publico")
    if despliegue is None:
        return base + (
            "no_verificado_aqui", True,
            "sin --con-despliegue no se midio aqui; "
            "el modo publico declara 5 insignias "
            "omitidas y la evidencia de cierre es "
            "la corrida desde el zip en "
            "eco/verifica_v147.py",
            "audita.py --publico --con-despliegue "
            "sobre el arbol extraido, o "
            "publico/despliega.py DESTINO")
    if despliegue["privadas_en_origen"]:
        return base + (
            "no_verificado_aqui", True,
            "despliegue ok pero el origen tenia "
            "privadas (arbol del operador), no "
            "prueba el cierre desde el zip publico",
            "correr desde el arbol extraido sin "
            "privadas")
    return base + (
        "cumple", True,
        "despliegue desde este arbol sin privadas "
        "en esta corrida: claves propias frescas, "
        f"{despliegue['signos_cambiados']} signos y "
        f"{despliegue['elf_x86']} ELF x86 "
        "recompilados, valida completa ok con las "
        "5 insignias, huella raiz propia "
        + despliegue["huella_raiz_propia"][:16]
        + "...",
        "-")



def c15(despliegue):
    base = ("C15",
            "politica externa de capacidades IA")
    if despliegue is None or \
            not despliegue.get("politica_externa"):
        return base + (
            "no_verificado_aqui", True,
            "la compuerta politica/compuerta.py "
            "exige la privada del operador pa' "
            "firmar la politica; el modo publico "
            "la declara omitida y la evidencia es "
            "valida completa o el despliegue",
            "audita.py --publico --con-despliegue "
            "sobre el arbol extraido, o confianza/"
            "valida.py completo del operador")
    return base + (
        "cumple", True,
        "despliegue en esta corrida: valida "
        "completa con clave fresca propia firmo "
        "la politica, fib permitido y programa "
        "que declara su LLAVE_ARCHIVO_ESCRIBIR "
        "vetado exit 7 sin tocar salida",
        "-")

def c16(despliegue):
    base = ("C16",
            "aislamiento IA/compuerta servicio "
            "endurecido")
    ais = (despliegue or {}).get("aislamiento_ia") or {}
    if not ais.get("cumple_c16"):
        return base + (
            "no_verificado_aqui", True,
            "sin despliegue endurecido medido con "
            "uid_servicio dedicado distinto del "
            "uid IA no se declara: el modo publico "
            "lo omite y en la misma cuenta o con "
            "bundle legible la IA podria llamar "
            "voidc-auto directo y saltarse la "
            "compuerta",
            "audita.py --publico --con-despliegue "
            "como root en entorno con bwrap, o "
            "politica/despliega_servicio.py con "
            "uid_servicio dedicado en produccion")
    return base + (
        "cumple", True,
        "despliegue endurecido en esta corrida: "
        "config v2 uid_servicio "
        f"{ais.get('uid_servicio')} distinto del "
        f"uid IA {ais.get('uid_cliente_ia')}, "
        "socket 0660 grupo IA con SO_PEERCRED, "
        "arbol servicio 0700, compilador/signos "
        "0700, config/politica/publica 0600, "
        f"modo {ais.get('modo')} con supervisor "
        f"uid {ais.get('uid_supervisor')} que no "
        "lee politica/cliente, fib 75025 en "
        "sandbox bubblewrap+seccomp, adversarial "
        "veto exit 7, secreto del host no "
        "visible, inyeccion de politica exit 9, "
        "uid no mapeado rechazado, ELF nunca "
        "exportado",
        "-")


def c42(despliegue):
    base = ("C42",
            "sin bypass directo de la compuerta "
            "por permisos SO")
    ais = (despliegue or {}).get("aislamiento_ia") or {}
    if not ais.get("cumple_c42"):
        return base + (
            "no_verificado_aqui", True,
            "sin despliegue endurecido medido no "
            "se declara: hace falta atacar como "
            "uid IA el compilador, la politica y "
            "el arbol de servicio y ver EACCES, "
            "mas arranques malos rechazados",
            "audita.py --publico --con-despliegue "
            "como root, o eco/verifica_v173.py")
    adv = ais.get("adversariales_directas") or {}
    return base + (
        "cumple", True,
        "medido en esta corrida como uid IA "
        f"{ais.get('uid_cliente_ia')}: "
        f"{len(adv)} ataques directos todo "
        "EACCES (exec voidc-auto/signos y por "
        "symlink, leer compilador/signos/config/"
        "politica/publica/servicio/compuerta/"
        "manifiesto, escribir politica/config/"
        "compilador/servicio, listar/stat/chdir "
        "el arbol 0700, unlink politica, leer "
        "politica por symlink), conectar fuera "
        "del grupo IA EACCES, despliega rechaza "
        + ", ".join(ais.get(
            "despliega_rechazos", []))
        + " y arranques malos rechazados "
        + ", ".join(ais.get("arranques_malos", []))
        + "; "
        + str(ais.get("directo", ""))
        + "; la IA no modifica politica, "
        "permisos ni confianza y solo le queda "
        "el socket de la compuerta",
        "-")

def c43(valida):
    base = ("C43",
            "anti-replay persistente contra "
            "restauracion/borrado/snapshots/"
            "caidas de escritura")
    ar = (valida or {}).get(
        "antireplay_restauracion") or {}
    if not ar.get("cumple_c43"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida en esta corrida no se "
            "midio el espejo del testigo ni la "
            "guardia de la cache 0-RTT; la "
            "evidencia es confianza/testigo.py "
            "--espejo, tls/antireplay.py y "
            "eco/verifica_v174.py",
            "python3 eco/verifica_v174.py "
            "--publico")
    return base + (
        "cumple", True,
        "medido en esta corrida en la insignia "
        "antireplay_restauracion (ambas "
        "corridas, sin privadas): testigo con "
        "espejo de cabeza en dir separado "
        "0700, clave propia 0600, HMAC y "
        "escritura atomica; restaurar ancla o "
        "espejo a snapshot viejo, truncar la "
        "cadena, borrar cadena/espejo y "
        "re-init vetan fail-closed, cola rota "
        "sin espejar y espejo una entrada "
        "atras (caidas de escritura) se "
        "recuperan sin resucitar retos; "
        "guardia tls/antireplay.py espeja el "
        "prefijo de la cache 0-RTT antes de "
        "arrancar: cache restaurada, editada "
        "o borrada veta exit 7, crecimiento "
        "append-only se re-espeja y cola rota "
        "tras el espejo se trunca; espejo "
        "integrado en el flujo real "
        "antireplay_persistente. Limite: "
        "restaurar ambos lados al mismo "
        "snapshot sigue indetectable en la "
        "misma maquina (C09 abierto)",
        "-")


def c44(valida):
    base = ("C44",
            "cripto tiempo constante "
            "endurecida verificable")
    ct = (valida or {}).get(
        "cripto_tiempo_constante") or {}
    if not ct.get("cumple_c44"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida en esta corrida no se "
            "midio el endurecimiento tiempo "
            "constante; la evidencia es la "
            "insignia cripto_tiempo_constante "
            "de confianza/valida.py y "
            "eco/verifica_v175.py",
            "python3 eco/verifica_v175.py "
            "--publico")
    return base + (
        "cumple", True,
        "medido en esta corrida en la insignia "
        "cripto_tiempo_constante (ambas "
        "corridas, sin privadas): estructural "
        "sobre generadores (AES S-box "
        "aritmetica sin tabla indexada por "
        "secreto, GHASH y comparaciones por "
        "mascara, campo/escalar X25519 y "
        "Ed25519 siempre operan y eligen, "
        "P-256/P-384 escalar homogeneo "
        "completo siempre dobla+suma+elige, "
        "Montgomery cola/sub/pow por mascara, "
        "RSA exponente siempre cuadrado+"
        "multiplica+elige sin tabla por d ni "
        "filas cero saltadas), vectores "
        "diferenciales Ed25519/P-256/P-384 "
        "contra referencia Python y timing "
        "grueso P-256 ceros contra unos con "
        "razon acotada; interop AES-GCM/"
        "AES-256/X25519/RSA-PSS contra "
        "OpenSSL en las insignias TLS de la "
        "misma corrida. Limite: sin prueba "
        "formal de canal lateral ni auditoria "
        "externa, compilador sin garantia a "
        "nivel maquina, privadas en archivos "
        "sin HSM, exito/fallo observable; "
        "C13 sigue no_cumple",
        "-")


def c45(valida):
    base = ("C45",
            "flake ECDSA 2002 DER minimo "
            "cazado verificable")
    ef = (valida or {}).get(
        "ecdsa_der_flake") or {}
    if not ef.get("cumple_c45"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida en esta corrida no se "
            "midio la regresion del flake ECDSA; "
            "la evidencia es la insignia "
            "ecdsa_der_flake de "
            "confianza/valida.py y "
            "eco/verifica_v176.py",
            "python3 eco/verifica_v176.py "
            "--publico")
    return base + (
        "cumple", True,
        "medido en esta corrida en la insignia "
        "ecdsa_der_flake (ambas corridas, sin "
        "privadas): raiz INTEGER DER "
        "00||magnitud 31 B con bit alto "
        "rechazado 2002 en rama v142/general "
        "sin aes256, reproducido antes 4 "
        "fallos en 1329 conexiones, rama DER "
        "minimo unificada, vectores validos e "
        "invalidos y "
        f"{ef.get('conexiones')} conexiones "
        "pareja ECDSA reales en paralelo sin "
        "fallos (esperados sin parche "
        f"{ef.get('esperados_sin_parche')}); "
        "DER no minimo sigue vetado fail-closed; "
        "C13 sigue no_cumple",
        "-")


def c46(valida):
    base = ("C46",
            "fuzz adversarial compilador/"
            "memoria/parser/verificador")
    fz = (valida or {}).get(
        "fuzz_adversarial") or {}
    if not fz.get("cumple_c46"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida en esta corrida no se "
            "midio el fuzz adversarial; la "
            "evidencia es la insignia "
            "fuzz_adversarial de "
            "confianza/valida.py y "
            "eco/verifica_v177.py",
            "python3 eco/verifica_v177.py "
            "--publico")
    return base + (
        "cumple", True,
        "medido en esta corrida en la insignia "
        "fuzz_adversarial (ambas corridas, sin "
        "privadas): diferencial espejo void_ia "
        "contra voidc.check con grilla de ops/"
        "operandos, llaves, combos de "
        "prohibicion y azar con semilla, "
        f"{fz.get('casos_total')} casos y "
        f"{fz.get('discrepancias')} "
        "discrepancias, mutaciones de bytes "
        "contra signos/voidc-auto reales sin "
        "senal/cuelgue ni tocar salida al "
        "vetar, memoria borde contenida y "
        "JSON de politica estricto; hallazgos "
        "de espejo y politica cerrados. "
        "Limite: fuzz determinista de caja "
        "negra, no auditoria externa ni prueba "
        "formal; memoria cruda nativa sin "
        "aislamiento interno, frontera "
        "compuerta+sandbox; ARM no fuzz-eado "
        "aqui; C11/C13 siguen no_cumple",
        "-")


def c47(valida):
    base = ("C47",
            "reproducibilidad entorno limpio "
            "byte a byte sin privadas")
    rp = (valida or {}).get(
        "reproducibilidad_limpia") or {}
    if not rp.get("cumple_c47"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida en esta corrida no se "
            "midio la reproducibilidad limpia; "
            "la evidencia es la insignia "
            "reproducibilidad_limpia de "
            "confianza/valida.py y "
            "eco/verifica_v182.py",
            "python3 eco/verifica_v182.py "
            "--publico")
    return base + (
        "cumple", True,
        "medido en esta corrida en la insignia "
        "reproducibilidad_limpia (ambas "
        "corridas, sin privadas): paquetes "
        "publico y auditor construidos dos "
        "veces byte a byte, dos arboles "
        "extraidos limpios con rutas, mtimes, "
        "permisos y entornos distintos, hashes "
        "PUBLICO.json y manifiesto cruzados, "
        "SBOM/candidata/matriz/congela con "
        "python -I -B y entorno minimo, "
        f"{rp.get('programas_catalogo')} "
        "programas del catalogo recompilados "
        "signos->grafo->ELF x86 byte a byte "
        "entre arboles y contra "
        f"{rp.get('elf_x86_embarcados')} ELF "
        "embarcados, punto fijo x86 192604 B "
        "y paquete reconstruido desde el "
        "extraido identico; hallazgo cerrado: "
        "5 ELF embarcados viejos recompilados. "
        "Limite: misma maquina y python/"
        "openssl del sistema, ARM simulador "
        "en regresion y nativo real solo "
        "recibo v157, sin auditoria externa; "
        "C08..C13 siguen no_cumple",
        "-")


def c48(valida):
    base = ("C48",
            "integracion siete parches "
            "Emerson/auditor v179")
    ie = (valida or {}).get(
        "integracion_emerson") or {}
    if not ie.get("cumple_c48"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida en esta corrida no se "
            "midio la integracion; evidencia "
            "insignia integracion_emerson y "
            "eco/verifica_v182.py",
            "python3 eco/verifica_v182.py "
            "--publico")
    return base + (
        "cumple", True,
        "medido en integracion_emerson: "
        "SCIM loopback/token, testigos "
        "fijados, manifiesto cobertura "
        f"total {ie.get('cobertura_manifiesto')} "
        "archivos SHA-256 completo con "
        "epoca/frescura, JWT JSON estricto "
        "y s bajo, GPU flock y recibo "
        "firmado, IdP marcador/plazos, "
        "enlazador sin evasiones de "
        "contrato; minas lee_llave, "
        "PUBLICO.json y es256 cerradas. "
        "Limites: IdP auth cliente op1/op4 "
        "sin cerrar, enlazador firmado sin "
        "paridad en signos, recibo GPU sin "
        "consumidor verificador, "
        "anti-rollback exige fijacion "
        "externa; C08..C13 siguen no_cumple",
        "-")


def c17(valida):
    base = ("C17",
            "spec congelada candidata estable")
    cong = (valida or {}).get("spec_congelada") or {}
    if not cong.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio el congelado; la evidencia "
            "es estable/congela.py y "
            "eco/verifica_v148.py",
            "python3 estable/congela.py")
    return base + (
        "cumple", True,
        "spec " + cong.get("spec_version", "?")
        + " congelada medida en esta corrida: "
        + str(cong.get("ops_congeladas"))
        + " ops contra el compilador real, "
        "hashes de spec recalculados, es_1_0 "
        "falso y bloqueos C08..C13 abiertos "
        "(foto historica del congelado "
        "v148 con C07 abierto, spec intacta)",
        "-")

def c18(valida):
    base = ("C18",
            "ceremonia raiz offline verificable")
    cer = (valida or {}).get("raiz_offline") or {}
    if not cer.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio la ceremonia; la evidencia "
            "es raiz-offline/ceremonia.py y "
            "eco/verifica_v149.py",
            "python3 raiz-offline/ceremonia.py "
            "ensayo --destino DESTINO")
    return base + (
        "cumple", True,
        "ceremonia VOID-ROOT1 medida en esta "
        "corrida con claves frescas: ensayo, "
        "verifica contra huella de canal aparte, "
        "reconstruccion Shamir 3-de-5 exacta y "
        "vetos exit 9; ensayo no cierra C10, "
        "que sigue no_cumple sin ceremonia real "
        "offline/HSM",
        "-")


def c19(valida):
    base = ("C19",
            "candidata estable final verificable")
    cand = (valida or {}).get("candidata_final") or {}
    if not cand.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio la candidata; la evidencia "
            "es estable/candidata.py y "
            "eco/verifica_v150.py",
            "python3 estable/candidata.py")
    return base + (
        "cumple", True,
        "candidata " + cand.get(
            "candidata_version", "?")
        + " medida en esta corrida sobre spec "
        + cand.get("spec_version", "?")
        + ": matriz C08..C13 con evidencia, "
        "ruta de cierre y comando, catalogo/"
        "cuenta, manifiesto v172, inventario "
        "sin privadas y punto fijo x86; "
        "listo_para_1_0 falso y ningun bloqueo "
        "cerrado sin su evidencia externa",
        "-")


def c20(valida):
    base = ("C20",
            "OCSP local verificable")
    ocsp = (valida or {}).get("tls_ocsp") or {}
    if not ocsp.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio OCSP; la evidencia es "
            "tls/ocsp.py y eco/verifica_v151.py",
            "python3 eco/verifica_v151.py "
            "--publico")
    return base + (
        "cumple", True,
        "OCSP medido en esta corrida contra "
        "OpenSSL con claves frescas: "
        "good/revoked/unknown RSA y EC firmados "
        "por la emisora, CertID exacto, nonce "
        "exigida y vetos exit 9; validacion DER "
        "local; red medida aparte en "
        "tls_ocsp_red, C13 sigue no_cumple",
        "-")

def c21(valida):
    base = ("C21",
            "OCSP stapling TLS 1.3 verificable")
    stap = (valida or {}).get("tls_stapling") or {}
    if not stap.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio stapling; la evidencia es "
            "tls/stapling.py y "
            "eco/verifica_v152.py",
            "python3 eco/verifica_v152.py "
            "--publico")
    return base + (
        "cumple", True,
        "stapling medido en esta corrida contra "
        "OpenSSL con claves frescas: "
        "status_request(5) en ClientHello "
        "propio y capturado de s_client, "
        "Certificate TLS 1.3 con grapada de "
        "emisora y de delegado "
        "id-kp-OCSPSigning must-staple, "
        "handshake real s_server -status_file "
        "+ s_client -status TLS 1.3 y vetos "
        "exit 9; signos y red medidos "
        "aparte, C13 sigue no_cumple",
        "-")

def c22(valida):
    base = ("C22",
            "OCSP stapling en handshake de "
            "signos verificable")
    ocsp = (valida or {}).get(
        "tls_ocsp_signos") or {}
    if not ocsp.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio OCSP en signos; la "
            "evidencia es la pareja "
            "tls-cliente-ocsp/tls-servidor-ocsp "
            "y eco/verifica_v153.py",
            "python3 eco/verifica_v153.py "
            "--publico")
    return base + (
        "cumple", True,
        "OCSP en signos medido en esta corrida "
        "con cadena+CRL+OCSP frescas: pareja "
        "void-void con grapada de emisora y "
        "de delegado id-kp-OCSPSigning "
        "validada en signos antes de "
        "CertificateVerify/aplicacion, "
        "alterada 2020 sin aplicacion, "
        "servidor sin tls-ocsp.der 2020 sin "
        "escuchar e interop OpenSSL en ambas "
        "direcciones; red medida aparte, "
        "status_request_v2 medido aparte "
        "en tls_status_v2, C13 sigue "
        "no_cumple",
        "-")


def c23(valida):
    base = ("C23",
            "OCSP por red verificable")
    red = (valida or {}).get(
        "tls_ocsp_red") or {}
    if not red.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio OCSP por red; la "
            "evidencia es tls/ocsp_red.py y "
            "eco/verifica_v154.py",
            "python3 eco/verifica_v154.py "
            "--publico")
    return base + (
        "cumple", True,
        "OCSP por red medido en esta corrida "
        "con claves frescas: peticion DER con "
        "nonce construida aqui, HTTP POST a "
        "127.0.0.1 contra el responder real "
        "de OpenSSL por URL y por AIA de la "
        "hoja, CertID SHA-256/SHA-1, "
        "respuesta validada con tls/ocsp.py "
        "de emisora y de delegado "
        "id-kp-OCSPSigning, "
        "good/revoked/unknown, chunked y "
        "vetos exit 9; responder medido en "
        "loopback, no publico de produccion, "
        "CRL por red, compuerta previa y "
        "status_request_v2 medidos aparte "
        "en tls_crl_red/tls_revocacion/"
        "tls_status_v2, C13 sigue no_cumple",
        "-")



def c24(valida):
    base = ("C24",
            "CRL por red verificable")
    red = (valida or {}).get(
        "tls_crl_red") or {}
    if not red.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio CRL por red; la "
            "evidencia es tls/crl_red.py y "
            "eco/verifica_v155.py",
            "python3 eco/verifica_v155.py "
            "--publico")
    return base + (
        "cumple", True,
        "CRL por red medida en esta corrida "
        "con claves frescas: CRL DER de "
        "openssl ca -gencrl/-revoke por "
        "HTTP GET a 127.0.0.1 por URL y por "
        "el CDP de la hoja, validada "
        "estricta v2, emisor exacto, "
        "ventana thisUpdate/nextUpdate "
        "obligatoria, firma RSA y EC de la "
        "emisora, good/revoked y vetos "
        "exit 9; medida en loopback, no "
        "repositorio publico de produccion, "
        "sin delta ni IDP particionado, "
        "compuerta previa al handshake "
        "medida aparte en tls_revocacion, "
        "status_request_v2 medido aparte "
        "en tls_status_v2, C13 sigue "
        "no_cumple",
        "-")


def c25(valida):
    base = ("C25",
            "revocacion en el ciclo del "
            "handshake de signos verificable")
    rev = (valida or {}).get(
        "tls_revocacion") or {}
    if not rev.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio la compuerta de "
            "revocacion; la evidencia es "
            "tls/revocacion.py y "
            "eco/verifica_v156.py",
            "python3 eco/verifica_v156.py "
            "--publico")
    return base + (
        "cumple", True,
        "revocacion en el ciclo del handshake "
        "medida en esta corrida con claves "
        "frescas: compuerta previa a la pareja "
        "signos v153 con politica explicita "
        "(OCSP stapled good y/o CRL fresca, "
        "ventana maxima de frescura "
        "thisUpdate, red caida = veto sin "
        "degradar) que refresca OCSP/CRL por "
        "red en loopback contra OpenSSL, "
        "valida good/frescura antes de "
        "escribir atomico el conjunto DER del "
        "cwd y solo entonces permite el "
        "handshake signos completo; vetos "
        "exit 9 sin handshake y con evidencia "
        "objetivo borrada (vieja dentro de "
        "nextUpdate fuera de ventana, red "
        "caida, alterada, revoked, politica "
        "incoherente); la descarga CRL en "
        "signos medida aparte en "
        "tls_descarga_signos, sin "
        "nonce pedido ni responder publico, "
        "status_request_v2 medido aparte "
        "en tls_status_v2, C13 sigue "
        "no_cumple",
        "-")



def c07(valida):
    base = ("C07",
            "ARM nativo en hardware real")
    arm = (valida or {}).get("arm_nativo") or {}
    if not arm.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se verifico el recibo ARM nativo "
            "incorporado de DK; la evidencia "
            "externa existe en el arbol "
            "(arm-nativo/RECIBO-ARM-GEOVANY.json) "
            "y solo cuenta cumple medido en la "
            "corrida que lo verifica contra el "
            "manifiesto ARM",
            "python3 arm-nativo/verifica-recibo.py "
            "o valida --publico")
    return base + (
        "cumple", True,
        "recibo ARM nativo real de DK "
        "verificado en esta corrida contra "
        "MANIFIESTO-ARM.json: Termux en "
        "telefono Android aarch64 el 24 dic "
        "2026, nativo=true sin ejecutor, los "
        "6 hashes del paquete v145 exactos, "
        "fib 75025, demo IAM exacta y "
        "compilado en sitio 424 B exacto, "
        "vetos simulado/alterado exit 9; "
        "procedencia honesta: salida exacta "
        "de corre-arm.py pegada por DK, "
        "no archivo devuelto por canal aparte "
        "ni firma del telefono",
        "-")


def c26(valida):
    base = ("C26",
            "status_request_v2 verificable")
    v2 = (valida or {}).get(
        "tls_status_v2") or {}
    if not v2.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio status_request_v2; la "
            "evidencia es tls/status_v2.py y "
            "eco/verifica_v157.py",
            "python3 eco/verifica_v157.py "
            "--publico")
    return base + (
        "cumple", True,
        "status_request_v2 medido en esta "
        "corrida con cadena fresca "
        "hoja+intermedia+raiz RSA: extension "
        "17 ocsp/ocsp_multi en ClientHello "
        "TLS 1.3 propio, Certificate con hoja "
        "grapada status_request(5) e "
        "intermedia grapada "
        "status_request_v2(17) ocsp_multi, "
        "cada respuesta DER real de openssl "
        "ocsp validada contra su certificado "
        "y su emisora (emisora y delegado "
        "id-kp-OCSPSigning, must-staple en "
        "ambas, good/revoked) y vetos exit 9 "
        "(no pedido, ausente, duplicado, "
        "certificado equivocado, tipo "
        "desconocido, truncado, basura); "
        "OpenSSL s_client no soporta "
        "status_request_v2 de forma util y el "
        "ClientHello/Certificate se "
        "construyen con el modulo, declarado; "
        "descarga CRL en signos medida "
        "aparte en tls_descarga_signos, sin "
        "TLS general, C13 sigue "
        "no_cumple",
        "-")


def c27(valida):
    base = ("C27",
            "descarga de revocacion dentro "
            "del proceso signos verificable")
    desc = (valida or {}).get(
        "tls_descarga_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio la descarga en signos; "
            "la evidencia es "
            "eco/descarga-revocacion y "
            "eco/verifica_v158.py",
            "python3 eco/verifica_v158.py "
            "--publico")
    return base + (
        "cumple", True,
        "descarga CRL dentro del proceso "
        "signos medida en esta corrida con "
        "cadena fresca: eco/descarga-"
        "revocacion hace HTTP/1.1 GET "
        "/revocacion.crl contra "
        "127.0.0.1:18466 clavado en la llave "
        "EXTERNA id 158 con archivo.escribir, "
        "parsea en signos status 200 exacto, "
        "Content-Type application/pkix-crl "
        "exacto, Content-Length 1..65536, "
        "sin chunked/redireccion/duplicadas "
        "y total exacto con EOF, y escribe "
        "el DER real de OpenSSL byte a byte "
        "en tls-crl-descargada.der solo si "
        "todo calza, validado good despues "
        "con tls/crl_red.py; evidencia vieja "
        "truncada al arrancar y vetos 404, "
        "redireccion, content-type ajeno, "
        "truncado, enorme, basura, chunked "
        "y puerto cerrado [0, 2021] exit 9 "
        "con el archivo en 0 B; CRL revocada "
        "descargada pero rechazada al "
        "validar (descarga no es confianza); "
        "destino loopback medido, no "
        "repositorio publico, HTTP sin TLS "
        "porque la firma CRL manda, sin "
        "validar firma dentro de signos ni "
        "OCSP por red en signos, C13 sigue "
        "no_cumple",
        "-")



def c28(valida):
    base = ("C28",
            "negociacion TLS 1.3 general "
            "verificable")
    gen = (valida or {}).get("tls_general") or {}
    if not gen.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio la negociacion general; "
            "la evidencia es tls/general.py y "
            "eco/verifica_v159.py",
            "python3 eco/verifica_v159.py "
            "--publico")
    return base + (
        "cumple", True,
        "negociacion TLS 1.3 general medida en "
        "esta corrida: perfil suites 1301/1302/"
        "1303, grupos x25519/secp256r1/"
        "secp384r1, firmas 0403/0804/0807, "
        "SNI/ALPN/PSK/GREASE y consistencia "
        "cliente-servidor con sinteticos 45/45 "
        "y captura real OpenSSL por proxy "
        "loopback (AES-256/secp384, ChaCha/"
        "x25519, AES-128/secp256 y flujo HRR "
        "real x25519->secp384r1, ALPN void/1); "
        "vetos exit 9 y ClientHello real "
        "vetado en estricta por extras; no "
        "descifra el cable ni verifica "
        "Certificate/Finished y no es el "
        "handshake general en signos, C13 "
        "sigue no_cumple",
        "-")


def c29(valida):
    base = ("C29",
            "matriz de bloqueos 1.0 "
            "actualizada verificable")
    mat = (valida or {}).get(
        "matriz_bloqueos") or {}
    if not mat.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio la matriz de bloqueos; "
            "la evidencia es estable/matriz.py y "
            "eco/verifica_v160.py",
            "python3 eco/verifica_v160.py "
            "--publico")
    return base + (
        "cumple", True,
        "matriz de bloqueos medida en esta "
        "corrida via valida: C08..C13 siguen "
        "no_cumple con la evidencia acumulada "
        "v151..v160 (OCSP local/stapling/en "
        "signos, OCSP y CRL por red, "
        "revocacion en el ciclo, "
        "status_request_v2, descarga CRL "
        "dentro de signos, negociacion TLS "
        "1.3 general y OCSP por red dentro "
        "de signos), cada bloqueo con ruta "
        "de cierre y comando concreto, y "
        "vetos exit 9 al maquillar "
        "listo_para_1_0, cerrar un bloqueo, "
        "vaciar/reordenar la matriz o borrar "
        "evidencia/ruta/comando; ningun "
        "bloqueo se cierra aqui y "
        "listo_para_1_0 sigue falso",
        "-")


def c30(valida):
    base = ("C30",
            "OCSP por red dentro del proceso "
            "signos verificable")
    desc = (valida or {}).get(
        "tls_ocsp_red_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio OCSP por red en signos; "
            "la evidencia es "
            "eco/ocsp-red-signos y "
            "eco/verifica_v161.py",
            "python3 eco/verifica_v161.py "
            "--publico")
    return base + (
        "cumple", True,
        "OCSP por red dentro del proceso "
        "signos medido en esta corrida con "
        "cadena fresca: eco/ocsp-red-signos "
        "lee la peticion DER preparada en "
        "tls-ocsp-peticion.der con "
        "archivo.leer y hace HTTP/1.1 POST "
        "/ocsp contra 127.0.0.1:18467 "
        "clavado en la llave EXTERNA id 161, "
        "parsea en signos status 200 exacto "
        "(HTTP/1.0 o 1.1), Content-Type "
        "application/ocsp-response exacto, "
        "Content-Length 1..65536, sin "
        "chunked/redireccion/duplicadas y "
        "total exacto con EOF, y escribe "
        "el DER del responder real de "
        "OpenSSL byte a byte en "
        "tls-ocsp-descargada.der solo si "
        "todo calza, validado good despues "
        "con tls/ocsp.py; evidencia vieja "
        "truncada al arrancar y vetos 404, "
        "redireccion, content-type ajeno, "
        "truncado, enorme, basura, chunked, "
        "puerto cerrado y peticion "
        "ausente/no-DER/enorme [0, 2022] "
        "exit 9 con el archivo en 0 B; "
        "revoked descargada pero rechazada "
        "al validar (descarga no es "
        "confianza); destino loopback "
        "clavado, peticion preparada fuera, "
        "HTTP sin TLS porque la firma OCSP "
        "manda, sin validar firma dentro "
        "de signos ni plazo de lectura, "
        "C13 sigue no_cumple",
        "-")



def c31(valida):
    base = ("C31",
            "handshake TLS general en signos "
            "verificable")
    desc = (valida or {}).get(
        "tls_general_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio el handshake general "
            "en signos; la evidencia es "
            "eco/tls-cliente-general, "
            "eco/tls-servidor-general y "
            "eco/verifica_v162.py",
            "python3 eco/verifica_v162.py "
            "--publico")
    return base + (
        "cumple", True,
        "handshake TLS 1.3 general en signos "
        "medido en esta corrida con certs "
        "RSA-2048 y EC P-256 frescos: la "
        "pareja eco/tls-cliente-general y "
        "eco/tls-servidor-general negocia "
        "de verdad grupos x25519 y "
        "secp256r1 (ambos key_share "
        "ofrecidos, ECDH P-256 en signos "
        "con punto validado en curva) y "
        "firmas rsa_pss_rsae_sha256 y "
        "ecdsa_secp256r1_sha256 (cert "
        "fijado por pin SPKI segun tipo), "
        "suite unica declarada "
        "TLS_CHACHA20_POLY1305_SHA256 "
        "(0x1303), SNI void.local y ALPN "
        "void/1; preferencia declarada del "
        "servidor secp256r1 y ECDSA; "
        "interop OpenSSL s_client y "
        "s_server forzando las 4 "
        "combinaciones grupo x firma en "
        "ambas direcciones con eco 4 B; "
        "vetos fail-closed servidor grupo/"
        "firma/suite no ofrecidos 2023, "
        "SNI 2015, ALPN 2016 y cliente "
        "cert ajeno 2001, ALPN 2016 y "
        "ServerHello sintetico HRR/suite/"
        "grupo no ofrecidos 2023; sin "
        "AES-GCM, secp384r1, Ed25519, HRR "
        "emitido, PSK ni KeyUpdate, cert "
        "unico fijado sin cadena/vigencia/"
        "CRL/OCSP en esta pareja y sin "
        "tiempo constante, C13 sigue "
        "no_cumple",
        "-")


def c32(valida):
    base = ("C32",
            "AES-GCM TLS en signos verificable")
    desc = (valida or {}).get(
        "tls_aesgcm_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio AES-GCM en signos; "
            "la evidencia es "
            "eco/tls-cliente-aesgcm, "
            "eco/tls-servidor-aesgcm y "
            "eco/verifica_v163.py",
            "python3 eco/verifica_v163.py "
            "--publico")
    return base + (
        "cumple", True,
        "AES-GCM TLS en signos medido en "
        "esta corrida con certs RSA-2048 y "
        "EC P-256 frescos: la pareja "
        "eco/tls-cliente-aesgcm y "
        "eco/tls-servidor-aesgcm negocia de "
        "verdad entre TLS_AES_128_GCM_"
        "SHA256 (0x1301) y TLS_CHACHA20_"
        "POLY1305_SHA256 (0x1303) con "
        "preferencia declarada del servidor "
        "por AES-128-GCM, sobre grupos "
        "x25519/secp256r1 y firmas "
        "rsa_pss_rsae_sha256/ecdsa_"
        "secp256r1_sha256, SNI void.local "
        "y ALPN void/1; AES-128 (S-box, "
        "expansion de llave y rondas) y "
        "GHASH implementados en signos, "
        "HKDF-SHA256 con llave de registro "
        "16 B en AES y 32 B en ChaCha, "
        "record layer AEAD despachando por "
        "suite elegida en corrida; interop "
        "OpenSSL s_client forzando AES en "
        "las 4 combinaciones grupo x firma, "
        "ChaCha en 2 y sin forzar con "
        "preferencia AES medida, y s_server "
        "forzando AES y ChaCha en ambas "
        "firmas, eco 4 B exacto; vetos "
        "fail-closed servidor suite AES-"
        "256/grupo secp384r1/duplicada "
        "2023, SNI 2015, ALPN 2016 y "
        "cliente cert ajeno 2001, ALPN "
        "2016, ServerHello sintetico suite "
        "1302/HRR 2023 y tag GCM alterado "
        "2004; sin AES-256-GCM/SHA384, "
        "secp384r1, Ed25519, HRR emitido, "
        "PSK ni KeyUpdate, cert unico "
        "fijado sin cadena/vigencia/CRL/"
        "OCSP en esta pareja y AES/GHASH "
        "tiempo constante v175 sin prueba "
        "formal, C13 sigue "
        "no_cumple",
        "-")


def c33(valida):
    base = ("C33",
            "AES-256-GCM/SHA-384 TLS en signos verificable")
    desc = (valida or {}).get(
        "tls_aes256_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio AES-256-GCM en signos; "
            "la evidencia es "
            "eco/tls-cliente-aes256, "
            "eco/tls-servidor-aes256 y "
            "eco/verifica_v164.py",
            "python3 eco/verifica_v164.py "
            "--publico")
    return base + (
        "cumple", True,
        "AES-256-GCM/SHA-384 TLS en signos "
        "medido en esta corrida con certs "
        "RSA-2048 y EC P-256 frescos: la "
        "pareja eco/tls-cliente-aes256 y "
        "eco/tls-servidor-aes256 negocia de "
        "verdad entre TLS_AES_256_GCM_"
        "SHA384 (0x1302), TLS_AES_128_GCM_"
        "SHA256 (0x1301) y TLS_CHACHA20_"
        "POLY1305_SHA256 (0x1303) con "
        "preferencia declarada del servidor "
        "por AES-256-GCM, sobre grupos "
        "x25519/secp256r1 y firmas "
        "rsa_pss_rsae_sha256/ecdsa_"
        "secp256r1_sha256, SNI void.local "
        "y ALPN void/1; AES-256 (llave "
        "32 B, expansion Nk=8, 14 rondas) "
        "y GHASH en signos, HKDF/HMAC/"
        "transcript/Finished SHA-384 de "
        "48 B en signos con 1302, llave de "
        "registro 32 B e iv 12 B, y "
        "SHA-256 de 32 B con 1301/1303; "
        "interop OpenSSL s_client y "
        "s_server forzando AES-256 en las "
        "4 combinaciones grupo x firma, "
        "regresion AES-128/ChaCha y sin "
        "forzar con preferencia AES-256 "
        "medida, eco 4 B exacto; vetos "
        "fail-closed servidor suite "
        "duplicada/no soportada/grupo "
        "secp384r1 2023, SNI 2015, ALPN "
        "2016 y cliente cert ajeno 2001, "
        "ALPN 2016, ServerHello sintetico "
        "suite no ofrecida/HRR 2023 y tag "
        "GCM alterado 2004; sin "
        "secp384r1, Ed25519, HRR emitido, "
        "PSK, KeyUpdate ni 0-RTT, cert "
        "unico fijado sin cadena/vigencia/"
        "CRL/OCSP combinados en esta "
        "pareja, loopback y cripto sin "
        "tiempo constante, C13 sigue "
        "no_cumple",
        "-")



def c34(valida):
    base = ("C34",
            "secp384r1 TLS en signos verificable")
    desc = (valida or {}).get(
        "tls_secp384_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio secp384r1 en signos; "
            "la evidencia es "
            "eco/tls-cliente-secp384, "
            "eco/tls-servidor-secp384 y "
            "eco/verifica_v165.py",
            "python3 eco/verifica_v165.py "
            "--publico")
    return base + (
        "cumple", True,
        "secp384r1 TLS en signos medido en "
        "esta corrida con certs RSA-2048 y "
        "EC P-256 frescos: la pareja "
        "eco/tls-cliente-secp384 y "
        "eco/tls-servidor-secp384 negocia "
        "de verdad los grupos x25519 "
        "(0x001d), secp256r1 (0x0017) y "
        "secp384r1 (0x0018) con los tres "
        "key_share ofrecidos y preferencia "
        "declarada del servidor secp384r1, "
        "ECDH P-384 en signos con punto "
        "del par validado en la curva y "
        "compartido de 48 B al HKDF de la "
        "suite, sobre suites 1302/1301/"
        "1303 y firmas rsa_pss_rsae_"
        "sha256/ecdsa_secp256r1_sha256, "
        "SNI void.local y ALPN void/1; "
        "interop OpenSSL s_client y "
        "s_server forzando secp384r1 en "
        "suite x firma, regresion x25519/"
        "secp256r1 y preferencia medida "
        "por replay del ClientHello, eco "
        "4 B exacto; vetos fail-closed "
        "servidor grupo no soportado/no "
        "ofrecido, share duplicado, punto "
        "fuera de curva y suite duplicada/"
        "no soportada 2023, SNI 2015, ALPN "
        "2016 y cliente cert ajeno 2001, "
        "ALPN 2016, ServerHello sintetico "
        "suite no ofrecida/grupo no "
        "soportado/punto fuera de curva/"
        "HRR 2023 y tag GCM alterado "
        "2004; sin Ed25519, HRR emitido, "
        "PSK, KeyUpdate ni 0-RTT, cert "
        "unico fijado sin cadena/vigencia/"
        "CRL/OCSP combinados en esta "
        "pareja, loopback y cripto sin "
        "tiempo constante, C13 sigue "
        "no_cumple",
        "-")

def c35(valida):
    base = ("C35",
            "Ed25519 TLS en signos verificable")
    desc = (valida or {}).get(
        "tls_ed25519_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio Ed25519 en signos; "
            "la evidencia es "
            "eco/tls-cliente-ed25519, "
            "eco/tls-servidor-ed25519 y "
            "eco/verifica_v166.py",
            "python3 eco/verifica_v166.py "
            "--publico")
    return base + (
        "cumple", True,
        "Ed25519 TLS en signos medido en "
        "esta corrida con certs RSA-2048, "
        "EC P-256 y Ed25519 frescos: la "
        "pareja eco/tls-cliente-ed25519 y "
        "eco/tls-servidor-ed25519 negocia "
        "de verdad las firmas "
        "rsa_pss_rsae_sha256 (0x0804), "
        "ecdsa_secp256r1_sha256 (0x0403) y "
        "ed25519 (0x0807) con preferencia "
        "declarada Ed25519, SHA-512, campo "
        "mod 2^255-19, punto Edwards y "
        "verificacion estricta [S]B = "
        "R + [H(R||A||M)]A con S < L, "
        "codificaciones canonicas y veto "
        "de orden chico en signos, sobre "
        "grupos x25519/secp256r1/secp384r1, "
        "suites 1302/1301/1303, SNI "
        "void.local y ALPN void/1; interop "
        "OpenSSL s_client y s_server "
        "forzando Ed25519 en suite x grupo "
        "y regresion RSA/EC, preferencia "
        "sin forzar medida con CAfile Ed, "
        "eco 4 B exacto; vetos fail-closed "
        "servidor firma no soportada/no "
        "ofrecida, grupo/suite heredados "
        "2023, SNI 2015, ALPN 2016, clave "
        "Ed ajena/malformada 2011 antes de "
        "escuchar y cliente cert ajeno "
        "2001, CV alterada 2002, ALPN "
        "2016, ServerHello sintetico suite "
        "no ofrecida/grupo no soportado/"
        "punto fuera de curva/HRR 2023 y "
        "tag alterado 2004; sin HRR "
        "emitido, PSK, KeyUpdate ni 0-RTT, "
        "cert unico fijado sin cadena/"
        "vigencia/CRL/OCSP combinados en "
        "esta pareja, loopback y cripto "
        "tiempo constante v175 sin prueba "
        "formal, C13 sigue "
        "no_cumple",
        "-")


def c36(valida):
    base = ("C36",
            "HelloRetryRequest TLS en signos "
            "verificable")
    desc = (valida or {}).get(
        "tls_hrr_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio HRR en signos; "
            "la evidencia es "
            "eco/tls-cliente-hrr, "
            "eco/tls-servidor-hrr y "
            "eco/verifica_v167.py",
            "python3 eco/verifica_v167.py "
            "--publico")
    return base + (
        "cumple", True,
        "HelloRetryRequest TLS en signos "
        "medido en esta corrida con certs "
        "RSA-2048, EC P-256 y Ed25519 "
        "frescos: la pareja "
        "eco/tls-cliente-hrr y "
        "eco/tls-servidor-hrr ofrece grupos "
        "x25519/secp256r1/secp384r1 con un "
        "solo key_share x25519, el servidor "
        "emite HRR real con grupo preferido "
        "secp384r1 y cookie de 32 B de azar, "
        "el transcript pasa a message_hash "
        "de CH1 y el CH2 trae unico share "
        "pedido y cookie exacta, sobre "
        "suites 1302/1301/1303, firmas "
        "RSA-PSS/ECDSA/Ed25519, SNI "
        "void.local y ALPN void/1; proxy "
        "void-void captura HRR, cookie y "
        "CH2, interop OpenSSL s_client "
        "forzando HRR secp384 con cookie y "
        "s_server forzando HRR secp384/"
        "secp256 sin cookie como emite "
        "OpenSSL, mas directo x25519, eco "
        "4 B exacto; vetos fail-closed "
        "servidor cookie en CH1, CH2 sin "
        "cookie o alterada, share extra o "
        "de grupo distinto, random distinto "
        "y grupo no ofrecido 2023, cliente "
        "segundo HRR, grupo ya con share o "
        "no ofrecido, suite no ofrecida, "
        "cookie duplicada/mal formada y "
        "ServerHello con suite o grupo "
        "distinto al HRR 2023; sin PSK, "
        "KeyUpdate ni 0-RTT, cert unico "
        "fijado sin cadena/vigencia/CRL/"
        "OCSP combinados en esta pareja, "
        "loopback y cripto sin tiempo "
        "constante, C13 sigue no_cumple",
        "-")


def c37(valida):
    base = ("C37",
            "firma OCSP dentro del proceso "
            "signos verificable")
    desc = (valida or {}).get(
        "tls_ocsp_valida_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio la firma OCSP en "
            "signos; la evidencia es "
            "eco/ocsp-valida-signos y "
            "eco/verifica_v168.py",
            "python3 eco/verifica_v168.py "
            "--publico")
    return base + (
        "cumple", True,
        "firma OCSP validada dentro del "
        "proceso signos medida en esta "
        "corrida con cadena RSA fresca: "
        "eco/ocsp-valida-signos lee "
        "tls-ocsp-descargada.der del cwd "
        "con archivo.leer y valida en "
        "signos, sin Python ni compuerta "
        "externa, la cadena fijada "
        "hoja+intermedia+raiz (encadenado, "
        "ancla raiz, vigencia contra "
        "pared con llave tiempo, "
        "must-staple y firmas RSA) y la "
        "respuesta OCSP entera (CertID "
        "SHA-1/SHA-256, good, "
        "thisUpdate/nextUpdate/producedAt, "
        "firma RSA de la emisora o de un "
        "delegado id-kp-OCSPSigning, "
        "responderID byName/byKey, nonce "
        "no pedido veta); pipeline v161 "
        "descarga por red -> v168 valida "
        "en signos medido entero, emisora "
        "y delegado good; vetos "
        "fail-closed firma alterada, tbs "
        "alterado, respuesta de otra "
        "cadena, truncada, basura, vacia, "
        "ausente y enorme [0, 2024] exit "
        "9; cadena fija RSA-2048 de 3 "
        "certs en el grafo, un solo "
        "SingleResponse, sin nonce pedido "
        "ni OCSP por red en este proceso "
        "y cripto tiempo constante v175 "
        "sin prueba formal, "
        "C13 sigue no_cumple",
        "-")


def c38(valida):
    base = ("C38",
            "PSK externo + KeyUpdate TLS en "
            "signos verificable")
    desc = (valida or {}).get(
        "tls_psk_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio PSK/KeyUpdate en "
            "signos; la evidencia es "
            "eco/tls-cliente-psk, "
            "eco/tls-servidor-psk y "
            "eco/verifica_v169.py",
            "python3 eco/verifica_v169.py "
            "--publico")
    return base + (
        "cumple", True,
        "PSK externo + KeyUpdate TLS en "
        "signos medido en esta corrida: "
        "la pareja eco/tls-cliente-psk y "
        "eco/tls-servidor-psk en "
        "127.0.0.1:18474 (llave EXTERNA "
        "id 169) negocia suite "
        "ChaCha20-Poly1305 1303 y grupos "
        "x25519/secp256r1 con PSK externo "
        "de 32 B exactos leido de "
        "tls-psk.bin del cwd con "
        "archivo.leer, identidad "
        "void-psk-169 edad 0, solo "
        "psk_dhe_ke(1), pre_shared_key "
        "como ultima extension con binder "
        "ext sobre el ClientHello parcial "
        "y Early Secret HKDF-Extract(0,"
        "PSK), sin Certificate ni "
        "CertificateVerify con PSK, "
        "EncryptedExtensions ALPN void/1 "
        "+ Finished, KeyUpdate cliente "
        "pedido(1) y respuesta servidor(0) "
        "con rotacion traffic upd y eco "
        "void bajo llaves nuevas, y "
        "servidor que acepta app sin "
        "KeyUpdate; interop OpenSSL "
        "s_client -psk y s_server -nocert "
        "-psk; vetos fail-closed PSK "
        "distinto/ausente/corto/largo, "
        "identidad otra, psk_ke, binder "
        "alterado, ServerHello sin "
        "pre_shared_key o identidad no 0 "
        "y KeyUpdate malformado 2025; sin "
        "reanudacion/NST propio, 0-RTT, "
        "psk_ke ni HRR en esta pareja, "
        "identidad/edad/modo exactos, un "
        "solo binder, loopback, cripto "
        "tiempo constante v175 sin prueba "
        "formal y certs "
        "general fijados validados por "
        "herencia aunque el vuelo PSK no "
        "los usa, C13 sigue no_cumple",
        "-")


def c39(valida):
    base = ("C39",
            "reanudacion/NST propio TLS en "
            "signos verificable")
    desc = (valida or {}).get(
        "tls_reanuda_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio reanudacion/NST en "
            "signos; la evidencia es "
            "eco/tls-cliente-reanuda, "
            "eco/tls-servidor-reanuda y "
            "eco/verifica_v170.py",
            "python3 eco/verifica_v170.py "
            "--publico")
    return base + (
        "cumple", True,
        "reanudacion TLS 1.3 con "
        "NewSessionTicket propio en signos "
        "medida en esta corrida: la pareja "
        "eco/tls-cliente-reanuda y "
        "eco/tls-servidor-reanuda en "
        "127.0.0.1:18475 (llave EXTERNA "
        "id 170) negocia suite "
        "ChaCha20-Poly1305 1303 y grupos "
        "x25519/secp256r1; sin ticket hace "
        "handshake completo con "
        "certificado, el servidor deriva "
        "resumption_master_secret (res "
        "master) y PSK con "
        "HKDF-Expand-Label resumption + "
        "nonce, emite NST tras Finished "
        "con ticket sellado de 85 B "
        "(clave de ticket 32 B del cwd) y "
        "el cliente guarda ticket/PSK en "
        "tls-ticket.bin; la segunda "
        "conexion ofrece pre_shared_key "
        "ultima extension identidad="
        "ticket, edad ofuscada con "
        "age_add, binder res binder y "
        "solo psk_dhe_ke(1), el servidor "
        "valida MAC/emitido/lifetime "
        "3600/edad/binder y reanuda sin "
        "Certificate ni CertificateVerify "
        "con rotacion de ticket; interop "
        "OpenSSL s_client sess_out/"
        "sess_in Reused contra servidor "
        "void y cliente void contra "
        "s_server -naccept con ticket "
        "OpenSSL de 192 B y un solo "
        "Certificate en tres conexiones; "
        "vetos fail-closed ticket "
        "alterado, PSK/binder, edad, "
        "expirado en cliente y servidor, "
        "identidad otra y modo psk_ke "
        "2026; ticket reutilizable dentro "
        "de su lifetime sin cache "
        "anti-replay ni un solo uso, sin "
        "0-RTT ni early data, sin HRR en "
        "esta pareja, una identidad/"
        "binder, loopback, cripto sin "
        "tiempo constante, C13 sigue "
        "no_cumple",
        "-")


def c40(valida):
    base = ("C40",
            "0-RTT TLS en signos con "
            "anti-replay fail-closed "
            "verificable")
    desc = (valida or {}).get(
        "tls_cero_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio 0-RTT en signos; la "
            "evidencia es eco/tls-cliente-cero, "
            "eco/tls-servidor-cero y "
            "eco/verifica_v171.py",
            "python3 eco/verifica_v171.py "
            "--publico")
    return base + (
        "cumple", True,
        "0-RTT TLS 1.3 en signos con "
        "anti-replay fail-closed medido en "
        "esta corrida: la pareja "
        "eco/tls-cliente-cero y "
        "eco/tls-servidor-cero en "
        "127.0.0.1:18476 (llave EXTERNA "
        "id 171) negocia suite "
        "ChaCha20-Poly1305 1303 y grupos "
        "x25519/secp256r1; el NST anuncia "
        "early_data max 1024, el cliente "
        "guarda VOID171 con el max y al "
        "reanudar ofrece early_data antes "
        "de pre_shared_key, manda un "
        "registro early con c e traffic "
        "seq 0 y EndOfEarlyData early "
        "seq 1 y exige aceptacion en "
        "EncryptedExtensions; el servidor "
        "valida ticket/MAC/edad/binder y "
        "marca sha256(ticket) en "
        "tls-early-replay.bin con flock, "
        "fsync y relectura antes de "
        "responder, ecoa early + normal "
        "y rota el ticket; interop "
        "OpenSSL s_client -early_data "
        "aceptado y replay rechazado "
        "contra servidor void y cliente "
        "void contra s_server "
        "-max_early_data -early_data con "
        "un solo Certificate en tres "
        "conexiones; vetos fail-closed "
        "replay, reinicio, cache corrupta "
        "o llena, sin early al reanudar "
        "y duplicada 2027 y early tras "
        "pre_shared_key 2026; un solo "
        "registro early hasta 1024 B, "
        "cache local sin poda, loopback, "
        "cripto tiempo constante v175 "
        "sin prueba formal, "
        "C13 sigue no_cumple",
        "-")


def c41(valida):
    base = ("C41",
            "handshake general + cadena/"
            "vigencia/CRL/OCSP combinados "
            "en signos verificable")
    desc = (valida or {}).get(
        "tls_completa_signos") or {}
    if not desc.get("ok"):
        return base + (
            "no_verificado_aqui", True,
            "sin valida --publico en esta corrida "
            "no se midio el handshake general "
            "con cadena en signos; la "
            "evidencia es eco/tls-cliente-"
            "completa, eco/tls-servidor-"
            "completa y "
            "eco/verifica_v172.py",
            "python3 eco/verifica_v172.py "
            "--publico")
    return base + (
        "cumple", True,
        "handshake general + cadena/"
        "vigencia/CRL/OCSP combinados en "
        "signos medido en esta corrida: la "
        "pareja eco/tls-cliente-completa y "
        "eco/tls-servidor-completa en "
        "127.0.0.1:18477 (llave EXTERNA "
        "id 172) negocia suites 1302/1301/"
        "1303 y grupos x25519/secp256r1/"
        "secp384r1 con los tres key_share, "
        "SNI void.local, ALPN void/1 y "
        "firmas 0804/0403/0807 ofrecidas "
        "con status_request en el "
        "ClientHello general; el cliente "
        "valida en signos, antes de "
        "CertificateVerify y de cualquier "
        "byte de aplicacion, la cadena "
        "hoja+intermedia+raiz fijada, la "
        "vigencia contra reloj de pared, "
        "las CRL DER de hoja e intermedia "
        "del cwd y el OCSP grapado good de "
        "la emisora o de un delegado; la "
        "hoja RSA-2048 deja solo "
        "rsa_pss_rsae_sha256 elegible "
        "(2028 sin 0804 ofrecido); interop "
        "OpenSSL s_client -status y "
        "s_server -status_file forzando "
        "suites y grupos; vetos fail-closed "
        "cadena ajena 2017, expirado 2018, "
        "CRL revocado hoja/intermedia "
        "2019, OCSP revocado/ausente/"
        "alterado 2020, SNI 2015 y ALPN "
        "2016; sin cadena EC/Ed25519 con "
        "OCSP, cadena fija de 3 RSA-2048, "
        "sin HRR/PSK/KeyUpdate/0-RTT en "
        "esta pareja, loopback, cripto "
        "tiempo constante v175 sin prueba "
        "formal, C13 sigue "
        "no_cumple",
        "-")


def corre_despliegue(raiz):
    # Cierre C14 medido, no declarado: despliegue
    # propio a un temporal que se borra al salir.
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory() as td:
        destino = os.path.join(td, "despliegue")
        r = subprocess.run(
            [sys.executable, "-B",
             os.path.join(raiz, "publico",
                          "despliega.py"),
             destino],
            capture_output=True, text=True,
            timeout=1200)
        exige(r.returncode == 0,
              "despliega.py fallo: "
              + f"salida_longitud="
              + str(0 if len(r.stdout+r.stderr)==0 else 1000 if len(r.stdout+r.stderr)<=1000 else 10000))
        datos = json.loads(r.stdout)
    ms = (time.perf_counter() - t0) * 1000
    exige(datos.get("ok")
          and datos.get("version") == VERSION
          and len(datos.get("insignias_ok", [])) == 5,
          "despliegue sin las 5 insignias ok")
    return {
        "ok": True,
        "ms": round(ms, 1),
        "insignias_ok": datos["insignias_ok"],
        "politica_externa": bool(
            datos.get("valida_completa", {})
            .get("politica_externa")),
        "aislamiento_ia": datos.get(
            "valida_completa", {}).get(
                "aislamiento_ia"),
        "privadas_en_origen":
            datos["origen"]
            ["privadas_en_origen_excluidas"],
        "signos_cambiados": len(
            datos["recompilacion"]
            ["signos_cambiados"]),
        "elf_x86": datos["recompilacion"]
                   ["elf_x86_recompilados"],
        "elf_arm64": datos["recompilacion"]
                     ["elf_arm64_recompilados"],
        "huella_raiz_propia":
            datos["manifiesto_propio"]
            ["huella_raiz_propia"],
        "tiempos_ms": datos["tiempos_ms"],
    }

def c49(valida):
    base = ("C49",
            "frontera seguridad real v180")
    fr = (valida or {}).get(
        "frontera_seguridad") or {}
    if not fr.get("cumple_c49"):
        return base + (
            "no_verificado_aqui", False,
            "sin valida completa en esta "
            "corrida no se midio la frontera; "
            "evidencia insignia "
            "frontera_seguridad y "
            "eco/verifica_v182.py",
            "python3 eco/verifica_v182.py")
    return base + (
        "cumple", False,
        "medido en frontera_seguridad: "
        "compuerta corre sandbox obligatorio "
        "bwrap+seccomp+prlimit fail-closed, "
        "namespace de red si el host lo "
        "permite y si no seccomp sin socket "
        "declarado, READFILE confinado a "
        "/work con ruta host exit 3, seccomp "
        "exacto por capacidades, despliegue "
        "root 0750/0640 no escribible por "
        "uid_servicio. Limites: READFILE/"
        "WRITEFILE confinado por sandbox no "
        "por tipo, destino con capacidad "
        "sigue politica exacta sin namespace "
        "de destino unico; C08..C13 siguen "
        "no_cumple",
        "-")


def c50(valida):
    base = ("C50",
            "matriz definitiva v182")
    md = (valida or {}).get(
        "matriz_definitiva") or {}
    if not md.get("cumple_c50"):
        return base + (
            "no_verificado_aqui", False,
            "sin valida en esta corrida no se "
            "midio la matriz; evidencia "
            "auditoria/MATRIZ-DEFINITIVA.md y "
            "eco/verifica_v182.py",
            "python3 eco/verifica_v182.py "
            "--publico")
    return base + (
        "cumple", False,
        "medido en matriz_definitiva: 63 filas "
        "PASS/PARTIAL/FAIL/UNVERIFIED/NOT "
        "APPLICABLE con evidencia, comando, "
        "limite y ruta; bloqueos auditor X01-X06 "
        "integrados y benchmark X07 UNVERIFIED; "
        "C08..C13 siguen no_cumple",
        "-")


def c51(valida):
    base = ("C51",
            "integracion bloqueos auditor X01-X06 v182")
    hb = (valida or {}).get(
        "integracion_hast_bloqueos") or {}
    if not hb.get("cumple_c51"):
        return base + (
            "no_verificado_aqui", False,
            "sin valida en esta corrida no se "
            "midio la integracion; evidencia "
            "eco/verifica_v182.py",
            "python3 eco/verifica_v182.py "
            "--publico")
    return base + (
        "cumple", False,
        "medido en integracion_hast_bloqueos: "
        "X01 ARM indice4, X02 nodos 99999, "
        "X03 TLS, X04 salida acotada, X05 "
        "presupuesto, X06 banderas B integrados "
        "con fusion sandbox v180; X07 "
        "UNVERIFIED; C08..C13 siguen no_cumple",
        "-")


def c52(valida):
    base=("C52","integracion caza total auditor v183")
    hb=(valida or {}).get("integracion_v183") or {}
    if not hb.get("cumple_c52"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v184.py","python3 eco/verifica_v184.py --publico")
    return base+("cumple",False,"medido en integracion_v183; C08..C13 no_cumple","-")
def c53(valida):
    base=("C53","residuales v184")
    hb=(valida or {}).get("residuales_v184") or {}
    if not hb.get("cumple_c53"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v184.py","python3 eco/verifica_v184.py --publico")
    return base+("cumple",False,"medido en residuales_v184: X02 2MiB, X03 LDH, X05 FORMA3, seccomp BPF/Landlock, replay, granting, memoria/stack; ARM hardware pendiente, C08..C13 no_cumple","-")
def c54(valida):
    base=("C54","v185 SNI NUL grafo firmado contencion conformidad diagnostico")
    hb=(valida or {}).get("v185_medida") or {}
    if not hb.get("cumple_c54"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v185.py","python3 eco/verifica_v185.py --publico")
    return base+("cumple",False,"medido en v185_medida: SNI NUL dinamico signos, grafo firmado principal v3, contencion memoria/stack/terminacion, conformidad x86/WASM/ARM, diagnostico nodo/causa; ARM sin hardware, C08..C13 no_cumple","-")

def c55(valida):
    base=("C55","v186 conformidad efectos/bordes emisores clave grafo separada autoria")
    hb=(valida or {}).get("v186_medida") or {}
    if not hb.get("cumple_c55"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v187.py","python3 eco/verifica_v187.py --publico")
    return base+("cumple",False,"medido en v186_medida: efectos/seccomp, bordes div/mod/shift/exit, emisores signos=oraculos, politica v4 clave grafo separada, autor compacto; ALLOC/caida divergen, ARM sin hardware, C08..C13 no_cumple","-")

def c56(valida):
    base=("C56","v187 ALLOC/caida servicio grafo autoria efectos")
    hb=(valida or {}).get("v187_medida") or {}
    if not hb.get("cumple_c56"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v187.py","python3 eco/verifica_v187.py --publico")
    return base+("cumple",False,"medido en v187_medida: ALLOC/caida 255 x86/WASM, servicio publica_grafo v4, autoria compacta proxy, efectos ampliada; ARM ALLOC/hardware y benchmark LLM pendientes, C08..C13 no_cumple","-")

def c57(valida):
    base=("C57","v188 arena acumulada ARM ALLOC servicio/red/archivo/DNS autoria")
    hb=(valida or {}).get("v188_medida") or {}
    if not hb.get("cumple_c57"):
        return base+("no_verificado_aqui",False,"sin valida o despliegue vivo saltado en la misma corrida: no_verificado_aqui; evidencia eco/verifica_v188.py","python3 eco/verifica_v188.py --publico")
    return base+("cumple",False,"medido en v188_medida: arena acumulada ARENA_TOTAL align8 x86/WASM y ARM emitido espejo, emisores signos=oraculos, frente servicio grafo v4/red/archivo/DNS, autoria 18 tareas ratio 0.4919 y 23/23 errores guionizado; ARM hardware, puerto RED u16 y benchmark LLM pendientes, C08..C13 no_cumple","-")

def c58(valida):
    base=("C58","v189 puerto RED clavado efectos/red/archivo/DNS autoria memoria tipada")
    hb=(valida or {}).get("v189_medida") or {}
    if not hb.get("cumple_c58"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v190.py","python3 eco/verifica_v190.py --publico")
    return base+("cumple",False,"medido en v189_medida: puerto RED 0..65535 invalido -22 sin socket/bind/connect x86 dinamico y ARM emitido, frente servicio/red/archivo/DNS ampliado, efectos/seccomp red.leer sin syscalls de red, memoria tipada x86/WASM, autoria 23 tareas ratio 0.4998 y 29/29 errores guionizado; ARM hardware, tipos internos memoria y benchmark LLM pendientes, C08..C13 no_cumple","-")

def c59(valida):
    base=("C59","v190 conformidad autoria/diagnostico memoria tipada red/archivo/DNS")
    hb=(valida or {}).get("v190_medida") or {}
    if not hb.get("cumple_c59"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v190.py","python3 eco/verifica_v190.py --publico")
    return base+("cumple",False,"medido en v190_medida: conformidad memoria tipada store8x/add64x/push-pop/call-ret x86/WASM y ARM emitido, autoria 28 tareas ratio 0.501 y 32/32 errores con diagnostico ajenos anclado, frente DNS QR/id/rcode/conteos/qtype y ARCHIVO vacia/no-dir/doble barra/directorio; ARM hardware, tipos internos memoria y benchmark LLM pendientes, C08..C13 no_cumple","-")

def c60(valida):
    base=("C60","v191 conformidad/memoria/descriptor autoria 37 red/archivo/DNS sockaddr")
    hb=(valida or {}).get("v191_medida") or {}
    if not hb.get("cumple_c60"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v191.py","python3 eco/verifica_v191.py --publico")
    return base+("cumple",False,"medido en v191_medida: conformidad efectos/seccomp delta exacto y descriptor bounds 7/13, memoria tipada disp negativo/escala4/store64 no alineado/borde arena/indice grande x86/WASM y ARM emitido, autoria 37 tareas ratio 0.4991 y 63/63 errores con capacidades minimas 16/16, frente red/archivo/DNS sockaddr con pack externa canonico sin solape y destinos politica canonicos, auditor v190 familia llave/publica-privada y frescura piso baked corregidos; ARM hardware, despliegue root vivo, sockaddr en seccomp, tipos internos memoria y benchmark LLM pendientes, C08..C13 no_cumple","-")

def c61(valida):
    base=("C61","v192 conformidad/autoria/memoria/red descriptor signos ARCHIVO inode despliegue vivo")
    hb=(valida or {}).get("v192_medida") or {}
    if not hb.get("cumple_c61"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v192.py","python3 eco/verifica_v192.py --publico")
    return base+("cumple",False,"medido en v192_medida: memoria tipada store8 borde/escala2/add64x negativo/push-call/load8 grande x86/WASM y ARM emitido, descriptor en signos pin RSA fresco 2 validas/3 veto 9, autoria 42 tareas ratio 0.4997 y 71/71 errores nombre canonico, ARCHIVO inode hardlink -18 sin truncar fuera, despliegue vivo root fib 75025; ARM hardware, sockaddr seccomp, tipos internos memoria y benchmark LLM pendientes, C08..C13 no_cumple","-")

def c62(valida):
    base=("C62","v193 conformidad/autoria/memoria/red familia sockaddr servicio ARM64 hardlink")
    hb=(valida or {}).get("v193_medida") or {}
    if not hb.get("cumple_c62"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v193.py","python3 eco/verifica_v193.py --publico")
    return base+("cumple",False,"medido en v193_medida: memoria tipada store64x escala8/add64x cruza byte/push-pop doble/dos allocs/store8x disp x86/WASM y ARM emitido, familia sockaddr clavada en socket() BPF domain AF_UNIX/AF_NETLINK EPERM red=AF_INET red6=AF_INET6 dinamico, servicio ARM64 bundle cruzado e_machine 183 stageado sin hardware, hardlink ARCHIVO -18 y seccomp sin linkat, autoria 50 tareas ratio 0.4993 y 83/83 errores; ARM hardware, puntero sockaddr, tipos internos memoria y benchmark LLM pendientes, C08..C13 no_cumple","-")

def c63(valida):
    base=("C63","v194 conformidad/autoria/memoria/red familia clave allowlist servicio ARM64")
    hb=(valida or {}).get("v194_medida") or {}
    if not hb.get("cumple_c63"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v194.py","python3 eco/verifica_v194.py --publico")
    return base+("cumple",False,"medido en v194_medida: conformidad/memoria casos nuevos x86/WASM y ARM emitido, familia clave allowlist nombre/contenido en 5 puertas manifiesto y despliegue, familia sockaddr socket() BPF y servicio ARM64 bundle e_machine 183 sin hardware, hardlink -18, autoria 58 tareas ratio 0.4973 y 87/87 errores capacidades 24/24; ARM hardware, puntero sockaddr, tipos internos memoria y benchmark LLM pendientes, C08..C13 no_cumple","-")

def c64(valida):
    base=("C64","v195 familia clave contenedor magic excepcion hash esquema")
    hb=(valida or {}).get("v195_medida") or {}
    if not hb.get("cumple_c64"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v195.py","python3 eco/verifica_v195.py --publico")
    return base+("cumple",False,"medido en v195_medida: datos.json zip deflated con privada veta por magic en 6 puertas, zip doble/gzip/xz/bz2/b64/hex y PEM wrap-32 vetan, excepcion solo ruta+sha256, publica/cert con esquema, envoltorios symlink/FIFO/trailing/colisiones; candidata no cerrada hasta re-ataque auditor sin golpe nuevo, C08..C13 no_cumple","-")


def c65(valida):
    base=("C65","v196 procedencia fd por rangos DNS rebinding TTL conformidad autoria")
    hb=(valida or {}).get("v196_medida") or {}
    if not hb.get("cumple_c65"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v196.py","python3 eco/verifica_v196.py --publico")
    return base+("cumple",False,"medido en v196_medida: procedencia fd por rangos plantilla/voidc-auto/ARM, co-otorgar compila, fd externa revocado via archivo/red -9 sin bytes, poll/epoll vetan externa/archivo, DNS IP no global 3006 y TTL>2^31-1 3003, conformidad/autoria medidas; candidata no cerrada hasta re-ataque auditor sin golpe nuevo, C08..C13 no_cumple","-")


def c66(valida):
    base=("C66","v197 puerta clave fuente unica corpus completo poll TOCTOU")
    hb=(valida or {}).get("v197_medida") or {}
    if not hb.get("cumple_c66"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v197.py","python3 eco/verifica_v197.py --publico")
    return base+("cumple",False,"medido en v197_medida: puerta clave fuente unica eco/puerta.py importada sin copias, corpus auditor 571 materializado 570 ok 0 escapes 0 falsos 1 no-stagear CLAVE-051, variantes 56/56, regresion 36/36, materializador viaja en manifiesto/SBOM/paquete, reconstruccion paquete byte-identica y ELF poll embarcados recompilados, poll TOCTOU copia pollfd readiness 0/12000 semilla y voidc-auto; candidata no cerrada hasta re-ataque auditor sin golpe nuevo, ARM sin hardware, poll puntero malo nfds>0 segfault residual, C08..C13 no_cumple","-")


def c67(valida):
    base=("C67","v198 memoria FORMA3 sin tipos conformidad autoria red bloqueada")
    hb=(valida or {}).get("v198_medida") or {}
    if not hb.get("cumple_c67"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v198.py","python3 eco/verifica_v198.py --publico")
    return base+("cumple",False,"medido en v198_medida: FORMA3 sin tipos ni bounds internos, 5 casos x86=WASM y ARM emitido, divergencia antes-ALLOC/puntero cero x86 -11 WASM [0], ALLOC fail-closed 255, autoria 70 tareas razon 0.5027 y 2.2832 contra Python errores 97/97 capacidades 32/32 subconjunto v196 exacto; carril red bloqueado sin parche con sockaddr/DNS plazo/poll puntero residuales declarados; candidata no cerrada hasta re-ataque auditor sin golpe nuevo, ARM sin hardware, benchmark LLM UNVERIFIED, C08..C13 no_cumple","-")

def c68(valida):
    base=("C68","v199 sockaddr DNS plazo poll puntero avisos ia puerta auditor v197/v198 regresiones 302/55")
    hb=(valida or {}).get("v199_medida") or {}
    if not hb.get("cumple_c68"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia eco/verifica_v199.py","python3 eco/verifica_v199.py --publico")
    return base+("cumple",False,"medido en v199_medida: seccomp acota familia/tipo/protocolo, longitudes sockaddr exactas, sendto sin destino, setsockopt/getsockopt/accept/listen/shutdown/fcntl/poll/process_vm escalares; externa/DNS plazo 1.5 s por operacion con resolver lento 0 11 y normal exacto; poll puntero malo nfds>0 -14 y semantica fd preservada; avisos def-use ia sin cambiar valido con hub RET solo a continuaciones CALL alcanzables; puerta mnemonico caso/separador/envoltorio, esquema politica cerrado en fuente unica, JSON array/partido/agrupado/b64, opacos parseados con PNG texto escaneado, lineal sin DoS, sin sombra; corpus 571 570/0/0 + normalizacion302 301/0/0 1 reclasificado + opacos55 51/0/0 4 reclasificados; candidata no cerrada hasta re-ataque auditor sin golpe nuevo, IP/puerto sockaddr y goteo DNS total residuales, ARM sin hardware, benchmark LLM UNVERIFIED, C08..C13 no_cumple","-")


def c69(valida):
    base=("C69","v200 allowlist anti-loop valida progreso audita pycache")
    hb=(valida or {}).get("v200_medida") or {}
    if not hb.get("cumple_c69"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia insignia v200_medida","python3 confianza/valida.py --publico")
    return base+("cumple",False,"medido en v200_medida: allowlist veto extra datos, familias compartidas escapes 1000 a 39 final FP0 (46 etapa v2), corpus571 570/0/0, anti-loop puerta21/61, valida progreso, audita dont_write_bytecode; re-procesamiento auditor v200 no cerrada escapes84 falsos173 lotes62/63 fd48 timeout, listo_para_1_0=false","-")


def c70(valida):
    base=("C70","v201 puerta wordlist canonicas muestra PEM contenedor fd48 plazo")
    hb=(valida or {}).get("v201_medida") or {}
    if not hb.get("cumple_c70"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia insignia v201_medida","python3 confianza/valida.py --publico")
    return base+("cumple",False,"medido en v201_medida: v2/v3 wordlist BIP39, canonicas exactas, muestra cabeza+cola, PEM/contenedor parseados colision/symlink veto, familias compartidas 2257 escapes0 falsos2, corpus571 570/0/0, fd48 inventario48 plazo declarado; candidata no cerrada hasta re-procesamiento auditor completo, listo_para_1_0=false","-")


def c71(valida):
    base=("C71","v202 secuencia semilla forma exenta sin corroboracion")
    hb=(valida or {}).get("v202_medida") or {}
    if not hb.get("cumple_c71"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia insignia v202_medida","python3 confianza/valida.py --publico")
    return base+("cumple",False,"medido en v202_medida: payload AP dif1 hex/b64/b64 partido y cfg seed/opcode secuencial vetan antes de pins, 8 escapes auditor v201 cerrados, 226 casos escapes0 falsos acepta sin subir, corpus571 570/0/0; candidata no cerrada hasta re-procesamiento auditor completo, falsos79 fd48 39/7/2 residuales, listo_para_1_0=false","-")


def c72(valida):
    base=("C72","v203 deuda lotes 0-5 supervisor pins zip anidados")
    hb=(valida or {}).get("v203_medida") or {}
    if not hb.get("cumple_c72"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia insignia v203_medida","python3 confianza/valida.py --publico")
    return base+("cumple",False,"medido en v203_medida: supervisor 432 hijo ajeno/bisnieto/salida normal sin marca, pins205 3201 sin_etiqueta247, zip anidados manifiestos 18/18, FD-043 renombre; candidata no cerrada hasta re-procesamiento auditor completo, FP89 fd48 39/7/2 fd7 sin integrar C10 pendiente, listo_para_1_0=false","-")


def c73(valida):
    base=("C73","v204 golpes post-v203 pins zip dos cache modos enlaces entorno cli concurrencia fd7")
    hb=(valida or {}).get("v204_medida") or {}
    if not hb.get("cumple_c73"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia insignia v204_medida","python3 confianza/valida.py --publico")
    return base+("cumple",False,"medido en v204_medida: PIN-001, zip 11/11, DOS ventana, cache tipos, modos sin proc, hardlinks0, symlink progreso, CLI canonico/tope, concurrencia O_NOFOLLOW, fd7 cableado rangos; candidata no cerrada hasta re-procesamiento auditor completo, FP89 fd48 sin re-medir, FD-035/045 y kernel/token bloqueos, C10 pendiente, listo_para_1_0=false","-")


def c74(valida):
    base=("C74","v205 lote post-congelado procedencia binaria valida concentrada")
    hb=(valida or {}).get("v205_medida") or {}
    if not hb.get("cumple_c74"):
        return base+("no_verificado_aqui",False,"sin valida no se midio; evidencia insignia v205_medida","python3 confianza/valida.py --publico")
    return base+("cumple",False,"medido en v205_medida: procedencia binaria, valida familia, privacidad, licencias; candidata no cerrada hasta re-procesamiento auditor completo, FP89 fd48 sin re-medir, FD-035/045 y kernel/token bloqueos, C10 pendiente, listo_para_1_0=false","-")


def criterios(inv, mani, catalogo, valida,
              despliegue=None):
    medido = valida is not None
    ev_valida = ("valida --publico ok en esta corrida"
                 if medido else
                 "no corrida aqui (--sin-valida); "
                 "evidencia en eco/verifica_v134.py")
    estado_valida = "cumple" if medido else "no_verificado_aqui"
    lista = [
        ("C01", "paquete publico sin claves privadas",
         "cumple", True,
         f"escaneo fail-closed de {inv['archivos_publicos']} "
         "archivos incluidos, privadas excluidas por "
         "nombre y contenido PEM/d= rechazado", "-"),
        ("C02", "manifiesto firmado y rotacion vigente",
         estado_valida, True, ev_valida, "-"),
        ("C03", "punto fijo x86 voidc-auto byte a byte",
         estado_valida, True, ev_valida, "-"),
        ("C04", "rechazos fail-closed huella y llaves",
         estado_valida, True, ev_valida, "-"),
        ("C05", "catalogo contra signos en disco",
         "cumple", True,
         f"{catalogo['programas']} entradas, "
         f"{catalogo['bytes_signos']} B, bytes y "
         "sha256-16 recalculados aqui", "-"),
        ("C06", "punto fijo ARM gen1=gen2=gen3 simulador",
         "no_verificado_aqui", False,
         "lo mide eco/verifica_v161.py en simulador; "
         "esta herramienta no compila ARM", "-"),
        c07(valida),
        ("C08", "proveedor IAM real Keycloak/Entra/Okta",
         "no_cumple", True,
         "v141 verifica en signos el JWT ES256 "
         "y v144 suma adaptador SCIM 2.0 listo "
         "pa' Entra/Okta (propuesta, aprobacion "
         "firmada, PATCH, GET, recibo) probado "
         "contra referencia local, pero sin "
         "Keycloak/tenant ni credenciales "
         "externas no se finge proveedor; la "
         "referencia local tampoco lo es",
         "tenant o Keycloak real con credenciales "
         "del operador y flujo completo"),
        ("C09", "ancla monotona otra maquina/TPM/HSM",
         "no_cumple", True,
         "testigo-ancla autenticado con reserva "
         "atomica v135 vive en la misma maquina; "
         "restaurar tambien su cadena o leer la "
         "privada de un cliente lo derrota",
         "testigo fuera del snapshot o TPM/HSM"),
        ("C10", "claves de produccion raiz offline/HSM",
         "no_cumple", True,
         "v149 deja ceremonia VOID-ROOT1 "
         "verificable (raiz+epoca+2 testigos, "
         "Shamir 3-de-5, transcripcion encadenada) "
         "con ensayo medido, pero la raiz de "
         "produccion sigue sin generarse offline "
         "y las privadas demo son locales 0600 "
         "sin HSM",
         "ceremonia real offline/HSM del operador "
         "con huella por canal aparte"),
        ("C11", "auditoria externa independiente",
         "no_cumple", True,
         "v147 deja paquete auditor externo "
         "determinista con guia, alcance, "
         "comandos, plantilla de hallazgos y "
         "SBOM de hashes, pero es preparacion "
         "y compuerta, no auditoria de un "
         "tercero",
         "auditor externo con este paquete y "
         "hallazgos cerrados"),
        ("C12", "kernel GPU real ejecutado",
         "no_cumple", True,
         "v146 deja paquete GPU determinista "
         "void-gpu-v146.zip con kernels SPIR-V/PTX "
         "emitidos por void, manifiesto y corredor "
         "Vulkan fail-closed (CPU/software "
         "rechazado, simulado declarado), pero sin "
         "GPU aqui ningun kernel se ejecuto en "
         "hardware real",
         "recibo-gpu.json gpu_real=true de "
         "hardware real con hashes del manifiesto"),
        ("C13", "TLS de produccion cadena/SNI/ALPN",
         "no_cumple", True,
         "v139: cadena hoja+intermedia+raiz "
         "fijada, SNI y ALPN negociados, "
         "vigencia contra reloj de pared con "
         "llave (2018) y revocacion CRL DER "
         "en signos (2019) medidos contra "
         "OpenSSL; v142 suma CertificateVerify "
         "ECDSA P-256 0x0403 cliente/servidor "
         "en signos con interop OpenSSL en "
         "ambas direcciones; v143 suma cadena "
         "EC hoja+intermedia+raiz con SNI/ALPN, "
         "vigencia y CRL EC en signos; v151 "
         "suma validacion OCSP DER local "
         "tls/ocsp.py, v152 suma stapling "
         "TLS 1.3 tls/stapling.py con "
         "responder delegado "
         "id-kp-OCSPSigning y v153 lleva el "
         "stapling al handshake real en "
         "signos (pareja tls-cliente-ocsp/"
         "tls-servidor-ocsp, grapada "
         "validada en signos antes de CV, "
         "2020 fail-closed, interop OpenSSL "
         "ambas direcciones) y v154 suma "
         "OCSP por red tls/ocsp_red.py "
         "(peticion DER con nonce, HTTP POST "
         "al responder real de OpenSSL en "
         "loopback por URL o AIA, validada "
         "emisora/delegado "
         "good/revoked/unknown) y v155 suma "
         "CRL por red tls/crl_red.py (CRL "
         "DER de openssl ca -gencrl/-revoke "
         "por HTTP GET en loopback por URL "
         "o CDP, validada v2/emisor exacto/"
         "ventana this-next/firma emisora "
         "RSA y EC, good/revoked) y v156 suma "
         "la compuerta de revocacion previa "
         "al handshake tls/revocacion.py "
         "(politica explicita fail-closed, "
         "refresco OCSP/CRL por red validado "
         "good/fresco, conjunto DER atomico "
         "en cwd y handshake signos completo "
         "solo tras pasar; veto sin "
         "handshake) y v157 suma "
         "status_request_v2 tls/status_v2.py "
         "(extension 17 ocsp/ocsp_multi en "
         "ClientHello TLS 1.3 propio, hoja "
         "grapada status_request(5) e "
         "intermedia grapada "
         "status_request_v2(17) validadas "
         "contra cada certificado y su "
         "emisora con respuestas DER reales "
         "de openssl ocsp, cadena fresca "
         "hoja+intermedia+raiz RSA, "
         "must-staple en ambas; s_client no "
         "lo soporta de forma util, "
         "declarado) y v158 suma descarga "
         "CRL dentro del proceso signos "
         "eco/descarga-revocacion (GET "
         "/revocacion.crl a 127.0.0.1:18466 "
         "clavado en llave EXTERNA id 158, "
         "parseo HTTP estricto en signos, "
         "DER byte a byte a "
         "tls-crl-descargada.der solo si "
         "calza, evidencia vieja truncada, "
         "veto 2021, validado good despues "
         "y revocada rechazada al validar) y "
         "v159 suma negociacion TLS 1.3 "
         "general tls/general.py (suites "
         "1301/1302/1303, grupos x25519/"
         "secp256r1/secp384r1, firmas 0403/"
         "0804/0807, SNI/ALPN/PSK/GREASE, "
         "HRR, sinteticos 45/45 y captura "
         "real OpenSSL) y v161 suma OCSP "
         "por red dentro del proceso signos "
         "eco/ocsp-red-signos (peticion DER "
         "preparada en tls-ocsp-peticion.der, "
         "POST /ocsp a 127.0.0.1:18467 "
         "clavado en llave EXTERNA id 161, "
         "parseo HTTP estricto en signos, "
         "DER byte a byte a "
         "tls-ocsp-descargada.der solo si "
         "calza, evidencia vieja truncada, "
         "veto 2022, validado good despues "
         "y revoked rechazada al validar) y "
         "v162 suma handshake TLS general "
         "en signos (pareja tls-cliente-"
         "general/tls-servidor-general "
         "negocia grupos x25519/secp256r1 "
         "con ECDH P-256 en signos y firmas "
         "RSA-PSS/ECDSA P-256, suite 1303 "
         "declarada, SNI void.local, ALPN "
         "void/1, interop OpenSSL ambas "
         "direcciones forzando grupo x "
         "firma, vetos 2023/2015/2016/2001 "
         "y HRR/suite/grupo sinteticos) y "
         "v163 suma AES-GCM TLS en signos "
         "(pareja tls-cliente-aesgcm/"
         "tls-servidor-aesgcm negocia "
         "suites 1301 AES-128-GCM y 1303 "
         "ChaCha con AES-128 y GHASH en "
         "signos, preferencia AES, interop "
         "OpenSSL forzando ambas suites, "
         "vetos 2023/2004) y v164 suma "
         "AES-256-GCM/SHA-384 TLS en "
         "signos (pareja tls-cliente-"
         "aes256/tls-servidor-aes256 "
         "negocia suites 1302 AES-256-GCM, "
         "1301 AES-128-GCM y 1303 ChaCha "
         "con AES-256/GHASH y SHA-384 en "
         "signos, preferencia AES-256, "
         "interop OpenSSL forzando 1302 "
         "en grupo x firma y regresion "
         "1301/1303, vetos 2023/2004) y "
         "v165 suma secp384r1 TLS en "
         "signos (pareja tls-cliente-"
         "secp384/tls-servidor-secp384 "
         "negocia grupos x25519/"
         "secp256r1/secp384r1 con ECDH "
         "P-384 en signos, punto validado, "
         "compartido de 48 B, preferencia "
         "secp384r1, sobre suites 1302/"
         "1301/1303 y firmas RSA-PSS/"
         "ECDSA, interop OpenSSL forzando "
         "secp384r1 en suite x firma y "
         "regresion de grupos, vetos "
         "2023/2004) y v166 suma Ed25519 "
         "TLS en signos (pareja "
         "tls-cliente-ed25519/tls-servidor-"
         "ed25519 negocia firmas RSA-PSS/"
         "ECDSA/Ed25519 con SHA-512, campo "
         "mod 2^255-19, Edwards y "
         "verificacion estricta en signos, "
         "preferencia Ed25519, sobre grupos "
         "x25519/secp256r1/secp384r1 y "
         "suites 1302/1301/1303, interop "
         "OpenSSL forzando Ed25519 en suite "
         "x grupo y regresion RSA/EC, vetos "
         "2023/2011/2001/2002/2004) y "
         "v167 suma HelloRetryRequest TLS "
         "en signos (pareja tls-cliente-"
         "hrr/tls-servidor-hrr: cliente "
         "ofrece grupos x25519/secp256r1/"
         "secp384r1 con un solo share "
         "x25519, servidor emite HRR con "
         "grupo preferido secp384r1 y "
         "cookie de 32 B, transcript "
         "sintetico message_hash, CH2 con "
         "unico share pedido y cookie "
         "exacta, interop OpenSSL s_client "
         "con cookie y s_server sin cookie "
         "como emite OpenSSL, vetos "
         "segundo HRR, cookie alterada/"
         "ausente y grupo no ofrecido "
         "2023) y v168 suma firma OCSP "
         "validada dentro del proceso "
         "signos (eco/ocsp-valida-signos "
         "lee tls-ocsp-descargada.der del "
         "cwd y valida en signos cadena "
         "fijada y respuesta OCSP entera "
         "de emisora o delegado, pipeline "
         "v161 descarga -> v168 valida, "
         "vetos 2024) y v169 suma PSK "
         "externo + KeyUpdate TLS en "
         "signos (pareja tls-cliente-psk/"
         "tls-servidor-psk, PSK externo "
         "32 B de tls-psk.bin, identidad "
         "void-psk-169, solo psk_dhe_ke, "
         "binder ext, sin Certificate/CV "
         "con PSK, KeyUpdate pedido/"
         "respuesta con rotacion traffic "
         "upd, interop OpenSSL -psk, "
         "vetos 2025) y v170 suma "
         "reanudacion/NST propio TLS en "
         "signos (pareja tls-cliente-"
         "reanuda/tls-servidor-reanuda, "
         "NST sellado de 85 B, PSK de "
         "RMS resumption+nonce, ticket/"
         "PSK en tls-ticket.bin, binder "
         "res binder, solo psk_dhe_ke, "
         "sin Certificate/CV al reanudar, "
         "rotacion, interop OpenSSL "
         "ambas direcciones, vetos "
         "2026) y v171 suma 0-RTT TLS "
         "en signos (pareja tls-cliente-"
         "cero/tls-servidor-cero, NST "
         "early_data max 1024, VOID171, "
         "registro early c e traffic, "
         "EOED early, cache anti-replay "
         "persistente flock/fsync, "
         "interop OpenSSL -early_data, "
         "vetos 2027) y v172 suma "
         "handshake general + cadena/"
         "vigencia/CRL/OCSP combinados "
         "en signos (pareja tls-cliente-"
         "completa/tls-servidor-"
         "completa, suites 1302/1301/"
         "1303, grupos x25519/secp256r1/"
         "secp384r1, status_request en "
         "el CH general, cadena hoja+"
         "intermedia+raiz fijada, "
         "vigencia pared, CRL del cwd, "
         "OCSP grapado good antes de "
         "CertificateVerify, interop "
         "OpenSSL forzando suites/"
         "grupos, vetos 2015/2016/2017/"
         "2018/2019/2020 y 2028 sin "
         "firma RSA); "
         "falta cadena EC/Ed25519 con "
         "OCSP, nonce pedido "
         "en el handshake, "
         "responder/repositorio publico de "
         "produccion, "
         "psk_ke, cadena de largo variable, "
         "rotacion en produccion; "
         "la pared es la del sistema, sin "
         "fuente autenticada",
         "cobertura TLS de produccion "
         "completa probada: "
         "psk_ke, cadena variable y "
         "responder publico"),
        c14(despliegue),
        c15(despliegue),
        c16(despliegue),
        c17(valida),
        c18(valida),
        c19(valida),
        c20(valida),
        c21(valida),
        c22(valida),
        c23(valida),
        c24(valida),
        c25(valida),
        c26(valida),
        c27(valida),
        c28(valida),
        c29(valida),
        c30(valida),
        c31(valida),
        c32(valida),
        c33(valida),
        c34(valida),
        c35(valida),
        c36(valida),
        c37(valida),
        c38(valida),
        c39(valida),
        c40(valida),
        c41(valida),
        c42(despliegue),
        c43(valida),
        c44(valida),
        c45(valida),
        c46(valida),
        c47(valida),
        c48(valida),
        c49(valida),
        c50(valida),
        c51(valida),
        c52(valida),
        c53(valida),
        c54(valida),
        c55(valida),
        c56(valida),
        c57(valida),
        c58(valida),
        c59(valida),
        c60(valida),
        c61(valida),
        c62(valida), c63(valida), c64(valida),
        c65(valida), c66(valida), c67(valida), c68(valida),
        c69(valida), c70(valida), c71(valida), c72(valida), c73(valida),
    ]
    return [{"id": i, "criterio": c, "estado": e,
             "bloquea_1_0": b, "evidencia": ev,
             "como_cerrar": cierre}
            for i, c, e, b, ev, cierre in lista]


def main(argv):
    raiz = os.path.dirname(AQUI)
    publico = estricto = sin_valida = False
    con_despliegue = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--publico":
            publico = True
        elif a == "--estricto-1.0":
            estricto = True
        elif a == "--sin-valida":
            sin_valida = True
        elif a == "--con-despliegue":
            con_despliegue = True
        elif a == "--raiz" and i + 1 < len(argv):
            i += 1
            raiz = os.path.abspath(argv[i])
        else:
            print(json.dumps(
                {"ok_prep": False,
                 "error": "uso: audita.py [--publico] "
                          "[--estricto-1.0] [--sin-valida] "
                          "[--con-despliegue] "
                          "[--raiz RUTA]"},
                ensure_ascii=False))
            return 2
        i += 1
    t0 = time.perf_counter()
    resultado = {"version": VERSION, "ok_prep": False,
                 "listo_para_1_0": False}
    try:
        inv = inventario(raiz, publico)
        mani = comprueba_manifiesto(raiz)
        catalogo = comprueba_catalogo(raiz)
        sin_emojis = comprueba_sin_emojis(raiz)
        valida = (None if sin_valida
                  else corre_valida_publico(raiz))
        despliegue = (corre_despliegue(raiz)
                      if con_despliegue else None)
        lista = criterios(inv, mani, catalogo,
                          valida, despliegue)
        bloqueos = [c["id"] for c in lista
                    if c["bloquea_1_0"]
                    and c["estado"] != "cumple"]
        resultado.update({
            "ok_prep": True,
            "modo": "publico" if publico else "operador",
            "inventario": inv,
            "manifiesto": mani,
            "catalogo": catalogo,
            "sin_emojis_en": sin_emojis,
            "valida_publico": valida,
            "despliegue_c14": despliegue,
            "criterios_1_0": lista,
            "bloqueos_1_0": bloqueos,
            "listo_para_1_0": not bloqueos,
            "nota": "preparacion de auditoria, no "
                    "auditoria externa; 1.0 sigue "
                    "bloqueado mientras bloqueos_1_0 "
                    "no este vacio",
        })
    except (Falla, OSError, ValueError, KeyError,
            subprocess.TimeoutExpired) as e:
        resultado["error"] = str(e)
    resultado["total_ms"] = round(
        (time.perf_counter() - t0) * 1000, 1)
    print(json.dumps(resultado, ensure_ascii=False, indent=2))
    if not resultado["ok_prep"]:
        return 1
    if estricto and not resultado["listo_para_1_0"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
