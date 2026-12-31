#!/usr/bin/env python3
# void v179: candidata con reproducibilidad
# limpia C47 medida.
# Base v177: candidata con fuzz
# adversarial C46 medido.
# void v176: candidata estable con
# endurecimiento flake ECDSA 2002
# (C45 cumple solo medido en
# ecdsa_der_flake) y la matriz de
# bloqueos C08..C13 con la evidencia
# acumulada v151..v176.
# Base v175: candidata estable con
# endurecimiento cripto tiempo constante
# (C44 cumple solo medido en
# cripto_tiempo_constante) y la matriz de
# bloqueos C08..C13 con la evidencia
# acumulada v151..v175.
# Base v174: candidata estable con
# endurecimiento anti-replay persistente
# (espejo testigo + guardia cache 0-RTT,
# C43 cumple solo medido en
# antireplay_restauracion) y la matriz de
# bloqueos C08..C13 con la evidencia
# acumulada v151..v174.
# Base v173: candidata estable con
# endurecimiento bypass compuerta IA
# (despliegue politica/
# despliega_servicio.py, C42 cumple
# solo medido en aislamiento_ia) y la
# matriz de bloqueos C08..C13 con la
# evidencia acumulada v151..v173.
# Base v172: candidata estable con
# handshake general + cadena/
# vigencia/CRL/OCSP combinados en
# signos (pareja tls-cliente-
# completa/tls-servidor-completa,
# C41 cumple solo medido en
# tls_completa_signos) y la matriz
# de bloqueos C08..C13 con la
# evidencia acumulada v151..v172.
# Base v171: candidata estable con
# 0-RTT TLS 1.3 y anti-replay
# fail-closed en signos (pareja
# tls-cliente-cero/tls-servidor-
# cero, C40 cumple solo medido en
# tls_cero_signos) y la matriz de
# bloqueos C08..C13 con la
# evidencia acumulada v151..v171.
# Base v170: candidata estable con
# reanudacion TLS 1.3 y
# NewSessionTicket propio en signos
# (pareja tls-cliente-reanuda/tls-
# servidor-reanuda, C39 cumple solo
# medido en tls_reanuda_signos) y la
# matriz de bloqueos C08..C13 con
# la evidencia acumulada v151..v170.
# Base v169: candidata estable con
# PSK externo + KeyUpdate TLS en
# signos (pareja tls-cliente-psk/tls-
# servidor-psk, C38 cumple solo
# medido en tls_psk_signos) y la
# matriz de bloqueos C08..C13 con
# la evidencia acumulada v151..v169.
# Base v168: candidata estable con
# firma OCSP validada dentro del
# proceso signos (eco/ocsp-valida-
# signos lee tls-ocsp-descargada.der
# y valida cadena fijada y respuesta
# OCSP entera en signos, C37 cumple
# solo medido en
# tls_ocsp_valida_signos) y la
# matriz de bloqueos C08..C13 con
# la evidencia acumulada v151..v168.
# Base v167: candidata estable con
# HelloRetryRequest TLS en signos
# (C36 cumple solo medido en
# tls_hrr_signos).
# Base v166: candidata estable con
# Ed25519 TLS en signos (C35 cumple
# solo medido en tls_ed25519_signos).
# Base v165: candidata estable con
# secp384r1 TLS en signos (pareja
# tls-cliente-secp384/tls-servidor-
# secp384 negocia grupos x25519/
# secp256r1/secp384r1 con ECDH P-384
# en signos, C34 cumple solo medido en
# tls_secp384_signos) y la matriz de
# bloqueos C08..C13 con la evidencia
# acumulada v151..v165.
# Base v164: candidata estable con
# AES-256-GCM/SHA-384 TLS en signos
# (C33 cumple solo medido en
# tls_aes256_signos) y la matriz de
# bloqueos C08..C13 con la evidencia
# acumulada v151..v164.
# Base v163: candidata estable con
# AES-GCM TLS en signos (pareja
# tls-cliente-aesgcm/tls-servidor-
# aesgcm negocia suites 1301/1303 con
# AES-128 y GHASH en signos, C32
# cumple solo medido en
# tls_aesgcm_signos) y la matriz de
# bloqueos C08..C13 con la evidencia
# acumulada v151..v163.
# Base v162: candidata estable con
# handshake TLS general en signos
# (pareja tls-cliente-general/tls-
# servidor-general negocia x25519+
# secp256r1 y RSA-PSS+ECDSA, suite
# 1303, SNI/ALPN, C31 cumple solo
# medido en tls_general_signos) y la
# matriz de bloqueos C08..C13 con la
# evidencia acumulada v151..v162.
# Base v161: candidata estable con OCSP
# por red dentro del proceso signos
# (eco/ocsp-red-signos, C30 cumple solo
# medido en tls_ocsp_red_signos) y la
# matriz de bloqueos C08..C13 actualizada
# con la evidencia acumulada v151..v160
# (OCSP local/stapling/en signos, OCSP y
# CRL por red, revocacion en el ciclo,
# status_request_v2, descarga CRL y OCSP
# dentro de signos y negociacion TLS 1.3
# general) y verificada fail-closed por
# estable/matriz.py: cada bloqueo sigue
# no_cumple con ruta de cierre y comando
# concreto, y maquillar listo_para_1_0,
# cerrar un bloqueo o vaciar la matriz
# sale 9. C29 cumple solo medido en la
# insignia matriz_bloqueos de valida.
# Base v160: matriz de bloqueos 1.0
# actualizada verificable.
# Base v159: negociacion TLS 1.3 general.
# Base v158: descarga de revocacion
# dentro del proceso signos.
# Base v157: status_request_v2 y recibo
# ARM nativo real de DK (C07
# cerrado medido).
# Base v156: revocacion en el ciclo del
# handshake de signos.
# Base v155: CRL por red. Base v154:
# OCSP por red. Base v153: OCSP stapling
# en signos. Base v152: stapling TLS 1.3.
# Base v151: OCSP local.
# Base v150: candidata estable final
# verificable con la matriz de bloqueos
# contra el arbol real: spec congelada
# 0.148-rc1 intacta (estable/congela.py;
# su lista de bloqueos es la foto
# historica v148 con C07 abierto, la
# matriz vigente es C08..C13), catalogo
# y cuenta de signos, manifiesto de
# confianza v169 hash a hash, inventario
# publico sin privadas y punto fijo x86
# recompilado byte a byte. ARM va solo
# en tamano aqui: el punto fijo
# gen1=gen2=gen3 en simulador lo mide
# eco/verifica_v169.py y el recibo
# nativo lo verifica la insignia
# arm_nativo. Candidata 0.169-rc1 no es
# 1.0 y no rompe la spec congelada.
# Ningun bloqueo restante se cierra sin
# su hardware, credenciales, ceremonia
# real o auditor externo. Sin emojis.
import hashlib, json, os, re, shutil, stat
import subprocess, sys, tempfile, time

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
VERSION = 205
CANDIDATA_VERSION = "0.205-rc1"
SPEC_VERSION = "0.148-rc1"
BLOQUEOS = ["C08", "C09", "C10", "C11",
            "C12", "C13"]
# Foto historica del congelado v148: la
# spec congelada lista los bloqueos de
# entonces, con C07 abierto; no se toca
# la spec por cerrar un bloqueo despues.
BLOQUEOS_SPEC_CONGELADA = [
    "C07", "C08", "C09", "C10", "C11",
    "C12", "C13"]
CUENTA = {"programas_signos": 168,
          "bytes_programas_signos": 27244888,
          "fragmentos_signos": 30,
          "bytes_fragmentos_signos": 52386,
          "bytes_signos_total": 27297274,
          "punto_fijo_x86_bytes": 248228,
          "punto_fijo_arm_simulador_bytes": 135824,
          "ops_congeladas": 83}
CLAVE_NUEVA = ("estable/candidata.py",
               "estable/CANDIDATA.json",
               "eco/verifica_v150.py",
               "tls/ocsp.py",
               "tls/README.md",
               "eco/verifica_v151.py",
               "tls/stapling.py",
               "eco/verifica_v152.py",
               "eco/tls-cliente-ocsp",
               "eco/tls-servidor-ocsp",
               "eco/tls-ocsp.der",
               "eco/tls-ocsp-delegado.der",
               "eco/verifica_v153.py",
               "tls/ocsp_red.py",
               "eco/verifica_v154.py",
               "tls/crl_red.py",
               "eco/verifica_v155.py",
               "tls/revocacion.py",
               "eco/verifica_v157.py",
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
               "eco/verifica_v161.py",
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
               "eco/verifica_v172.py",
               "politica/despliega_servicio.py",
               "eco/verifica_v173.py",
               "tls/antireplay.py",
               "eco/verifica_v174.py",
               "eco/verifica_v175.py",
               "eco/verifica_v176.py",
               "eco/verifica_v177.py",
               "eco/verifica_v187.py",
               "eco/verifica_v188.py",
               "eco/verifica_v188_frente.py",
               "eco/verifica_v190.py",
               "eco/verifica_v190_frente.py",
               "eco/verifica_v191.py",
               "eco/verifica_v192.py",
               "eco/verifica_v192_conformidad.py",
               "eco/verifica_v192_red.py",
               "bench/llm/verifica_v192_autoria.py",
               "eco/verifica_v194.py",
               "eco/verifica_v195.py",
               "eco/verifica_v196.py",
               "eco/verifica_v197.py",
               "eco/verifica_v197_red.py",
               "eco/puerta.py",
               "auditoria/corpus_adversarial.py",
               "auditoria/materializa_corpus_hast.py",
               "auditoria/casos-clave571.json",
               "auditoria/casos-fd48.json",
               "auditoria/casos-normalizacion302.json",
               "auditoria/casos-cuerpos-sombra-dos55.json",
    "auditoria/casos-sendmsg34.json",
    "auditoria/casos-arm64-toolchain35.json",
    "auditoria/casos-enlazador-epoca19.json",
    "auditoria/casos-gpu-espejo15.json",
    "auditoria/casos-jwt-aud45.json",
    "auditoria/casos-scim-etag51.json",
    "auditoria/casos-testigo-transcripcion11.json",
    "auditoria/casos-idp-rotacion17.json",
    "auditoria/casos-manifiesto-frescura20.json",
    "auditoria/casos-manifiesto-toctou14.json",
    "auditoria/casos-scim-pin29.json",
    "auditoria/casos-jwt-jwks41.json",
    "auditoria/casos-enlazador-puntero28.json",
    "auditoria/casos-store-r-buffers53.json",
    "auditoria/casos-contexto-hijo27.json",
    "auditoria/casos-terminacion-combustible16.json",
    "auditoria/casos-pila-arena24.json",
    "auditoria/casos-aprobacion-humana30.json",
    "auditoria/casos-cuota-disco32.json",
    "auditoria/casos-compilador-cuadratico17.json",
    "auditoria/casos-entrada-1mib26.json",
    "auditoria/casos-sni-nul34.json",
    "auditoria/casos-x05-forma3-28.json",
    "auditoria/casos-bench-autoria24.json",
    "auditoria/casos-reconstruccion25.json",
    "auditoria/casos-helper-failopen27.json",
    "auditoria/casos-badge-seccomp28.json",
    "auditoria/casos-poll-puntero22.json",
    "auditoria/casos-hardlink26.json",
    "auditoria/casos-dns-lento14.json",
    "auditoria/casos-fd-1024-27.json",
    "auditoria/casos-epoll-tiempo26.json",
    "auditoria/casos-fds-012-26.json",
    "auditoria/casos-paridad-diferencial28.json",
    "auditoria/casos-bootstrap28.json",
    "auditoria/casos-licencia-gobernanza21.json",
    "auditoria/casos-sbom-procedencia22.json",
    "auditoria/casos-fuzzing-corpus28.json",
    "auditoria/casos-c11-evidencia28.json",
    "auditoria/casos-c08-iam-real28.json",
    "auditoria/casos-c09-tpm-hsm30.json",
    "auditoria/casos-c10-offline30.json",
    "auditoria/casos-c12-gpu-real30.json",
    "auditoria/casos-c13-tls-produccion30.json",
    "auditoria/casos-adopcion-lanzamiento32.json",
    "auditoria/casos-consolidacion32.json",
    "auditoria/casos-ola-verdad32.json",
    "auditoria/casos-ola-frontera32.json",
    "auditoria/casos-ola-semantica32.json",
    "auditoria/casos-ola-identidad33.json",
    "auditoria/casos-ola-plataforma40.json",
    "auditoria/casos-ola-evidencia41.json",
    "auditoria/registro-unico.json",
    "auditoria/casos-variantes-nuevas225.json",
        "auditoria/casos-variantes2-270.json",
        "auditoria/casos-controles-wordlist61.json",
        "auditoria/casos-cabeceras-md75.json",
        "auditoria/casos-variantes3-240.json",
               "auditoria/sincroniza_puerta.py",
               "eco/verifica_v198.py",
               "eco/verifica_v198_conformidad.py",
               "bench/llm/verifica_v198_autoria.py",
               "eco/verifica_v199.py",
               "eco/verifica_v194_conformidad.py",
               "eco/verifica_v195_conformidad.py",
               "eco/verifica_v196_conformidad.py",
               "eco/verifica_v194_red.py",
               "eco/verifica_v195_red.py",
               "eco/verifica_v196_red.py",
               "bench/llm/verifica_v194_autoria.py",
               "bench/llm/verifica_v195_autoria.py",
               "bench/llm/verifica_v196_autoria.py",
               "eco/verifica_v191_conformidad.py",
               "eco/verifica_v191_red.py",
               "bench/llm/verifica_v191_autoria.py")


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

class Falla(Exception):
    pass


def exige(cond, msg):
    if not cond:
        raise Falla(msg)


def sha256_de(datos):
    return hashlib.sha256(datos).hexdigest()








def lee_candidata(ruta):
    exige(os.path.isfile(ruta),
          f"falta la matriz candidata: {ruta}")
    datos = json.load(open(ruta, encoding="utf-8"))
    exige(set(datos) == {
        "version_void", "candidata_version",
        "spec_version", "candidata_estable_final",
        "es_1_0", "listo_para_1_0", "bloqueos_1_0",
        "cuenta_esperada", "matriz_bloqueos",
        "nota"}, "CANDIDATA.json: claves no exactas")
    exige(datos["version_void"] == VERSION
          and datos["candidata_version"]
          == CANDIDATA_VERSION
          and datos["spec_version"] == SPEC_VERSION
          and datos["candidata_estable_final"] is True,
          "candidata no es 0.205-rc1 sobre spec "
          "congelada 0.148-rc1")
    exige(datos["es_1_0"] is False
          and datos["listo_para_1_0"] is False
          and datos["bloqueos_1_0"] == BLOQUEOS,
          "candidata maquillada como 1.0 o "
          "bloqueos alterados")
    exige(datos["cuenta_esperada"] == CUENTA,
          "cuenta esperada de la candidata alterada")
    matriz = datos["matriz_bloqueos"]
    exige(isinstance(matriz, list)
          and [e.get("id") for e in matriz] == BLOQUEOS,
          "matriz final no trae C08..C13 exactos")
    for entrada in matriz:
        exige(set(entrada) == {
            "id", "criterio", "estado",
            "bloquea_1_0", "evidencia",
            "ruta_cierre", "comando"},
            f"matriz {entrada.get('id')}: "
            "claves no exactas")
        exige(entrada["estado"] == "no_cumple"
              and entrada["bloquea_1_0"] is True,
              f"matriz {entrada['id']}: bloqueo "
              "maquillado como cerrado")
        for campo in ("criterio", "evidencia",
                      "ruta_cierre", "comando"):
            exige(isinstance(entrada[campo], str)
                  and len(entrada[campo]) >= 20,
                  f"matriz {entrada['id']}: "
                  f"{campo} vacio o corto")
    return datos


def comprueba_spec():
    r = subprocess.run(
        [sys.executable,
         os.path.join(AQUI, "congela.py")],
        capture_output=True, text=True, timeout=120)
    exige(r.returncode == 0,
          "spec congelada no verifica: "
          + (r.stdout + r.stderr)[-500:])
    datos = json.loads(r.stdout)
    exige(datos.get("ok")
          and datos.get("spec_version") == SPEC_VERSION
          and datos.get("ops_congeladas")
          == CUENTA["ops_congeladas"]
          and datos.get("es_1_0") is False
          and datos.get("bloqueos_1_0")
          == BLOQUEOS_SPEC_CONGELADA,
          "spec congelada maquillada")
    return {"ok": True, "spec_version": SPEC_VERSION,
            "ops_congeladas": CUENTA["ops_congeladas"],
            "bloqueos_al_congelar":
                BLOQUEOS_SPEC_CONGELADA,
            "nota_bloqueos": "foto historica "
                "v148 con C07 abierto; la "
                "matriz vigente es C08..C13 "
                "tras el recibo ARM nativo"}


def comprueba_catalogo():
    ruta = os.path.join(RAIZ, "eco", "catalogo.eco")
    exige(os.path.isfile(ruta), "falta eco/catalogo.eco")
    entradas, total = 0, 0
    for linea in open(ruta, encoding="utf-8"):
        if linea.startswith("#") or not linea.strip():
            continue
        partes = linea.rstrip("\n").split("|")
        exige(len(partes) == 7,
              f"catalogo mal: {linea!r}")
        nombre, _f, _n, byt, _fnv, sha, _c = partes
        candidatas = (
            os.path.join(RAIZ, "ejemplos",
                         nombre + ".signos"),
            os.path.join(RAIZ, nombre + ".signos"),
            os.path.join(RAIZ, "eco",
                         nombre + ".signos"))
        archivo = next(
            (c for c in candidatas
             if os.path.isfile(c)), None)
        exige(archivo,
              f"catalogo sin signos: {nombre}")
        datos = open(archivo, "rb").read()
        exige(len(datos) == int(byt)
              and sha256_de(datos)[:16] == sha,
              f"catalogo no calza: {nombre}")
        entradas += 1
        total += len(datos)
    mod = os.path.join(RAIZ, "eco", "mod")
    fragmentos = [a for a in os.listdir(mod)
                  if a.endswith(".signos")]
    bytes_frag = sum(
        os.path.getsize(os.path.join(mod, a))
        for a in fragmentos)
    cuenta = {"programas_signos": entradas,
              "bytes_programas_signos": total,
              "fragmentos_signos": len(fragmentos),
              "bytes_fragmentos_signos": bytes_frag,
              "bytes_signos_total": total + bytes_frag}
    # Conteos y fragmentos exactos siempre;
    # los bytes de programas calzan contra
    # catalogo.eco entrada a entrada arriba.
    # En un despliegue propio los signos se
    # recompilan con claves frescas y su
    # cuenta cambia legitimo: ahi
    # cuenta_origen_exacta va falso y no es
    # fallo, igual que audita.py solo exige
    # que el catalogo calce con el disco.
    # La cuenta exacta del origen la exige
    # eco/verifica_v173.py en el arbol de
    # la candidata.
    exige(cuenta["programas_signos"]
          == CUENTA["programas_signos"]
          and cuenta["fragmentos_signos"]
          == CUENTA["fragmentos_signos"]
          and cuenta["bytes_fragmentos_signos"]
          == CUENTA["bytes_fragmentos_signos"],
          f"cuenta de signos no calza: {cuenta}")
    return dict(
        cuenta, ok=True,
        cuenta_origen_exacta=(
            cuenta == {k: CUENTA[k]
                       for k in cuenta}))


def comprueba_manifiesto():
    ruta = os.path.join(RAIZ, "confianza",
                        "MANIFIESTO.json")
    exige(os.path.isfile(ruta),
          "falta confianza/MANIFIESTO.json")
    datos = json.load(open(ruta, encoding="utf-8"))
    exige(datos.get("version") == VERSION,
          "manifiesto no es v201")
    rutas = [e["ruta"] for e in datos["archivos"]]
    exige(len(rutas) == len(set(rutas)),
          "manifiesto con rutas repetidas")
    for clave in CLAVE_NUEVA:
        exige(clave in rutas,
              f"manifiesto sin {clave}")
    total = 0
    for e in datos["archivos"]:
        rel = e["ruta"]
        exige(not es_privada(rel),
              f"privada en manifiesto: {rel}")
        cuerpo = open(os.path.join(RAIZ, rel),
                      "rb").read()
        exige(len(cuerpo) == e["bytes"]
              and sha256_de(cuerpo) == e["sha256"],
              f"hash no calza: {rel}")
        exige(not contenido_privado(cuerpo, rel),
              f"contenido privado en clave: {rel}")
        total += len(cuerpo)
    return {"ok": True, "version": VERSION,
            "archivos_clave": len(rutas),
            "bytes_clave": total,
            "manifiesto_sha256": sha256_de(
                open(ruta, "rb").read())}


def comprueba_publico():
    incluidos, excluidas, bytes_inc = 0, 0, 0
    for carpeta, dirs, archivos in os.walk(RAIZ):
        for d in dirs:
            exige(not os.path.islink(
                os.path.join(carpeta, d)),
                "directorio symlink en el arbol: "
                + os.path.relpath(
                    os.path.join(carpeta, d), RAIZ))
        exige("__pycache__" not in dirs,
              "__pycache__ sin autenticar en el arbol")
        dirs[:] = sorted(dirs)
        for nombre in sorted(archivos):
            exige(not nombre.endswith((".pyc", ".pyo")),
                  "bytecode sin autenticar: " + nombre)
            ruta = os.path.join(carpeta, nombre)
            rel = os.path.relpath(ruta, RAIZ)
            exige(not os.path.islink(ruta),
                  f"enlace simbolico en el arbol: {rel}")
            exige(stat.S_ISREG(os.lstat(ruta).st_mode),
                  f"archivo no regular: {rel}")
            if es_privada(rel):
                excluidas += 1
                continue
            if rel == "PUBLICO.json":
                continue
            datos = open(ruta, "rb").read()
            exige(not contenido_privado(datos, rel),
                  f"contenido privado incluido: {rel}")
            incluidos += 1
            bytes_inc += len(datos)
    return {"ok": True,
            "archivos_publicos": incluidos,
            "bytes_publicos": bytes_inc,
            "privadas_excluidas": excluidas,
            "nota": "inventario sin privadas "
                    "incluidas; el zip publico "
                    "determinista lo construye y "
                    "audita eco/verifica_v199.py"}


def comprueba_punto_fijo():
    ej = os.path.join(RAIZ, "ejemplos")
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, "voidc")
        shutil.copy(os.path.join(ej, "voidc.signos"),
                    ruta)
        for herramienta in ("signos", "voidc-auto"):
            r = subprocess.run(
                [os.path.join(ej, herramienta), ruta],
                capture_output=True, timeout=300)
            exige(r.returncode == 0,
                  f"punto fijo x86: {herramienta} "
                  "fallo")
        elf = open(ruta, "rb").read()
    exige(elf == open(os.path.join(ej, "voidc-auto"),
                      "rb").read()
          and len(elf) == CUENTA["punto_fijo_x86_bytes"],
          "punto fijo x86 no calza byte a byte")
    arm = os.path.join(RAIZ, "eco", "voidc-arm")
    exige(os.path.getsize(arm)
          == CUENTA["punto_fijo_arm_simulador_bytes"],
          "voidc-arm no mide 135824 B")
    return {"ok": True,
            "x86_bytes": len(elf),
            "x86": "voidc-auto recompilado byte "
                   "a byte",
            "arm_simulador_bytes":
                CUENTA["punto_fijo_arm_simulador_bytes"],
            "arm_estado": "tamano verificado aqui; "
                          "gen1=gen2=gen3 en "
                          "simulador lo mide "
                          "eco/verifica_v199.py; "
                          "nativo real de DK "
                          "verificado en la "
                          "insignia arm_nativo, "
                          "C07 cerrado"}


def comprueba_matriz(ruta_matriz):
    # v160: la matriz actualizada se verifica
    # con estable/matriz.py fail-closed:
    # evidencia v151..v160 exigida por
    # bloqueo, ruta y comando concretos, y
    # maquillaje de 1.0/cierre/vacio exit 9.
    r = subprocess.run(
        [sys.executable,
         os.path.join(AQUI, "matriz.py"),
         "--matriz", ruta_matriz],
        capture_output=True, text=True, timeout=120)
    exige(r.returncode == 0,
          "matriz de bloqueos no verifica: "
          + (r.stdout + r.stderr)[-500:])
    datos = json.loads(r.stdout)
    exige(datos.get("ok")
          and datos.get("version") == VERSION
          and datos.get("listo_para_1_0") is False
          and datos.get("bloqueos_1_0") == BLOQUEOS
          and all(e["estado"] == "no_cumple"
                  for e in datos["matriz_bloqueos"]),
          "matriz de bloqueos maquillada")
    return {"ok": True,
            "archivos_evidencia":
                datos["archivos_evidencia"],
            "nota": datos["nota"]}


def main(argv):
    ruta_matriz = os.path.join(AQUI, "CANDIDATA.json")
    if argv[:1] == ["--matriz"] and len(argv) == 2:
        # Solo pa' probar vetos con una copia
        # alterada; la validacion es la misma
        # fail-closed venga de donde venga.
        ruta_matriz = argv[1]
    elif argv:
        print(json.dumps(
            {"ok": False,
             "error": "uso: candidata.py "
                      "[--matriz RUTA]"},
            ensure_ascii=False))
        return 2
    t0 = time.perf_counter()
    try:
        datos = lee_candidata(ruta_matriz)
        verificaciones = {
            "matriz_bloqueos": comprueba_matriz(
                ruta_matriz),
            "spec_congelada": comprueba_spec(),
            "catalogo_cuenta": comprueba_catalogo(),
            "manifiesto": comprueba_manifiesto(),
            "paquete_publico_sin_privadas":
                comprueba_publico(),
            "punto_fijo": comprueba_punto_fijo(),
        }
    except (Falla, OSError, ValueError,
            subprocess.TimeoutExpired) as e:
        print(json.dumps(
            {"ok": False, "version": VERSION,
             "candidata_version": CANDIDATA_VERSION,
             "listo_para_1_0": False,
             "bloqueos_1_0": BLOQUEOS,
             "error": str(e)},
            ensure_ascii=False))
        return 9
    print(json.dumps({
        "ok": True,
        "version": VERSION,
        "candidata_version": CANDIDATA_VERSION,
        "spec_version": SPEC_VERSION,
        "candidata_estable_final": True,
        "es_1_0": False,
        "listo_para_1_0": False,
        "bloqueos_1_0": BLOQUEOS,
        "matriz_bloqueos": datos["matriz_bloqueos"],
        "verificaciones": verificaciones,
        "ms": round((time.perf_counter() - t0)
                    * 1000, 1),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
