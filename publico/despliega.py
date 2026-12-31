#!/usr/bin/env python3
# void v179: reproducibilidad limpia C47.
# Base v177: fuzz adversarial C46.
# void v176: despliegue con endurecimiento
# flake ECDSA C45.
# Base v175: despliegue con endurecimiento
# anti-replay persistente; la copia corre
# valida completa con antireplay_
# restauracion (C43 solo medido) contra su
# CANDIDATA 0.176-rc1 igual, sin cerrar
# bloqueos.
# Base v173: despliegue con
# endurecimiento bypass compuerta IA;
# la copia corre valida completa con
# aislamiento_ia endurecido (despliegue
# uid_servicio dedicado, ataques EACCES
# como uid IA, C42 solo medido) contra
# su CANDIDATA 0.173-rc1 igual, sin
# cerrar bloqueos.
# Base v172: despliegue con
# handshake general + cadena/
# vigencia/CRL/OCSP combinados en
# signos; la copia genera la cadena
# OCSP fresca propia, recompila la
# pareja eco/tls-cliente-completa y
# eco/tls-servidor-completa que la
# fija y corre tls_completa_signos
# y matriz_bloqueos contra su
# CANDIDATA 0.172-rc1 igual, sin
# cerrar bloqueos.
# Base v171: despliegue con 0-RTT
# TLS en signos.
# Base v170: despliegue con
# reanudacion/NST propio TLS en
# signos.
# Base v169: despliegue con PSK
# externo + KeyUpdate TLS en signos;
# la copia genera certs frescos
# propios, recompila la pareja
# eco/tls-cliente-psk y
# eco/tls-servidor-psk que los fija
# y corre tls_psk_signos y
# matriz_bloqueos contra su CANDIDATA
# 0.169-rc1 igual, sin cerrar
# bloqueos.
# Base v168: despliegue con firma
# OCSP validada dentro del proceso
# signos; la copia genera cadena OCSP
# fresca propia, recompila
# eco/ocsp-valida-signos que la fija
# y corre tls_ocsp_valida_signos y
# matriz_bloqueos contra su CANDIDATA
# 0.168-rc1 igual, sin cerrar
# bloqueos.
# Base v167: despliegue con
# HelloRetryRequest TLS en signos.
# Base v166: despliegue con Ed25519
# TLS en signos.
# Base v165: despliegue con secp384r1
# TLS en signos; la copia corre
# tls_secp384_signos y matriz_bloqueos
# contra su CANDIDATA 0.165-rc1 igual,
# sin cerrar bloqueos.
# Base v164: despliegue con AES-256-GCM/
# SHA-384 TLS en signos; la copia corre
# tls_aes256_signos y matriz_bloqueos
# contra su CANDIDATA 0.164-rc1 igual,
# sin cerrar bloqueos.
# Base v163: despliegue con AES-GCM
# TLS en signos; la copia corre
# tls_aesgcm_signos y matriz_bloqueos
# contra su CANDIDATA 0.163-rc1 igual,
# sin cerrar bloqueos.
# Base v162: despliegue con handshake
# TLS general en signos; la copia corre
# tls_general_signos y matriz_bloqueos
# contra su CANDIDATA 0.162-rc1 igual,
# sin cerrar bloqueos.
# Base v161: despliegue con OCSP por
# red en signos; la copia corre
# tls_ocsp_red_signos y matriz_bloqueos
# contra su CANDIDATA 0.161-rc1 igual,
# sin cerrar bloqueos.
# Base v160: despliegue con matriz de
# bloqueos actualizada.
# Base v159: despliegue con negociacion
# TLS general y descarga de
# revocacion en signos.
# Base v157: despliegue con
# status_request_v2 y recibo ARM nativo.
# Base v156: despliegue con revocacion
# en el ciclo del handshake.
# Base v155: despliegue con CRL por red.
# Base v154: despliegue con OCSP por
# red; la copia corre tls_ocsp_red.
# Base v153: despliegue con OCSP
# stapling en el handshake de signos;
# la copia genera cadena+CRL+OCSP
# frescas propias (emisora/delegado
# mueren tras firmar, privada de hoja
# 0600 solo en DESTINO), recompila la
# pareja ocsp que fija raiz nueva y
# corre tls_ocsp_signos igual.
# Base v152: despliegue con stapling.
# Base v151: despliegue con OCSP local.
# Base v150: despliegue con candidata estable
# final; la copia verifica la matriz de
# bloqueos y la spec congelada igual.
# Base v149: despliegue con ceremonia raiz
# offline.
# Base v148: despliegue candidata estable.
# Base v147: despliegue con paquete
# auditor externo en el arbol; la copia
# regenera claves y signos y desde v179
# tambien su SBOM propio (la foto del
# origen no calza con claves propias y
# la insignia de reproducibilidad lo
# veta); no se finge C11.
# Base v146: despliegue con paquete GPU.
# Base v145: despliegue con SCIM de
# referencia; valida corre iam_scim con
# claves frescas propias en la copia.
# Base v143: despliegue con cadena EC;
# la copia genera cadena+CRL EC frescas
# propias y recompila la pareja cadena-ec
# que fija raiz nueva.
# Base v142: despliegue con TLS ECDSA;
# la copia genera cert/clave EC P-256
# frescos propios y recompila la pareja
# ECDSA que fija pin/Q/cert nuevos.
# Base v141: despliegue con IAM ES256;
# valida corre iam-es256 con clave fresca
# de prueba propia en la copia.
# Base v140: despliegue con aislamiento IA.
# Base v139: despliegue con revocacion CRL;
# la cadena-crl propia fresca nace con sus
# CRL DER firmadas y privada de hoja 0600
# solo en DESTINO. Base v138 vigencia.
# Base v137: despliegue con cadena TLS.
# Base v136: despliegue reproducible desde el
# paquete publico con ancla autenticada:
# genera tambien las claves de cliente 1/2
# del testigo (publicas fijadas en signos,
# privadas 0600 solo en DESTINO).
# Base v134: despliegue reproducible desde el
# paquete publico, cierre del bloqueo C14.
# El zip publico no lleva privadas a proposito,
# asi que las insignias IAM/IdP no corren desde
# el arbol extraido tal cual. Este script hace
# el despliegue propio de verdad, sin copiar
# ninguna privada ajena:
# 1. Verifica el arbol de origen con
#    confianza/valida.py --publico (rotacion,
#    firma, hashes, cadena, rechazos, punto
#    fijo) antes de tocar nada.
# 2. Copia el arbol a DESTINO excluyendo toda
#    privada por nombre y PUBLICO.json; si el
#    origen tenia privadas (arbol del operador)
#    quedan fuera y se nombran, nunca se copian.
# 3. En la copia genera claves frescas propias:
#    aprobador, IdP, testigo y clientes 1/2
#    del testigo con los genera_*
#    de eco/hace_*.py de la copia, TLS con
#    hace_tls.genera_cert (openssl, ya usado en
#    el arbol) y manifiesto raiz+vigente aqui.
# 4. Recompila los signos con
#    hace_eco.escribe_todo y los ELF x86, ARM64
#    y copias prueba-termux de cada signos que
#    cambio por fijar una publica nueva.
# 5. Crea la cadena de confianza propia de la
#    copia: huella raiz nueva fijada en su
#    valida.py (unico cambio contra el origen,
#    comprobado), rotacion epoca 1 firmada por
#    raiz y vigente con el propio valida.py, la
#    privada raiz destruida tras firmar y el
#    manifiesto refirmado por la vigente. La
#    huella raiz propia se imprime pa' fijarla
#    por canal aparte; sin eso solo prueba
#    consistencia interna, igual que el origen.
# 6. Corre confianza/valida.py completo en la
#    copia: las 5 insignias IAM/IdP que el modo
#    publico declara omitidas, con las claves
#    propias. Las privadas generadas quedan
#    0600 solo en DESTINO y nunca entran al
#    paquete publico ni al manifiesto.
# Solo biblioteca estandar + openssl via
# hace_tls. Salida: un JSON. Sin emojis.
import hashlib, json, os, re, secrets, shutil, stat
import subprocess, sys, tempfile, time

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
VERSION = 203
INSIGNIAS = ("insignia_iam", "insignia_idp_tls",
             "antireplay_persistente",
             "insignia_idp_tls_externo",
             "ancla_monotona_signos")
PRIVADAS_DESPLIEGUE = (
    "eco/clave-privada.txt",
    "eco/clave-idp-privada.txt",
    "eco/clave-testigo-privada.txt",
    "eco/clave-cliente-testigo-privada.txt",
    "eco/clave-cliente2-testigo-privada.txt",
    "eco/tls-clave.pem",
    "eco/tls-cadena-clave-privada.pem",
    "eco/tls-cadena-crl-clave-privada.pem",
    "eco/tls-ecdsa-clave-privada.pem",
    "eco/tls-ed25519-clave-privada.pem",
    "eco/tls-cadena-ec-clave-privada.pem",
    "eco/tls-cadena-ocsp-clave-privada.pem",
    "eco/clave-manifiesto-privada.txt")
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


RE_HUELLA_RAIZ = re.compile(
    r'HUELLA_RAIZ_MANIFIESTO = \(\n'
    r'    "([0-9a-f]+)"\n'
    r'    "([0-9a-f]+)"\)')

# Ayudante que corre dentro de la copia: importa
# los hace_* de la copia (sus rutas salen de
# __file__, o sea de DESTINO) y nunca imprime
# material privado, solo conteos y huellas
# publicas. Recibe por stdin los sha256 de los
# signos del origen pa' saber cuales cambiaron.
AYUDANTE = r'''
import hashlib, json, os, shutil, subprocess
import sys, tempfile
destino = sys.argv[1]
antes = json.load(sys.stdin)
sys.path.insert(0, os.path.join(destino, "src"))
sys.path.insert(0, os.path.join(destino, "eco"))
os.chdir(destino)
import hace_firma, hace_iam_idp, hace_testigo_ancla
import hace_tls, hace_eco, hace_voidc_arm

def huella_publica(ruta):
    campos = {}
    for linea in open(ruta, encoding="utf-8"):
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.strip().split("=", 1)
            campos[k] = v
    n = int(campos["n"], 16)
    e = int(campos["e"])
    assert n.bit_length() == 2048 and e == 65537, ruta
    return hashlib.sha256(
        n.to_bytes(256, "big") + b":"
        + str(e).encode()).hexdigest()

# Claves frescas: los genera_* escriben privada
# 0600 y publica en la copia. Su retorno lleva
# la privada; se descarta sin imprimirla.
hace_firma.genera_llave(forzar=True)
hace_iam_idp.genera_llave_idp(forzar=True)
hace_testigo_ancla.genera_llave(forzar=True)
hace_testigo_ancla.genera_llave_cliente(1, forzar=True)
hace_testigo_ancla.genera_llave_cliente(2, forzar=True)
cert = os.path.join(destino, "eco", "tls-cert.pem")
if os.path.exists(cert):
    os.remove(cert)
hace_tls.genera_cert()
for nombre in ("tls-cadena-raiz.pem",
               "tls-cadena-intermedia.pem",
               "tls-cadena-hoja.pem",
               "tls-cadena-clave-privada.pem"):
    ruta_cad = os.path.join(destino, "eco", nombre)
    if os.path.exists(ruta_cad):
        os.remove(ruta_cad)
hace_tls.genera_cadena()
for nombre in ("tls-cadena-crl-raiz.pem",
               "tls-cadena-crl-intermedia.pem",
               "tls-cadena-crl-hoja.pem",
               "tls-cadena-crl-clave-privada.pem",
               "tls-crl-hoja.der",
               "tls-crl-intermedia.der"):
    ruta_cad = os.path.join(destino, "eco", nombre)
    if os.path.exists(ruta_cad):
        os.remove(ruta_cad)
hace_tls.genera_cadena_crl()
for nombre in ("tls-ecdsa-cert.pem",
               "tls-ecdsa-clave-privada.pem"):
    ruta_ec = os.path.join(destino, "eco", nombre)
    if os.path.exists(ruta_ec):
        os.remove(ruta_ec)
hace_tls.genera_cert_ecdsa()
for nombre in ("tls-ed25519-cert.pem",
               "tls-ed25519-clave-privada.pem"):
    ruta_ed = os.path.join(destino, "eco", nombre)
    if os.path.exists(ruta_ed):
        os.remove(ruta_ed)
hace_tls.genera_cert_ed25519()
for nombre in ("tls-cadena-ec-raiz.pem",
               "tls-cadena-ec-intermedia.pem",
               "tls-cadena-ec-hoja.pem",
               "tls-cadena-ec-clave-privada.pem",
               "tls-crl-ec-hoja.der",
               "tls-crl-ec-intermedia.der"):
    ruta_cad = os.path.join(destino, "eco", nombre)
    if os.path.exists(ruta_cad):
        os.remove(ruta_cad)
hace_tls.genera_cadena_ec()
for nombre in ("tls-cadena-ocsp-raiz.pem",
               "tls-cadena-ocsp-intermedia.pem",
               "tls-cadena-ocsp-hoja.pem",
               "tls-cadena-ocsp-clave-privada.pem",
               "tls-crl-ocsp-hoja.der",
               "tls-crl-ocsp-intermedia.der",
               "tls-ocsp.der",
               "tls-ocsp-delegado.der"):
    ruta_cad = os.path.join(destino, "eco", nombre)
    if os.path.exists(ruta_cad):
        os.remove(ruta_cad)
hace_tls.genera_cadena_ocsp()

entradas, cuenta = hace_eco.escribe_todo()
cambiados = []
for carpeta, dirs, archivos in os.walk(destino):
    dirs[:] = [d for d in dirs if d != "__pycache__"]
    for nombre in sorted(archivos):
        if not nombre.endswith(".signos"):
            continue
        ruta = os.path.join(carpeta, nombre)
        rel = os.path.relpath(ruta, destino)
        sha = hashlib.sha256(
            open(ruta, "rb").read()).hexdigest()
        if antes.get(rel) != sha:
            cambiados.append(rel)
cambiados.sort()

signos_bin = os.path.join(
    destino, "ejemplos", "signos")
voidc_bin = os.path.join(
    destino, "ejemplos", "voidc-auto")
n_x86 = n_arm = n_termux = 0
for rel in cambiados:
    base = rel[:-len(".signos")]
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, "prog")
        shutil.copy(os.path.join(destino, rel), ruta)
        subprocess.run([signos_bin, ruta], check=True,
                       capture_output=True, timeout=300)
        grafo = open(ruta, "rb").read()
        arm_rel = base + "-arm64"
        arm_ruta = os.path.join(destino, arm_rel)
        if os.path.isfile(arm_ruta):
            elf = hace_voidc_arm.compila_oraculo(grafo)
            assert elf and elf[:4] == b"\x7fELF", arm_rel
            with open(arm_ruta, "wb") as f:
                f.write(elf)
            os.chmod(arm_ruta, 0o755)
            n_arm += 1
            term = os.path.join(
                destino, "prueba-termux",
                os.path.basename(arm_rel))
            if os.path.isfile(term):
                with open(term, "wb") as f:
                    f.write(elf)
                os.chmod(term, 0o755)
                n_termux += 1
        x86_ruta = os.path.join(destino, base)
        if os.path.isfile(x86_ruta):
            subprocess.run([voidc_bin, ruta], check=True,
                           capture_output=True,
                           timeout=300)
            elf = open(ruta, "rb").read()
            assert elf[:4] == b"\x7fELF", base
            with open(x86_ruta, "wb") as f:
                f.write(elf)
            os.chmod(x86_ruta, 0o755)
            n_x86 += 1

print(json.dumps({
    "huellas_publicas": {
        "aprobador": huella_publica(os.path.join(
            destino, "eco", "clave-publica.txt")),
        "idp": huella_publica(os.path.join(
            destino, "eco", "clave-idp-publica.txt")),
        "testigo": huella_publica(os.path.join(
            destino, "eco",
            "clave-testigo-publica.txt")),
        "cliente_testigo": huella_publica(os.path.join(
            destino, "eco",
            "clave-cliente-testigo-publica.txt")),
        "cliente2_testigo": huella_publica(os.path.join(
            destino, "eco",
            "clave-cliente2-testigo-publica.txt")),
        "tls_cert_pem_sha256": hashlib.sha256(
            open(cert, "rb").read()).hexdigest(),
        "tls_cadena_raiz_pem_sha256":
            hashlib.sha256(open(os.path.join(
                destino, "eco",
                "tls-cadena-raiz.pem"),
                "rb").read()).hexdigest(),
        "tls_cadena_crl_raiz_pem_sha256":
            hashlib.sha256(open(os.path.join(
                destino, "eco",
                "tls-cadena-crl-raiz.pem"),
                "rb").read()).hexdigest(),
        "tls_ecdsa_cert_pem_sha256":
            hashlib.sha256(open(os.path.join(
                destino, "eco",
                "tls-ecdsa-cert.pem"),
                "rb").read()).hexdigest(),
        "tls_cadena_ec_raiz_pem_sha256":
            hashlib.sha256(open(os.path.join(
                destino, "eco",
                "tls-cadena-ec-raiz.pem"),
                "rb").read()).hexdigest(),
        "tls_ed25519_cert_pem_sha256":
            hashlib.sha256(open(os.path.join(
                destino, "eco",
                "tls-ed25519-cert.pem"),
                "rb").read()).hexdigest(),
        "tls_cadena_ocsp_raiz_pem_sha256":
            hashlib.sha256(open(os.path.join(
                destino, "eco",
                "tls-cadena-ocsp-raiz.pem"),
                "rb").read()).hexdigest(),
    },
    "signos_cambiados": cambiados,
    "elf_x86_recompilados": n_x86,
    "elf_arm64_recompilados": n_arm,
    "copias_termux_actualizadas": n_termux,
    "catalogo": {
        "programas": len(entradas),
        "bytes_signos": cuenta["bytes_signos"],
        "programas_signos":
            cuenta["programas_signos"],
        "fragmentos": cuenta["modulos_signos"],
        "bytes_fragmentos":
            cuenta["bytes_modulos_signos"],
    },
}))
'''


class Falla(Exception):
    pass


def exige(cond, msg):
    if not cond:
        raise Falla(msg)








def sha256_de(ruta):
    return hashlib.sha256(
        open(ruta, "rb").read()).hexdigest()


def corre(cmd, cwd=None, entrada=None, timeout=900):
    t0 = time.perf_counter()
    r = subprocess.run(cmd, capture_output=True,
                       text=True, cwd=cwd,
                       input=entrada, timeout=timeout)
    ms = (time.perf_counter() - t0) * 1000
    return r, round(ms, 1)


def huella_publica_txt(ruta):
    campos = {}
    for linea in open(ruta, encoding="utf-8"):
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.strip().split("=", 1)
            campos[k.strip()] = v.strip()
    n = int(campos["n"], 16)
    e = int(campos["e"])
    exige(n.bit_length() == 2048 and e == 65537,
          f"publica no es RSA-2048: {ruta}")
    return hashlib.sha256(
        n.to_bytes(256, "big") + b":"
        + str(e).encode()).hexdigest()


def _es_primo(n, rondas=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29,
              31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rondas):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _primo(bits):
    while True:
        c = (secrets.randbits(bits)
             | (1 << (bits - 1)) | 1)
        if _es_primo(c):
            return c


def genera_rsa():
    while True:
        p, q = _primo(1024), _primo(1024)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != 2048:
            continue
        try:
            d = pow(65537, -1, (p - 1) * (q - 1))
        except ValueError:
            continue
        return n, 65537, d


def escribe_clave_txt(ruta_pub, ruta_priv, clave,
                      nota):
    n, e, d = clave
    with open(ruta_pub, "w", encoding="utf-8") as f:
        f.write(f"# {nota} publica RSA-2048\n"
                f"n={n:0512x}\ne={e}\n")
    fd = os.open(ruta_priv,
                 os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(f"# {nota} privada RSA-2048: "
                "no compartir, despliegue propio\n"
                f"n={n:0512x}\ne={e}\nd={d:0512x}\n")
    os.chmod(ruta_priv, 0o600)
    return hashlib.sha256(
        n.to_bytes(256, "big") + b":65537").hexdigest()


def copia_arbol(destino):
    excluidas = []
    signos_antes = {}
    publicas_antes = {}
    for rel in ("eco/clave-publica.txt",
                "eco/clave-idp-publica.txt",
                "eco/clave-testigo-publica.txt",
                "eco/clave-cliente-testigo-publica.txt",
                "eco/clave-cliente2-testigo-publica.txt"):
        publicas_antes[rel] = huella_publica_txt(
            os.path.join(RAIZ, rel))
    publicas_antes["eco/tls-cert.pem"] = sha256_de(
        os.path.join(RAIZ, "eco", "tls-cert.pem"))
    publicas_antes["eco/tls-cadena-raiz.pem"] = \
        sha256_de(os.path.join(
            RAIZ, "eco", "tls-cadena-raiz.pem"))
    publicas_antes["eco/tls-cadena-crl-raiz.pem"] = \
        sha256_de(os.path.join(
            RAIZ, "eco",
            "tls-cadena-crl-raiz.pem"))
    publicas_antes["eco/tls-ecdsa-cert.pem"] = \
        sha256_de(os.path.join(
            RAIZ, "eco", "tls-ecdsa-cert.pem"))
    publicas_antes["eco/tls-cadena-ec-raiz.pem"] = \
        sha256_de(os.path.join(
            RAIZ, "eco", "tls-cadena-ec-raiz.pem"))
    publicas_antes["eco/tls-cadena-ocsp-raiz.pem"] = \
        sha256_de(os.path.join(
            RAIZ, "eco",
            "tls-cadena-ocsp-raiz.pem"))
    for carpeta, dirs, archivos in os.walk(RAIZ):
        for d in dirs:
            ruta_d = os.path.join(carpeta, d)
            exige(not os.path.islink(ruta_d),
                  "directorio symlink en origen: "
                  + os.path.relpath(ruta_d, RAIZ))
            exige(d != "__pycache__",
                  "__pycache__ sin autenticar en "
                  "origen: "
                  + os.path.relpath(ruta_d, RAIZ))
        dirs[:] = sorted(dirs)
        for nombre in sorted(archivos):
            exige(not nombre.endswith((".pyc", ".pyo")),
                  f"bytecode sin autenticar: {nombre}")
            ruta = os.path.join(carpeta, nombre)
            rel = os.path.relpath(ruta, RAIZ)
            exige(not os.path.islink(ruta),
                  f"enlace simbolico en origen: {rel}")
            exige(stat.S_ISREG(os.lstat(ruta).st_mode),
                  f"archivo no regular en origen: {rel}")
            if rel == "PUBLICO.json":
                continue
            if es_privada(rel):
                excluidas.append(rel)
                continue
            datos = open(ruta, "rb").read()
            exige(not contenido_privado(datos, rel),
                  "contenido privado en archivo "
                  f"incluido del origen: {rel}")
            if rel.endswith(".signos"):
                signos_antes[rel] = hashlib.sha256(
                    datos).hexdigest()
            salida = os.path.join(destino, rel)
            os.makedirs(os.path.dirname(salida),
                        exist_ok=True)
            with open(salida, "wb") as f:
                f.write(datos)
            if os.stat(ruta).st_mode & 0o111:
                os.chmod(salida, 0o755)
    return excluidas, signos_antes, publicas_antes


def manifiesto_propio(destino):
    eco = os.path.join(destino, "eco")
    conf = os.path.join(destino, "confianza")
    raiz = genera_rsa()
    vigente = genera_rsa()
    huella_raiz = escribe_clave_txt(
        os.path.join(eco, "clave-manifiesto-publica.txt"),
        os.path.join(eco, "clave-manifiesto-privada.txt"),
        raiz, "void manifiesto raiz despliegue")
    huella_vigente = escribe_clave_txt(
        os.path.join(
            eco, "clave-manifiesto-nueva-publica.txt"),
        os.path.join(
            eco, "clave-manifiesto-nueva-privada.txt"),
        vigente, "void manifiesto vigente despliegue")
    for nombre in ("ROTACION.json", "ROTACION.firmas",
                   "REVOCADAS.json", "REVOCADAS.firma"):
        ruta = os.path.join(conf, nombre)
        if os.path.exists(ruta):
            os.remove(ruta)
    valida_ruta = os.path.join(conf, "valida.py")
    original = open(os.path.join(
        RAIZ, "confianza", "valida.py"),
        encoding="utf-8").read()
    texto = open(valida_ruta, encoding="utf-8").read()
    exige(texto == original,
          "valida.py de la copia difiere del origen "
          "antes de fijar la huella raiz propia")
    nuevo, cambios = RE_HUELLA_RAIZ.subn(
        'HUELLA_RAIZ_MANIFIESTO = (\n'
        f'    "{huella_raiz[:42]}"\n'
        f'    "{huella_raiz[42:]}")', texto)
    exige(cambios == 1,
          "no se pudo fijar la huella raiz propia "
          "en valida.py de la copia")
    # auditor v190: el piso baked de epoca del
    # origen (2) no aplica a la cadena propia
    # fresca epoca 1; se reescribe declarado,
    # segundo y ultimo cambio contra origen.
    nuevo, cambios_piso = re.subn(
        r"EPOCA_MINIMA_BAKED = \d+",
        "EPOCA_MINIMA_BAKED = 1", nuevo)
    exige(cambios_piso == 1,
          "no se pudo fijar el piso de epoca "
          "propio en valida.py de la copia")
    # Los unicos cambios contra el origen son
    # huella y piso: normalizandolos, igual.
    def _normaliza(t):
        return re.sub(
            r"EPOCA_MINIMA_BAKED = \d+",
            "EPOCA_MINIMA_BAKED = N",
            RE_HUELLA_RAIZ.sub("HUELLA", t))
    exige(_normaliza(nuevo) == _normaliza(original),
          "valida.py de la copia difiere del origen "
          "en algo mas que huella raiz y piso")
    with open(valida_ruta, "w", encoding="utf-8") as f:
        f.write(nuevo)
    r, ms = corre([sys.executable, valida_ruta,
                   "--rota-clave-manifiesto"],
                  cwd=destino, timeout=300)
    exige(r.returncode == 0,
          "rotacion propia fallo: "
          + (r.stdout + r.stderr)[-500:])
    datos = json.loads(r.stdout)
    exige(datos["ok"]
          and datos["rotacion"]["epoca"] == 1
          and datos["rotacion"]["huella_raiz"]
          == huella_raiz
          and datos["rotacion"]["hasta_huella"]
          == huella_vigente,
          f"rotacion propia rara: {datos}")
    retirada = os.path.join(
        eco,
        "clave-manifiesto-retirada-epoca0-privada.txt")
    exige(os.path.isfile(retirada),
          "no quedo la privada raiz retirada")
    os.remove(retirada)
    return {
        "huella_raiz_propia": huella_raiz,
        "huella_vigente_propia": huella_vigente,
        "epoca": 1,
        "manifiesto_sha256":
            datos["rotacion"]["firma"]
            ["manifiesto_sha256"],
        "manifiesto_archivos":
            datos["rotacion"]["manifiesto_archivos"],
        "privada_raiz": "destruida tras firmar la "
                        "rotacion epoca 1",
        "valida_py": "identico al origen salvo la "
                     "huella raiz propia y el piso "
                     "de epoca 1 fijados",
        "ms": ms,
    }


def despliega(destino):
    destino = os.path.realpath(destino)
    exige(destino != RAIZ
          and not destino.startswith(RAIZ + os.sep)
          and not RAIZ.startswith(destino + os.sep),
          "DESTINO no puede ser el origen ni estar "
          "dentro/fuera conteniendolo")
    if os.path.exists(destino):
        exige(os.path.isdir(destino)
              and not os.listdir(destino),
              f"DESTINO existe y no esta vacio: "
              f"{destino}")
    exige(shutil.which("openssl"),
          "falta openssl pa' generar el cert TLS "
          "propio (hace_tls.genera_cert lo usa)")
    tiempos = {}
    # 1. Origen verificado tal como llego.
    # 900 s como en audita: valida
    # --publico v173 pasa de 300 s en
    # CPU compartida.
    r, tiempos["valida_publico_origen_ms"] = corre(
        [sys.executable,
         os.path.join(RAIZ, "confianza", "valida.py"),
         "--publico"], cwd=RAIZ, timeout=900)
    exige(r.returncode == 0,
          "valida --publico del origen fallo: "
          + (r.stdout + r.stderr)[-500:])
    origen = json.loads(r.stdout)
    exige(origen.get("ok")
          and origen.get("version") == VERSION,
          f"origen no es void v{VERSION} ok")
    exige(len(origen.get("insignias_omitidas", []))
          == len(INSIGNIAS),
          "origen no declara las insignias omitidas")
    # 2. Copia sin privadas.
    t0 = time.perf_counter()
    os.makedirs(destino, exist_ok=True)
    excluidas, signos_antes, publicas_antes = \
        copia_arbol(destino)
    tiempos["copia_ms"] = round(
        (time.perf_counter() - t0) * 1000, 1)
    # 3+4. Claves frescas y recompilacion en copia.
    r, tiempos["claves_y_recompila_ms"] = corre(
        [sys.executable, "-c", AYUDANTE, destino],
        cwd=destino,
        entrada=json.dumps(signos_antes), timeout=900)
    exige(r.returncode == 0,
          "claves/recompilacion fallo: "
          + (r.stdout + r.stderr)[-800:])
    recompila = json.loads(r.stdout.strip().splitlines()[-1])
    huellas = recompila["huellas_publicas"]
    for nombre, rel in (
            ("aprobador", "eco/clave-publica.txt"),
            ("idp", "eco/clave-idp-publica.txt"),
            ("testigo",
             "eco/clave-testigo-publica.txt"),
            ("cliente_testigo",
             "eco/clave-cliente-testigo-publica.txt"),
            ("cliente2_testigo",
             "eco/clave-cliente2-testigo-publica.txt")):
        exige(huellas[nombre] != publicas_antes[rel],
              f"publica {nombre} no cambio: no es "
              "clave fresca")
    exige(huellas["tls_cert_pem_sha256"]
          != publicas_antes["eco/tls-cert.pem"],
          "cert TLS no cambio: no es clave fresca")
    exige(huellas["tls_cadena_raiz_pem_sha256"]
          != publicas_antes["eco/tls-cadena-raiz.pem"],
          "raiz cadena TLS no cambio: no es "
          "cadena fresca")
    exige(huellas["tls_cadena_crl_raiz_pem_sha256"]
          != publicas_antes[
              "eco/tls-cadena-crl-raiz.pem"],
          "raiz cadena-crl TLS no cambio: no es "
          "cadena fresca")
    exige(huellas["tls_ecdsa_cert_pem_sha256"]
          != publicas_antes["eco/tls-ecdsa-cert.pem"],
          "cert ECDSA no cambio: no es clave "
          "fresca")
    exige(huellas["tls_cadena_ec_raiz_pem_sha256"]
          != publicas_antes[
              "eco/tls-cadena-ec-raiz.pem"],
          "raiz cadena-ec TLS no cambio: no es "
          "cadena fresca")
    exige(huellas["tls_cadena_ocsp_raiz_pem_sha256"]
          != publicas_antes[
              "eco/tls-cadena-ocsp-raiz.pem"],
          "raiz cadena-ocsp TLS no cambio: no "
          "es cadena fresca")
    exige(recompila["signos_cambiados"]
          and recompila["elf_x86_recompilados"] > 0,
          "ningun signos/ELF cambio al regenerar "
          "claves: las publicas no quedaron fijadas")
    # 5. Cadena de confianza propia de la copia.
    t0 = time.perf_counter()
    manifiesto = manifiesto_propio(destino)
    tiempos["manifiesto_propio_ms"] = round(
        (time.perf_counter() - t0) * 1000, 1)
    # SBOM propio: el del origen es foto de
    # otro arbol (claves/signos propios ya
    # cambiaron); regenerarlo en la copia y
    # refirmar el manifiesto con la vigente
    # propia, en ese orden.
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory() as td:
        r, _ms = corre(
            [sys.executable,
             os.path.join(destino, "eco",
                          "hace_paquete_auditoria.py"),
             os.path.join(td, "auditoria.zip")],
            cwd=destino, timeout=300)
    exige(r.returncode == 0,
          "SBOM propio fallo: "
          + (r.stdout + r.stderr)[-500:])
    sbom_propio = json.loads(r.stdout)
    exige(sbom_propio.get("ok")
          and sbom_propio.get("version") == VERSION,
          f"SBOM propio raro: {sbom_propio}")
    r, _ms = corre(
        [sys.executable,
         os.path.join(destino, "confianza",
                      "valida.py"),
         "--escribe-manifiesto"],
        cwd=destino, timeout=300)
    exige(r.returncode == 0,
          "refirma manifiesto propio fallo: "
          + (r.stdout + r.stderr)[-500:])
    manifiesto["sbom_archivos"] = \
        sbom_propio["sbom_archivos"]
    manifiesto["manifiesto_sha256"] = \
        json.loads(r.stdout)["firma"][
            "manifiesto_sha256"]
    tiempos["sbom_propio_ms"] = round(
        (time.perf_counter() - t0) * 1000, 1)
    # Privadas del despliegue: exactamente las
    # esperadas, todas 0600, y nada privado en
    # el resto de la copia.
    presentes = []
    for carpeta, dirs, archivos in os.walk(destino):
        dirs[:] = [d for d in dirs
                   if d != "__pycache__"]
        for nombre in archivos:
            if nombre.endswith((".pyc", ".pyo")):
                continue
            ruta = os.path.join(carpeta, nombre)
            rel = os.path.relpath(ruta, destino)
            if es_privada(rel):
                presentes.append(rel)
                modo = os.stat(ruta).st_mode & 0o777
                exige(modo == 0o600,
                      f"privada sin 0600: {rel} "
                      f"{oct(modo)}")
            else:
                exige(not contenido_privado(
                    open(ruta, "rb").read()),
                    f"contenido privado fuera de las "
                    f"privadas 0600: {rel}")
    exige(sorted(presentes)
          == sorted(PRIVADAS_DESPLIEGUE),
          f"privadas del despliegue raras: "
          f"{sorted(presentes)}")
    # 6. Insignias completas con claves propias.
    r, tiempos["valida_completa_ms"] = corre(
        [sys.executable,
         os.path.join(destino, "confianza",
                      "valida.py")],
        cwd=destino, timeout=900)
    exige(r.returncode == 0,
          "valida completa del despliegue fallo: "
          + (r.stdout + r.stderr)[-800:])
    valida = json.loads(r.stdout)
    exige(valida.get("ok")
          and valida.get("version") == VERSION,
          "valida completa no ok")
    for insignia in INSIGNIAS:
        exige(isinstance(valida.get(insignia), dict),
              f"insignia ausente en valida "
              f"completa: {insignia}")
    exige(isinstance(
        valida.get("politica_externa"), dict),
        "politica externa ausente en valida "
        "completa")
    exige(isinstance(
        valida.get("aislamiento_ia"), dict),
        "aislamiento IA ausente en valida "
        "completa")
    exige(valida["rotacion_clave"]["epoca_vigente"]
          == 1
          and valida["rotacion_clave"]["huella_raiz"]
          == manifiesto["huella_raiz_propia"],
          "valida completa no uso la cadena propia")
    resultado = {
        "ok": True,
        "version": VERSION,
        "tipo": "despliegue-propio-desde-publico",
        "destino": destino,
        "origen": {
            "valida_publico_ok": True,
            "epoca_vigente":
                origen["rotacion_clave"]
                ["epoca_vigente"],
            "huella_raiz":
                origen["rotacion_clave"]["huella_raiz"],
            "manifiesto_sha256":
                origen["firma_manifiesto"]
                ["manifiesto_sha256"],
            "insignias_omitidas_en_origen":
                origen["insignias_omitidas"],
            "privadas_en_origen_excluidas":
                sorted(excluidas),
        },
        "claves_propias": {
            "huellas_publicas": huellas,
            "distintas_del_origen": True,
            "privadas_solo_en_destino_0600":
                sorted(presentes),
        },
        "recompilacion": recompila,
        "manifiesto_propio": manifiesto,
        "insignias_ok": list(INSIGNIAS),
        "valida_completa": {
            "ok": True,
            "total_ms": valida["total_ms"],
            "manifiesto": valida["manifiesto"],
            "punto_fijo_x86":
                valida["punto_fijo_x86"],
            "politica_externa":
                valida["politica_externa"],
            "aislamiento_ia":
                valida["aislamiento_ia"],
        },
        "tiempos_ms": tiempos,
        "limites": [
            "claves propias demo locales 0600 sin "
            "HSM; no es claves de produccion (C10)",
            "la huella raiz propia hay que fijarla "
            "por canal aparte pa' autenticidad; "
            "sin eso, consistencia interna",
            "ARM recompilado con el oraculo en "
            "la copia; el nativo real es el "
            "recibo de DK incorporado "
            "(C07 cerrado medido)",
            "IdP propio local/externo de prueba, "
            "no proveedor IAM real (C08)",
            "TLS certificado unico con pin, sin "
            "cadena/SNI/ALPN de produccion (C13)",
        ],
    }
    with open(os.path.join(destino, "DESPLIEGUE.json"),
              "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False,
                  indent=2)
        f.write("\n")
    # DESPLIEGUE.json es un archivo mas del arbol:
    # refirmar el manifiesto incluyendolo y
    # comprobar cobertura, o el despliegue nace
    # rojo en valida --publico.
    r, _ms = corre(
        [sys.executable,
         os.path.join(destino, "confianza",
                      "valida.py"),
         "--escribe-manifiesto"],
        cwd=destino, timeout=300)
    exige(r.returncode == 0,
          "refirma tras DESPLIEGUE.json fallo: "
          + (r.stdout + r.stderr)[-500:])
    return resultado


def main(argv):
    if len(argv) != 2:
        print(json.dumps(
            {"ok": False,
             "error": "uso: despliega.py DESTINO "
                      "(directorio nuevo o vacio; "
                      "ahi quedan las claves "
                      "propias 0600)"},
            ensure_ascii=False))
        return 2
    try:
        resultado = despliega(argv[1])
    except (Falla, OSError, ValueError, KeyError,
            subprocess.TimeoutExpired) as e:
        print(json.dumps({"ok": False, "error": str(e)},
                         ensure_ascii=False))
        return 1
    print(json.dumps(resultado, ensure_ascii=False,
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
