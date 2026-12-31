#!/usr/bin/env python3
# void v164: AES-256-GCM/SHA-384 TLS EN
# SIGNOS contra el sub-bloqueo AES-256
# de C13 sin fingir TLS de produccion
# total: pareja nueva eco/tls-cliente-
# aes256 y eco/tls-servidor-aes256
# (cliente llave EXTERNA id 164 destino
# clavado 127.0.0.1:18470) negocia de
# verdad entre TLS_AES_256_GCM_SHA384
# (0x1302), TLS_AES_128_GCM_SHA256
# (0x1301) y TLS_CHACHA20_POLY1305_
# SHA256 (0x1303) con preferencia
# declarada AES-256-GCM, AES-256
# (llave 32 B, Nk=8, 14 rondas) y
# GHASH en signos, HKDF/HMAC/
# transcript/Finished SHA-384 de 48 B
# en signos con 1302 (llave registro
# 32 B, iv 12 B) y SHA-256 de 32 B con
# 1301/1303, sobre grupos x25519/
# secp256r1, firmas rsa_pss_rsae_
# sha256 y ecdsa_secp256r1_sha256, SNI
# void.local y ALPN void/1 de v162.
# Insignia tls_aes256_signos en valida
# en ambas corridas con certs frescos:
# pareja void-void, interop OpenSSL
# s_client y s_server forzando 1302 en
# grupo x firma y regresion 1301/1303
# y vetos servidor suite duplicada/no
# soportada/grupo 2023, SNI 2015, ALPN
# 2016 y cliente cert ajeno 2001, ALPN
# 2016, ServerHello sintetico suite no
# ofrecida/HRR 2023 y tag GCM alterado
# 2004; aqui suma signos/ELF exactos,
# sin-llaves no compila x86/ARM, ARM
# gen0=gen1=oraculo=eco=termux, corrida
# ARM en simulador de ambas piezas
# contra OpenSSL forzando AES-256,
# clave ajena RSA/EC 2011 y tag
# alterado 2004. Limites declarados:
# sin secp384r1, Ed25519, HRR emitido,
# PSK, KeyUpdate ni 0-RTT, cert unico
# fijado sin cadena/vigencia/CRL/OCSP
# combinados en esta pareja, loopback,
# cripto sin tiempo constante. C33
# cumple solo medido, C13 sigue
# no_cumple. Regresion completa
# v151-v163. Spec congelada 0.148-rc1
# intacta (foto historica de bloqueos
# v148), candidata 0.164-rc1, bloqueos
# C08..C13, listo_para_1_0 falso.
# Programas signos nuevos: catalogo 153
# programas. Sin emojis.
import ast, datetime, hashlib, json, os
import shutil, socket
import subprocess, sys, tempfile, time, zipfile

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
PUBLICO = sys.argv[1:] == ["--publico"]
assert not sys.argv[1:] or PUBLICO, sys.argv
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco
import hace_paquete_auditoria as hpa
import hace_paquete_publico as hpp
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

BLOQUEOS = ["C08", "C09", "C10", "C11",
            "C12", "C13"]
BLOQUEOS_SPEC = ["C07", "C08", "C09",
                 "C10", "C11", "C12", "C13"]
CLAVE_RAIZ = (
    "raiz-offline/README.md",
    "raiz-offline/ceremonia.py",
    "eco/verifica_v149.py")
CLAVE_CANDIDATA = (
    "estable/candidata.py",
    "estable/CANDIDATA.json",
    "eco/verifica_v150.py")
CLAVE_OCSP = (
    "tls/ocsp.py",
    "tls/README.md",
    "eco/verifica_v151.py")
CLAVE_STAPLING = (
    "tls/stapling.py",
    "eco/verifica_v152.py")
CLAVE_OCSP_SIGNOS = (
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
    "eco/verifica_v153.py")
CLAVE_OCSP_RED = (
    "tls/ocsp_red.py",
    "eco/verifica_v154.py")
CLAVE_CRL_RED = (
    "tls/crl_red.py",
    "eco/verifica_v155.py")
CLAVE_REVOCACION = (
    "tls/revocacion.py",
    "eco/verifica_v156.py")
CLAVE_ARM_RECIBO = (
    "arm-nativo/RECIBO-ARM-GEOVANY.json",
    "arm-nativo/verifica-recibo.py")
CLAVE_STATUS_V2 = (
    "tls/status_v2.py",
    "eco/verifica_v157.py")
CLAVE_DESCARGA = (
    "eco/descarga-revocacion",
    "eco/descarga-revocacion.signos",
    "eco/hace_descarga.py",
    "eco/verifica_v158.py")
CLAVE_GENERAL = (
    "tls/general.py",
    "eco/verifica_v159.py")
CLAVE_MATRIZ = (
    "estable/matriz.py",
    "eco/verifica_v160.py")
CLAVE_OCSP_RED_SIGNOS = (
    "eco/ocsp-red-signos",
    "eco/ocsp-red-signos.signos",
    "eco/hace_ocsp_red.py",
    "eco/verifica_v161.py")
CLAVE_GENERAL_SIGNOS = (
    "eco/tls-cliente-general",
    "eco/tls-cliente-general.signos",
    "eco/tls-servidor-general",
    "eco/tls-servidor-general.signos",
    "eco/verifica_v162.py")
CLAVE_AESGCM_SIGNOS = (
    "eco/tls-cliente-aesgcm",
    "eco/tls-cliente-aesgcm.signos",
    "eco/tls-servidor-aesgcm",
    "eco/tls-servidor-aesgcm.signos",
    "eco/verifica_v163.py")
CLAVE_AES256_SIGNOS = (
    "eco/tls-cliente-aes256",
    "eco/tls-cliente-aes256.signos",
    "eco/tls-servidor-aes256",
    "eco/tls-servidor-aes256.signos",
    "eco/verifica_v164.py")
CLAVE_ESTABLE = (
    "estable/README.md",
    "estable/congela.py",
    "estable/SPEC-CONGELADA.json",
    "eco/verifica_v148.py")
CLAVE_AUDITORIA = (
    "auditoria-externa/README.md",
    "auditoria-externa/GUIA.md",
    "auditoria-externa/ALCANCE.md",
    "auditoria-externa/COMANDOS.md",
    "auditoria-externa/PLANTILLA-HALLAZGOS.md",
    "auditoria-externa/audita-paquete.py",
    "auditoria-externa/SBOM.json",
    "auditoria-externa/MANIFIESTO-AUDITORIA.json",
    "eco/hace_paquete_auditoria.py",
    "eco/verifica_v147.py")

if not PUBLICO:
    entradas, cuenta = hace_eco.escribe_todo()
else:
    entradas = hace_eco.catalogo()
    cuenta = hace_eco.cuenta_codigo()
assert len(entradas) == 153, len(entradas)
assert cuenta["programas_signos"] == 153, cuenta
assert cuenta["bytes_signos"] == 17093230, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      "programas signos nuevos en v164")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 164
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 191, rutas
for clave in (CLAVE_AUDITORIA + CLAVE_ESTABLE
              + CLAVE_RAIZ + CLAVE_CANDIDATA
              + CLAVE_OCSP + CLAVE_STAPLING
              + CLAVE_OCSP_SIGNOS + CLAVE_OCSP_RED
              + CLAVE_CRL_RED + CLAVE_REVOCACION
              + CLAVE_ARM_RECIBO
              + CLAVE_STATUS_V2
              + CLAVE_DESCARGA + CLAVE_GENERAL
              + CLAVE_MATRIZ
              + CLAVE_OCSP_RED_SIGNOS
              + CLAVE_GENERAL_SIGNOS
              + CLAVE_AESGCM_SIGNOS
              + CLAVE_AES256_SIGNOS):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
print("manifiesto v164: 191 archivos clave, hashes "
      "recalculados, sin privadas")


def corre(cmd, timeout=300, **kw):
    return subprocess.run(cmd, capture_output=True,
                          text=True, timeout=timeout,
                          **kw)


# Simulador ARM con flock (patron v129-v146).
fuente75 = open(os.path.join(ECO, "verifica_v75.py"),
                encoding="utf-8").read()
sim_c = None
for nodo in ast.parse(fuente75).body:
    if (isinstance(nodo, ast.Assign)
            and len(nodo.targets) == 1
            and isinstance(nodo.targets[0], ast.Name)
            and nodo.targets[0].id == "SIM_C"):
        sim_c = ast.literal_eval(nodo.value)
assert sim_c
sim_c = sim_c.replace(
    "#include <sys/syscall.h>",
    "#include <sys/syscall.h>\n#include <sys/file.h>")
sim_c = sim_c.replace(
    "      else { fprintf(stderr,\"svc %llu\\n\"",
    "      else if(e->R[8]==32){ /* flock v129 */\n"
    "        int k=flock((int)e->R[0],(int)e->R[1]);\n"
    "        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;\n"
    "      }\n"
    "      else { fprintf(stderr,\"svc %llu\\n\"")
assert "flock v129" in sim_c
with open("/tmp/sim_arm64_v164.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v164",
                "/tmp/sim_arm64_v164.c"], check=True)
SIM = "/tmp/sim_arm64_v164"



# --- spec congelada candidata estable ---
t0 = time.perf_counter()
r = corre([sys.executable,
           os.path.join(RAIZ, "estable",
                        "congela.py")])
ms_cong = (time.perf_counter() - t0) * 1000
datos = json.loads(r.stdout)
assert r.returncode == 0 and datos["ok"], r.stdout
assert datos["spec_version"] == "0.148-rc1"
assert datos["ops_congeladas"] == 83
assert datos["es_1_0"] is False
assert datos["bloqueos_1_0"] == BLOQUEOS_SPEC
with tempfile.TemporaryDirectory() as td:
    for rel in ("estable/README.md",
                "estable/congela.py",
                "estable/SPEC-CONGELADA.json",
                "src/voidc.py",
                "ia/ESPECIFICACION.md",
                "ia/void_ia.py",
                "ESPECIFICACION-DEEPSEEK.md"):
        destino = os.path.join(td, rel)
        os.makedirs(os.path.dirname(destino),
                    exist_ok=True)
        shutil.copy(os.path.join(RAIZ, rel), destino)
    congela = os.path.join(td, "estable",
                           "congela.py")
    r = corre([sys.executable, congela])
    assert r.returncode == 0, r.stdout
    # Tocar la spec sin descongelar: exit 9.
    ruta_spec = os.path.join(
        td, "ia", "ESPECIFICACION.md")
    datos_spec = open(ruta_spec, "rb").read()
    with open(ruta_spec, "ab") as f:
        f.write(b"x")
    r = corre([sys.executable, congela])
    assert r.returncode == 9, r.stdout
    assert "descongelar exige" in r.stdout
    with open(ruta_spec, "wb") as f:
        f.write(datos_spec)
    # Renumerar una op en el congelado: exit 9.
    ruta_cong = os.path.join(
        td, "estable", "SPEC-CONGELADA.json")
    datos_cong = open(ruta_cong, "rb").read()
    alterado = json.loads(datos_cong)
    alterado["ops"][20]["op"] = 84
    with open(ruta_cong, "w", encoding="utf-8") as f:
        json.dump(alterado, f)
    r = corre([sys.executable, congela])
    assert r.returncode == 9, r.stdout
    # Maquillar candidata como 1.0: exit 9.
    alterado = json.loads(datos_cong)
    alterado["es_1_0"] = True
    alterado["bloqueos_1_0"] = []
    with open(ruta_cong, "w", encoding="utf-8") as f:
        json.dump(alterado, f)
    r = corre([sys.executable, congela])
    assert r.returncode == 9, r.stdout
    with open(ruta_cong, "wb") as f:
        f.write(datos_cong)
    r = corre([sys.executable, congela])
    assert r.returncode == 0, r.stdout
print(f"spec congelada v164: 0.148-rc1, 83 ops "
      f"contra compilador real, {ms_cong:.1f} ms; "
      "spec tocada, op renumerada y 1.0 "
      "maquillado exit 9; candidata estable "
      "no es 1.0")



# --- candidata estable final v164 ---
t0 = time.perf_counter()
candidata = os.path.join(RAIZ, "estable",
                         "candidata.py")
r = corre([sys.executable, candidata], timeout=300)
datos = json.loads(r.stdout)
assert r.returncode == 0 and datos["ok"], r.stdout
assert datos["version"] == 164
assert datos["candidata_version"] == "0.164-rc1"
assert datos["spec_version"] == "0.148-rc1"
assert datos["listo_para_1_0"] is False
assert datos["es_1_0"] is False
assert datos["bloqueos_1_0"] == BLOQUEOS
matriz = datos["matriz_bloqueos"]
assert [e["id"] for e in matriz] == BLOQUEOS
for e in matriz:
    assert e["estado"] == "no_cumple"
    assert e["bloquea_1_0"] is True
    assert len(e["evidencia"]) >= 20
    assert len(e["ruta_cierre"]) >= 20
    assert len(e["comando"]) >= 20
ver = datos["verificaciones"]
assert ver["spec_congelada"]["ok"]
assert ver["catalogo_cuenta"]["programas_signos"] == 153
assert ver["catalogo_cuenta"][
    "bytes_programas_signos"] == 17040844
assert ver["catalogo_cuenta"][
    "bytes_signos_total"] == 17093230
assert ver["catalogo_cuenta"]["fragmentos_signos"] == 30
assert ver["catalogo_cuenta"][
    "bytes_fragmentos_signos"] == 52386
assert ver["catalogo_cuenta"][
    "cuenta_origen_exacta"] is True
assert ver["manifiesto"]["version"] == 164
assert ver["manifiesto"]["archivos_clave"] == 191
assert ver["paquete_publico_sin_privadas"]["ok"]
assert ver["punto_fijo"]["x86_bytes"] == 192604
assert ver["punto_fijo"]["arm_simulador_bytes"] == 101980
# Vetos: maquillar la matriz sale 9.
base_matriz = json.load(open(os.path.join(
    RAIZ, "estable", "CANDIDATA.json"),
    encoding="utf-8"))
with tempfile.TemporaryDirectory() as td:
    def veto(mutacion, nombre):
        cuerpo = json.loads(json.dumps(base_matriz))
        mutacion(cuerpo)
        ruta = os.path.join(td, nombre)
        with open(ruta, "w", encoding="utf-8") as f:
            json.dump(cuerpo, f)
        rr = corre([sys.executable, candidata,
                    "--matriz", ruta], timeout=300)
        assert rr.returncode == 9, (nombre, rr.stdout)
        assert json.loads(rr.stdout)[
            "listo_para_1_0"] is False
    veto(lambda c: c.update(
        listo_para_1_0=True, es_1_0=True,
        bloqueos_1_0=[]), "maquillada.json")
    veto(lambda c: c["matriz_bloqueos"][0].update(
        estado="cumple"), "cerrado.json")
    veto(lambda c: c.update(matriz_bloqueos=[]),
         "vacia.json")
    veto(lambda c: c["matriz_bloqueos"][3].update(
        comando=""), "sin-comando.json")
    veto(lambda c: c.update(
        candidata_version="1.0.0"), "uno.json")
ms_cand = (time.perf_counter() - t0) * 1000
print(f"candidata estable final v164: 0.164-rc1 "
      f"sobre spec 0.148-rc1, matriz C08..C13 "
      f"con evidencia/ruta/comando, catalogo "
      f"153 programas 17040844 B + 30 "
      f"fragmentos 52386 B = 17093230 B, "
      f"manifiesto v164 de 191 claves, "
      f"inventario sin privadas, punto fijo "
      f"x86 192604 B, vetos de maquillaje "
      f"exit 9, {ms_cand:.1f} ms; C19 cumple "
      f"solo medido, listo_para_1_0 falso")

# --- OCSP local v151 contra OpenSSL real ---
t0 = time.perf_counter()
ocsp_py = os.path.join(RAIZ, "tls", "ocsp.py")
assert shutil.which("openssl"), "sin openssl"
with tempfile.TemporaryDirectory() as td:
    def rp(nombre):
        return os.path.join(td, nombre)

    def openssl(*args):
        r = corre(["openssl", *args], timeout=120)
        assert r.returncode == 0, \
            (r.stdout + r.stderr)[-500:]

    def valida_ocsp(resp, hoja, emisora, *extra,
                    esperado=0):
        r = corre([sys.executable, ocsp_py,
                   "verifica", "--respuesta", resp,
                   "--hoja", hoja,
                   "--emisora", emisora, *extra],
                  timeout=120)
        assert r.returncode == esperado, \
            (r.returncode, esperado, r.stdout)
        return json.loads(r.stdout)

    expira = (datetime.datetime.now(
        datetime.timezone.utc)
        + datetime.timedelta(days=30)
        ).strftime("%y%m%d%H%M%SZ")

    def haz_ca(prefijo, tipo):
        clave = (["rsa:2048"] if tipo == "rsa"
                 else ["ec", "-pkeyopt",
                       "ec_paramgen_curve:P-256"])
        openssl("req", "-x509", "-newkey", *clave,
                "-keyout", rp(prefijo + "-ca.key"),
                "-out", rp(prefijo + "-ca.pem"),
                "-days", "30", "-nodes", "-subj",
                f"/CN=void-ocsp-{prefijo}-ca",
                "-addext",
                "basicConstraints=critical,CA:TRUE")
        openssl("req", "-newkey", *clave,
                "-keyout", rp(prefijo + "-hoja.key"),
                "-out", rp(prefijo + "-hoja.csr"),
                "-nodes", "-subj", "/CN=void.local")
        openssl("x509", "-req", "-in",
                rp(prefijo + "-hoja.csr"),
                "-CA", rp(prefijo + "-ca.pem"),
                "-CAkey", rp(prefijo + "-ca.key"),
                "-set_serial", "4097", "-out",
                rp(prefijo + "-hoja.pem"),
                "-days", "30", "-sha256")

    def responde(prefijo, nombre, estado,
                 serial=None, req_extra=(),
                 resp_extra=()):
        indice = rp(prefijo + "-index.txt")
        if estado == "V":
            linea = (f"V\t{expira}\t\t1001\t"
                     "unknown\t/CN=void.local\n")
        elif estado == "R":
            rev = datetime.datetime.now(
                datetime.timezone.utc).strftime(
                    "%y%m%d%H%M%SZ")
            linea = (f"R\t{expira}\t{rev},1\t"
                     "1001\tunknown\t"
                     "/CN=void.local\n")
        else:
            linea = ""
        with open(indice, "w", encoding="utf-8") as f:
            f.write(linea)
        req = rp(nombre + ".req")
        cmd = ["ocsp", "-issuer",
               rp(prefijo + "-ca.pem"),
               "-reqout", req, *req_extra]
        if serial:
            cmd += ["-serial", serial]
        else:
            cmd += ["-cert",
                    rp(prefijo + "-hoja.pem")]
        openssl(*cmd)
        resp = rp(nombre + ".der")
        openssl("ocsp", "-index", indice, "-CA",
                rp(prefijo + "-ca.pem"), "-rsigner",
                rp(prefijo + "-ca.pem"), "-rkey",
                rp(prefijo + "-ca.key"), "-reqin",
                req, "-respout", resp, "-ndays",
                "1", *resp_extra)
        return resp

    haz_ca("rsa", "rsa")
    hoja, emisora = rp("rsa-hoja.pem"), rp("rsa-ca.pem")
    good = responde("rsa", "good", "V",
                    req_extra=["-no_nonce"])
    datos = valida_ocsp(good, hoja, emisora,
                        "--exige-good")
    assert datos["estado"] == "good"
    assert datos["algoritmo_firma"] == \
        "sha256WithRSAEncryption"
    assert datos["responder"] == "byName"
    good256 = responde("rsa", "good256", "V",
                       req_extra=["-sha256",
                                  "-no_nonce"])
    datos = valida_ocsp(good256, hoja, emisora,
                        "--exige-good")
    assert datos["hash_certid"] == "sha256"
    bykey = responde("rsa", "bykey", "V",
                     req_extra=["-no_nonce"],
                     resp_extra=["-resp_key_id"])
    datos = valida_ocsp(bykey, hoja, emisora,
                        "--exige-good")
    assert datos["responder"] == "byKey"
    con_nonce = responde("rsa", "nonce", "V",
                         req_extra=["-nonce"])
    datos = valida_ocsp(con_nonce, hoja, emisora)
    assert datos["nonce"]
    valida_ocsp(con_nonce, hoja, emisora,
                "--nonce-hex", datos["nonce"],
                "--exige-good")
    valida_ocsp(con_nonce, hoja, emisora,
                "--nonce-hex", "00112233",
                esperado=9)
    valida_ocsp(good, hoja, emisora,
                "--nonce-hex", "00112233",
                esperado=9)
    revoked = responde("rsa", "revoked", "R",
                       req_extra=["-no_nonce"])
    datos = valida_ocsp(revoked, hoja, emisora)
    assert datos["estado"] == "revoked"
    valida_ocsp(revoked, hoja, emisora,
                "--exige-good", esperado=9)
    unknown = responde("rsa", "unknown", "",
                       req_extra=["-no_nonce"])
    datos = valida_ocsp(unknown, hoja, emisora)
    assert datos["estado"] == "unknown"
    valida_ocsp(unknown, hoja, emisora,
                "--exige-good", esperado=9)
    ajeno = responde("rsa", "ajeno", "",
                     serial="9999",
                     req_extra=["-no_nonce"])
    valida_ocsp(ajeno, hoja, emisora, esperado=9)
    sin_certs = responde(
        "rsa", "sincerts", "V",
        req_extra=["-no_nonce"],
        resp_extra=["-resp_no_certs"])
    valida_ocsp(sin_certs, hoja, emisora,
                "--exige-good")
    cuerpo = bytearray(open(sin_certs, "rb").read())
    cuerpo[-1] ^= 1
    alterada = rp("alterada.der")
    with open(alterada, "wb") as f:
        f.write(cuerpo)
    valida_ocsp(alterada, hoja, emisora, esperado=9)
    sha384 = responde("rsa", "sha384", "V",
                      req_extra=["-no_nonce"],
                      resp_extra=["-rmd", "sha384"])
    valida_ocsp(sha384, hoja, emisora, esperado=9)
    ahora = int(time.time())
    valida_ocsp(good, hoja, emisora, "--ahora",
                str(ahora + 3 * 86400), esperado=9)
    valida_ocsp(good, hoja, emisora, "--ahora",
                str(ahora - 3600), esperado=9)
    basura = rp("basura.der")
    with open(basura, "wb") as f:
        f.write(open(good, "rb").read() + b"\x00")
    valida_ocsp(basura, hoja, emisora, esperado=9)
    haz_ca("otra", "rsa")
    valida_ocsp(good, hoja, rp("otra-ca.pem"),
                esperado=9)
    haz_ca("ec", "ec")
    ec_good = responde("ec", "ecgood", "V",
                       req_extra=["-no_nonce"])
    datos = valida_ocsp(ec_good, rp("ec-hoja.pem"),
                        rp("ec-ca.pem"),
                        "--exige-good")
    assert datos["estado"] == "good"
    assert datos["algoritmo_firma"] == \
        "ecdsa-with-SHA256"
ms_ocsp = (time.perf_counter() - t0) * 1000
print(f"OCSP local v151: OpenSSL RSA y EC "
      f"good/revoked/unknown firmados por la "
      f"emisora, CertID sha1/sha256, byName/"
      f"byKey, nonce exacta, exige-good veta "
      f"revoked/unknown, firma alterada, serial "
      f"y emisora ajenos, vencida, futura, "
      f"SHA-384 ajeno y basura al final exit 9, "
      f"{ms_ocsp:.1f} ms; C20 cumple solo "
      f"medido, C13 sigue no_cumple sin red "
      f"ni handshake de signos")

# --- OCSP stapling TLS 1.3 v152 contra OpenSSL ---
t0 = time.perf_counter()
stapling_py = os.path.join(RAIZ, "tls", "stapling.py")
sys.path.insert(0, os.path.join(RAIZ, "tls"))
import stapling as modulo_stapling
with tempfile.TemporaryDirectory() as td:
    def rp(nombre):
        return os.path.join(td, nombre)

    def escribe(nombre, texto):
        with open(rp(nombre), "w", encoding="utf-8") as f:
            f.write(texto)
        return rp(nombre)

    def openssl(*args):
        r = corre(["openssl", *args], timeout=120)
        assert r.returncode == 0, \
            (r.stdout + r.stderr)[-500:]

    def corre_json(cmd, esperado=0):
        r = corre(cmd, timeout=120)
        assert r.returncode == esperado, \
            (r.returncode, esperado, r.stdout)
        return json.loads(r.stdout)

    openssl("req", "-x509", "-newkey", "rsa:2048",
            "-keyout", rp("ca.key"), "-out",
            rp("ca.pem"), "-days", "30", "-nodes",
            "-subj", "/CN=void-stap-ca", "-addext",
            "basicConstraints=critical,CA:TRUE")
    openssl("req", "-newkey", "rsa:2048",
            "-keyout", rp("hoja.key"), "-out",
            rp("hoja.csr"), "-nodes", "-subj",
            "/CN=localhost")
    openssl("x509", "-req", "-in", rp("hoja.csr"),
            "-CA", rp("ca.pem"), "-CAkey",
            rp("ca.key"), "-set_serial", "4097",
            "-out", rp("hoja.pem"), "-days", "30",
            "-sha256", "-extfile",
            escribe("hoja.ext",
                    "subjectAltName=DNS:localhost\n"
                    "tlsfeature=status_request\n"))

    def haz_delegado(nombre, ca, ca_key,
                     con_eku=True):
        openssl("req", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-keyout", rp(nombre + ".key"),
                "-out", rp(nombre + ".csr"),
                "-nodes", "-subj", f"/CN=void-{nombre}")
        ext = ("extendedKeyUsage=critical,"
               "OCSPSigning\n"
               "1.3.6.1.5.5.7.48.1.5=DER:05:00\n"
               if con_eku else "")
        ext += ("basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature\n")
        openssl("x509", "-req", "-in",
                rp(nombre + ".csr"), "-CA", ca,
                "-CAkey", ca_key, "-set_serial",
                "8193", "-out", rp(nombre + ".pem"),
                "-days", "30", "-sha256", "-extfile",
                escribe(nombre + ".ext", ext))

    haz_delegado("delegado", rp("ca.pem"),
                 rp("ca.key"))
    haz_delegado("sin-eku", rp("ca.pem"),
                 rp("ca.key"), con_eku=False)
    openssl("req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256",
            "-keyout", rp("otra.key"), "-out",
            rp("otra.pem"), "-days", "30", "-nodes",
            "-subj", "/CN=void-otra-ca", "-addext",
            "basicConstraints=critical,CA:TRUE")
    haz_delegado("ajeno", rp("otra.pem"),
                 rp("otra.key"))
    expira = (datetime.datetime.now(
        datetime.timezone.utc)
        + datetime.timedelta(days=30)
        ).strftime("%y%m%d%H%M%SZ")

    def responde(nombre, estado, signer, signer_key,
                 req_extra=("-no_nonce",),
                 resp_extra=()):
        if estado == "V":
            linea = (f"V\t{expira}\t\t1001\tunknown\t"
                     "/CN=localhost\n")
        else:
            rev = datetime.datetime.now(
                datetime.timezone.utc).strftime(
                    "%y%m%d%H%M%SZ")
            linea = (f"R\t{expira}\t{rev},1\t1001\t"
                     "unknown\t/CN=localhost\n")
        indice = escribe(nombre + "-index.txt", linea)
        openssl("ocsp", "-issuer", rp("ca.pem"),
                "-reqout", rp(nombre + ".req"),
                *req_extra, "-cert", rp("hoja.pem"))
        resp = rp(nombre + ".der")
        openssl("ocsp", "-index", indice, "-CA",
                rp("ca.pem"), "-rsigner", signer,
                "-rkey", signer_key, "-reqin",
                rp(nombre + ".req"), "-respout", resp,
                "-ndays", "1", *resp_extra)
        return resp

    hoja, emisora = rp("hoja.pem"), rp("ca.pem")
    good_ca = responde("good-ca", "V", emisora,
                       rp("ca.key"))
    good_del = responde("good-del", "V",
                        rp("delegado.pem"),
                        rp("delegado.key"))
    revoked = responde("revoked", "R",
                       rp("delegado.pem"),
                       rp("delegado.key"))
    con_nonce = responde("nonce", "V",
                         rp("delegado.pem"),
                         rp("delegado.key"),
                         req_extra=("-nonce",))
    sin_eku = responde("sin-eku-resp", "V",
                       rp("sin-eku.pem"),
                       rp("sin-eku.key"))
    ajeno = responde("ajeno-resp", "V",
                     rp("ajeno.pem"), rp("ajeno.key"))
    sin_certs = responde(
        "sin-certs", "V", emisora, rp("ca.key"),
        resp_extra=["-resp_no_certs"])

    def construye(nombre, resp, *extra):
        salida = rp(nombre + ".bin")
        corre_json([sys.executable, stapling_py,
                    "construye", "--hoja", hoja,
                    "--respuesta", resp, "--salida",
                    salida, *extra])
        return salida

    def valida_cert(cert, *extra, esperado=0,
                    hoja_dada=None):
        return corre_json(
            [sys.executable, stapling_py, "valida",
             "--certificado", cert, "--hoja",
             hoja_dada or hoja, "--emisora", emisora,
             *extra], esperado=esperado)

    datos = valida_cert(construye("cert-ca", good_ca),
                        "--exige-good",
                        "--exige-must-staple")
    assert datos["firmante"] == "emisora"
    assert datos["stapling"]["must_staple_en_hoja"]
    datos = valida_cert(
        construye("cert-del", good_del,
                  "--intermedia", emisora),
        "--exige-good", "--exige-must-staple")
    assert datos["firmante"] == "delegado"
    assert datos["delegado"]["ocsp_nocheck"] is True
    assert datos["stapling"][
        "certificados_en_mensaje"] == 2
    datos = corre_json(
        [sys.executable, ocsp_py, "verifica",
         "--respuesta", good_del, "--hoja", hoja,
         "--emisora", emisora, "--exige-good"])
    assert datos["firmante"] == "delegado"
    cert_rev = construye("cert-rev", revoked)
    assert valida_cert(cert_rev)["estado"] == "revoked"
    valida_cert(cert_rev, "--exige-good", esperado=9)
    # Nonce grapada exacta y ajena.
    datos = corre_json(
        [sys.executable, ocsp_py, "verifica",
         "--respuesta", con_nonce, "--hoja", hoja,
         "--emisora", emisora])
    cert_nonce = construye("cert-nonce", con_nonce)
    valida_cert(cert_nonce, "--nonce-hex",
                datos["nonce"], "--exige-good")
    valida_cert(cert_nonce, "--nonce-hex",
                "00112233", esperado=9)
    # Delegado sin EKU, de otra CA, firma
    # alterada, vencida y hoja ajena: exit 9.
    valida_cert(construye("cert-sin-eku", sin_eku),
                esperado=9)
    valida_cert(construye("cert-ajeno", ajeno),
                esperado=9)
    cuerpo = bytearray(open(sin_certs, "rb").read())
    cuerpo[-1] ^= 1
    alterada = rp("alterada.der")
    with open(alterada, "wb") as f:
        f.write(cuerpo)
    valida_cert(construye("cert-alterada", alterada),
                esperado=9)
    cert_ok = construye("cert-ok", good_ca)
    valida_cert(cert_ok, "--ahora",
                str(int(time.time()) + 3 * 86400),
                esperado=9)
    valida_cert(cert_ok, esperado=9,
                hoja_dada=rp("delegado.pem"))
    # Estructura: sin grapada, duplicada,
    # grapada en intermedia, contexto no
    # vacio, truncado y basura: exit 9.
    hoja_der = modulo_stapling.ocsp.lee_pem_o_der(
        hoja, "hoja")
    ca_der = modulo_stapling.ocsp.lee_pem_o_der(
        emisora, "emisora")
    resp_der = open(good_ca, "rb").read()
    grapada = len(resp_der).to_bytes(3, "big") \
        + resp_der
    ext_una = (5).to_bytes(2, "big") \
        + len(grapada).to_bytes(2, "big") + grapada

    def cert_manual(entradas):
        lista = b""
        for der, ext in entradas:
            lista += (len(der).to_bytes(3, "big")
                      + der
                      + len(ext).to_bytes(2, "big")
                      + ext)
        cuerpo_cert = (b"\x00"
                       + len(lista).to_bytes(3, "big")
                       + lista)
        return (b"\x0b"
                + len(cuerpo_cert).to_bytes(3, "big")
                + cuerpo_cert)

    for nombre, mensaje in (
            ("sin-grapada",
             cert_manual([(hoja_der, b"")])),
            ("duplicada",
             cert_manual([(hoja_der,
                           ext_una + ext_una)])),
            ("grapada-intermedia",
             cert_manual([(hoja_der, ext_una),
                          (ca_der, ext_una)]))):
        ruta_mala = rp(nombre + ".bin")
        with open(ruta_mala, "wb") as f:
            f.write(mensaje)
        valida_cert(ruta_mala, esperado=9)
    mensaje_ok = open(cert_ok, "rb").read()
    cuerpo_cert = mensaje_ok[4:]
    contexto = (b"\x0b"
                + (len(cuerpo_cert) + 1).to_bytes(
                    3, "big")
                + b"\x01\xaa" + cuerpo_cert[1:])
    ruta_mala = rp("contexto.bin")
    with open(ruta_mala, "wb") as f:
        f.write(contexto)
    valida_cert(ruta_mala, esperado=9)
    for nombre, mensaje in (
            ("truncado", mensaje_ok[:-3]),
            ("basura", mensaje_ok + b"\x00")):
        ruta_mala = rp(nombre + ".bin")
        with open(ruta_mala, "wb") as f:
            f.write(mensaje)
        valida_cert(ruta_mala, esperado=9)
    # Solicitud cliente propia con responder
    # id y extension de solicitud; v2 y sin
    # TLS 1.3 salen 9.
    datos = corre_json(
        [sys.executable, stapling_py,
         "extension-cliente", "--responder-id-hex",
         "00112233", "--extension-solicitud",
         "65001:cafe"])
    assert datos["validada"]["responder_ids"] == \
        ["00112233"]
    assert datos["validada"][
        "request_extensions"] == [65001]
    ch = rp("client-hello.bin")
    datos = corre_json(
        [sys.executable, stapling_py, "client-hello",
         "--salida", ch, "--sni", "localhost"])
    assert datos["status_request"][
        "status_type"] == "ocsp"
    ch_bytes = open(ch, "rb").read()
    ext_status = modulo_stapling.\
        construye_extension_cliente()
    assert ext_status in ch_bytes
    for nombre, mensaje in (
            ("ch-v2", ch_bytes.replace(
                ext_status,
                b"\x00\x11" + ext_status[2:], 1)),
            ("ch-sin-13", ch_bytes.replace(
                b"\x00\x2b\x00\x03\x02\x03\x04",
                b"\x00\x2b\x00\x03\x02\x03\x03", 1))):
        ruta_mala = rp(nombre + ".bin")
        with open(ruta_mala, "wb") as f:
            f.write(mensaje)
        corre_json([sys.executable, stapling_py,
                    "valida-solicitud",
                    "--client-hello", ruta_mala],
                   esperado=9)
    # ClientHello capturado de OpenSSL real.
    oyente = socket.socket()
    oyente.setsockopt(socket.SOL_SOCKET,
                      socket.SO_REUSEADDR, 1)
    oyente.bind(("127.0.0.1", 0))
    oyente.listen(1)
    oyente.settimeout(15)
    puerto = oyente.getsockname()[1]
    cliente = subprocess.Popen(
        ["openssl", "s_client", "-connect",
         f"127.0.0.1:{puerto}", "-status",
         "-servername", "localhost", "-tls1_3"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    try:
        conn, _dir = oyente.accept()
        conn.settimeout(15)
        registro = b""
        while len(registro) < 5 or len(registro) \
                < 5 + int.from_bytes(registro[3:5],
                                     "big"):
            trozo = conn.recv(65536)
            assert trozo, "s_client sin ClientHello"
            registro += trozo
        conn.close()
    finally:
        oyente.close()
        try:
            cliente.communicate(input="Q\n", timeout=5)
        except subprocess.TimeoutExpired:
            cliente.kill()
            cliente.wait(timeout=5)
    ch_real = rp("client-hello-openssl.bin")
    with open(ch_real, "wb") as f:
        f.write(registro)
    datos = corre_json(
        [sys.executable, stapling_py,
         "valida-solicitud", "--client-hello",
         ch_real])
    assert datos["sni"] == "localhost"
    # Handshake real TLS 1.3 con stapling de
    # emisora y de delegado: OpenSSL grapa el
    # mismo DER validado arriba.
    for nombre, resp in (("emisora", good_ca),
                         ("delegado", good_del)):
        sonda = socket.socket()
        sonda.bind(("127.0.0.1", 0))
        puerto = sonda.getsockname()[1]
        sonda.close()
        with open(rp("s-server.log"), "w",
                  encoding="utf-8") as log:
            servidor = subprocess.Popen(
                ["openssl", "s_server", "-accept",
                 str(puerto), "-cert", hoja, "-key",
                 rp("hoja.key"), "-CAfile", emisora,
                 "-status_file", resp, "-tls1_3",
                 "-naccept", "1", "-www"],
                stdout=log, stderr=subprocess.STDOUT)
            try:
                time.sleep(0.8)
                r = subprocess.run(
                    ["openssl", "s_client", "-connect",
                     f"127.0.0.1:{puerto}", "-status",
                     "-CAfile", emisora,
                     "-servername", "localhost",
                     "-verify_hostname", "localhost",
                     "-tls1_3"],
                    input="Q\n", capture_output=True,
                    text=True, timeout=30)
                salida = r.stdout + r.stderr
                assert r.returncode == 0, \
                    (nombre, salida[-500:])
                for marca in (
                        "OCSP Response Status: "
                        "successful",
                        "Cert Status: good",
                        "Verification: OK",
                        "TLSv1.3",
                        "Verify return code: 0 (ok)"):
                    assert marca in salida, \
                        (nombre, marca, salida[-500:])
            finally:
                try:
                    servidor.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    servidor.kill()
                    servidor.wait(timeout=5)
ms_stap = (time.perf_counter() - t0) * 1000
print(f"OCSP stapling TLS 1.3 v152: "
      f"status_request(5) en ClientHello propio "
      f"y capturado de OpenSSL s_client, "
      f"Certificate con grapada de emisora y de "
      f"delegado id-kp-OCSPSigning must-staple, "
      f"nonce exacta, handshake real s_server "
      f"-status_file + s_client -status TLS 1.3 "
      f"con el mismo DER, revoked/sin-EKU/ajeno/"
      f"alterada/vencida/sin-grapada/duplicada/"
      f"intermedia/contexto/truncado/basura y "
      f"v2/sin-1.3 exit 9, {ms_stap:.1f} ms; "
      f"C21 cumple solo medido, C13 sigue "
      f"no_cumple sin OCSP por red ni handshake "
      f"de signos")

# --- OCSP stapling en signos v153 ---
import hace_tls as ht
import statistics
PUERTO_OCSP = 18465
TERMUX = os.path.join(RAIZ, "prueba-termux")


def compila_x86(signos, destino):
    with open(destino, "w", encoding="utf-8") as f:
        f.write(signos)
    for herramienta in (os.path.join(EJ, "signos"),
                        os.path.join(EJ, "voidc-auto")):
        r = subprocess.run([herramienta, destino],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 0, herramienta
    os.chmod(destino, 0o755)
    return destino


def grafo_de(signos, td, nombre):
    ruta = os.path.join(td, nombre)
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(signos)
    r = subprocess.run([os.path.join(EJ, "signos"),
                        ruta], capture_output=True,
                       timeout=300)
    assert r.returncode == 0
    return open(ruta, "rb").read()


def numeros(texto):
    salida = []
    for x in texto.split():
        try:
            salida.append(int(x))
        except ValueError:
            pass
    return salida


def lanza_servidor(cmd, cwd, espera=0.3):
    proc = subprocess.Popen(
        cmd, cwd=cwd, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    time.sleep(espera)
    return proc


def recoge(proc, timeout=10):
    try:
        out = proc.communicate(timeout=timeout)[0]
        return proc.returncode, out
    except subprocess.TimeoutExpired:
        proc.kill()
        return None, proc.communicate()[0]


def pareja_ocsp(srv_cmd, dir_srv, cli_cmd, dir_cli,
                espera=0.3):
    proc = lanza_servidor(srv_cmd, dir_srv, espera)
    r = corre(cli_cmd, timeout=60, cwd=dir_cli)
    codigo, out = recoge(proc)
    return r, codigo, out


def dir_cliente_ocsp(td, rutas):
    dir_cli = os.path.join(td, "cli")
    os.makedirs(dir_cli, exist_ok=True)
    shutil.copy(rutas["crl_hoja"], os.path.join(
        dir_cli, "tls-crl-ocsp-hoja.der"))
    shutil.copy(rutas["crl_intermedia"],
                os.path.join(
                    dir_cli,
                    "tls-crl-ocsp-intermedia.der"))
    open(os.path.join(dir_cli,
                      "void-externa.revoca"),
         "w").close()
    return dir_cli


def dir_servidor_ocsp(td, rutas, respuesta):
    dir_srv = os.path.join(td, "srv")
    os.makedirs(dir_srv, exist_ok=True)
    destino = os.path.join(
        dir_srv, "tls-cadena-ocsp-clave-privada.pem")
    shutil.copy(rutas["clave"], destino)
    os.chmod(destino, 0o600)
    grapada = os.path.join(dir_srv, "tls-ocsp.der")
    if respuesta is None:
        if os.path.exists(grapada):
            os.remove(grapada)
    elif isinstance(respuesta, bytes):
        with open(grapada, "wb") as f:
            f.write(respuesta)
    else:
        shutil.copy(respuesta, grapada)
    return dir_srv


t0 = time.perf_counter()
if not PUBLICO:
    for nombre, fn in (
            ("tls-cliente", ht.construye),
            ("tls-servidor", ht.construye_servidor),
            ("tls-servidor6", ht.construye_servidor6),
            ("tls-cliente-rota", ht.construye_rota),
            ("tls-servidor-rota",
             ht.construye_servidor_rota),
            ("tls-cliente-doble", ht.construye_doble),
            ("tls-servidor-doble",
             ht.construye_servidor_doble),
            ("tls-cliente-cadena", ht.construye_cadena),
            ("tls-servidor-cadena",
             ht.construye_servidor_cadena),
            ("tls-cliente-cadena-crl",
             ht.construye_cadena_crl),
            ("tls-servidor-cadena-crl",
             ht.construye_servidor_cadena_crl),
            ("tls-cliente-ecdsa", ht.construye_ecdsa),
            ("tls-servidor-ecdsa",
             ht.construye_servidor_ecdsa),
            ("tls-cliente-cadena-ec",
             ht.construye_cadena_ec),
            ("tls-servidor-cadena-ec",
             ht.construye_servidor_cadena_ec),
            ("tls-cliente-ocsp", ht.construye_ocsp),
            ("tls-servidor-ocsp",
             ht.construye_servidor_ocsp)):
        assert (fn().signos() + "\n").encode() == open(
            os.path.join(ECO, nombre + ".signos"),
            "rb").read(), nombre
    print("programas TLS viejos byte a byte "
          "identicos; signos OCSP regeneran "
          "exactos")

# Pareja de catalogo + bench (solo operador:
# la privada de la hoja no viaja en publico).
tiempos_ocsp = []
if not PUBLICO:
    rutas_cat = {
        "clave": os.path.join(
            ECO, "tls-cadena-ocsp-clave-privada.pem"),
        "crl_hoja": os.path.join(
            ECO, "tls-crl-ocsp-hoja.der"),
        "crl_intermedia": os.path.join(
            ECO, "tls-crl-ocsp-intermedia.der"),
        "ocsp": os.path.join(ECO, "tls-ocsp.der"),
        "ocsp_delegado": os.path.join(
            ECO, "tls-ocsp-delegado.der"),
    }
    with tempfile.TemporaryDirectory() as td:
        dir_cli = dir_cliente_ocsp(td, rutas_cat)
        for nombre in ("ocsp", "ocsp_delegado"):
            dir_srv = dir_servidor_ocsp(
                td, rutas_cat, rutas_cat[nombre])
            for _ in range(3 if nombre == "ocsp"
                           else 2):
                t_ini = time.perf_counter()
                r, codigo, out = pareja_ocsp(
                    [os.path.join(
                        ECO, "tls-servidor-ocsp")],
                    dir_srv,
                    [os.path.join(
                        ECO, "tls-cliente-ocsp")],
                    dir_cli)
                tiempos_ocsp.append(
                    (time.perf_counter() - t_ini)
                    * 1000)
                assert r.returncode == 0, r.stdout
                assert numeros(r.stdout)[:2] == [1, 4]
                assert codigo == 0, out
                assert numeros(out) == [
                    PUERTO_OCSP, 1, 4], out
    print("pareja de catalogo OCSP: eco 4 B con "
          "grapada de emisora y de delegado")

# Cadena fresca con privadas de prueba en
# temporal pa' firmar variantes; nunca salen
# del temporal.
with tempfile.TemporaryDirectory() as td:
    dir_cadena = os.path.join(td, "cadena")
    os.makedirs(dir_cadena)
    privadas = os.path.join(td, "privadas")
    datos, rutas = ht.genera_cadena_ocsp_en(
        dir_cadena, privadas_dir=privadas)
    cli = compila_x86(
        ht.construye_ocsp(
            datos_cadena_ocsp=datos).signos() + "\n",
        os.path.join(td, "cliente-ocsp"))
    srv = compila_x86(
        ht.construye_servidor_ocsp(
            datos_cadena_ocsp=datos).signos() + "\n",
        os.path.join(td, "servidor-ocsp"))
    dir_cli = dir_cliente_ocsp(td, rutas)

    def espera_eco(respuesta, que):
        dir_srv = dir_servidor_ocsp(
            td, rutas, respuesta)
        r, codigo, out = pareja_ocsp(
            [srv], dir_srv, [cli], dir_cli)
        assert r.returncode == 0, (que, r.stdout)
        assert numeros(r.stdout)[:2] == [1, 4], que
        assert codigo == 0, (que, out)
        assert numeros(out) == [PUERTO_OCSP, 1, 4]

    def espera_2020(respuesta, que, servidor=None):
        dir_srv = dir_servidor_ocsp(
            td, rutas, respuesta)
        r, codigo, out = pareja_ocsp(
            [servidor or srv], dir_srv, [cli],
            dir_cli)
        assert r.returncode == 9, (que, r.stdout)
        assert numeros(r.stdout) == [0, 2020], (
            que, r.stdout)

    espera_eco(rutas["ocsp"], "emisora fresca")
    espera_eco(rutas["ocsp_delegado"],
               "delegado fresco")

    def openssl(*args):
        r = subprocess.run(
            ["openssl", *args], capture_output=True,
            text=True, timeout=120)
        assert r.returncode == 0, (
            args, r.stdout[-300:], r.stderr[-300:])
        return r

    def ruta_priv(nombre):
        return os.path.join(privadas, nombre)

    expira = (datetime.datetime.now(
        datetime.timezone.utc)
        + datetime.timedelta(days=825)
        ).strftime("%y%m%d%H%M%SZ")
    ahora_txt = datetime.datetime.now(
        datetime.timezone.utc).strftime(
            "%y%m%d%H%M%SZ")

    def responde(nombre, indice_lineas,
                 signer="inter.pem",
                 signer_key="inter-key.pem",
                 req="ocsp.req", extra=()):
        indice = os.path.join(td, nombre + ".index")
        with open(indice, "w", encoding="utf-8") as f:
            f.write(indice_lineas)
        salida = os.path.join(td, nombre + ".der")
        openssl("ocsp", "-index", indice, "-CA",
                ruta_priv("inter.pem"), "-rsigner",
                ruta_priv(signer), "-rkey",
                ruta_priv(signer_key), "-reqin",
                ruta_priv(req), "-respout", salida,
                "-ndays", "730", *extra)
        return salida

    indice_ok = open(ruta_priv("interca.index"),
                     encoding="utf-8").read()
    # Revoked y unknown firmados por la emisora.
    espera_2020(responde(
        "revoked",
        f"R\t{expira}\t{ahora_txt},1\t1000\t"
        "unknown\t/CN=void.local\n",
        extra=("-resp_no_certs",)), "revoked")
    espera_2020(responde(
        "unknown", "",
        extra=("-resp_no_certs",)), "unknown")
    # Alterada: un byte de la firma.
    alterada = bytearray(open(
        rutas["ocsp"], "rb").read())
    alterada[-1] ^= 1
    espera_2020(bytes(alterada), "alterada")
    # Otra hoja: CertID serial ajeno firmado
    # por la misma emisora.
    openssl("req", "-newkey", "rsa:2048",
            "-keyout", os.path.join(td, "hoja2.key"),
            "-out", os.path.join(td, "hoja2.csr"),
            "-nodes", "-subj", "/CN=void.local")
    openssl("x509", "-req", "-in",
            os.path.join(td, "hoja2.csr"), "-CA",
            ruta_priv("inter.pem"), "-CAkey",
            ruta_priv("inter-key.pem"),
            "-set_serial", "4098", "-out",
            os.path.join(td, "hoja2.pem"),
            "-days", "825", "-sha256")
    openssl("ocsp", "-issuer",
            ruta_priv("inter.pem"), "-cert",
            os.path.join(td, "hoja2.pem"),
            "-reqout", os.path.join(td, "hoja2.req"),
            "-no_nonce")
    shutil.copy(os.path.join(td, "hoja2.req"),
                ruta_priv("hoja2.req"))
    espera_2020(responde(
        "otra-hoja",
        f"V\t{expira}\t\t1002\tunknown\t"
        "/CN=void.local\n", req="hoja2.req",
        extra=("-resp_no_certs",)), "otra hoja")
    # Otra emisora: respuesta de otra cadena.
    dir_otra = os.path.join(td, "otra")
    os.makedirs(dir_otra)
    _datos_otra, rutas_otra = \
        ht.genera_cadena_ocsp_en(dir_otra)
    espera_2020(rutas_otra["ocsp"], "otra emisora")
    espera_2020(rutas_otra["ocsp_delegado"],
                "delegado de otra cadena")
    # Delegado sin EKU OCSP Signing.
    openssl("req", "-newkey", "rsa:2048",
            "-keyout", os.path.join(td, "sineku.key"),
            "-out", os.path.join(td, "sineku.csr"),
            "-nodes", "-subj", "/CN=void-sin-eku")
    ext_sineku = os.path.join(td, "sineku.ext")
    with open(ext_sineku, "w", encoding="utf-8") as f:
        f.write("basicConstraints=critical,"
                "CA:FALSE\nkeyUsage=critical,"
                "digitalSignature\n")
    openssl("x509", "-req", "-in",
            os.path.join(td, "sineku.csr"), "-CA",
            ruta_priv("inter.pem"), "-CAkey",
            ruta_priv("inter-key.pem"),
            "-set_serial", "8194", "-out",
            os.path.join(td, "sineku.pem"),
            "-days", "825", "-sha256",
            "-extfile", ext_sineku)
    shutil.copy(os.path.join(td, "sineku.pem"),
                ruta_priv("sineku.pem"))
    shutil.copy(os.path.join(td, "sineku.key"),
                ruta_priv("sineku-key.pem"))
    espera_2020(responde(
        "sin-eku", indice_ok, signer="sineku.pem",
        signer_key="sineku-key.pem"),
        "delegado sin EKU")
    # Delegado con EKU pero de otra CA (raiz).
    openssl("req", "-newkey", "rsa:2048",
            "-keyout", os.path.join(td, "ajeno.key"),
            "-out", os.path.join(td, "ajeno.csr"),
            "-nodes", "-subj", "/CN=void-ajeno")
    ext_ajeno = os.path.join(td, "ajeno.ext")
    with open(ext_ajeno, "w", encoding="utf-8") as f:
        f.write("basicConstraints=critical,"
                "CA:FALSE\nkeyUsage=critical,"
                "digitalSignature\n"
                "extendedKeyUsage=critical,"
                "OCSPSigning\n"
                "1.3.6.1.5.5.7.48.1.5=DER:05:00\n")
    openssl("x509", "-req", "-in",
            os.path.join(td, "ajeno.csr"), "-CA",
            ruta_priv("raiz.pem"), "-CAkey",
            ruta_priv("raiz-key.pem"),
            "-set_serial", "8195", "-out",
            os.path.join(td, "ajeno.pem"),
            "-days", "825", "-sha256",
            "-extfile", ext_ajeno)
    shutil.copy(os.path.join(td, "ajeno.pem"),
                ruta_priv("ajeno.pem"))
    shutil.copy(os.path.join(td, "ajeno.key"),
                ruta_priv("ajeno-key.pem"))
    espera_2020(responde(
        "ajeno", indice_ok, signer="ajeno.pem",
        signer_key="ajeno-key.pem"),
        "delegado de otra CA")
    # CertID SHA-256 y responderID byKey: ok.
    openssl("ocsp", "-issuer",
            ruta_priv("inter.pem"), "-sha256",
            "-cert", ruta_priv("hoja.pem"),
            "-reqout", ruta_priv("ocsp256.req"),
            "-no_nonce")
    espera_eco(responde(
        "sha256", indice_ok, req="ocsp256.req",
        extra=("-resp_no_certs",)),
        "CertID SHA-256")
    espera_eco(responde(
        "bykey", indice_ok,
        extra=("-resp_no_certs", "-resp_key_id")),
        "responderID byKey")
    # Nonce no pedido en la respuesta: 2020.
    openssl("ocsp", "-issuer",
            ruta_priv("inter.pem"), "-cert",
            ruta_priv("hoja.pem"), "-reqout",
            ruta_priv("nonce.req"))
    espera_2020(responde(
        "nonce", indice_ok, req="nonce.req",
        extra=("-resp_no_certs",)),
        "nonce no pedido")
    # Vencida y futura: tiempos parcheados al
    # mismo largo y TBS refirmado con la
    # privada de la emisora de la prueba.
    def refirma_tiempos(nombre, dias):
        der = bytearray(open(
            rutas["ocsp"], "rb").read())
        # GeneralizedTime YYYYMMDDHHMMSSZ en el
        # TBS: producedAt, thisUpdate, nextUpdate.
        import re as _re
        marcas = [m for m in _re.finditer(
            rb"\d{14}Z", bytes(der))]
        assert len(marcas) == 3, len(marcas)
        base = datetime.datetime.now(
            datetime.timezone.utc) \
            + datetime.timedelta(days=dias)
        for i, m in enumerate(marcas):
            cuando = base + datetime.timedelta(
                days=730 if i == 2 else 0)
            der[m.start():m.end()] = cuando.strftime(
                "%Y%m%d%H%M%SZ").encode()
        # TBS = primer SEQ dentro de Basic; se
        # localiza con el parser DER de tls/ocsp.
        sys.path.insert(0, os.path.join(RAIZ,
                                        "tls"))
        import ocsp as _ocsp
        resp = _ocsp.parse_exacto(bytes(der),
                                  "respuesta")
        bytes_resp = _ocsp.seq(
            _ocsp.parse_exacto(
                _ocsp.seq(resp, "respuesta")[1]
                .contenido, "responseBytes"),
            "responseBytes")
        basic = _ocsp.parse_exacto(
            bytes_resp[1].contenido, "basic")
        tbs_der = _ocsp.seq(basic, "basic")[0].crudo
        ruta_tbs = os.path.join(td, nombre + ".tbs")
        with open(ruta_tbs, "wb") as f:
            f.write(tbs_der)
        ruta_firma = os.path.join(
            td, nombre + ".firma")
        openssl("dgst", "-sha256", "-sign",
                ruta_priv("inter-key.pem"),
                "-out", ruta_firma, ruta_tbs)
        firma = open(ruta_firma, "rb").read()
        assert len(firma) == 256
        # La firma vieja son los ultimos 256 B
        # (sin certs en la respuesta emisora).
        der[-256:] = firma
        salida = os.path.join(td, nombre + ".der")
        with open(salida, "wb") as f:
            f.write(der)
        return salida

    espera_2020(refirma_tiempos("vencida", -800),
                "vencida")
    espera_2020(refirma_tiempos("futura", 2),
                "futura")
    # Modos de servidor malo solo pa' prueba:
    # sin grapada, duplicada y en intermedia.
    for modo in ("sin", "duplicada",
                 "intermedia"):
        srv_malo = compila_x86(
            ht.construye_servidor_ocsp(
                datos_cadena_ocsp=datos,
                ocsp_modo=modo).signos() + "\n",
            os.path.join(td, "servidor-" + modo))
        espera_2020(rutas["ocsp"], "modo " + modo,
                    servidor=srv_malo)
    # Servidor sin tls-ocsp.der: 2020 sin
    # escuchar (sale solo, sin cliente).
    dir_srv = dir_servidor_ocsp(td, rutas, None)
    r = corre([srv], timeout=30, cwd=dir_srv)
    assert r.returncode == 9, r.stdout
    assert numeros(r.stdout) == [0, 2020], r.stdout
    # Interop: s_client -status contra void.
    dir_srv = dir_servidor_ocsp(
        td, rutas, rutas["ocsp_delegado"])
    proc = lanza_servidor([srv], dir_srv)
    r = subprocess.run(
        ["openssl", "s_client", "-connect",
         f"127.0.0.1:{PUERTO_OCSP}",
         "-servername", "void.local", "-alpn",
         "void/1", "-CAfile", rutas["raiz"],
         "-verify_hostname", "void.local",
         "-verify_return_error", "-status",
         "-tls1_3", "-ciphersuites",
         "TLS_CHACHA20_POLY1305_SHA256",
         "-groups", "X25519"],
        input="void", capture_output=True,
        text=True, timeout=60)
    codigo, out = recoge(proc)
    assert r.returncode == 0, r.stdout[-1000:]
    assert "Verification: OK" in r.stdout
    assert "OCSP Response Status: successful" \
        in r.stdout
    assert codigo == 0, out
    # Interop: cliente void contra s_server
    # -status_file (emisora y delegado).
    cadena_pem = os.path.join(
        td, "cadena-inter-raiz.pem")
    with open(cadena_pem, "wb") as f:
        for clave in ("intermedia", "raiz"):
            f.write(open(rutas[clave], "rb").read())
    for nombre in ("ocsp", "ocsp_delegado"):
        proc = subprocess.Popen(
            ["openssl", "s_server", "-accept",
             f"127.0.0.1:{PUERTO_OCSP}", "-cert",
             rutas["hoja"], "-cert_chain",
             cadena_pem, "-key", rutas["clave"],
             "-status_file", rutas[nombre],
             "-alpn", "void/1", "-tls1_3",
             "-ciphersuites",
             "TLS_CHACHA20_POLY1305_SHA256",
             "-groups", "X25519", "-sigalgs",
             "rsa_pss_rsae_sha256"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        time.sleep(0.3)
        try:
            proc.stdin.write("void")
            proc.stdin.flush()
        except BrokenPipeError:
            pass
        r = corre([cli], timeout=60, cwd=dir_cli)
        time.sleep(0.2)
        proc.kill()
        out = proc.communicate()[0]
        assert r.returncode == 0, (nombre, r.stdout)
        assert numeros(r.stdout)[:2] == [1, 4]
        assert "ALPN protocols selected: void/1" \
            in out, out[-500:]
    # ARM simulador cruzado con cadena fresca.
    cli_arm = os.path.join(td, "cliente-arm64")
    srv_arm = os.path.join(td, "servidor-arm64")
    with open(cli_arm, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            ht.construye_ocsp(
                datos_cadena_ocsp=datos).signos()
            + "\n", td, "cli-ocsp.grafo")))
    with open(srv_arm, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            ht.construye_servidor_ocsp(
                datos_cadena_ocsp=datos).signos()
            + "\n", td, "srv-ocsp.grafo")))
    os.chmod(cli_arm, 0o755)
    os.chmod(srv_arm, 0o755)
    dir_srv = dir_servidor_ocsp(
        td, rutas, rutas["ocsp"])
    r, codigo, out = pareja_ocsp(
        [SIM, srv_arm], dir_srv, [cli], dir_cli,
        espera=3.0)
    assert r.returncode == 0, r.stdout
    assert numeros(r.stdout)[:2] == [1, 4]
    assert codigo == 0, out
    assert numeros(out)[:3] == [PUERTO_OCSP, 1, 4]
    r, codigo, out = pareja_ocsp(
        [srv], dir_srv, [SIM, cli_arm], dir_cli)
    assert r.returncode == 0, r.stdout
    assert numeros(r.stdout)[:2] == [1, 4]
    assert codigo == 0 and numeros(out) == [
        PUERTO_OCSP, 1, 4], out

# Recompilado x86 y ARM de catalogo:
# gen0 == gen1 == oraculo == eco ==
# prueba-termux byte a byte.
with tempfile.TemporaryDirectory() as td:
    for nombre, fn in (
            ("tls-cliente-ocsp", ht.construye_ocsp),
            ("tls-servidor-ocsp",
             ht.construye_servidor_ocsp)):
        signos = open(os.path.join(
            ECO, nombre + ".signos"),
            encoding="utf-8").read()
        if not PUBLICO:
            assert signos == fn().signos() + "\n"
        recompilado = compila_x86(
            signos, os.path.join(td, nombre + "-x86"))
        assert open(recompilado, "rb").read() == \
            open(os.path.join(ECO, nombre),
                 "rb").read(), nombre
        grafo = grafo_de(signos, td,
                         nombre + ".grafo")
        oraculo = hv.compila_oraculo(grafo)
        assert oraculo
        assert oraculo == open(os.path.join(
            ECO, nombre + "-arm64"), "rb").read()
        assert oraculo == open(os.path.join(
            TERMUX, nombre + "-arm64"),
            "rb").read()
        r0 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm64")],
            input=grafo, capture_output=True,
            timeout=600)
        assert r0.returncode == 0
        assert r0.stdout == oraculo, nombre
        ruta_gen1 = os.path.join(td, nombre + "-gen1")
        with open(ruta_gen1, "wb") as f:
            f.write(grafo)
        r1 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm"),
             ruta_gen1], capture_output=True,
            timeout=600)
        assert r1.returncode == 0, nombre
        assert open(ruta_gen1, "rb").read() == \
            oraculo, nombre
        print(f"{nombre}: x86 "
              f"{os.path.getsize(os.path.join(ECO, nombre))} "
              f"B recompilado byte a byte; ARM "
              f"{len(oraculo)} B gen0 == gen1 == "
              "oraculo == eco == prueba-termux")

ms_ocsp_signos = (time.perf_counter() - t0) * 1000
bench_ocsp = (
    f"bench pareja catalogo mediana "
    f"{statistics.median(tiempos_ocsp):.1f} ms "
    "proceso a proceso con espera 0.3 s"
    if tiempos_ocsp else
    "sin bench de catalogo en --publico")
print(f"OCSP en signos v153: pareja fresca "
      f"emisora/delegado eco 4 B, CertID "
      f"SHA-256 y byKey ok, revoked/unknown/"
      f"alterada/otra-hoja/otra-emisora/"
      f"sin-EKU/delegado-ajeno/nonce/"
      f"vencida/futura/sin/duplicada/"
      f"intermedia 2020 sin aplicacion, "
      f"servidor sin grapada 2020 sin "
      f"escuchar, interop OpenSSL ambas "
      f"direcciones, ARM simulador cruzado, "
      f"{bench_ocsp}, {ms_ocsp_signos:.1f} ms "
      f"seccion entera; C22 cumple solo "
      f"medido, C13 sigue no_cumple")

# --- OCSP por red v154 contra OpenSSL real ---
t0 = time.perf_counter()
red_py = os.path.join(RAIZ, "tls", "ocsp_red.py")
sys.path.insert(0, os.path.join(RAIZ, "tls"))
import ocsp as ocsp_mod
with tempfile.TemporaryDirectory() as td:
    def rp(nombre):
        return os.path.join(td, nombre)

    def escribe(nombre, texto):
        with open(rp(nombre), "w",
                  encoding="utf-8") as f:
            f.write(texto)
        return rp(nombre)

    def openssl(*args):
        r = corre(["openssl", *args], timeout=120)
        assert r.returncode == 0, \
            (r.stdout + r.stderr)[-500:]
        return r

    sonda = socket.socket()
    sonda.bind(("127.0.0.1", 0))
    puerto = sonda.getsockname()[1]
    sonda.close()
    url = f"http://127.0.0.1:{puerto}/ocsp"
    expira = (datetime.datetime.now(
        datetime.timezone.utc)
        + datetime.timedelta(days=30)
        ).strftime("%y%m%d%H%M%SZ")

    def haz_ca(prefijo, tipo, aia=True):
        clave = (["rsa:2048"] if tipo == "rsa"
                 else ["ec", "-pkeyopt",
                       "ec_paramgen_curve:P-256"])
        openssl(
            "req", "-x509", "-newkey", *clave,
            "-keyout", rp(prefijo + "-ca.key"),
            "-out", rp(prefijo + "-ca.pem"),
            "-days", "30", "-nodes", "-subj",
            f"/CN=void-red-{prefijo}-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,"
            "cRLSign")
        openssl(
            "req", "-newkey", *clave, "-keyout",
            rp(prefijo + "-hoja.key"), "-out",
            rp(prefijo + "-hoja.csr"), "-nodes",
            "-subj", "/CN=void.local")
        extra = []
        if aia:
            extra = ["-extfile", escribe(
                prefijo + "-hoja.ext",
                "authorityInfoAccess=OCSP;"
                f"URI:{url}\n")]
        openssl(
            "x509", "-req", "-in",
            rp(prefijo + "-hoja.csr"), "-CA",
            rp(prefijo + "-ca.pem"), "-CAkey",
            rp(prefijo + "-ca.key"),
            "-set_serial", "4097", "-out",
            rp(prefijo + "-hoja.pem"), "-days",
            "30", "-sha256", *extra)

    haz_ca("rsa", "rsa")
    haz_ca("ec", "ec")
    haz_ca("otra", "rsa", aia=False)
    hoja, emisora = rp("rsa-hoja.pem"), \
        rp("rsa-ca.pem")

    def haz_delegado(nombre, ca, ca_key,
                     con_eku=True):
        openssl(
            "req", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-keyout", rp(nombre + ".key"),
            "-out", rp(nombre + ".csr"),
            "-nodes", "-subj", f"/CN=void-{nombre}")
        ext = ("extendedKeyUsage=critical,"
               "OCSPSigning\n"
               "1.3.6.1.5.5.7.48.1.5=DER:05:00\n"
               if con_eku else "")
        ext += ("basicConstraints=critical,"
                "CA:FALSE\n"
                "keyUsage=critical,"
                "digitalSignature\n")
        openssl(
            "x509", "-req", "-in",
            rp(nombre + ".csr"), "-CA", ca,
            "-CAkey", ca_key, "-set_serial",
            "8193", "-out", rp(nombre + ".pem"),
            "-days", "30", "-sha256", "-extfile",
            escribe(nombre + ".ext", ext))

    haz_delegado("delegado", emisora,
                 rp("rsa-ca.key"))
    haz_delegado("sin-eku", emisora,
                 rp("rsa-ca.key"), con_eku=False)
    haz_delegado("ajeno", rp("otra-ca.pem"),
                 rp("otra-ca.key"))

    def indice(estado):
        if estado == "V":
            linea = (f"V\t{expira}\t\t1001\t"
                     "unknown\t/CN=void.local\n")
        elif estado == "R":
            rev = datetime.datetime.now(
                datetime.timezone.utc).strftime(
                    "%y%m%d%H%M%SZ")
            linea = (f"R\t{expira}\t{rev},1\t"
                     "1001\tunknown\t"
                     "/CN=void.local\n")
        else:
            linea = ""
        return escribe("index.txt", linea)

    def consulta(hoja_q=None, emisora_q=None,
                 *extra, esperado=0):
        r = corre(
            [sys.executable, red_py, "consulta",
             "--hoja", hoja_q or hoja,
             "--emisora", emisora_q or emisora,
             *extra], timeout=60)
        assert r.returncode == esperado, \
            (r.stdout + r.stderr)[-500:]
        return json.loads(r.stdout)

    def responder(estado, signer, signer_key,
                  nrequest, consultas, ca=None):
        log = open(rp("responder.log"), "w",
                   encoding="utf-8")
        proc = subprocess.Popen(
            ["openssl", "ocsp", "-port",
             str(puerto), "-index", indice(estado),
             "-CA", ca or emisora, "-rsigner",
             signer, "-rkey", signer_key,
             "-ndays", "1", "-nrequest",
             str(nrequest)],
            stdout=log, stderr=subprocess.STDOUT)
        try:
            time.sleep(0.5)
            assert proc.poll() is None, \
                "responder OpenSSL no arranco"
            consultas()
        finally:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            log.close()

    nonce_fija = "00112233445566778899aabbccddeeff"
    guardada = rp("resp-red.der")

    def buenas():
        datos = consulta(
            None, None, "--desde-aia",
            "--exige-good", "--nonce-hex",
            nonce_fija, "--guarda-peticion",
            rp("req-red.der"),
            "--guarda-respuesta", guardada)
        assert datos["estado"] == "good"
        assert datos["firmante"] == "emisora"
        assert datos["nonce"] == nonce_fija
        assert datos["red"]["ip"] == "127.0.0.1"
        assert datos["red"]["url"] == url
        # La peticion DER construida aqui se
        # parsea estricta y trae CertID y
        # nonce exactos contra hoja+emisora.
        pet = open(rp("req-red.der"), "rb").read()
        assert len(pet) == datos["red"][
            "bytes_peticion"]
        raiz = ocsp_mod.parse_exacto(
            pet, "OCSPRequest")
        tbs = ocsp_mod.seq(
            ocsp_mod.seq(raiz, "OCSPRequest")[0],
            "TBSRequest")
        lista = ocsp_mod.seq(tbs[0], "requestList")
        assert len(lista) == 1
        cert_id = ocsp_mod.seq(
            ocsp_mod.seq(lista[0], "Request")[0],
            "CertID")
        hoja_c = ocsp_mod.parse_cert(
            ocsp_mod.lee_pem_o_der(hoja, "hoja"),
            "hoja")
        emi_c = ocsp_mod.parse_cert(
            ocsp_mod.lee_pem_o_der(
                emisora, "emisora"), "emisora")
        assert ocsp_mod.octetos(cert_id[1], "n") \
            == hashlib.sha256(
                emi_c["sujeto_crudo"]).digest()
        assert ocsp_mod.octetos(cert_id[2], "k") \
            == hashlib.sha256(
                emi_c["clave_bits"]).digest()
        assert ocsp_mod.entero(cert_id[3], "s") \
            == hoja_c["serial"]
        assert tbs[1].es(2, True, 2)
        # OpenSSL tambien acepta esa peticion
        # DER fuera de HTTP y responde con la
        # misma nonce: interop del DER, no
        # solo del transporte.
        openssl(
            "ocsp", "-index", indice("V"), "-CA",
            emisora, "-rsigner", emisora,
            "-rkey", rp("rsa-ca.key"), "-reqin",
            rp("req-red.der"), "-respout",
            rp("resp-offline.der"), "-ndays", "1")
        r = corre([sys.executable,
                   os.path.join(RAIZ, "tls",
                                "ocsp.py"),
                   "verifica", "--respuesta",
                   rp("resp-offline.der"),
                   "--hoja", hoja, "--emisora",
                   emisora, "--exige-good",
                   "--nonce-hex", nonce_fija])
        assert r.returncode == 0, r.stdout
        datos = consulta(
            None, None, "--url", url, "--hash",
            "sha1", "--exige-good")
        assert datos["hash_certid"] == "sha1"
        assert len(datos["nonce"]) == 32
        datos = consulta(
            None, None, "--url", url,
            "--sin-nonce", "--exige-good")
        assert datos["nonce"] is None
        consulta(None, None, "--url", url,
                 "--ahora",
                 str(int(time.time()) + 3 * 86400),
                 esperado=9)
        consulta(None, None, "--url", url,
                 "--ahora",
                 str(int(time.time()) - 3600),
                 esperado=9)
    responder("V", emisora, rp("rsa-ca.key"), 5,
              buenas)

    def ec_buena():
        datos = consulta(
            rp("ec-hoja.pem"), rp("ec-ca.pem"),
            "--desde-aia", "--exige-good")
        assert datos["estado"] == "good"
        assert datos["algoritmo_firma"] == \
            "ecdsa-with-SHA256"
    responder("V", rp("ec-ca.pem"),
              rp("ec-ca.key"), 1, ec_buena,
              ca=rp("ec-ca.pem"))

    def revocada():
        datos = consulta(None, None, "--desde-aia")
        assert datos["estado"] == "revoked"
        assert datos["firmante"] == "delegado"
        datos = consulta(None, None, "--desde-aia",
                         "--exige-good",
                         esperado=9)
        assert datos["estado"] == "revoked"
    responder("R", rp("delegado.pem"),
              rp("delegado.key"), 2, revocada)

    def desconocida():
        datos = consulta(None, None, "--desde-aia",
                         "--exige-good",
                         esperado=9)
        assert datos["estado"] == "unknown"
    responder("", emisora, rp("rsa-ca.key"), 1,
              desconocida)

    for nombre in ("sin-eku", "ajeno"):
        def veto(nombre=nombre):
            consulta(None, None, "--desde-aia",
                     "--exige-good", esperado=9)
        responder("V", rp(nombre + ".pem"),
                  rp(nombre + ".key"), 1, veto)

    # Vetos sin mandar o sin responder:
    # https, userinfo, fragmento, hash
    # ajeno, AIA ausente, emisora ajena
    # (no manda: el error es de emisora, no
    # de conexion) y puerto cerrado.
    consulta(None, None, "--url",
             f"https://127.0.0.1:{puerto}/ocsp",
             esperado=9)
    consulta(None, None, "--url",
             f"http://x@127.0.0.1:{puerto}/ocsp",
             esperado=9)
    consulta(None, None, "--url",
             url + "#frag", esperado=9)
    consulta(None, None, "--url", url,
             "--hash", "sha384", esperado=9)
    datos = consulta(rp("otra-hoja.pem"),
                     rp("otra-ca.pem"),
                     "--desde-aia", esperado=9)
    assert "Authority Information Access" \
        in datos["error"]
    datos = consulta(None, rp("otra-ca.pem"),
                     "--url", url, esperado=9)
    assert "no nombra a esta emisora" \
        in datos["error"]
    sonda = socket.socket()
    sonda.bind(("127.0.0.1", 0))
    cerrado = sonda.getsockname()[1]
    sonda.close()
    consulta(None, None, "--url",
             f"http://127.0.0.1:{cerrado}/ocsp",
             "--timeout-seg", "2", esperado=9)
    r = corre([sys.executable, red_py, "consulta",
               "--hoja", hoja], timeout=60)
    assert r.returncode == 2, r.stdout

    # HTTP crudo controlado en loopback.
    cuerpo = open(guardada, "rb").read()

    def sirve(respuesta_http, *extra,
              esperado=0, duerme=0):
        oyente = socket.socket()
        oyente.setsockopt(socket.SOL_SOCKET,
                          socket.SO_REUSEADDR, 1)
        oyente.bind(("127.0.0.1", 0))
        oyente.listen(1)
        oyente.settimeout(15)
        p = oyente.getsockname()[1]
        proc = subprocess.Popen(
            [sys.executable, red_py, "consulta",
             "--hoja", hoja, "--emisora", emisora,
             "--url", f"http://127.0.0.1:{p}/ocsp",
             *extra],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        try:
            conn, _dir = oyente.accept()
            with conn:
                conn.settimeout(15)
                datos_req = b""
                while b"\r\n\r\n" not in datos_req:
                    trozo = conn.recv(65536)
                    assert trozo
                    datos_req += trozo
                cab, resto = datos_req.split(
                    b"\r\n\r\n", 1)
                assert cab.startswith(
                    b"POST /ocsp HTTP/1.1")
                assert b"Content-Type: " \
                    b"application/ocsp-request" in cab
                largo = int([
                    l for l in cab.split(b"\r\n")
                    if l.lower().startswith(
                        b"content-length:")
                ][0].split(b":", 1)[1])
                while len(resto) < largo:
                    resto += conn.recv(65536)
                assert len(resto) == largo
                if duerme:
                    time.sleep(duerme)
                else:
                    conn.sendall(respuesta_http)
            salida = proc.communicate(timeout=15)[0]
        finally:
            oyente.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        assert proc.returncode == esperado, salida
        return json.loads(salida)

    chunked = (
        b"HTTP/1.1 200 OK\r\nContent-Type: "
        b"application/ocsp-response\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Connection: close\r\n\r\n"
        + format(len(cuerpo), "x").encode()
        + b"\r\n" + cuerpo + b"\r\n0\r\n\r\n")
    datos = sirve(chunked, "--exige-good",
                  "--nonce-hex", nonce_fija)
    assert datos["estado"] == "good"
    sirve(chunked, "--nonce-hex",
          "ffeeddccbbaa99887766554433221100",
          esperado=9)
    alterada = bytearray(cuerpo)
    alterada[-1] ^= 1
    no_guardada = rp("no-guardada.der")
    sirve(b"HTTP/1.1 200 OK\r\nContent-Type: "
          b"application/ocsp-response\r\n"
          b"Content-Length: "
          + str(len(alterada)).encode()
          + b"\r\nConnection: close\r\n\r\n"
          + bytes(alterada),
          "--nonce-hex", nonce_fija,
          "--guarda-respuesta", no_guardada,
          esperado=9)
    assert not os.path.exists(no_guardada)
    sirve(b"HTTP/1.1 302 Found\r\n"
          b"Location: http://127.0.0.1/otro\r\n"
          b"Content-Length: 0\r\n\r\n",
          esperado=9)
    sirve(b"HTTP/1.1 200 OK\r\nContent-Type: "
          b"text/plain\r\nContent-Length: "
          + str(len(cuerpo)).encode()
          + b"\r\n\r\n" + cuerpo,
          "--nonce-hex", nonce_fija, esperado=9)
    sirve(b"HTTP/1.1 200 OK\r\nContent-Type: "
          b"application/ocsp-response\r\n"
          b"Content-Length: "
          + str(len(cuerpo)).encode()
          + b"\r\n\r\n" + cuerpo + b"X",
          "--nonce-hex", nonce_fija, esperado=9)
    # Sin Content-Length ni chunked, y
    # cuerpo que pasa el tope: 9.
    sirve(b"HTTP/1.1 200 OK\r\nContent-Type: "
          b"application/ocsp-response\r\n"
          b"Connection: close\r\n\r\n" + cuerpo,
          "--nonce-hex", nonce_fija, esperado=9)
    sirve(b"HTTP/1.1 200 OK\r\nContent-Type: "
          b"application/ocsp-response\r\n"
          b"Content-Length: 999999\r\n\r\n",
          "--max-respuesta-bytes", "1024",
          esperado=9)
    # Plazo duro: responder que calla.
    sirve(b"", "--timeout-seg", "1",
          esperado=9, duerme=2)
ms_red = (time.perf_counter() - t0) * 1000
print(f"OCSP por red v154: peticion DER con "
      f"nonce por HTTP POST a 127.0.0.1 "
      f"contra responder OpenSSL real, AIA "
      f"y URL, CertID SHA-256/SHA-1, "
      f"emisora RSA y EC y delegado "
      f"id-kp-OCSPSigning, "
      f"good/revoked/unknown, DER aceptado "
      f"por OpenSSL fuera de HTTP, chunked "
      f"estricto, vetos sin-EKU/ajeno/"
      f"vencida/futura/https/userinfo/"
      f"fragmento/hash/AIA/emisora-ajena/"
      f"cerrado/redireccion/content-type/"
      f"basura/sin-largo/tope/plazo/firma/"
      f"nonce exit 9, {ms_red:.1f} ms "
      f"seccion entera; C23 cumple solo "
      f"medido, C13 sigue no_cumple sin "
      f"TLS general, "
      f"CRL por red medida aparte v155")


# --- CRL por red v155 contra OpenSSL real ---
t0 = time.perf_counter()
crl_red_py = os.path.join(RAIZ, "tls", "crl_red.py")
with tempfile.TemporaryDirectory() as td:
    def rp(n):
        return os.path.join(td, n)

    def esc(n, texto):
        with open(rp(n), "w", encoding="utf-8") as f:
            f.write(texto)
        return rp(n)

    def ossl(*args):
        r = corre(["openssl", *args], timeout=120)
        assert r.returncode == 0, (r.stdout + r.stderr)[-500:]

    sonda = socket.socket()
    sonda.bind(("127.0.0.1", 0))
    puerto_cdp = sonda.getsockname()[1]
    sonda.close()
    url_cdp = f"http://127.0.0.1:{puerto_cdp}/crl.der"
    ext = esc("ext.cnf",
              "[ca_ext]\nbasicConstraints=critical,CA:TRUE\n"
              "keyUsage=critical,keyCertSign,cRLSign\n"
              "subjectKeyIdentifier=hash\n"
              "[hoja]\nbasicConstraints=critical,CA:FALSE\n"
              "keyUsage=critical,digitalSignature\n"
              "subjectKeyIdentifier=hash\n"
              "authorityKeyIdentifier=keyid:always\n"
              f"crlDistributionPoints=URI:{url_cdp}\n"
              "[crl_ext]\nauthorityKeyIdentifier=keyid:always\n"
              "[crl_crit]\nauthorityKeyIdentifier=keyid:always\n"
              "1.2.3.4.5=critical,DER:05:00\n")
    ossl("req", "-x509", "-newkey", "rsa:2048",
         "-keyout", rp("ca.key"), "-out", rp("ca.pem"),
         "-days", "30", "-nodes", "-subj",
         "/CN=void-crl-v155-ca", "-extensions",
         "ca_ext", "-config", ext)
    os.makedirs(rp("nuevos"))
    esc("index", "")
    esc("serial", "1000\n")
    cnf = esc("ca.cnf",
              "[ca]\ndefault_ca=CA_default\n[CA_default]\n"
              f"database={td}/index\nserial={td}/serial\n"
              f"new_certs_dir={td}/nuevos\n"
              f"private_key={td}/ca.key\n"
              f"certificate={td}/ca.pem\n"
              "default_md=sha256\npolicy=pol\n"
              "crl_extensions=crl_ext\nunique_subject=no\n"
              "[pol]\ncommonName=supplied\n"
              + open(ext, encoding="utf-8").read())
    for nombre in ("hoja", "otra-hoja"):
        ossl("req", "-newkey", "rsa:2048",
             "-keyout", rp(nombre + ".key"),
             "-out", rp(nombre + ".csr"), "-nodes",
             "-subj", f"/CN={nombre}.local")
        ossl("ca", "-batch", "-notext", "-config", cnf,
             "-in", rp(nombre + ".csr"), "-out",
             rp(nombre + ".pem"), "-days", "30",
             "-extensions", "hoja")

    def gencrl(nombre, seccion=None):
        args = ["ca", "-gencrl", "-config", cnf,
                "-out", rp(nombre + ".pem"),
                "-crldays", "7"]
        if seccion:
            args += ["-crlexts", seccion]
        ossl(*args)
        ossl("crl", "-in", rp(nombre + ".pem"),
             "-outform", "DER", "-out", rp(nombre + ".der"))
        return open(rp(nombre + ".der"), "rb").read()

    crl_good = gencrl("crl-good")
    crl_crit = gencrl("crl-crit", "crl_crit")

    def http_ok(cuerpo, ct=b"application/pkix-crl"):
        return (b"HTTP/1.1 200 OK\r\nContent-Type: " + ct
                + b"\r\nContent-Length: "
                + str(len(cuerpo)).encode()
                + b"\r\nConnection: close\r\n\r\n" + cuerpo)

    def sirve_crl(respuesta, *extra, esperado=0,
                  desde_cdp=False, duerme=0):
        oyente = socket.socket()
        oyente.setsockopt(socket.SOL_SOCKET,
                          socket.SO_REUSEADDR, 1)
        oyente.bind(("127.0.0.1",
                     puerto_cdp if desde_cdp else 0))
        oyente.listen(1)
        oyente.settimeout(15)
        p = oyente.getsockname()[1]
        destino = (["--desde-cdp"] if desde_cdp else
                   ["--url", f"http://127.0.0.1:{p}/crl.der"])
        proc = subprocess.Popen(
            [sys.executable, crl_red_py, "consulta",
             "--hoja", rp("hoja.pem"), "--emisora",
             rp("ca.pem"), *destino, *extra],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        try:
            conn, _d = oyente.accept()
            with conn:
                conn.settimeout(15)
                req = b""
                while b"\r\n\r\n" not in req:
                    trozo = conn.recv(65536)
                    assert trozo, "sin peticion HTTP"
                    req += trozo
                assert req.startswith(b"GET /crl.der HTTP/1.1")
                if duerme:
                    time.sleep(duerme)
                if respuesta:
                    conn.sendall(respuesta)
            salida = proc.communicate(timeout=15)[0]
        finally:
            oyente.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        assert proc.returncode == esperado, salida
        return json.loads(salida)

    datos = sirve_crl(http_ok(crl_good), "--exige-good",
                      desde_cdp=True)
    assert datos["estado"] == "good"
    assert datos["entradas"] == 0
    # Chunked estricto pasa; sin largo ni chunked no.
    chunked = (b"HTTP/1.1 200 OK\r\nContent-Type: "
               b"application/pkix-crl\r\n"
               b"Transfer-Encoding: chunked\r\n"
               b"Connection: close\r\n\r\n"
               + format(len(crl_good), "x").encode()
               + b"\r\n" + crl_good + b"\r\n0\r\n\r\n")
    assert sirve_crl(chunked, "--exige-good")["estado"] \
        == "good"
    sirve_crl(b"HTTP/1.1 200 OK\r\nContent-Type: "
              b"application/pkix-crl\r\n"
              b"Connection: close\r\n\r\n" + crl_good,
              esperado=9)
    # Tope y plazo duros.
    sirve_crl(b"HTTP/1.1 200 OK\r\nContent-Type: "
              b"application/pkix-crl\r\n"
              b"Content-Length: 999999\r\n\r\n",
              "--max-crl-bytes", "1024", esperado=9)
    sirve_crl(b"", "--timeout-seg", "1", esperado=9,
              duerme=2)
    # Extension critica desconocida en la CRL: 9.
    sirve_crl(http_ok(crl_crit), esperado=9)
    # Puerto cerrado: 9 sin colgar.
    sonda = socket.socket()
    sonda.bind(("127.0.0.1", 0))
    cerrado = sonda.getsockname()[1]
    sonda.close()
    r = corre([sys.executable, crl_red_py, "consulta",
               "--hoja", rp("hoja.pem"), "--emisora",
               rp("ca.pem"), "--url",
               f"http://127.0.0.1:{cerrado}/crl.der",
               "--timeout-seg", "2"], timeout=30)
    assert r.returncode == 9, r.stdout
    # Serial ajeno revocado: la hoja sigue good.
    ossl("ca", "-revoke", rp("otra-hoja.pem"),
         "-config", cnf)
    crl_ajena = gencrl("crl-ajena")
    datos = sirve_crl(http_ok(crl_ajena), "--exige-good")
    assert datos["estado"] == "good"
    assert datos["entradas"] == 1
    # Y la hoja revocada sale revoked y veta exige-good.
    ossl("ca", "-revoke", rp("hoja.pem"), "-config", cnf)
    crl_rev = gencrl("crl-rev")
    datos = sirve_crl(http_ok(crl_rev), desde_cdp=True)
    assert datos["estado"] == "revoked"
    assert datos["entradas"] == 2
    datos = sirve_crl(http_ok(crl_rev), "--exige-good",
                      esperado=9)
    assert datos["estado"] == "revoked"
ms_crl = (time.perf_counter() - t0) * 1000
print(f"CRL por red v155: CRL DER de openssl ca "
      f"-gencrl/-revoke por HTTP GET a 127.0.0.1, "
      f"CDP y URL, good/revoked, serial ajeno "
      f"good, chunked estricto, vetos critica-"
      f"desconocida/sin-largo/tope/plazo/cerrado "
      f"exit 9, {ms_crl:.1f} ms seccion entera; "
      f"C24 cumple solo medido, C13 sigue "
      f"no_cumple sin TLS "
      f"general")


# --- revocacion en el ciclo v156, extras ---
# La insignia tls_revocacion de valida mide
# ambas + handshake signos completo; aqui
# van politica ocsp sola desde AIA, crl
# sola desde CDP, OCSP unknown/revoked,
# ventana chica y vetos de politica, con
# CA fresca propia y AIA/CDP en la hoja.
t0 = time.perf_counter()
rev_py = os.path.join(RAIZ, "tls", "revocacion.py")
with tempfile.TemporaryDirectory() as td:
    def rp(n):
        return os.path.join(td, n)

    def esc(n, texto):
        with open(rp(n), "w", encoding="utf-8") as f:
            f.write(texto)
        return rp(n)

    def ossl(*args):
        r = corre(["openssl", *args], timeout=120)
        assert r.returncode == 0, (r.stdout + r.stderr)[-500:]

    def puerto_libre():
        sonda = socket.socket()
        sonda.bind(("127.0.0.1", 0))
        puerto = sonda.getsockname()[1]
        sonda.close()
        return puerto

    puerto_ocsp = puerto_libre()
    puerto_cdp = puerto_libre()
    url_ocsp = f"http://127.0.0.1:{puerto_ocsp}/ocsp"
    url_cdp = f"http://127.0.0.1:{puerto_cdp}/crl.der"
    ext = esc("ext.cnf",
              "[ca_ext]\nbasicConstraints=critical,CA:TRUE\n"
              "keyUsage=critical,keyCertSign,cRLSign\n"
              "subjectKeyIdentifier=hash\n"
              "[hoja]\nbasicConstraints=critical,CA:FALSE\n"
              "keyUsage=critical,digitalSignature\n"
              "subjectKeyIdentifier=hash\n"
              "authorityKeyIdentifier=keyid:always\n"
              f"authorityInfoAccess=OCSP;URI:{url_ocsp}\n"
              f"crlDistributionPoints=URI:{url_cdp}\n"
              "[crl_ext]\nauthorityKeyIdentifier=keyid:always\n")
    ossl("req", "-x509", "-newkey", "rsa:2048",
         "-keyout", rp("ca.key"), "-out", rp("ca.pem"),
         "-days", "30", "-nodes", "-subj",
         "/CN=void-revocacion-v156-ca", "-extensions",
         "ca_ext", "-config", ext)
    os.makedirs(rp("nuevos"))
    esc("index", "")
    esc("serial", "1000\n")
    cnf = esc("ca.cnf",
              "[ca]\ndefault_ca=CA_default\n[CA_default]\n"
              f"database={td}/index\nserial={td}/serial\n"
              f"new_certs_dir={td}/nuevos\n"
              f"private_key={td}/ca.key\n"
              f"certificate={td}/ca.pem\n"
              "default_md=sha256\npolicy=pol\n"
              "crl_extensions=crl_ext\nunique_subject=no\n"
              "[pol]\ncommonName=supplied\n"
              + open(ext, encoding="utf-8").read())
    ossl("req", "-newkey", "rsa:2048",
         "-keyout", rp("hoja.key"), "-out", rp("hoja.csr"),
         "-nodes", "-subj", "/CN=void.local")
    ossl("ca", "-batch", "-notext", "-config", cnf,
         "-in", rp("hoja.csr"), "-out", rp("hoja.pem"),
         "-days", "30", "-extensions", "hoja")
    ossl("ca", "-gencrl", "-config", cnf,
         "-out", rp("crl.pem"), "-crldays", "7")
    ossl("crl", "-in", rp("crl.pem"), "-outform", "DER",
         "-out", rp("crl.der"))
    crl_der = open(rp("crl.der"), "rb").read()
    dir_cli = rp("cli"); dir_srv = rp("srv")
    os.makedirs(dir_cli); os.makedirs(dir_srv)

    def compuerta(*args, esperado=0):
        r = corre([sys.executable, rev_py, "compuerta",
                   "--hoja", rp("hoja.pem"),
                   "--emisora", rp("ca.pem"),
                   "--cwd-cliente", dir_cli,
                   "--cwd-servidor", dir_srv, *args],
                  timeout=60)
        assert r.returncode == esperado, r.stdout
        return json.loads(r.stdout)

    def con_responder(indice, accion):
        log = open(rp("responder.log"), "w",
                   encoding="utf-8")
        proc = subprocess.Popen(
            ["openssl", "ocsp", "-port", str(puerto_ocsp),
             "-index", indice, "-CA", rp("ca.pem"),
             "-rsigner", rp("ca.pem"), "-rkey",
             rp("ca.key"), "-ndays", "7", "-nrequest",
             "1", "-resp_no_certs"],
            stdout=log, stderr=subprocess.STDOUT)
        try:
            time.sleep(0.5)
            assert proc.poll() is None, "responder no arranco"
            return accion()
        finally:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait(timeout=5)
            log.close()

    # Politica ocsp sola desde el AIA de la hoja.
    datos = con_responder(rp("index"), lambda: compuerta(
        "--politica", "ocsp", "--ocsp-desde-aia",
        "--max-edad-ocsp-seg", "3600",
        "--si-red-falla", "veto"))
    assert datos["permite_handshake"]
    assert datos["evidencia"]["ocsp"]["estado"] == "good"
    assert datos["evidencia"]["ocsp"]["red"]["url"] == url_ocsp
    assert os.path.isfile(os.path.join(dir_srv, "tls-ocsp.der"))
    assert not os.path.exists(os.path.join(
        dir_cli, "tls-crl-ocsp-hoja.der"))

    # Ventana chica con reloj inyectado: vieja
    # dentro de nextUpdate, veto y grapada borrada.
    datos = con_responder(rp("index"), lambda: compuerta(
        "--politica", "ocsp", "--ocsp-desde-aia",
        "--max-edad-ocsp-seg", "60", "--ahora",
        str(int(time.time()) + 3600), esperado=9))
    assert not datos["permite_handshake"]
    assert "ventana" in datos["error"]
    assert not os.path.exists(os.path.join(dir_srv, "tls-ocsp.der"))

    # OCSP unknown (indice vacio) y revoked
    # (indice marcado R): veto nombrado.
    esc("index-vacio", "")
    datos = con_responder(rp("index-vacio"), lambda: compuerta(
        "--politica", "ocsp", "--ocsp-desde-aia",
        "--max-edad-ocsp-seg", "3600", esperado=9))
    assert "unknown" in datos["error"], datos
    expira = (datetime.datetime.now(datetime.timezone.utc)
              + datetime.timedelta(days=30)).strftime(
                  "%y%m%d%H%M%SZ")
    ahora_txt = datetime.datetime.now(
        datetime.timezone.utc).strftime("%y%m%d%H%M%SZ")
    esc("index-rev", f"R\t{expira}\t{ahora_txt}\t1000\t"
        "unknown\t/CN=void.local\n")
    datos = con_responder(rp("index-rev"), lambda: compuerta(
        "--politica", "ocsp", "--ocsp-desde-aia",
        "--max-edad-ocsp-seg", "3600", esperado=9))
    assert "revoked" in datos["error"], datos

    # Politica crl sola desde el CDP de la hoja,
    # servida por HTTP real en el puerto del CDP.
    oyente = socket.socket()
    oyente.setsockopt(socket.SOL_SOCKET,
                      socket.SO_REUSEADDR, 1)
    oyente.bind(("127.0.0.1", puerto_cdp))
    oyente.listen(1); oyente.settimeout(15)
    proc = subprocess.Popen(
        [sys.executable, rev_py, "compuerta",
         "--politica", "crl", "--hoja", rp("hoja.pem"),
         "--emisora", rp("ca.pem"),
         "--cwd-cliente", dir_cli,
         "--cwd-servidor", dir_srv,
         "--crl-desde-cdp", "--max-edad-crl-seg",
         "86400", "--si-red-falla", "veto"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True)
    try:
        conn, _d = oyente.accept()
        with conn:
            conn.settimeout(15)
            req = b""
            while b"\r\n\r\n" not in req:
                req += conn.recv(65536)
            assert req.startswith(b"GET /crl.der HTTP/1.1")
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: "
                b"application/pkix-crl\r\nContent-Length: "
                + str(len(crl_der)).encode()
                + b"\r\nConnection: close\r\n\r\n" + crl_der)
        salida = proc.communicate(timeout=15)[0]
    finally:
        oyente.close()
        if proc.poll() is None:
            proc.kill(); proc.wait(timeout=5)
    assert proc.returncode == 0, salida
    datos = json.loads(salida)
    assert datos["permite_handshake"]
    assert datos["evidencia"]["crl_hoja"]["red"]["url"] == url_cdp
    assert open(os.path.join(
        dir_cli, "tls-crl-ocsp-hoja.der"), "rb").read() == crl_der

    # Vetos de politica sin red: https, fuente
    # doble, politica ajena, cwd inexistente y
    # fuente pa' lo no exigido.
    for args in (
            ("--politica", "ocsp", "--ocsp-url",
             f"https://127.0.0.1:{puerto_ocsp}/ocsp",
             "--max-edad-ocsp-seg", "3600"),
            ("--politica", "ocsp", "--ocsp-desde-aia",
             "--ocsp-url", url_ocsp,
             "--max-edad-ocsp-seg", "3600"),
            ("--politica", "degradar",
             "--max-edad-ocsp-seg", "3600"),
            ("--politica", "crl", "--crl-desde-cdp",
             "--ocsp-url", url_ocsp,
             "--max-edad-crl-seg", "86400")):
        datos = compuerta(*args, esperado=9)
        assert not datos["permite_handshake"], datos
    r = corre([sys.executable, rev_py, "compuerta",
               "--politica", "ocsp", "--hoja", rp("hoja.pem"),
               "--emisora", rp("ca.pem"),
               "--cwd-servidor", rp("no-existe"),
               "--ocsp-url", url_ocsp,
               "--max-edad-ocsp-seg", "3600"], timeout=60)
    assert r.returncode == 9, r.stdout
    assert not json.loads(r.stdout)["permite_handshake"]
ms_rev = (time.perf_counter() - t0) * 1000
print(f"revocacion en el ciclo v156: politica ocsp "
      f"sola desde AIA y crl sola desde CDP good, "
      f"ventana chica vieja dentro de nextUpdate, "
      f"OCSP unknown/revoked y vetos de politica "
      f"https/fuente-doble/ajena/cwd exit 9 sin "
      f"handshake, {ms_rev:.1f} ms seccion entera; "
      f"C25 cumple solo medido en la insignia "
      f"tls_revocacion con handshake signos "
      f"completo, C13 sigue no_cumple sin "
      f"descarga dentro del proceso signos")


# --- recibo ARM nativo de DK v157 ---
t0 = time.perf_counter()
verifica_recibo = os.path.join(
    RAIZ, "arm-nativo", "verifica-recibo.py")
r = corre([sys.executable, verifica_recibo])
datos = json.loads(r.stdout)
assert r.returncode == 0 and datos["ok"], r.stdout
assert datos["criterio"] == "C07"
assert datos["estado"] == "cumple"
assert datos["nativo"] is True
assert datos["ejecutor"] is None
assert datos["maquina"] == "aarch64"
assert datos["sistema"] == "Android"
assert datos["hashes_calzan"] == 6
assert datos["fib"] == "75025"
assert "canal aparte" in \
    datos["procedencia"]["limite"]
base_recibo = json.load(open(os.path.join(
    RAIZ, "arm-nativo",
    "RECIBO-ARM-GEOVANY.json"),
    encoding="utf-8"))
mani_arm = json.load(open(os.path.join(
    RAIZ, "arm-nativo", "MANIFIESTO-ARM.json"),
    encoding="utf-8"))
assert base_recibo["recibo"]["hashes"] == {
    e["ruta"]: e["sha256"]
    for e in mani_arm["archivos"]}
with tempfile.TemporaryDirectory() as td:
    def veto_recibo(mutacion, nombre):
        cuerpo = json.loads(json.dumps(
            base_recibo))
        mutacion(cuerpo)
        ruta = os.path.join(td, nombre)
        with open(ruta, "w",
                  encoding="utf-8") as f:
            json.dump(cuerpo, f)
        rr = corre([sys.executable,
                    verifica_recibo,
                    "--recibo", ruta])
        assert rr.returncode == 9, \
            (nombre, rr.stdout)
        assert json.loads(rr.stdout)[
            "estado"] == "no_cumple"
    veto_recibo(
        lambda c: c["recibo"].update(
            nativo=False), "simulado.json")
    veto_recibo(
        lambda c: c["recibo"].update(
            ejecutor="/tmp/sim"), "ejecutor.json")
    veto_recibo(
        lambda c: c["recibo"].update(
            maquina="x86_64"), "x86.json")
    veto_recibo(
        lambda c: c["recibo"]["hashes"].update(
            {"corre-arm.py": "0" * 64}),
        "hash.json")
    veto_recibo(
        lambda c: c["recibo"][
            "compilado_en_sitio"].update(
                sha256="0" * 64),
        "compilado.json")
    veto_recibo(
        lambda c: c["recibo"].update(
            nota="alterada"), "nota.json")
    veto_recibo(
        lambda c: c["procedencia"].update(
            limite="sin limite declarado"),
        "procedencia.json")
    veto_recibo(
        lambda c: c.update(extra=1),
        "extra.json")
ms_arm = (time.perf_counter() - t0) * 1000
print(f"recibo ARM nativo v157: DK en "
      f"Termux Android aarch64, 6 hashes "
      f"exactos contra MANIFIESTO-ARM.json, "
      f"fib/demo/compilado exactos, vetos "
      f"simulado/ejecutor/x86/hash/compilado/"
      f"nota/procedencia exit 9, "
      f"{ms_arm:.1f} ms; C07 cumple solo "
      f"medido en la corrida que verifica "
      f"el recibo incorporado, procedencia "
      f"de salida pegada declarada")

# --- status_request_v2 v157, extras ---
t0 = time.perf_counter()
sys.path.insert(0, os.path.join(RAIZ, "tls"))
import status_v2 as sv2


def espera_falla_v2(fn, nombre):
    try:
        fn()
    except sv2.Falla:
        return
    raise AssertionError(
        f"status_v2 acepto {nombre}")


def item_v2(tipo):
    cuerpo = bytes([tipo]) + b"\x00\x00\x00\x00"
    return cuerpo


def lista_v2(*items):
    cuerpo = b"".join(items)
    return len(cuerpo).to_bytes(2, "big") + cuerpo


espera_falla_v2(
    lambda: sv2.valida_extension_cliente(
        b"\x00\x00"), "lista vacia")
espera_falla_v2(
    lambda: sv2.valida_extension_cliente(
        lista_v2(item_v2(9))), "tipo 9")
espera_falla_v2(
    lambda: sv2.valida_extension_cliente(
        lista_v2(item_v2(1), item_v2(1))),
    "item duplicado")
espera_falla_v2(
    lambda: sv2.valida_extension_cliente(
        lista_v2(item_v2(1), item_v2(2))),
    "ocsp+ocsp_multi")
valida_datos_v2 = sv2.construye_extension_cliente(
    2)[4:]
espera_falla_v2(
    lambda: sv2.valida_extension_cliente(
        valida_datos_v2[:-1]), "truncada")
espera_falla_v2(
    lambda: sv2.valida_extension_cliente(
        valida_datos_v2 + b"\x00"), "basura")
espera_falla_v2(
    lambda: sv2.valida_extension_cliente(
        lista_v2(b"\x02\x00\x02\x00\x00"
                 b"\x00\x00")),
    "responder_id vacio")
espera_falla_v2(
    lambda: sv2._lee_grapada_v2(
        b"\x00\x00\x00"), "respuesta vacia")
espera_falla_v2(
    lambda: sv2._lee_grapada_v2(
        b"\x00\x00\x05\x09\x00\x00\x00\x01x"),
    "respuesta tipo 9")


def grapada_v2_manual(items):
    cuerpo = b"".join(items)
    datos = len(cuerpo).to_bytes(3, "big") \
        + cuerpo
    return datos


def item_resp_v2(tipo, respuestas):
    if tipo == 2:
        lista = b"".join(
            len(r).to_bytes(3, "big") + r
            for r in respuestas)
        return bytes([tipo]) \
            + len(lista).to_bytes(3, "big") \
            + lista
    return bytes([tipo]) \
        + len(respuestas[0]).to_bytes(
            3, "big") + respuestas[0]


status_v2_py = os.path.join(
    RAIZ, "tls", "status_v2.py")
assert shutil.which("openssl"), "sin openssl"
with tempfile.TemporaryDirectory() as td:
    def rp(nombre):
        return os.path.join(td, nombre)

    def openssl_v2(*args):
        r = corre(["openssl", *args],
                  timeout=120)
        assert r.returncode == 0, \
            (r.stdout + r.stderr)[-500:]

    def escribe_v2(nombre, texto):
        with open(rp(nombre), "w",
                  encoding="utf-8") as f:
            f.write(texto)
        return rp(nombre)

    openssl_v2(
        "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", rp("raiz.key"), "-out",
        rp("raiz.pem"), "-days", "30",
        "-nodes", "-subj", "/CN=void-v2x-raiz",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign")
    openssl_v2(
        "req", "-newkey", "rsa:2048",
        "-keyout", rp("inter.key"), "-out",
        rp("inter.csr"), "-nodes", "-subj",
        "/CN=void-v2x-intermedia")
    openssl_v2(
        "x509", "-req", "-in", rp("inter.csr"),
        "-CA", rp("raiz.pem"), "-CAkey",
        rp("raiz.key"), "-set_serial", "8193",
        "-out", rp("inter.pem"), "-days", "30",
        "-sha256", "-extfile",
        escribe_v2("inter.ext",
                   "basicConstraints=critical,"
                   "CA:TRUE,pathlen:0\n"
                   "keyUsage=critical,"
                   "keyCertSign,cRLSign\n"
                   "1.3.6.1.5.5.7.1.24="
                   "DER:30:03:02:01:11\n"))
    # Hoja sin must-staple pa' el veto de
    # --exige-must-staple.
    openssl_v2(
        "req", "-newkey", "rsa:2048",
        "-keyout", rp("hoja.key"), "-out",
        rp("hoja.csr"), "-nodes", "-subj",
        "/CN=localhost")
    openssl_v2(
        "x509", "-req", "-in", rp("hoja.csr"),
        "-CA", rp("inter.pem"), "-CAkey",
        rp("inter.key"), "-set_serial",
        "4097", "-out", rp("hoja.pem"),
        "-days", "30", "-sha256", "-extfile",
        escribe_v2("hoja.ext",
                   "subjectAltName="
                   "DNS:localhost\n"))
    # Delegado de la raiz sin EKU OCSPSigning.
    openssl_v2(
        "req", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:P-256", "-keyout",
        rp("sin-eku.key"), "-out",
        rp("sin-eku.csr"), "-nodes", "-subj",
        "/CN=void-v2x-sin-eku")
    openssl_v2(
        "x509", "-req", "-in",
        rp("sin-eku.csr"), "-CA",
        rp("raiz.pem"), "-CAkey",
        rp("raiz.key"), "-set_serial",
        "12289", "-out", rp("sin-eku.pem"),
        "-days", "30", "-sha256", "-extfile",
        escribe_v2("sin-eku.ext",
                   "basicConstraints=critical,"
                   "CA:FALSE\n"
                   "keyUsage=critical,"
                   "digitalSignature\n"))
    expira_v2 = (datetime.datetime.now(
        datetime.timezone.utc)
        + datetime.timedelta(days=30)
        ).strftime("%y%m%d%H%M%SZ")

    def responde_v2(nombre, emisora, cert,
                    serial_hex, sujeto, signer,
                    signer_key):
        indice = escribe_v2(
            nombre + "-index.txt",
            f"V\t{expira_v2}\t\t{serial_hex}\t"
            f"unknown\t{sujeto}\n")
        openssl_v2("ocsp", "-issuer", emisora,
                   "-reqout", rp(nombre + ".req"),
                   "-no_nonce", "-cert", cert)
        resp = rp(nombre + ".der")
        openssl_v2("ocsp", "-index", indice,
                   "-CA", emisora, "-rsigner",
                   signer, "-rkey", signer_key,
                   "-reqin", rp(nombre + ".req"),
                   "-respout", resp, "-ndays",
                   "1")
        return resp

    hoja_v2, inter_v2, raiz_v2 = (
        rp("hoja.pem"), rp("inter.pem"),
        rp("raiz.pem"))
    hoja_good_v2 = responde_v2(
        "hoja-good", inter_v2, hoja_v2, "1001",
        "/CN=localhost", inter_v2,
        rp("inter.key"))
    inter_good_v2 = responde_v2(
        "inter-good", raiz_v2, inter_v2,
        "2001", "/CN=void-v2x-intermedia",
        raiz_v2, rp("raiz.key"))
    inter_sin_eku_v2 = responde_v2(
        "inter-sin-eku", raiz_v2, inter_v2,
        "2001", "/CN=void-v2x-intermedia",
        rp("sin-eku.pem"), rp("sin-eku.key"))

    def construye_v2(nombre, *extra):
        salida = rp(nombre + ".bin")
        r = corre([sys.executable, status_v2_py,
                   "construye", "--hoja", hoja_v2,
                   "--intermedia", inter_v2,
                   "--salida", salida, *extra])
        assert r.returncode == 0, r.stdout
        return salida

    def valida_v2(cert, *extra, esperado=0):
        r = corre([sys.executable, status_v2_py,
                   "valida", "--certificado",
                   cert, "--hoja", hoja_v2,
                   "--intermedia", inter_v2,
                   "--raiz", raiz_v2, *extra])
        assert r.returncode == esperado, \
            (esperado, r.stdout)
        return json.loads(r.stdout)

    cert_v2 = construye_v2(
        "cert", "--raiz", raiz_v2,
        "--respuesta-hoja", hoja_good_v2,
        "--respuesta-intermedia",
        inter_good_v2)
    datos = valida_v2(cert_v2, "--pidio",
                      "ocsp-multi",
                      "--exige-good")
    assert datos["estados"] == {
        "hoja": "good", "intermedia": "good"}
    assert datos["must_staple"]["hoja"] \
        is False
    valida_v2(cert_v2, "--pidio",
              "ocsp-multi",
              "--exige-must-staple",
              esperado=9)
    valida_v2(
        construye_v2(
            "cert-sin-eku",
            "--respuesta-hoja", hoja_good_v2,
            "--respuesta-intermedia",
            inter_sin_eku_v2),
        "--pidio", "ocsp-multi", esperado=9)
    ahora_v2 = int(time.time())
    valida_v2(cert_v2, "--pidio",
              "ocsp-multi", "--ahora",
              str(ahora_v2 + 3 * 86400),
              esperado=9)
    valida_v2(cert_v2, esperado=9)
    ch_v2 = rp("ch.bin")
    r = corre([sys.executable, status_v2_py,
               "client-hello", "--salida", ch_v2,
               "--tipo", "ocsp-multi"])
    assert r.returncode == 0, r.stdout
    valida_v2(cert_v2, "--client-hello",
              ch_v2, "--pidio", "ocsp",
              esperado=9)
    # Grapada en la raiz y respuesta v2 con
    # dos items / dos respuestas, a mano.
    import base64 as _b64_v2

    def der_de_v2(ruta):
        return _b64_v2.b64decode("".join(
            linea.strip() for linea in
            open(ruta, encoding="utf-8")
            if "-----" not in linea))

    hoja_der_v2 = der_de_v2(hoja_v2)
    inter_der_v2 = der_de_v2(inter_v2)
    raiz_der_v2 = der_de_v2(raiz_v2)
    resp_hoja_v2 = open(hoja_good_v2,
                        "rb").read()
    resp_inter_v2 = open(inter_good_v2,
                         "rb").read()

    def cert_manual_v2(entradas):
        cuerpo = b""
        for der, ext in entradas:
            cuerpo += (len(der).to_bytes(
                           3, "big") + der
                       + len(ext).to_bytes(
                           2, "big") + ext)
        total = (b"\x00"
                 + len(cuerpo).to_bytes(
                     3, "big") + cuerpo)
        return (b"\x0b"
                + len(total).to_bytes(3, "big")
                + total)

    def ext_v2_manual(datos_ext):
        return ((17).to_bytes(2, "big")
                + len(datos_ext).to_bytes(
                    2, "big") + datos_ext)

    casos_v2 = {
        "raiz-grapada": cert_manual_v2([
            (hoja_der_v2,
             sv2._grapada_hoja(resp_hoja_v2)),
            (inter_der_v2,
             sv2._grapada_v2(resp_inter_v2)),
            (raiz_der_v2,
             sv2._grapada_v2(resp_inter_v2))]),
        "dos-items": cert_manual_v2([
            (hoja_der_v2,
             sv2._grapada_hoja(resp_hoja_v2)),
            (inter_der_v2, ext_v2_manual(
                grapada_v2_manual([
                    item_resp_v2(
                        2, [resp_inter_v2]),
                    item_resp_v2(
                        2, [resp_inter_v2])])))]),
        "dos-respuestas": cert_manual_v2([
            (hoja_der_v2,
             sv2._grapada_hoja(resp_hoja_v2)),
            (inter_der_v2, ext_v2_manual(
                grapada_v2_manual([
                    item_resp_v2(
                        2, [resp_inter_v2,
                            resp_inter_v2])])))]),
        "lista-vacia": cert_manual_v2([
            (hoja_der_v2,
             sv2._grapada_hoja(resp_hoja_v2)),
            (inter_der_v2, ext_v2_manual(
                b"\x00\x00\x00"))]),
    }
    for nombre_v2, cuerpo_v2 in \
            casos_v2.items():
        ruta_v2 = rp(nombre_v2 + ".bin")
        with open(ruta_v2, "wb") as f:
            f.write(cuerpo_v2)
        valida_v2(ruta_v2, "--pidio",
                  "ocsp-multi", esperado=9)
ms_v2 = (time.perf_counter() - t0) * 1000
print(f"status_request_v2 v157 extras: "
      f"lista vacia, tipo desconocido, item "
      f"duplicado, ocsp+ocsp_multi, truncada, "
      f"basura, responder_id vacio, respuesta "
      f"vacia/tipo 9, must-staple exigido sin "
      f"feature, delegado sin EKU, vencida, "
      f"sin pedido, pedido que no calza con "
      f"ClientHello, grapada en raiz, dos "
      f"items, dos respuestas y lista vacia "
      f"exit 9, {ms_v2:.1f} ms; C26 cumple "
      f"solo medido en la insignia "
      f"tls_status_v2, C13 sigue no_cumple")


# --- descarga revocacion en signos v158 ---
import hace_descarga as hd
t0 = time.perf_counter()
# Signos regeneran exactos y el ELF x86 de
# eco es el recompilado byte a byte.
signos_descarga = hd.construye().signos() + "\n"
assert signos_descarga.encode() == open(
    os.path.join(
        ECO, "descarga-revocacion.signos"),
    "rb").read()
with tempfile.TemporaryDirectory() as td:
    recompilado = compila_x86(
        signos_descarga,
        os.path.join(td, "descarga-revocacion"))
    elf_x86_descarga = open(
        recompilado, "rb").read()
assert elf_x86_descarga == open(
    os.path.join(ECO, "descarga-revocacion"),
    "rb").read()
# Sin llaves no compila: ni sin ninguna,
# ni solo EXTERNA, ni solo archivo.escribir
# (x86 voidc-auto exit 9 y ARM oraculo
# None). Minimo privilegio probado.
for llaves in ([], ["LLAVE_EXTERNA"],
               ["LLAVE_ARCHIVO_ESCRIBIR"]):
    prog_sin = hd.construye(llaves=llaves)
    with tempfile.TemporaryDirectory() as td:
        ruta_sin = os.path.join(td, "sin")
        with open(ruta_sin, "w",
                  encoding="utf-8") as f:
            f.write(prog_sin.signos() + "\n")
        r = subprocess.run(
            [os.path.join(EJ, "signos"), ruta_sin],
            capture_output=True, timeout=300)
        assert r.returncode == 0, llaves
        grafo_sin = open(ruta_sin, "rb").read()
        r = subprocess.run(
            [os.path.join(EJ, "voidc-auto"),
             ruta_sin],
            capture_output=True, timeout=300)
        assert r.returncode == 9, (
            llaves, r.returncode)
        assert hv.compila_oraculo(
            grafo_sin) is None, llaves
print("descarga-revocacion sin llaves: no "
      "compila x86 ni ARM (minimo privilegio)")
# ARM gen0 == gen1 == oraculo == eco ==
# prueba-termux byte a byte.
with tempfile.TemporaryDirectory() as td:
    grafo_descarga = grafo_de(
        signos_descarga, td, "descarga-grafo")
    oraculo_descarga = hv.compila_oraculo(
        grafo_descarga)
    assert oraculo_descarga
    assert oraculo_descarga == open(
        os.path.join(
            ECO, "descarga-revocacion-arm64"),
        "rb").read()
    assert oraculo_descarga == open(
        os.path.join(
            TERMUX, "descarga-revocacion-arm64"),
        "rb").read()
    ruta_grafo = os.path.join(td, "grafo")
    with open(ruta_grafo, "wb") as f:
        f.write(grafo_descarga)
    r0 = subprocess.run(
        [SIM, os.path.join(ECO, "voidc-arm64")],
        input=grafo_descarga,
        capture_output=True, timeout=600)
    assert r0.returncode == 0
    assert r0.stdout == oraculo_descarga
    ruta_gen1 = os.path.join(td, "descarga-gen1")
    with open(ruta_gen1, "wb") as f:
        f.write(oraculo_descarga)
    os.chmod(ruta_gen1, 0o755)
    r1 = subprocess.run(
        [SIM, os.path.join(ECO, "voidc-arm"),
         ruta_grafo],
        capture_output=True, timeout=600)
    assert r1.returncode == 0, r1.stderr
    assert open(ruta_grafo, "rb").read() \
        == oraculo_descarga
print(f"descarga-revocacion ARM: "
      f"{len(oraculo_descarga)} B gen0 == "
      "gen1 == oraculo == eco == "
      "prueba-termux byte a byte")
# Corrida real x86 y ARM en simulador
# contra servidor loopback, con vetos
# extra que la insignia no repite:
# duplicada, sin Content-Type, CL cero,
# CL con cero a la izquierda, nombre con
# caso distinto ok, cuerpo en el tope
# 65536 ok y sin lista de revocacion
# EXTERNA (2021, evidencia truncada).
CUERPO_TOPE = b"\x30" + bytes(65535)


def http_descarga(cuerpo, ct=b"application/pkix-crl",
                  status=b"200 OK", extra=b"",
                  cl=None, cola=b"",
                  nombre_ct=b"Content-Type"):
    if cl is None:
        cl = len(cuerpo)
    return (b"HTTP/1.1 " + status
            + b"\r\n" + nombre_ct + b": " + ct
            + b"\r\nContent-Length: "
            + str(cl).encode()
            + b"\r\n" + extra + b"\r\n"
            + cuerpo + cola)


def corre_descarga(cmd, respuesta,
                   con_lista=True):
    with tempfile.TemporaryDirectory() as td:
        if con_lista:
            open(os.path.join(
                td, "void-externa.revoca"),
                "w").close()
        destino = os.path.join(
            td, "tls-crl-descargada.der")
        with open(destino, "wb") as f:
            f.write(b"evidencia-vieja")
        oyente = None
        hilo = None
        if respuesta is not None:
            oyente = socket.socket()
            oyente.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_REUSEADDR, 1)
            oyente.bind(("127.0.0.1", 18466))
            oyente.listen(1)
            # Timeout corto: el caso sin lista
            # de revocacion nunca conecta y el
            # hilo tiene que soltar el puerto.
            oyente.settimeout(3)

            def sirve():
                try:
                    conn, _d = oyente.accept()
                    with conn:
                        conn.settimeout(15)
                        datos = b""
                        while b"\r\n\r\n" \
                                not in datos:
                            trozo = conn.recv(65536)
                            if not trozo:
                                break
                            datos += trozo
                        assert datos == (
                            b"GET /revocacion.crl "
                            b"HTTP/1.1\r\nHost: "
                            b"127.0.0.1:18466\r\n"
                            b"Accept: "
                            b"application/pkix-crl"
                            b"\r\nConnection: "
                            b"close\r\n\r\n"), datos
                        conn.sendall(respuesta)
                except OSError:
                    pass
                finally:
                    oyente.close()

            import threading as _th
            hilo = _th.Thread(
                target=sirve, daemon=True)
            hilo.start()
        r = corre(cmd, cwd=td, timeout=60)
        if hilo:
            hilo.join(timeout=15)
        contenido = open(destino, "rb").read()
        return r, contenido


bin_descarga = os.path.join(
    ECO, "descarga-revocacion")
r, contenido = corre_descarga(
    [bin_descarga],
    http_descarga(CUERPO_TOPE))
assert r.returncode == 0, r.stdout
assert numeros(r.stdout) == [1, 65536]
assert contenido == CUERPO_TOPE
r, contenido = corre_descarga(
    [bin_descarga],
    http_descarga(
        CUERPO_TOPE[:100],
        nombre_ct=b"content-type"))
assert r.returncode == 0, r.stdout
assert contenido == CUERPO_TOPE[:100]
for que, respuesta in (
        ("duplicada",
         http_descarga(
             CUERPO_TOPE[:100],
             extra=b"Content-Length: 100\r\n")),
        ("sin content-type",
         b"HTTP/1.1 200 OK\r\n"
         b"Content-Length: 4\r\n\r\n"
         b"\x30abc"),
        ("cl cero",
         http_descarga(b"", cl=0)),
        ("cl cero izquierda",
         http_descarga(
             CUERPO_TOPE[:100]).replace(
                 b"Content-Length: 100",
                 b"Content-Length: 0100")),
        ("location con 200",
         http_descarga(
             CUERPO_TOPE[:100],
             extra=b"Location: "
             b"http://127.0.0.1/otro\r\n")),
        ("no der",
         http_descarga(b"NOPE"))):
    r, contenido = corre_descarga(
        [bin_descarga], respuesta)
    assert r.returncode == 9, (que, r.stdout)
    assert numeros(r.stdout) == [0, 2021], que
    assert contenido == b"", que
r, contenido = corre_descarga(
    [bin_descarga],
    http_descarga(CUERPO_TOPE[:100]),
    con_lista=False)
assert r.returncode == 9
assert numeros(r.stdout) == [0, 2021]
assert contenido == b""
# ARM en simulador: ok y veto.
r, contenido = corre_descarga(
    [SIM, os.path.join(
        ECO, "descarga-revocacion-arm64")],
    http_descarga(CUERPO_TOPE[:1000]))
assert r.returncode == 0, r.stdout + r.stderr
assert numeros(r.stdout) == [1, 1000]
assert contenido == CUERPO_TOPE[:1000]
r, contenido = corre_descarga(
    [SIM, os.path.join(
        ECO, "descarga-revocacion-arm64")],
    http_descarga(CUERPO_TOPE[:1000],
                  status=b"404 Not Found"))
assert r.returncode == 9, r.stdout
assert numeros(r.stdout) == [0, 2021]
assert contenido == b""
ms_descarga = (time.perf_counter() - t0) * 1000
print(f"descarga-revocacion v158 extras: "
      f"x86 {len(elf_x86_descarga)} B y ARM "
      f"simulador ok/veto, tope 65536 exacto, "
      "duplicada/sin-CT/CL-cero/cero-"
      "izquierda/Location/no-DER/sin-lista "
      f"2021 con evidencia en 0 B, "
      f"{ms_descarga:.1f} ms; C27 cumple "
      "solo medido via valida, C13 sigue "
      "no_cumple")


# --- negociacion TLS general v159, extras ---
t0 = time.perf_counter()
sys.path.insert(0, os.path.join(RAIZ, "tls"))
import general as general_mod
sint = general_mod.corre_casos_sinteticos()
assert sint["ok"] and sint["total"] == 45, sint
assert sint["aceptados"] == 11, sint
assert sint["vetados"] == 34, sint
# CLI: politica, sinteticos y negociacion
# sintetica por hex; veto exit 9 con JSON.
r = corre([sys.executable,
           os.path.join(RAIZ, "tls", "general.py"),
           "politica"])
assert r.returncode == 0, r.stdout
assert json.loads(r.stdout)["ok"], r.stdout
r = corre([sys.executable,
           os.path.join(RAIZ, "tls", "general.py"),
           "sinteticos"])
assert r.returncode == 0, r.stdout
assert json.loads(r.stdout)["total"] == 45, r.stdout
ch = general_mod.construye_client_hello()
sh = general_mod.construye_server_hello()
ee = general_mod.construye_encrypted_extensions()
r = corre([sys.executable,
           os.path.join(RAIZ, "tls", "general.py"),
           "valida-negociacion",
           "--cliente-hex", ch.hex(),
           "--servidor-hex", sh.hex(),
           "--ee-hex", ee.hex()])
assert r.returncode == 0, r.stdout
assert json.loads(r.stdout)["ok"], r.stdout
# Basura y truncado vetan 9 con JSON.
for malo in ("00", ch.hex()[:-2], ch.hex() + "00"):
    r = corre([sys.executable,
               os.path.join(RAIZ, "tls",
                            "general.py"),
               "valida-cliente", "--hex", malo])
    assert r.returncode == 9, r.stdout
    assert not json.loads(r.stdout)["ok"], r.stdout
ms_general = (time.perf_counter() - t0) * 1000
print(f"negociacion TLS general v159 extras: "
      f"sinteticos 45/45 (11 aceptados, 34 "
      f"vetos), CLI politica/sinteticos/"
      f"negociacion con EE ok, basura/"
      f"truncado/cola exit 9, "
      f"{ms_general:.1f} ms; C28 cumple solo "
      f"medido en la insignia tls_general, "
      f"C13 sigue no_cumple")

# --- matriz de bloqueos v160, extras (v164) ---
t0 = time.perf_counter()
matriz_py = os.path.join(RAIZ, "estable",
                         "matriz.py")
r = corre([sys.executable, matriz_py])
datos_m = json.loads(r.stdout)
assert r.returncode == 0 and datos_m["ok"], r.stdout
assert datos_m["version"] == 164
assert datos_m["candidata_version"] == "0.164-rc1"
assert datos_m["listo_para_1_0"] is False
assert datos_m["bloqueos_1_0"] == BLOQUEOS
assert datos_m["archivos_evidencia"] == 46
matriz_m = {e["id"]: e
            for e in datos_m["matriz_bloqueos"]}
for bid in BLOQUEOS:
    e = matriz_m[bid]
    assert e["estado"] == "no_cumple", e
    assert e["bloquea_1_0"] is True, e
    assert "python3 " in e["comando"], e
    assert len(e["ruta_cierre"]) >= 60, e
for token in ("v151 OCSP local", "v152 stapling",
              "v153 stapling en handshake real",
              "v154 OCSP por red",
              "v155 CRL por red",
              "v156 revocacion en ciclo",
              "v157 status_request_v2",
              "v158 descarga CRL dentro proceso",
              "v159 negociacion TLS 1.3 general",
              "v161 OCSP por red dentro proceso",
              "v162 handshake TLS general en signos",
              "v163 AES-GCM TLS en signos",
              "v164 AES-256-GCM/SHA-384 TLS en signos",
              "falta secp384r1/HRR"):
    assert token in matriz_m["C13"]["evidencia"], token
base_m = json.load(open(os.path.join(
    RAIZ, "estable", "CANDIDATA.json"),
    encoding="utf-8"))
with tempfile.TemporaryDirectory() as td:
    def veto_m(mutacion, nombre):
        cuerpo = json.loads(json.dumps(base_m))
        mutacion(cuerpo)
        ruta = os.path.join(td, nombre)
        with open(ruta, "w", encoding="utf-8") as f:
            json.dump(cuerpo, f)
        rr = corre([sys.executable, matriz_py,
                    "--matriz", ruta])
        assert rr.returncode == 9, (nombre, rr.stdout)
        salida = json.loads(rr.stdout)
        assert salida["ok"] is False
        assert salida["listo_para_1_0"] is False
        assert salida["bloqueos_1_0"] == BLOQUEOS
    veto_m(lambda c: c.update(
        listo_para_1_0=True), "listo.json")
    veto_m(lambda c: c["matriz_bloqueos"][5].update(
        estado="cumple", bloquea_1_0=False),
        "c13-cerrado.json")
    veto_m(lambda c: c.update(matriz_bloqueos=[]),
           "vacia.json")
    veto_m(lambda c: c["matriz_bloqueos"].pop(),
           "sin-c13.json")
    veto_m(lambda c: c["matriz_bloqueos"][5].update(
        evidencia=c["matriz_bloqueos"][5][
            "evidencia"].replace(
                "v161 OCSP por red dentro proceso signos",
                "ocsp")),
        "sin-v161.json")
    veto_m(lambda c: c["matriz_bloqueos"][0].update(
        comando="probar con un tenant algun dia"),
        "comando-vago.json")
    veto_m(lambda c: c["matriz_bloqueos"][1].update(
        ruta_cierre="otra maquina"),
        "ruta-corta.json")
    veto_m(lambda c: c["matriz_bloqueos"][2].update(
        criterio="claves listas"),
        "criterio.json")
    veto_m(lambda c: c.update(
        cuenta_esperada=dict(
            c["cuenta_esperada"],
            programas_signos=154)),
        "cuenta.json")
    veto_m(lambda c: c.update(
        candidata_version="0.163-rc1"),
        "vieja.json")
ms_matriz = (time.perf_counter() - t0) * 1000
print(f"matriz de bloqueos v164 extras: "
      f"C08..C13 no_cumple con evidencia "
      f"v151..v164, ruta y comando concreto "
      f"por bloqueo, 46 archivos de "
      f"evidencia en el arbol, 10 vetos de "
      f"maquillaje exit 9 con JSON "
      f"fail-closed, {ms_matriz:.1f} ms; "
      f"C29 cumple solo medido en la "
      f"insignia matriz_bloqueos, ningun "
      f"bloqueo cerrado, listo_para_1_0 "
      f"falso")

# --- OCSP por red en signos v161 ---
import hace_ocsp_red as hor
t0 = time.perf_counter()
# Signos regeneran exactos y el ELF x86 de
# eco es el recompilado byte a byte.
signos_ocsp_red = hor.construye().signos() + "\n"
assert signos_ocsp_red.encode() == open(
    os.path.join(
        ECO, "ocsp-red-signos.signos"),
    "rb").read()
with tempfile.TemporaryDirectory() as td:
    recompilado = compila_x86(
        signos_ocsp_red,
        os.path.join(td, "ocsp-red-signos"))
    elf_x86_ocsp_red = open(
        recompilado, "rb").read()
assert elf_x86_ocsp_red == open(
    os.path.join(ECO, "ocsp-red-signos"),
    "rb").read()
# Sin llaves no compila: ni sin ninguna,
# ni subconjunto propio de EXTERNA +
# archivo.leer + archivo.escribir (x86
# voidc-auto exit 9 y ARM oraculo None).
# Minimo privilegio probado.
for llaves in ([], ["LLAVE_EXTERNA"],
               ["LLAVE_ARCHIVO_LEER"],
               ["LLAVE_ARCHIVO_ESCRIBIR"],
               ["LLAVE_EXTERNA",
                "LLAVE_ARCHIVO_LEER"],
               ["LLAVE_EXTERNA",
                "LLAVE_ARCHIVO_ESCRIBIR"],
               ["LLAVE_ARCHIVO_LEER",
                "LLAVE_ARCHIVO_ESCRIBIR"]):
    prog_sin = hor.construye(llaves=llaves)
    with tempfile.TemporaryDirectory() as td:
        ruta_sin = os.path.join(td, "sin")
        with open(ruta_sin, "w",
                  encoding="utf-8") as f:
            f.write(prog_sin.signos() + "\n")
        r = subprocess.run(
            [os.path.join(EJ, "signos"), ruta_sin],
            capture_output=True, timeout=300)
        assert r.returncode == 0, llaves
        grafo_sin = open(ruta_sin, "rb").read()
        r = subprocess.run(
            [os.path.join(EJ, "voidc-auto"),
             ruta_sin],
            capture_output=True, timeout=300)
        assert r.returncode == 9, (
            llaves, r.returncode)
        assert hv.compila_oraculo(
            grafo_sin) is None, llaves
print("ocsp-red-signos sin llaves: no "
      "compila x86 ni ARM (minimo privilegio)")
# ARM gen0 == gen1 == oraculo == eco ==
# prueba-termux byte a byte.
with tempfile.TemporaryDirectory() as td:
    grafo_ocsp_red = grafo_de(
        signos_ocsp_red, td, "ocsp-red-grafo")
    oraculo_ocsp_red = hv.compila_oraculo(
        grafo_ocsp_red)
    assert oraculo_ocsp_red
    assert oraculo_ocsp_red == open(
        os.path.join(
            ECO, "ocsp-red-signos-arm64"),
        "rb").read()
    assert oraculo_ocsp_red == open(
        os.path.join(
            TERMUX, "ocsp-red-signos-arm64"),
        "rb").read()
    ruta_grafo = os.path.join(td, "grafo")
    with open(ruta_grafo, "wb") as f:
        f.write(grafo_ocsp_red)
    r0 = subprocess.run(
        [SIM, os.path.join(ECO, "voidc-arm64")],
        input=grafo_ocsp_red,
        capture_output=True, timeout=600)
    assert r0.returncode == 0
    assert r0.stdout == oraculo_ocsp_red
    ruta_gen1 = os.path.join(td, "ocsp-red-gen1")
    with open(ruta_gen1, "wb") as f:
        f.write(oraculo_ocsp_red)
    os.chmod(ruta_gen1, 0o755)
    r1 = subprocess.run(
        [SIM, os.path.join(ECO, "voidc-arm"),
         ruta_grafo],
        capture_output=True, timeout=600)
    assert r1.returncode == 0, r1.stderr
    assert open(ruta_grafo, "rb").read() \
        == oraculo_ocsp_red
print(f"ocsp-red-signos ARM: "
      f"{len(oraculo_ocsp_red)} B gen0 == "
      "gen1 == oraculo == eco == "
      "prueba-termux byte a byte")
# Corrida real x86 y ARM en simulador
# contra servidor loopback, con vetos
# extra que la insignia no repite:
# duplicada, sin Content-Type, CL cero,
# CL con cero a la izquierda, nombre con
# caso distinto ok, HTTP/1.0 ok (el
# responder real habla 1.0), cuerpo y
# peticion en el tope 65536 ok, peticion
# ausente/no-DER/enorme y sin lista de
# revocacion EXTERNA (2022, evidencia
# truncada).
CUERPO_TOPE_OCSP = b"\x30" + bytes(65535)
PETICION_TOPE = b"\x30" + bytes(65535)
PETICION_CHICA = b"\x30\x03\x02\x01\x05"


def http_ocsp(cuerpo,
              ct=b"application/ocsp-response",
              status=b"200 OK", extra=b"",
              cl=None, cola=b"",
              nombre_ct=b"Content-Type",
              version=b"HTTP/1.1"):
    if cl is None:
        cl = len(cuerpo)
    return (version + b" " + status
            + b"\r\n" + nombre_ct + b": " + ct
            + b"\r\nContent-Length: "
            + str(cl).encode()
            + b"\r\n" + extra + b"\r\n"
            + cuerpo + cola)


def corre_ocsp_red(cmd, respuesta,
                   peticion=PETICION_CHICA,
                   con_lista=True):
    with tempfile.TemporaryDirectory() as td:
        if con_lista:
            open(os.path.join(
                td, "void-externa.revoca"),
                "w").close()
        if peticion is not None:
            with open(os.path.join(
                    td, "tls-ocsp-peticion.der"),
                    "wb") as f:
                f.write(peticion)
        destino = os.path.join(
            td, "tls-ocsp-descargada.der")
        with open(destino, "wb") as f:
            f.write(b"evidencia-vieja")
        oyente = None
        hilo = None
        if respuesta is not None:
            oyente = socket.socket()
            oyente.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_REUSEADDR, 1)
            oyente.bind(("127.0.0.1", 18467))
            oyente.listen(1)
            # Timeout corto: los casos que
            # nunca conectan (sin lista) tienen
            # que soltar el puerto.
            oyente.settimeout(3)

            def sirve():
                try:
                    conn, _d = oyente.accept()
                    with conn:
                        conn.settimeout(15)
                        datos = b""
                        while b"\r\n\r\n" \
                                not in datos:
                            trozo = conn.recv(65536)
                            if not trozo:
                                break
                            datos += trozo
                        cab, resto = datos.split(
                            b"\r\n\r\n", 1)
                        largo = int([
                            l for l in
                            cab.split(b"\r\n")
                            if l.lower().startswith(
                                b"content-length:")
                        ][0].split(b":", 1)[1])
                        while len(resto) < largo:
                            resto += conn.recv(65536)
                        assert cab == (
                            b"POST /ocsp HTTP/1.1\r\n"
                            b"Host: 127.0.0.1:18467"
                            b"\r\nContent-Type: "
                            b"application/"
                            b"ocsp-request\r\n"
                            b"Content-Length: "
                            + str(len(peticion))
                            .encode()
                            + b"\r\nAccept: "
                            b"application/"
                            b"ocsp-response\r\n"
                            b"Connection: close"), cab
                        assert resto == peticion
                        conn.sendall(respuesta)
                except OSError:
                    pass
                finally:
                    oyente.close()

            import threading as _th
            hilo = _th.Thread(
                target=sirve, daemon=True)
            hilo.start()
        r = corre(cmd, cwd=td, timeout=60)
        if hilo:
            hilo.join(timeout=15)
        contenido = open(destino, "rb").read()
        return r, contenido


bin_ocsp_red = os.path.join(
    ECO, "ocsp-red-signos")
r, contenido = corre_ocsp_red(
    [bin_ocsp_red],
    http_ocsp(CUERPO_TOPE_OCSP),
    peticion=PETICION_TOPE)
assert r.returncode == 0, r.stdout
assert numeros(r.stdout) == [1, 65536]
assert contenido == CUERPO_TOPE_OCSP
r, contenido = corre_ocsp_red(
    [bin_ocsp_red],
    http_ocsp(
        CUERPO_TOPE_OCSP[:100],
        nombre_ct=b"content-type",
        version=b"HTTP/1.0"))
assert r.returncode == 0, r.stdout
assert contenido == CUERPO_TOPE_OCSP[:100]
for que, respuesta in (
        ("duplicada",
         http_ocsp(
             CUERPO_TOPE_OCSP[:100],
             extra=b"Content-Length: 100\r\n")),
        ("sin content-type",
         b"HTTP/1.1 200 OK\r\n"
         b"Content-Length: 4\r\n\r\n"
         b"\x30abc"),
        ("cl cero",
         http_ocsp(b"", cl=0)),
        ("cl cero izquierda",
         http_ocsp(
             CUERPO_TOPE_OCSP[:100]).replace(
                 b"Content-Length: 100",
                 b"Content-Length: 0100")),
        ("location con 200",
         http_ocsp(
             CUERPO_TOPE_OCSP[:100],
             extra=b"Location: "
             b"http://127.0.0.1/otro\r\n")),
        ("content-encoding",
         http_ocsp(
             CUERPO_TOPE_OCSP[:100],
             extra=b"Content-Encoding: "
             b"gzip\r\n")),
        ("version ajena",
         http_ocsp(
             CUERPO_TOPE_OCSP[:100],
             version=b"HTTP/1.2")),
        ("no der",
         http_ocsp(b"NOPE"))):
    r, contenido = corre_ocsp_red(
        [bin_ocsp_red], respuesta)
    assert r.returncode == 9, (que, r.stdout)
    assert numeros(r.stdout) == [0, 2022], que
    assert contenido == b"", que
for que, pet in (("peticion ausente", None),
                 ("peticion no-der", b"NOPE"),
                 ("peticion vacia", b""),
                 ("peticion enorme",
                  b"\x30" + bytes(65536))):
    r, contenido = corre_ocsp_red(
        [bin_ocsp_red], None, peticion=pet)
    assert r.returncode == 9, (que, r.stdout)
    assert numeros(r.stdout) == [0, 2022], que
    assert contenido == b"", que
r, contenido = corre_ocsp_red(
    [bin_ocsp_red],
    http_ocsp(CUERPO_TOPE_OCSP[:100]),
    con_lista=False)
assert r.returncode == 9
assert numeros(r.stdout) == [0, 2022]
assert contenido == b""
# ARM en simulador: ok y veto.
r, contenido = corre_ocsp_red(
    [SIM, os.path.join(
        ECO, "ocsp-red-signos-arm64")],
    http_ocsp(CUERPO_TOPE_OCSP[:1000]))
assert r.returncode == 0, r.stdout + r.stderr
assert numeros(r.stdout) == [1, 1000]
assert contenido == CUERPO_TOPE_OCSP[:1000]
r, contenido = corre_ocsp_red(
    [SIM, os.path.join(
        ECO, "ocsp-red-signos-arm64")],
    http_ocsp(CUERPO_TOPE_OCSP[:1000],
              status=b"404 Not Found"))
assert r.returncode == 9, r.stdout
assert numeros(r.stdout) == [0, 2022]
assert contenido == b""
ms_ocsp_red = (time.perf_counter() - t0) * 1000
print(f"ocsp-red-signos v161 extras: "
      f"x86 {len(elf_x86_ocsp_red)} B y ARM "
      f"simulador ok/veto, tope 65536 "
      f"exacto en peticion y cuerpo, "
      "duplicada/sin-CT/CL-cero/cero-"
      "izquierda/Location/Content-"
      "Encoding/version-ajena/no-DER/"
      "peticion-ausente/no-DER/enorme/"
      "sin-lista "
      f"2022 con evidencia en 0 B, "
      f"{ms_ocsp_red:.1f} ms; C30 cumple "
      "solo medido via valida, C13 sigue "
      "no_cumple")


# --- handshake TLS general en signos v162 ---
import hace_tls as ht162
t0 = time.perf_counter()
# Certs de catalogo leidos sin generar:
# en --publico falta la privada EC y el
# default lee_cert_ecdsa regeneraria el
# cert publico, rompiendo el pin fijado.
_cert_r_cat, _s, _pin_r_cat, _n_r_cat = \
    ht162.lee_cert_archivo(
        os.path.join(ECO, "tls-cert.pem"))
_cert_e_cat, _s, _pin_e_cat, _q_e_cat = \
    ht162.lee_cert_ecdsa_archivo(
        os.path.join(ECO, "tls-ecdsa-cert.pem"))


def cliente_general_cat(llaves=None):
    return ht162.construye_general(
        llaves=llaves, pin=_pin_r_cat,
        modulo=_n_r_cat, pin_ec=_pin_e_cat,
        q_ecdsa=_q_e_cat)


def servidor_general_cat(llaves=None):
    return ht162.construye_servidor_general(
        llaves=llaves, cert=_cert_r_cat,
        modulo=_n_r_cat, cert_ec=_cert_e_cat,
        q_ecdsa=_q_e_cat)
# Signos regeneran exactos y el ELF x86 de
# eco es el recompilado byte a byte.
for nombre162, prog162 in (
        ("tls-cliente-general",
         cliente_general_cat()),
        ("tls-servidor-general",
         servidor_general_cat())):
    signos162 = prog162.signos() + "\n"
    assert signos162.encode() == open(
        os.path.join(ECO, nombre162 + ".signos"),
        "rb").read(), nombre162
    with tempfile.TemporaryDirectory() as td:
        recompilado = compila_x86(
            signos162, os.path.join(td, nombre162))
        elf162 = open(recompilado, "rb").read()
    assert elf162 == open(
        os.path.join(ECO, nombre162), "rb").read(), \
        nombre162
print("pareja general signos regeneran exactos y "
      "ELF x86 de eco byte a byte")
# Sin llaves no compila: ni sin ninguna ni
# subconjunto propio (x86 voidc-auto exit 9
# y ARM oraculo None). Minimo privilegio:
# cliente azar+EXTERNA id 162, servidor
# red+azar+archivo.leer.
for constructor162, llaves_todas in (
        (cliente_general_cat,
         ["LLAVE_AZAR", "LLAVE_EXTERNA"]),
        (servidor_general_cat,
         ["LLAVE_RED", "LLAVE_AZAR",
          "LLAVE_ARCHIVO_LEER"])):
    subconjuntos = [[]]
    for i in range(len(llaves_todas)):
        subconjuntos.append(
            llaves_todas[:i] + llaves_todas[i + 1:])
    if len(llaves_todas) == 3:
        subconjuntos += [[llaves_todas[0]],
                         [llaves_todas[1]],
                         [llaves_todas[2]]]
    for llaves in subconjuntos:
        prog_sin = constructor162(llaves=llaves)
        with tempfile.TemporaryDirectory() as td:
            ruta_sin = os.path.join(td, "sin")
            with open(ruta_sin, "w",
                      encoding="utf-8") as f:
                f.write(prog_sin.signos() + "\n")
            r = subprocess.run(
                [os.path.join(EJ, "signos"), ruta_sin],
                capture_output=True, timeout=300)
            assert r.returncode == 0, llaves
            grafo_sin = open(ruta_sin, "rb").read()
            r = subprocess.run(
                [os.path.join(EJ, "voidc-auto"),
                 ruta_sin],
                capture_output=True, timeout=300)
            assert r.returncode == 9, (
                llaves, r.returncode)
            assert hv.compila_oraculo(
                grafo_sin) is None, llaves
print("pareja general sin llaves: no compila "
      "x86 ni ARM (minimo privilegio)")
# ARM gen0 == gen1 == oraculo == eco ==
# prueba-termux byte a byte, ambas piezas.
for nombre162, prog162 in (
        ("tls-cliente-general",
         cliente_general_cat()),
        ("tls-servidor-general",
         servidor_general_cat())):
    signos162 = prog162.signos() + "\n"
    with tempfile.TemporaryDirectory() as td:
        grafo162 = grafo_de(signos162, td, "grafo")
        oraculo162 = hv.compila_oraculo(grafo162)
        assert oraculo162
        assert oraculo162 == open(
            os.path.join(ECO, nombre162 + "-arm64"),
            "rb").read(), nombre162
        assert oraculo162 == open(
            os.path.join(TERMUX, nombre162 + "-arm64"),
            "rb").read(), nombre162
        ruta_grafo = os.path.join(td, "grafo")
        with open(ruta_grafo, "wb") as f:
            f.write(grafo162)
        r0 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm64")],
            input=grafo162,
            capture_output=True, timeout=600)
        assert r0.returncode == 0, nombre162
        assert r0.stdout == oraculo162, nombre162
        r1 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm"),
             ruta_grafo],
            capture_output=True, timeout=600)
        assert r1.returncode == 0, (nombre162,
                                    r1.stderr)
        assert open(ruta_grafo, "rb").read() \
            == oraculo162, nombre162
    print(f"{nombre162} ARM: {len(oraculo162)} B "
          "gen0 == gen1 == oraculo == eco == "
          "prueba-termux byte a byte")
# Corrida ARM en simulador: servidor ARM
# contra s_client x25519+RSA-PSS y cliente
# ARM contra s_server secp256r1+ECDSA, con
# certs/claves frescos propios en temporal
# y pareja recompilada x86/ARM contra esos
# pins (las privadas de catalogo no viajan
# en el paquete publico; corre igual en
# --publico).
with tempfile.TemporaryDirectory() as td:
    dir_srv162 = os.path.join(td, "srv")
    dir_cli162 = os.path.join(td, "cli")
    os.makedirs(dir_srv162)
    os.makedirs(dir_cli162)
    def genera162(nombre, args):
        cert_pem = os.path.join(td, nombre + ".pem")
        clave_pem = os.path.join(
            td, nombre + "-clave.pem")
        r = corre(["openssl", "req", "-x509"] + args
                  + ["-keyout", clave_pem, "-out",
                     cert_pem, "-days", "3650",
                     "-nodes", "-subj",
                     "/CN=void.local", "-addext",
                     "subjectAltName=DNS:void.local,"
                     "IP:127.0.0.1"])
        assert r.returncode == 0, r.stderr
        return cert_pem, clave_pem
    cert_rsa162, clave_rsa162 = genera162(
        "rsa162", ["-newkey", "rsa:2048"])
    cert_ec162, clave_ec162 = genera162(
        "ec162", ["-newkey", "ec", "-pkeyopt",
                  "ec_paramgen_curve:P-256"])
    cert_r162, _s, pin_r162, n_r162 = \
        ht162.lee_cert_archivo(cert_rsa162)
    cert_e162, _s, pin_e162, q_e162 = \
        ht162.lee_cert_ecdsa_archivo(cert_ec162)
    prog_cli162 = ht162.construye_general(
        pin=pin_r162, modulo=n_r162,
        pin_ec=pin_e162, q_ecdsa=q_e162)
    prog_srv162 = ht162.construye_servidor_general(
        cert=cert_r162, modulo=n_r162,
        cert_ec=cert_e162, q_ecdsa=q_e162)
    cli_x86_162 = compila_x86(
        prog_cli162.signos() + "\n",
        os.path.join(td, "cliente-general"))
    srv_x86_162 = compila_x86(
        prog_srv162.signos() + "\n",
        os.path.join(td, "servidor-general"))
    cli_arm162 = os.path.join(
        td, "cliente-general-arm64")
    with open(cli_arm162, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            prog_cli162.signos() + "\n", td,
            "grafo-cli162")))
    os.chmod(cli_arm162, 0o755)
    srv_arm162 = os.path.join(
        td, "servidor-general-arm64")
    with open(srv_arm162, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            prog_srv162.signos() + "\n", td,
            "grafo-srv162")))
    os.chmod(srv_arm162, 0o755)
    for origen, destino in (
            (clave_rsa162,
             "tls-general-rsa-clave.pem"),
            (clave_ec162,
             "tls-general-ec-clave.pem")):
        ruta = os.path.join(dir_srv162, destino)
        shutil.copy(origen, ruta)
        os.chmod(ruta, 0o600)
    open(os.path.join(dir_cli162,
                      "void-externa.revoca"),
         "w").close()
    proc = subprocess.Popen(
        [SIM, srv_arm162],
        cwd=dir_srv162, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    # En simulador validar ambas claves
    # antes de escuchar tarda segundos:
    # esperar a que el puerto abra sin
    # conectar (una conexion de sondeo
    # consumiria el unico accept).
    for _ in range(120):
        r_ss = subprocess.run(
            ["ss", "-ltn"], capture_output=True,
            text=True)
        if "18468" in r_ss.stdout:
            break
        time.sleep(0.5)
    r = subprocess.run(
        ["openssl", "s_client", "-connect",
         "127.0.0.1:18468", "-tls1_3",
         "-ciphersuites",
         "TLS_CHACHA20_POLY1305_SHA256",
         "-groups", "X25519", "-sigalgs",
         "rsa_pss_rsae_sha256",
         "-servername", "void.local",
         "-alpn", "void/1", "-CAfile",
         cert_rsa162,
         "-verify_return_error"],
        input="void", capture_output=True,
        text=True, timeout=300)
    out_srv162 = proc.communicate(timeout=300)[0]
    assert "Verification: OK" in r.stdout, \
        r.stdout[-500:]
    assert proc.returncode == 0, out_srv162
    assert [int(x) for x in
            out_srv162.split()[:3]] \
        == [18468, 1, 4], out_srv162
    proc = subprocess.Popen(
        ["openssl", "s_server", "-accept",
         "127.0.0.1:18468", "-cert", cert_ec162,
         "-key", clave_ec162,
         "-tls1_3", "-ciphersuites",
         "TLS_CHACHA20_POLY1305_SHA256",
         "-groups", "prime256v1", "-sigalgs",
         "ecdsa_secp256r1_sha256",
         "-alpn", "void/1"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    time.sleep(0.3)
    try:
        proc.stdin.write("void")
        proc.stdin.flush()
    except BrokenPipeError:
        pass
    r = corre([SIM, cli_arm162],
        cwd=dir_cli162, timeout=300)
    time.sleep(0.2)
    proc.kill()
    out162 = proc.communicate()[0]
    assert r.returncode == 0, r.stdout + r.stderr
    assert [int(x) for x in
            r.stdout.split()[:2]] \
        == [1, 4], r.stdout
    assert ("ALPN protocol: void/1" in out162
            or "ALPN protocols selected: void/1"
            in out162), out162
    # Clave ajena en el servidor: 2011 sin
    # escuchar, RSA y EC por separado.
    for nombre_clave, args_clave in (
            ("tls-general-rsa-clave.pem",
             ["genpkey", "-algorithm", "RSA",
              "-pkeyopt", "rsa_keygen_bits:2048"]),
            ("tls-general-ec-clave.pem",
             ["genpkey", "-algorithm", "EC",
              "-pkeyopt",
              "ec_paramgen_curve:P-256"])):
        dir_malo = os.path.join(
            td, "malo-" + nombre_clave)
        os.makedirs(dir_malo)
        for origen, destino in (
                (clave_rsa162,
                 "tls-general-rsa-clave.pem"),
                (clave_ec162,
                 "tls-general-ec-clave.pem")):
            ruta = os.path.join(dir_malo, destino)
            shutil.copy(origen, ruta)
            os.chmod(ruta, 0o600)
        r = corre(["openssl"] + args_clave
                  + ["-out", os.path.join(
                      dir_malo, nombre_clave)])
        assert r.returncode == 0, r.stderr
        os.chmod(os.path.join(dir_malo, nombre_clave),
                 0o600)
        r = corre([srv_x86_162],
            cwd=dir_malo, timeout=120)
        assert r.returncode == 9, r.stdout
        assert [int(x) for x in r.stdout.split()] \
            == [0, 2011], r.stdout
    # Punto secp256r1 fuera de curva en
    # ServerHello sintetico: veto 2023.
    escucha162 = socket.socket()
    escucha162.setsockopt(socket.SOL_SOCKET,
                          socket.SO_REUSEADDR, 1)
    escucha162.bind(("127.0.0.1", 18468))
    escucha162.listen(1)
    escucha162.settimeout(30)

    def atiende162():
        conn, _ = escucha162.accept()
        datos = b""
        while len(datos) < 5 or len(datos) < \
                5 + int.from_bytes(datos[3:5], "big"):
            trozo = conn.recv(65536)
            if not trozo:
                break
            datos += trozo
        sid_len = datos[43]
        sid = datos[44:44 + sid_len]
        punto = b"\x04" + (1).to_bytes(32, "big") \
            + (1).to_bytes(32, "big")
        ext = (b"\x00\x2b\x00\x02\x03\x04"
               b"\x00\x33\x00\x45\x00\x17\x00\x41"
               + punto)
        cuerpo = (b"\x03\x03" + bytes(32)
                  + bytes([len(sid)]) + sid
                  + b"\x13\x03\x00"
                  + len(ext).to_bytes(2, "big") + ext)
        hs = (b"\x02" + len(cuerpo).to_bytes(3, "big")
              + cuerpo)
        conn.sendall(b"\x16\x03\x03"
                     + len(hs).to_bytes(2, "big") + hs)
        conn.close()
        escucha162.close()

    import threading as _threading162
    hilo162 = _threading162.Thread(
        target=atiende162, daemon=True)
    hilo162.start()
    r = corre([cli_x86_162],
        cwd=dir_cli162, timeout=120)
    hilo162.join(timeout=10)
    assert r.returncode == 9, r.stdout
    assert [int(x) for x in r.stdout.split()][:2] \
        == [0, 2023], r.stdout
ms_general162 = (time.perf_counter() - t0) * 1000
print(f"handshake general en signos v162 extras: "
      f"signos/ELF exactos, sin-llaves x86/ARM, "
      f"ARM gen0=gen1=oraculo=eco=termux y "
      f"corrida en simulador ambas piezas "
      f"contra OpenSSL, clave ajena RSA/EC "
      f"2011, punto fuera de curva 2023, "
      f"{ms_general162:.1f} ms; C31 cumple "
      f"solo medido en la insignia "
      f"tls_general_signos, C13 sigue "
      f"no_cumple sin AES-GCM/secp384r1/HRR")

# --- AES-GCM TLS en signos v163 ---
import hace_tls as ht163
t0 = time.perf_counter()
# Certs de catalogo leidos sin generar,
# igual que la pareja general v162.


def cliente_aesgcm_cat(llaves=None):
    return ht163.construye_aesgcm(
        llaves=llaves, pin=_pin_r_cat,
        modulo=_n_r_cat, pin_ec=_pin_e_cat,
        q_ecdsa=_q_e_cat)


def servidor_aesgcm_cat(llaves=None):
    return ht163.construye_servidor_aesgcm(
        llaves=llaves, cert=_cert_r_cat,
        modulo=_n_r_cat, cert_ec=_cert_e_cat,
        q_ecdsa=_q_e_cat)
# Signos regeneran exactos y el ELF x86 de
# eco es el recompilado byte a byte.
for nombre163, prog163 in (
        ("tls-cliente-aesgcm",
         cliente_aesgcm_cat()),
        ("tls-servidor-aesgcm",
         servidor_aesgcm_cat())):
    signos163 = prog163.signos() + "\n"
    assert signos163.encode() == open(
        os.path.join(ECO, nombre163 + ".signos"),
        "rb").read(), nombre163
    with tempfile.TemporaryDirectory() as td:
        recompilado = compila_x86(
            signos163, os.path.join(td, nombre163))
        elf163 = open(recompilado, "rb").read()
    assert elf163 == open(
        os.path.join(ECO, nombre163), "rb").read(), \
        nombre163
print("pareja aesgcm signos regeneran exactos y "
      "ELF x86 de eco byte a byte")
# Sin llaves no compila: ni sin ninguna ni
# subconjunto propio (x86 voidc-auto exit 9
# y ARM oraculo None). Minimo privilegio:
# cliente azar+EXTERNA id 163, servidor
# red+azar+archivo.leer.
for constructor163, llaves_todas in (
        (cliente_aesgcm_cat,
         ["LLAVE_AZAR", "LLAVE_EXTERNA"]),
        (servidor_aesgcm_cat,
         ["LLAVE_RED", "LLAVE_AZAR",
          "LLAVE_ARCHIVO_LEER"])):
    subconjuntos = [[]]
    for i in range(len(llaves_todas)):
        subconjuntos.append(
            llaves_todas[:i] + llaves_todas[i + 1:])
    if len(llaves_todas) == 3:
        subconjuntos += [[llaves_todas[0]],
                         [llaves_todas[1]],
                         [llaves_todas[2]]]
    for llaves in subconjuntos:
        prog_sin = constructor163(llaves=llaves)
        with tempfile.TemporaryDirectory() as td:
            ruta_sin = os.path.join(td, "sin")
            with open(ruta_sin, "w",
                      encoding="utf-8") as f:
                f.write(prog_sin.signos() + "\n")
            r = subprocess.run(
                [os.path.join(EJ, "signos"), ruta_sin],
                capture_output=True, timeout=300)
            assert r.returncode == 0, llaves
            grafo_sin = open(ruta_sin, "rb").read()
            r = subprocess.run(
                [os.path.join(EJ, "voidc-auto"),
                 ruta_sin],
                capture_output=True, timeout=300)
            assert r.returncode == 9, (
                llaves, r.returncode)
            assert hv.compila_oraculo(
                grafo_sin) is None, llaves
print("pareja aesgcm sin llaves: no compila "
      "x86 ni ARM (minimo privilegio)")
# ARM gen0 == gen1 == oraculo == eco ==
# prueba-termux byte a byte, ambas piezas.
for nombre163, prog163 in (
        ("tls-cliente-aesgcm",
         cliente_aesgcm_cat()),
        ("tls-servidor-aesgcm",
         servidor_aesgcm_cat())):
    signos163 = prog163.signos() + "\n"
    with tempfile.TemporaryDirectory() as td:
        grafo163 = grafo_de(signos163, td, "grafo")
        oraculo163 = hv.compila_oraculo(grafo163)
        assert oraculo163
        assert oraculo163 == open(
            os.path.join(ECO, nombre163 + "-arm64"),
            "rb").read(), nombre163
        assert oraculo163 == open(
            os.path.join(TERMUX, nombre163 + "-arm64"),
            "rb").read(), nombre163
        ruta_grafo = os.path.join(td, "grafo")
        with open(ruta_grafo, "wb") as f:
            f.write(grafo163)
        r0 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm64")],
            input=grafo163,
            capture_output=True, timeout=600)
        assert r0.returncode == 0, nombre163
        assert r0.stdout == oraculo163, nombre163
        r1 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm"),
             ruta_grafo],
            capture_output=True, timeout=600)
        assert r1.returncode == 0, (nombre163,
                                    r1.stderr)
        assert open(ruta_grafo, "rb").read() \
            == oraculo163, nombre163
    print(f"{nombre163} ARM: {len(oraculo163)} B "
          "gen0 == gen1 == oraculo == eco == "
          "prueba-termux byte a byte")
# Corrida ARM en simulador forzando
# AES-128-GCM: servidor ARM contra
# s_client x25519+RSA-PSS y cliente ARM
# contra s_server secp256r1+ECDSA, con
# certs/claves frescos propios en temporal
# y pareja recompilada x86/ARM contra esos
# pins (las privadas de catalogo no viajan
# en el paquete publico; corre igual en
# --publico).
with tempfile.TemporaryDirectory() as td:
    dir_srv163 = os.path.join(td, "srv")
    dir_cli163 = os.path.join(td, "cli")
    os.makedirs(dir_srv163)
    os.makedirs(dir_cli163)
    def genera163(nombre, args):
        cert_pem = os.path.join(td, nombre + ".pem")
        clave_pem = os.path.join(
            td, nombre + "-clave.pem")
        r = corre(["openssl", "req", "-x509"] + args
                  + ["-keyout", clave_pem, "-out",
                     cert_pem, "-days", "3650",
                     "-nodes", "-subj",
                     "/CN=void.local", "-addext",
                     "subjectAltName=DNS:void.local,"
                     "IP:127.0.0.1"])
        assert r.returncode == 0, r.stderr
        return cert_pem, clave_pem
    cert_rsa163, clave_rsa163 = genera163(
        "rsa163", ["-newkey", "rsa:2048"])
    cert_ec163, clave_ec163 = genera163(
        "ec163", ["-newkey", "ec", "-pkeyopt",
                  "ec_paramgen_curve:P-256"])
    cert_r163, _s, pin_r163, n_r163 = \
        ht163.lee_cert_archivo(cert_rsa163)
    cert_e163, _s, pin_e163, q_e163 = \
        ht163.lee_cert_ecdsa_archivo(cert_ec163)
    prog_cli163 = ht163.construye_aesgcm(
        pin=pin_r163, modulo=n_r163,
        pin_ec=pin_e163, q_ecdsa=q_e163)
    prog_srv163 = ht163.construye_servidor_aesgcm(
        cert=cert_r163, modulo=n_r163,
        cert_ec=cert_e163, q_ecdsa=q_e163)
    cli_x86_163 = compila_x86(
        prog_cli163.signos() + "\n",
        os.path.join(td, "cliente-aesgcm"))
    srv_x86_163 = compila_x86(
        prog_srv163.signos() + "\n",
        os.path.join(td, "servidor-aesgcm"))
    cli_arm163 = os.path.join(
        td, "cliente-aesgcm-arm64")
    with open(cli_arm163, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            prog_cli163.signos() + "\n", td,
            "grafo-cli163")))
    os.chmod(cli_arm163, 0o755)
    srv_arm163 = os.path.join(
        td, "servidor-aesgcm-arm64")
    with open(srv_arm163, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            prog_srv163.signos() + "\n", td,
            "grafo-srv163")))
    os.chmod(srv_arm163, 0o755)
    for origen, destino in (
            (clave_rsa163,
             "tls-general-rsa-clave.pem"),
            (clave_ec163,
             "tls-general-ec-clave.pem")):
        ruta = os.path.join(dir_srv163, destino)
        shutil.copy(origen, ruta)
        os.chmod(ruta, 0o600)
    open(os.path.join(dir_cli163,
                      "void-externa.revoca"),
         "w").close()
    proc = subprocess.Popen(
        [SIM, srv_arm163],
        cwd=dir_srv163, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    # En simulador validar ambas claves
    # antes de escuchar tarda segundos:
    # esperar a que el puerto abra sin
    # conectar (una conexion de sondeo
    # consumiria el unico accept).
    for _ in range(120):
        r_ss = subprocess.run(
            ["ss", "-ltn"], capture_output=True,
            text=True)
        if "18469" in r_ss.stdout:
            break
        time.sleep(0.5)
    r = subprocess.run(
        ["openssl", "s_client", "-connect",
         "127.0.0.1:18469", "-tls1_3",
         "-ciphersuites",
         "TLS_AES_128_GCM_SHA256",
         "-groups", "X25519", "-sigalgs",
         "rsa_pss_rsae_sha256",
         "-servername", "void.local",
         "-alpn", "void/1", "-CAfile",
         cert_rsa163,
         "-verify_return_error"],
        input="void", capture_output=True,
        text=True, timeout=300)
    out_srv163 = proc.communicate(timeout=300)[0]
    assert "Verification: OK" in r.stdout, \
        r.stdout[-500:]
    assert "TLS_AES_128_GCM_SHA256" in r.stdout, \
        r.stdout[-500:]
    assert proc.returncode == 0, out_srv163
    assert [int(x) for x in
            out_srv163.split()[:3]] \
        == [18469, 1, 4], (out_srv163,
                           r.stdout[-800:],
                           r.stderr[-400:])
    proc = subprocess.Popen(
        ["openssl", "s_server", "-accept",
         "127.0.0.1:18469", "-cert", cert_ec163,
         "-key", clave_ec163,
         "-tls1_3", "-ciphersuites",
         "TLS_AES_128_GCM_SHA256",
         "-groups", "prime256v1", "-sigalgs",
         "ecdsa_secp256r1_sha256",
         "-alpn", "void/1"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    time.sleep(0.3)
    try:
        proc.stdin.write("void")
        proc.stdin.flush()
    except BrokenPipeError:
        pass
    r = corre([SIM, cli_arm163],
        cwd=dir_cli163, timeout=300)
    time.sleep(0.2)
    proc.kill()
    out163 = proc.communicate()[0]
    assert r.returncode == 0, r.stdout + r.stderr
    assert [int(x) for x in
            r.stdout.split()[:2]] \
        == [1, 4], r.stdout
    assert ("ALPN protocol: void/1" in out163
            or "ALPN protocols selected: void/1"
            in out163), out163
    # Clave ajena en el servidor: 2011 sin
    # escuchar, RSA y EC por separado.
    for nombre_clave, args_clave in (
            ("tls-general-rsa-clave.pem",
             ["genpkey", "-algorithm", "RSA",
              "-pkeyopt", "rsa_keygen_bits:2048"]),
            ("tls-general-ec-clave.pem",
             ["genpkey", "-algorithm", "EC",
              "-pkeyopt",
              "ec_paramgen_curve:P-256"])):
        dir_malo = os.path.join(
            td, "malo-" + nombre_clave)
        os.makedirs(dir_malo)
        for origen, destino in (
                (clave_rsa163,
                 "tls-general-rsa-clave.pem"),
                (clave_ec163,
                 "tls-general-ec-clave.pem")):
            ruta = os.path.join(dir_malo, destino)
            shutil.copy(origen, ruta)
            os.chmod(ruta, 0o600)
        r = corre(["openssl"] + args_clave
                  + ["-out", os.path.join(
                      dir_malo, nombre_clave)])
        assert r.returncode == 0, r.stderr
        os.chmod(os.path.join(dir_malo, nombre_clave),
                 0o600)
        r = corre([srv_x86_163],
            cwd=dir_malo, timeout=120)
        assert r.returncode == 9, r.stdout
        assert [int(x) for x in r.stdout.split()] \
            == [0, 2011], r.stdout
    # Tag GCM alterado cliente->servidor por
    # proxy: el servidor veta 2004 sin eco.
    # s_client AES conecta al proxy 18569, el
    # proxy reenvia al servidor void 18469 y
    # voltea el ultimo byte del primer
    # registro cifrado (tipo 23, Finished).
    import threading as _threading163
    escucha163 = socket.socket()
    escucha163.setsockopt(socket.SOL_SOCKET,
                          socket.SO_REUSEADDR, 1)
    escucha163.bind(("127.0.0.1", 18569))
    escucha163.listen(1)
    escucha163.settimeout(60)

    def proxy163():
        cli_c, _ = escucha163.accept()
        srv_c = socket.create_connection(
            ("127.0.0.1", 18469), timeout=60)

        def bombea(origen, destino, altera):
            datos = b""
            alterado = False
            try:
                while True:
                    trozo = origen.recv(65536)
                    if not trozo:
                        break
                    datos += trozo
                    while len(datos) >= 5:
                        largo = 5 + int.from_bytes(
                            datos[3:5], "big")
                        if len(datos) < largo:
                            break
                        registro = bytearray(
                            datos[:largo])
                        datos = datos[largo:]
                        if (altera and not alterado
                                and registro[0] == 23):
                            registro[-1] ^= 1
                            alterado = True
                        destino.sendall(bytes(registro))
            except OSError:
                pass
            try:
                destino.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        hilos = [_threading163.Thread(
                     target=bombea,
                     args=(cli_c, srv_c, True),
                     daemon=True),
                 _threading163.Thread(
                     target=bombea,
                     args=(srv_c, cli_c, False),
                     daemon=True)]
        for hilo in hilos:
            hilo.start()
        for hilo in hilos:
            hilo.join(timeout=60)
        cli_c.close()
        srv_c.close()
        escucha163.close()

    hilo163 = _threading163.Thread(
        target=proxy163, daemon=True)
    hilo163.start()
    proc = subprocess.Popen(
        [srv_x86_163], cwd=dir_srv163,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    time.sleep(0.3)
    r = subprocess.run(
        ["openssl", "s_client", "-connect",
         "127.0.0.1:18569", "-tls1_3",
         "-ciphersuites",
         "TLS_AES_128_GCM_SHA256",
         "-groups", "X25519", "-sigalgs",
         "rsa_pss_rsae_sha256",
         "-servername", "void.local",
         "-alpn", "void/1", "-CAfile",
         cert_rsa163,
         "-verify_return_error"],
        input="void", capture_output=True,
        text=True, timeout=120)
    out_srv163 = proc.communicate(timeout=120)[0]
    hilo163.join(timeout=10)
    assert proc.returncode == 9, out_srv163
    assert [int(x) for x in
            out_srv163.split()][:3] \
        == [18469, 0, 2004], out_srv163
ms_aesgcm163 = (time.perf_counter() - t0) * 1000
print(f"AES-GCM TLS en signos v163 extras: "
      f"signos/ELF exactos, sin-llaves x86/ARM, "
      f"ARM gen0=gen1=oraculo=eco=termux y "
      f"corrida en simulador ambas piezas "
      f"contra OpenSSL forzando AES-128-GCM, "
      f"clave ajena RSA/EC 2011, tag GCM "
      f"alterado 2004, "
      f"{ms_aesgcm163:.1f} ms; C32 cumple "
      f"solo medido en la insignia "
      f"tls_aesgcm_signos, C13 sigue "
      f"no_cumple sin AES-256-GCM/secp384r1/HRR")


# --- AES-256-GCM/SHA-384 TLS en signos v164 ---
import hace_tls as ht164
t0 = time.perf_counter()
# Certs de catalogo leidos sin generar,
# igual que la pareja general v162.


def cliente_aes256_cat(llaves=None):
    return ht164.construye_aes256(
        llaves=llaves, pin=_pin_r_cat,
        modulo=_n_r_cat, pin_ec=_pin_e_cat,
        q_ecdsa=_q_e_cat)


def servidor_aes256_cat(llaves=None):
    return ht164.construye_servidor_aes256(
        llaves=llaves, cert=_cert_r_cat,
        modulo=_n_r_cat, cert_ec=_cert_e_cat,
        q_ecdsa=_q_e_cat)
# Signos regeneran exactos y el ELF x86 de
# eco es el recompilado byte a byte.
for nombre164, prog164 in (
        ("tls-cliente-aes256",
         cliente_aes256_cat()),
        ("tls-servidor-aes256",
         servidor_aes256_cat())):
    signos164 = prog164.signos() + "\n"
    assert signos164.encode() == open(
        os.path.join(ECO, nombre164 + ".signos"),
        "rb").read(), nombre164
    with tempfile.TemporaryDirectory() as td:
        recompilado = compila_x86(
            signos164, os.path.join(td, nombre164))
        elf164 = open(recompilado, "rb").read()
    assert elf164 == open(
        os.path.join(ECO, nombre164), "rb").read(), \
        nombre164
print("pareja aes256 signos regeneran exactos y "
      "ELF x86 de eco byte a byte")
# Sin llaves no compila: ni sin ninguna ni
# subconjunto propio (x86 voidc-auto exit 9
# y ARM oraculo None). Minimo privilegio:
# cliente azar+EXTERNA id 164, servidor
# red+azar+archivo.leer.
for constructor164, llaves_todas in (
        (cliente_aes256_cat,
         ["LLAVE_AZAR", "LLAVE_EXTERNA"]),
        (servidor_aes256_cat,
         ["LLAVE_RED", "LLAVE_AZAR",
          "LLAVE_ARCHIVO_LEER"])):
    subconjuntos = [[]]
    for i in range(len(llaves_todas)):
        subconjuntos.append(
            llaves_todas[:i] + llaves_todas[i + 1:])
    if len(llaves_todas) == 3:
        subconjuntos += [[llaves_todas[0]],
                         [llaves_todas[1]],
                         [llaves_todas[2]]]
    for llaves in subconjuntos:
        prog_sin = constructor164(llaves=llaves)
        with tempfile.TemporaryDirectory() as td:
            ruta_sin = os.path.join(td, "sin")
            with open(ruta_sin, "w",
                      encoding="utf-8") as f:
                f.write(prog_sin.signos() + "\n")
            r = subprocess.run(
                [os.path.join(EJ, "signos"), ruta_sin],
                capture_output=True, timeout=300)
            assert r.returncode == 0, llaves
            grafo_sin = open(ruta_sin, "rb").read()
            r = subprocess.run(
                [os.path.join(EJ, "voidc-auto"),
                 ruta_sin],
                capture_output=True, timeout=300)
            assert r.returncode == 9, (
                llaves, r.returncode)
            assert hv.compila_oraculo(
                grafo_sin) is None, llaves
print("pareja aes256 sin llaves: no compila "
      "x86 ni ARM (minimo privilegio)")
# ARM gen0 == gen1 == oraculo == eco ==
# prueba-termux byte a byte, ambas piezas.
for nombre164, prog164 in (
        ("tls-cliente-aes256",
         cliente_aes256_cat()),
        ("tls-servidor-aes256",
         servidor_aes256_cat())):
    signos164 = prog164.signos() + "\n"
    with tempfile.TemporaryDirectory() as td:
        grafo164 = grafo_de(signos164, td, "grafo")
        oraculo164 = hv.compila_oraculo(grafo164)
        assert oraculo164
        assert oraculo164 == open(
            os.path.join(ECO, nombre164 + "-arm64"),
            "rb").read(), nombre164
        assert oraculo164 == open(
            os.path.join(TERMUX, nombre164 + "-arm64"),
            "rb").read(), nombre164
        ruta_grafo = os.path.join(td, "grafo")
        with open(ruta_grafo, "wb") as f:
            f.write(grafo164)
        r0 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm64")],
            input=grafo164,
            capture_output=True, timeout=600)
        assert r0.returncode == 0, nombre164
        assert r0.stdout == oraculo164, nombre164
        r1 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm"),
             ruta_grafo],
            capture_output=True, timeout=600)
        assert r1.returncode == 0, (nombre164,
                                    r1.stderr)
        assert open(ruta_grafo, "rb").read() \
            == oraculo164, nombre164
    print(f"{nombre164} ARM: {len(oraculo164)} B "
          "gen0 == gen1 == oraculo == eco == "
          "prueba-termux byte a byte")
# Corrida ARM en simulador forzando
# AES-256-GCM: servidor ARM contra
# s_client x25519+RSA-PSS y cliente ARM
# contra s_server secp256r1+ECDSA, con
# certs/claves frescos propios en temporal
# y pareja recompilada x86/ARM contra esos
# pins (las privadas de catalogo no viajan
# en el paquete publico; corre igual en
# --publico).
with tempfile.TemporaryDirectory() as td:
    dir_srv164 = os.path.join(td, "srv")
    dir_cli164 = os.path.join(td, "cli")
    os.makedirs(dir_srv164)
    os.makedirs(dir_cli164)
    def genera164(nombre, args):
        cert_pem = os.path.join(td, nombre + ".pem")
        clave_pem = os.path.join(
            td, nombre + "-clave.pem")
        r = corre(["openssl", "req", "-x509"] + args
                  + ["-keyout", clave_pem, "-out",
                     cert_pem, "-days", "3650",
                     "-nodes", "-subj",
                     "/CN=void.local", "-addext",
                     "subjectAltName=DNS:void.local,"
                     "IP:127.0.0.1"])
        assert r.returncode == 0, r.stderr
        return cert_pem, clave_pem
    cert_rsa164, clave_rsa164 = genera164(
        "rsa164", ["-newkey", "rsa:2048"])
    cert_ec164, clave_ec164 = genera164(
        "ec164", ["-newkey", "ec", "-pkeyopt",
                  "ec_paramgen_curve:P-256"])
    cert_r164, _s, pin_r164, n_r164 = \
        ht164.lee_cert_archivo(cert_rsa164)
    cert_e164, _s, pin_e164, q_e164 = \
        ht164.lee_cert_ecdsa_archivo(cert_ec164)
    prog_cli164 = ht164.construye_aes256(
        pin=pin_r164, modulo=n_r164,
        pin_ec=pin_e164, q_ecdsa=q_e164)
    prog_srv164 = ht164.construye_servidor_aes256(
        cert=cert_r164, modulo=n_r164,
        cert_ec=cert_e164, q_ecdsa=q_e164)
    cli_x86_164 = compila_x86(
        prog_cli164.signos() + "\n",
        os.path.join(td, "cliente-aes256"))
    srv_x86_164 = compila_x86(
        prog_srv164.signos() + "\n",
        os.path.join(td, "servidor-aes256"))
    cli_arm164 = os.path.join(
        td, "cliente-aes256-arm64")
    with open(cli_arm164, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            prog_cli164.signos() + "\n", td,
            "grafo-cli164")))
    os.chmod(cli_arm164, 0o755)
    srv_arm164 = os.path.join(
        td, "servidor-aes256-arm64")
    with open(srv_arm164, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            prog_srv164.signos() + "\n", td,
            "grafo-srv164")))
    os.chmod(srv_arm164, 0o755)
    for origen, destino in (
            (clave_rsa164,
             "tls-general-rsa-clave.pem"),
            (clave_ec164,
             "tls-general-ec-clave.pem")):
        ruta = os.path.join(dir_srv164, destino)
        shutil.copy(origen, ruta)
        os.chmod(ruta, 0o600)
    open(os.path.join(dir_cli164,
                      "void-externa.revoca"),
         "w").close()
    proc = subprocess.Popen(
        [SIM, srv_arm164],
        cwd=dir_srv164, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    # En simulador validar ambas claves
    # antes de escuchar tarda segundos:
    # esperar a que el puerto abra sin
    # conectar (una conexion de sondeo
    # consumiria el unico accept).
    for _ in range(120):
        r_ss = subprocess.run(
            ["ss", "-ltn"], capture_output=True,
            text=True)
        if "18470" in r_ss.stdout:
            break
        time.sleep(0.5)
    r = subprocess.run(
        ["openssl", "s_client", "-connect",
         "127.0.0.1:18470", "-tls1_3",
         "-ciphersuites",
         "TLS_AES_256_GCM_SHA384",
         "-groups", "X25519", "-sigalgs",
         "rsa_pss_rsae_sha256",
         "-servername", "void.local",
         "-alpn", "void/1", "-CAfile",
         cert_rsa164,
         "-verify_return_error"],
        input="void", capture_output=True,
        text=True, timeout=300)
    out_srv164 = proc.communicate(timeout=300)[0]
    assert "Verification: OK" in r.stdout, \
        r.stdout[-500:]
    assert "TLS_AES_256_GCM_SHA384" in r.stdout, \
        r.stdout[-500:]
    assert proc.returncode == 0, out_srv164
    assert [int(x) for x in
            out_srv164.split()[:3]] \
        == [18470, 1, 4], (out_srv164,
                           r.stdout[-800:],
                           r.stderr[-400:])
    proc = subprocess.Popen(
        ["openssl", "s_server", "-accept",
         "127.0.0.1:18470", "-cert", cert_ec164,
         "-key", clave_ec164,
         "-tls1_3", "-ciphersuites",
         "TLS_AES_256_GCM_SHA384",
         "-groups", "prime256v1", "-sigalgs",
         "ecdsa_secp256r1_sha256",
         "-alpn", "void/1"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    time.sleep(0.3)
    try:
        proc.stdin.write("void")
        proc.stdin.flush()
    except BrokenPipeError:
        pass
    r = corre([SIM, cli_arm164],
        cwd=dir_cli164, timeout=300)
    time.sleep(0.2)
    proc.kill()
    out164 = proc.communicate()[0]
    assert r.returncode == 0, r.stdout + r.stderr
    assert [int(x) for x in
            r.stdout.split()[:2]] \
        == [1, 4], r.stdout
    assert ("ALPN protocol: void/1" in out164
            or "ALPN protocols selected: void/1"
            in out164), out164
    # Clave ajena en el servidor: 2011 sin
    # escuchar, RSA y EC por separado.
    for nombre_clave, args_clave in (
            ("tls-general-rsa-clave.pem",
             ["genpkey", "-algorithm", "RSA",
              "-pkeyopt", "rsa_keygen_bits:2048"]),
            ("tls-general-ec-clave.pem",
             ["genpkey", "-algorithm", "EC",
              "-pkeyopt",
              "ec_paramgen_curve:P-256"])):
        dir_malo = os.path.join(
            td, "malo-" + nombre_clave)
        os.makedirs(dir_malo)
        for origen, destino in (
                (clave_rsa164,
                 "tls-general-rsa-clave.pem"),
                (clave_ec164,
                 "tls-general-ec-clave.pem")):
            ruta = os.path.join(dir_malo, destino)
            shutil.copy(origen, ruta)
            os.chmod(ruta, 0o600)
        r = corre(["openssl"] + args_clave
                  + ["-out", os.path.join(
                      dir_malo, nombre_clave)])
        assert r.returncode == 0, r.stderr
        os.chmod(os.path.join(dir_malo, nombre_clave),
                 0o600)
        r = corre([srv_x86_164],
            cwd=dir_malo, timeout=120)
        assert r.returncode == 9, r.stdout
        assert [int(x) for x in r.stdout.split()] \
            == [0, 2011], r.stdout
    # Tag GCM alterado cliente->servidor por
    # proxy: el servidor veta 2004 sin eco.
    # s_client AES conecta al proxy 18570, el
    # proxy reenvia al servidor void 18470 y
    # voltea el ultimo byte del primer
    # registro cifrado (tipo 23, Finished).
    import threading as _threading164
    escucha164 = socket.socket()
    escucha164.setsockopt(socket.SOL_SOCKET,
                          socket.SO_REUSEADDR, 1)
    escucha164.bind(("127.0.0.1", 18570))
    escucha164.listen(1)
    escucha164.settimeout(60)

    def proxy164():
        cli_c, _ = escucha164.accept()
        srv_c = socket.create_connection(
            ("127.0.0.1", 18470), timeout=60)

        def bombea(origen, destino, altera):
            datos = b""
            alterado = False
            try:
                while True:
                    trozo = origen.recv(65536)
                    if not trozo:
                        break
                    datos += trozo
                    while len(datos) >= 5:
                        largo = 5 + int.from_bytes(
                            datos[3:5], "big")
                        if len(datos) < largo:
                            break
                        registro = bytearray(
                            datos[:largo])
                        datos = datos[largo:]
                        if (altera and not alterado
                                and registro[0] == 23):
                            registro[-1] ^= 1
                            alterado = True
                        destino.sendall(bytes(registro))
            except OSError:
                pass
            try:
                destino.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        hilos = [_threading164.Thread(
                     target=bombea,
                     args=(cli_c, srv_c, True),
                     daemon=True),
                 _threading164.Thread(
                     target=bombea,
                     args=(srv_c, cli_c, False),
                     daemon=True)]
        for hilo in hilos:
            hilo.start()
        for hilo in hilos:
            hilo.join(timeout=60)
        cli_c.close()
        srv_c.close()
        escucha164.close()

    hilo164 = _threading164.Thread(
        target=proxy164, daemon=True)
    hilo164.start()
    proc = subprocess.Popen(
        [srv_x86_164], cwd=dir_srv164,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    time.sleep(0.3)
    r = subprocess.run(
        ["openssl", "s_client", "-connect",
         "127.0.0.1:18570", "-tls1_3",
         "-ciphersuites",
         "TLS_AES_256_GCM_SHA384",
         "-groups", "X25519", "-sigalgs",
         "rsa_pss_rsae_sha256",
         "-servername", "void.local",
         "-alpn", "void/1", "-CAfile",
         cert_rsa164,
         "-verify_return_error"],
        input="void", capture_output=True,
        text=True, timeout=120)
    out_srv164 = proc.communicate(timeout=120)[0]
    hilo164.join(timeout=10)
    assert proc.returncode == 9, out_srv164
    assert [int(x) for x in
            out_srv164.split()][:3] \
        == [18470, 0, 2004], out_srv164
ms_aes256164 = (time.perf_counter() - t0) * 1000
print(f"AES-256-GCM/SHA-384 TLS en signos v164 extras: "
      f"signos/ELF exactos, sin-llaves x86/ARM, "
      f"ARM gen0=gen1=oraculo=eco=termux y "
      f"corrida en simulador ambas piezas "
      f"contra OpenSSL forzando AES-256-GCM, "
      f"clave ajena RSA/EC 2011, tag GCM "
      f"alterado 2004, "
      f"{ms_aes256164:.1f} ms; C33 cumple "
      f"solo medido en la insignia "
      f"tls_aes256_signos, C13 sigue "
      f"no_cumple sin secp384r1/HRR")



# --- ceremonia raiz offline v149 ---
t0 = time.perf_counter()
ceremonia = os.path.join(RAIZ, "raiz-offline",
                         "ceremonia.py")
with tempfile.TemporaryDirectory() as td:
    destino = os.path.join(td, "ceremonia")
    r = corre([sys.executable, ceremonia, "ensayo",
               "--destino", destino], timeout=300)
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], r.stdout
    huella = datos["raiz_huella"]
    fijacion = [x for h in datos[
        "testigos_huellas"]
        for x in ("--huella-testigo", h)]
    assert datos["es_1_0"] is False
    assert datos["bloqueos_1_0"] == BLOQUEOS
    transcripcion = os.path.join(
        destino, "transcripcion.json")
    r = corre([sys.executable, ceremonia, "verifica",
               "--transcripcion", transcripcion,
               "--huella-raiz", huella] + fijacion)
    assert r.returncode == 0, r.stdout
    assert json.loads(r.stdout)["testigos"] == 2
    # Huella ajena y bloqueos maquillados: 9.
    r = corre([sys.executable, ceremonia, "verifica",
               "--transcripcion", transcripcion,
               "--huella-raiz", "0" * 64] + fijacion)
    assert r.returncode == 9, r.stdout
    maquillada = os.path.join(td, "maquillada.json")
    cuerpo = json.load(open(transcripcion))
    cuerpo["bloqueos_1_0"] = []
    cuerpo["es_1_0"] = True
    with open(maquillada, "w", encoding="utf-8") as f:
        json.dump(cuerpo, f)
    r = corre([sys.executable, ceremonia, "verifica",
               "--transcripcion", maquillada,
               "--huella-raiz", huella] + fijacion)
    assert r.returncode == 9, r.stdout
    # Reconstruccion 3-de-5 exacta, 0600.
    salida = os.path.join(td, "raiz.txt")
    partes = [os.path.join(destino, f"parte-{i}.txt")
              for i in (4, 1, 3)]
    cmd = [sys.executable, ceremonia, "reconstruye"]
    for parte in partes:
        cmd += ["--parte", parte]
    cmd += ["--salida", salida,
            "--huella-raiz", huella]
    r = corre(cmd)
    assert r.returncode == 0, r.stdout
    assert open(salida, encoding="utf-8").read() \
        .splitlines()[1:] == open(
            os.path.join(destino, "raiz-privada.txt"),
            encoding="utf-8").read().splitlines()[1:]
    assert oct(os.stat(salida).st_mode)[-3:] == "600"
    # 2 partes y parte alterada: 9 sin escribir.
    salida2 = os.path.join(td, "raiz2.txt")
    cmd = [sys.executable, ceremonia, "reconstruye",
           "--parte", partes[0], "--parte", partes[1],
           "--salida", salida2,
           "--huella-raiz", huella]
    r = corre(cmd)
    assert r.returncode == 9, r.stdout
    assert not os.path.exists(salida2)
    alterada = os.path.join(td, "parte-x.txt")
    texto = open(partes[0], encoding="utf-8").read()
    lineas = texto.splitlines()
    for i, linea in enumerate(lineas):
        if linea.startswith("parte="):
            valor = linea[6:]
            lineas[i] = "parte=" + (
                "0" if valor[0] != "0" else "1") \
                + valor[1:]
    with open(alterada, "w", encoding="utf-8") as f:
        f.write("\n".join(lineas) + "\n")
    salida3 = os.path.join(td, "raiz3.txt")
    cmd = [sys.executable, ceremonia, "reconstruye",
           "--parte", alterada,
           "--parte", partes[1],
           "--parte", partes[2],
           "--salida", salida3,
           "--huella-raiz", huella]
    r = corre(cmd)
    assert r.returncode == 9, r.stdout
    assert not os.path.exists(salida3)
    # Sin privadas en la transcripcion.
    assert b"\nd=" not in open(
        transcripcion, "rb").read()
ms_cer = (time.perf_counter() - t0) * 1000
print(f"ceremonia raiz offline v149: ensayo "
      f"VOID-ROOT1 raiz+epoca+2 testigos, "
      f"verifica contra huella de canal aparte, "
      f"reconstruccion Shamir 3-de-5 exacta "
      f"0600, huella ajena, bloqueos "
      f"maquillados, 2 partes y parte alterada "
      f"exit 9, {ms_cer:.1f} ms; C18 cumple "
      f"solo medido, C10 sigue no_cumple sin "
      f"ceremonia real offline/HSM")

# --- paquete pa' auditor externo ---
with tempfile.TemporaryDirectory() as td:
    zip1 = os.path.join(td, "void-auditoria-v164.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpa.construye(zip1)
    res2 = hpa.construye(zip2)
    assert res1["version"] == 164
    assert res1["archivos"] == 10, res1
    assert res1["sha256_zip"] == res2["sha256_zip"]
    assert res1["listo_para_1_0"] is False
    assert res1["bloqueos_1_0"] == BLOQUEOS
    assert res1["sbom_archivos"] == 879, res1
    mani_aud = hpa.audita_zip(zip1)
    assert mani_aud["version"] == 164
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert nombres == sorted(nombres), nombres
        assert not any(hpp.es_privada(
            n[len("void-auditoria/"):])
            for n in nombres)
        z.extractall(td)
    raiz_aud = os.path.join(td, "void-auditoria")
    # SBOM contra este arbol, hash a hash: el
    # inventario no es prosa, y las exclusiones
    # por circularidad son las declaradas.
    sbom = json.load(open(os.path.join(
        raiz_aud, "SBOM.json"), encoding="utf-8"))
    assert sbom["listo_para_1_0"] is False
    assert sbom["auditoria_externa_realizada"] \
        is False
    assert sbom["bloqueos_1_0"] == BLOQUEOS
    incluidos, excluidas = hpp.recolecta(RAIZ)
    esperadas = {rel for rel, _r, _d in incluidos
                 if rel not in hpa.EXCLUIDOS_SBOM}
    assert {e["ruta"] for e in sbom["archivos"]} \
        == esperadas
    for e in sbom["archivos"]:
        datos = open(os.path.join(RAIZ, e["ruta"]),
                     "rb").read()
        assert len(datos) == e["bytes"], e["ruta"]
        assert hashlib.sha256(datos).hexdigest() \
            == e["sha256"], e["ruta"]
    # Verificador que viaja en el zip, solo y
    # contra el zip sin extraer.
    verificador = os.path.join(
        raiz_aud, "audita-paquete.py")
    t0 = time.perf_counter()
    r = corre([sys.executable, verificador])
    ms_aud = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], r.stdout
    assert datos["listo_para_1_0"] is False
    assert datos["auditoria_externa_realizada"] \
        is False
    assert datos["bloqueos_1_0"] == BLOQUEOS
    assert datos["paquete"]["sbom_archivos"] == 879
    r = corre([sys.executable, verificador,
               "--zip", zip1])
    assert r.returncode == 0, r.stdout
    assert json.loads(r.stdout)["ok"]
    # --arbol sobre este arbol: en el operador
    # hay privadas y tiene que salir 9; en el
    # extraido publico tiene que cruzar ok.
    r = corre([sys.executable, verificador,
               "--arbol", RAIZ], timeout=600)
    if excluidas:
        assert r.returncode == 9, r.stdout
        assert "privada en el arbol" in r.stdout
        estado_arbol = ("arbol operador con "
                        "privadas exit 9")
    else:
        assert r.returncode == 0, r.stdout
        assert json.loads(r.stdout)["arbol"][
            "archivos"] == 879
        estado_arbol = "SBOM cruza el arbol publico"
    # Hash alterado: veto 9 sin declarar ok.
    guia = os.path.join(raiz_aud, "GUIA.md")
    datos_guia = open(guia, "rb").read()
    with open(guia, "ab") as f:
        f.write(b"x")
    r = corre([sys.executable, verificador])
    assert r.returncode == 9, r.stdout
    assert "hash no calza" in r.stdout
    with open(guia, "wb") as f:
        f.write(datos_guia)
    # Maquillar bloqueos en el SBOM: veto 9.
    ruta_sbom = os.path.join(raiz_aud, "SBOM.json")
    datos_sbom = open(ruta_sbom, "rb").read()
    maquillado = json.loads(datos_sbom)
    maquillado["bloqueos_1_0"] = []
    maquillado["listo_para_1_0"] = True
    with open(ruta_sbom, "w", encoding="utf-8") as f:
        json.dump(maquillado, f)
    r = corre([sys.executable, verificador])
    assert r.returncode == 9, r.stdout
    with open(ruta_sbom, "wb") as f:
        f.write(datos_sbom)
    r = corre([sys.executable, verificador])
    assert r.returncode == 0, r.stdout
    print(f"paquete auditor v164: {res1['archivos']} "
          f"archivos, zip {res1['bytes_zip']} B "
          f"sha256 {res1['sha256_zip']}, "
          "determinista, sin privadas; SBOM "
          f"{res1['sbom_archivos']} archivos "
          f"{res1['sbom_bytes']} B cruzado hash a "
          f"hash, {estado_arbol}, hash alterado y "
          "bloqueos maquillados exit 9, "
          f"{ms_aud:.1f} ms verificador; C11 sigue "
          "no_cumple sin auditor externo")

# --- punto fijo x86 y ARM ---
with tempfile.TemporaryDirectory() as td:
    ruta = os.path.join(td, "voidc")
    shutil.copy(os.path.join(EJ, "voidc.signos"), ruta)
    for herramienta in (os.path.join(EJ, "signos"),
                        os.path.join(EJ, "voidc-auto")):
        r = subprocess.run([herramienta, ruta],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 0, herramienta
    elf_fijo = open(ruta, "rb").read()
assert elf_fijo == open(os.path.join(
    EJ, "voidc-auto"), "rb").read()
assert len(elf_fijo) == 192604, len(elf_fijo)
print(f"punto fijo x86: voidc-auto {len(elf_fijo)} B "
      "byte a byte")

grafo_propio = hs.grafo()
r = subprocess.run(
    [SIM, os.path.join(ECO, "voidc-arm64")],
    input=grafo_propio, capture_output=True,
    timeout=600)
assert r.returncode == 0
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 101980, len(gen1)
assert gen1 == open(os.path.join(
    ECO, "voidc-arm"), "rb").read()
actual = gen1
for nombre in ("gen2", "gen3"):
    with tempfile.TemporaryDirectory() as td:
        compilador = os.path.join(td, "voidc-arm")
        with open(compilador, "wb") as f:
            f.write(actual)
        os.chmod(compilador, 0o755)
        ruta = os.path.join(td, "grafo")
        with open(ruta, "wb") as f:
            f.write(grafo_propio)
        r = subprocess.run([SIM, compilador, ruta],
                           capture_output=True,
                           timeout=600)
        assert r.returncode == 0, nombre
        siguiente = open(ruta, "rb").read()
    assert siguiente == gen1, nombre
    actual = siguiente
print(f"punto fijo ARM gen1==gen2==gen3: {len(gen1)} B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()} "
      "en simulador")

# --- valida publico y completo ---
r = corre([sys.executable,
           os.path.join(CONF, "valida.py"),
           "--publico"], timeout=900)
datos = json.loads(r.stdout)
assert r.returncode == 0 and datos["ok"], r.stdout
assert datos["version"] == 164
assert datos["iam_scim"]["ok"], datos["iam_scim"]
assert datos["spec_congelada"]["ok"]
assert datos["spec_congelada"]["ops_congeladas"] == 83
assert datos["raiz_offline"]["ok"]
assert datos["candidata_final"]["ok"]
assert datos["candidata_final"][
    "candidata_version"] == "0.164-rc1"
assert datos["candidata_final"][
    "listo_para_1_0"] is False
assert datos["tls_ocsp"]["ok"], datos["tls_ocsp"]
assert datos["tls_ocsp"]["c13"].startswith("no_cumple")
assert datos["tls_stapling"]["ok"], datos["tls_stapling"]
assert datos["tls_stapling"]["c13"].startswith("no_cumple")
assert datos["tls_ocsp_signos"]["ok"], datos["tls_ocsp_signos"]
assert datos["tls_ocsp_signos"]["c13"].startswith("no_cumple")
assert datos["tls_ocsp_red"]["ok"], datos["tls_ocsp_red"]
assert datos["tls_ocsp_red"]["c13"].startswith("no_cumple")
assert datos["tls_crl_red"]["ok"], datos["tls_crl_red"]
assert datos["tls_crl_red"]["c13"].startswith("no_cumple")
assert datos["tls_revocacion"]["ok"], datos["tls_revocacion"]
assert datos["tls_revocacion"]["c13"].startswith("no_cumple")
assert datos["arm_nativo"]["ok"], datos["arm_nativo"]
assert datos["arm_nativo"]["c07"].startswith("cumple")
assert datos["tls_status_v2"]["ok"], datos["tls_status_v2"]
assert datos["tls_status_v2"]["c13"].startswith("no_cumple")
assert datos["tls_descarga_signos"]["ok"], datos["tls_descarga_signos"]
assert datos["tls_descarga_signos"]["c13"].startswith("no_cumple")
assert datos["tls_general"]["ok"], datos["tls_general"]
assert datos["tls_general"]["c13"].startswith("no_cumple")
assert datos["matriz_bloqueos"]["ok"], datos["matriz_bloqueos"]
assert datos["matriz_bloqueos"]["listo_para_1_0"] is False
assert datos["matriz_bloqueos"]["bloqueos_1_0"] == BLOQUEOS
assert len(datos["matriz_bloqueos"]["vetos_exit_9"]) == 8
assert datos["tls_ocsp_red_signos"]["ok"], datos["tls_ocsp_red_signos"]
assert datos["tls_ocsp_red_signos"]["c13"].startswith("no_cumple")
assert datos["tls_general_signos"]["ok"], datos["tls_general_signos"]
assert "no_cumple" in datos["tls_general_signos"]["limites"]
assert datos["tls_aesgcm_signos"]["ok"], datos["tls_aesgcm_signos"]
assert "no_cumple" in datos["tls_aesgcm_signos"]["limites"]
assert datos["tls_aes256_signos"]["ok"], datos["tls_aes256_signos"]
assert "no_cumple" in datos["tls_aes256_signos"]["limites"]
assert datos["iam_es256"]["ok"]
assert datos["tls_cadena_ec"]["ok"]
assert len(datos["insignias_omitidas"]) == 5
print("valida --publico ok v164 con insignias "
      "iam_scim, raiz_offline, candidata_final, "
      "arm_nativo, tls_ocsp, tls_stapling, "
      "tls_ocsp_signos, tls_ocsp_red, "
      "tls_crl_red, tls_revocacion, "
      "tls_status_v2, tls_descarga_signos, "
      "tls_general, matriz_bloqueos, "
      "tls_ocsp_red_signos, "
      "tls_general_signos, "
      "tls_aesgcm_signos y "
      "tls_aes256_signos")
if not PUBLICO:
    t0 = time.perf_counter()
    r = corre([sys.executable,
               os.path.join(CONF, "valida.py")],
              timeout=1200)
    ms = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], \
        r.stdout[-2000:]
    assert datos["version"] == 164
    assert datos["iam_scim"]["ok"]
    assert datos["candidata_final"]["ok"]
    assert datos["tls_ocsp"]["ok"]
    assert datos["tls_stapling"]["ok"]
    assert datos["tls_ocsp_signos"]["ok"]
    assert datos["tls_ocsp_red"]["ok"]
    assert datos["tls_crl_red"]["ok"]
    assert datos["tls_revocacion"]["ok"]
    assert datos["arm_nativo"]["ok"]
    assert datos["tls_status_v2"]["ok"]
    assert datos["tls_descarga_signos"]["ok"]
    assert datos["tls_general"]["ok"]
    assert datos["matriz_bloqueos"]["ok"]
    assert datos["tls_ocsp_red_signos"]["ok"]
    assert datos["tls_general_signos"]["ok"]
    assert datos["tls_aesgcm_signos"]["ok"]
    assert datos["tls_aes256_signos"]["ok"]
    assert datos["aislamiento_ia"]["estado"] == \
        "medido"
    print(f"valida completo ok v164, {ms:.1f} ms "
          "proceso entero")

# --- paquete publico, auditoria, despliegue ---
def corre_audita(raiz, *extra):
    r = subprocess.run(
        [sys.executable,
         os.path.join(raiz, "auditoria", "audita.py"),
         "--raiz", raiz, *extra],
        capture_output=True, text=True, timeout=1800)
    return r, json.loads(r.stdout)


with tempfile.TemporaryDirectory() as td:
    zip1 = os.path.join(td, "void-publico-v164.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 164
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 164
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for clave in (CLAVE_AUDITORIA + CLAVE_ESTABLE
              + CLAVE_RAIZ + CLAVE_CANDIDATA
              + CLAVE_OCSP + CLAVE_STAPLING
              + CLAVE_OCSP_SIGNOS + CLAVE_OCSP_RED
              + CLAVE_CRL_RED + CLAVE_REVOCACION
              + CLAVE_ARM_RECIBO
              + CLAVE_STATUS_V2
              + CLAVE_DESCARGA + CLAVE_GENERAL
              + CLAVE_MATRIZ
              + CLAVE_OCSP_RED_SIGNOS
              + CLAVE_GENERAL_SIGNOS
              + CLAVE_AESGCM_SIGNOS
              + CLAVE_AES256_SIGNOS):
            assert "void/" + clave in nombres, clave
        z.extractall(td)
        for info in z.infolist():
            modo = info.external_attr >> 16
            if modo:
                os.chmod(os.path.join(td, info.filename),
                         modo)
    extraido = os.path.join(td, "void")
    # El SBOM cruza el arbol publico extraido
    # con el verificador del propio extraido.
    r = corre([sys.executable,
               os.path.join(
                   extraido, "auditoria-externa",
                   "audita-paquete.py"),
               "--arbol", extraido], timeout=600)
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], r.stdout
    assert datos["arbol"]["archivos"] == 879
    t0 = time.perf_counter()
    r, datos = corre_audita(extraido, "--publico",
                            "--con-despliegue")
    ms_audita = (time.perf_counter() - t0) * 1000
    assert r.returncode == 0, r.stdout + r.stderr
    assert datos["ok_prep"] and datos["version"] == 164
    assert datos["listo_para_1_0"] is False
    assert datos["bloqueos_1_0"] == BLOQUEOS, datos
    estados = {c["id"]: c["estado"]
               for c in datos["criterios_1_0"]}
    assert [estados[f"C{i:02d}"] for i in range(1, 6)] \
        == ["cumple"] * 5, estados
    assert estados["C06"] == "no_verificado_aqui"
    assert estados["C14"] == "cumple", estados
    assert estados["C15"] == "cumple", estados
    assert estados["C16"] == "cumple", estados
    assert estados["C17"] == "cumple", estados
    assert estados["C18"] == "cumple", estados
    assert estados["C19"] == "cumple", estados
    assert estados["C20"] == "cumple", estados
    assert estados["C21"] == "cumple", estados
    assert estados["C22"] == "cumple", estados
    assert estados["C23"] == "cumple", estados
    assert estados["C24"] == "cumple", estados
    assert estados["C25"] == "cumple", estados
    assert estados["C26"] == "cumple", estados
    assert estados["C27"] == "cumple", estados
    assert estados["C28"] == "cumple", estados
    assert estados["C29"] == "cumple", estados
    assert estados["C30"] == "cumple", estados
    assert estados["C31"] == "cumple", estados
    assert estados["C32"] == "cumple", estados
    assert estados["C33"] == "cumple", estados
    assert estados["C07"] == "cumple", estados
    assert all(estados[c] == "no_cumple"
               for c in BLOQUEOS)
    assert estados["C11"] == "no_cumple"
    desp = datos["despliegue_c14"]
    assert desp["ok"] and len(desp["insignias_ok"]) == 5
    assert desp["privadas_en_origen"] == []
    assert desp["aislamiento_ia"]["cumple_c16"]
    assert datos["inventario"]["privadas_excluidas"] == []
    assert datos["valida_publico"]["ok"]
    print(f"paquete publico v164: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          "privadas; SBOM cruza el extraido y "
          "audita --publico --con-despliegue "
          "extraido ok_prep, C07, C14, C15, C16, C17, C18, C19, C20, C21, C22, C23, C24, C25, C26, C27, C28, C29, C30, C31, C32 y C33 cumplen "
          "medidos, C11 sigue no_cumple sin auditor "
          "externo, listo_para_1_0 falso, "
          f"bloqueos {','.join(BLOQUEOS)}")
    print(f"bench honesto: audita --publico "
          f"--con-despliegue extraido {ms_audita:.1f} "
          "ms proceso entero")

    r, datos = corre_audita(
        extraido, "--publico", "--sin-valida",
        "--estricto-1.0")
    assert r.returncode == 1, r.stdout
    assert datos["ok_prep"] \
        and not datos["listo_para_1_0"]
    assert datos["bloqueos_1_0"] == \
        ["C02", "C03", "C04", "C07"] \
        + BLOQUEOS \
        + ["C14", "C15", "C16", "C17", "C18",
           "C19", "C20", "C21", "C22", "C23",
           "C24", "C25", "C26", "C27", "C28", "C29",
           "C30", "C31", "C32", "C33"]
    print("compuerta --estricto-1.0: exit 1 honesto, "
          "1.0 bloqueado")

print("VERIFICACION v164 OK")
