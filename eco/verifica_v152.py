#!/usr/bin/env python3
# void v152: OCSP stapling TLS 1.3
# verificable contra el sub-bloqueo
# stapling/delegado de C13 sin fingir TLS
# de produccion: tls/stapling.py construye
# y valida solo stdlib status_request(5)
# en ClientHello TLS 1.3 y el Certificate
# con la respuesta grapada en la hoja,
# reusando tls/ocsp.py con responder
# delegado unico id-kp-OCSPSigning,
# probado aqui contra OpenSSL real con
# claves frescas en temporal (ClientHello
# capturado de s_client, handshake
# s_server -status_file TLS 1.3) y en la
# insignia tls_stapling de valida en
# ambas corridas. C21 cumple solo
# medido; sin OCSP por red ni handshake
# de signos, y C13 sigue no_cumple. Spec
# congelada 0.148-rc1 intacta, candidata
# 0.152-rc1 sobre la matriz C07..C13,
# listo_para_1_0 falso. Sin programa
# signos nuevo: catalogo igual que v151.
# Sin emojis.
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

BLOQUEOS = ["C07", "C08", "C09", "C10",
            "C11", "C12", "C13"]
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
assert len(entradas) == 143, len(entradas)
assert cuenta["programas_signos"] == 143, cuenta
assert cuenta["bytes_signos"] == 13176532, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      "sin programa signos nuevo en v152, igual "
      "que v151")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 152
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 142, rutas
for clave in (CLAVE_AUDITORIA + CLAVE_ESTABLE
              + CLAVE_RAIZ + CLAVE_CANDIDATA
              + CLAVE_OCSP + CLAVE_STAPLING):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
print("manifiesto v152: 142 archivos clave, hashes "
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
with open("/tmp/sim_arm64_v152.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v152",
                "/tmp/sim_arm64_v152.c"], check=True)
SIM = "/tmp/sim_arm64_v152"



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
assert datos["bloqueos_1_0"] == BLOQUEOS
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
print(f"spec congelada v152: 0.148-rc1, 83 ops "
      f"contra compilador real, {ms_cong:.1f} ms; "
      "spec tocada, op renumerada y 1.0 "
      "maquillado exit 9; candidata estable "
      "no es 1.0")



# --- candidata estable final v152 ---
t0 = time.perf_counter()
candidata = os.path.join(RAIZ, "estable",
                         "candidata.py")
r = corre([sys.executable, candidata], timeout=300)
datos = json.loads(r.stdout)
assert r.returncode == 0 and datos["ok"], r.stdout
assert datos["version"] == 152
assert datos["candidata_version"] == "0.152-rc1"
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
assert ver["catalogo_cuenta"]["programas_signos"] == 143
assert ver["catalogo_cuenta"][
    "bytes_programas_signos"] == 13124146
assert ver["catalogo_cuenta"][
    "bytes_signos_total"] == 13176532
assert ver["catalogo_cuenta"]["fragmentos_signos"] == 30
assert ver["catalogo_cuenta"][
    "bytes_fragmentos_signos"] == 52386
assert ver["catalogo_cuenta"][
    "cuenta_origen_exacta"] is True
assert ver["manifiesto"]["version"] == 152
assert ver["manifiesto"]["archivos_clave"] == 142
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
print(f"candidata estable final v152: 0.152-rc1 "
      f"sobre spec 0.148-rc1, matriz C07..C13 "
      f"con evidencia/ruta/comando, catalogo "
      f"143 programas 13124146 B + 30 "
      f"fragmentos 52386 B = 13176532 B, "
      f"manifiesto v152 de 142 claves, "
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
    zip1 = os.path.join(td, "void-auditoria-v152.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpa.construye(zip1)
    res2 = hpa.construye(zip2)
    assert res1["version"] == 152
    assert res1["archivos"] == 10, res1
    assert res1["sha256_zip"] == res2["sha256_zip"]
    assert res1["listo_para_1_0"] is False
    assert res1["bloqueos_1_0"] == BLOQUEOS
    assert res1["sbom_archivos"] == 810, res1
    mani_aud = hpa.audita_zip(zip1)
    assert mani_aud["version"] == 152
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
    assert datos["paquete"]["sbom_archivos"] == 810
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
            "archivos"] == 810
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
    print(f"paquete auditor v152: {res1['archivos']} "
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
assert datos["version"] == 152
assert datos["iam_scim"]["ok"], datos["iam_scim"]
assert datos["spec_congelada"]["ok"]
assert datos["spec_congelada"]["ops_congeladas"] == 83
assert datos["raiz_offline"]["ok"]
assert datos["candidata_final"]["ok"]
assert datos["candidata_final"][
    "candidata_version"] == "0.152-rc1"
assert datos["candidata_final"][
    "listo_para_1_0"] is False
assert datos["tls_ocsp"]["ok"], datos["tls_ocsp"]
assert datos["tls_ocsp"]["c13"].startswith("no_cumple")
assert datos["tls_stapling"]["ok"], datos["tls_stapling"]
assert datos["tls_stapling"]["c13"].startswith("no_cumple")
assert datos["iam_es256"]["ok"]
assert datos["tls_cadena_ec"]["ok"]
assert len(datos["insignias_omitidas"]) == 5
print("valida --publico ok v152 con insignias "
      "iam_scim, raiz_offline, candidata_final, "
      "tls_ocsp y tls_stapling")
if not PUBLICO:
    t0 = time.perf_counter()
    r = corre([sys.executable,
               os.path.join(CONF, "valida.py")],
              timeout=1200)
    ms = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], \
        r.stdout[-2000:]
    assert datos["version"] == 152
    assert datos["iam_scim"]["ok"]
    assert datos["candidata_final"]["ok"]
    assert datos["tls_ocsp"]["ok"]
    assert datos["tls_stapling"]["ok"]
    assert datos["aislamiento_ia"]["estado"] == \
        "medido"
    print(f"valida completo ok v152, {ms:.1f} ms "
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
    zip1 = os.path.join(td, "void-publico-v152.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 152
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 152
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for clave in (CLAVE_AUDITORIA + CLAVE_ESTABLE
              + CLAVE_RAIZ + CLAVE_CANDIDATA
              + CLAVE_OCSP + CLAVE_STAPLING):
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
    assert datos["arbol"]["archivos"] == 810
    t0 = time.perf_counter()
    r, datos = corre_audita(extraido, "--publico",
                            "--con-despliegue")
    ms_audita = (time.perf_counter() - t0) * 1000
    assert r.returncode == 0, r.stdout + r.stderr
    assert datos["ok_prep"] and datos["version"] == 152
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
    assert all(estados[c] == "no_cumple"
               for c in BLOQUEOS)
    assert estados["C11"] == "no_cumple"
    desp = datos["despliegue_c14"]
    assert desp["ok"] and len(desp["insignias_ok"]) == 5
    assert desp["privadas_en_origen"] == []
    assert desp["aislamiento_ia"]["cumple_c16"]
    assert datos["inventario"]["privadas_excluidas"] == []
    assert datos["valida_publico"]["ok"]
    print(f"paquete publico v152: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          "privadas; SBOM cruza el extraido y "
          "audita --publico --con-despliegue "
          "extraido ok_prep, C14, C15, C16, C17, C18, C19, C20 y C21 cumplen "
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
        ["C02", "C03", "C04"] + BLOQUEOS \
        + ["C14", "C15", "C16", "C17", "C18",
           "C19", "C20", "C21"]
    print("compuerta --estricto-1.0: exit 1 honesto, "
          "1.0 bloqueado")

print("VERIFICACION v152 OK")
