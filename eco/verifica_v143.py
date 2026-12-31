#!/usr/bin/env python3
# void v143: cadena EC SNI/ALPN/vigencia/CRL
# en signos. Pareja nueva tls-cliente-
# cadena-ec y tls-servidor-cadena-ec
# (127.0.0.1:18464, id 143) con hoja+
# intermedia+raiz EC P-256, SNI void.local,
# ALPN void/1, vigencia con reloj de pared,
# CRL DER EC hoja/intermedia validadas en
# signos y CertificateVerify ECDSA 0x0403.
# Interop OpenSSL en ambas direcciones y
# revocacion real con CA retenida en el
# temporal. Honesto: firmar no es tiempo
# constante, sin OCSP ni TLS general; C13
# sigue bloqueando. Modo --publico: sin
# privada de catalogo, cadena fresca propia
# en ambas corridas. Sin emojis.
import ast, hashlib, json, os, shutil
import statistics, subprocess, sys, tempfile
import time, zipfile

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
TERMUX = os.path.join(RAIZ, "prueba-termux")
PUBLICO = sys.argv[1:] == ["--publico"]
assert not sys.argv[1:] or PUBLICO, sys.argv
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco, hace_ecdsa, hace_tls as ht
import hace_paquete_publico as hpp
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

BLOQUEOS = ["C07", "C08", "C09", "C10",
            "C11", "C12", "C13"]
PUERTO = 18464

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
por_nombre = {e["nombre"]: e for e in entradas}
cli_e = por_nombre["eco/tls-cliente-cadena-ec"]
srv_e = por_nombre["eco/tls-servidor-cadena-ec"]
assert cli_e["nodos"] == 77462, cli_e
assert cli_e["bytes"] == 836194, cli_e
assert srv_e["nodos"] == 43400, srv_e
assert srv_e["bytes"] == 458685, srv_e
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"tls-cliente-cadena-ec {cli_e['nodos']} nodos, "
      f"{cli_e['bytes']} B signos, capacidades "
      f"{cli_e['capacidades']}; "
      f"tls-servidor-cadena-ec {srv_e['nodos']} "
      f"nodos, {srv_e['bytes']} B signos, "
      f"capacidades {srv_e['capacidades']}")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 143
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 94, rutas
for clave in ("eco/tls-cliente-cadena-ec",
              "eco/tls-cliente-cadena-ec.signos",
              "eco/tls-servidor-cadena-ec",
              "eco/tls-servidor-cadena-ec.signos",
              "eco/tls-cadena-ec-raiz.pem",
              "eco/tls-cadena-ec-intermedia.pem",
              "eco/tls-cadena-ec-hoja.pem",
              "eco/tls-crl-ec-hoja.der",
              "eco/tls-crl-ec-intermedia.der",
              "eco/verifica_v143.py"):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
print("manifiesto v143: 94 archivos clave, hashes "
      "recalculados, sin privadas")


def corre(cmd, timeout=300, **kw):
    return subprocess.run(cmd, capture_output=True,
                          text=True, timeout=timeout,
                          **kw)


def numeros(texto):
    return [int(x) for x in texto.split()]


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


# Simulador ARM con flock (patron v129-v142).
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
with open("/tmp/sim_arm64_v143.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v143",
                "/tmp/sim_arm64_v143.c"], check=True)
SIM = "/tmp/sim_arm64_v143"

assert shutil.which("openssl"), "falta openssl"
print("openssl:",
      corre(["openssl", "version"]).stdout.strip())

# --- programas viejos byte a byte ---
for nombre, fn in (() if PUBLICO else (
        ("tls-cliente", ht.construye),
        ("tls-servidor", ht.construye_servidor),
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
        ("iam-es256", hace_ecdsa.construye))):
    assert (fn().signos() + "\n").encode() == open(
        os.path.join(ECO, nombre + ".signos"),
        "rb").read(), nombre
if not PUBLICO:
    print("programas TLS viejos e iam-es256 byte "
          "a byte identicos")


def lanza(cmd, cwd, espera=0.3):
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


def pareja(srv_cmd, dir_srv, cli_cmd, dir_cli,
           espera=0.3):
    proc = lanza(srv_cmd, dir_srv, espera=espera)
    t0 = time.perf_counter()
    r = corre(cli_cmd, cwd=dir_cli, timeout=30)
    ms = (time.perf_counter() - t0) * 1000
    codigo, out = recoge(proc)
    return r, codigo, out, ms


def dir_cliente(td, crl_hoja, crl_inter):
    d = os.path.join(td, "cli")
    os.makedirs(d, exist_ok=True)
    for nombre, origen in (
            ("tls-crl-ec-hoja.der", crl_hoja),
            ("tls-crl-ec-intermedia.der", crl_inter)):
        destino = os.path.join(d, nombre)
        if origen is None:
            if os.path.exists(destino):
                os.remove(destino)
        elif isinstance(origen, bytes):
            with open(destino, "wb") as f:
                f.write(origen)
        else:
            shutil.copy(origen, destino)
    open(os.path.join(d, "void-externa.revoca"),
         "w").close()
    return d


def dir_servidor(td, clave):
    d = os.path.join(td, "srv")
    os.makedirs(d, exist_ok=True)
    destino = os.path.join(
        d, "tls-cadena-ec-clave-privada.pem")
    if clave is None:
        if os.path.exists(destino):
            os.remove(destino)
    else:
        shutil.copy(clave, destino)
        os.chmod(destino, 0o600)
    return d


def compila_pareja(td, datos):
    cli = compila_x86(
        ht.construye_cadena_ec(
            datos_cadena_ec=datos).signos() + "\n",
        os.path.join(td, "cliente"))
    srv = compila_x86(
        ht.construye_servidor_cadena_ec(
            datos_cadena_ec=datos).signos() + "\n",
        os.path.join(td, "servidor"))
    return cli, srv


tiempos = []
with tempfile.TemporaryDirectory() as td:
    datos, rutas_f = ht.genera_cadena_ec_en(td)
    assert os.stat(rutas_f["clave"]).st_mode \
        & 0o777 == 0o600
    r = corre(["openssl", "verify", "-CAfile",
               rutas_f["raiz"], "-untrusted",
               rutas_f["intermedia"],
               "-crl_check_all", "-CRLfile",
               rutas_f["crl_hoja"], "-CRLfile",
               rutas_f["crl_intermedia"],
               rutas_f["hoja"]])
    assert r.returncode == 0 and ": OK" in r.stdout, \
        r.stdout + r.stderr
    cli, srv = compila_pareja(td, datos)
    dir_cli = dir_cliente(td, rutas_f["crl_hoja"],
                          rutas_f["crl_intermedia"])
    dir_srv = dir_servidor(td, rutas_f["clave"])
    for _ in range(7):
        r, codigo, out, ms = pareja(
            [srv], dir_srv, [cli], dir_cli)
        tiempos.append(ms)
        assert r.returncode == 0, r.stdout
        assert numeros(r.stdout)[:2] == [1, 4], r.stdout
        assert codigo == 0, out
        assert numeros(out) == [PUERTO, 1, 4], out
    print(f"pareja cadena EC fresca: openssl verify "
          f"-crl_check_all OK, eco 4 B en 7 corridas, "
          f"mediana cliente "
          f"{statistics.median(tiempos):.1f} ms "
          "proceso entero (espera de arranque "
          "0.3 s no contada)")

    cadena_pem = os.path.join(td, "cadena.pem")
    with open(cadena_pem, "w") as f:
        f.write(open(rutas_f["intermedia"]).read())
        f.write(open(rutas_f["raiz"]).read())

    def s_server(alpn="void/1", hoja=None,
                 clave=None, cadena=None):
        proc = subprocess.Popen(
            ["openssl", "s_server", "-accept",
             f"127.0.0.1:{PUERTO}", "-cert",
             hoja or rutas_f["hoja"], "-key",
             clave or rutas_f["clave"],
             "-cert_chain", cadena or cadena_pem,
             "-tls1_3", "-ciphersuites",
             "TLS_CHACHA20_POLY1305_SHA256",
             "-groups", "X25519", "-sigalgs",
             "ecdsa_secp256r1_sha256",
             "-alpn", alpn, "-tlsextdebug"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        time.sleep(0.3)
        try:
            proc.stdin.write("void")
            proc.stdin.flush()
        except BrokenPipeError:
            pass
        return proc

    # Interop cliente void -> openssl s_server.
    proc = s_server()
    r = corre([cli], cwd=dir_cli, timeout=30)
    time.sleep(0.2)
    proc.kill()
    out = proc.communicate()[0]
    assert r.returncode == 0, r.stdout
    assert numeros(r.stdout)[:2] == [1, 4]
    assert "void.local" in out, out[-1000:]
    assert "ALPN protocols selected: void/1" in out, \
        out[-1000:]
    assert "04 03" in out, out[-1000:]
    print("interop cliente void cadena-ec -> "
          "openssl s_server: SNI void.local, ALPN "
          "void/1 y sigalg 0x0403 vistos, eco ok")

    # ALPN ajeno en EE: 2016 sin aplicacion.
    proc = s_server(alpn="h2")
    r = corre([cli], cwd=dir_cli, timeout=30)
    time.sleep(0.2)
    proc.kill()
    proc.communicate()
    assert r.returncode == 9, r.stdout
    assert numeros(r.stdout) == [0, 2016], r.stdout
    print("rechazo cliente ALPN h2: 0 2016 exit 9 "
          "sin aplicacion")

    # Cadena EC ajena completa: 2017.
    td2 = os.path.join(td, "ajena")
    os.makedirs(td2)
    _datos2, rutas2 = ht.genera_cadena_ec_en(td2)
    cadena2 = os.path.join(td, "cadena2.pem")
    with open(cadena2, "w") as f:
        f.write(open(rutas2["intermedia"]).read())
        f.write(open(rutas2["raiz"]).read())
    proc = s_server(hoja=rutas2["hoja"],
                    clave=rutas2["clave"],
                    cadena=cadena2)
    r = corre([cli], cwd=dir_cli, timeout=30)
    time.sleep(0.2)
    proc.kill()
    proc.communicate()
    assert r.returncode == 9, r.stdout
    assert numeros(r.stdout) == [0, 2017], r.stdout
    print("rechazo cliente cadena EC ajena: "
          "0 2017 exit 9 sin aplicacion")

    # Interop openssl s_client -> servidor void.
    proc = lanza([srv], dir_srv)
    r = corre(["openssl", "s_client", "-connect",
               f"127.0.0.1:{PUERTO}", "-servername",
               "void.local", "-alpn", "void/1",
               "-CAfile", rutas_f["raiz"],
               "-verify_hostname", "void.local",
               "-verify_return_error", "-tls1_3",
               "-ciphersuites",
               "TLS_CHACHA20_POLY1305_SHA256",
               "-groups", "X25519", "-sigalgs",
               "ecdsa_secp256r1_sha256"],
              input="void", timeout=30)
    codigo, out = recoge(proc)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Peer signature type: ECDSA" in r.stdout
    assert "Verification: OK" in r.stdout
    assert "ALPN protocol: void/1" in r.stdout
    assert codigo == 0 and numeros(out) == [PUERTO, 1, 4]
    print("interop openssl s_client -> servidor "
          "void cadena-ec: 3 certs EC verificados, "
          "Peer signature type ECDSA, ALPN void/1, "
          "eco 4 B")

    # Servidor: sin SNI/ALPN o solo RSA, sin eco.
    for nombre, extra in (
            ("sin SNI/ALPN", []),
            ("solo RSA-PSS",
             ["-servername", "void.local", "-alpn",
              "void/1", "-sigalgs",
              "rsa_pss_rsae_sha256"])):
        proc = lanza([srv], dir_srv)
        r = corre(["openssl", "s_client", "-connect",
                   f"127.0.0.1:{PUERTO}", "-CAfile",
                   rutas_f["raiz"], "-tls1_3",
                   "-ciphersuites",
                   "TLS_CHACHA20_POLY1305_SHA256",
                   "-groups", "X25519"] + extra,
                  input="void", timeout=30)
        codigo, out = recoge(proc)
        assert numeros(out) != [PUERTO, 1, 4], \
            (nombre, out)
        print(f"rechazo servidor cliente {nombre}: "
              "sin eco, handshake cerrado")

    # Servidor: clave ausente/ajena/RSA/SEC1.
    clave_rsa = os.path.join(td, "rsa-clave.pem")
    r = corre(["openssl", "genpkey", "-algorithm",
               "RSA", "-pkeyopt",
               "rsa_keygen_bits:2048", "-out",
               clave_rsa])
    assert r.returncode == 0, r.stderr
    clave_sec1 = os.path.join(td, "sec1.pem")
    r = corre(["openssl", "ecparam", "-genkey",
               "-name", "prime256v1", "-noout",
               "-out", clave_sec1])
    assert r.returncode == 0, r.stderr
    for nombre, clave in (("ausente", None),
                          ("ajena", rutas2["clave"]),
                          ("RSA", clave_rsa),
                          ("SEC1", clave_sec1)):
        d = dir_servidor(td, clave)
        r = corre([srv], cwd=d, timeout=30)
        assert r.returncode == 9, (nombre, r.stdout)
        assert numeros(r.stdout) == [0, 2011], \
            (nombre, r.stdout)
        print(f"rechazo servidor clave {nombre}: "
              "0 2011 exit 9 sin escuchar")
    dir_srv = dir_servidor(td, rutas_f["clave"])

    # Llaves minimo privilegio.
    base_cli = ["LLAVE_AZAR", "LLAVE_EXTERNA",
                "LLAVE_TIEMPO", "LLAVE_ARCHIVO_LEER"]
    casos = []
    for falta in base_cli:
        casos.append((
            "cliente sin " + falta,
            ht.construye_cadena_ec(
                datos_cadena_ec=datos,
                llaves=[x for x in base_cli
                        if x != falta])))
    for falta in ("LLAVE_RED", "LLAVE_AZAR",
                  "LLAVE_ARCHIVO_LEER"):
        casos.append((
            "servidor sin " + falta,
            ht.construye_servidor_cadena_ec(
                datos_cadena_ec=datos,
                llaves=[x for x in (
                    "LLAVE_RED", "LLAVE_AZAR",
                    "LLAVE_ARCHIVO_LEER")
                    if x != falta])))
    for nombre, prog in casos:
        ruta = os.path.join(td, "malo")
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(prog.signos() + "\n")
        r = subprocess.run(
            [os.path.join(EJ, "signos"), ruta],
            capture_output=True, timeout=300)
        assert r.returncode == 0, nombre
        grafo_malo = open(ruta, "rb").read()
        r = subprocess.run(
            [os.path.join(EJ, "voidc-auto"), ruta],
            capture_output=True, timeout=300)
        assert r.returncode != 0, nombre
        assert hv.compila_oraculo(grafo_malo) is None, \
            nombre
    print("llaves minimo privilegio: cliente sin "
          "azar/externa/tiempo/archivo.leer y "
          "servidor sin red/azar/archivo.leer no "
          "compilan x86 ni oraculo ARM")

# --- CA EC retenida: CRL/vigencia/SAN reales ---
EXT_CA = (
    "[raiz]\n"
    "basicConstraints=critical,CA:TRUE,pathlen:1\n"
    "keyUsage=critical,keyCertSign,cRLSign\n"
    "subjectKeyIdentifier=hash\n"
    "[inter]\n"
    "basicConstraints=critical,CA:TRUE,pathlen:0\n"
    "keyUsage=critical,keyCertSign,cRLSign\n"
    "subjectKeyIdentifier=hash\n"
    "authorityKeyIdentifier=keyid:always\n"
    "[hoja]\n"
    "basicConstraints=critical,CA:FALSE\n"
    "keyUsage=critical,digitalSignature\n"
    "extendedKeyUsage=serverAuth\n"
    "subjectAltName=DNS:void.local\n"
    "subjectKeyIdentifier=hash\n"
    "authorityKeyIdentifier=keyid:always\n"
    "[hoja_mal]\n"
    "basicConstraints=critical,CA:FALSE\n"
    "keyUsage=critical,digitalSignature\n"
    "extendedKeyUsage=serverAuth\n"
    "subjectAltName=DNS:otro.local\n"
    "subjectKeyIdentifier=hash\n"
    "authorityKeyIdentifier=keyid:always\n"
    "[crl_ext]\n"
    "authorityKeyIdentifier=keyid:always\n"
    "[crl_ext_critica]\n"
    "authorityKeyIdentifier=keyid:always\n"
    "1.2.3.4=critical,DER:05:00\n")


def oc(*args):
    r = subprocess.run(["openssl", *args],
                       capture_output=True, text=True,
                       timeout=120)
    assert r.returncode == 0, (args, r.stderr)
    return r


def genera_ca_ec(td):
    os.makedirs(td)
    with open(os.path.join(td, "ext.cnf"), "w") as f:
        f.write(EXT_CA)

    def config_ca(nombre, clave, cert):
        with open(os.path.join(td, nombre + ".cnf"),
                  "w") as f:
            f.write(
                "[ca]\ndefault_ca = CA_default\n"
                "[CA_default]\n"
                f"database = {td}/{nombre}.index\n"
                f"serial = {td}/{nombre}.serial\n"
                f"new_certs_dir = {td}\n"
                f"private_key = {clave}\n"
                f"certificate = {cert}\n"
                "default_md = sha256\n"
                "policy = pol\n"
                "crl_extensions = crl_ext\n"
                "unique_subject = no\n"
                "[pol]\ncommonName = supplied\n"
                + EXT_CA)
        open(os.path.join(td, nombre + ".index"),
             "w").close()
        with open(os.path.join(td, nombre + ".serial"),
                  "w") as f:
            f.write("1000\n")
        return os.path.join(td, nombre + ".cnf")

    ec = ("-newkey", "ec", "-pkeyopt",
          "ec_paramgen_curve:P-256")
    oc("req", "-x509", *ec, "-keyout",
       f"{td}/raiz-k.pem", "-out", f"{td}/raiz.pem",
       "-days", "3650", "-nodes", "-subj",
       "/CN=void-raiz-ec", "-extensions", "raiz",
       "-config", f"{td}/ext.cnf")
    cnf_raiz = config_ca("raizca", f"{td}/raiz-k.pem",
                         f"{td}/raiz.pem")
    oc("req", *ec, "-keyout", f"{td}/inter-k.pem",
       "-out", f"{td}/inter.csr", "-nodes",
       "-subj", "/CN=void-intermedia-ec")
    oc("ca", "-batch", "-notext", "-config", cnf_raiz,
       "-in", f"{td}/inter.csr", "-out",
       f"{td}/inter.pem", "-days", "1825",
       "-extensions", "inter")
    cnf_inter = config_ca("interca",
                          f"{td}/inter-k.pem",
                          f"{td}/inter.pem")
    oc("req", *ec, "-keyout", f"{td}/hoja-k.pem",
       "-out", f"{td}/hoja.csr", "-nodes",
       "-subj", "/CN=void.local")
    oc("ca", "-batch", "-notext", "-config",
       cnf_inter, "-in", f"{td}/hoja.csr", "-out",
       f"{td}/hoja.pem", "-days", "825",
       "-extensions", "hoja")
    os.chmod(f"{td}/hoja-k.pem", 0o600)
    return cnf_raiz, cnf_inter


def gencrl_der(cnf, destino, *extra):
    pem = destino + ".pem"
    oc("ca", "-gencrl", "-config", cnf, "-out", pem,
       *extra)
    oc("crl", "-in", pem, "-outform", "DER",
       "-out", destino)
    return destino


def fecha(segundos):
    return time.strftime("%y%m%d%H%M%SZ",
                         time.gmtime(segundos))


with tempfile.TemporaryDirectory() as td:
    dir_ca = os.path.join(td, "ca")
    cnf_raiz, cnf_inter = genera_ca_ec(dir_ca)
    crl_hoja = gencrl_der(
        cnf_inter, os.path.join(dir_ca, "crl-hoja.der"),
        "-crldays", "730")
    crl_inter = gencrl_der(
        cnf_raiz,
        os.path.join(dir_ca, "crl-inter.der"),
        "-crldays", "1460")
    datos = ht._lee_cadena_ec_de(
        os.path.join(dir_ca, "hoja.pem"),
        os.path.join(dir_ca, "inter.pem"),
        os.path.join(dir_ca, "raiz.pem"))
    cli, srv = compila_pareja(td, datos)
    dir_srv = dir_servidor(
        td, os.path.join(dir_ca, "hoja-k.pem"))

    def corre_cliente(crl_h, crl_i, esperado,
                      nombre, srv_cmd=None,
                      dir_srv_x=None):
        dir_cli = dir_cliente(td, crl_h, crl_i)
        if esperado is None:
            r = corre([cli], timeout=30, cwd=dir_cli)
            assert r.returncode == 9, (nombre, r.stdout)
            assert numeros(r.stdout) == [0, 2019], \
                (nombre, r.stdout)
            return
        r, codigo, out, _ms = pareja(
            srv_cmd or [srv], dir_srv_x or dir_srv,
            [cli], dir_cli)
        if esperado == 0:
            assert r.returncode == 0, (nombre, r.stdout)
            assert numeros(r.stdout)[:2] == [1, 4]
            assert codigo == 0, out
        else:
            assert r.returncode == 9, (nombre, r.stdout)
            assert numeros(r.stdout) == [0, esperado], \
                (nombre, r.stdout)

    corre_cliente(crl_hoja, crl_inter, 0, "base")
    # Serial ajeno revocado no bloquea.
    oc("req", "-newkey", "ec", "-pkeyopt",
       "ec_paramgen_curve:P-256", "-keyout",
       f"{td}/hoja2-k.pem", "-out", f"{td}/hoja2.csr",
       "-nodes", "-subj", "/CN=void.local")
    oc("ca", "-batch", "-notext", "-config",
       cnf_inter, "-in", f"{td}/hoja2.csr", "-out",
       f"{td}/hoja2.pem", "-days", "825",
       "-extensions", "hoja")
    oc("ca", "-revoke", f"{td}/hoja2.pem",
       "-config", cnf_inter)
    crl_ajeno = gencrl_der(
        cnf_inter, os.path.join(td, "crl-ajeno.der"),
        "-crldays", "730")
    corre_cliente(crl_ajeno, crl_inter, 0,
                  "serial-ajeno-revocado")
    ahora = int(time.time())
    anio = 365 * 86400
    crl_vencida = gencrl_der(
        cnf_inter, os.path.join(td, "crl-vencida.der"),
        "-crl_lastupdate", fecha(ahora - 2 * anio),
        "-crl_nextupdate", fecha(ahora - anio))
    corre_cliente(crl_vencida, crl_inter, 2019,
                  "crl-vencida")
    crl_futura = gencrl_der(
        cnf_inter, os.path.join(td, "crl-futura.der"),
        "-crl_lastupdate", fecha(ahora + anio),
        "-crl_nextupdate", fecha(ahora + 2 * anio))
    corre_cliente(crl_futura, crl_inter, 2019,
                  "crl-futura")
    corre_cliente(crl_inter, crl_hoja, 2019, "swap")
    datos_crl = bytearray(open(crl_hoja, "rb").read())
    datos_crl[-1] ^= 1
    corre_cliente(bytes(datos_crl), crl_inter, 2019,
                  "firma-alterada")
    crl_critica = gencrl_der(
        cnf_inter, os.path.join(td, "crl-critica.der"),
        "-crldays", "730",
        "-crlexts", "crl_ext_critica")
    corre_cliente(crl_critica, crl_inter, 2019,
                  "critica-desconocida")
    pem = open(crl_hoja + ".pem", "rb").read()
    corre_cliente(pem, crl_inter, 2019, "pem")
    corre_cliente(None, crl_inter, None, "ausente")
    corre_cliente(b"\x30" * 4097, crl_inter, None,
                  "enorme")
    # Vigencia: hoja vencida de verdad -> 2018.
    oc("req", "-newkey", "ec", "-pkeyopt",
       "ec_paramgen_curve:P-256", "-keyout",
       f"{td}/vencida-k.pem", "-out",
       f"{td}/vencida.csr", "-nodes",
       "-subj", "/CN=void.local")
    oc("ca", "-batch", "-notext", "-config",
       cnf_inter, "-in", f"{td}/vencida.csr",
       "-out", f"{td}/vencida.pem",
       "-startdate", fecha(ahora - 2 * anio),
       "-enddate", fecha(ahora - anio),
       "-extensions", "hoja")
    datos_v = ht._lee_cadena_ec_de(
        f"{td}/vencida.pem",
        os.path.join(dir_ca, "inter.pem"),
        os.path.join(dir_ca, "raiz.pem"))
    srv_v = compila_x86(
        ht.construye_servidor_cadena_ec(
            datos_cadena_ec=datos_v).signos() + "\n",
        os.path.join(td, "servidor-vencido"))
    corre_cliente(crl_hoja, crl_inter, 2018,
                  "hoja-vencida", srv_cmd=[srv_v],
                  dir_srv_x=dir_servidor(
                      td, f"{td}/vencida-k.pem"))
    # SAN ajeno -> 2015.
    oc("req", "-newkey", "ec", "-pkeyopt",
       "ec_paramgen_curve:P-256", "-keyout",
       f"{td}/san-k.pem", "-out", f"{td}/san.csr",
       "-nodes", "-subj", "/CN=void.local")
    oc("ca", "-batch", "-notext", "-config",
       cnf_inter, "-in", f"{td}/san.csr", "-out",
       f"{td}/san.pem", "-days", "825",
       "-extensions", "hoja_mal")
    datos_s = ht._lee_cadena_ec_de(
        f"{td}/san.pem",
        os.path.join(dir_ca, "inter.pem"),
        os.path.join(dir_ca, "raiz.pem"))
    srv_s = compila_x86(
        ht.construye_servidor_cadena_ec(
            datos_cadena_ec=datos_s).signos() + "\n",
        os.path.join(td, "servidor-san"))
    corre_cliente(crl_hoja, crl_inter, 2015,
                  "san-ajeno", srv_cmd=[srv_s],
                  dir_srv_x=dir_servidor(
                      td, f"{td}/san-k.pem"))
    dir_srv = dir_servidor(
        td, os.path.join(dir_ca, "hoja-k.pem"))
    # Hoja revocada de verdad.
    oc("ca", "-revoke", os.path.join(dir_ca, "hoja.pem"),
       "-config", cnf_inter)
    crl_rev = gencrl_der(
        cnf_inter, os.path.join(td, "crl-rev.der"),
        "-crldays", "730")
    corre_cliente(crl_rev, crl_inter, 2019,
                  "hoja-revocada")
    # Intermedia revocada de verdad.
    oc("ca", "-revoke",
       os.path.join(dir_ca, "inter.pem"),
       "-config", cnf_raiz)
    crl_inter_rev = gencrl_der(
        cnf_raiz, os.path.join(td, "crl-inter-rev.der"),
        "-crldays", "1460")
    corre_cliente(crl_hoja, crl_inter_rev, 2019,
                  "intermedia-revocada")
    print("CA EC retenida: base y serial ajeno "
          "revocado pasan; CRL vencida/futura/"
          "intercambiada/firma alterada/critica "
          "desconocida/PEM/hoja revocada/"
          "intermedia revocada 2019, ausente y "
          "enorme 2019 sin conectar, hoja vencida "
          "2018, SAN ajeno 2015, sin aplicacion")

# --- pareja de catalogo (solo operador) ---
if not PUBLICO:
    with tempfile.TemporaryDirectory() as td:
        dir_cli = dir_cliente(
            td, os.path.join(ECO, "tls-crl-ec-hoja.der"),
            os.path.join(ECO,
                         "tls-crl-ec-intermedia.der"))
        dir_srv = dir_servidor(
            td, os.path.join(
                ECO, "tls-cadena-ec-clave-privada.pem"))
        r, codigo, out, _ms = pareja(
            [os.path.join(ECO,
                          "tls-servidor-cadena-ec")],
            dir_srv,
            [os.path.join(ECO,
                          "tls-cliente-cadena-ec")],
            dir_cli)
        assert r.returncode == 0, r.stdout
        assert numeros(r.stdout)[:2] == [1, 4]
        assert codigo == 0
        assert numeros(out) == [PUERTO, 1, 4]
    print("pareja de catalogo cadena EC: eco 4 B")

# --- recompilado x86 y ARM de catalogo ---
with tempfile.TemporaryDirectory() as td:
    dir_cli = dir_cliente(td, None, None)
    for nombre, fn in (
            ("tls-cliente-cadena-ec",
             ht.construye_cadena_ec),
            ("tls-servidor-cadena-ec",
             ht.construye_servidor_cadena_ec)):
        signos = open(os.path.join(
            ECO, nombre + ".signos"),
            encoding="utf-8").read()
        if not PUBLICO:
            assert signos == fn().signos() + "\n", nombre
        recompilado = compila_x86(
            signos, os.path.join(td, nombre + "-x86"))
        assert open(recompilado, "rb").read() == open(
            os.path.join(ECO, nombre), "rb").read(), \
            nombre
        grafo = grafo_de(signos, td, nombre + ".grafo")
        oraculo = hv.compila_oraculo(grafo)
        assert oraculo
        assert oraculo == open(os.path.join(
            ECO, nombre + "-arm64"), "rb").read(), nombre
        assert oraculo == open(os.path.join(
            TERMUX, nombre + "-arm64"), "rb").read(), \
            nombre
        r0 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm64")],
            input=grafo, capture_output=True,
            timeout=600)
        assert r0.returncode == 0 and r0.stdout == oraculo
        ruta_gen1 = os.path.join(td, nombre + "-gen1")
        with open(ruta_gen1, "wb") as f:
            f.write(grafo)
        r1 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm"),
             ruta_gen1], capture_output=True,
            timeout=600)
        assert r1.returncode == 0
        assert open(ruta_gen1, "rb").read() == oraculo
        print(f"{nombre}: x86 "
              f"{os.path.getsize(os.path.join(ECO, nombre))} "
              f"B recompilado byte a byte; ARM "
              f"{len(oraculo)} B gen0 == gen1 == "
              "oraculo == eco == prueba-termux")
    # Corrida ARM cruzada con cadena fresca.
    datos, rutas_f = ht.genera_cadena_ec_en(td)
    cli_x86, srv_x86 = compila_pareja(td, datos)
    cli_arm = os.path.join(td, "cliente-arm64")
    srv_arm = os.path.join(td, "servidor-arm64")
    with open(cli_arm, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            ht.construye_cadena_ec(
                datos_cadena_ec=datos).signos() + "\n",
            td, "cli.grafo")))
    with open(srv_arm, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            ht.construye_servidor_cadena_ec(
                datos_cadena_ec=datos).signos() + "\n",
            td, "srv.grafo")))
    dir_cli = dir_cliente(td, rutas_f["crl_hoja"],
                          rutas_f["crl_intermedia"])
    dir_srv = dir_servidor(td, rutas_f["clave"])
    r, codigo, out, _ms = pareja(
        [SIM, srv_arm], dir_srv, [cli_x86], dir_cli,
        espera=3.0)
    assert r.returncode == 0, r.stdout
    assert numeros(r.stdout)[:2] == [1, 4]
    assert codigo == 0
    assert [int(x) for x in out.split()[:3]] == \
        [PUERTO, 1, 4], out
    print("ARM simulador: servidor cadena EC ARM + "
          "cliente x86, eco 4 B")
    r, codigo, out, _ms = pareja(
        [srv_x86], dir_srv, [SIM, cli_arm], dir_cli,
        espera=0.3)
    assert r.returncode == 0, r.stdout
    assert numeros(r.stdout)[:2] == [1, 4]
    assert codigo == 0 and numeros(out) == [PUERTO, 1, 4]
    print("ARM simulador: cliente cadena EC ARM + "
          "servidor x86, eco 4 B (simulador, no "
          "hardware)")

print(f"bench honesto: pareja cadena EC mediana "
      f"cliente {statistics.median(tiempos):.1f} ms "
      "proceso entero x86 (7 corridas, espera de "
      "arranque 0.3 s no contada)")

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
assert datos["version"] == 143
assert datos["iam_es256"]["ok"]
assert datos["tls_ecdsa"]["ok"]
assert datos["tls_cadena_ec"]["ok"]
assert len(datos["insignias_omitidas"]) == 5
print("valida --publico ok v143 con insignias "
      "iam_es256, tls_ecdsa y tls_cadena_ec de "
      "clave/cadena frescas")
if not PUBLICO:
    t0 = time.perf_counter()
    r = corre([sys.executable,
               os.path.join(CONF, "valida.py")],
              timeout=1200)
    ms = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], \
        r.stdout[-2000:]
    assert datos["version"] == 143
    assert datos["tls_cadena_ec"]["ok"]
    assert datos["aislamiento_ia"]["estado"] == \
        "medido"
    print(f"valida completo ok v143, {ms:.1f} ms "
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
    zip1 = os.path.join(td, "void-publico-v143.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 143
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 143
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for nombre in (
                "void/eco/tls-cliente-cadena-ec",
                "void/eco/tls-cliente-cadena-ec.signos",
                "void/eco/tls-cliente-cadena-ec-arm64",
                "void/eco/tls-servidor-cadena-ec",
                "void/eco/tls-servidor-cadena-ec.signos",
                "void/eco/tls-servidor-cadena-ec-arm64",
                "void/eco/tls-cadena-ec-raiz.pem",
                "void/eco/tls-cadena-ec-intermedia.pem",
                "void/eco/tls-cadena-ec-hoja.pem",
                "void/eco/tls-crl-ec-hoja.der",
                "void/eco/tls-crl-ec-intermedia.der",
                "void/eco/hace_tls.py",
                "void/eco/verifica_v143.py"):
            assert nombre in nombres, nombre
        assert "void/eco/tls-cadena-ec-clave-" \
            "privada.pem" not in nombres
        z.extractall(td)
        for info in z.infolist():
            modo = info.external_attr >> 16
            if modo:
                os.chmod(os.path.join(td, info.filename),
                         modo)
    extraido = os.path.join(td, "void")
    t0 = time.perf_counter()
    r, datos = corre_audita(extraido, "--publico",
                            "--con-despliegue")
    ms_audita = (time.perf_counter() - t0) * 1000
    assert r.returncode == 0, r.stdout + r.stderr
    assert datos["ok_prep"] and datos["version"] == 143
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
    assert all(estados[c] == "no_cumple"
               for c in BLOQUEOS)
    desp = datos["despliegue_c14"]
    assert desp["ok"] and len(desp["insignias_ok"]) == 5
    assert desp["privadas_en_origen"] == []
    assert desp["aislamiento_ia"]["cumple_c16"]
    assert datos["inventario"]["privadas_excluidas"] == []
    assert datos["valida_publico"]["ok"]
    print(f"paquete publico v143: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          "privadas; audita --publico "
          "--con-despliegue extraido ok_prep, C14, "
          "C15 y C16 cumplen medidos, C13 sigue "
          "no_cumple sin cobertura TLS general, "
          "listo_para_1_0 falso, "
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
        + ["C14", "C15", "C16"]
    print("compuerta --estricto-1.0: exit 1 honesto, "
          "1.0 bloqueado")

print("VERIFICACION v143 OK")
