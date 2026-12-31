#!/usr/bin/env python3
# void v139: revocacion CRL en signos.
# Pareja nueva tls-cliente-cadena-crl y
# tls-servidor-cadena-crl (127.0.0.1:18462,
# id 139) con cadena propia: la cadena v137
# no tiene privadas de emisora pa' firmar
# CRL, asi que los programas viejos quedan
# byte a byte y la CRL vive en la variante.
# El cliente lee tls-crl-hoja.der y tls-crl-
# intermedia.der del cwd con archivo.leer
# antes de conectar y valida en signos
# emisor exacto, thisUpdate <= pared <=
# nextUpdate, firma PKCS#1 v1.5 SHA-256 de
# la emisora, extensiones conocidas y
# serial no revocado antes de aplicacion:
# revocado, alterada, otra emisora,
# vencida, futura o ausente 2019.
# CRL reales con openssl ca -gencrl/-revoke
# en temporal; interop OpenSSL y openssl
# verify -crl_check_all. Honesto: sin OCSP
# ni CRL por red/stapling, las CRL las pone
# el operador en el cwd; C13 sigue
# bloqueando. Modo --publico: sin privada
# de catalogo, cadena fresca en temporal.
# Sin emojis.
import ast, hashlib, json, os, shutil, statistics
import subprocess, sys, tempfile, time, zipfile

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
import hace_eco
import hace_paquete_publico as hpp
import hace_tls as ht
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

BLOQUEOS = ["C07", "C08", "C09", "C10",
            "C11", "C12", "C13"]
PUERTO = 18462

if not PUBLICO:
    entradas, cuenta = hace_eco.escribe_todo()
else:
    entradas = hace_eco.catalogo()
    cuenta = hace_eco.cuenta_codigo()
assert len(entradas) == 138, len(entradas)
assert cuenta["programas_signos"] == 138, cuenta
assert cuenta["bytes_signos"] == 11069857, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 139
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 71, rutas
for clave in ("eco/tls-cliente-cadena-crl",
              "eco/tls-cliente-cadena-crl.signos",
              "eco/tls-servidor-cadena-crl",
              "eco/tls-servidor-cadena-crl.signos",
              "eco/tls-cadena-crl-raiz.pem",
              "eco/tls-cadena-crl-intermedia.pem",
              "eco/tls-cadena-crl-hoja.pem",
              "eco/tls-crl-hoja.der",
              "eco/tls-crl-intermedia.der",
              "eco/verifica_v139.py"):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
print("manifiesto v139: 71 archivos clave, hashes "
      "recalculados, sin privadas")


def corre(cmd, timeout=300, **kw):
    return subprocess.run(cmd, capture_output=True,
                          text=True, timeout=timeout,
                          **kw)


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


# Simulador ARM con flock (patron v129-v138).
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
with open("/tmp/sim_arm64_v139.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v139",
                "/tmp/sim_arm64_v139.c"], check=True)
SIM = "/tmp/sim_arm64_v139"


def lanza_servidor(cmd, cwd, espera=0.2):
    proc = subprocess.Popen(
        cmd, cwd=cwd, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    time.sleep(espera)
    return proc


def recoge(proc, timeout=5):
    try:
        out, _ = proc.communicate(timeout=timeout)
        return proc.returncode, out
    except subprocess.TimeoutExpired:
        proc.kill()
        return None, proc.communicate()[0]


def pareja(servidor_cmd, servidor_cwd, cliente_cmd,
           cliente_cwd, espera=0.2):
    proc = lanza_servidor(servidor_cmd, servidor_cwd,
                          espera)
    r = corre(cliente_cmd, timeout=30, cwd=cliente_cwd)
    codigo_srv, out_srv = recoge(proc)
    return r, codigo_srv, out_srv


# --- programas viejos byte a byte, signos CRL ---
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
             ht.construye_servidor_cadena_crl)):
        assert (fn().signos() + "\n").encode() == open(
            os.path.join(ECO, nombre + ".signos"),
            "rb").read(), nombre
    print("programas TLS viejos y pareja cadena "
          "v137/v138 byte a byte identicos; signos "
          "cadena-crl regeneran exactos")

# --- rechazos sin llave archivo.leer/tiempo ---
with tempfile.TemporaryDirectory() as td:
    for nombre, llaves in (
            ("sin-archivo-leer",
             ["LLAVE_AZAR", "LLAVE_EXTERNA",
              "LLAVE_TIEMPO"]),
            ("sin-tiempo",
             ["LLAVE_AZAR", "LLAVE_EXTERNA",
              "LLAVE_ARCHIVO_LEER"])):
        prog = ht.construye_cadena_crl(
            llaves=llaves)
        ruta = os.path.join(td, nombre)
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(prog.signos() + "\n")
        r = corre([os.path.join(EJ, "signos"), ruta],
                  timeout=120)
        assert r.returncode == 0, nombre
        grafo_malo = open(ruta, "rb").read()
        r = corre([os.path.join(EJ, "voidc-auto"),
                   ruta], timeout=120)
        assert r.returncode != 0, nombre
        assert hv.compila_oraculo(grafo_malo) is None, \
            nombre
print("cliente cadena-crl sin llave archivo.leer "
      "o sin llave tiempo no compila en x86 ni "
      "oraculo ARM")


def dir_cliente(td, crl_hoja, crl_inter):
    # crl_*: ruta origen, bytes, o None ausente.
    dir_cli = os.path.join(td, "cli")
    os.makedirs(dir_cli, exist_ok=True)
    for nombre, origen in (
            ("tls-crl-hoja.der", crl_hoja),
            ("tls-crl-intermedia.der", crl_inter)):
        destino = os.path.join(dir_cli, nombre)
        if origen is None:
            if os.path.exists(destino):
                os.remove(destino)
        elif isinstance(origen, bytes):
            with open(destino, "wb") as f:
                f.write(origen)
        else:
            shutil.copy(origen, destino)
    open(os.path.join(dir_cli, "void-externa.revoca"),
         "w").close()
    return dir_cli


def dir_servidor(td, clave):
    dir_srv = os.path.join(td, "srv")
    os.makedirs(dir_srv, exist_ok=True)
    destino = os.path.join(
        dir_srv, "tls-cadena-crl-clave-privada.pem")
    shutil.copy(clave, destino)
    os.chmod(destino, 0o600)
    return dir_srv


def compila_pareja_crl(td, dir_cadena):
    # Cliente/servidor recompilados contra la
    # cadena de dir_cadena (archivos con los
    # nombres de catalogo cadena-crl).
    viejas = (ht.RUTA_CRLCAD_RAIZ,
              ht.RUTA_CRLCAD_INTER,
              ht.RUTA_CRLCAD_HOJA,
              ht.RUTA_CRLCAD_CLAVE,
              ht.RUTA_CRL_HOJA, ht.RUTA_CRL_INTER)
    ht.RUTA_CRLCAD_RAIZ = os.path.join(
        dir_cadena, "tls-cadena-crl-raiz.pem")
    ht.RUTA_CRLCAD_INTER = os.path.join(
        dir_cadena, "tls-cadena-crl-intermedia.pem")
    ht.RUTA_CRLCAD_HOJA = os.path.join(
        dir_cadena, "tls-cadena-crl-hoja.pem")
    ht.RUTA_CRLCAD_CLAVE = os.path.join(
        dir_cadena,
        "tls-cadena-crl-clave-privada.pem")
    ht.RUTA_CRL_HOJA = os.path.join(
        dir_cadena, "tls-crl-hoja.der")
    ht.RUTA_CRL_INTER = os.path.join(
        dir_cadena, "tls-crl-intermedia.der")
    try:
        prog_cli = ht.construye_cadena_crl()
        prog_srv = ht.construye_servidor_cadena_crl()
    finally:
        (ht.RUTA_CRLCAD_RAIZ, ht.RUTA_CRLCAD_INTER,
         ht.RUTA_CRLCAD_HOJA, ht.RUTA_CRLCAD_CLAVE,
         ht.RUTA_CRL_HOJA,
         ht.RUTA_CRL_INTER) = viejas
    cli = compila_x86(prog_cli.signos() + "\n",
                      os.path.join(td, "cliente"))
    srv = compila_x86(prog_srv.signos() + "\n",
                      os.path.join(td, "servidor"))
    return cli, srv, prog_cli, prog_srv


# --- pareja de catalogo + bench ---
if not PUBLICO:
    with tempfile.TemporaryDirectory() as td:
        dir_srv = dir_servidor(
            td, os.path.join(
                ECO,
                "tls-cadena-crl-clave-privada.pem"))
        dir_cli = dir_cliente(
            td, os.path.join(ECO, "tls-crl-hoja.der"),
            os.path.join(
                ECO, "tls-crl-intermedia.der"))
        tiempos = []
        for _ in range(5):
            t0 = time.perf_counter()
            r, codigo_srv, out_srv = pareja(
                [os.path.join(
                    ECO, "tls-servidor-cadena-crl")],
                dir_srv,
                [os.path.join(
                    ECO, "tls-cliente-cadena-crl")],
                dir_cli)
            tiempos.append(
                (time.perf_counter() - t0) * 1000)
            assert r.returncode == 0, r.stdout
            assert r.stdout.split()[:2] == ["1", "4"]
            assert codigo_srv == 0, out_srv
            assert out_srv.split() == \
                [str(PUERTO), "1", "4"]
        print(f"pareja de catalogo cadena-crl: eco "
              f"4 B; bench mediana "
              f"{statistics.median(tiempos):.1f} ms "
              "pareja entera proceso a proceso con "
              "espera fija de arranque de 200 ms")

# --- cadena+CRL frescas en temporal, interop ---
with tempfile.TemporaryDirectory() as td:
    eco_fresco = os.path.join(td, "eco")
    os.makedirs(eco_fresco)
    viejas = (ht.RUTA_CRLCAD_RAIZ,
              ht.RUTA_CRLCAD_INTER,
              ht.RUTA_CRLCAD_HOJA,
              ht.RUTA_CRLCAD_CLAVE,
              ht.RUTA_CRL_HOJA, ht.RUTA_CRL_INTER)
    ht.RUTA_CRLCAD_RAIZ = os.path.join(
        eco_fresco, "tls-cadena-crl-raiz.pem")
    ht.RUTA_CRLCAD_INTER = os.path.join(
        eco_fresco, "tls-cadena-crl-intermedia.pem")
    ht.RUTA_CRLCAD_HOJA = os.path.join(
        eco_fresco, "tls-cadena-crl-hoja.pem")
    ht.RUTA_CRLCAD_CLAVE = os.path.join(
        eco_fresco,
        "tls-cadena-crl-clave-privada.pem")
    ht.RUTA_CRL_HOJA = os.path.join(
        eco_fresco, "tls-crl-hoja.der")
    ht.RUTA_CRL_INTER = os.path.join(
        eco_fresco, "tls-crl-intermedia.der")
    try:
        ht.genera_cadena_crl()
    finally:
        (ht.RUTA_CRLCAD_RAIZ, ht.RUTA_CRLCAD_INTER,
         ht.RUTA_CRLCAD_HOJA, ht.RUTA_CRLCAD_CLAVE,
         ht.RUTA_CRL_HOJA,
         ht.RUTA_CRL_INTER) = viejas
    privada = os.path.join(
        eco_fresco,
        "tls-cadena-crl-clave-privada.pem")
    assert os.stat(privada).st_mode & 0o777 == 0o600
    raiz_pem = os.path.join(
        eco_fresco, "tls-cadena-crl-raiz.pem")
    inter_pem = os.path.join(
        eco_fresco, "tls-cadena-crl-intermedia.pem")
    hoja_pem = os.path.join(
        eco_fresco, "tls-cadena-crl-hoja.pem")
    crl_hoja = os.path.join(
        eco_fresco, "tls-crl-hoja.der")
    crl_inter = os.path.join(
        eco_fresco, "tls-crl-intermedia.der")
    r = corre(["openssl", "verify", "-CAfile",
               raiz_pem, "-untrusted", inter_pem,
               "-crl_check_all", "-CRLfile",
               crl_hoja, "-CRLfile", crl_inter,
               hoja_pem])
    assert r.returncode == 0 and ": OK" in r.stdout, \
        r.stdout + r.stderr
    cli, srv, prog_cli, prog_srv = \
        compila_pareja_crl(td, eco_fresco)
    dir_srv = dir_servidor(td, privada)
    dir_cli = dir_cliente(td, crl_hoja, crl_inter)
    r, codigo_srv, out_srv = pareja(
        [srv], dir_srv, [cli], dir_cli)
    assert r.returncode == 0, r.stdout
    assert r.stdout.split()[:2] == ["1", "4"]
    assert codigo_srv == 0, out_srv
    print(f"cadena+CRL frescas en temporal: "
          f"openssl verify -crl_check_all OK, eco "
          f"4 B, cliente {len(prog_cli.nodes)} "
          f"nodos, servidor {len(prog_srv.nodes)} "
          "nodos")

    cadena_pem = os.path.join(td, "cadena.pem")
    with open(cadena_pem, "w") as f:
        f.write(open(inter_pem).read())
        f.write(open(raiz_pem).read())

    def s_server(cert, clave, cadena, alpn):
        cmd = ["openssl", "s_server", "-accept",
               f"127.0.0.1:{PUERTO}", "-cert", cert,
               "-key", clave, "-tls1_3",
               "-ciphersuites",
               "TLS_CHACHA20_POLY1305_SHA256",
               "-groups", "X25519", "-sigalgs",
               "rsa_pss_rsae_sha256", "-tlsextdebug"]
        if cadena:
            cmd += ["-cert_chain", cadena]
        if alpn:
            cmd += ["-alpn", alpn]
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        time.sleep(0.2)
        return proc

    proc = s_server(hoja_pem, privada, cadena_pem,
                    "void/1")
    try:
        proc.stdin.write("void")
        proc.stdin.flush()
    except BrokenPipeError:
        pass
    r = corre([cli], timeout=30, cwd=dir_cli)
    time.sleep(0.3)
    proc.kill()
    out = proc.communicate()[0]
    assert r.returncode == 0, r.stdout
    assert r.stdout.split()[:2] == ["1", "4"]
    assert "void.local" in out, out[-1000:]
    assert "ALPN protocols selected: void/1" in out
    print("interop cliente void cadena-crl -> "
          "openssl s_server: SNI/ALPN vistos, "
          "CRL valida en signos, eco ok")

    proc = lanza_servidor([srv], dir_srv)
    r = corre(["openssl", "s_client", "-connect",
               f"127.0.0.1:{PUERTO}", "-servername",
               "void.local", "-alpn", "void/1",
               "-CAfile", raiz_pem,
               "-verify_hostname", "void.local",
               "-verify_return_error", "-tls1_3",
               "-ciphersuites",
               "TLS_CHACHA20_POLY1305_SHA256",
               "-groups", "X25519"],
              timeout=30, input="void")
    codigo_srv, out_srv = recoge(proc)
    assert r.returncode == 0, r.stdout[-1000:]
    assert "Verification: OK" in r.stdout
    assert "ALPN protocol: void/1" in r.stdout
    assert codigo_srv == 0
    print("interop openssl s_client -> servidor "
          "void cadena-crl: cadena verificada, "
          "ALPN void/1, eco ok")

    # ARM fresco en simulador, ambas direcciones.
    grafo_cli = grafo_de(prog_cli.signos() + "\n",
                         td, "grafo-cli")
    grafo_srv = grafo_de(prog_srv.signos() + "\n",
                         td, "grafo-srv")
    arm_cli = hv.compila_oraculo(grafo_cli)
    arm_srv = hv.compila_oraculo(grafo_srv)
    assert arm_cli and arm_srv
    ruta_arm_cli = os.path.join(td, "cliente-arm64")
    ruta_arm_srv = os.path.join(td, "servidor-arm64")
    open(ruta_arm_cli, "wb").write(arm_cli)
    open(ruta_arm_srv, "wb").write(arm_srv)
    r, codigo_srv, out_srv = pareja(
        [SIM, ruta_arm_srv], dir_srv, [cli], dir_cli,
        espera=2.0)
    assert r.returncode == 0, r.stdout
    assert codigo_srv == 0, out_srv
    r, codigo_srv, out_srv = pareja(
        [srv], dir_srv, [SIM, ruta_arm_cli], dir_cli)
    assert r.returncode == 0, r.stdout
    assert r.stdout.split()[:2] == ["1", "4"]
    assert codigo_srv == 0, out_srv
    print(f"ARM cadena-crl fresca en simulador: "
          f"servidor {len(arm_srv)} B y cliente "
          f"{len(arm_cli)} B, eco ok en ambas "
          "direcciones contra x86")


# --- CA propia retenida: revocacion real ---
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


def genera_ca(td):
    # Cadena con privadas de emisora retenidas
    # en el temporal pa' revocar de verdad.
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

    oc("req", "-x509", "-newkey", "rsa:2048",
       "-keyout", f"{td}/raiz-k.pem",
       "-out", f"{td}/tls-cadena-crl-raiz.pem",
       "-days", "3650", "-nodes", "-subj",
       "/CN=void-raiz", "-extensions", "raiz",
       "-config", f"{td}/ext.cnf")
    cnf_raiz = config_ca(
        "raizca", f"{td}/raiz-k.pem",
        f"{td}/tls-cadena-crl-raiz.pem")
    oc("req", "-newkey", "rsa:2048",
       "-keyout", f"{td}/inter-k.pem",
       "-out", f"{td}/inter.csr", "-nodes",
       "-subj", "/CN=void-intermedia")
    oc("ca", "-batch", "-notext", "-config", cnf_raiz,
       "-in", f"{td}/inter.csr",
       "-out", f"{td}/tls-cadena-crl-intermedia.pem",
       "-days", "1825", "-extensions", "inter")
    cnf_inter = config_ca(
        "interca", f"{td}/inter-k.pem",
        f"{td}/tls-cadena-crl-intermedia.pem")
    oc("req", "-newkey", "rsa:2048",
       "-keyout",
       f"{td}/tls-cadena-crl-clave-privada.pem",
       "-out", f"{td}/hoja.csr", "-nodes",
       "-subj", "/CN=void.local")
    oc("ca", "-batch", "-notext", "-config",
       cnf_inter, "-in", f"{td}/hoja.csr",
       "-out", f"{td}/tls-cadena-crl-hoja.pem",
       "-days", "825", "-extensions", "hoja")
    os.chmod(
        f"{td}/tls-cadena-crl-clave-privada.pem",
        0o600)
    return cnf_raiz, cnf_inter


def gencrl_der(cnf, destino, *extra):
    pem = destino + ".pem"
    oc("ca", "-gencrl", "-config", cnf, "-out", pem,
       *extra)
    oc("crl", "-in", pem, "-outform", "DER",
       "-out", destino)
    return destino


def fecha_crl(segundos):
    return time.strftime("%y%m%d%H%M%SZ",
                         time.gmtime(segundos))


with tempfile.TemporaryDirectory() as td:
    dir_ca = os.path.join(td, "ca")
    cnf_raiz, cnf_inter = genera_ca(dir_ca)
    crl_hoja = gencrl_der(
        cnf_inter,
        os.path.join(dir_ca, "tls-crl-hoja.der"),
        "-crldays", "730")
    crl_inter = gencrl_der(
        cnf_raiz,
        os.path.join(dir_ca, "tls-crl-intermedia.der"),
        "-crldays", "1460")
    cli, srv, _, _ = compila_pareja_crl(td, dir_ca)
    dir_srv = dir_servidor(
        td, os.path.join(
            dir_ca,
            "tls-cadena-crl-clave-privada.pem"))

    def corre_cliente(crl_h, crl_i, esperado,
                      nombre):
        dir_cli = dir_cliente(td, crl_h, crl_i)
        if esperado is None:
            # Sin servidor: rechaza antes de
            # conectar, no consume conexion.
            r = corre([cli], timeout=30, cwd=dir_cli)
            assert r.returncode == 9, (nombre,
                                       r.stdout)
            assert r.stdout.split() == \
                ["0", "2019"], (nombre, r.stdout)
            return
        r, codigo_srv, out_srv = pareja(
            [srv], dir_srv, [cli], dir_cli)
        if esperado == 0:
            assert r.returncode == 0, (nombre,
                                       r.stdout)
            assert r.stdout.split()[:2] == ["1", "4"]
            assert codigo_srv == 0, out_srv
        else:
            assert r.returncode == 9, (nombre,
                                       r.stdout)
            assert r.stdout.split() == \
                ["0", str(esperado)], (nombre,
                                       r.stdout)

    corre_cliente(crl_hoja, crl_inter, 0, "base")
    # Serial ajeno revocado no bloquea: segunda
    # hoja emitida y revocada, la nuestra pasa.
    oc("req", "-newkey", "rsa:2048",
       "-keyout", f"{td}/hoja2-k.pem",
       "-out", f"{td}/hoja2.csr", "-nodes",
       "-subj", "/CN=void.local")
    oc("ca", "-batch", "-notext", "-config",
       cnf_inter, "-in", f"{td}/hoja2.csr",
       "-out", f"{td}/hoja2.pem", "-days", "825",
       "-extensions", "hoja")
    oc("ca", "-revoke", f"{td}/hoja2.pem",
       "-config", cnf_inter)
    crl_ajeno = gencrl_der(
        cnf_inter, os.path.join(td, "crl-ajeno.der"),
        "-crldays", "730")
    corre_cliente(crl_ajeno, crl_inter, 0,
                  "serial-ajeno-revocado")
    # Vencida y futura, firmadas de verdad.
    ahora = int(time.time())
    anio = 365 * 86400
    crl_vencida = gencrl_der(
        cnf_inter,
        os.path.join(td, "crl-vencida.der"),
        "-crl_lastupdate", fecha_crl(ahora - 2 * anio),
        "-crl_nextupdate", fecha_crl(ahora - anio))
    corre_cliente(crl_vencida, crl_inter, 2019,
                  "vencida")
    crl_futura = gencrl_der(
        cnf_inter,
        os.path.join(td, "crl-futura.der"),
        "-crl_lastupdate", fecha_crl(ahora + anio),
        "-crl_nextupdate",
        fecha_crl(ahora + 2 * anio))
    corre_cliente(crl_futura, crl_inter, 2019,
                  "futura")
    # Intercambiadas: otra emisora en cada hueco.
    corre_cliente(crl_inter, crl_hoja, 2019, "swap")
    # Alterada en firma y en TBS.
    datos = bytearray(open(crl_hoja, "rb").read())
    datos[-1] ^= 1
    corre_cliente(bytes(datos), crl_inter, 2019,
                  "firma-alterada")
    datos = bytearray(open(crl_hoja, "rb").read())
    marca = fecha_crl(ahora).encode()[:6]
    i = datos.find(marca)
    assert i > 0, marca
    datos[i + 5] = ord("9") \
        if datos[i + 5] != ord("9") else ord("8")
    corre_cliente(bytes(datos), crl_inter, 2019,
                  "tbs-alterada")
    # Extension critica desconocida.
    crl_critica = gencrl_der(
        cnf_inter,
        os.path.join(td, "crl-critica.der"),
        "-crldays", "730",
        "-crlexts", "crl_ext_critica")
    corre_cliente(crl_critica, crl_inter, 2019,
                  "critica-desconocida")
    # PEM en vez de DER: 2019 en el vuelo.
    # Ausente y enorme: 2019 antes de conectar.
    pem = open(crl_hoja + ".pem", "rb").read()
    corre_cliente(pem, crl_inter, 2019, "pem")
    corre_cliente(None, crl_inter, None, "ausente")
    corre_cliente(b"\x30" * 4097, crl_inter, None,
                  "enorme")
    # Hoja revocada de verdad.
    oc("ca", "-revoke",
       f"{dir_ca}/tls-cadena-crl-hoja.pem",
       "-config", cnf_inter)
    crl_rev = gencrl_der(
        cnf_inter, os.path.join(td, "crl-rev.der"),
        "-crldays", "730")
    r = corre(["openssl", "verify", "-CAfile",
               f"{dir_ca}/tls-cadena-crl-raiz.pem",
               "-untrusted",
               f"{dir_ca}/tls-cadena-crl-intermedia.pem",
               "-crl_check_all", "-CRLfile", crl_rev,
               "-CRLfile", crl_inter,
               f"{dir_ca}/tls-cadena-crl-hoja.pem"])
    assert r.returncode != 0, r.stdout
    corre_cliente(crl_rev, crl_inter, 2019,
                  "hoja-revocada")
    print("CRL hoja: base y serial ajeno revocado "
          "pasan; vencida, futura, intercambiada, "
          "firma/TBS alteradas, critica "
          "desconocida, PEM y hoja revocada con "
          "openssl ca -revoke 2019 sin "
          "aplicacion (openssl verify "
          "-crl_check_all tambien rechaza); "
          "ausente y enorme 2019 sin conectar")

# Intermedia revocada, CA aparte pa' aislar.
with tempfile.TemporaryDirectory() as td:
    dir_ca = os.path.join(td, "ca")
    cnf_raiz, cnf_inter = genera_ca(dir_ca)
    crl_hoja = gencrl_der(
        cnf_inter,
        os.path.join(dir_ca, "tls-crl-hoja.der"),
        "-crldays", "730")
    gencrl_der(
        cnf_raiz,
        os.path.join(dir_ca, "tls-crl-intermedia.der"),
        "-crldays", "1460")
    oc("ca", "-revoke",
       f"{dir_ca}/tls-cadena-crl-intermedia.pem",
       "-config", cnf_raiz)
    crl_inter_rev = gencrl_der(
        cnf_raiz,
        os.path.join(td, "crl-inter-rev.der"),
        "-crldays", "1460")
    cli, srv, _, _ = compila_pareja_crl(td, dir_ca)
    dir_srv = dir_servidor(
        td, os.path.join(
            dir_ca,
            "tls-cadena-crl-clave-privada.pem"))
    dir_cli = dir_cliente(td, crl_hoja,
                          crl_inter_rev)
    r, _, _ = pareja([srv], dir_srv, [cli], dir_cli)
    assert r.returncode == 9, r.stdout
    assert r.stdout.split() == ["0", "2019"], r.stdout
    print("CRL intermedia: intermedia revocada con "
          "openssl ca -revoke 2019 sin aplicacion")

# --- punto fijo x86 y ARM, gen0/gen1 CRL ---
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

with tempfile.TemporaryDirectory() as td:
    gen1_ruta = os.path.join(td, "voidc-arm-gen1")
    open(gen1_ruta, "wb").write(gen1)
    os.chmod(gen1_ruta, 0o755)
    for nombre in ("tls-cliente-cadena-crl",
                   "tls-servidor-cadena-crl"):
        signos = open(os.path.join(
            ECO, nombre + ".signos"),
            encoding="utf-8").read()
        grafo = grafo_de(signos, td, nombre + ".grafo")
        oraculo = hv.compila_oraculo(grafo)
        assert oraculo, nombre
        assert oraculo == open(os.path.join(
            ECO, nombre + "-arm64"), "rb").read()
        assert oraculo == open(os.path.join(
            TERMUX, nombre + "-arm64"), "rb").read()
        r0 = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm64")],
            input=grafo, capture_output=True,
            timeout=600)
        assert r0.returncode == 0, nombre
        assert r0.stdout == oraculo, nombre
        ruta = os.path.join(td, nombre + "-gen1")
        open(ruta, "wb").write(grafo)
        r1 = subprocess.run([SIM, gen1_ruta, ruta],
                            capture_output=True,
                            timeout=600)
        assert r1.returncode == 0, nombre
        assert open(ruta, "rb").read() == oraculo
        print(f"ARM {nombre}: {len(oraculo)} B, "
              "gen0 == gen1 == oraculo == eco == "
              "prueba-termux byte a byte")

# --- valida publico y completo ---
r = corre([sys.executable,
           os.path.join(CONF, "valida.py"),
           "--publico"], timeout=600)
datos = json.loads(r.stdout)
assert r.returncode == 0 and datos["ok"], r.stdout
assert datos["version"] == 139
assert len(datos["insignias_omitidas"]) == 5
print("valida --publico ok v139")
if not PUBLICO:
    t0 = time.perf_counter()
    r = corre([sys.executable,
               os.path.join(CONF, "valida.py")],
              timeout=900)
    ms = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], \
        r.stdout[-2000:]
    assert datos["version"] == 139
    print(f"valida completo ok v139, {ms:.1f} ms "
          "proceso entero")

# --- paquete publico, auditoria, despliegue ---
def corre_audita(raiz, *extra):
    r = subprocess.run(
        [sys.executable,
         os.path.join(raiz, "auditoria", "audita.py"),
         "--raiz", raiz, *extra],
        capture_output=True, text=True, timeout=1200)
    return r, json.loads(r.stdout)


with tempfile.TemporaryDirectory() as td:
    zip1 = os.path.join(td, "void-publico-v139.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 139
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 139
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for nombre in (
                "void/eco/tls-cliente-cadena-crl",
                "void/eco/tls-cliente-cadena-crl.signos",
                "void/eco/tls-servidor-cadena-crl",
                "void/eco/tls-servidor-cadena-crl.signos",
                "void/eco/tls-cadena-crl-raiz.pem",
                "void/eco/tls-cadena-crl-intermedia.pem",
                "void/eco/tls-cadena-crl-hoja.pem",
                "void/eco/tls-crl-hoja.der",
                "void/eco/tls-crl-intermedia.der",
                "void/eco/verifica_v139.py"):
            assert nombre in nombres, nombre
        assert "void/eco/tls-cadena-crl-clave-" \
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
    assert datos["ok_prep"] and datos["version"] == 139
    assert datos["listo_para_1_0"] is False
    assert datos["bloqueos_1_0"] == BLOQUEOS, datos
    estados = {c["id"]: c["estado"]
               for c in datos["criterios_1_0"]}
    assert [estados[f"C{i:02d}"] for i in range(1, 6)] \
        == ["cumple"] * 5, estados
    assert estados["C06"] == "no_verificado_aqui"
    assert estados["C14"] == "cumple", estados
    assert estados["C15"] == "cumple", estados
    assert estados["C13"] == "no_cumple", estados
    assert all(estados[c] == "no_cumple"
               for c in BLOQUEOS)
    desp = datos["despliegue_c14"]
    assert desp["ok"] and len(desp["insignias_ok"]) == 5
    assert desp["privadas_en_origen"] == []
    assert datos["inventario"]["privadas_excluidas"] \
        == []
    assert datos["valida_publico"]["ok"]
    print(f"paquete publico v139: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          "privadas (hoja cadena-crl fuera, "
          "publicas y CRL dentro); audita "
          "--publico --con-despliegue extraido "
          "ok_prep, C14 y C15 cumplen medidos, "
          "C13 sigue no_cumple honesto, "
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
        + ["C14", "C15"]
    print("compuerta --estricto-1.0: exit 1 honesto, "
          "1.0 bloqueado")

print("VERIFICACION v139 OK")
