#!/usr/bin/env python3
# void v142: TLS ECDSA P-256 en signos.
# Pareja nueva tls-cliente-ecdsa y
# tls-servidor-ecdsa (127.0.0.1:18463, id
# 142) con certificado unico EC autofirmado
# fijado por pin SPKI + Q en el cliente.
# Solo ecdsa_secp256r1_sha256 (0x0403):
# el cliente exige el SPKI ecPublicKey/
# prime256v1 exacto con la Q fijada (2001)
# y verifica CertificateVerify ECDSA DER
# estricto en signos reusando v141 (2002);
# el servidor exige 0x0403, lee la privada
# PKCS#8 EC del cwd, exige d*G == Q fijada
# antes de escuchar (2011) y firma en
# signos con k fresco, s bajo y
# autoverificacion. Interop OpenSSL en
# ambas direcciones. Honesto: firmar no es
# tiempo constante, certificado unico sin
# cadena/SNI/ALPN/vigencia/CRL en esta
# pareja, C13 sigue bloqueando. Modo
# --publico: sin privada de catalogo, la
# pareja fresca nace con OpenSSL en
# temporal en ambas corridas. Sin emojis.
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
PUERTO = 18463

if not PUBLICO:
    entradas, cuenta = hace_eco.escribe_todo()
else:
    entradas = hace_eco.catalogo()
    cuenta = hace_eco.cuenta_codigo()
assert len(entradas) == 141, len(entradas)
assert cuenta["programas_signos"] == 141, cuenta
assert cuenta["bytes_signos"] == 11881653, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
cli_e = por_nombre["eco/tls-cliente-ecdsa"]
srv_e = por_nombre["eco/tls-servidor-ecdsa"]
assert cli_e["nodos"] == 27984, cli_e
assert cli_e["bytes"] == 296242, cli_e
assert srv_e["nodos"] == 36891, srv_e
assert srv_e["bytes"] == 391148, srv_e
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"tls-cliente-ecdsa {cli_e['nodos']} nodos, "
      f"{cli_e['bytes']} B signos, capacidades "
      f"{cli_e['capacidades']}; tls-servidor-ecdsa "
      f"{srv_e['nodos']} nodos, {srv_e['bytes']} B "
      f"signos, capacidades {srv_e['capacidades']}")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 142
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 84, rutas
for clave in ("eco/tls-cliente-ecdsa",
              "eco/tls-cliente-ecdsa.signos",
              "eco/tls-servidor-ecdsa",
              "eco/tls-servidor-ecdsa.signos",
              "eco/tls-ecdsa-cert.pem",
              "eco/verifica_v142.py"):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
print("manifiesto v142: 84 archivos clave, hashes "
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


# Simulador ARM con flock (patron v129-v141).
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
with open("/tmp/sim_arm64_v142.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v142",
                "/tmp/sim_arm64_v142.c"], check=True)
SIM = "/tmp/sim_arm64_v142"

assert shutil.which("openssl"), "falta openssl"
print("openssl:",
      corre(["openssl", "version"]).stdout.strip())

# --- programas viejos byte a byte ---
# Solo en el arbol del operador: en --publico
# faltan las privadas TLS/cadena y regenerar
# los constructores crearia certs nuevos.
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


def dir_cliente(td):
    d = os.path.join(td, "cli")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "void-externa.revoca"),
         "w").close()
    return d


def dir_servidor(td, clave):
    d = os.path.join(td, "srv")
    os.makedirs(d, exist_ok=True)
    destino = os.path.join(d, "tls-ecdsa-clave.pem")
    if clave is None:
        if os.path.exists(destino):
            os.remove(destino)
    else:
        shutil.copy(clave, destino)
        os.chmod(destino, 0o600)
    return d


def genera_cert_ec(td, nombre):
    cert = os.path.join(td, nombre + "-cert.pem")
    clave = os.path.join(td, nombre + "-clave.pem")
    r = corre(["openssl", "req", "-x509", "-newkey",
               "ec", "-pkeyopt",
               "ec_paramgen_curve:P-256",
               "-keyout", clave, "-out", cert,
               "-days", "3650", "-nodes",
               "-subj", "/CN=void.local",
               "-addext",
               "subjectAltName=DNS:void.local,"
               "IP:127.0.0.1",
               "-addext",
               "basicConstraints=critical,CA:FALSE",
               "-addext",
               "keyUsage=critical,digitalSignature",
               "-addext",
               "extendedKeyUsage=serverAuth"])
    assert r.returncode == 0, r.stderr
    os.chmod(clave, 0o600)
    return cert, clave


def s_server(cert, clave, sigalgs):
    proc = subprocess.Popen(
        ["openssl", "s_server", "-accept",
         f"127.0.0.1:{PUERTO}", "-cert", cert,
         "-key", clave, "-tls1_3",
         "-ciphersuites",
         "TLS_CHACHA20_POLY1305_SHA256",
         "-groups", "X25519", "-sigalgs", sigalgs,
         "-tlsextdebug"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    time.sleep(0.3)
    try:
        proc.stdin.write("void")
        proc.stdin.flush()
    except BrokenPipeError:
        pass
    return proc


tiempos = []
with tempfile.TemporaryDirectory() as td:
    cert_pem, clave_pem = genera_cert_ec(td, "fresco")
    cert, _spki, pin, q = \
        ht.lee_cert_ecdsa_archivo(cert_pem)
    prog_cli = ht.construye_ecdsa(pin=pin, q_ecdsa=q)
    prog_srv = ht.construye_servidor_ecdsa(
        cert=cert, q_ecdsa=q)
    cli = compila_x86(prog_cli.signos() + "\n",
                      os.path.join(td, "cliente"))
    srv = compila_x86(prog_srv.signos() + "\n",
                      os.path.join(td, "servidor"))
    dir_cli = dir_cliente(td)
    dir_srv = dir_servidor(td, clave_pem)

    # Pareja fresca: eco exacto, varias veces.
    for _ in range(7):
        r, codigo, out, ms = pareja(
            [srv], dir_srv, [cli], dir_cli)
        tiempos.append(ms)
        assert r.returncode == 0, r.stdout
        assert numeros(r.stdout)[:2] == [1, 4], r.stdout
        assert codigo == 0, out
        assert numeros(out) == [PUERTO, 1, 4], out
    print(f"pareja ECDSA fresca: eco 4 B, mediana "
          f"cliente {statistics.median(tiempos):.1f} "
          "ms proceso entero (espera de arranque "
          "0.3 s no contada)")

    # Interop: cliente void -> openssl s_server.
    proc = s_server(cert_pem, clave_pem,
                    "ecdsa_secp256r1_sha256")
    r = corre([cli], cwd=dir_cli, timeout=30)
    time.sleep(0.2)
    proc.kill()
    out = proc.communicate()[0]
    assert r.returncode == 0, r.stdout
    assert numeros(r.stdout)[:2] == [1, 4]
    assert "signature algorithms" in out, out[-800:]
    assert "04 03" in out, out[-800:]
    print("interop cliente void -> openssl "
          "s_server EC: sigalg 0x0403 visto, eco ok")

    # Interop: openssl s_client -> servidor void.
    proc = lanza([srv], dir_srv)
    r = corre(["openssl", "s_client", "-connect",
               f"127.0.0.1:{PUERTO}", "-CAfile",
               cert_pem, "-verify_return_error",
               "-tls1_3", "-ciphersuites",
               "TLS_CHACHA20_POLY1305_SHA256",
               "-groups", "X25519", "-sigalgs",
               "ecdsa_secp256r1_sha256"],
              input="void", timeout=30)
    codigo, out = recoge(proc)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Peer signature type: ECDSA" in r.stdout
    assert "TLSv1.3" in r.stdout
    assert "TLS_CHACHA20_POLY1305_SHA256" in r.stdout
    assert "Verify return code: 0 (ok)" in r.stdout
    assert codigo == 0 and numeros(out) == [PUERTO, 1, 4]
    print("interop openssl s_client -> servidor "
          "void ECDSA: Peer signature type ECDSA, "
          "TLSv1.3 ChaCha20, verify ok, eco 4 B")

    # Rechazo cliente: cert EC ajeno -> 2001.
    cert2, clave2 = genera_cert_ec(td, "ajeno")
    proc = s_server(cert2, clave2,
                    "ecdsa_secp256r1_sha256")
    r = corre([cli], cwd=dir_cli, timeout=30)
    time.sleep(0.2)
    proc.kill()
    proc.communicate()
    assert r.returncode == 9, r.stdout
    assert numeros(r.stdout)[:2] == [0, 2001], r.stdout
    print("rechazo cliente cert EC ajeno: "
          "0 2001 exit 9 sin aplicacion")

    # Rechazo cliente: servidor RSA-PSS. El
    # cliente solo ofrece 0x0403, asi que no
    # hay firma comun: sale sin aplicacion.
    cert_rsa = os.path.join(td, "rsa-cert.pem")
    clave_rsa = os.path.join(td, "rsa-clave.pem")
    r = corre(["openssl", "req", "-x509",
               "-newkey", "rsa:2048",
               "-keyout", clave_rsa, "-out", cert_rsa,
               "-days", "3650", "-nodes",
               "-subj", "/CN=void.local"])
    assert r.returncode == 0, r.stderr
    proc = s_server(cert_rsa, clave_rsa,
                    "rsa_pss_rsae_sha256")
    r = corre([cli], cwd=dir_cli, timeout=30)
    time.sleep(0.2)
    proc.kill()
    proc.communicate()
    assert r.returncode == 9, r.stdout
    assert numeros(r.stdout)[0] == 0, r.stdout
    print(f"rechazo cliente servidor RSA-PSS: "
          f"{numeros(r.stdout)} exit 9 sin "
          "aplicacion (sin firma comun)")

    # Rechazos servidor: clave ausente, ajena,
    # RSA y SEC1 -> 2011 sin escuchar.
    casos = [("ausente", None), ("ajena", clave2),
             ("RSA", clave_rsa)]
    clave_sec1 = os.path.join(td, "sec1.pem")
    r = corre(["openssl", "ecparam", "-genkey",
               "-name", "prime256v1", "-noout",
               "-out", clave_sec1])
    assert r.returncode == 0, r.stderr
    casos.append(("SEC1 EC PRIVATE KEY", clave_sec1))
    for nombre, clave in casos:
        d = dir_servidor(td, clave)
        r = corre([srv], cwd=d, timeout=30)
        assert r.returncode == 9, (nombre, r.stdout)
        assert numeros(r.stdout) == [0, 2011], \
            (nombre, r.stdout)
        print(f"rechazo servidor clave {nombre}: "
              "0 2011 exit 9 sin escuchar")
    dir_srv = dir_servidor(td, clave_pem)

    # Rechazo servidor: cliente que solo ofrece
    # RSA-PSS -> sin eco.
    proc = lanza([srv], dir_srv)
    r = corre(["openssl", "s_client", "-connect",
               f"127.0.0.1:{PUERTO}", "-CAfile",
               cert_pem, "-tls1_3", "-ciphersuites",
               "TLS_CHACHA20_POLY1305_SHA256",
               "-groups", "X25519", "-sigalgs",
               "rsa_pss_rsae_sha256"],
              input="void", timeout=30)
    codigo, out = recoge(proc)
    assert r.returncode != 0 or \
        "Verify return code: 0 (ok)" not in r.stdout
    assert numeros(out) != [PUERTO, 1, 4], out
    print("rechazo servidor cliente solo RSA-PSS: "
          "sin eco, handshake cerrado")

    # Llaves minimo privilegio.
    for nombre, prog in (
            ("cliente sin azar",
             ht.construye_ecdsa(
                 pin=pin, q_ecdsa=q,
                 llaves=["LLAVE_EXTERNA"])),
            ("cliente sin externa",
             ht.construye_ecdsa(
                 pin=pin, q_ecdsa=q,
                 llaves=["LLAVE_AZAR"])),
            ("servidor sin red",
             ht.construye_servidor_ecdsa(
                 cert=cert, q_ecdsa=q,
                 llaves=["LLAVE_AZAR",
                         "LLAVE_ARCHIVO_LEER"])),
            ("servidor sin azar",
             ht.construye_servidor_ecdsa(
                 cert=cert, q_ecdsa=q,
                 llaves=["LLAVE_RED",
                         "LLAVE_ARCHIVO_LEER"])),
            ("servidor sin archivo.leer",
             ht.construye_servidor_ecdsa(
                 cert=cert, q_ecdsa=q,
                 llaves=["LLAVE_RED",
                         "LLAVE_AZAR"]))):
        signos_malo = prog.signos() + "\n"
        ruta = os.path.join(td, "malo")
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(signos_malo)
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
          "azar/externa y servidor sin red/azar/"
          "archivo.leer no compilan x86 ni oraculo "
          "ARM")

# --- pareja de catalogo (solo operador) ---
if not PUBLICO:
    with tempfile.TemporaryDirectory() as td:
        dir_cli = dir_cliente(td)
        dir_srv = dir_servidor(
            td, os.path.join(
                ECO, "tls-ecdsa-clave-privada.pem"))
        r, codigo, out, _ms = pareja(
            [os.path.join(ECO, "tls-servidor-ecdsa")],
            dir_srv,
            [os.path.join(ECO, "tls-cliente-ecdsa")],
            dir_cli)
        assert r.returncode == 0, r.stdout
        assert numeros(r.stdout)[:2] == [1, 4]
        assert codigo == 0
        assert numeros(out) == [PUERTO, 1, 4]
    print("pareja de catalogo ECDSA: eco 4 B")

# --- recompilado x86 y ARM de catalogo ---
with tempfile.TemporaryDirectory() as td:
    dir_cli = dir_cliente(td)
    for nombre, fn in (
            ("tls-cliente-ecdsa", ht.construye_ecdsa),
            ("tls-servidor-ecdsa",
             ht.construye_servidor_ecdsa)):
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
    # Corrida ARM en simulador cruzada con x86,
    # con la pareja fresca (sin privada de
    # catalogo tambien en --publico).
    cert_pem, clave_pem = genera_cert_ec(td, "arm")
    cert, _spki, pin, q = \
        ht.lee_cert_ecdsa_archivo(cert_pem)
    prog_cli = ht.construye_ecdsa(pin=pin, q_ecdsa=q)
    prog_srv = ht.construye_servidor_ecdsa(
        cert=cert, q_ecdsa=q)
    cli_x86 = compila_x86(
        prog_cli.signos() + "\n",
        os.path.join(td, "cliente-arm-x86"))
    srv_x86 = compila_x86(
        prog_srv.signos() + "\n",
        os.path.join(td, "servidor-arm-x86"))
    cli_arm = os.path.join(td, "cliente-arm64")
    srv_arm = os.path.join(td, "servidor-arm64")
    with open(cli_arm, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            prog_cli.signos() + "\n", td, "cli.grafo")))
    with open(srv_arm, "wb") as f:
        f.write(hv.compila_oraculo(grafo_de(
            prog_srv.signos() + "\n", td, "srv.grafo")))
    dir_srv = dir_servidor(td, clave_pem)
    r, codigo, out, _ms = pareja(
        [SIM, srv_arm], dir_srv, [cli_x86], dir_cli,
        espera=3.0)
    assert r.returncode == 0, r.stdout
    assert numeros(r.stdout)[:2] == [1, 4]
    assert codigo == 0
    assert [int(x) for x in out.split()[:3]] == \
        [PUERTO, 1, 4], out
    print("ARM simulador: servidor ECDSA ARM + "
          "cliente x86, eco 4 B")
    r, codigo, out, _ms = pareja(
        [srv_x86], dir_srv, [SIM, cli_arm], dir_cli,
        espera=0.3)
    assert r.returncode == 0, r.stdout
    assert numeros(r.stdout)[:2] == [1, 4]
    assert codigo == 0 and numeros(out) == [PUERTO, 1, 4]
    print("ARM simulador: cliente ECDSA ARM + "
          "servidor x86, eco 4 B (simulador, no "
          "hardware)")

print(f"bench honesto: pareja ECDSA mediana "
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
           "--publico"], timeout=600)
datos = json.loads(r.stdout)
assert r.returncode == 0 and datos["ok"], r.stdout
assert datos["version"] == 142
assert datos["iam_es256"]["ok"]
assert datos["tls_ecdsa"]["ok"]
assert len(datos["insignias_omitidas"]) == 5
print("valida --publico ok v142 con insignias "
      "iam_es256 y tls_ecdsa de clave fresca")
if not PUBLICO:
    t0 = time.perf_counter()
    r = corre([sys.executable,
               os.path.join(CONF, "valida.py")],
              timeout=900)
    ms = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], \
        r.stdout[-2000:]
    assert datos["version"] == 142
    assert datos["iam_es256"]["ok"]
    assert datos["tls_ecdsa"]["ok"]
    assert datos["aislamiento_ia"]["estado"] == \
        "medido"
    print(f"valida completo ok v142, {ms:.1f} ms "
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
    zip1 = os.path.join(td, "void-publico-v142.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 142
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 142
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for nombre in (
                "void/eco/tls-cliente-ecdsa",
                "void/eco/tls-cliente-ecdsa.signos",
                "void/eco/tls-cliente-ecdsa-arm64",
                "void/eco/tls-servidor-ecdsa",
                "void/eco/tls-servidor-ecdsa.signos",
                "void/eco/tls-servidor-ecdsa-arm64",
                "void/eco/tls-ecdsa-cert.pem",
                "void/eco/hace_tls.py",
                "void/eco/hace_ecdsa.py",
                "void/eco/verifica_v142.py"):
            assert nombre in nombres, nombre
        assert "void/eco/tls-ecdsa-clave-privada.pem" \
            not in nombres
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
    assert datos["ok_prep"] and datos["version"] == 142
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
    print(f"paquete publico v142: "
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

print("VERIFICACION v142 OK")
