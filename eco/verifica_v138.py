#!/usr/bin/env python3
# void v138: reloj de pared con llave +
# vigencia TLS en signos. TIEMPO PARED=6
# (segundos unix CLOCK_REALTIME, misma llave
# tiempo que AHORA monotonico; sin llave o
# sub 7..15 o paquete sobrante no compila en
# x86 voidc-auto, ARM gen0/gen1 y oraculo).
# eco/reloj-pared imprime la pared dos veces.
# El cliente tls-cliente-cadena lee la pared
# una vez por vuelo y exige notBefore <=
# pared <= notAfter en hoja, intermedia y
# raiz (UTCTime y GeneralizedTime estrictos,
# bisiesto real): vencido, aun no vigente o
# fecha malformada 2018 sin aplicacion.
# Cadenas reales con openssl ca: hoja vencida
# y futura rechazan, hoja con notAfter 2055
# GeneralizedTime acepta. Honesto: la pared
# es la del sistema (si el operador la mueve,
# la vigencia se mueve), sin revocacion
# OCSP/CRL ni suites/grupos/firmas mas alla
# de ChaCha20/X25519/RSA-PSS, sin HRR/PSK/
# KeyUpdate; C13 sigue bloqueando.
# Modo --publico: sin privada de catalogo, la
# cadena se genera fresca en temporal y se
# recompila ahi; no toca el arbol extraido.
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
PUERTO = 18461

if not PUBLICO:
    entradas, cuenta = hace_eco.escribe_todo()
else:
    entradas = hace_eco.catalogo()
    cuenta = hace_eco.cuenta_codigo()
assert len(entradas) == 136, len(entradas)
assert cuenta["programas_signos"] == 136, cuenta
assert cuenta["bytes_signos"] == 10317141, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 138
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 61, rutas
for clave in ("eco/tls-cliente-cadena",
              "eco/tls-cliente-cadena.signos",
              "eco/tls-servidor-cadena",
              "eco/tls-servidor-cadena.signos",
              "eco/tls-cadena-raiz.pem",
              "eco/tls-cadena-intermedia.pem",
              "eco/tls-cadena-hoja.pem",
              "ejemplos/reloj-pared",
              "ejemplos/reloj-pared.signos",
              "eco/verifica_v138.py"):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
print("manifiesto v138: 61 archivos clave, hashes "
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


# Simulador ARM con flock (patron v129-v136).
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
with open("/tmp/sim_arm64_v138.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v138",
                "/tmp/sim_arm64_v138.c"], check=True)
SIM = "/tmp/sim_arm64_v138"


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


def genera_alt(td, san):
    # Cadena ajena completa con openssl, solo
    # pa' rechazos: mismos CN, otra raiz.
    def oc(*args):
        r = subprocess.run(["openssl", *args],
                           capture_output=True,
                           text=True, timeout=120)
        assert r.returncode == 0, (args, r.stderr)
    oc("genrsa", "-out", f"{td}/raiz-k.pem", "2048")
    oc("req", "-new", "-x509", "-key",
       f"{td}/raiz-k.pem", "-out", f"{td}/raiz.pem",
       "-days", "3650", "-sha256", "-subj",
       "/CN=void-raiz", "-addext",
       "basicConstraints=critical,CA:TRUE,pathlen:1",
       "-addext",
       "keyUsage=critical,keyCertSign,cRLSign")
    oc("genrsa", "-out", f"{td}/inter-k.pem", "2048")
    oc("req", "-new", "-key", f"{td}/inter-k.pem",
       "-out", f"{td}/inter.csr", "-subj",
       "/CN=void-intermedia")
    with open(f"{td}/inter.ext", "w") as f:
        f.write("basicConstraints=critical,CA:TRUE,"
                "pathlen:0\nkeyUsage=critical,"
                "keyCertSign,cRLSign\n")
    oc("x509", "-req", "-in", f"{td}/inter.csr",
       "-CA", f"{td}/raiz.pem", "-CAkey",
       f"{td}/raiz-k.pem", "-CAcreateserial",
       "-out", f"{td}/inter.pem", "-days", "1825",
       "-sha256", "-extfile", f"{td}/inter.ext")
    oc("genrsa", "-out", f"{td}/hoja-k.pem", "2048")
    oc("req", "-new", "-key", f"{td}/hoja-k.pem",
       "-out", f"{td}/hoja.csr", "-subj",
       f"/CN={san}")
    with open(f"{td}/hoja.ext", "w") as f:
        f.write("basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth\n"
                f"subjectAltName=DNS:{san}\n")
    oc("x509", "-req", "-in", f"{td}/hoja.csr",
       "-CA", f"{td}/inter.pem", "-CAkey",
       f"{td}/inter-k.pem", "-CAcreateserial",
       "-out", f"{td}/hoja.pem", "-days", "825",
       "-sha256", "-extfile", f"{td}/hoja.ext")
    with open(f"{td}/cadena.pem", "w") as f:
        f.write(open(f"{td}/inter.pem").read())
        f.write(open(f"{td}/raiz.pem").read())


# --- v138 reloj de pared con llave ---
import hace_todo
import voidc
assert voidc.TIEMPO_SUB["PARED"] == 6
assert voidc.tiempo_valido(1, 6)
assert not voidc.tiempo_valido(1, 7)
assert not voidc.tiempo_valido(1, 6 | (1 << 4))
antes = int(time.time())
r = corre([os.path.join(EJ, "reloj-pared")],
          timeout=30)
despues = int(time.time())
assert r.returncode == 0, r.stdout
pared = [int(x) for x in r.stdout.split()]
assert len(pared) == 2, pared
assert antes - 2 <= pared[0] <= pared[1] \
    <= despues + 2, (antes, pared, despues)
with tempfile.TemporaryDirectory() as td:
    signos_reloj = open(os.path.join(
        EJ, "reloj-pared.signos"),
        encoding="utf-8").read()
    grafo_reloj = grafo_de(signos_reloj, td,
                           "reloj.grafo")
    arm_reloj = hv.compila_oraculo(grafo_reloj)
    assert arm_reloj
    ruta_arm = os.path.join(td, "reloj-arm64")
    open(ruta_arm, "wb").write(arm_reloj)
    antes = int(time.time())
    r = corre([SIM, ruta_arm], timeout=60)
    despues = int(time.time())
    assert r.returncode == 0, r.stdout + r.stderr
    pared_arm = [int(x) for x in r.stdout.split()]
    assert antes - 2 <= pared_arm[0] \
        <= pared_arm[1] <= despues + 2, pared_arm

    def reloj_malo(con_llave, b):
        p = hace_todo.P()
        if con_llave:
            p.llave_tiempo()
        p.n("TIEMPO", 1, b).n("PRINT", 1).salir()
        return p.signos() + "\n"

    for nombre, signos_malo in (
            ("sin-llave", reloj_malo(False, 6)),
            ("sub7", reloj_malo(True, 7)),
            ("paquete", reloj_malo(True, 6 | (1 << 4)))):
        ruta = os.path.join(td, nombre)
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(signos_malo)
        r = corre([os.path.join(EJ, "signos"), ruta],
                  timeout=60)
        assert r.returncode == 0, nombre
        grafo_malo = open(ruta, "rb").read()
        r = corre([os.path.join(EJ, "voidc-auto"),
                   ruta], timeout=60)
        assert r.returncode != 0, nombre
        assert hv.compila_oraculo(grafo_malo) is None, \
            nombre
        r = subprocess.run(
            [SIM, os.path.join(ECO, "voidc-arm64")],
            input=grafo_malo, capture_output=True,
            timeout=120)
        assert r.returncode != 0, (nombre, "gen0")
        ruta_gen1 = os.path.join(td, nombre + "-gen1")
        open(ruta_gen1, "wb").write(grafo_malo)
        r = corre([SIM, os.path.join(ECO, "voidc-arm"),
                   ruta_gen1], timeout=120)
        assert r.returncode != 0, (nombre, "gen1")
print("reloj de pared: x86 y ARM en simulador "
      "dan segundos unix reales crecientes; sin "
      "llave tiempo, sub 7 y paquete sobrante "
      "no compilan en x86, oraculo ARM, gen0 "
      "ni gen1")


def _fecha_ca(segundos, generalizada=False):
    t = time.gmtime(segundos)
    if generalizada:
        return time.strftime("%Y%m%d%H%M%SZ", t)
    return time.strftime("%y%m%d%H%M%SZ", t)


def genera_cadena_fechas(td, hoja_desde, hoja_hasta,
                         inter_desde=None,
                         inter_hasta=None):
    # Cadena real raiz->intermedia->hoja con
    # fechas controladas via openssl ca (x509
    # -days no deja pasado/futuro). Devuelve
    # directorio con los 4 archivos de cadena.
    os.makedirs(td)
    ext = (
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
        "authorityKeyIdentifier=keyid:always\n")
    with open(os.path.join(td, "ext.cnf"), "w") as f:
        f.write(ext)

    def oc(*args):
        r = subprocess.run(["openssl", *args],
                           capture_output=True,
                           text=True, timeout=120)
        assert r.returncode == 0, (args, r.stderr)

    def firma_ca(csr, salida, clave_ca, cert_ca,
                 seccion, desde, hasta):
        nombre = seccion + "-" + os.path.basename(
            salida)
        with open(os.path.join(
                td, nombre + ".cnf"), "w") as f:
            f.write(
                "[ca]\ndefault_ca = CA_default\n"
                "[CA_default]\n"
                f"database = {td}/{nombre}.index\n"
                f"serial = {td}/{nombre}.serial\n"
                f"new_certs_dir = {td}\n"
                f"private_key = {clave_ca}\n"
                f"certificate = {cert_ca}\n"
                "default_md = sha256\n"
                "policy = pol\n"
                "copy_extensions = copy\n"
                "[pol]\ncommonName = supplied\n"
                + ext)
        open(os.path.join(td, nombre + ".index"),
             "w").close()
        with open(os.path.join(td, nombre + ".serial"),
                  "w") as f:
            f.write("1000\n")
        oc("ca", "-batch", "-notext", "-config",
           os.path.join(td, nombre + ".cnf"),
           "-in", csr, "-out", salida,
           "-startdate", desde, "-enddate", hasta,
           "-extensions", seccion)

    oc("req", "-x509", "-newkey", "rsa:2048",
       "-keyout", f"{td}/raiz-k.pem",
       "-out", f"{td}/tls-cadena-raiz.pem",
       "-days", "3650", "-nodes", "-subj",
       "/CN=void-raiz", "-extensions", "raiz",
       "-config", f"{td}/ext.cnf")
    oc("req", "-newkey", "rsa:2048",
       "-keyout", f"{td}/inter-k.pem",
       "-out", f"{td}/inter.csr", "-nodes",
       "-subj", "/CN=void-intermedia")
    if inter_desde is None:
        oc("x509", "-req", "-in", f"{td}/inter.csr",
           "-CA", f"{td}/tls-cadena-raiz.pem",
           "-CAkey", f"{td}/raiz-k.pem",
           "-CAcreateserial",
           "-out", f"{td}/tls-cadena-intermedia.pem",
           "-days", "1825", "-extensions", "inter",
           "-extfile", f"{td}/ext.cnf")
    else:
        firma_ca(f"{td}/inter.csr",
                 f"{td}/tls-cadena-intermedia.pem",
                 f"{td}/raiz-k.pem",
                 f"{td}/tls-cadena-raiz.pem",
                 "inter", inter_desde, inter_hasta)
    oc("req", "-newkey", "rsa:2048",
       "-keyout", f"{td}/tls-cadena-clave-privada.pem",
       "-out", f"{td}/hoja.csr", "-nodes",
       "-subj", "/CN=void.local")
    firma_ca(f"{td}/hoja.csr",
             f"{td}/tls-cadena-hoja.pem",
             f"{td}/inter-k.pem",
             f"{td}/tls-cadena-intermedia.pem",
             "hoja", hoja_desde, hoja_hasta)
    os.chmod(os.path.join(
        td, "tls-cadena-clave-privada.pem"), 0o600)
    return td


def pareja_cadena_dir(td_cadena, td):
    # Cliente/servidor void recompilados contra
    # la cadena de td_cadena; devuelve (cliente,
    # codigo_servidor, salida_servidor).
    rutas_viejas = (ht.RUTA_CAD_RAIZ,
                    ht.RUTA_CAD_INTER,
                    ht.RUTA_CAD_HOJA,
                    ht.RUTA_CAD_CLAVE)
    ht.RUTA_CAD_RAIZ = os.path.join(
        td_cadena, "tls-cadena-raiz.pem")
    ht.RUTA_CAD_INTER = os.path.join(
        td_cadena, "tls-cadena-intermedia.pem")
    ht.RUTA_CAD_HOJA = os.path.join(
        td_cadena, "tls-cadena-hoja.pem")
    ht.RUTA_CAD_CLAVE = os.path.join(
        td_cadena, "tls-cadena-clave-privada.pem")
    try:
        prog_cli = ht.construye_cadena()
        prog_srv = ht.construye_servidor_cadena()
    finally:
        (ht.RUTA_CAD_RAIZ, ht.RUTA_CAD_INTER,
         ht.RUTA_CAD_HOJA,
         ht.RUTA_CAD_CLAVE) = rutas_viejas
    cli = compila_x86(prog_cli.signos() + "\n",
                      os.path.join(td, "cliente"))
    srv = compila_x86(prog_srv.signos() + "\n",
                      os.path.join(td, "servidor"))
    dir_srv = os.path.join(td, "srv")
    dir_cli = os.path.join(td, "cli")
    os.makedirs(dir_srv)
    os.makedirs(dir_cli)
    shutil.copy(os.path.join(
        td_cadena, "tls-cadena-clave-privada.pem"),
        dir_srv)
    os.chmod(os.path.join(
        dir_srv, "tls-cadena-clave-privada.pem"),
        0o600)
    open(os.path.join(dir_cli, "void-externa.revoca"),
         "w").close()
    proc = lanza_servidor([srv], dir_srv)
    r = corre([cli], timeout=30, cwd=dir_cli)
    try:
        codigo_srv, out_srv = recoge(proc, timeout=3)
    except Exception:
        proc.kill()
        codigo_srv, out_srv = None, ""
    return r, codigo_srv, out_srv


# --- v138 vigencia contra cadenas reales ---
with tempfile.TemporaryDirectory() as td:
    ahora = int(time.time())
    anio = 365 * 86400
    casos = (
        ("hoja-vencida",
         _fecha_ca(ahora - 2 * anio),
         _fecha_ca(ahora - anio), None, None, 2018),
        ("hoja-futura",
         _fecha_ca(ahora + anio),
         _fecha_ca(ahora + 2 * anio),
         None, None, 2018),
        ("inter-vencida",
         _fecha_ca(ahora - anio),
         _fecha_ca(ahora + anio),
         _fecha_ca(ahora - 2 * anio),
         _fecha_ca(ahora - anio), 2018),
        ("hoja-generalizada-2055",
         _fecha_ca(ahora - anio),
         _fecha_ca(ahora + 29 * anio,
                   generalizada=True),
         None, None, 0),
    )
    for nombre, desde, hasta, idesde, ihasta, \
            esperado in casos:
        dir_cad = genera_cadena_fechas(
            os.path.join(td, nombre), desde, hasta,
            idesde, ihasta)
        sub = os.path.join(td, nombre + "-run")
        os.makedirs(sub)
        r, codigo_srv, out_srv = pareja_cadena_dir(
            dir_cad, sub)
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
    # Fecha malformada: mes 13 en el DER de la
    # hoja (misma longitud, firma ya no calza,
    # pero vigencia se exige antes que firmas).
    dir_cad = genera_cadena_fechas(
        os.path.join(td, "malformada"),
        _fecha_ca(ahora - anio),
        _fecha_ca(ahora + anio))
    hoja_pem = os.path.join(
        dir_cad, "tls-cadena-hoja.pem")
    der = ht._pem_der(open(hoja_pem,
                           encoding="utf-8").read())
    marca = _fecha_ca(ahora - anio).encode()
    assert marca in der, marca
    der_malo = der.replace(
        marca, marca[:2] + b"13" + marca[4:], 1)
    import base64
    with open(hoja_pem, "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\n")
        f.write(base64.encodebytes(
            der_malo).decode())
        f.write("-----END CERTIFICATE-----\n")
    sub = os.path.join(td, "malformada-run")
    os.makedirs(sub)
    r, _, _ = pareja_cadena_dir(dir_cad, sub)
    assert r.returncode == 9, r.stdout
    assert r.stdout.split() == ["0", "2018"], r.stdout
print("vigencia TLS: hoja vencida, hoja futura "
      "e intermedia vencida 2018 sin aplicacion; "
      "hoja notAfter 2055 GeneralizedTime eco "
      "ok; mes 13 malformado 2018")


# --- cadena fresca en temporal, recompilada ---
with tempfile.TemporaryDirectory() as td:
    eco_fresco = os.path.join(td, "eco")
    os.makedirs(eco_fresco)
    rutas_viejas = (ht.RUTA_CAD_RAIZ,
                    ht.RUTA_CAD_INTER,
                    ht.RUTA_CAD_HOJA,
                    ht.RUTA_CAD_CLAVE)
    ht.RUTA_CAD_RAIZ = os.path.join(
        eco_fresco, "tls-cadena-raiz.pem")
    ht.RUTA_CAD_INTER = os.path.join(
        eco_fresco, "tls-cadena-intermedia.pem")
    ht.RUTA_CAD_HOJA = os.path.join(
        eco_fresco, "tls-cadena-hoja.pem")
    ht.RUTA_CAD_CLAVE = os.path.join(
        eco_fresco, "tls-cadena-clave-privada.pem")
    try:
        ht.genera_cadena()
        prog_cli = ht.construye_cadena()
        prog_srv = ht.construye_servidor_cadena()
    finally:
        (ht.RUTA_CAD_RAIZ, ht.RUTA_CAD_INTER,
         ht.RUTA_CAD_HOJA,
         ht.RUTA_CAD_CLAVE) = rutas_viejas
    privada = os.path.join(
        eco_fresco, "tls-cadena-clave-privada.pem")
    assert os.stat(privada).st_mode & 0o777 == 0o600
    r = corre(["openssl", "verify", "-CAfile",
               os.path.join(eco_fresco,
                            "tls-cadena-raiz.pem"),
               "-untrusted",
               os.path.join(eco_fresco,
                            "tls-cadena-intermedia.pem"),
               os.path.join(eco_fresco,
                            "tls-cadena-hoja.pem")])
    assert r.returncode == 0 and ": OK" in r.stdout, \
        r.stdout + r.stderr
    cli = compila_x86(prog_cli.signos() + "\n",
                      os.path.join(td, "cliente"))
    srv = compila_x86(prog_srv.signos() + "\n",
                      os.path.join(td, "servidor"))
    dir_srv = os.path.join(td, "srv")
    dir_cli = os.path.join(td, "cli")
    os.makedirs(dir_srv)
    os.makedirs(dir_cli)
    shutil.copy(privada, dir_srv)
    os.chmod(os.path.join(
        dir_srv, "tls-cadena-clave-privada.pem"), 0o600)
    open(os.path.join(dir_cli, "void-externa.revoca"),
         "w").close()

    tiempos = []
    for _ in range(5):
        t0 = time.perf_counter()
        r, codigo_srv, out_srv = pareja(
            [srv], dir_srv, [cli], dir_cli)
        tiempos.append((time.perf_counter() - t0) * 1000)
        assert r.returncode == 0, r.stdout
        assert r.stdout.split()[:2] == ["1", "4"]
        assert codigo_srv == 0, out_srv
        assert out_srv.split() == ["18461", "1", "4"]
    print(f"pareja cadena fresca void-void: eco 4 B, "
          f"cliente {len(prog_cli.nodes)} nodos, "
          f"servidor {len(prog_srv.nodes)} nodos; "
          f"bench mediana "
          f"{statistics.median(tiempos):.1f} ms pareja "
          "entera proceso a proceso")

    cadena_pem = os.path.join(td, "cadena.pem")
    with open(cadena_pem, "w") as f:
        f.write(open(os.path.join(
            eco_fresco,
            "tls-cadena-intermedia.pem")).read())
        f.write(open(os.path.join(
            eco_fresco, "tls-cadena-raiz.pem")).read())
    hoja = os.path.join(eco_fresco, "tls-cadena-hoja.pem")
    raiz_pem = os.path.join(eco_fresco,
                            "tls-cadena-raiz.pem")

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

    def cliente_contra(proc):
        try:
            proc.stdin.write("void")
            proc.stdin.flush()
        except BrokenPipeError:
            pass
        r = corre([cli], timeout=30, cwd=dir_cli)
        time.sleep(0.3)
        proc.kill()
        return r, proc.communicate()[0]

    # Interop: cliente void contra OpenSSL.
    proc = s_server(hoja, privada, cadena_pem, "void/1")
    r, out = cliente_contra(proc)
    assert r.returncode == 0, r.stdout
    assert r.stdout.split()[:2] == ["1", "4"]
    assert "void.local" in out, out[-1000:]
    assert "ALPN protocols selected: void/1" in out
    print("interop cliente void -> openssl s_server: "
          "SNI void.local y ALPN void/1 vistos, eco ok")

    # Interop: OpenSSL contra servidor void.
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
    assert "Verified peername: void.local" in r.stdout
    assert "ALPN protocol: void/1" in r.stdout
    assert "depth=2 CN = void-raiz" in \
        r.stdout + r.stderr
    assert codigo_srv == 0
    assert out_srv.split() == ["18461", "1", "4"]
    print("interop openssl s_client -> servidor void: "
          "cadena depth 2/1/0 verificada, hostname y "
          "ALPN void/1 ok, eco ok")

    # Rechazos del cliente.
    alt_otro = os.path.join(td, "alt-otro")
    alt_ajena = os.path.join(td, "alt-ajena")
    os.makedirs(alt_otro)
    os.makedirs(alt_ajena)
    genera_alt(alt_otro, "otro.local")
    genera_alt(alt_ajena, "void.local")

    def rechazo_cliente(cert, clave, cadena, alpn,
                        codigo):
        proc = s_server(cert, clave, cadena, alpn)
        r, _ = cliente_contra(proc)
        assert r.returncode == 9, (codigo, r.stdout)
        assert r.stdout.split() == ["0", str(codigo)], \
            r.stdout

    rechazo_cliente(f"{alt_otro}/hoja.pem",
                    f"{alt_otro}/hoja-k.pem",
                    f"{alt_otro}/cadena.pem",
                    "void/1", 2015)
    rechazo_cliente(hoja, privada, cadena_pem,
                    "h2", 2016)
    rechazo_cliente(hoja, privada, cadena_pem,
                    None, 2016)
    rechazo_cliente(f"{alt_ajena}/hoja.pem",
                    f"{alt_ajena}/hoja-k.pem",
                    f"{alt_ajena}/cadena.pem",
                    "void/1", 2017)
    solo_inter = os.path.join(td, "solo-inter.pem")
    shutil.copy(os.path.join(
        eco_fresco, "tls-cadena-intermedia.pem"),
        solo_inter)
    rechazo_cliente(hoja, privada, solo_inter,
                    "void/1", 2017)
    rechazo_cliente(hoja, privada, raiz_pem,
                    "void/1", 2017)
    rechazo_cliente(hoja, privada, None,
                    "void/1", 2017)
    print("rechazos cliente: SAN otro.local 2015, "
          "ALPN h2 o ausente 2016, cadena ajena, "
          "sin raiz, sin intermedia o solo hoja "
          "2017, exit 9 sin aplicacion")

    # Rechazos del servidor.
    def rechazo_servidor(extra, codigo):
        proc = lanza_servidor([srv], dir_srv)
        r = corre(["openssl", "s_client", "-connect",
                   f"127.0.0.1:{PUERTO}", "-tls1_3",
                   "-ciphersuites",
                   "TLS_CHACHA20_POLY1305_SHA256",
                   "-groups", "X25519"] + extra,
                  timeout=30, input="void")
        codigo_srv, out_srv = recoge(proc)
        assert codigo_srv == 9, out_srv
        assert out_srv.split() == \
            ["18461", "0", str(codigo)], out_srv

    rechazo_servidor(["-servername", "otro.local",
                      "-alpn", "void/1"], 2015)
    rechazo_servidor(["-noservername",
                      "-alpn", "void/1"], 2015)
    rechazo_servidor(["-servername", "void.local",
                      "-alpn", "h2"], 2016)
    rechazo_servidor(["-servername", "void.local"],
                     2016)
    print("rechazos servidor: SNI otro o ausente "
          "2015, ALPN h2 o ausente 2016, exit 9")

    # Clave de hoja ajena: 2011 sin escuchar.
    dir_malo = os.path.join(td, "srv-malo")
    os.makedirs(dir_malo)
    shutil.copy(f"{alt_ajena}/hoja-k.pem",
                os.path.join(
                    dir_malo,
                    "tls-cadena-clave-privada.pem"))
    r = corre([srv], timeout=30, cwd=dir_malo)
    assert r.returncode == 9
    assert r.stdout.split() == ["0", "2011"], r.stdout
    print("clave de hoja ajena: 2011 sin escuchar")

    # ARM fresco en simulador, ambas direcciones.
    grafo_cli = grafo_de(prog_cli.signos() + "\n", td,
                         "grafo-cli")
    grafo_srv = grafo_de(prog_srv.signos() + "\n", td,
                         "grafo-srv")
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
    print(f"ARM cadena fresca en simulador: servidor "
          f"{len(arm_srv)} B y cliente "
          f"{len(arm_cli)} B, eco ok en ambas "
          "direcciones contra x86")

# --- catalogo: signos viejos y pareja de catalogo ---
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
             ht.construye_servidor_cadena)):
        assert (fn().signos() + "\n").encode() == open(
            os.path.join(ECO, nombre + ".signos"),
            "rb").read(), nombre
    print("programas TLS viejos byte a byte "
          "identicos; signos cadena de catalogo "
          "regeneran exactos")
    with tempfile.TemporaryDirectory() as td:
        dir_srv = os.path.join(td, "srv")
        dir_cli = os.path.join(td, "cli")
        os.makedirs(dir_srv)
        os.makedirs(dir_cli)
        shutil.copy(os.path.join(
            ECO, "tls-cadena-clave-privada.pem"),
            dir_srv)
        os.chmod(os.path.join(
            dir_srv, "tls-cadena-clave-privada.pem"),
            0o600)
        open(os.path.join(dir_cli,
                          "void-externa.revoca"),
             "w").close()
        r, codigo_srv, out_srv = pareja(
            [os.path.join(ECO, "tls-servidor-cadena")],
            dir_srv,
            [os.path.join(ECO, "tls-cliente-cadena")],
            dir_cli)
        assert r.returncode == 0, r.stdout
        assert r.stdout.split()[:2] == ["1", "4"]
        assert codigo_srv == 0, out_srv
        assert out_srv.split() == ["18461", "1", "4"]
    print("pareja de catalogo tls-*-cadena: eco ok")

# --- punto fijo x86 y ARM, gen0/gen1 cadena ---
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
    for nombre in ("tls-cliente-cadena",
                   "tls-servidor-cadena"):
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
assert datos["version"] == 138
assert len(datos["insignias_omitidas"]) == 5
print("valida --publico ok v138")
if not PUBLICO:
    t0 = time.perf_counter()
    r = corre([sys.executable,
               os.path.join(CONF, "valida.py")],
              timeout=900)
    ms = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], \
        r.stdout[-2000:]
    assert datos["version"] == 138
    print(f"valida completo ok v138, {ms:.1f} ms "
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
    zip1 = os.path.join(td, "void-publico-v138.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 138
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 138
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for nombre in (
                "void/eco/tls-cliente-cadena",
                "void/eco/tls-cliente-cadena.signos",
                "void/eco/tls-servidor-cadena",
                "void/eco/tls-servidor-cadena.signos",
                "void/eco/tls-cadena-raiz.pem",
                "void/eco/tls-cadena-intermedia.pem",
                "void/eco/tls-cadena-hoja.pem",
                "void/eco/verifica_v138.py",
                "void/ejemplos/reloj-pared",
                "void/ejemplos/reloj-pared.signos"):
            assert nombre in nombres, nombre
        assert "void/eco/tls-cadena-clave-privada.pem" \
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
    assert datos["ok_prep"] and datos["version"] == 138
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
    print(f"paquete publico v138: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          "privadas (hoja cadena fuera, publicas "
          "dentro); audita --publico "
          "--con-despliegue extraido ok_prep, "
          "C14 y C15 cumplen medidos, C13 sigue "
          "no_cumple honesto, listo_para_1_0 falso, "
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

print("VERIFICACION v138 OK")
