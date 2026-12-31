#!/usr/bin/env python3
# void v141: IAM ES256 en signos.
# Keycloak ligero no cabe honesto aqui (sin
# Java ni Docker, RAM justa): eco/iam-es256
# verifica en signos el JWT ES256 que un IdP
# real emite, ECDSA P-256 + SHA-256 enteros
# en signos, contra OpenSSL genpkey/dgst de
# verdad. Modo --publico: sin privadas del
# operador; las claves de prueba nacen con
# OpenSSL en temporal en ambas corridas.
# Sin emojis.
import ast, base64, hashlib, json, os, shutil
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
import hace_eco, hace_ecdsa
import hace_paquete_publico as hpp
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

BLOQUEOS = ["C07", "C08", "C09", "C10",
            "C11", "C12", "C13"]
ISS = "https://iam.void.local/realms/void"

if not PUBLICO:
    entradas, cuenta = hace_eco.escribe_todo()
else:
    entradas = hace_eco.catalogo()
    cuenta = hace_eco.cuenta_codigo()
assert len(entradas) == 139, len(entradas)
assert cuenta["programas_signos"] == 139, cuenta
assert cuenta["bytes_signos"] == 11194263, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
entrada = [e for e in entradas
           if e["nombre"] == "eco/iam-es256"]
assert len(entrada) == 1, entrada
entrada = entrada[0]
assert entrada["bytes"] == 124406, entrada
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"iam-es256 {entrada['nodos']} nodos, "
      f"{entrada['bytes']} B signos, "
      f"capacidades {entrada['capacidades']}")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 141
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 78, rutas
for clave in ("eco/iam-es256",
              "eco/iam-es256.signos",
              "eco/verifica_v141.py"):
    assert clave in rutas, clave
assert not any(hpp.es_privada(r) for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]),
                 "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
    assert not hpp.contenido_privado(datos), e["ruta"]
print("manifiesto v141: 78 archivos clave, hashes "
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


# Simulador ARM con flock (patron v129-v140).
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
with open("/tmp/sim_arm64_v141.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v141",
                "/tmp/sim_arm64_v141.c"], check=True)
SIM = "/tmp/sim_arm64_v141"

# --- OpenSSL real: clave, firma, verificacion ---
assert shutil.which("openssl"), "falta openssl"
version_openssl = corre(
    ["openssl", "version"]).stdout.strip()
print("openssl:", version_openssl)


def b64u(datos):
    return base64.urlsafe_b64encode(
        datos).rstrip(b"=").decode()


def der_a_raw(der):
    assert der[0] == 0x30
    i = 2
    if der[1] & 0x80:
        i = 2 + (der[1] & 0x7F)
    vals = []
    for _ in range(2):
        assert der[i] == 2
        largo = der[i + 1]
        vals.append(int.from_bytes(
            der[i + 2:i + 2 + largo], "big"))
        i += 2 + largo
    return (vals[0].to_bytes(32, "big")
            + vals[1].to_bytes(32, "big"))


def genera_clave(td, nombre):
    privada = os.path.join(td, nombre + ".pem")
    r = corre(["openssl", "genpkey", "-algorithm",
               "EC", "-pkeyopt",
               "ec_paramgen_curve:P-256",
               "-out", privada])
    assert r.returncode == 0, r.stderr
    der = subprocess.run(
        ["openssl", "pkey", "-in", privada,
         "-pubout", "-outform", "DER"],
        check=True, capture_output=True).stdout
    assert der[-65] == 4
    return privada, der[-64:]


def firma_token(td, privada, header, payload):
    if isinstance(header, dict):
        header = json.dumps(
            header, separators=(",", ":")).encode()
    if isinstance(payload, dict):
        payload = json.dumps(
            payload, separators=(",", ":")).encode()
    entrada = b64u(header) + "." + b64u(payload)
    ruta_si = os.path.join(td, "si.txt")
    with open(ruta_si, "w", encoding="utf-8") as f:
        f.write(entrada)
    sig = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign",
         privada, ruta_si],
        check=True, capture_output=True).stdout
    # OpenSSL tambien verifica su firma.
    ruta_pub = os.path.join(td, "pub.pem")
    corre(["openssl", "pkey", "-in", privada,
           "-pubout", "-out", ruta_pub])
    ruta_sig = os.path.join(td, "sig.der")
    with open(ruta_sig, "wb") as f:
        f.write(sig)
    r = corre(["openssl", "dgst", "-sha256",
               "-verify", ruta_pub, "-signature",
               ruta_sig, ruta_si])
    assert "Verified OK" in r.stdout, r.stdout
    return entrada + "." + b64u(der_a_raw(sig))


tiempos = []
with tempfile.TemporaryDirectory() as td:
    privada, publica = genera_clave(td, "emisor")
    privada2, _pub2 = genera_clave(td, "ajena")
    trabajo = os.path.join(td, "cwd")
    os.makedirs(trabajo)
    with open(os.path.join(
            trabajo, "iam-es256-clave.bin"),
            "wb") as f:
        f.write(publica)
    with open(os.path.join(
            trabajo, "iam-es256-config.txt"),
            "w", encoding="utf-8") as f:
        f.write(f"VOID-ES256-1\niss={ISS}\n")
    binario = os.path.join(ECO, "iam-es256")
    exp = int(time.time()) + 3600
    ahora = int(time.time())
    # Token tipo Keycloak: kid en header, aud
    # array, roles y azp en payload (ignorados
    # tras verificar firma/iss/exp).
    bueno = firma_token(
        td, privada,
        {"alg": "ES256", "typ": "JWT",
         "kid": "clave-2026"},
        {"iss": ISS, "sub": "geovany",
         "aud": ["account", "void-api"],
         "exp": exp, "nbf": ahora - 10,
         "iat": ahora, "azp": "void-cli",
         "realm_access": {"roles": ["iam"]}})

    def corre_void(token=None, cwd=trabajo,
                   cmd=None):
        if token is not None:
            with open(os.path.join(
                    cwd, "iam-es256-token.txt"),
                    "w", encoding="utf-8") as f:
                f.write(token + "\n")
        t0 = time.perf_counter()
        r = corre(cmd or [binario], cwd=cwd,
                  timeout=60)
        ms = (time.perf_counter() - t0) * 1000
        return r, ms, [int(x) for x in
                       r.stdout.split()]

    def espera(token, codigo, nombre):
        r, _ms, nums = corre_void(token)
        assert r.returncode == 9, (nombre, r.stdout)
        assert nums == [0, codigo], (nombre, nums)
        print(f"rechazo {nombre}: 0 {codigo} exit 9")

    for _ in range(21):
        r, ms, nums = corre_void(bueno)
        tiempos.append(ms)
        assert r.returncode == 0, r.stdout
        assert nums == [1, exp], nums
    print(f"valido OpenSSL ES256 tipo Keycloak: "
          f"1 {exp} exit 0, mediana "
          f"{statistics.median(tiempos):.1f} ms "
          "proceso entero")

    # Firma: alterada, otra clave, r/s fuera.
    espera(bueno[:-2]
           + ("A" if bueno[-2] != "A" else "B")
           + bueno[-1], 4106, "firma alterada")
    espera(firma_token(
        td, privada2,
        {"alg": "ES256", "typ": "JWT"},
        {"iss": ISS, "exp": exp}),
        4106, "firma de otra clave")
    partes = bueno.split(".")
    for nombre, cruda in (
            ("r cero", bytes(32) + bytes([1]) * 32),
            ("s cero", bytes([1]) * 32 + bytes(32)),
            ("s igual n",
             bytes([1]) * 32
             + hace_ecdsa.N256.to_bytes(32, "big"))):
        espera(partes[0] + "." + partes[1] + "."
               + b64u(cruda), 4106, nombre)
    # Q fuera de la curva y clave corta/ausente.
    mala = bytearray(publica)
    mala[-1] ^= 1
    with open(os.path.join(
            trabajo, "iam-es256-clave.bin"),
            "wb") as f:
        f.write(bytes(mala))
    espera(bueno, 4106, "Q fuera de la curva")
    with open(os.path.join(
            trabajo, "iam-es256-clave.bin"),
            "wb") as f:
        f.write(publica[:63])
    espera(bueno, 4101, "clave de 63 B")
    os.remove(os.path.join(
        trabajo, "iam-es256-clave.bin"))
    espera(bueno, 4101, "clave ausente")
    with open(os.path.join(
            trabajo, "iam-es256-clave.bin"),
            "wb") as f:
        f.write(publica)

    # Header/alg.
    for nombre, header in (
            ("alg HS256",
             {"alg": "HS256", "typ": "JWT"}),
            ("alg none",
             {"alg": "none", "typ": "JWT"}),
            ("sin typ", {"alg": "ES256"}),
            ("alg duplicado",
             b'{"alg":"ES256","alg":"ES256",'
             b'"typ":"JWT"}')):
        espera(firma_token(
            td, privada, header,
            {"iss": ISS, "exp": exp}),
            4103, nombre)
    # Iss.
    espera(firma_token(
        td, privada,
        {"alg": "ES256", "typ": "JWT"},
        {"iss": "https://otro.local", "exp": exp}),
        4104, "iss ajeno")
    espera(firma_token(
        td, privada,
        {"alg": "ES256", "typ": "JWT"},
        b'{"iss":"' + ISS.encode()
        + b'","iss":"' + ISS.encode()
        + b'","exp":' + str(exp).encode() + b"}"),
        4104, "iss duplicado")
    espera(firma_token(
        td, privada,
        {"alg": "ES256", "typ": "JWT"},
        b'{"iss": "' + ISS.encode()
        + b'","exp":' + str(exp).encode() + b"}"),
        4104, "iss con espacio JSON estricto")
    # Vigencia.
    for nombre, payload in (
            ("exp vencido",
             {"iss": ISS, "exp": ahora - 5}),
            ("nbf futuro",
             {"iss": ISS, "exp": exp,
              "nbf": ahora + 3600}),
            ("sin exp", {"iss": ISS}),
            ("exp texto",
             {"iss": ISS, "exp": str(exp)}),
            ("exp duplicado",
             b'{"iss":"' + ISS.encode()
             + b'","exp":' + str(exp).encode()
             + b',"exp":' + str(exp).encode()
             + b"}")):
        espera(firma_token(
            td, privada,
            {"alg": "ES256", "typ": "JWT"}, payload),
            4105, nombre)
    # Formato token/base64.
    espera(partes[0] + "." + partes[1],
           4102, "dos segmentos")
    espera(bueno + ".extra", 4102, "cuatro segmentos")
    espera(bueno + "=", 4102, "relleno base64")
    espera(partes[0] + "." + partes[1] + "."
           + partes[2][:-1] + "*",
           4102, "caracter base64 invalido")
    # Bits sobrantes no cero en el ultimo char
    # de la firma (64 B: sobran 4 bits).
    alfabeto = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz"
                "0123456789-_")
    ultimo = alfabeto.index(partes[2][-1])
    assert ultimo % 16 == 0
    espera(partes[0] + "." + partes[1] + "."
           + partes[2][:-1] + alfabeto[ultimo + 1],
           4102, "bits sobrantes base64")
    # Config.
    ruta_cfg = os.path.join(
        trabajo, "iam-es256-config.txt")
    for nombre, contenido in (
            ("config magia mala",
             f"VOID-ES256-2\niss={ISS}\n"),
            ("config iss con espacio",
             "VOID-ES256-1\niss=https://x local\n"),
            ("config linea extra",
             f"VOID-ES256-1\niss={ISS}\nextra=1\n")):
        with open(ruta_cfg, "w",
                  encoding="utf-8") as f:
            f.write(contenido)
        espera(bueno, 4107, nombre)
    os.remove(ruta_cfg)
    espera(bueno, 4107, "config ausente")
    with open(ruta_cfg, "w", encoding="utf-8") as f:
        f.write(f"VOID-ES256-1\niss={ISS}\n")
    r, _ms, nums = corre_void(bueno)
    assert r.returncode == 0 and nums == [1, exp]
    print("tras los rechazos el valido sigue: "
          "1 <exp> exit 0")

    # Recompilado x86 desde signos == eco.
    signos = open(os.path.join(
        ECO, "iam-es256.signos"),
        encoding="utf-8").read()
    assert signos == hace_ecdsa.construye().signos() \
        + "\n"
    recompilado = compila_x86(
        signos, os.path.join(td, "iam-es256-x86"))
    assert open(recompilado, "rb").read() == open(
        binario, "rb").read()
    print(f"x86 iam-es256: {os.path.getsize(binario)} "
          "B, recompilado desde signos byte a byte")

    # Sin llave archivo.leer o sin llave tiempo
    # no compila en x86 ni en el oraculo ARM.
    for llaves in (["LLAVE_TIEMPO"],
                   ["LLAVE_ARCHIVO_LEER"], []):
        malo = hace_ecdsa.construye(
            llaves=llaves).signos() + "\n"
        ruta = os.path.join(td, "malo")
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(malo)
        r = subprocess.run(
            [os.path.join(EJ, "signos"), ruta],
            capture_output=True, timeout=300)
        assert r.returncode == 0
        grafo_malo = open(ruta, "rb").read()
        r = subprocess.run(
            [os.path.join(EJ, "voidc-auto"), ruta],
            capture_output=True, timeout=300)
        assert r.returncode != 0, llaves
        assert hv.compila_oraculo(grafo_malo) is None, \
            llaves
    print("sin llave archivo.leer o sin llave "
          "tiempo no compila en x86 ni oraculo ARM")

    # ARM gen0/gen1/oraculo/eco/termux y corrida
    # en simulador con los archivos del cwd.
    grafo = grafo_de(signos, td, "iam-es256.grafo")
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo
    assert oraculo == open(os.path.join(
        ECO, "iam-es256-arm64"), "rb").read()
    assert oraculo == open(os.path.join(
        TERMUX, "iam-es256-arm64"), "rb").read()
    r0 = subprocess.run(
        [SIM, os.path.join(ECO, "voidc-arm64")],
        input=grafo, capture_output=True, timeout=600)
    assert r0.returncode == 0 and r0.stdout == oraculo
    ruta_gen1 = os.path.join(td, "iam-es256-gen1")
    with open(ruta_gen1, "wb") as f:
        f.write(grafo)
    r1 = subprocess.run(
        [SIM, os.path.join(ECO, "voidc-arm"),
         ruta_gen1], capture_output=True, timeout=600)
    assert r1.returncode == 0
    assert open(ruta_gen1, "rb").read() == oraculo
    print(f"ARM iam-es256: {len(oraculo)} B, gen0 "
          "== gen1 == oraculo == eco == "
          "prueba-termux byte a byte")
    arm = os.path.join(ECO, "iam-es256-arm64")
    r, _ms, nums = corre_void(
        bueno, cmd=[SIM, arm])
    assert r.returncode == 0 and nums == [1, exp], \
        r.stdout
    alterado = bueno[:-2] + (
        "A" if bueno[-2] != "A" else "B") + bueno[-1]
    r, _ms, nums = corre_void(
        alterado, cmd=[SIM, arm])
    assert r.returncode == 9 and nums == [0, 4106], \
        r.stdout
    print("ARM en simulador: valido 1 <exp>, "
          "firma alterada 0 4106")

print(f"bench honesto: iam-es256 mediana "
      f"{statistics.median(tiempos):.1f} ms proceso "
      "entero x86 (21 corridas, token tipo "
      "Keycloak)")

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
assert datos["version"] == 141
assert datos["iam_es256"]["ok"]
assert len(datos["insignias_omitidas"]) == 5
print("valida --publico ok v141 con insignia "
      "iam_es256 de clave fresca")
if not PUBLICO:
    t0 = time.perf_counter()
    r = corre([sys.executable,
               os.path.join(CONF, "valida.py")],
              timeout=900)
    ms = (time.perf_counter() - t0) * 1000
    datos = json.loads(r.stdout)
    assert r.returncode == 0 and datos["ok"], \
        r.stdout[-2000:]
    assert datos["version"] == 141
    assert datos["iam_es256"]["ok"]
    assert datos["aislamiento_ia"]["estado"] == \
        "medido"
    print(f"valida completo ok v141, {ms:.1f} ms "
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
    zip1 = os.path.join(td, "void-publico-v141.zip")
    zip2 = os.path.join(td, "otra.zip")
    res1 = hpp.construye(zip1)
    res2 = hpp.construye(zip2)
    assert res1["version"] == 141
    assert res1["sha256_zip"] == res2["sha256_zip"]
    mani = hpp.audita_zip(zip1)
    assert mani["version"] == 141
    with zipfile.ZipFile(zip1) as z:
        nombres = z.namelist()
        assert not any(hpp.es_privada(
            n[len("void/"):]) for n in nombres)
        for nombre in (
                "void/eco/iam-es256",
                "void/eco/iam-es256.signos",
                "void/eco/iam-es256-arm64",
                "void/eco/hace_ecdsa.py",
                "void/eco/verifica_v141.py"):
            assert nombre in nombres, nombre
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
    assert datos["ok_prep"] and datos["version"] == 141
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
    print(f"paquete publico v141: "
          f"{res1['archivos_incluidos']} archivos, zip "
          f"{res1['bytes_zip']} B sha256 "
          f"{res1['sha256_zip']}, determinista, sin "
          "privadas; audita --publico "
          "--con-despliegue extraido ok_prep, C14, "
          "C15 y C16 cumplen medidos, C08 sigue "
          "no_cumple sin proveedor real, "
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

print("VERIFICACION v141 OK")
