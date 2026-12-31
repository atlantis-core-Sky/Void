#!/usr/bin/env python3
# void v131: ancla monotona en signos.
# Keycloak real se intento evaluar: en esta
# maquina no habia java/docker/podman, la
# descarga Temurin dio 403 por proxy y apt
# dejo candidato openjdk-21-jre-headless
# 21.0.13.1+2-1~24.04.1, pero la RAM libre
# era ~340 MB y Keycloak+JRE no cabia sin
# pelear con la maquina; no se finge
# proveedor real. En su lugar, el golpe de
# GPT que si cabe: ancla externa monotona.
# eco/testigo-ancla es un servidor testigo en
# signos (proceso/cwd separados, RED solo
# 127.0.0.1) con cadena VOID-TAE firmada
# RSA-2048 en signos, seq monotonica, prev
# enlazado, fsync antes de responder y
# validacion de la cadena entera al arrancar.
# La compuerta confianza/testigo.py con
# --ancla-remota ancla consulta, intencion y
# ejecucion ahi: restaurar el cwd del IdP Y
# el ancla local v128 ya no resucita el
# replay mientras el cwd del testigo no se
# restaure. Honesto y demostrado abajo:
# misma maquina, no TPM/HSM ni otra maquina;
# restaurar tambien la cadena del testigo lo
# derrota, cadena alterada/cola rasgada no
# arranca, y truncar la cola solo se caza
# fijando la cabeza por canal aparte.
# Sin emojis.
import ast, hashlib, json, os, shutil, socket
import statistics, struct, subprocess, sys
import tempfile, threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
CONF = os.path.join(RAIZ, "confianza")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_eco
import hace_testigo_ancla as hta
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
import voidc
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 133, len(entradas)
assert cuenta["bytes_signos"] == 9582840, cuenta
assert cuenta["programas_signos"] == 133, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
tes = por_nombre["eco/testigo-ancla"]
assert tes["nodos"] == 6852, tes
assert tes["bytes"] == 72432, tes
ext = por_nombre["eco/iam-idp-tls-externo"]
assert ext["nodos"] == 24300 and ext["bytes"] == 258582
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B); "
      f"testigo-ancla {tes['nodos']} nodos "
      f"{tes['bytes']} B")

generado = (hta.construye().signos() + "\n").encode()
assert generado == open(os.path.join(
    ECO, "testigo-ancla.signos"), "rb").read()
print("generador: testigo-ancla regenera exacto, "
      "externo v130 intacto")

manifiesto = json.load(open(os.path.join(
    CONF, "MANIFIESTO.json"), encoding="utf-8"))
assert manifiesto["version"] == 131
rutas = [e["ruta"] for e in manifiesto["archivos"]]
assert len(rutas) == 33, rutas
for clave in ("eco/testigo-ancla",
              "eco/testigo-ancla.signos",
              "eco/clave-testigo-publica.txt",
              "eco/verifica_v131.py"):
    assert clave in rutas, clave
assert not any("privada" in r for r in rutas)
for e in manifiesto["archivos"]:
    datos = open(os.path.join(RAIZ, e["ruta"]), "rb").read()
    assert len(datos) == e["bytes"], e["ruta"]
    assert hashlib.sha256(datos).hexdigest() \
        == e["sha256"], e["ruta"]
print("manifiesto v131: 33 archivos clave, hashes "
      "recalculados aqui calzan, sin privadas")


def escribe(ruta, datos, modo=None):
    with open(ruta, "wb") as f:
        f.write(datos)
    if modo:
        os.chmod(ruta, modo)


# x86 por cadena signos -> grafo -> voidc-auto.
with tempfile.TemporaryDirectory() as td:
    cadena = os.path.join(td, "testigo-ancla")
    shutil.copy(os.path.join(
        ECO, "testigo-ancla.signos"), cadena)
    for herramienta in (os.path.join(EJ, "signos"),
                        os.path.join(EJ, "voidc-auto")):
        r = subprocess.run([herramienta, cadena],
                           capture_output=True,
                           timeout=300)
        assert r.returncode == 0, herramienta
    elf_x86 = open(cadena, "rb").read()
assert elf_x86 == open(os.path.join(
    ECO, "testigo-ancla"), "rb").read()
assert len(elf_x86) == 41603, len(elf_x86)
print(f"x86: ELF {len(elf_x86)} B sha256 "
      f"{hashlib.sha256(elf_x86).hexdigest()}, "
      "cadena signos->grafo->voidc-auto exacta")

# Simulador ARM (patron v130, flock anfitrion).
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
    "#include <sys/syscall.h>\n"
    "#include <sys/file.h>")
sim_c = sim_c.replace(
    "      else { fprintf(stderr,\"svc %llu\\n\"",
    "      else if(e->R[8]==32){ /* flock v129 */\n"
    "        int k=flock((int)e->R[0],(int)e->R[1]);\n"
    "        e->R[0]=k<0?(uint64_t)-(int64_t)errno:0;\n"
    "      }\n"
    "      else { fprintf(stderr,\"svc %llu\\n\"")
assert "flock v129" in sim_c
with open("/tmp/sim_arm64_v131.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v131",
                "/tmp/sim_arm64_v131.c"], check=True)
SIM = "/tmp/sim_arm64_v131"
VOIDC_ARM64 = os.path.join(ECO, "voidc-arm64")
VOIDC_ARM = os.path.join(ECO, "voidc-arm")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM64],
                          input=grafo,
                          capture_output=True,
                          timeout=600)


def compila_gen1(grafo, nombre):
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, nombre)
        escribe(ruta, grafo)
        r = subprocess.run([SIM, VOIDC_ARM, ruta],
                           capture_output=True,
                           timeout=600)
        return r, open(ruta, "rb").read()


prog = hta.construye()
grafo = voidc.encode(voidc.con_huella(prog.nodes))
elf_arm = hv.compila_oraculo(grafo)
assert elf_arm is not None
r0 = compila_gen0(grafo)
assert r0.returncode == 0 and r0.stdout == elf_arm
r1, elf_gen1 = compila_gen1(grafo, "testigo-ancla")
assert r1.returncode == 0 and elf_gen1 == elf_arm
assert elf_arm == open(os.path.join(
    ECO, "testigo-ancla-arm64"), "rb").read()
assert elf_arm == open(os.path.join(
    TERMUX, "testigo-ancla-arm64"), "rb").read()
assert len(elf_arm) == 73808, len(elf_arm)
print(f"ARM: ELF {len(elf_arm)} B sha256 "
      f"{hashlib.sha256(elf_arm).hexdigest()}, "
      "gen0==gen1==oraculo byte a byte, copia "
      "prueba-termux identica")


# Rechazos sin llaves: x86, ARM gen0/gen1, oraculo.
def sin_llave(*fuera):
    nodos = [x for x in prog.nodes
             if x[0] not in {O[f] for f in fuera}]
    return voidc.encode(voidc.con_huella(nodos))


def con_prohibicion(prohibicion):
    nodos = voidc.de_signos(prog.signos())
    return voidc.encode(voidc.con_huella(
        [x for x in nodos if x[0] != O["HUELLA"]]
        + [(O[prohibicion], 0, 0)]))


casos_malos = {}
for fuera in ("LLAVE_DISCO_LEER",
              "LLAVE_ARCHIVO_LEER",
              "LLAVE_ARCHIVO_ESCRIBIR", "LLAVE_RED"):
    casos_malos[f"sin-{fuera}"] = sin_llave(fuera)
casos_malos["sin-llaves"] = sin_llave(
    "LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
    "LLAVE_ARCHIVO_ESCRIBIR", "LLAVE_RED")
for prohibicion in ("SIN_DISCO", "SIN_RED_ENVIAR"):
    casos_malos[prohibicion] = con_prohibicion(
        prohibicion)
casos_malos["huella"] = grafo[:-2] + \
    bytes([grafo[-2] ^ 1]) + grafo[-1:]
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, "malo")
        escribe(ruta, malo)
        r = subprocess.run(
            [os.path.join(EJ, "voidc-auto"), ruta],
            capture_output=True, timeout=300)
        assert r.returncode == 9, (nombre,
                                   r.returncode)
        assert open(ruta, "rb").read() == malo, nombre
    r0 = compila_gen0(malo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        nombre
    r1, final = compila_gen1(malo, "malo")
    assert r1.returncode == 9 and final == malo, nombre
print(f"rechazos compilacion x86+ARM gen0/gen1+"
      f"oraculo: {len(casos_malos)} casos sin "
      "llaves/prohibiciones/huella, exit 9 intacto")

# Punto fijo x86 y ARM intactos.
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
assert len(elf_fijo) == 192237, len(elf_fijo)
print(f"punto fijo x86: voidc-auto {len(elf_fijo)} B "
      "byte a byte")
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
assert len(gen1) == 101624, len(gen1)
assert gen1 == open(VOIDC_ARM, "rb").read()
actual = gen1
for nombre in ("gen2", "gen3"):
    with tempfile.TemporaryDirectory() as td:
        compilador = os.path.join(td, "voidc-arm")
        escribe(compilador, actual, 0o755)
        ruta = os.path.join(td, "grafo")
        escribe(ruta, grafo_propio)
        r = subprocess.run([SIM, compilador, ruta],
                           capture_output=True,
                           timeout=600)
        assert r.returncode == 0, nombre
        siguiente = open(ruta, "rb").read()
    assert siguiente == gen1, nombre
    actual = siguiente
print(f"punto fijo ARM gen1==gen2==gen3: "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()} "
      "en simulador")


# --- helpers de flujo ---
def palabras(datos):
    return list(struct.unpack(
        "<%dQ" % (len(datos) // 8), datos))


def lee_publica(nombre):
    texto = open(os.path.join(ECO, nombre),
                 encoding="utf-8").read()
    campos = dict(linea.split("=", 1)
                  for linea in texto.splitlines()
                  if "=" in linea)
    return int(campos["n"], 16), int(campos["e"])


def verifica_firma(cuerpo, firma, n, e):
    em = pow(int.from_bytes(firma, "big"), e, n)
    em = em.to_bytes(256, "big")
    sufijo = bytes.fromhex(
        "003031300d060960864801650304020105000420")
    relleno = em[2:-len(sufijo) - 32]
    assert em[:2] == b"\x00\x01" \
        and em.endswith(sufijo + hashlib.sha256(
            cuerpo).digest()) \
        and set(relleno) == {255}
    return True


def verifica_firma_idp(datos):
    n, e = lee_publica("clave-idp-publica.txt")
    return verifica_firma(datos[:-256], datos[-256:],
                          n, e)


N_TES, E_TES = lee_publica("clave-testigo-publica.txt")


def audita_cadena(datos):
    assert len(datos) % 392 == 0 and datos
    prev = b"\0" * 32
    tipos = []
    for i in range(len(datos) // 392):
        reg = datos[i * 392:(i + 1) * 392]
        cuerpo, firma = reg[:136], reg[136:]
        assert cuerpo[:8] == b"VOID-TAE"
        w = palabras(cuerpo[:40])
        assert w[1] == 1 and w[2] == i, (i, w)
        assert cuerpo[104:136] == prev, i
        verifica_firma(cuerpo, firma, N_TES, E_TES)
        prev = firma[:32]
        tipos.append(w[3])
    return tipos


def peticion(tipo, foto_seq, foto_h,
             reto_h=b"\0" * 32):
    return struct.pack(
        "<4Q", int.from_bytes(b"VOID-TAQ", "little"),
        1, tipo, foto_seq) + foto_h + reto_h


def pide(puerto, datos):
    with socket.create_connection(
            ("127.0.0.1", puerto), timeout=30) as s:
        s.sendall(datos)
        resp = b""
        while len(resp) < 400:
            trozo = s.recv(400 - len(resp))
            if not trozo:
                break
            resp += trozo
    assert len(resp) == 400, len(resp)
    codigo = palabras(resp[:8])[0]
    entrada, firma = resp[8:144], resp[144:]
    assert entrada[:8] == b"VOID-TAE"
    verifica_firma(entrada, firma, N_TES, E_TES)
    w = palabras(entrada[:40])
    return codigo, w, entrada, firma


def arranca_testigo(td_tes, clientes):
    escribe(os.path.join(td_tes, "ta.cfg"),
            b"VOID-TESTIGO-ANCLA1\n"
            + str(clientes).encode()
            + b"\nclave-testigo.txt\ncadena.bin\n")
    proc = subprocess.Popen(
        [os.path.join(ECO, "testigo-ancla"), "ta.cfg"],
        cwd=td_tes, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True)
    linea = proc.stdout.readline()
    assert linea.strip().isdigit(), linea
    return proc, int(linea.strip())


def cierra(proc, esperado=0):
    try:
        out, err = proc.communicate(timeout=120)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise
    assert proc.returncode == esperado, (
        proc.returncode, out, err)
    return [int(x) for x in out.split()]


def pon_testigo(td_tes):
    os.makedirs(td_tes, exist_ok=True)
    escribe(os.path.join(td_tes, "clave-testigo.txt"),
            open(os.path.join(
                ECO, "clave-testigo-privada.txt"),
                "rb").read(), 0o600)


CSV = (b"id,nombre,riesgo,activo,privilegio,"
       b"dias_inactivo,sesiones\n"
       b"1,ana,10,1,1,0,1\n"
       b"2,beto.admin,90,1,3,120,2\n"
       b"3,cora-ops,85,1,1,95,0\n"
       b"4,dario_9,20,1,2,200,0\n"
       b"5,elena,95,1,4,0,1\n"
       b"6,fabio,88,1,2,3,7\n"
       b"7,gala,10,0,1,30,3\n"
       b"8,hugo,10,0,3,30,0\n"
       b"9,ines,79,1,4,89,4\n")
CENTINELA = b"recibo-viejo-no-tocar"

with tempfile.TemporaryDirectory() as td:
    # --- flujo directo del testigo ---
    tes = os.path.join(td, "tes")
    pon_testigo(tes)
    proc, puerto = arranca_testigo(tes, 6)
    h1 = hashlib.sha256(b"foto1").digest()
    h2 = hashlib.sha256(b"foto2").digest()
    r1 = hashlib.sha256(b"reto1").digest()
    codigo, w, _, _ = pide(puerto, peticion(
        0, 0, b"\0" * 32))
    assert (codigo, w[2], w[3]) == (0, 0, 0), (codigo, w)
    assert w[4] == (1 << 64) - 1
    codigo, w, _, _ = pide(puerto, peticion(1, 1, h1, r1))
    assert (codigo, w[2], w[3], w[4]) == (0, 1, 1, 1)
    codigo, w, _, _ = pide(puerto, peticion(2, 2, h2, r1))
    assert (codigo, w[2], w[3], w[4]) == (0, 2, 2, 2)
    codigo, w, _, _ = pide(puerto, peticion(1, 1, h1))
    assert (codigo, w[2], w[3]) == (7, 3, 3), (codigo, w)
    codigo, w, _, _ = pide(puerto, peticion(2, 2, h2, r1))
    assert (codigo, w[2], w[3]) == (7, 4, 4), (codigo, w)
    codigo, w, _, _ = pide(puerto, b"X" * 96)
    assert codigo == 10 and w[2] == 4, (codigo, w)
    resumen = cierra(proc)
    assert resumen == [6, 2, 3, 5, 4, 2], resumen
    cadena = open(os.path.join(tes, "cadena.bin"),
                  "rb").read()
    assert audita_cadena(cadena) == [0, 1, 2, 3, 4]
    print("flujo directo: genesis, consulta, "
          "ejecucion, veto rollback tipo 3, veto "
          "replay tipo 4, formato codigo 10 sin "
          "anclar, firmas pow y cadena auditada, "
          f"resumen {resumen}")

    # --- concurrencia: 8 simultaneas, seq unica ---
    tes2 = os.path.join(td, "tes2")
    pon_testigo(tes2)
    proc, puerto = arranca_testigo(tes2, 8)
    resultados = []
    errores = []

    def cliente_concurrente():
        try:
            codigo, w, _, _ = pide(
                puerto, peticion(1, 10, h1))
            resultados.append((codigo, w[2]))
        except Exception as ex:
            errores.append(ex)

    hilos = [threading.Thread(
        target=cliente_concurrente) for _ in range(8)]
    t0 = time.perf_counter()
    for h in hilos:
        h.start()
    for h in hilos:
        h.join(timeout=60)
    pared = (time.perf_counter() - t0) * 1000
    assert not errores, errores
    assert sorted(c for c, _ in resultados) == [0] * 8
    assert sorted(s for _, s in resultados) == \
        list(range(1, 9)), resultados
    resumen = cierra(proc)
    assert resumen == [8, 8, 0, 9, 8, 10], resumen
    assert audita_cadena(open(os.path.join(
        tes2, "cadena.bin"), "rb").read()) == \
        [0] + [1] * 8
    print(f"concurrencia: 8 peticiones simultaneas, "
          f"seq 1..8 unicas y monotonicas, "
          f"{pared:.1f} ms pared, resumen {resumen}")

    # --- reinicio y kill -9 ---
    tes3 = os.path.join(td, "tes3")
    pon_testigo(tes3)
    proc, puerto = arranca_testigo(tes3, 100)
    codigo, w, _, _ = pide(puerto, peticion(1, 7, h1))
    assert (codigo, w[2]) == (0, 1)
    proc.kill()
    proc.communicate(timeout=30)
    assert proc.returncode == -9
    proc, puerto = arranca_testigo(tes3, 2)
    codigo, w, _, _ = pide(puerto, peticion(
        0, 0, b"\0" * 32))
    assert (codigo, w[2], w[3], w[4]) == (0, 1, 1, 7)
    codigo, w, _, _ = pide(puerto, peticion(1, 6, h1))
    assert (codigo, w[2], w[3]) == (7, 2, 3)
    resumen = cierra(proc)
    assert resumen == [2, 0, 1, 3, 2, 7], resumen
    print("kill -9 y reinicio: cadena validada al "
          "arrancar, cabeza seq 1 foto 7 sobrevive, "
          "rollback foto 6 vetado tipo 3")

    # --- cadena alterada, cola rasgada, llave ajena ---
    cadena_buena = open(os.path.join(
        tes3, "cadena.bin"), "rb").read()
    for nombre, datos, clave in (
            ("alterada",
             cadena_buena[:50] + bytes(
                 [cadena_buena[50] ^ 1])
             + cadena_buena[51:],
             "clave-testigo-privada.txt"),
            ("rasgada", cadena_buena[:-10],
             "clave-testigo-privada.txt"),
            ("llave-ajena", cadena_buena,
             "clave-idp-privada.txt")):
        tes_mal = os.path.join(td, "tes-" + nombre)
        os.makedirs(tes_mal)
        escribe(os.path.join(
            tes_mal, "clave-testigo.txt"),
            open(os.path.join(ECO, clave), "rb").read(),
            0o600)
        escribe(os.path.join(tes_mal, "cadena.bin"),
                datos)
        escribe(os.path.join(tes_mal, "ta.cfg"),
                b"VOID-TESTIGO-ANCLA1\n1\n"
                b"clave-testigo.txt\ncadena.bin\n")
        r = subprocess.run(
            [os.path.join(ECO, "testigo-ancla"),
             "ta.cfg"], cwd=tes_mal,
            capture_output=True, text=True, timeout=60)
        assert r.returncode == 9, (nombre, r.stdout)
        assert [int(x) for x in r.stdout.split()] == \
            [0, 4007], (nombre, r.stdout)
    print("cadena alterada, cola rasgada y llave "
          "ajena: no arranca, 0 4007 exit 9")

    # --- bench honesto ---
    tes4 = os.path.join(td, "tes4")
    pon_testigo(tes4)
    proc, puerto = arranca_testigo(tes4, 26)
    tiempos_cabeza = []
    for _ in range(21):
        t0 = time.perf_counter()
        pide(puerto, peticion(0, 0, b"\0" * 32))
        tiempos_cabeza.append(
            (time.perf_counter() - t0) * 1000)
    tiempos_ancla = []
    for i in range(5):
        t0 = time.perf_counter()
        pide(puerto, peticion(1, 20 + i, h1))
        tiempos_ancla.append(
            (time.perf_counter() - t0) * 1000)
    cierra(proc)
    print(f"bench: cabeza sin anclar mediana "
          f"{statistics.median(tiempos_cabeza):.3f} ms "
          f"(21), anclar con firma RSA en signos + "
          f"fsync mediana "
          f"{statistics.median(tiempos_ancla):.3f} ms "
          f"(5); sin ventaja inventada")

    # --- compuerta completa con IdP ---
    srv = os.path.join(td, "srv")
    cli = os.path.join(td, "cli")
    apr = os.path.join(td, "apr")
    ancla = os.path.join(td, "ancla")
    tes5 = os.path.join(td, "tes5")
    snap_srv = os.path.join(td, "snap-srv")
    snap_ancla = os.path.join(td, "snap-ancla")
    for d in (srv, cli, apr):
        os.makedirs(d)
    pon_testigo(tes5)

    def pon(ddir, nombre, datos, modo=None):
        escribe(os.path.join(ddir, nombre), datos, modo)

    def lee(ddir, nombre):
        ruta = os.path.join(ddir, nombre)
        return (open(ruta, "rb").read()
                if os.path.exists(ruta) else None)

    def corre_testigo(*args):
        r = subprocess.run(
            [sys.executable,
             os.path.join(CONF, "testigo.py")]
            + list(args), capture_output=True,
            text=True, timeout=120)
        return r.returncode, json.loads(r.stdout)

    def corre_cliente(modo):
        pon(cli, "iam.cfg",
            b"VOID-IAM-IDP-TLS1\n" + str(modo).encode()
            + b"\nusuarios.csv\npropuesta.bin\n"
              b"aprueba.bin\nrevoca.bin\n"
              b"recibo.bin\nestado.bin\n")
        r = subprocess.run(
            [os.path.join(ECO, "iam-idp-tls"), "iam.cfg"],
            cwd=cli, capture_output=True, text=True,
            timeout=120)
        return r.returncode, [int(x) for x in
                               r.stdout.split()]

    def arranca_idp(conexiones):
        pon(srv, "idp.cfg",
            b"VOID-IDP-TLS1\n" + str(conexiones).encode()
            + b"\n18447\nusuarios.csv\n"
              b"clave-idp.txt\nidp-estado.bin\n"
              b"tls-clave.pem\n")
        proc_idp = subprocess.Popen(
            [os.path.join(ECO, "idp-tls"), "idp.cfg"],
            cwd=srv, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        assert proc_idp.stdout.readline().strip() == \
            "18447"
        return proc_idp

    pon(srv, "usuarios.csv", CSV)
    pon(cli, "usuarios.csv", CSV)
    pon(cli, "recibo.bin", CENTINELA)
    pon(cli, "void-externa.revoca", b"")
    pon(srv, "tls-clave.pem", open(os.path.join(
        ECO, "tls-clave.pem"), "rb").read(), 0o600)
    pon(srv, "clave-idp.txt", open(os.path.join(
        ECO, "clave-idp-privada.txt"), "rb").read(),
        0o600)
    codigo, datos = corre_testigo(
        "init", "--ancla", ancla)
    assert codigo == 0 and datos["ok"], datos
    proc_tes, puerto_tes = arranca_testigo(tes5, 6)
    remota = ("--ancla-remota", str(puerto_tes))
    try:
        proc_idp = arranca_idp(2)
        try:
            codigo, datos = corre_testigo(
                "consulta-idp", "--ancla", ancla,
                "--cwd", cli, "--cliente",
                os.path.join(ECO, "iam-idp-tls"),
                *remota)
            assert codigo == 0 \
                and datos["foto_secuencia"] == 0 \
                and datos["ancla_remota"]["seq"] == 1, \
                datos
            codigo, salida = corre_cliente(1)
            assert codigo == 7 and salida[1] == 1
            reto = lee(cli, "propuesta.bin")
            assert reto[:8] == b"VOID-AI2"
        finally:
            cierra(proc_idp)
        # Snapshot de la cadena del testigo tras
        # la consulta (seq 1): pa' el limite de
        # restaurar tambien el testigo.
        cadena_snap = open(os.path.join(
            tes5, "cadena.bin"), "rb").read()
        assert len(cadena_snap) == 2 * 392
        pon(apr, "propuesta.bin", reto)
        pon(apr, "clave.txt", open(os.path.join(
            ECO, "clave-privada.txt"), "rb").read(),
            0o600)
        pon(apr, "firma.cfg",
            b"VOID-APRUEBA-EFIMERO1\npropuesta.bin\n"
            b"clave.txt\naprueba.bin\n")
        r = subprocess.run(
            [os.path.join(ECO, "aprueba-efimero"),
             "firma.cfg"], cwd=apr,
            capture_output=True, timeout=120)
        assert r.returncode == 0
        pon(cli, "aprueba.bin", lee(apr, "aprueba.bin"))
        shutil.copytree(srv, snap_srv)
        shutil.copytree(ancla, snap_ancla)
        proc_idp = arranca_idp(3)
        try:
            codigo, datos = corre_testigo(
                "ejecuta-idp", "--ancla", ancla,
                "--cwd", cli, "--cliente",
                os.path.join(ECO, "iam-idp-tls"),
                *remota)
            assert codigo == 0 and datos["ok"] \
                and datos["foto_secuencia_antes"] == 1 \
                and datos["foto_secuencia"] == 2 \
                and datos["ancla_remota"]["seq"] == 3 \
                and datos["ancla_remota"]["tipo"] == 2, \
                datos
            cabeza_hash = datos["ancla_remota"]["cabeza"]
        finally:
            cierra(proc_idp)
        recibo = lee(cli, "recibo.bin")
        assert recibo[:8] == b"VOID-IDR"
        verifica_firma_idp(recibo)
        # Rollback IdP + ancla local, testigo intacto.
        shutil.rmtree(srv)
        shutil.copytree(snap_srv, srv)
        shutil.rmtree(ancla)
        shutil.copytree(snap_ancla, ancla)
        proc_idp = arranca_idp(2)
        try:
            codigo, datos = corre_testigo(
                "ejecuta-idp", "--ancla", ancla,
                "--cwd", cli, "--cliente",
                os.path.join(ECO, "iam-idp-tls"),
                *remota)
            assert codigo == 7 and not datos["ok"] \
                and "ancla remota veto rollback" \
                in datos["error"], datos
            assert lee(cli, "recibo.bin") == recibo
            codigo, salida = corre_cliente(2)
            assert codigo == 0 and salida[9] == 1
            foto = lee(cli, "estado.bin")
            verifica_firma_idp(foto)
            w = palabras(foto[:-256])
            filas = {w[8 + 5 * i]:
                     w[8 + 5 * i:13 + 5 * i]
                     for i in range(9)}
            assert filas[2][2:] == [1, 3, 2], filas[2]
        finally:
            cierra(proc_idp)
        # Cabeza fijada por canal aparte.
        codigo, datos = corre_testigo(
            "verifica-remota", *remota,
            "--cabeza-seq", "4")
        assert codigo == 0 and datos["seq"] == 4 \
            and datos["tipo"] == 3, datos
        codigo, datos = corre_testigo(
            "verifica-remota", *remota,
            "--cabeza-hash", cabeza_hash)
        assert codigo == 7 and not datos["ok"], datos
    finally:
        resumen_tes = cierra(proc_tes)
    assert resumen_tes == [6, 3, 1, 5, 4, 2], resumen_tes
    assert audita_cadena(open(os.path.join(
        tes5, "cadena.bin"), "rb").read()) == \
        [0, 1, 1, 2, 3]
    print("compuerta: consulta/intencion/ejecucion "
          "ancladas en signos, rollback IdP+ancla "
          "local cazado por el testigo sin aplicar, "
          "cabeza seq fijada ok y hash viejo "
          f"rechazado, resumen testigo {resumen_tes}")

    # Limite demostrado: restaurar TAMBIEN la
    # cadena del testigo resucita la ejecucion.
    escribe(os.path.join(tes5, "cadena.bin"),
            cadena_snap)
    proc_tes, puerto_tes = arranca_testigo(tes5, 2)
    remota = ("--ancla-remota", str(puerto_tes))
    try:
        proc_idp = arranca_idp(3)
        try:
            codigo, datos = corre_testigo(
                "ejecuta-idp", "--ancla", ancla,
                "--cwd", cli, "--cliente",
                os.path.join(ECO, "iam-idp-tls"),
                *remota)
            assert codigo == 0 and datos["ok"] \
                and datos["foto_secuencia"] == 2, datos
        finally:
            cierra(proc_idp)
    finally:
        resumen_tes = cierra(proc_tes)
    print("limite demostrado: restaurar tambien la "
          "cadena del testigo resucita la ejecucion "
          "exit 0; misma maquina no es TPM/HSM ni "
          "otra maquina fisica, y sin compuerta "
          "--ancla-remota el testigo no protege")

print("verifica_v131 verde")
