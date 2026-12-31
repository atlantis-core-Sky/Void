#!/usr/bin/env python3
# void v97: aprobacion IAM efimera anti-replay en
# signos, sin op nuevo. eco/iam-efimero sucede a
# iam-csv-firmado v96 (intacto pa' regresion) con
# mismo CSV/reglas/recibo, pero el veto emite un
# reto VOID-AI2 con nonce 128 bits de AZAR y
# ventana exacta de 300000 ms de reloj monotonico
# (TIEMPO), estado VOID-AIE pendiente/consumida/
# revocada en el cwd, y solo ejecuta simulado con
# aprobacion RSA-2048/SHA-256 vigente de ese reto
# exacto y sin revocacion VOID-AIR firmada valida;
# consumir, revocar o vencer rota a reto fresco y
# la misma aprobacion no ejecuta dos veces ni
# fuera de ventana. eco/aprueba-efimero no firma
# vencida ni futura (llave tiempo) y eco/revoca-
# efimero firma la revocacion ligada a nonce/
# ventana/token/huella del reto. x86 por cadena
# signos, ARM gen0/gen1 byte a byte contra
# oraculo con copias prueba-termux, punto fijo
# x86/ARM, rechazos sin llaves y regresion v96
# completa. Honesto: ejecucion simulada, estado
# en archivos del cwd (foto vieja del cwd entero
# resucita el replay), reloj monotonico sin hora
# de pared, privada local sin HSM. Sin emojis.
import ast, hashlib, os, shutil, statistics, struct
import subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
TERMUX = os.path.join(RAIZ, "prueba-termux")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_eco, hace_firma as hf
import hace_iam_csv as hc
import hace_iam_efimero as hef
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs
O = voidc.OPS

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114, len(entradas)
assert cuenta["bytes_signos"] == 8627869, cuenta
assert cuenta["programas_signos"] == 114, cuenta
assert cuenta["modulos_signos"] == 30, cuenta
assert cuenta["bytes_modulos_signos"] == 52386, cuenta
por_nombre = {e["nombre"]: e for e in entradas}
assert por_nombre["eco/aprueba-efimero"][
    "capacidades"] == \
    "tiempo,archivo.leer,archivo.escribir," \
    "disco.leer,memoria-indexada"
assert por_nombre["eco/revoca-efimero"][
    "capacidades"] == \
    "archivo.leer,archivo.escribir,disco.leer," \
    "memoria-indexada"
assert por_nombre["eco/iam-efimero"]["capacidades"] == \
    "azar,tiempo,archivo.leer,archivo.escribir," \
    "disco.leer,humano.aprueba,memoria-indexada"
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

n, e, d = hf.lee_llave()
clave_txt = open(hf.RUTA_PRIVADA, "rb").read()
progs = {}
for nombre, prog in (
        ("aprueba-efimero",
         hf.construye_aprueba_efimero()),
        ("revoca-efimero",
         hf.construye_revoca_efimero()),
        ("iam-efimero", hef.construye())):
    texto = open(os.path.join(ECO, nombre + ".signos"),
                 encoding="utf-8").read()
    assert texto == prog.signos() + "\n", nombre
    nodos = voidc.de_signos(texto)
    voidc.check_general(nodos)
    progs[nombre] = (prog, texto, voidc.encode(nodos))
    print(f"eco/{nombre}: {len(nodos)} nodos, "
          f"{len(texto.encode())} B signos, grafo "
          f"{len(progs[nombre][2])} B")
catalogo = open(os.path.join(ECO, "catalogo.eco"),
                encoding="utf-8").read()
for texto in [progs[k][1] for k in progs] + [catalogo]:
    assert f"{d:0512x}" not in texto
    assert "clave-privada" not in texto
print("clave privada fuera de signos y catalogo")

# Simulador AArch64 de verifica_v75.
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
with open("/tmp/sim_arm64_v97.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v97",
                "/tmp/sim_arm64_v97.c"], check=True)
SIM = "/tmp/sim_arm64_v97"
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True, timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v97-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def compila_auto(signos_texto, destino):
    grafo = voidc.encode(voidc.de_signos(signos_texto))
    ruta = destino + ".grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([os.path.join(EJ, "voidc-auto"),
                        ruta], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, (r.returncode, r.stdout)
    elf = open(ruta, "rb").read()
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    return elf


auto = open(os.path.join(EJ, "voidc-auto"), "rb").read()
for gen in (2, 3):
    elf = compila_auto(
        open(os.path.join(EJ, "voidc.signos"),
             encoding="utf-8").read(),
        f"/tmp/void-v97-fijo{gen}")
    assert elf == auto, gen
print(f"punto fijo x86: voidc-auto {len(auto)} B "
      f"sha256 {hashlib.sha256(auto).hexdigest()} "
      f"se recompila byte a byte (gen2 y gen3)")

elf_x86 = {}
for nombre in progs:
    cadena = f"/tmp/void-v97-{nombre}-cadena"
    with open(cadena, "w", encoding="utf-8") as f:
        f.write(progs[nombre][1])
    for herramienta in ("signos", "voidc-auto"):
        r = subprocess.run(
            [os.path.join(EJ, herramienta), cadena],
            capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, (nombre, herramienta,
                                   r.stdout)
    elf = open(cadena, "rb").read()
    destino = os.path.join(ECO, nombre)
    with open(destino, "wb") as f:
        f.write(elf)
    os.chmod(destino, 0o755)
    assert struct.unpack_from("<H", elf, 18)[0] == 62
    elf_x86[nombre] = elf
    print(f"eco/{nombre} x86: ELF {len(elf)} B, "
          f"sha256 {hashlib.sha256(elf).hexdigest()}, "
          f"cadena signos->grafo->voidc-auto ok")

datos0 = hv.construye()
assert open(VOIDC_ARM, "rb").read() == datos0
assert open(os.path.join(TERMUX, "voidc-arm64"),
            "rb").read() == datos0
grafo_propio = hs.grafo()
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v97-gen1-arm64"
with open(GEN1, "wb") as f:
    f.write(gen1)
os.chmod(GEN1, 0o755)
for destino in (os.path.join(ECO, "voidc-arm"),
                os.path.join(TERMUX, "voidc-arm")):
    with open(destino, "wb") as f:
        f.write(gen1)
    os.chmod(destino, 0o755)
r, gen2 = compila_con(GEN1, grafo_propio, "gen2")
assert r.returncode == 0 and gen2 == gen1
GEN2 = "/tmp/void-v97-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
os.chmod(GEN2, 0o755)
r, gen3 = compila_con(GEN2, grafo_propio, "gen3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM gen1==gen2==gen3: {len(gen1)} B, "
      f"sha256 {hashlib.sha256(gen1).hexdigest()}")


def compila_arm(grafo, nombre):
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 0 and r0.stdout == oraculo, \
        (nombre, r0.returncode, r0.stderr)
    r1, elf1 = compila_con(GEN1, grafo, nombre)
    assert r1.returncode == 0 and r1.stdout == b"", \
        (nombre, r1.returncode, r1.stderr)
    assert elf1 == oraculo, nombre
    assert struct.unpack_from("<H", oraculo, 18)[0] == 183
    return oraculo


elf_arm = {}
for nombre in progs:
    elf = compila_arm(progs[nombre][2], nombre + "-arm64")
    elf_arm[nombre] = elf
    for destino in (os.path.join(ECO, nombre + "-arm64"),
                    os.path.join(TERMUX,
                                 nombre + "-arm64")):
        with open(destino, "wb") as f:
            f.write(elf)
        os.chmod(destino, 0o755)
    print(f"eco/{nombre}-arm64: ELF {len(elf)} B "
          f"e_machine=183, "
          f"sha256 {hashlib.sha256(elf).hexdigest()}, "
          f"gen0 == gen1 == oraculo byte a byte, "
          f"copia prueba-termux identica")
    print(f"comparacion ELF {nombre}: ARM {len(elf)} B "
          f"contra x86 {len(elf_x86[nombre])} B "
          f"({len(elf) / len(elf_x86[nombre]):.2f}x)")

EFIMERO = os.path.join(ECO, "iam-efimero")
APRUEBA = os.path.join(ECO, "aprueba-efimero")
REVOCA = os.path.join(ECO, "revoca-efimero")
EFIMERO_ARM = os.path.join(ECO, "iam-efimero-arm64")
APRUEBA_ARM = os.path.join(ECO, "aprueba-efimero-arm64")
REVOCA_ARM = os.path.join(ECO, "revoca-efimero-arm64")
CENTINELA = b"recibo-viejo-no-tocar"
ARCHIVOS = ("iam-efimero-propuesta.bin",
            "iam-efimero-estado.bin",
            "iam-efimero-recibo.bin",
            "iam-efimero-aprueba.bin",
            "iam-efimero-revoca.bin")


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def ahora_ms():
    return int(time.clock_gettime(
        time.CLOCK_MONOTONIC) * 1000)


def palabras(datos):
    return [int.from_bytes(datos[i:i + 8], "little")
            for i in range(0, len(datos), 8)]


class Sesion:
    # Directorio de trabajo persistente entre
    # corridas: el estado anti-replay vive ahi.
    def __init__(self, registros, arm=False,
                 rutas=None):
        self.td = tempfile.TemporaryDirectory()
        self.arm = arm
        self.rutas = rutas or (EFIMERO, APRUEBA, REVOCA)
        if arm and rutas is None:
            self.rutas = (EFIMERO_ARM, APRUEBA_ARM,
                          REVOCA_ARM)
        escribe(os.path.join(self.td.name,
                             "usuarios.csv"),
                hc.empaqueta_csv(registros))
        escribe(os.path.join(
            self.td.name, "iam-efimero-recibo.bin"),
            CENTINELA)

    def pon(self, nombre, datos):
        ruta = os.path.join(self.td.name, nombre)
        if datos is None:
            if os.path.exists(ruta):
                os.remove(ruta)
        else:
            escribe(ruta, datos)

    def lee(self, nombre):
        ruta = os.path.join(self.td.name, nombre)
        return (open(ruta, "rb").read()
                if os.path.exists(ruta) else None)

    def estado(self):
        return {a: self.lee(a) for a in ARCHIVOS}

    def corre(self):
        cmd = ([SIM, self.rutas[0], "usuarios.csv"]
               if self.arm else
               [self.rutas[0], os.path.join(
                   self.td.name, "usuarios.csv")])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=self.td.name,
                           timeout=600)
        ms = (time.perf_counter() - t0) * 1000
        return (r.returncode,
                [int(x) for x in r.stdout.split()],
                self.estado(), ms)

    def firma(self, cual, clave=clave_txt,
              centinela=None):
        # cual: 1 aprueba-efimero, 2 revoca-efimero.
        salida = ("iam-efimero-aprueba.bin" if cual == 1
                  else "iam-efimero-revoca.bin")
        if centinela is not None:
            self.pon(salida, centinela)
        ruta_clave = os.path.join(self.td.name,
                                  "clave.txt")
        escribe(ruta_clave, clave)
        os.chmod(ruta_clave, 0o600)
        cfg = os.path.join(self.td.name, "firma.cfg")
        magia = (b"VOID-APRUEBA-EFIMERO1\n" if cual == 1
                 else b"VOID-REVOCA-EFIMERO1\n")
        escribe(cfg, magia +
                b"iam-efimero-propuesta.bin\n"
                b"clave.txt\n" +
                salida.encode() + b"\n")
        cmd = ([SIM, self.rutas[cual], "firma.cfg"]
               if self.arm else
               [self.rutas[cual], cfg])
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, cwd=self.td.name,
                           timeout=600)
        ms = (time.perf_counter() - t0) * 1000
        return (r.returncode, r.stdout.split(),
                self.lee(salida), ms)

    def cierra(self):
        self.td.cleanup()


def reto_valido(propuesta, registros):
    if not hf.propuesta2_iam_valida(propuesta):
        return False
    p = palabras(propuesta)
    a = hc.analiza(registros)
    return (p[2] == a["n"] and
            p[3] == len(a["propuestas"]) and
            p[4:7] == a["acc"] and p[7] == a["token"] and
            (p[8] or p[9]) and
            p[11] - p[10] == hf.VENTANA_IAM_MS and
            p[10] <= ahora_ms() <= p[11])


mano = [(1, "ana", 10, 1, 1, 0, 1),
        (2, "beto.admin", 90, 1, 3, 120, 2),
        (3, "cora-ops", 85, 1, 1, 95, 0),
        (4, "dario_9", 20, 1, 2, 200, 0),
        (5, "elena", 95, 1, 4, 0, 1),
        (6, "fabio", 88, 1, 2, 3, 7),
        (7, "gala", 10, 0, 1, 30, 3),
        (8, "hugo", 10, 0, 3, 30, 0),
        (9, "ines", 79, 1, 4, 89, 4)]

# Flujo completo: reto, firma, ejecuta, replay.
s = Sesion(mano)
codigo, salida, est, _ = s.corre()
assert codigo == 7, (codigo, salida)
prop = est["iam-efimero-propuesta.bin"]
assert len(prop) == 320 and reto_valido(prop, mano)
assert est["iam-efimero-estado.bin"] == \
    hf.estado_iam_de(prop, 0)
assert est["iam-efimero-recibo.bin"] == CENTINELA
assert salida == hef.salida_esperada_efimero(
    mano, False, prop)
codigo, salida, est, _ = s.corre()
assert codigo == 7
assert est["iam-efimero-propuesta.bin"] == prop, \
    "veto sin firma no rota el nonce"
print(f"veto emite reto VOID-AI2 {len(prop)} B: "
      f"nonce 128 bits de AZAR, ventana exacta "
      f"{hf.VENTANA_IAM_MS} ms monotonicos, estado "
      f"0 pendiente, recibo intacto, veto repetido "
      f"con el mismo reto byte a byte")
codigo, salida_a, aprobacion, _ = s.firma(1)
assert codigo == 0 and salida_a == [
    "1", str(len(prop)), str(len(prop) + 256)]
esperada = hf.firma_propuesta2_iam(prop, n, d)
assert aprobacion == esperada
assert hf.verifica_aprobacion2_iam(aprobacion, n)
codigo, salida, est, _ = s.corre()
assert codigo == 0, (codigo, salida)
assert salida == hef.salida_esperada_efimero(
    mano, True, prop)
recibo = est["iam-efimero-recibo.bin"]
assert recibo == hc.recibo_de(mano)
assert est["iam-efimero-estado.bin"] == \
    hf.estado_iam_de(prop, 1)
print(f"aprueba-efimero firma el reto exacto "
      f"{len(aprobacion)} B byte a byte contra "
      f"hashlib+pow; iam-efimero verifica en "
      f"signos, consume (estado 1) y ejecuta "
      f"simulado, recibo {len(recibo)} B identico "
      f"al de v93")
# Replay: la misma aprobacion no ejecuta dos veces.
codigo, salida, est, _ = s.corre()
assert codigo == 7, (codigo, salida)
assert est["iam-efimero-recibo.bin"] == recibo
prop2 = est["iam-efimero-propuesta.bin"]
assert prop2 != prop and reto_valido(prop2, mano)
assert est["iam-efimero-estado.bin"] == \
    hf.estado_iam_de(prop2, 0)
assert salida == hef.salida_esperada_efimero(
    mano, False, prop2)
codigo, salida, est, _ = s.corre()
assert codigo == 7
assert est["iam-efimero-propuesta.bin"] == prop2
assert est["iam-efimero-recibo.bin"] == recibo
print("replay muerto: segunda corrida con la "
      "misma aprobacion veta exit 7, recibo "
      "intacto y rota a reto fresco; la aprobacion "
      "vieja contra el reto nuevo tambien veta "
      "sin rotar")
# Una aprobacion nueva del reto nuevo si ejecuta.
codigo, _, aprobacion2, _ = s.firma(1)
assert codigo == 0
assert aprobacion2 == hf.firma_propuesta2_iam(
    prop2, n, d)
codigo, salida, est, _ = s.corre()
assert codigo == 0
assert est["iam-efimero-recibo.bin"] == recibo
assert est["iam-efimero-estado.bin"] == \
    hf.estado_iam_de(prop2, 1)
s.cierra()
print("segunda ejecucion legitima solo con reto "
      "y firma nuevos: ejecuta exacto")

# OpenSSL verifica la firma de aprobacion en void.
openssl = shutil.which("openssl")
if openssl:
    def der_len(x):
        if x < 128:
            return bytes([x])
        b = x.to_bytes((x.bit_length() + 7) // 8, "big")
        return bytes([128 | len(b)]) + b

    def der(tag, cuerpo):
        return bytes([tag]) + der_len(len(cuerpo)) + cuerpo

    def der_int(x):
        b = x.to_bytes((x.bit_length() + 7) // 8 or 1,
                       "big")
        if b[0] & 128:
            b = b"\0" + b
        return der(2, b)

    rsa_pub = der(0x30, der_int(n) + der_int(e))
    spki = der(0x30, der(0x30, bytes.fromhex(
        "06092a864886f70d0101010500"))
        + der(3, b"\0" + rsa_pub))
    with tempfile.TemporaryDirectory() as td:
        escribe(os.path.join(td, "pub.der"), spki)
        escribe(os.path.join(td, "propuesta.bin"), prop)
        escribe(os.path.join(td, "firma.bin"),
                aprobacion[len(prop):])
        r = subprocess.run(
            [openssl, "dgst", "-sha256", "-verify",
             os.path.join(td, "pub.der"), "-keyform",
             "DER", "-signature",
             os.path.join(td, "firma.bin"),
             os.path.join(td, "propuesta.bin")],
            capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and \
            "Verified OK" in r.stdout, (r.stdout, r.stderr)
    print("OpenSSL verifica la aprobacion efimera "
          "hecha en void: Verified OK")

# Otra llave de prueba.
while True:
    p2, q2 = hf._primo(1024), hf._primo(1024)
    n2 = p2 * q2
    if n2.bit_length() == 2048 and n2 != n:
        d2 = pow(e, -1, (p2 - 1) * (q2 - 1))
        break
clave_otra = (f"# otra llave de prueba\n"
              f"n={n2:0512x}\ne={e}\nd={d2:0512x}\n"
              ).encode()


def sesion_oraculo(registros, emitida=None,
                   nonce=(111, 222), estado=0):
    # Sesion con reto/estado de oraculo exactos.
    s = Sesion(registros)
    prop = hef.propuesta2_de(
        registros, nonce[0], nonce[1],
        ahora_ms() if emitida is None else emitida)
    s.pon("iam-efimero-propuesta.bin", prop)
    if estado is not None:
        s.pon("iam-efimero-estado.bin",
              hf.estado_iam_de(prop, estado)
              if isinstance(estado, int) else estado)
    return s, prop


# Revocacion firmada: veta, persiste y rota.
s, prop = sesion_oraculo(mano)
s.pon("iam-efimero-aprueba.bin",
      hf.firma_propuesta2_iam(prop, n, d))
codigo, salida_r, revocacion, _ = s.firma(2)
assert codigo == 0 and salida_r == ["1", "64", "320"]
assert revocacion == hf.firma_revocacion_iam(prop, n, d)
assert hf.verifica_revocacion_iam(revocacion, prop, n)
codigo, salida, est, _ = s.corre()
assert codigo == 7, (codigo, salida)
assert est["iam-efimero-recibo.bin"] == CENTINELA
assert est["iam-efimero-propuesta.bin"] == prop
assert est["iam-efimero-estado.bin"] == \
    hf.estado_iam_de(prop, 2)
s.pon("iam-efimero-revoca.bin", None)
codigo, salida, est, _ = s.corre()
assert codigo == 7
assert est["iam-efimero-recibo.bin"] == CENTINELA
prop_nueva = est["iam-efimero-propuesta.bin"]
assert prop_nueva != prop
assert reto_valido(prop_nueva, mano)
codigo, salida, est, _ = s.corre()
assert codigo == 7
assert est["iam-efimero-propuesta.bin"] == prop_nueva
s.cierra()
print("revocacion VOID-AIR firmada exacta: con "
      "aprobacion valida presente veta y graba "
      "estado 2; borrar el archivo de revocacion "
      "no resucita la aprobacion (rota a reto "
      "fresco y la vieja sigue vetando)")

# Expiracion: vencida y futura rotan sin ejecutar,
# aunque la firma sea valida; aprueba-efimero no
# las firma y revoca-efimero si firma la vencida.
for nombre, delta in (("vencida", -400000),
                      ("futura", 100000)):
    s, prop = sesion_oraculo(
        mano, emitida=ahora_ms() + delta)
    s.pon("iam-efimero-aprueba.bin",
          hf.firma_propuesta2_iam(prop, n, d))
    codigo, salida, est, _ = s.corre()
    assert codigo == 7, (nombre, codigo, salida)
    assert est["iam-efimero-recibo.bin"] == CENTINELA
    nueva = est["iam-efimero-propuesta.bin"]
    assert nueva != prop and reto_valido(nueva, mano)
    s.cierra()
    s, prop = sesion_oraculo(
        mano, emitida=ahora_ms() + delta)
    codigo, _, datos, _ = s.firma(1,
                                  centinela=CENTINELA)
    assert codigo == 9, (nombre, codigo)
    assert datos == CENTINELA, nombre
    s.cierra()
print("expiracion exacta: aprobacion firmada "
      "vencida o futura veta y rota a reto "
      "vigente con recibo intacto; aprueba-efimero "
      "rechaza firmar vencida/futura exit 9 sin "
      "tocar salida")
s, prop = sesion_oraculo(mano,
                         emitida=ahora_ms() - 400000)
codigo, _, revocacion, _ = s.firma(2)
assert codigo == 0
assert revocacion == hf.firma_revocacion_iam(prop, n, d)
s.cierra()
print("revoca-efimero si firma una vencida "
      "(revocar tarde no dana): registro exacto")

# Vetos de aprobacion con reto vigente intacto.
s, prop = sesion_oraculo(mano)
aprob = hf.firma_propuesta2_iam(prop, n, d)
otros = [(1, "ana", 90, 1, 4, 100, 9),
         (2, "bob", 10, 1, 1, 0, 0)]
prop_otros = hef.propuesta2_de(otros, 333, 444,
                               ahora_ms())
prop_otro_nonce = hef.propuesta2_de(mano, 555, 666,
                                    ahora_ms())
vetos = {
    "token-txt-v93": None,
    "basura-largo-exacto": bytes(len(aprob)),
    "truncada": aprob[:-1],
    "sobrante": aprob + b"\0",
    "solo-propuesta": prop,
    "firma-alterada": aprob[:-1] +
        bytes([aprob[-1] ^ 1]),
    "propuesta-alterada": bytes([aprob[0] ^ 1]) +
        aprob[1:],
    "firma-otra-propuesta":
        hf.firma_propuesta2_iam(prop_otros, n, d),
    "firma-otro-nonce":
        hf.firma_propuesta2_iam(prop_otro_nonce, n, d),
    "otra-llave": hf.firma_propuesta2_iam(prop, n2, d2),
    "aprobacion-v96": None,
}
token_mano = hc.analiza(mano)["token"]
for nombre, datos in vetos.items():
    s, prop = sesion_oraculo(mano)
    if nombre == "token-txt-v93":
        s.pon("iam-efimero-aprueba.txt",
              f"{token_mano}\n".encode())
    elif nombre == "aprobacion-v96":
        import hace_iam_firmado as hfirm
        s.pon("iam-efimero-aprueba.bin",
              hf.firma_propuesta_iam(
                  hfirm.propuesta_de(mano), n, d))
    elif datos is not None:
        s.pon("iam-efimero-aprueba.bin", datos)
    codigo, salida, est, _ = s.corre()
    assert codigo == 7, (nombre, codigo, salida)
    assert salida == hef.salida_esperada_efimero(
        mano, False, prop), nombre
    assert est["iam-efimero-propuesta.bin"] == prop, \
        nombre
    assert est["iam-efimero-estado.bin"] == \
        hf.estado_iam_de(prop, 0), nombre
    assert est["iam-efimero-recibo.bin"] == CENTINELA, \
        nombre
    s.cierra()
print(f"vetos aprobacion: {len(vetos)} casos exit "
      f"7 con reto y recibo intactos (token v93/"
      f"basura/truncada/sobrante/firma alterada/"
      f"otra propuesta/otro nonce/otra llave/"
      f"aprobacion v96)")

# Nombre o numero cambiado: el reto viejo rota.
for nombre, cambiados in (
        ("nombre-cambiado",
         mano[:1] + [(2, "beto.admin2", 90, 1, 3,
                      120, 2)] + mano[2:]),
        ("numero-cambiado",
         mano[:1] + [(2, "beto.admin", 90, 1, 3,
                      10, 2)] + mano[2:])):
    s = Sesion(cambiados)
    s.pon("iam-efimero-propuesta.bin", prop)
    s.pon("iam-efimero-estado.bin",
          hf.estado_iam_de(prop, 0))
    s.pon("iam-efimero-aprueba.bin", aprob)
    codigo, salida, est, _ = s.corre()
    assert codigo == 7, (nombre, codigo)
    nueva = est["iam-efimero-propuesta.bin"]
    assert nueva != prop
    assert reto_valido(nueva, cambiados), nombre
    assert est["iam-efimero-recibo.bin"] == CENTINELA
    s.cierra()
print("nombre o numero cambiado: la aprobacion "
      "vieja veta y rota a reto del contenido "
      "nuevo, recibo intacto")

# Estado anti-replay: solo 0 exacto deja seguir.
estados_malos = {
    "ausente": None,
    "basura": b"basura",
    "consumida": 1,
    "revocada": 2,
    "otro-nonce": hf.estado_iam_de(prop_otro_nonce, 0),
    "fnv-malo": hf.estado_iam_de(prop, 0)[:-1] +
        bytes([hf.estado_iam_de(prop, 0)[-1] ^ 1]),
    "estado-3": None,
}
for nombre, estado in estados_malos.items():
    s, prop = sesion_oraculo(mano, estado=estado)
    if nombre == "estado-3":
        cuerpo = palabras(hf.estado_iam_de(prop, 0))
        cuerpo[6] = 3
        datos = struct.pack("<7Q", *cuerpo[:7])
        s.pon("iam-efimero-estado.bin",
              datos + struct.pack(
                  "<Q", hf._fnv_bytes(datos)))
    s.pon("iam-efimero-aprueba.bin",
          hf.firma_propuesta2_iam(prop, n, d))
    codigo, salida, est, _ = s.corre()
    assert codigo == 7, (nombre, codigo, salida)
    assert est["iam-efimero-recibo.bin"] == CENTINELA, \
        nombre
    nueva = est["iam-efimero-propuesta.bin"]
    assert nueva != prop and reto_valido(nueva, mano), \
        nombre
    s.cierra()
print(f"estado anti-replay: {len(estados_malos)} "
      f"casos (ausente/basura/consumida/revocada/"
      f"otro nonce/fnv malo/estado 3) vetan y "
      f"rotan con aprobacion valida presente; "
      f"borrar el estado mata la aprobacion, no "
      f"la resucita")

# Revocacion basura: veta sin rotar y al quitarla
# la aprobacion valida ejecuta (fail-closed).
rev = hf.firma_revocacion_iam(prop, n, d)
rev_malas = {
    "basura": b"basura",
    "basura-320": bytes(320),
    "otra-propuesta": hf.firma_revocacion_iam(
        prop_otros, n, d),
    "otro-nonce": hf.firma_revocacion_iam(
        prop_otro_nonce, n, d),
    "otra-llave": hf.firma_revocacion_iam(prop, n2, d2),
    "firma-alterada": rev[:-1] + bytes([rev[-1] ^ 1]),
    "registro-alterado": bytes([rev[0] ^ 1]) + rev[1:],
}
for nombre, datos in rev_malas.items():
    s, prop = sesion_oraculo(mano)
    s.pon("iam-efimero-aprueba.bin",
          hf.firma_propuesta2_iam(prop, n, d))
    s.pon("iam-efimero-revoca.bin", datos)
    codigo, salida, est, _ = s.corre()
    assert codigo == 7, (nombre, codigo, salida)
    assert est["iam-efimero-propuesta.bin"] == prop, \
        nombre
    assert est["iam-efimero-estado.bin"] == \
        hf.estado_iam_de(prop, 0), nombre
    assert est["iam-efimero-recibo.bin"] == CENTINELA, \
        nombre
    s.pon("iam-efimero-revoca.bin", None)
    codigo, salida, est, _ = s.corre()
    assert codigo == 0, (nombre, codigo, salida)
    assert est["iam-efimero-recibo.bin"] == \
        hc.recibo_de(mano), nombre
    s.cierra()
print(f"revocacion basura: {len(rev_malas)} casos "
      f"vetan sin rotar ni ejecutar (fail-closed) "
      f"y al quitarla la aprobacion valida "
      f"ejecuta exacto")

# Vacia y sin propuestas: reto, firma, ejecuta.
for nombre, registros in (
        ("vacia", []),
        ("sin-propuestas",
         [(1, "ana", 10, 1, 1, 0, 1),
          (2, "bob", 0, 0, 0, 999, 0)])):
    s = Sesion(registros)
    codigo, salida, est, _ = s.corre()
    prop = est["iam-efimero-propuesta.bin"]
    assert codigo == 7 and len(prop) == 96
    assert reto_valido(prop, registros)
    codigo, _, aprob, _ = s.firma(1)
    assert codigo == 0
    assert aprob == hf.firma_propuesta2_iam(prop, n, d)
    codigo, salida, est, _ = s.corre()
    assert codigo == 0
    assert salida == hef.salida_esperada_efimero(
        registros, True, prop)
    assert est["iam-efimero-recibo.bin"] == \
        hc.recibo_de(registros)
    codigo, salida, est, _ = s.corre()
    assert codigo == 7, "replay vacia"
    s.cierra()
    print(f"reto {nombre}: 96 B firmado, ejecutado "
          f"exacto y replay vetado")

# Aleatorio determinista 1000 usuarios.
regs = []
for i in range(1000):
    regs.append((i + 1, f"user{i}", (i * 37) % 101,
                 i % 2, i % 5, (i * 53) % 400,
                 (i * 7) % 11))
s = Sesion(regs)
codigo, salida, est, _ = s.corre()
prop = est["iam-efimero-propuesta.bin"]
assert codigo == 7 and reto_valido(prop, regs)
assert salida == hef.salida_esperada_efimero(
    regs, False, prop)
s.pon("iam-efimero-aprueba.bin",
      hf.firma_propuesta2_iam(prop, n, d))
codigo, salida, est, _ = s.corre()
assert codigo == 0
assert salida == hef.salida_esperada_efimero(
    regs, True, prop)
assert est["iam-efimero-recibo.bin"] == \
    hc.recibo_de(regs)
codigo, salida, est, _ = s.corre()
assert codigo == 7
s.cierra()
print(f"aleatorio 1000 usuarios: "
      f"{len(hc.analiza(regs)['propuestas'])} "
      f"propuestas, reto {len(prop)} B, veto, "
      f"aprobado y replay exactos contra oraculo")


def fnv(datos):
    return hf._fnv_bytes(datos)


def rehace_token(propuesta):
    p = palabras(propuesta)
    token_palabras = [int.from_bytes(b"IAM-PCSV",
                                     "little"),
                      1] + p[2:7] + p[12:]
    cuerpo = b"".join(x.to_bytes(8, "little")
                      for x in token_palabras)
    p[7] = fnv(cuerpo)
    return struct.pack(f"<{len(p)}Q", *p)


def pon_palabra(propuesta, indice, valor,
                token_ok=True):
    datos = bytearray(propuesta)
    struct.pack_into("<Q", datos, indice * 8, valor)
    datos = bytes(datos)
    if token_ok and indice != 7:
        datos = rehace_token(datos)
    return datos


# Firmantes rechazan propuesta torcida sin tocar
# la salida previa (token rehecho donde aplica).
s, prop = sesion_oraculo(mano)
emitida = palabras(prop)[10]
malas = {
    "magia": b"VOID-AI3" + prop[8:],
    "version-1": pon_palabra(prop, 1, 1),
    "version-3": pon_palabra(prop, 1, 3),
    "n-max": pon_palabra(prop, 2, hf.MAX_PROP_IAM + 1),
    "propuestas-max": pon_palabra(
        prop, 3, hf.MAX_PROP_IAM + 1),
    "propuestas-mayor-n": pon_palabra(prop, 2, 3),
    "truncada": prop[:-8],
    "sobrante": prop + b"\0" * 8,
    "acc-suma": pon_palabra(prop, 4, 99),
    "acc-conteo": rehace_token(
        pon_palabra(
            pon_palabra(prop, 4,
                        hc.analiza(mano)["acc"][0] + 1,
                        token_ok=False),
            5, hc.analiza(mano)["acc"][1] - 1,
            token_ok=False)),
    "token-malo": pon_palabra(prop, 7, 12345),
    "nonce-cero": pon_palabra(
        pon_palabra(prop, 8, 0, token_ok=False),
        9, 0),
    "emitida-cero": pon_palabra(
        pon_palabra(prop, 10, 0, token_ok=False),
        11, hf.VENTANA_IAM_MS),
    "ventana-corta": pon_palabra(
        prop, 11, emitida + hf.VENTANA_IAM_MS - 1),
    "ventana-larga": pon_palabra(
        prop, 11, emitida + hf.VENTANA_IAM_MS + 1),
    "ventana-cero": pon_palabra(prop, 11, emitida),
    "id-desorden": pon_palabra(prop, 16, 2),
    "id-cero": pon_palabra(prop, 12, 0),
    "accion-0": pon_palabra(prop, 13, 0),
    "accion-4": pon_palabra(prop, 13, 4),
    "motivo-0": pon_palabra(prop, 14, 0),
    "motivo-8": pon_palabra(prop, 14, 8),
    "propuesta-v96": None,
    "recibo-void-iac": hc.recibo_de(mano),
    "vacia": b"",
}
import hace_iam_firmado as hfirm
malas["propuesta-v96"] = hfirm.propuesta_de(mano)
s.cierra()
for nombre, mala in malas.items():
    assert not hf.propuesta2_iam_valida(mala), nombre
    for cual in (1, 2):
        s = Sesion(mano)
        s.pon("iam-efimero-propuesta.bin", mala)
        codigo, salida, datos, _ = s.firma(
            cual, centinela=CENTINELA)
        assert codigo == 9, (nombre, cual, codigo)
        assert datos == CENTINELA, (nombre, cual)
        s.cierra()
print(f"aprueba-efimero y revoca-efimero "
      f"rechazan {len(malas)} propuestas torcidas "
      f"exit 9 sin tocar salida (magia/version/n/"
      f"propuestas/largo/conteos/token/nonce cero/"
      f"ventana/ids/accion/motivo/v96/recibo)")

# Maximo: reto de 100000 firmado y revocado en
# void y CSV de 100000 aprobado exacto.
palabras_max = [hef.MAGIA_PROPUESTA, 2, 100000,
                100000]
acc_max = [0, 0, 0]
registros_max = []
for i in range(100000):
    accion = 1 + i % 3
    acc_max[accion - 1] += 1
    registros_max.append(
        [i + 1, accion, 1 + i % 7,
         fnv(f"user{i}".encode())])
palabras_max += acc_max + [0, 111, 222, ahora_ms(),
                           0]
palabras_max[11] = palabras_max[10] + \
    hf.VENTANA_IAM_MS
for reg in registros_max:
    palabras_max += reg
prop_max = rehace_token(struct.pack(
    f"<{len(palabras_max)}Q", *palabras_max))
assert len(prop_max) == hf.MAX_PROPUESTA2_IAM
assert hf.propuesta2_iam_valida(prop_max)
s = Sesion(mano)
s.pon("iam-efimero-propuesta.bin", prop_max)
codigo, salida_a, aprob_max, ms_max = s.firma(1)
assert codigo == 0 and salida_a == [
    "1", str(len(prop_max)), str(len(prop_max) + 256)]
assert aprob_max == hf.firma_propuesta2_iam(
    prop_max, n, d)
codigo, salida_r, rev_max, ms_rev_max = s.firma(2)
assert codigo == 0 and salida_r == ["1", "64", "320"]
assert rev_max == hf.firma_revocacion_iam(
    prop_max, n, d)
s.cierra()
print(f"reto maximo {len(prop_max)} B firmado en "
      f"void exacto ({ms_max:.1f} ms) y revocacion "
      f"maxima exacta ({ms_rev_max:.1f} ms) proceso "
      f"entero x86")

regs_max = [(i + 1, f"user{i}", 90, 1, 4, 100, 9)
            for i in range(100000)]
s = Sesion(regs_max)
codigo, salida, est, ms_veto = s.corre()
prop_csv_max = est["iam-efimero-propuesta.bin"]
assert codigo == 7
assert reto_valido(prop_csv_max, regs_max)
assert est["iam-efimero-recibo.bin"] == CENTINELA
assert salida == hef.salida_esperada_efimero(
    regs_max, False, prop_csv_max)
s.pon("iam-efimero-aprueba.bin",
      hf.firma_propuesta2_iam(prop_csv_max, n, d))
codigo, salida, est, ms_ok = s.corre()
assert codigo == 0
assert salida == hef.salida_esperada_efimero(
    regs_max, True, prop_csv_max)
assert est["iam-efimero-recibo.bin"] == \
    hc.recibo_de(regs_max)
codigo, salida, est, ms_replay = s.corre()
assert codigo == 7
assert est["iam-efimero-recibo.bin"] == \
    hc.recibo_de(regs_max)
s.cierra()
print(f"CSV maximo 100000 filas/propuestas: veto "
      f"{ms_veto:.1f} ms, aprobado con verificacion "
      f"RSA {ms_ok:.1f} ms y replay vetado "
      f"{ms_replay:.1f} ms proceso entero x86, "
      f"reto {len(prop_csv_max)} B exacto")

# ARM simulado: flujo, replay, revocacion y copia
# Termux.
for rutas in (None,
              (os.path.join(TERMUX,
                            "iam-efimero-arm64"),
               os.path.join(TERMUX,
                            "aprueba-efimero-arm64"),
               os.path.join(TERMUX,
                            "revoca-efimero-arm64"))):
    s = Sesion(mano, arm=True, rutas=rutas)
    codigo, salida, est, _ = s.corre()
    prop_arm = est["iam-efimero-propuesta.bin"]
    assert codigo == 7 and reto_valido(prop_arm, mano)
    assert est["iam-efimero-estado.bin"] == \
        hf.estado_iam_de(prop_arm, 0)
    assert est["iam-efimero-recibo.bin"] == CENTINELA
    codigo, _, aprob_arm, _ = s.firma(1)
    assert codigo == 0
    assert aprob_arm == hf.firma_propuesta2_iam(
        prop_arm, n, d)
    codigo, salida, est, _ = s.corre()
    assert codigo == 0
    assert est["iam-efimero-recibo.bin"] == \
        hc.recibo_de(mano)
    codigo, salida, est, _ = s.corre()
    assert codigo == 7, "replay ARM"
    assert est["iam-efimero-recibo.bin"] == \
        hc.recibo_de(mano)
    prop_arm2 = est["iam-efimero-propuesta.bin"]
    assert prop_arm2 != prop_arm
    codigo, _, rev_arm, _ = s.firma(2)
    assert codigo == 0
    assert rev_arm == hf.firma_revocacion_iam(
        prop_arm2, n, d)
    codigo, _, aprob_arm2, _ = s.firma(1)
    assert codigo == 0
    codigo, salida, est, _ = s.corre()
    assert codigo == 7, "revocada ARM"
    assert est["iam-efimero-estado.bin"] == \
        hf.estado_iam_de(prop_arm2, 2)
    s.cierra()
s = Sesion(mano, arm=True)
prop_arm = hef.propuesta2_de(mano, 111, 222,
                             ahora_ms())
s.pon("iam-efimero-propuesta.bin", prop_arm)
s.pon("iam-efimero-estado.bin",
      hf.estado_iam_de(prop_arm, 0))
s.pon("iam-efimero-aprueba.bin",
      hf.firma_propuesta2_iam(prop_arm, n2, d2))
codigo, salida, est, _ = s.corre()
assert codigo == 7
assert est["iam-efimero-recibo.bin"] == CENTINELA
s.pon("iam-efimero-propuesta.bin",
      malas["token-malo"])
codigo, _, datos, _ = s.firma(1, centinela=CENTINELA)
assert codigo == 9 and datos == CENTINELA
s.cierra()
print("ARM simulado: reto/firma/ejecuta/replay/"
      "revocacion exactos, copia prueba-termux "
      "igual, otra llave veta y propuesta torcida "
      "rechazada")

# Rechazos de compilacion sin llaves, x86 y ARM.
def grafo_de(prog):
    return voidc.encode(voidc.con_huella(prog.nodes))


def sin_llave(prog, *fuera):
    nodos = [x for x in prog.nodes
             if x[0] not in {O[f] for f in fuera}]
    return voidc.encode(voidc.con_huella(nodos))


def con_prohibicion(prog, prohibicion):
    nodos = voidc.de_signos(prog.signos())
    return voidc.encode(voidc.con_huella(
        [x for x in nodos if x[0] != O["HUELLA"]]
        + [(O[prohibicion], 0, 0)]))


llaves_efecto = {
    "iam-efimero": ("LLAVE_DISCO_LEER",
                    "LLAVE_ARCHIVO_LEER",
                    "LLAVE_ARCHIVO_ESCRIBIR",
                    "LLAVE_AZAR", "LLAVE_TIEMPO"),
    "aprueba-efimero": ("LLAVE_DISCO_LEER",
                        "LLAVE_ARCHIVO_LEER",
                        "LLAVE_ARCHIVO_ESCRIBIR",
                        "LLAVE_TIEMPO"),
    "revoca-efimero": ("LLAVE_DISCO_LEER",
                       "LLAVE_ARCHIVO_LEER",
                       "LLAVE_ARCHIVO_ESCRIBIR"),
}
casos_malos = {}
for nombre, llaves in llaves_efecto.items():
    prog = progs[nombre][0]
    for fuera in llaves:
        casos_malos[f"{nombre}-sin-{fuera}"] = \
            sin_llave(prog, fuera)
    casos_malos[f"{nombre}-sin-llaves"] = \
        sin_llave(prog, *llaves)
    casos_malos[f"{nombre}-sin-disco-decl"] = \
        con_prohibicion(prog, "SIN_DISCO")
    grafo = progs[nombre][2]
    casos_malos[f"{nombre}-huella"] = grafo[:-2] + \
        bytes([grafo[-2] ^ 1]) + grafo[-1:]
casos_malos["iam-efimero-sin-azar-decl"] = \
    con_prohibicion(progs["iam-efimero"][0],
                    "SIN_AZAR")
casos_malos["aprueba-efimero-sin-azar-decl"] = \
    con_prohibicion(progs["aprueba-efimero"][0],
                    "SIN_AZAR")
# aprueba-efimero no usa AZAR: SIN_AZAR no lo
# prohibe y compila igual en el oraculo ARM.
assert hv.compila_oraculo(
    casos_malos.pop(
        "aprueba-efimero-sin-azar-decl")) is not None
for nombre, malo in casos_malos.items():
    assert hv.compila_oraculo(malo) is None, nombre
    ruta = "/tmp/void-v97-rechazo"
    escribe(ruta, malo)
    r = subprocess.run(
        [os.path.join(EJ, "voidc-auto"), ruta],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == malo, nombre
    r0 = compila_gen0(malo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode, len(r0.stdout))
    r1, final = compila_con(GEN1, malo, f"malo-{nombre}")
    assert r1.returncode == 9 and final == malo, nombre
print(f"rechazos compilacion x86+ARM gen0/gen1: "
      f"{len(casos_malos)} casos sin llaves/SIN_DISCO/"
      f"SIN_AZAR/huella, exit 9, intacto")

# Bench honesto: firmar, veto, aprobado, replay,
# revocar y Python firmar+verificar.
tiempos = {k: [] for k in
           ("aprueba", "veto", "ok", "replay",
            "revoca", "py")}
for _ in range(7):
    s = Sesion(mano)
    codigo, _, est, ms = s.corre()
    assert codigo == 7
    tiempos["veto"].append(ms)
    prop_b = est["iam-efimero-propuesta.bin"]
    codigo, _, datos, ms = s.firma(1)
    assert codigo == 0
    tiempos["aprueba"].append(ms)
    codigo, _, est, ms = s.corre()
    assert codigo == 0
    tiempos["ok"].append(ms)
    codigo, _, est, ms = s.corre()
    assert codigo == 7
    tiempos["replay"].append(ms)
    codigo, _, datos, ms = s.firma(2)
    assert codigo == 0
    tiempos["revoca"].append(ms)
    s.cierra()
    t0 = time.perf_counter()
    assert hf.verifica_aprobacion2_iam(
        hf.firma_propuesta2_iam(prop_b, n, d), n)
    tiempos["py"].append(
        (time.perf_counter() - t0) * 1000)
print(f"bench reto {len(prop_b)} B: aprueba-"
      f"efimero void x86 proceso entero mediana "
      f"{statistics.median(tiempos['aprueba']):.1f} "
      f"ms, iam-efimero veto mediana "
      f"{statistics.median(tiempos['veto']):.1f} ms, "
      f"aprobado con verificacion RSA mediana "
      f"{statistics.median(tiempos['ok']):.1f} ms, "
      f"replay vetado y rotado mediana "
      f"{statistics.median(tiempos['replay']):.1f} "
      f"ms, revoca-efimero mediana "
      f"{statistics.median(tiempos['revoca']):.1f} "
      f"ms, Python hashlib+pow firmar+verificar en "
      f"proceso mediana "
      f"{statistics.median(tiempos['py']):.1f} ms")

r = subprocess.run(
    [sys.executable, os.path.join(ECO,
                                  "verifica_v96.py")],
    capture_output=True, text=True, timeout=3600)
print("\n".join(r.stdout.strip().splitlines()[-5:]))
assert r.returncode == 0, \
    r.stdout[-4000:] + r.stderr[-4000:]
print("regresion verifica_v96 completa verde "
      "(encadena v95..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 114
assert cuenta["bytes_signos"] == 8627869, cuenta
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v97 OK")
