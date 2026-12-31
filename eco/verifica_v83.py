#!/usr/bin/env python3
# Verifica void v83 firma de recibos EXTERNA en ARM:
# los mismos signos eco/firma-externa y
# eco/verifica-externa de v82 compilan en ARM gen0
# y gen1 autocompilado byte a byte contra el
# oraculo, punto fijo gen1 == gen2 == gen3. El
# firmante ARM corre en simulador AArch64: recibo
# sintetico exacto y recibo real del programa
# externa ARM contra servidor eco local efimero,
# SHA-256 + RSA-2048 PKCS#1 v1.5 en signos, clave
# privada de archivo confinado al cwd nunca en
# grafo/catalogo, salida 320 B byte a byte contra
# hashlib+pow y OpenSSL si existe. Verificador ARM
# con publica fijada acepta y rechaza mutaciones;
# verificador x86 acepta lo firmado en ARM. Sin
# llaves o huella mala no compila en gen0/gen1.
# Firmar sigue posterior al recibo: NO es TLS ni
# autentica el par TCP. Simulador no es Termux:
# ARM nativo en telefono queda por medir, copias
# listas en prueba-termux. Regresion verifica_v82
# completa. Sin emojis.
import ast, hashlib, os, shutil, socket, statistics
import struct, subprocess, sys, tempfile
import threading, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_arm, hace_eco, hace_firma
import hace_todo
import hace_voidc_arm as hv
import hace_voidc_arm_signos as hs

entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113, len(entradas)
print(f"catalogo: {len(entradas)} programas, signos "
      f"{cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")

datos0 = hv.construye()
assert datos0 == hace_arm.elf_general(hv.registros())
VOIDC_ARM = os.path.join(ECO, "voidc-arm64")
copia = open(os.path.join(
    RAIZ, "prueba-termux", "voidc-arm64"), "rb").read()
assert copia == datos0
print(f"gen0 eco/voidc-arm64: {len(datos0)} B, "
      f"sha256 {hashlib.sha256(datos0).hexdigest()}")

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
with open("/tmp/sim_arm64_v83.c", "w") as f:
    f.write(sim_c)
subprocess.run(["gcc", "-O2", "-pthread", "-o",
                "/tmp/sim_arm64_v83",
                "/tmp/sim_arm64_v83.c"], check=True)
SIM = "/tmp/sim_arm64_v83"


def compila_gen0(grafo):
    return subprocess.run([SIM, VOIDC_ARM], input=grafo,
                          capture_output=True,
                          timeout=300)


def compila_con(compilador, grafo, nombre):
    ruta = f"/tmp/void-v83-{nombre}.grafo"
    with open(ruta, "wb") as f:
        f.write(grafo)
    r = subprocess.run([SIM, compilador, ruta],
                       capture_output=True, timeout=600)
    return r, open(ruta, "rb").read()


def corre_arm(elf, nombre, archivo="-", cwd=None):
    ruta = f"/tmp/void-v83-{nombre}-arm64"
    with open(ruta, "wb") as f:
        f.write(elf)
    return subprocess.run([SIM, ruta, archivo],
                          capture_output=True, text=True,
                          cwd=cwd, timeout=600)


prog = hs.construye()
signos_disco = open(os.path.join(ECO, "voidc-arm.signos"),
                    encoding="utf-8").read()
assert signos_disco == prog.signos() + "\n"
grafo_propio = hs.grafo()
assert voidc.encode(voidc.de_signos(signos_disco)) \
    == grafo_propio
r = compila_gen0(grafo_propio)
assert r.returncode == 0, r.stderr
gen1 = r.stdout
assert gen1 == hv.compila_oraculo(grafo_propio)
GEN1 = "/tmp/void-v83-gen1-arm64"
with open(GEN1, "wb") as f:
    f.write(gen1)
for destino in (os.path.join(ECO, "voidc-arm"),
                os.path.join(RAIZ, "prueba-termux",
                             "voidc-arm")):
    with open(destino, "wb") as f:
        f.write(gen1)
    os.chmod(destino, 0o755)
r, gen2 = compila_con(GEN1, grafo_propio, "self")
assert r.returncode == 0 and r.stdout == b""
assert gen2 == gen1, "gen2 != gen1"
GEN2 = "/tmp/void-v83-gen2-arm64"
with open(GEN2, "wb") as f:
    f.write(gen2)
r, gen3 = compila_con(GEN2, grafo_propio, "self3")
assert r.returncode == 0 and gen3 == gen1
print(f"punto fijo ARM: gen1 == gen2 == gen3, "
      f"{len(gen1)} B, sha256 "
      f"{hashlib.sha256(gen1).hexdigest()}")


def caso(nombre, grafo):
    oraculo = hv.compila_oraculo(grafo)
    assert oraculo is not None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 0 and r0.stdout == oraculo, \
        (nombre, r0.returncode, r0.stderr)
    r, elf = compila_con(GEN1, grafo, nombre)
    assert r.returncode == 0 and r.stdout == b"", \
        (nombre, r.returncode, r.stderr)
    assert elf == oraculo, nombre
    print(f"{nombre}: gen0/gen1 ELF ARM {len(elf)} B "
          f"sha256 {hashlib.sha256(elf).hexdigest()} "
          f"== oraculo")
    return elf


n, e, d = hace_firma.lee_llave()
clave_txt = open(hace_firma.RUTA_PRIVADA, "rb").read()
prog_f = hace_firma.construye_firmante_externa()
prog_v = hace_firma.construye_verifica_externa()
txt_f = open(os.path.join(ECO, "firma-externa.signos"),
             encoding="utf-8").read()
txt_v = open(os.path.join(ECO, "verifica-externa.signos"),
             encoding="utf-8").read()
assert txt_f.strip() == prog_f.signos()
assert txt_v.strip() == prog_v.signos()
catalogo = open(os.path.join(ECO, "catalogo.eco"),
                encoding="utf-8").read()
for texto in (txt_f, txt_v, catalogo):
    assert f"{d:0512x}" not in texto
    assert "clave-privada" not in texto
grafo_f = voidc.encode(voidc.con_huella(prog_f.nodes))
grafo_v = voidc.encode(voidc.con_huella(prog_v.nodes))
elf_f = caso("firma-externa", grafo_f)
elf_v = caso("verifica-externa", grafo_v)
assert len(elf_f) == 38964
assert hashlib.sha256(elf_f).hexdigest() == \
    "9b9d396e9b6e884092302ec4f40beb29a0b8609d0b6" \
    "ab44273e242fe0cd53477"
assert len(elf_v) == 18148
assert hashlib.sha256(elf_v).hexdigest() == \
    "f0bf2d89203eeab7b2903912f731c02327945081da" \
    "ae8d8c780d91432c1a98b5"
for nombre, elf in (("firma-externa-arm64", elf_f),
                    ("verifica-externa-arm64", elf_v)):
    for destino in (os.path.join(ECO, nombre),
                    os.path.join(RAIZ, "prueba-termux",
                                 nombre)):
        with open(destino, "wb") as f:
            f.write(elf)
        os.chmod(destino, 0o755)
print("copias eco/ y prueba-termux/ firma-externa-"
      "arm64 y verifica-externa-arm64 identicas; "
      "privada fuera de signos/catalogo")


def fnv(datos):
    h = hace_firma.FNV_BASE
    for byte in datos:
        h = ((h ^ byte) * hace_firma.FNV_PRIMO) \
            & (1 << 64) - 1
    return h


def arma_recibo(destino, llave_b, huella, resultado,
                instante):
    cuerpo = struct.pack(
        "<7Q", voidc.EXTERNA_MAGIA, destino, llave_b,
        huella, resultado & (1 << 64) - 1, instante, 1)
    return cuerpo + struct.pack("<Q", fnv(cuerpo))


def firma_arm(recibo, clave=clave_txt, centinela=None,
              ruta_recibo="recibo.bin",
              ruta_clave="clave.txt"):
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "recibo.bin"),
                  "wb") as f:
            f.write(recibo)
        ruta = os.path.join(td, "clave.txt")
        with open(ruta, "wb") as f:
            f.write(clave)
        os.chmod(ruta, 0o600)
        if centinela is not None:
            with open(os.path.join(td, "recibo.firmado"),
                      "wb") as f:
                f.write(centinela)
        cfg = os.path.join(td, "firma.cfg")
        with open(cfg, "wb") as f:
            f.write(b"VOID-FIRMA-EXTERNA1\n"
                    + ruta_recibo.encode() + b"\n"
                    + ruta_clave.encode()
                    + b"\nrecibo.firmado\n")
        r = corre_arm(elf_f, "firmante", cfg, cwd=td)
        salida = os.path.join(td, "recibo.firmado")
        datos = (open(salida, "rb").read()
                 if os.path.exists(salida) else None)
        return r.returncode, r.stdout.split(), datos


def verifica_arm(datos):
    with tempfile.TemporaryDirectory() as td:
        ruta = os.path.join(td, "recibo.firmado")
        with open(ruta, "wb") as f:
            f.write(datos)
        r = corre_arm(elf_v, "verificador", ruta, cwd=td)
        return r.returncode, r.stdout.split()


# Recibo sintetico exacto de v82, firmado en ARM.
destino_cat, llave_cat = voidc.pack_llave_externa(
    "127.0.0.1", 18080, 4102444800, 80)
huella_cat = voidc.de_signos(open(
    os.path.join(EJ, "externa.signos"),
    encoding="utf-8").read())[-1][1]
assert huella_cat == 2456877471
recibo_sint = arma_recibo(destino_cat, llave_cat,
                          huella_cat, 3, 1798761600)
codigo, salida, firmado = firma_arm(recibo_sint)
assert codigo == 0 and salida == ["1", "64", "320"], \
    (codigo, salida)
esperado = hace_firma.firma_recibo_ext(recibo_sint, n, d)
assert firmado == esperado and len(firmado) == 320
assert hashlib.sha256(firmado).hexdigest() == \
    "7bd3c016db744bdf9223c1e6e3c4b4b538919ee053c4" \
    "e1b40e635b30c83323f7"
codigo_v, salida_v = verifica_arm(firmado)
assert codigo_v == 0 and salida_v == ["1", "64"]
print("recibo sintetico firmado en ARM: 320 B byte "
      "a byte contra hashlib+pow, sha256 "
      f"{hashlib.sha256(firmado).hexdigest()}, "
      "verifica ARM 1 64 exit 0")

# Cruce: verificador x86 acepta lo firmado en ARM.
with tempfile.TemporaryDirectory() as td:
    ruta = os.path.join(td, "recibo.firmado")
    with open(ruta, "wb") as f:
        f.write(firmado)
    r = subprocess.run(
        [os.path.join(ECO, "verifica-externa"), ruta],
        capture_output=True, text=True, timeout=120)
assert r.returncode == 0 and r.stdout.split() == \
    ["1", "64"], (r.returncode, r.stdout)
print("cruce ARM->x86: verifica-externa x86 acepta "
      "1 64 lo firmado en ARM")

# OpenSSL independiente sobre la firma ARM.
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

    oid = bytes.fromhex("06092a864886f70d0101010500")
    spki = der(0x30, der(0x30, oid) + der(
        3, b"\0" + der(0x30, der_int(n) + der_int(e))))
    import base64
    pem = (b"-----BEGIN PUBLIC KEY-----\n"
           + base64.encodebytes(spki)
           + b"-----END PUBLIC KEY-----\n")
    with tempfile.TemporaryDirectory() as td:
        for nombre, datos in (("pub.pem", pem),
                              ("recibo.bin", recibo_sint),
                              ("firma.bin", firmado[64:])):
            with open(os.path.join(td, nombre), "wb") as f:
                f.write(datos)
        r = subprocess.run(
            [openssl, "dgst", "-sha256", "-verify",
             os.path.join(td, "pub.pem"), "-signature",
             os.path.join(td, "firma.bin"),
             os.path.join(td, "recibo.bin")],
            capture_output=True, text=True)
    assert r.returncode == 0 and "Verified OK" in r.stdout
    print("OpenSSL dgst -sha256 -verify: Verified OK "
          "sobre la firma hecha en ARM")
else:
    print("OpenSSL no disponible: referencia hashlib+pow")


class Eco:
    def __init__(self):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.srv.settimeout(15)
        self.puerto = self.srv.getsockname()[1]
        self.recibido = []
        self.hilo = threading.Thread(target=self._corre,
                                     daemon=True)
        self.hilo.start()

    def _corre(self):
        try:
            c, _ = self.srv.accept()
        except OSError:
            return
        c.settimeout(15)
        datos = b""
        try:
            while True:
                trozo = c.recv(4096)
                if not trozo:
                    break
                datos += trozo
                c.sendall(trozo)
        except OSError:
            pass
        self.recibido.append(datos)
        c.close()
        self.srv.close()

    def espera(self):
        self.hilo.join(20)
        assert not self.hilo.is_alive()
        return self.recibido


# Recibo REAL del programa externa ARM contra eco
# local efimero, firmado y verificado en ARM: la
# cadena telefono completa sin x86 en la operacion.
eco = Eco()
nodes = voidc.con_huella(
    hace_todo.externa(puerto=eco.puerto).nodes)
elf_ext = caso("externa-real",
               voidc.encode(nodes))
with tempfile.TemporaryDirectory() as td:
    with open(os.path.join(td, voidc.EXTERNA_LISTA),
              "wb") as f:
        f.write(b"")
    r = corre_arm(elf_ext, "externa-real", "-", cwd=td)
assert r.returncode == 0, (r.returncode, r.stdout,
                           r.stderr)
vals = [int(x) for x in r.stdout.split()]
assert len(vals) == 11, vals
fd = vals[0]
assert 0 <= fd < 1024 and vals[1:5] == [
    4, 4, 0x64696f76, 0], vals
assert eco.espera() == [b"void"]
destino, llave_b = voidc.pack_llave_externa(
    "127.0.0.1", eco.puerto, 4102444800, 80)
assert vals[5] == destino and vals[6] == llave_b
assert vals[7] == nodes[-1][1] and vals[8] == fd
assert abs(vals[9] - int(time.time())) <= 120, vals
recibo_real = arma_recibo(destino, llave_b, vals[7],
                          fd, vals[9])
assert struct.unpack("<Q", recibo_real[56:])[0] \
    == vals[10]
assert hace_firma.recibo_ext_valido(recibo_real)
codigo, salida, firmado_real = firma_arm(recibo_real)
assert codigo == 0 and salida == ["1", "64", "320"]
assert firmado_real == hace_firma.firma_recibo_ext(
    recibo_real, n, d)
codigo_v, salida_v = verifica_arm(firmado_real)
assert codigo_v == 0 and salida_v == ["1", "64"]
print(f"recibo real externa ARM 127.0.0.1:{eco.puerto} "
      f"fd {fd} huella {vals[7]} firmado y verificado "
      f"en ARM, sha256 "
      f"{hashlib.sha256(firmado_real).hexdigest()}")


def con_fnv_rehecho(recibo):
    return recibo[:56] + struct.pack(
        "<Q", fnv(recibo[:56]))


mut_recibo = bytearray(firmado)
mut_recibo[40] ^= 1
mut_recibo = con_fnv_rehecho(bytes(mut_recibo[:64])) \
    + firmado[64:]
mut_intencion = bytearray(firmado)
mut_intencion[48] = 2
mut_intencion = con_fnv_rehecho(
    bytes(mut_intencion[:64])) + firmado[64:]
casos_v = {
    "recibo-alterado-fnv-rehecho": mut_recibo,
    "intencion-2-fnv-rehecho": mut_intencion,
    "magia-alterada": b"X" + firmado[1:],
    "fnv-alterado": firmado[:56]
        + bytes([firmado[56] ^ 1]) + firmado[57:],
    "firma-alterada": firmado[:-1]
        + bytes([firmado[-1] ^ 1]),
    "firma-cero": firmado[:64] + bytes(256),
    "firma-sobre-n": firmado[:64] + b"\xff" * 256,
    "truncado-319": firmado[:319],
    "truncado-64": firmado[:64],
    "sobrante-321": firmado + b"x",
}
for nombre, datos in casos_v.items():
    codigo_v, salida_v = verifica_arm(datos)
    assert codigo_v == 1, (nombre, codigo_v, salida_v)
    assert salida_v[0] == "0", (nombre, salida_v)
    assert not hace_firma.verifica_recibo_ext(datos, n)
codigo_v, salida_v = verifica_arm(b"")
assert codigo_v == 3 and salida_v == []
print(f"mutaciones verificador ARM rechazadas exit 1: "
      f"{len(casos_v)} casos; vacio exit 3")

# Otra llave: firma bien en ARM, verificador fijado
# la rechaza.
while True:
    p_, q_ = hace_firma._primo(1024), hace_firma._primo(1024)
    if p_ != q_ and (p_ * q_).bit_length() == 2048:
        try:
            n2 = p_ * q_
            d2 = pow(65537, -1, (p_ - 1) * (q_ - 1))
            break
        except ValueError:
            pass
clave2 = (f"# llave de prueba v83\nn={n2:0512x}\n"
          f"e=65537\nd={d2:0512x}\n").encode()
codigo, salida, firmado2 = firma_arm(recibo_sint, clave2)
assert codigo == 0 and salida == ["1", "64", "320"]
assert firmado2 == hace_firma.firma_recibo_ext(
    recibo_sint, n2, d2)
codigo_v, salida_v = verifica_arm(firmado2)
assert codigo_v == 1 and salida_v == ["0", "64"]
print("clave distinta: firma ARM exacta contra su "
      "oraculo, verificador fijado rechaza 0 64 exit 1")

centinela = b"CENTINELA-V83"
texto_clave = clave_txt.decode()
casos_f = [
    ("recibo-63", recibo_sint[:63], clave_txt, {}),
    ("recibo-65", recibo_sint + b"x", clave_txt, {}),
    ("magia-mala", b"X" + recibo_sint[1:], clave_txt, {}),
    ("fnv-malo", recibo_sint[:56]
     + bytes([recibo_sint[56] ^ 1]) + recibo_sint[57:],
     clave_txt, {}),
    ("intencion-2", con_fnv_rehecho(
        recibo_sint[:48] + struct.pack("<Q", 2)
        + recibo_sint[56:]), clave_txt, {}),
    ("clave-hex-invalido", recibo_sint,
     texto_clave.replace("n=", "n=z", 1).encode(), {}),
    ("clave-sin-d", recibo_sint, "\n".join(
        l for l in texto_clave.splitlines()
        if not l.startswith("d=")).encode() + b"\n", {}),
    ("recibo-fuera-cwd", recibo_sint, clave_txt,
     {"ruta_recibo": "../recibo.bin"}),
    ("clave-fuera-cwd", recibo_sint, clave_txt,
     {"ruta_clave": "../clave.txt"}),
]
for nombre, recibo, clave, extra in casos_f:
    codigo, salida, datos = firma_arm(
        recibo, clave, centinela, **extra)
    assert codigo == 9, (nombre, codigo, salida)
    assert datos == centinela, nombre
print(f"rechazos firmante ARM exit 9 salida intacta: "
      f"{len(casos_f)} casos")

# Sin llaves o huella mala no compila en ARM gen0
# (exit 9, stdout vacio) ni gen1 (exit 9, grafo
# intacto).
casos_c = {
    "firmante-sin-disco": voidc.encode(voidc.con_huella(
        hace_firma.construye_firmante_externa(
            ["LLAVE_ARCHIVO_LEER",
             "LLAVE_ARCHIVO_ESCRIBIR"]).nodes)),
    "firmante-sin-archivo-leer": voidc.encode(
        voidc.con_huella(
            hace_firma.construye_firmante_externa(
                ["LLAVE_DISCO_LEER",
                 "LLAVE_ARCHIVO_ESCRIBIR"]).nodes)),
    "firmante-sin-archivo-escribir": voidc.encode(
        voidc.con_huella(
            hace_firma.construye_firmante_externa(
                ["LLAVE_DISCO_LEER",
                 "LLAVE_ARCHIVO_LEER"]).nodes)),
    "verificador-sin-disco": voidc.encode(
        voidc.con_huella(
            hace_firma.construye_verifica_externa(
                ["LLAVE_ARCHIVO_LEER"]).nodes)),
    # Ultimo byte del grafo es b=0 del nodo huella;
    # el penultimo cierra el varint de la huella.
    "firmante-huella": grafo_f[:-2] + bytes(
        [grafo_f[-2] ^ 1]) + grafo_f[-1:],
    "verificador-huella": grafo_v[:-2] + bytes(
        [grafo_v[-2] ^ 1]) + grafo_v[-1:],
}
for nombre, grafo in casos_c.items():
    assert hv.compila_oraculo(grafo) is None, nombre
    r0 = compila_gen0(grafo)
    assert r0.returncode == 9 and r0.stdout == b"", \
        (nombre, r0.returncode, len(r0.stdout))
    r, despues = compila_con(GEN1, grafo, nombre)
    assert r.returncode == 9 and r.stdout == b"", \
        (nombre, r.returncode, r.stdout)
    assert despues == grafo, nombre
print(f"sin llaves y huella alterada en ARM: exit 9 "
      f"gen0/gen1, grafo intacto, {len(casos_c)} casos")

# Bench honesto: simulador ARM no es Termux. Mediana
# de 3 firmar/verificar en simulador contra x86
# proceso y Python en proceso.
t_f_arm, t_v_arm = [], []
for _ in range(3):
    t0 = time.perf_counter()
    codigo, salida, datos = firma_arm(recibo_sint)
    t_f_arm.append((time.perf_counter() - t0) * 1000)
    assert codigo == 0 and datos == firmado
    t0 = time.perf_counter()
    codigo_v, salida_v = verifica_arm(firmado)
    t_v_arm.append((time.perf_counter() - t0) * 1000)
    assert codigo_v == 0
t_f_py, t_v_py = [], []
for _ in range(11):
    t0 = time.perf_counter()
    assert hace_firma.firma_recibo_ext(
        recibo_sint, n, d) == firmado
    t_f_py.append((time.perf_counter() - t0) * 1000)
    t0 = time.perf_counter()
    assert hace_firma.verifica_recibo_ext(firmado, n)
    t_v_py.append((time.perf_counter() - t0) * 1000)
print(f"bench firmar: ARM simulado "
      f"{statistics.median(t_f_arm):.1f} ms contra "
      f"Python {statistics.median(t_f_py):.2f} ms en "
      f"proceso; verificar: ARM simulado "
      f"{statistics.median(t_v_arm):.1f} ms contra "
      f"Python {statistics.median(t_v_py):.2f} ms; "
      f"simulador no es Termux, nativo por medir")

subprocess.run([sys.executable,
                os.path.join(ECO, "verifica_v82.py")],
               check=True, timeout=3600)
print("regresion verifica_v82 completa verde "
      "(encadena v81..)")
entradas, cuenta = hace_eco.escribe_todo()
assert len(entradas) == 113
print(f"cuenta signos: {cuenta['bytes_signos']} B en "
      f"{cuenta['programas_signos']} programas + "
      f"{cuenta['modulos_signos']} fragmentos "
      f"({cuenta['bytes_modulos_signos']} B)")
print("VERIFICACION v83 OK")
