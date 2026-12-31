#!/usr/bin/env python3
# Verifica void v6: compilador void escrito EN void (FORMA=3).
# Lee grafo .void general de argv[1], verifica huella y llaves,
# escribe ELF nativo sobre el mismo archivo (in-place). La partera
# solo arranca voidc una vez; despues voidc se compila a si mismo
# hasta punto fijo byte a byte. Sin emojis en codigo.
import hashlib, os, subprocess, sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc, hace_voidc
O = voidc.OPS
EJ = os.path.join(RAIZ, "ejemplos")

def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r

def grafo_tmp(nombre, nodes):
    ruta = f"/tmp/void-v6-{nombre}"
    open(ruta, "wb").write(voidc.encode(nodes))
    os.chmod(ruta, 0o755)
    return ruta

def compila_con(compilador, nombre, nodes):
    ruta = grafo_tmp(nombre, nodes)
    r = corre([compilador, ruta])
    nodos, tam = r.stdout.strip().splitlines()
    assert int(nodos) == len(nodes), (nombre, r.stdout)
    assert int(tam) == os.path.getsize(ruta), (nombre, r.stdout)
    print(f"{compilador} compila {nombre}: {nodos} nodos -> {tam} bytes ELF in-place")
    return ruta

# 1. El grafo en disco calza con su autor (macros de autoria).
signos = open(os.path.join(EJ, "voidc.signos"), encoding="utf-8").read()
assert signos.strip() == hace_voidc.construye().signos()
propio = voidc.de_signos(signos)
print(f"voidc.signos: {len(propio)} nodos FORMA=3, autor calza")

# 2. Bootstrap: la partera compila voidc una sola vez.
voidc_bin = os.path.join(EJ, "voidc")
r = corre([sys.executable, os.path.join(RAIZ, "src/voidc.py"),
           os.path.join(EJ, "voidc.signos"), "-o", voidc_bin])
print(r.stdout.strip(), os.path.getsize(voidc_bin), "bytes")

# 3. Programas v5 compilados por voidc-en-void, salida exacta.
esperado = {"fib": "75025", "primos": "664579",
            "iam-general": "1979259\n9898183943636"}
for nombre, salida in esperado.items():
    nodes = voidc.de_signos(open(os.path.join(
        EJ, nombre + ".signos"), encoding="utf-8").read())
    ruta = compila_con(voidc_bin, nombre, nodes)
    t = time.perf_counter()
    out = corre([ruta]).stdout.strip()
    ms = (time.perf_counter() - t) * 1000
    assert out == salida, (nombre, out)
    partera = os.path.join(EJ, nombre)
    print(f"  {nombre} exacto {out.splitlines()} {ms:.1f} ms, "
          f"voidc {os.path.getsize(ruta)} B vs partera "
          f"{os.path.getsize(partera)} B (sin fusion de constantes)")

# lector y emisor: READFILE/WRITEFILE emitidos por voidc tambien.
nodes = voidc.de_signos(open(os.path.join(EJ, "lector.signos"),
                             encoding="utf-8").read())
ruta = compila_con(voidc_bin, "lector", nodes)
datos = bytes(range(256)) * 400
open("/tmp/void-v6-datos.bin", "wb").write(datos)
out = corre([ruta, "/tmp/void-v6-datos.bin"]).stdout.strip()
assert out.splitlines() == [str(len(datos)), str(sum(datos))], out
print("  lector exacto", out.splitlines())
nodes = voidc.de_signos(open(os.path.join(EJ, "emisor.signos"),
                             encoding="utf-8").read())
ruta = compila_con(voidc_bin, "emisor", nodes)
hijo = "/tmp/void-v6-hola"
assert corre([ruta, hijo]).stdout.strip() == "169"
os.chmod(hijo, 0o755)
assert corre([hijo]).stdout.strip() == "hola desde void"
print("  emisor exacto: ELF hijo corre")

# 4. Cobertura de ops que fib/primos no tocan.
class P:
    def __init__(self):
        self.nodes = [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0),
                      (O["ARENA"], 0, 0)]
        self.labels = {}
    def lab(self, n):
        return self.labels.setdefault(n, len(self.labels) + 1)
    def n(self, op, a=0, b=0):
        self.nodes.append((O[op], a, b)); return self
    def const(self, r, v): return self.n("CONST", r, v)
    def binop(self, op, x, y):
        return self.const(0, x).const(1, y).n(op, 0, 1).n("PRINT", 0)
    def et(self, n): return self.n("LABEL", self.lab(n))
    def salta(self, op, n): return self.n(op, self.lab(n))

p = P()
p.binop("DIV", 100, 7).binop("MOD", 100, 7)
p.binop("AND", 0xF0, 0x3C).binop("OR", 0xF0, 0x3C).binop("XOR", 0xF0, 0x3C)
p.binop("SHL", 3, 4).binop("SHR", 48, 2).binop("SUB", 5, 9)
p.const(7, 64).n("ALLOC", 0, 7).const(1, 123456789)
p.n("STORE64", 0, 1).n("LOAD64", 2, 0).n("PRINT", 2)
p.n("MOV", 3, 0).const(4, 8).n("ADD", 3, 4).const(1, 65)
p.n("STORE8", 3, 1).n("LOAD8", 2, 3).n("PRINT", 2)
p.const(0, 5).const(1, 5).n("CMP", 0, 1).salta("JEQ", "a")
p.const(0, 999).n("PRINT", 0)
p.et("a").const(0, 111).n("PRINT", 0)
p.const(0, 5).const(1, 6).n("CMP", 0, 1).salta("JNE", "b")
p.const(0, 999).n("PRINT", 0)
p.et("b").const(0, 0).n("JZ", 0, p.lab("c"))
p.const(0, 999).n("PRINT", 0)
p.et("c").const(0, 7).n("JNZ", 0, p.lab("d"))
p.const(0, 999).n("PRINT", 0)
p.et("d").const(0, 222).n("PRINT", 0).const(1, 0).n("EXIT", 1)
ruta = compila_con(voidc_bin, "ops", voidc.con_huella(p.nodes))
out = corre([ruta]).stdout.strip().splitlines()
assert out == ["14", "2", "48", "252", "204", "48", "12",
               str((5 - 9) % (1 << 64)), "123456789", "65",
               "111", "222"], out
print("  ops DIV/MOD/AND/OR/XOR/SHL/SHR/SUB/memoria/ramas exactas")

# 5. Logica dura en void: huella alterada y efectos sin llave no
# compilan, y el archivo queda intacto.
def no_compila(nombre, nodes, crudo=None):
    ruta = f"/tmp/void-v6-{nombre}"
    open(ruta, "wb").write(crudo if crudo is not None
                           else voidc.encode(voidc.con_huella(nodes)))
    os.chmod(ruta, 0o755)
    antes = open(ruta, "rb").read()
    r = corre([voidc_bin, ruta], ok=False)
    assert r.returncode != 0, nombre
    assert open(ruta, "rb").read() == antes, nombre
    print(f"no compila en void: {nombre} (exit {r.returncode}, intacto)")

fib = voidc.de_signos(open(os.path.join(EJ, "fib.signos"),
                           encoding="utf-8").read())
malo = bytearray(voidc.encode(fib)); malo[10] ^= 1
no_compila("huella-alterada", None, bytes(malo))
no_compila("imprimir-sin-registro",
           [(O["FORMA"], 3, 0), (O["CONST"], 0, 1), (O["PRINT"], 0, 0),
            (O["CONST"], 1, 0), (O["EXIT"], 1, 0)])
no_compila("escribir-sin-llave",
           [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0), (O["ARENA"], 0, 0),
            (O["CONST"], 0, 16), (O["ALLOC"], 1, 0), (O["CONST"], 2, 1),
            (O["WRITEFILE"], 1, 2), (O["CONST"], 3, 0), (O["EXIT"], 3, 0)])
no_compila("leer-sin-llave",
           [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0),
            (O["READFILE"], 0, 1), (O["CONST"], 2, 0), (O["EXIT"], 2, 0)])
no_compila("salto-fantasma",
           [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0), (O["JMP"], 99, 0),
            (O["CONST"], 0, 0), (O["EXIT"], 0, 0)])
no_compila("etiqueta-duplicada",
           [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0), (O["LABEL"], 1, 0),
            (O["LABEL"], 1, 0), (O["CONST"], 0, 0), (O["EXIT"], 0, 0)])
no_compila("registro-imposible",
           [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0), (O["CONST"], 8, 1),
            (O["CONST"], 0, 0), (O["EXIT"], 0, 0)])

# 6. Auto-hospedaje: voidc compila su propio grafo (gen1), gen1 se
# compila a si mismo (gen2) y calza byte a byte: punto fijo.
auto = os.path.join(EJ, "voidc-auto")
open(auto, "wb").write(voidc.encode(propio)); os.chmod(auto, 0o755)
r = corre([voidc_bin, auto])
print("gen1 voidc-auto:", r.stdout.strip().splitlines(),
      os.path.getsize(auto), "bytes sha256",
      hashlib.sha256(open(auto, "rb").read()).hexdigest()[:16])
gen2 = compila_con(auto, "voidc-gen2", propio)
assert open(auto, "rb").read() == open(gen2, "rb").read()
print("gen1 == gen2 byte a byte: auto-hospedaje en punto fijo")
for nombre, salida in esperado.items():
    nodes = voidc.de_signos(open(os.path.join(
        EJ, nombre + ".signos"), encoding="utf-8").read())
    ruta = compila_con(auto, nombre + "-auto", nodes)
    assert corre([ruta]).stdout.strip() == salida, nombre
print("voidc-auto compila fib/primos/iam exactos sin partera")
print("void v6 auto-hospedado verificado")
