#!/usr/bin/env python3
# Verifica void v7: optimizador dentro de voidc-en-void.
# Fusion de constante (ALU/CMP/MUL/MOV/SHL/SHR inmediatos) solo si el
# registro muere despues, y DIV/MOD por constante sin div (1,
# potencia de dos, magia Hacker Delight calculada en void).
# Sin emojis en codigo.
import os, subprocess, sys, time, statistics

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc, hace_voidc
O = voidc.OPS
EJ = os.path.join(RAIZ, "ejemplos")
M64 = (1 << 64) - 1

def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r

# Bootstrap partera una vez; despues todo lo compila voidc-en-void.
signos = open(os.path.join(EJ, "voidc.signos"), encoding="utf-8").read()
assert signos.strip() == hace_voidc.construye().signos()
propio = voidc.de_signos(signos)
voidc_bin = os.path.join(EJ, "voidc")
corre([sys.executable, os.path.join(RAIZ, "src/voidc.py"),
       os.path.join(EJ, "voidc.signos"), "-o", voidc_bin])
print(f"voidc.signos: {len(propio)} nodos, autor calza")

def compila(nombre, nodes, compilador=None):
    ruta = f"/tmp/void-v7-{nombre}"
    open(ruta, "wb").write(voidc.encode(voidc.con_huella(nodes)))
    os.chmod(ruta, 0o755)
    corre([compilador or voidc_bin, ruta])
    return ruta

class P:
    def __init__(self):
        self.nodes = [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0),
                      (O["ARENA"], 0, 0)]
        self.labels = {}
    def lab(self, n):
        return self.labels.setdefault(n, len(self.labels) + 1)
    def n(self, op, a=0, b=0):
        self.nodes.append((O[op], a, b)); return self
    def const(self, r, v): return self.n("CONST", r, v & M64)
    def et(self, n): return self.n("LABEL", self.lab(n))
    def fin(self):
        return self.const(7, 0).n("EXIT", 7).nodes

# 1. DIV/MOD magicos: divisores variados, dividendos borde.
p = P(); esperado = []
for d in (1, 2, 3, 7, 10, 16, 81, 101, 1000, 65537, 1000003,
          (1 << 30) + 7, (1 << 31) - 1):
    for x in (0, 1, d - 1, d, d + 1, 12345678901234567890, M64,
              M64 - 1, 88172645463325252):
        p.const(0, x).const(5, d).n("MOD", 0, 5).n("PRINT", 0)
        esperado.append(str(x % d))
        p.const(0, x).const(5, d).n("DIV", 0, 5).n("PRINT", 0)
        esperado.append(str(x // d))
ruta = compila("divmod", p.fin())
out = corre([ruta]).stdout.strip().splitlines()
assert out == esperado, (out, esperado)
print(f"DIV/MOD sin div exactos: {len(esperado)} casos borde")

# 2. Fusion inmediata: ALU/CMP/MUL/MOV/shift, negativos incluidos.
p = P(); esperado = []
casos = [("ADD", 100, 23), ("ADD", 100, -23), ("SUB", 100, 12345),
         ("AND", 0xF0F0, 0x3C), ("OR", 0xF0, 0x0F),
         ("XOR", 0xFF00, -1), ("MUL", 12345, 6789),
         ("MUL", 999, -7), ("SHL", 3, 40), ("SHR", 1 << 60, 33)]
for op, x, y in casos:
    p.const(0, x).const(5, y).n(op, 0, 5).n("PRINT", 0)
    r = (x + y if op == "ADD" else x - y if op == "SUB" else
         x & (y & M64) if op == "AND" else x | (y & M64)
         if op == "OR" else x ^ (y & M64) if op == "XOR" else
         x * y if op == "MUL" else x << y if op == "SHL"
         else x >> y)
    esperado.append(str(r & M64))
p.const(5, 0x123456789ABCDEF0).n("MOV", 0, 5).n("PRINT", 0)
esperado.append(str(0x123456789ABCDEF0))
p.const(0, 50).const(5, 81).n("CMP", 0, 5).n("JL", p.lab("menor"))
p.const(0, 999).n("PRINT", 0)
p.et("menor").const(0, 111).n("PRINT", 0)
esperado.append("111")
ruta = compila("fusion", p.fin())
out = corre([ruta]).stdout.strip().splitlines()
assert out == esperado, (out, esperado)
print("fusion inmediata exacta: ALU/MUL/MOV/shift/CMP, negativos")

# 3. Seguridad: constante viva despues NO se fusiona a ciegas.
# r5 se usa tras el ADD; si fusion borrara el CONST, PRINT daria mal.
p = P()
p.const(0, 10).const(5, 32).n("ADD", 0, 5).n("PRINT", 0)
p.n("PRINT", 5)
# Uso tras etiqueta: barrera, tampoco fusiona.
p.const(0, 1).const(5, 77).n("ADD", 0, 5).et("a").n("PRINT", 0)
p.n("PRINT", 5)
# Loop: la constante se repone cada vuelta y se usa dentro.
p.const(0, 0).const(1, 0)
p.et("loop").const(5, 3).n("ADD", 0, 5).n("ADD", 1, 5)
p.const(5, 1).n("ADD", 2, 5)
p.const(5, 5).n("CMP", 2, 5).n("JL", p.lab("loop"))
p.n("PRINT", 0).n("PRINT", 1).n("PRINT", 2)
ruta = compila("viva", p.fin())
out = corre([ruta]).stdout.strip().splitlines()
assert out == ["42", "32", "78", "77", "15", "15", "5"], out
print("constante viva/etiqueta/loop: sin fusion falsa, exacto")

# 4. IAM general compilado por voidc-en-void: exacto y medido.
nodes = voidc.de_signos(open(os.path.join(
    EJ, "iam-general.signos"), encoding="utf-8").read())
ruta = compila("iam", nodes[ :-1])
assert corre([ruta]).stdout.strip() == "1979259\n9898183943636"
ts = []
for _ in range(15):
    t = time.perf_counter()
    corre([ruta])
    ts.append((time.perf_counter() - t) * 1000)
print(f"IAM 10M voidc-en-void v7: {os.path.getsize(ruta)} B, "
      f"mediana {statistics.median(ts):.1f} ms (v6: 99.0 ms)")

# 5. Punto fijo: voidc se compila a si mismo byte a byte.
auto = os.path.join(EJ, "voidc-auto")
open(auto, "wb").write(voidc.encode(propio)); os.chmod(auto, 0o755)
corre([voidc_bin, auto])
gen2 = compila("gen2", propio[:-1], compilador=auto)
assert open(auto, "rb").read() == open(gen2, "rb").read()
print(f"punto fijo gen1==gen2: {os.path.getsize(auto)} B, "
      f"{len(propio)} nodos")
for nombre, salida in (("fib", "75025"), ("primos", "664579"),
                       ("iam-general", "1979259\n9898183943636")):
    n2 = voidc.de_signos(open(os.path.join(
        EJ, nombre + ".signos"), encoding="utf-8").read())
    r2 = compila(nombre + "-auto", n2[:-1], compilador=auto)
    assert corre([r2]).stdout.strip() == salida, nombre
print("voidc-auto compila fib/primos/iam exactos sin partera")
print("void v7 optimizador-en-void verificado")
