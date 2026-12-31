#!/usr/bin/env python3
# Verifica void v8: LICM + live_out CFG + if-conversion dentro de
# voidc-en-void. IAM 10M compilado por void debe quedar en la zona
# de la partera (38 ms), no en los 79 ms de v7.
# Sin emojis en codigo.
import os, subprocess, sys, time, statistics

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc, hace_voidc
O = voidc.OPS
EJ = os.path.join(RAIZ, "ejemplos")
M64 = (1 << 64) - 1
BIG = 6364136223846793005
BIG2 = 1442695040888963407

def corre(cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r

signos = open(os.path.join(EJ, "voidc.signos"), encoding="utf-8").read()
assert signos.strip() == hace_voidc.construye().signos()
propio = voidc.de_signos(signos)
voidc_bin = os.path.join(EJ, "voidc")
corre([sys.executable, os.path.join(RAIZ, "src/voidc.py"),
       os.path.join(EJ, "voidc.signos"), "-o", voidc_bin])
print(f"voidc.signos: {len(propio)} nodos, autor calza")

def compila(nombre, nodes, compilador=None):
    ruta = f"/tmp/void-v8-{nombre}"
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

def salida(nombre, p):
    return corre([compila(nombre, p.fin())]).stdout.strip().splitlines()

# 1. LICM: mul/add grandes + MOD magia en loop, exacto y con
# registros hoisteados en el binario (movabs r11/rsi/rdi).
p = P()
p.const(3, 88172645463325252).const(0, 0).const(1, 0).const(6, 100000)
p.et("loop")
p.const(5, BIG).n("MUL", 3, 5)
p.const(5, BIG2).n("ADD", 3, 5)
p.n("MOV", 4, 3).const(5, 101).n("MOD", 4, 5)
p.const(5, 81).n("CMP", 4, 5).n("JL", p.lab("no"))
p.const(5, 1).n("ADD", 1, 5)
p.et("no")
p.const(5, 1).n("ADD", 0, 5)
p.n("CMP", 0, 6).n("JL", p.lab("loop"))
p.n("PRINT", 1).n("PRINT", 3)
x, cuenta = 88172645463325252, 0
for _ in range(100000):
    x = (x * BIG + BIG2) & M64
    if x % 101 >= 81:
        cuenta += 1
ruta = compila("licm", p.fin())
assert corre([ruta]).stdout.strip().splitlines() == [str(cuenta), str(x)]
binario = open(ruta, "rb").read()
assert b"\x49\xbb" in binario and b"\x48\xbe" in binario \
    and b"\x48\xbf" in binario, "sin registros hoisteados"
assert b"\x0f\x4c" in binario or b"\x0f\x4d" in binario, "sin cmov"
print("LICM+ifconv en loop: exacto, movabs r11/rsi/rdi y cmov")

# 2. Entrada externa a la cabeza: sin hoist, resultado correcto.
p = P()
p.const(2, 0).const(3, 0).n("JMP", p.lab("loop"))
p.et("loop")
p.const(5, BIG).n("ADD", 2, 5)
p.const(5, 1).n("ADD", 3, 5)
p.const(5, 3).n("CMP", 3, 5).n("JL", p.lab("loop"))
p.n("PRINT", 2)
assert salida("externa", p) == [str((3 * BIG) & M64)]
print("entrada externa a cabeza: sin hoist falso, exacto")

# 3. Pisador PRINT dentro del loop y constante viva tras consumo.
p = P()
p.const(2, 0).const(3, 0)
p.et("loop")
p.const(5, BIG).n("ADD", 2, 5).n("PRINT", 2)
p.const(5, 1).n("ADD", 3, 5)
p.const(5, 2).n("CMP", 3, 5).n("JL", p.lab("loop"))
assert salida("pisador", p) == [str(BIG), str((2 * BIG) & M64)]
p = P()
p.const(2, 0).const(4, 0).const(3, 0)
p.et("loop")
p.const(5, BIG).n("ADD", 2, 5).n("ADD", 4, 5)
p.const(5, 1).n("ADD", 3, 5)
p.const(5, 2).n("CMP", 3, 5).n("JL", p.lab("loop"))
p.n("PRINT", 2).n("PRINT", 4)
assert salida("viva", p) == [str((2 * BIG) & M64)] * 2
print("pisador y constante viva: sin hoist falso, exacto")

# 4. DIV/MOD hoisteados con magias distintas, exacto en loop.
p = P(); esperado = []
for d in (7, 101, 5, 10):
    p.const(0, 12345678901234567890).const(3, 0)
    p.et(f"l{d}")
    p.n("MOV", 1, 0).const(5, d).n("MOD", 1, 5).n("PRINT", 1)
    p.n("MOV", 1, 0).const(5, d).n("DIV", 1, 5).n("PRINT", 1)
    p.const(5, 1).n("ADD", 3, 5)
    p.const(5, 2).n("CMP", 3, 5).n("JL", p.lab(f"l{d}"))
    esperado += [str(12345678901234567890 % d),
                 str(12345678901234567890 // d)] * 2
assert salida("magia-loop", p) == esperado
print("DIV/MOD magia en loop: exacto")

# 5. If-conversion: bloque add_imm+add_reg+mov, verdadero y falso;
# base r5 (r13, disp8) y r4 (r12, SIB) en lea.
for valor, esperado_r1 in ((50, 10), (200, 12)):
    p = P()
    p.const(0, valor).const(1, 10).const(2, 1).const(4, 100)
    p.const(5, 81).n("CMP", 0, 5).n("JL", p.lab("no"))
    p.const(5, 1).n("ADD", 1, 5)          # add_imm
    p.n("ADD", 1, 2)                      # add_reg
    p.n("MOV", 3, 1)                      # mov
    p.et("no")
    p.const(5, 1).n("ADD", 4, 5)          # banderas muertas tras
    p.n("PRINT", 1).n("PRINT", 4)
    out = salida(f"ifconv{valor}", p)
    assert out[0] == str(esperado_r1) and out[1] == "101", out
p = P()
p.const(5, 7).const(4, 9).const(0, 1)
p.const(6, 10).n("CMP", 0, 6).n("JL", p.lab("no"))
p.n("ADD", 5, 5)                          # lea base r13
p.n("ADD", 4, 4)                          # lea base r12
p.et("no")
p.const(6, 1).n("ADD", 0, 6)
p.n("PRINT", 5).n("PRINT", 4)
assert salida("ifconv-lea", p) == ["7", "9"]
print("ifconv bloque/lea r12/r13: exacto verdadero y falso")

# 6. Banderas vivas tras etiqueta: semantica original intacta.
for valor in (5, 50):
    p = P()
    p.const(0, valor).const(1, 0)
    p.const(5, 10).n("CMP", 0, 5).n("JL", p.lab("no"))
    p.const(5, 1).n("ADD", 1, 5)
    p.et("no")
    p.n("JL", p.lab("menor"))              # lee banderas de antes
    p.const(1, 999)
    p.et("menor")
    p.n("PRINT", 1)
    # valor<10: salta bloque, banderas cmp -> menor, r1=0.
    # valor>=10: r1=1, banderas add (no menor) -> r1=999.
    assert salida(f"flags{valor}", p) == ["0" if valor < 10 else "999"]
print("banderas vivas tras etiqueta: sin ifconv falso, exacto")

# 7. IAM general compilado por voidc-en-void: exacto y medido.
nodes = voidc.de_signos(open(os.path.join(
    EJ, "iam-general.signos"), encoding="utf-8").read())
ruta = compila("iam", nodes[:-1])
assert corre([ruta]).stdout.strip() == "1979259\n9898183943636"
ts = []
for _ in range(15):
    t = time.perf_counter()
    corre([ruta])
    ts.append((time.perf_counter() - t) * 1000)
mediana = statistics.median(ts)
print(f"IAM 10M voidc-en-void v8: {os.path.getsize(ruta)} B, "
      f"mediana {mediana:.1f} ms (v7: 79.0 ms, partera: 38.4 ms)")
assert mediana < 60, mediana

# 8. Punto fijo y auto-compila ejemplos sin partera.
auto = os.path.join(EJ, "voidc-auto")
open(auto, "wb").write(voidc.encode(propio)); os.chmod(auto, 0o755)
corre([voidc_bin, auto])
gen2 = compila("gen2", propio[:-1], compilador=auto)
assert open(auto, "rb").read() == open(gen2, "rb").read()
print(f"punto fijo gen1==gen2: {os.path.getsize(auto)} B, "
      f"{len(propio)} nodos")
for nombre, salida_esp in (("fib", "75025"), ("primos", "664579"),
                           ("iam-general",
                            "1979259\n9898183943636")):
    n2 = voidc.de_signos(open(os.path.join(
        EJ, nombre + ".signos"), encoding="utf-8").read())
    r2 = compila(nombre + "-auto", n2[:-1], compilador=auto)
    assert corre([r2]).stdout.strip() == salida_esp, nombre
print("voidc-auto compila fib/primos/iam exactos sin partera")
print("void v8 LICM+live+ifconv-en-void verificado")
