#!/usr/bin/env python3
# Prueba dura ARM64 void: semilla+cantidad+token por stdin, cadena por etapa,
# puerta de aprobacion simulada con veto/huella. Backend general
# extendido a 1024 instrucciones en signos (hace_arm_grande).
import os, subprocess

R = []
labels = {}
next_label = 1

def lab(name=None):
    global next_label
    if name is None:
        name = f"L{next_label}"
    if name not in labels:
        labels[name] = next_label
        next_label += 1
    return name

def e(op, a=0, b=0, c=0, d=0):
    R.append((op, a, b, c, d))

def mark(name):
    e(0, labels[name])

def const(reg, val):
    val &= (1 << 64) - 1
    chunks = [(val >> (16 * i)) & 0xFFFF for i in range(4)]
    if not any(chunks):
        e(1, reg, 0, 0); return
    first = True
    for i, ch in enumerate(chunks):
        if ch:
            e(1 if first else 2, reg, ch, i)
            first = False

def mov(dst, src): e(3, dst, src)
def add(dst, a, b): e(4, dst, a, b)
def sub(dst, a, b): e(5, dst, a, b)
def mul(dst, a, b): e(6, dst, a, b)
def addi(dst, a, imm): e(7, dst, a, imm)
def subi(dst, a, imm): e(8, dst, a, imm)
def cmp_reg(a, b): e(9, a, b)
def cmpi(a, imm): e(10, a, imm)
def b(name): e(11, labels[name])
def bcond(cond, name): e(12, cond, labels[name])
def bl(name): e(13, labels[name])
def ret(): e(14, 30)
def ldr(dst, base, off=0): e(15, dst, base, off)
def str_(src, base, off=0): e(16, src, base, off)
def ldrb(dst, base, off=0): e(17, dst, base, off)
def strb(src, base, off=0): e(18, src, base, off)
def udiv(dst, a, b_): e(19, dst, a, b_)
def msub(dst, a, b_, c): e(20, dst, a, b_, c)  # dst=c-a*b
def svc(): e(21)
def and_(dst, a, b_): e(22, dst, a, b_)
def eor(dst, a, b_): e(24, dst, a, b_)
def cbz(reg, name): e(26, reg, labels[name])
def cbnz(reg, name): e(27, reg, labels[name])

EQ, NE, GE, LT, GT, LE = 0, 1, 10, 11, 12, 13
PRINT = lab("PRINT"); GETMS = lab("GETMS"); CHAIN = lab("CHAIN")
PARSE = lab("PARSE"); BAD = lab("BAD")

def chain(reg):
    mov(2, reg); bl(CHAIN)

def print_chain(n):
    print_line(f"CH{n}=", 28)

def print_line(text, value_reg=None, value=None):
    raw = text.encode()
    assert len(raw) <= 8
    const(0, int.from_bytes(raw.ljust(8, b"\0"), "little"))
    const(1, len(raw))
    if value_reg is not None:
        mov(2, value_reg)
    else:
        const(2, value)
    bl(PRINT)

# ---- main: lee "semilla cantidad token" de stdin ----
# pila: 192 contador cadena, 200 semilla, 208 token,
# 216 IAM_N, 224 inicio ms, 232 cantidad, 256..383 buffer.
subi(31, 31, 512)
const(0, 0); addi(1, 31, 256); const(2, 128); const(8, 63); svc()
mov(21, 0); addi(20, 31, 256); const(22, 0)
cmpi(21, 0); bcond(LE, BAD)
bl(PARSE); cmpi(1, 0); bcond(EQ, BAD); str_(0, 31, 200)
bl(PARSE); cmpi(1, 0); bcond(EQ, BAD); str_(0, 31, 232)
bl(PARSE); cmpi(1, 0); bcond(EQ, BAD); str_(0, 31, 208)
bl(PARSE); cmpi(1, 0); bcond(NE, BAD)
cmp_reg(22, 21); bcond(NE, BAD)
# mmap 16 MiB
const(0, 0); const(1, 16 * 1024 * 1024); const(2, 3); const(3, 34)
const(4, (1<<64)-1); const(5, 0); const(8, 222); svc()
mov(19, 0)
cmpi(19, 0); bcond(LT, lab("EXIT1"))
bl(GETMS); str_(0, 31, 224)
const(28, 0xCBF29CE484222325); ldr(9, 31, 200); eor(28, 28, 9)
str_(31, 31, 192)
print_line("VOID_V=", value=3)
ldr(9, 31, 200); print_line("SEED=", 9)

# ---- IAM: 2M usuarios sinteticos ----
const(20, 0); const(21, 0); const(22, 0); const(23, 0)
ldr(24, 31, 200)
const(25, 6364136223846793005)
const(26, 1442695040888963407)
const(27, 2000000)
iam_loop = lab(); iam_next = lab(); iam_done = lab()
mark(iam_loop)
cmp_reg(20, 27); bcond(GE, iam_done)
mul(24, 24, 25); add(24, 24, 26)
const(9, 1 << 32); udiv(10, 24, 9)
const(11, 101); udiv(12, 10, 11); msub(10, 12, 11, 10)  # riesgo
cmpi(10, 80); bcond(LE, iam_next)
const(9, 65536); udiv(10, 24, 9); const(11, 1); and_(10, 10, 11)
cbnz(10, iam_next)  # activo=1 fuera
const(11, 5000000); add(10, 20, 11)  # id
const(13, 8); mul(12, 21, 13); add(12, 19, 12); str_(10, 12)
addi(21, 21, 1); add(22, 22, 10); eor(23, 23, 10)
mark(iam_next); addi(20, 20, 1); b(iam_loop)
mark(iam_done)
str_(21, 31, 216)
print_line("IAM_N=", 21)
print_line("IAM_SUM=", 22)
print_line("IAM_XOR=", 23)
chain(21); chain(22); chain(23); print_chain(1)

# ---- radix sort 3 pasadas byte sobre ids filtrados ----
mov(20, 19)                      # src
const(9, 2 * 1024 * 1024); add(22, 19, 9)   # dst
const(23, 1)                     # divisor
const(24, 0)                     # pasada
const(9, 8 * 1024 * 1024); add(25, 19, 9)   # conteos
pass_loop = lab(); pass_done = lab()
mark(pass_loop)
cmpi(24, 3); bcond(GE, pass_done)
# cero conteos
const(26, 0); z_loop = lab(); z_done = lab()
mark(z_loop); cmpi(26, 256); bcond(GE, z_done)
const(13, 8); mul(12, 26, 13); add(12, 25, 12); str_(31, 12)
addi(26, 26, 1); b(z_loop)
mark(z_done)
# contar
const(26, 0); c_loop = lab(); c_done = lab()
mark(c_loop); cmp_reg(26, 21); bcond(GE, c_done)
const(13, 8); mul(12, 26, 13); add(12, 20, 12); ldr(27, 12)
udiv(9, 27, 23); const(10, 255); and_(9, 9, 10)
const(13, 8); mul(11, 9, 13); add(11, 25, 11)
ldr(12, 11); addi(12, 12, 1); str_(12, 11)
addi(26, 26, 1); b(c_loop)
mark(c_done)
# prefijo
const(26, 0); const(27, 0); p_loop = lab(); p_done = lab()
mark(p_loop); cmpi(26, 256); bcond(GE, p_done)
const(13, 8); mul(11, 26, 13); add(11, 25, 11)
ldr(9, 11); str_(27, 11); add(27, 27, 9)
addi(26, 26, 1); b(p_loop)
mark(p_done)
# dispersar
const(26, 0); s_loop = lab(); s_done = lab()
mark(s_loop); cmp_reg(26, 21); bcond(GE, s_done)
const(13, 8); mul(12, 26, 13); add(12, 20, 12); ldr(27, 12)
udiv(9, 27, 23); const(10, 255); and_(9, 9, 10)
const(13, 8); mul(11, 9, 13); add(11, 25, 11)
ldr(12, 11); addi(13, 12, 1); str_(13, 11)
const(13, 8); mul(14, 12, 13); add(14, 22, 14); str_(27, 14)
addi(26, 26, 1); b(s_loop)
mark(s_done)
mov(26, 20); mov(20, 22); mov(22, 26)  # swap src/dst
const(9, 256); mul(23, 23, 9)
addi(24, 24, 1); b(pass_loop)
mark(pass_done)

# verificar orden + suma ponderada
const(22, 0); const(23, 0); const(24, 0); const(25, 0)
v_loop = lab(); v_done = lab(); v_ok = lab()
mark(v_loop); cmp_reg(22, 21); bcond(GE, v_done)
const(13, 8); mul(12, 22, 13); add(12, 20, 12); ldr(26, 12)
cmp_reg(23, 26); bcond(LE, v_ok); addi(24, 24, 1)
mark(v_ok); mov(23, 26)
addi(27, 22, 1); mul(27, 26, 27); add(25, 25, 27)
addi(22, 22, 1); b(v_loop)
mark(v_done)
print_line("SORTBAD=", 24)
print_line("SORT_W=", 25)
chain(24); chain(25); print_chain(2)

# ---- hash: insertar y buscar ids ordenados ----
const(9, 4 * 1024 * 1024); add(26, 19, 9)  # tabla
const(27, 524287)                          # mascara
const(22, 0); const(23, 0)                 # idx, colisiones
h_loop = lab(); h_done = lab(); h_probe = lab(); h_store = lab()
mark(h_loop); cmp_reg(22, 21); bcond(GE, h_done)
const(13, 8); mul(12, 22, 13); add(12, 20, 12); ldr(24, 12)
const(9, 2654435761); mul(25, 24, 9); and_(25, 25, 27)
mark(h_probe)
const(13, 8); mul(11, 25, 13); add(11, 26, 11); ldr(10, 11)
cbz(10, h_store)
addi(23, 23, 1); addi(25, 25, 1); and_(25, 25, 27); b(h_probe)
mark(h_store); str_(24, 11)
addi(22, 22, 1); b(h_loop)
mark(h_done)
const(22, 0); const(24, 0); const(25, 0)  # idx, hallados, sondeos
hs_loop = lab(); hs_done = lab(); hs_probe = lab(); hs_found = lab()
mark(hs_loop); cmp_reg(22, 21); bcond(GE, hs_done)
const(13, 8); mul(12, 22, 13); add(12, 20, 12); ldr(9, 12)
const(13, 2654435761); mul(10, 9, 13); and_(10, 10, 27)
mark(hs_probe)
addi(25, 25, 1)
const(13, 8); mul(11, 10, 13); add(11, 26, 11); ldr(12, 11)
cmp_reg(12, 9); bcond(EQ, hs_found)
addi(10, 10, 1); and_(10, 10, 27); b(hs_probe)
mark(hs_found); addi(24, 24, 1)
addi(22, 22, 1); b(hs_loop)
mark(hs_done)
print_line("HASHCOL=", 23)
print_line("HASH_OK=", 24)
print_line("HASH_PR=", 25)
chain(23); chain(24); chain(25); print_chain(3)

# ---- FNV-1a 64 por palabra sobre ids ----
const(22, 0); const(23, 0xCBF29CE484222325); const(25, 1099511628211)
f_loop = lab(); f_done = lab()
mark(f_loop); cmp_reg(22, 21); bcond(GE, f_done)
const(13, 8); mul(12, 22, 13); add(12, 20, 12); ldr(24, 12)
eor(23, 23, 24); mul(23, 23, 25)
addi(22, 22, 1); b(f_loop)
mark(f_done)
print_line("FNV=", 23)
chain(23); print_chain(4)

# ---- matriz 128x128 ----
const(20, 0); const(23, 0)
mi = lab(); mi_done = lab(); mj = lab(); mj_done = lab()
mk = lab(); mk_done = lab(); a_ok = lab(); b_ok = lab()
mark(mi); cmpi(20, 128); bcond(GE, mi_done)
const(21, 0)
mark(mj); cmpi(21, 128); bcond(GE, mj_done)
const(9, 31); mul(24, 20, 9); const(10, 97); udiv(11, 24, 10); msub(24, 11, 10, 24)
const(9, 29); mul(25, 21, 9); const(10, 89); udiv(11, 25, 10); msub(25, 11, 10, 25)
const(26, 0); const(22, 0)
mark(mk); cmpi(22, 128); bcond(GE, mk_done)
mul(9, 24, 25); add(26, 26, 9)
addi(24, 24, 17); cmpi(24, 97); bcond(LT, a_ok); subi(24, 24, 97)
mark(a_ok)
addi(25, 25, 13); cmpi(25, 89); bcond(LT, b_ok); subi(25, 25, 89)
mark(b_ok)
addi(22, 22, 1); b(mk)
mark(mk_done)
add(23, 23, 26)
addi(21, 21, 1); b(mj)
mark(mj_done)
addi(20, 20, 1); b(mi)
mark(mi_done)
print_line("MAT_SUM=", 23)
chain(23); print_chain(5)

# ---- criba de primos hasta 1,000,000 ----
const(9, 9 * 1024 * 1024); add(22, 19, 9)
const(20, 2)
si = lab(); si_done = lab(); si_next = lab(); sm = lab(); sm_done = lab()
mark(si); cmpi(20, 1000); bcond(GE, si_done)
add(12, 22, 20); ldrb(25, 12); cbnz(25, si_next)
mul(21, 20, 20)
mark(sm); const(9, 1000000); cmp_reg(21, 9); bcond(GE, sm_done)
add(12, 22, 21); const(25, 1); strb(25, 12)
add(21, 21, 20); b(sm)
mark(sm_done)
mark(si_next); addi(20, 20, 1); b(si)
mark(si_done)
const(20, 2); const(23, 0); const(24, 0)
sc = lab(); sc_done = lab(); sc_next = lab()
mark(sc); const(9, 1000000); cmp_reg(20, 9); bcond(GE, sc_done)
add(12, 22, 20); ldrb(25, 12); cbnz(25, sc_next)
addi(23, 23, 1); add(24, 24, 20)
mark(sc_next); addi(20, 20, 1); b(sc)
mark(sc_done)
print_line("PRIME_N=", 23)
print_line("PRIME_S=", 24)
chain(23); chain(24); print_chain(6)

# ---- puerta de aprobacion simulada, ligada a la operacion ----
# La cantidad pedida se mezcla en la cadena (contador 13) antes
# de derivar NEED: el token vale solo pa' esta semilla, estas
# etapas y esta cantidad exacta. Token de otra cantidad u otra
# semilla veta. Cantidad 0 o mayor que IAM_N veta aunque el
# token calce (OPBAD=1). Con token exacto y cantidad valida:
# accion simulada EXEC=cantidad y huella mezclando IAM_N.
ldr(2, 31, 232); bl(CHAIN)
const(9, 900000); udiv(10, 28, 9); msub(20, 10, 9, 28)
const(9, 100000); add(20, 20, 9)
ldr(9, 31, 232); print_line("OPQ=", 9)
print_line("NEED=", 20)
const(21, 0)
ldr(22, 31, 232); cmpi(22, 0); bcond(NE, lab("OPQ_POS"))
const(21, 1)
mark("OPQ_POS")
ldr(23, 31, 216); cmp_reg(22, 23); bcond(LE, lab("OPQ_OK"))
const(21, 1)
mark("OPQ_OK")
print_line("OPBAD=", 21)
cbnz(21, lab("VETO"))
ldr(21, 31, 208); cmp_reg(21, 20); bcond(NE, lab("VETO"))
print_line("VETO=", value=0)
print_line("ACT=", value=1)
ldr(9, 31, 232); print_line("EXEC=", 9)
ldr(2, 31, 216); bl(CHAIN)
print_line("FOOT=", 28)
b(lab("DONE"))
mark("VETO")
print_line("VETO=", value=1)
print_line("ACT=", value=0)
print_line("EXEC=", value=0)
print_line("FOOT=", value=0)
mark("DONE")

# tiempo total
bl(GETMS); ldr(9, 31, 224); sub(2, 0, 9)
raw = b"TIME_MS="
const(0, int.from_bytes(raw.ljust(8, b"\0"), "little")); const(1, len(raw)); bl(PRINT)
const(0, 0); const(8, 93); svc()

mark(BAD); print_line("BAD=", value=1)
const(0, 2); const(8, 93); svc()
mark("EXIT1"); const(0, 1); const(8, 93); svc()

# ---- cadena: x2 valor; contador de etapa en pila+192 ----
mark(CHAIN)
ldr(9, 31, 192); addi(9, 9, 1); str_(9, 31, 192)
const(10, 0x9E3779B97F4A7C15); mul(9, 9, 10); add(2, 2, 9)
eor(28, 28, 2); const(9, 1099511628211); mul(28, 28, 9)
ret()

# ---- parse u64: x20 buffer, x21 len, x22 idx -> x0 valor, x1 digitos ----
mark(PARSE)
ps_skip = lab(); ps_digits = lab(); ps_loop = lab(); ps_ret = lab()
mark(ps_skip)
cmp_reg(22, 21); bcond(GE, ps_digits)
add(12, 20, 22); ldrb(9, 12)
cmpi(9, 32); bcond(EQ, lab("PS_INC"))
cmpi(9, 10); bcond(NE, ps_digits)
mark("PS_INC"); addi(22, 22, 1); b(ps_skip)
mark(ps_digits); const(0, 0); const(1, 0)
mark(ps_loop)
cmp_reg(22, 21); bcond(GE, ps_ret)
add(12, 20, 22); ldrb(9, 12)
cmpi(9, 48); bcond(LT, ps_ret)
cmpi(9, 57); bcond(GT, ps_ret)
subi(9, 9, 48); const(13, 10); mul(0, 0, 13); add(0, 0, 9)
addi(1, 1, 1); addi(22, 22, 1); b(ps_loop)
mark(ps_ret); ret()

# ---- print etiqueta+u64+newline: x0 packed, x1 len, x2 valor ----
mark(PRINT)
mov(9, 2); mov(10, 1); str_(0, 31, 0)
const(0, 1); addi(1, 31, 0); mov(2, 10); const(8, 64); svc()
addi(11, 31, 96); addi(12, 31, 96)
subi(11, 11, 1); const(14, 10); strb(14, 11)
pr_loop = lab()
mark(pr_loop)
const(13, 10); udiv(14, 9, 13); msub(15, 14, 13, 9)
addi(15, 15, 48); subi(11, 11, 1); strb(15, 11)
mov(9, 14); cbnz(9, pr_loop)
const(0, 1); mov(1, 11); sub(2, 12, 11); const(8, 64); svc()
ret()

# ---- clock_gettime monotonic -> ms en x0 ----
mark(GETMS)
const(0, 1); addi(1, 31, 128); const(8, 113); svc()
ldr(9, 31, 128); ldr(10, 31, 136)
const(11, 1000); mul(9, 9, 11)
const(12, 1000000); udiv(10, 10, 12)
add(0, 9, 10); ret()

insns = [r for r in R if r[0] != 0]
print("instrucciones ARM64:", len(insns))
assert len(insns) <= 1024, len(insns)

here = os.path.dirname(os.path.abspath(__file__))
cfg = ("VOID-ARM64-GEN-1\nvoid-prueba-dura-arm64\n"
       + "\n".join(" ".join(map(str, r)) for r in R) + "\n")
open(os.path.join(here, "prueba-dura.cfg"), "w").write(cfg)

# backend general extendido (1024 insns) generado en signos,
# compilado signos->grafo->voidc-auto, emite el ELF con void.
import sys
sys.path.insert(0, here)
import hace_arm_grande
open(os.path.join(here, "arm64-general-grande.signos"), "w").write(
    hace_arm_grande.construye_general().signos() + "\n")
subprocess.run(["cp", os.path.join(here, "arm64-general-grande.signos"),
                os.path.join(here, "arm64-general-grande")], check=True)
subprocess.run([os.path.join(here, "..", "ejemplos", "signos"),
                os.path.join(here, "arm64-general-grande")], check=True)
subprocess.run([os.path.join(here, "..", "ejemplos", "voidc-auto"),
                os.path.join(here, "arm64-general-grande")], check=True)
os.chmod(os.path.join(here, "arm64-general-grande"), 0o755)
subprocess.run(["./arm64-general-grande", "prueba-dura.cfg"], cwd=here, check=True)
os.chmod(os.path.join(here, "void-prueba-dura-arm64"), 0o755)
print("binario:", os.path.getsize(os.path.join(here, "void-prueba-dura-arm64")), "bytes")
