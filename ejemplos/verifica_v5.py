#!/usr/bin/env python3
# Verifica void v5 general: programas nunca vistos por el compilador.
# fib recursivo, criba de primos, IAM 10M, lector de archivo y un
# programa void que emite un ELF ejecutable. Sin plantillas.
import os, struct, subprocess, sys, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc
O = voidc.OPS

class P:
    def __init__(self, *decls):
        self.nodes = [(O["FORMA"], 3, 0)] + [(O[d], 0, 0) for d in decls]
        self.labels = {}
    def lab(self, nombre):
        if nombre not in self.labels:
            self.labels[nombre] = len(self.labels) + 1
        return self.labels[nombre]
    def n(self, op, a=0, b=0):
        self.nodes.append((O[op], a, b)); return self
    def const(self, r, v): return self.n("CONST", r, v)
    def inc(self, r, scratch=7):
        return self.const(scratch, 1).n("ADD", r, scratch)
    def etiqueta(self, nombre): return self.n("LABEL", self.lab(nombre))
    def salto(self, op, nombre): return self.n(op, self.lab(nombre))
    def signos(self):
        return voidc.a_signos(voidc.con_huella(self.nodes))

def compila(nombre, prog):
    signos = os.path.join(RAIZ, "ejemplos", nombre + ".signos")
    binario = os.path.join(RAIZ, "ejemplos", nombre)
    open(signos, "w", encoding="utf-8").write(prog.signos() + "\n")
    r = subprocess.run([sys.executable, os.path.join(RAIZ, "src/voidc.py"),
                        signos, "-o", binario], capture_output=True, text=True)
    assert r.returncode == 0, (nombre, r.stdout, r.stderr)
    print(r.stdout.strip(), os.path.getsize(binario), "bytes")
    return binario

def corre(cmd, reps=1):
    tiempos, salida = [], None
    for _ in range(reps):
        t = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, text=True)
        tiempos.append((time.perf_counter() - t) * 1000)
        salida = r
    assert salida.returncode == 0, (cmd, salida.stdout, salida.stderr)
    return salida.stdout.strip(), sorted(tiempos)[len(tiempos) // 2]

def no_compila(nombre, prog):
    signos = "/tmp/void-malo.signos"
    open(signos, "w", encoding="utf-8").write(prog.signos() + "\n")
    r = subprocess.run([sys.executable, os.path.join(RAIZ, "src/voidc.py"),
                        signos, "-o", "/tmp/void-malo"],
                       capture_output=True, text=True)
    assert r.returncode != 0, nombre
    print("no compila:", nombre, "-", (r.stderr or r.stdout).strip().splitlines()[-1])

# --- fib recursivo: funciones, pila, ramas ---
p = P("REGISTRO")
p.const(0, 25).salto("CALL", "fib").n("PRINT", 0).const(7, 0).n("EXIT", 7)
p.etiqueta("fib").const(1, 2).n("CMP", 0, 1).salto("JB", "fin")
p.n("PUSH", 0).const(1, 1).n("SUB", 0, 1).salto("CALL", "fib")
p.n("MOV", 2, 0).n("POP", 0).n("PUSH", 2).const(1, 2).n("SUB", 0, 1)
p.salto("CALL", "fib").n("POP", 2).n("ADD", 0, 2)
p.etiqueta("fin").n("RET")
fib = compila("fib", p)
out, ms = corre([fib], reps=20)
assert out == "75025", out
print(f"fib(25)={out} void {ms:.2f} ms/proceso")

# --- criba de primos 10M: arena, memoria byte a byte, loops anidados ---
N = 10_000_000
p = P("REGISTRO", "ARENA")
p.const(7, N).n("ALLOC", 0, 7).const(1, 2).const(2, 0)
p.etiqueta("fuera").n("CMP", 1, 7).salto("JAE", "listo")
p.n("MOV", 4, 0).n("ADD", 4, 1).n("LOAD8", 3, 4).n("JNZ", 3, p.lab("sigue"))
p.inc(2, scratch=5).n("MOV", 6, 1).n("MUL", 6, 1)
p.etiqueta("marca").n("CMP", 6, 7).salto("JAE", "sigue")
p.n("MOV", 4, 0).n("ADD", 4, 6).const(5, 1).n("STORE8", 4, 5)
p.n("ADD", 6, 1).salto("JMP", "marca")
p.etiqueta("sigue").inc(1, scratch=5).salto("JMP", "fuera")
p.etiqueta("listo").n("PRINT", 2).const(5, 0).n("EXIT", 5)
primos = compila("primos", p)
out, ms_void = corre([primos], reps=5)
assert out == "664579", out
print(f"primos<10M={out} void {ms_void:.1f} ms")

# rival Python idiomatico (bytearray, marcado en C por slices)
t = time.perf_counter()
criba = bytearray(b"\x01") * N
criba[0:2] = b"\x00\x00"
for i in range(2, int(N ** 0.5) + 1):
    if criba[i]:
        criba[i*i:N:i] = b"\x00" * len(criba[i*i:N:i])
cuenta_py = sum(criba)
ms_py = (time.perf_counter() - t) * 1000
assert cuenta_py == 664579
print(f"primos python bytearray {ms_py:.1f} ms, void {ms_py/ms_void:.1f}x")

# --- IAM general 10M: aritmetica 64 bits, xor/shift/mod, conteo ---
p = P("REGISTRO")
p.const(6, N).const(0, 0).const(1, 0).const(2, 0).const(3, 88172645463325252)
p.etiqueta("loop")
p.const(5, 6364136223846793005).n("MUL", 3, 5)
p.const(5, 1442695040888963407).n("ADD", 3, 5)
p.n("MOV", 4, 3).const(5, 33).n("SHR", 4, 5).n("XOR", 3, 4)
p.n("MOV", 4, 3).const(5, 101).n("MOD", 4, 5)
p.const(5, 81).n("CMP", 4, 5).salto("JL", "salta")
p.inc(1, scratch=5).n("ADD", 2, 0)
p.etiqueta("salta").inc(0, scratch=5).n("CMP", 0, 6).salto("JL", "loop")
p.n("PRINT", 1).n("PRINT", 2).const(5, 0).n("EXIT", 5)
iam = compila("iam-general", p)
out, ms_void = corre([iam], reps=5)
print(f"iam void {out.splitlines()} {ms_void:.1f} ms")

t = time.perf_counter()
x, cuenta, suma, mascara = 88172645463325252, 0, 0, (1 << 64) - 1
for i in range(N):
    x = (x * 6364136223846793005 + 1442695040888963407) & mascara
    x ^= x >> 33
    if x % 101 >= 81:
        cuenta += 1; suma += i
ms_py = (time.perf_counter() - t) * 1000
assert out.splitlines() == [str(cuenta), str(suma)], (out, cuenta, suma)
print(f"iam python {ms_py:.1f} ms, void {ms_py/ms_void:.1f}x, exacto")

# rival C mismo algoritmo
fuente = "/tmp/iam.c"
open(fuente, "w").write("""
#include <stdio.h>
#include <stdint.h>
int main(void){uint64_t x=88172645463325252ULL,c=0,s=0;
for(uint64_t i=0;i<10000000ULL;i++){x=x*6364136223846793005ULL+1442695040888963407ULL;
x^=x>>33; if(x%101>=81){c++;s+=i;}}
printf("%llu\\n%llu\\n",(unsigned long long)c,(unsigned long long)s);}
""")
subprocess.run(["gcc", "-O2", fuente, "-o", "/tmp/iam-c"], check=True)
out_c, ms_c = corre(["/tmp/iam-c"], reps=5)
assert out_c == out
print(f"iam C -O2 {ms_c:.1f} ms, void/C {ms_c/ms_void:.2f}x")

# --- lector: archivo real con llave disco.leer, suma de bytes ---
p = P("REGISTRO", "LLAVE_DISCO_LEER")
p.n("READFILE", 0, 1).const(2, 0).const(3, 0)
p.etiqueta("lee").n("CMP", 2, 1).salto("JAE", "fin")
p.n("MOV", 4, 0).n("ADD", 4, 2).n("LOAD8", 5, 4).n("ADD", 3, 5)
p.inc(2, scratch=6).salto("JMP", "lee")
p.etiqueta("fin").n("PRINT", 1).n("PRINT", 3).const(6, 0).n("EXIT", 6)
lector = compila("lector", p)
datos = bytes(range(256)) * 400
open("/tmp/void-datos.bin", "wb").write(datos)
out, _ = corre([lector, "/tmp/void-datos.bin"])
assert out.splitlines() == [str(len(datos)), str(sum(datos))], out
print("lector exacto:", out.splitlines())

# --- emisor: un programa void escribe un ELF que corre ---
mensaje = b"hola desde void\n"
codigo = (b"\xb8\x01\x00\x00\x00\xbf\x01\x00\x00\x00"
          b"\x48\x8d\x35\x10\x00\x00\x00"
          b"\xba" + struct.pack("<i", len(mensaje)) + b"\x0f\x05"
          b"\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05" + mensaje)
objetivo = voidc.elf(codigo)
p = P("REGISTRO", "ARENA", "LLAVE_DISCO_ESCRIBIR")
p.const(0, 4096).n("ALLOC", 1, 0).n("MOV", 2, 1)
for byte in objetivo:
    p.const(3, byte).n("STORE8", 2, 3).inc(2, scratch=4)
p.const(0, len(objetivo)).n("WRITEFILE", 1, 0).n("PRINT", 0)
p.const(4, 0).n("EXIT", 4)
emisor = compila("emisor", p)
hijo = os.path.join(RAIZ, "ejemplos", "hola-desde-void")
out, _ = corre([emisor, hijo])
assert out == str(len(objetivo)), out
os.chmod(hijo, 0o755)
out, _ = corre([hijo])
assert out == "hola desde void", out
print(f"void emitio ELF de {len(objetivo)} bytes y corrio: {out}")

# --- logica dura: efectos sin llave y grafos imposibles no compilan ---
p = P(); p.const(0, 1).n("PRINT", 0).const(1, 0).n("EXIT", 1)
no_compila("imprimir sin registro", p)
p = P("ARENA"); p.const(0, 16).n("ALLOC", 1, 0).const(2, 1)
p.n("WRITEFILE", 1, 2).const(3, 0).n("EXIT", 3)
no_compila("escribir sin llave disco.escribir", p)
p = P("REGISTRO", "SIN_DISCO", "LLAVE_DISCO_LEER")
p.n("READFILE", 0, 1).const(2, 0).n("EXIT", 2)
no_compila("sin disco pero lee archivo", p)
p = P("REGISTRO"); p.salto("JMP", "fantasma").const(0, 0).n("EXIT", 0)
no_compila("salto a etiqueta inexistente", p)
p = P("REGISTRO"); p.const(8, 1).const(0, 0).n("EXIT", 0)
no_compila("registro 8 imposible", p)
p = P("REGISTRO"); p.etiqueta("x").etiqueta("x").const(0, 0).n("EXIT", 0)
no_compila("etiqueta duplicada", p)
# huella alterada
p = P("REGISTRO"); p.const(0, 7).n("PRINT", 0).const(1, 0).n("EXIT", 1)
signos = p.signos()
malo = signos[:-1] + ("0" if signos[-1] != "0" else "1")
open("/tmp/void-malo.signos", "w", encoding="utf-8").write(malo + "\n")
r = subprocess.run([sys.executable, os.path.join(RAIZ, "src/voidc.py"),
                    "/tmp/void-malo.signos", "-o", "/tmp/void-malo"],
                   capture_output=True, text=True)
assert r.returncode != 0
print("no compila: huella alterada")
print("void v5 general verificado")
