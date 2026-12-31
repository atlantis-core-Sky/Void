#!/usr/bin/env python3
# void v100 GPU en signos, sin op nuevo: eco/gpu-ptx
# es el backend GPU de void. Lee la especificacion
# de kernel de argv[1] solo con llave disco.leer
# (READFILE), la valida entera y emite PTX de
# NVIDIA (sm_80) determinista en kernel.ptx en el
# cwd con llave archivo.escribir confinada. Sin
# red ni azar (SIN_RED_ENVIAR y SIN_AZAR
# declaradas); sin las dos llaves no compila en
# x86 ni en ARM gen0/gen1, y SIN_DISCO tambien lo
# prohibe: minimo privilegio, como iam-centinela.
#
# Especificacion (binario, 7 u64 little-endian,
# 56 B exactos): magia "VOID-GPU", version=1,
# op, n, bloque, a, reservado=0.
#   op 1 suma:  c[i] = x[i] + y[i]      (a = 0)
#   op 2 saxpy: c[i] = a*x[i] + y[i]    (a != 0)
#   op 3 relu:  c[i] = max(x[i], 0)     (a = 0)
#   op 4 escala: c[i] = a*x[i]          (a != 0)
# Todo i32 con envoltura modulo 2^32, como la
# aritmetica .s32 de PTX. n 1..16777216, bloque
# potencia de dos 32..1024 (va en .maxntid), a
# i32 con signo extendido a u64. El kernel es
# grid-stride: indice global, paso = bloques por
# hilos, guarda i < n con n clavado como
# inmediato; otro n u otra op = otra
# especificacion y recompilar el PTX.
#
# Salida PRINT: 1, op, n, bloque, bytes del PTX
# y FNV-1a64 del PTX exacto, exit 0. Error de
# especificacion: "0 <codigo>" exit 9 y
# kernel.ptx no se toca (5001 cabecera, 5002
# op/n/bloque/a, 5003 salida). Entrada ausente:
# la plantilla READFILE sale 3 sin salida.
#
# Honesto: no hay GPU en esta maquina ni en el
# telefono de prueba, asi que el PTX no se
# ejecuta aqui; lo verificado es la emision byte
# a byte contra el oraculo, la gramatica PTX
# (directivas, registros declarados, etiquetas
# definidas, parametros) y la semantica del
# kernel simulada en el oraculo contra la
# especificacion. Ejecutarlo pide ptxas/CUDA en
# una maquina con GPU NVIDIA; SPIR-V/Vulkan y
# lanzar el kernel con llave quedan pendientes.
# Sin emojis.
import os, struct, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc
from hace_todo import P

MAGIA = int.from_bytes(b"VOID-GPU", "little")
VERSION = 1
N_MAX = 16777216
RUTA_PTX = b"kernel.ptx\x00"

ERR_CABECERA = 5001
ERR_SPEC = 5002
ERR_SALIDA = 5003

FNV_BASE = 14695981039346656037
FNV_PRIMO = 1099511628211
U64 = (1 << 64) - 1

LLAVES = ["LLAVE_DISCO_LEER",
          "LLAVE_ARCHIVO_ESCRIBIR",
          "SIN_RED_ENVIAR", "SIN_AZAR"]

# Arena: slots 0..511, ruta en 512, digitos en
# 576/640, PTX en 4096 (cabe de sobra: < 2048 B).
OUT_B = 4096
ARENA_TAM = 65536
RUTA_B = 512
REV_B = 576

(BASE, TAM, OP, N, BLOQUE, A, TMPV, FD, ESCRITO,
 OUT_LEN, I, H, FNV_I, CODIGO, DEC_LEN, VAL) = \
    range(16)


class Q(P):
    # hace_todo.P + estado en slots de arena:
    # r0 base de la arena, r6 cero siempre.
    def ld(self, r, slot):
        return self.n("LOAD64X", r,
                      voidc.pack_x(0, 6, 1, slot * 8))

    def st(self, r, slot):
        return self.n("STORE64X", r,
                      voidc.pack_x(0, 6, 1, slot * 8))

    def pon(self, slot, v):
        return self.const(7, v).st(7, slot)

    def copia_slot(self, dst, src):
        return self.ld(1, src).st(1, dst)

    def inc_slot(self, slot):
        self.ld(1, slot).const(7, 1).n("ADD", 1, 7)
        return self.st(1, slot)

    def cmp_const(self, slot, v):
        return self.ld(1, slot).const(7, v).n("CMP", 1, 7)

    def cmp_slot(self, a, b):
        return self.ld(1, a).ld(2, b).n("CMP", 1, 2)


def pon_bytes(p, off, datos):
    for i, b in enumerate(datos):
        p.const(1, b)
        p.n("STORE8X", 1, voidc.pack_x(0, 6, 1, off + i))
    return p


# Plantilla PTX en trozos; entre trozos van los
# decimales de bloque, n y a que el programa
# escribe en corrida. El oraculo arma lo mismo.
PTX_ANTES_BLOQUE = (
    ".version 7.0\n"
    ".target sm_80\n"
    ".address_size 64\n"
    "\n"
    ".visible .entry void_kernel(\n"
    "    .param .u64 p_x,\n"
    "    .param .u64 p_y,\n"
    "    .param .u64 p_c\n"
    ") .maxntid ").encode()
PTX_ANTES_N = (
    ", 1, 1\n"
    "{\n"
    "    .reg .pred %p<2>;\n"
    "    .reg .b32 %r<12>;\n"
    "    .reg .b64 %rd<10>;\n"
    "    ld.param.u64 %rd1, [p_x];\n"
    "    ld.param.u64 %rd2, [p_y];\n"
    "    ld.param.u64 %rd3, [p_c];\n"
    "    mov.u32 %r1, %ctaid.x;\n"
    "    mov.u32 %r2, %ntid.x;\n"
    "    mul.lo.s32 %r3, %r1, %r2;\n"
    "    mov.u32 %r4, %tid.x;\n"
    "    add.s32 %r5, %r3, %r4;\n"
    "    mov.u32 %r6, %nctaid.x;\n"
    "    mul.lo.s32 %r7, %r6, %r2;\n"
    "    mov.u32 %r8, ").encode()
PTX_ANTES_OP = (
    ";\n"
    "$L_loop:\n"
    "    setp.ge.s32 %p1, %r5, %r8;\n"
    "    @%p1 bra $L_done;\n"
    "    cvt.s64.s32 %rd4, %r5;\n"
    "    shl.b64 %rd4, %rd4, 2;\n"
    "    add.s64 %rd5, %rd1, %rd4;\n"
    "    ld.global.s32 %r9, [%rd5];\n"
    "    add.s64 %rd6, %rd2, %rd4;\n"
    "    ld.global.s32 %r10, [%rd6];\n"
    "    ").encode()
# Instruccion de la op; saxpy y escala llevan el
# decimal de a entre el prefijo y el sufijo.
PTX_OP = {
    1: (b"add.s32 %r11, %r9, %r10;", None),
    2: (b"mad.lo.s32 %r11, ", b", %r9, %r10;"),
    3: (b"max.s32 %r11, %r9, 0;", None),
    4: (b"mul.lo.s32 %r11, ", b", %r9;"),
}
PTX_FIN = (
    "\n"
    "    add.s64 %rd7, %rd3, %rd4;\n"
    "    st.global.s32 [%rd7], %r11;\n"
    "    add.s32 %r5, %r5, %r7;\n"
    "    bra $L_loop;\n"
    "$L_done:\n"
    "    ret;\n"
    "}\n").encode()


def agrega_trozo(p, datos):
    # Escribe el trozo en OUT_B+OUT_LEN de a 8 B
    # por nodo; el relleno de la ultima palabra lo
    # pisa el trozo siguiente y OUT_LEN solo
    # avanza el largo real.
    for k in range(0, len(datos), 8):
        palabra = int.from_bytes(
            datos[k:k + 8].ljust(8, b"\x00"), "little")
        p.ld(7, OUT_LEN).const(1, palabra)
        p.n("STORE64X", 1, voidc.pack_x(0, 7, 1, OUT_B))
        avance = min(8, len(datos) - k)
        p.ld(1, OUT_LEN).const(7, avance).n("ADD", 1, 7)
        p.st(1, OUT_LEN)
    return p


def agrega_decimal(p, slot, etiqueta):
    # Decimal sin signo del slot, pegado al PTX.
    p.copia_slot(TMPV, slot).pon(DEC_LEN, 0)
    p.cmp_const(TMPV, 0).salto("JNE", etiqueta + "_bucle")
    p.const(1, 48)
    p.n("STORE8X", 1, voidc.pack_x(0, 6, 1, REV_B))
    p.pon(DEC_LEN, 1).jmp(etiqueta + "_pega")
    p.etiqueta(etiqueta + "_bucle")
    p.cmp_const(TMPV, 0).salto("JEQ", etiqueta + "_pega")
    p.ld(1, TMPV).const(7, 10).n("MOD", 1, 7)
    p.const(7, 48).n("ADD", 1, 7).st(1, VAL)
    p.ld(7, DEC_LEN).ld(1, VAL)
    p.n("STORE8X", 1, voidc.pack_x(0, 7, 1, REV_B))
    p.inc_slot(DEC_LEN)
    p.ld(1, TMPV).const(7, 10).n("DIV", 1, 7).st(1, TMPV)
    p.jmp(etiqueta + "_bucle")
    p.etiqueta(etiqueta + "_pega")
    p.pon(I, 0)
    p.etiqueta(etiqueta + "_pega_bucle")
    p.cmp_slot(I, DEC_LEN).salto("JAE", etiqueta + "_fin")
    p.ld(1, DEC_LEN).const(7, 1).n("SUB", 1, 7)
    p.ld(2, I).n("SUB", 1, 2).st(1, TMPV)
    p.ld(7, TMPV)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, REV_B))
    p.st(1, VAL)
    p.ld(7, OUT_LEN).ld(1, VAL)
    p.n("STORE8X", 1, voidc.pack_x(0, 7, 1, OUT_B))
    p.inc_slot(OUT_LEN).inc_slot(I)
    p.jmp(etiqueta + "_pega_bucle")
    p.etiqueta(etiqueta + "_fin")
    return p


def construye(llaves=None):
    if llaves is None:
        llaves = LLAVES
    p = Q()
    for d in llaves:
        p.n(d, 0, 0)
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, RUTA_B, RUTA_PTX)

    # Entrada argv[1] con llave disco.leer.
    p.n("READFILE", 3, 4).st(3, BASE).st(4, TAM)

    # Cabecera: tamano exacto, magia, version,
    # reservado cero. Nada se escribe aun.
    p.cmp_const(TAM, 56).salto("JNE", "falla_cabecera")
    for desp, esperado in ((0, MAGIA), (8, VERSION),
                           (48, 0)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, TMPV)
        p.cmp_const(TMPV, esperado)
        p.salto("JNE", "falla_cabecera")
    for desp, slot in ((16, OP), (24, N),
                       (32, BLOQUE), (40, A)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, slot)

    # op 1..4, n 1..N_MAX, bloque potencia de dos
    # 32..1024, a i32 con signo extendido y la
    # regla de a por op.
    p.cmp_const(OP, 1).salto("JB", "falla_spec")
    p.cmp_const(OP, 5).salto("JAE", "falla_spec")
    p.cmp_const(N, 1).salto("JB", "falla_spec")
    p.cmp_const(N, N_MAX + 1).salto("JAE", "falla_spec")
    p.cmp_const(BLOQUE, 32).salto("JB", "falla_spec")
    p.cmp_const(BLOQUE, 1025).salto("JAE", "falla_spec")
    p.ld(1, BLOQUE).const(7, 1).n("SUB", 1, 7)
    p.ld(2, BLOQUE).n("AND", 1, 2).st(1, TMPV)
    p.cmp_const(TMPV, 0).salto("JNE", "falla_spec")
    # a <= 0x7fffffff o a >= 0xffffffff80000000.
    p.cmp_const(A, 0x80000000).salto("JB", "a_ok")
    p.cmp_const(A, 0xFFFFFFFF80000000)
    p.salto("JB", "falla_spec")
    p.etiqueta("a_ok")
    p.cmp_const(OP, 2).salto("JEQ", "a_exige")
    p.cmp_const(OP, 4).salto("JEQ", "a_exige")
    p.cmp_const(A, 0).salto("JNE", "falla_spec")
    p.jmp("spec_ok")
    p.etiqueta("a_exige")
    p.cmp_const(A, 0).salto("JEQ", "falla_spec")
    p.etiqueta("spec_ok")

    # Arma el PTX en arena: trozos fijos y los
    # decimales de bloque, n y a en corrida.
    p.pon(OUT_LEN, 0)
    agrega_trozo(p, PTX_ANTES_BLOQUE)
    agrega_decimal(p, BLOQUE, "dec_bloque")
    agrega_trozo(p, PTX_ANTES_N)
    agrega_decimal(p, N, "dec_n")
    agrega_trozo(p, PTX_ANTES_OP)
    for op in (1, 2, 3, 4):
        p.cmp_const(OP, op).salto("JEQ", f"op{op}")
    p.jmp("falla_spec")
    for op in (1, 2, 3, 4):
        p.etiqueta(f"op{op}")
        prefijo, sufijo = PTX_OP[op]
        agrega_trozo(p, prefijo)
        if sufijo is not None:
            # a con signo: menos y magnitud si el
            # bit alto esta puesto.
            p.cmp_const(A, 0x80000000)
            p.salto("JB", f"op{op}_positivo")
            p.ld(7, OUT_LEN).const(1, 45)
            p.n("STORE8X", 1,
                voidc.pack_x(0, 7, 1, OUT_B))
            p.inc_slot(OUT_LEN)
            p.const(1, 0).ld(2, A).n("SUB", 1, 2)
            p.st(1, VAL)
            p.jmp(f"op{op}_magnitud")
            p.etiqueta(f"op{op}_positivo")
            p.copia_slot(VAL, A)
            p.etiqueta(f"op{op}_magnitud")
            agrega_decimal(p, VAL, f"dec_a{op}")
            agrega_trozo(p, sufijo)
        p.jmp("ptx_fin")
    p.etiqueta("ptx_fin")
    agrega_trozo(p, PTX_FIN)

    # FNV-1a64 del PTX exacto.
    p.pon(H, FNV_BASE).pon(FNV_I, 0)
    p.etiqueta("fnv_bucle")
    p.cmp_slot(FNV_I, OUT_LEN).salto("JAE", "fnv_fin")
    p.ld(7, FNV_I)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, OUT_B))
    p.ld(2, H).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, H)
    p.inc_slot(FNV_I).jmp("fnv_bucle")
    p.etiqueta("fnv_fin")

    # Escribe kernel.ptx entero, parciales en
    # bucle, sincroniza y cierra.
    p.n("MOV", 4, 0).const(7, RUTA_B).n("ADD", 4, 7)
    p.archivo_abre_escribir(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", "falla_salida")
    p.pon(ESCRITO, 0)
    p.etiqueta("escribe")
    p.cmp_slot(ESCRITO, OUT_LEN).salto("JAE", "sync")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, OUT_B).n("ADD", 5, 7)
    p.ld(7, ESCRITO).n("ADD", 5, 7)
    p.ld(7, OUT_LEN).ld(2, ESCRITO).n("SUB", 7, 2)
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "escribe_falla")
    p.salto("JEQ", "escribe_falla")
    p.ld(2, ESCRITO).n("ADD", 2, 1).st(2, ESCRITO)
    p.jmp("escribe")
    p.etiqueta("sync")
    p.ld(4, FD).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "escribe_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "falla_salida")

    p.const(1, 1).n("PRINT", 1)
    for slot in (OP, N, BLOQUE, OUT_LEN, H):
        p.ld(1, slot).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)

    p.etiqueta("escribe_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.jmp("falla_salida")
    for etiqueta, codigo in (
            ("falla_cabecera", ERR_CABECERA),
            ("falla_spec", ERR_SPEC),
            ("falla_salida", ERR_SALIDA)):
        p.etiqueta(etiqueta).pon(CODIGO, codigo)
        p.const(1, 0).n("PRINT", 1)
        p.ld(1, CODIGO).n("PRINT", 1)
        p.const(7, 9).n("EXIT", 7)
    return p


# Oraculo Python: misma especificacion y PTX,
# pa' verificar byte a byte sin confiar en signos.
def empaqueta(op, n, bloque, a=0):
    return struct.pack(
        "<7Q", MAGIA, VERSION, op, n, bloque,
        a & U64, 0)


def ptx_esperado(op, n, bloque, a=0):
    prefijo, sufijo = PTX_OP[op]
    instruccion = prefijo
    if sufijo is not None:
        instruccion += str(a).encode() + sufijo
    return (PTX_ANTES_BLOQUE + str(bloque).encode()
            + PTX_ANTES_N + str(n).encode()
            + PTX_ANTES_OP + instruccion + PTX_FIN)


def fnv1a64(datos):
    h = FNV_BASE
    for b in datos:
        h = ((h ^ b) * FNV_PRIMO) & U64
    return h


def salida_esperada(op, n, bloque, a=0):
    ptx = ptx_esperado(op, n, bloque, a)
    return [1, op, n, bloque, len(ptx), fnv1a64(ptx)]


def simula(op, n, a, x, y):
    # Semantica i32 del kernel sobre listas de
    # largo >= n: lo que la GPU calcularia.
    def i32(v):
        v &= 0xFFFFFFFF
        return v - (1 << 32) if v >= (1 << 31) else v
    out = []
    for i in range(n):
        if op == 1:
            out.append(i32(x[i] + y[i]))
        elif op == 2:
            out.append(i32(a * x[i] + y[i]))
        elif op == 3:
            out.append(max(x[i], 0))
        else:
            out.append(i32(a * x[i]))
    return out


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "gpu-ptx.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"gpu-ptx.signos: {len(prog.nodes) + 1} nodos")
