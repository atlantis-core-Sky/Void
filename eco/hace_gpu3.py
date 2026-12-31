#!/usr/bin/env python3
# void v116 GPU tiling matmul f16/bf16 en signos,
# sin op nuevo de void: eco/gpu3-ptx es el sucesor
# con tiling de gpu2-ptx v114 (que queda intacto
# pa' regresion) y de la compuerta v115 (tambien
# intacta; lanzar v3 aprobado queda pendiente).
# Lee la especificacion VOID-GPU version 3 de
# argv[1] solo con llave disco.leer (READFILE), la
# valida entera y emite PTX sm_80 determinista en
# kernel.ptx en el cwd con llave archivo.escribir
# confinada. Sin red ni azar (SIN_RED_ENVIAR y
# SIN_AZAR); sin las dos llaves no compila en x86
# ni en ARM gen0/gen1, y SIN_DISCO tambien lo
# prohibe: minimo privilegio, como gpu2-ptx.
#
# Especificacion v3 (binario, 9 u64 little-endian,
# 72 B exactos, mismo marco que v2): magia
# "VOID-GPU", version=3, op, d0=M, bloque, a,
# d1=N, d2=K, reservado=0. Los op siguen la
# numeracion global de la spec: 1..4 i32 v1,
# 5..11 f32 v2 y aqui se rechazan; v3 es:
#   op 12 matmul f16:  C = A*B, A MxK, B KxN,
#         entradas f16 fila-mayor, C MxN f32
#   op 13 matmul bf16: C = A*B, A MxK, B KxN,
#         entradas bf16 fila-mayor, C MxN f32
# M,N,K 1..4096, trabajo M*N*K <= 2147483647,
# a = 0 exacto y bloque = 256 exacto: el tiling
# es 16x16 y el bloque es 16x16 hilos, no hay
# otro bloque en v3. Otro M/N/K, otra op u otro
# bloque = otra especificacion y recompilar.
#
# ABI de buffers (p_x, p_y, p_c): p_x=A, p_y=B,
# p_c=C. Lanzamiento contrato: bloque 16x16
# (ntid.x=16, ntid.y=16), grid.x=ceil(N/16),
# grid.y=ceil(M/16); cada bloque calcula el tile
# C[by*16..by*16+15][bx*16..bx*16+15] y cada
# hilo un elemento C[fila][col]. Por tile de k
# (k0=0,16,32,... mientras k0<K) los 256 hilos
# cargan cooperativamente sA[16][16] y
# sB[16][16] en memoria compartida (un elemento
# por hilo: sA[ty][tx]=A[fila][k0+tx],
# sB[ty][tx]=B[k0+ty][col]), con cero exacto
# 0x0000 de relleno fuera de rango (fila>=M,
# col>=N o k>=K), bar.sync, y cada hilo acumula
# kk=0..15 en orden ascendente con fma.rn.f32
# sobre el acumulador f32, bar.sync antes del
# siguiente tile. El orden por elemento de C es
# k ascendente exacto, igual que el matmul
# ingenuo v114: el tiling no cambia el redondeo.
# Conversion de entrada exacta a f32: op 12 con
# cvt.f32.f16 (todo f16 finito, subnormal
# incluido, es exacto en f32) y op 13 con
# cvt.u32.u16 + shl 16 + mov.b32 a f32 (bf16 es
# los 16 bits altos de f32: exacto bit a bit,
# subnormal incluido). Salida C f32 solo si
# fila<M y col<N. Entradas finitas por contrato
# (la spec no trae datos que validar); con
# NaN/inf el resultado es el de la instruccion
# de conversion y el fma, no prometido.
#
# Salida PRINT: 1, op, M, bloque, N, K, a,
# bytes del PTX y FNV-1a64 del PTX exacto,
# exit 0. Error: "0 <codigo>" exit 9 y kernel.ptx
# no se toca (5001 cabecera, 5002 spec, 5003
# salida). Entrada ausente: READFILE sale 3.
#
# Honesto: no hay GPU ni ptxas/CUDA en esta
# maquina ni en el telefono de prueba, asi que el
# PTX no se ejecuta ni se ensambla aqui; lo
# verificado es la emision byte a byte contra el
# oraculo, la gramatica PTX revisada fuera y la
# semantica f16/bf16->f32 simulada exacta
# (conversion exacta y fma de un solo redondeo
# en k ascendente). La compuerta de lanzamiento
# v111-v115 sigue solo pa' spec v1/v2: lanzar v3
# con aprobacion y el backend SPIR-V v3 quedan
# pendientes. Sin emojis.
import os, struct, sys
from fractions import Fraction

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_gpu as hg
import hace_gpu2 as g2
from hace_gpu import Q, pon_bytes

MAGIA = hg.MAGIA
VERSION = 3
DIM_MAX = g2.DIM_MAX
TRABAJO_MAX = g2.TRABAJO_MAX
BLOQUE = 256
TILE = 16
RUTA_PTX = hg.RUTA_PTX
ERR_CABECERA = hg.ERR_CABECERA
ERR_SPEC = hg.ERR_SPEC
ERR_SALIDA = hg.ERR_SALIDA
FNV_BASE = hg.FNV_BASE
FNV_PRIMO = hg.FNV_PRIMO
LLAVES = hg.LLAVES
OUT_B = hg.OUT_B
ARENA_TAM = hg.ARENA_TAM
RUTA_B = hg.RUTA_B
(BASE, TAM, OP, D0, BLOQUE_SLOT, A, TMPV, FD,
 ESCRITO, OUT_LEN, I, H, FNV_I, CODIGO, DEC_LEN,
 VAL, D1, D2, TOTAL) = range(19)

OPS = (12, 13)

# Plantilla PTX en piezas con huecos decimales
# ("dec", slot): M/N/K en las guardas
# (.maxntid 16, 16, 1 fijo del tiling). El oraculo arma el texto entero
# por op y el programa en signos emite el prefijo
# comun una sola vez y ramifica solo en la
# conversion f16 contra bf16, pa' no duplicar la
# plantilla en signos.
CABECERA = [
    b".version 7.0\n.target sm_80\n"
    b".address_size 64\n\n"
    b".visible .entry void_kernel(\n"
    b"    .param .u64 p_x,\n"
    b"    .param .u64 p_y,\n"
    b"    .param .u64 p_c\n"
    b") .maxntid 16, 16, 1\n{\n"
    b"    .reg .pred %p<6>;\n"
    b"    .reg .b32 %r<16>;\n"
    b"    .reg .b64 %rd<10>;\n"
    b"    .reg .f32 %f<5>;\n"
    b"    .reg .b16 %h<4>;\n"
    b"    .shared .align 2 .b16 sA[256];\n"
    b"    .shared .align 2 .b16 sB[256];\n"
    b"    ld.param.u64 %rd1, [p_x];\n"
    b"    ld.param.u64 %rd2, [p_y];\n"
    b"    ld.param.u64 %rd3, [p_c];\n"
    b"    mov.u32 %r1, %ctaid.x;\n"
    b"    mov.u32 %r2, %ctaid.y;\n"
    b"    mov.u32 %r3, %tid.x;\n"
    b"    mov.u32 %r4, %tid.y;\n"
    b"    mul.lo.u32 %r5, %r2, 16;\n"
    b"    add.u32 %r5, %r5, %r4;\n"
    b"    mul.lo.u32 %r6, %r1, 16;\n"
    b"    add.u32 %r6, %r6, %r3;\n"
    b"    mul.lo.u32 %r7, %r4, 16;\n"
    b"    add.u32 %r7, %r7, %r3;\n"
    b"    cvta.to.shared.u64 %rd5, sA;\n"
    b"    cvta.to.shared.u64 %rd6, sB;\n"
    b"    mov.f32 %f1, 0f00000000;\n"
    b"    mov.u32 %r8, 0;\n"
    b"$L_tile:\n"
    b"    setp.ge.u32 %p1, %r8, ",
    ("dec", D2),
    b";\n"
    b"    @%p1 bra $L_store;\n"
    b"    mov.b16 %h1, 0;\n"
    b"    setp.lt.u32 %p2, %r5, ",
    ("dec", D0),
    b";\n"
    b"    add.u32 %r11, %r8, %r3;\n"
    b"    setp.lt.u32 %p3, %r11, ",
    ("dec", D2),
    b";\n"
    b"    and.pred %p2, %p2, %p3;\n"
    b"    @!%p2 bra $L_a_cero;\n"
    b"    mul.lo.u32 %r10, %r5, ",
    ("dec", D2),
    b";\n"
    b"    add.u32 %r10, %r10, %r11;\n"
    b"    cvt.u64.u32 %rd4, %r10;\n"
    b"    shl.b64 %rd4, %rd4, 1;\n"
    b"    add.s64 %rd4, %rd1, %rd4;\n"
    b"    ld.global.b16 %h1, [%rd4];\n"
    b"$L_a_cero:\n"
    b"    cvt.u64.u32 %rd7, %r7;\n"
    b"    shl.b64 %rd7, %rd7, 1;\n"
    b"    add.s64 %rd7, %rd5, %rd7;\n"
    b"    st.shared.b16 [%rd7], %h1;\n"
    b"    mov.b16 %h2, 0;\n"
    b"    add.u32 %r11, %r8, %r4;\n"
    b"    setp.lt.u32 %p2, %r11, ",
    ("dec", D2),
    b";\n"
    b"    setp.lt.u32 %p3, %r6, ",
    ("dec", D1),
    b";\n"
    b"    and.pred %p2, %p2, %p3;\n"
    b"    @!%p2 bra $L_b_cero;\n"
    b"    mul.lo.u32 %r10, %r11, ",
    ("dec", D1),
    b";\n"
    b"    add.u32 %r10, %r10, %r6;\n"
    b"    cvt.u64.u32 %rd4, %r10;\n"
    b"    shl.b64 %rd4, %rd4, 1;\n"
    b"    add.s64 %rd4, %rd2, %rd4;\n"
    b"    ld.global.b16 %h2, [%rd4];\n"
    b"$L_b_cero:\n"
    b"    cvt.u64.u32 %rd7, %r7;\n"
    b"    shl.b64 %rd7, %rd7, 1;\n"
    b"    add.s64 %rd7, %rd6, %rd7;\n"
    b"    st.shared.b16 [%rd7], %h2;\n"
    b"    bar.sync 0;\n"
    b"    mov.u32 %r9, 0;\n"
    b"$L_kk:\n"
    b"    setp.ge.u32 %p1, %r9, 16;\n"
    b"    @%p1 bra $L_kk_fin;\n"
    b"    mul.lo.u32 %r10, %r4, 16;\n"
    b"    add.u32 %r10, %r10, %r9;\n"
    b"    cvt.u64.u32 %rd7, %r10;\n"
    b"    shl.b64 %rd7, %rd7, 1;\n"
    b"    add.s64 %rd7, %rd5, %rd7;\n"
    b"    ld.shared.b16 %h1, [%rd7];\n"
    b"    mul.lo.u32 %r10, %r9, 16;\n"
    b"    add.u32 %r10, %r10, %r3;\n"
    b"    cvt.u64.u32 %rd7, %r10;\n"
    b"    shl.b64 %rd7, %rd7, 1;\n"
    b"    add.s64 %rd7, %rd6, %rd7;\n"
    b"    ld.shared.b16 %h2, [%rd7];\n",
]
CONVERSION = {
    12: [b"    cvt.f32.f16 %f2, %h1;\n"
         b"    cvt.f32.f16 %f3, %h2;\n"],
    13: [b"    cvt.u32.u16 %r10, %h1;\n"
         b"    shl.b32 %r10, %r10, 16;\n"
         b"    mov.b32 %f2, %r10;\n"
         b"    cvt.u32.u16 %r11, %h2;\n"
         b"    shl.b32 %r11, %r11, 16;\n"
         b"    mov.b32 %f3, %r11;\n"],
}
FIN = [
    b"    fma.rn.f32 %f1, %f2, %f3, %f1;\n"
    b"    add.u32 %r9, %r9, 1;\n"
    b"    bra $L_kk;\n"
    b"$L_kk_fin:\n"
    b"    bar.sync 0;\n"
    b"    add.u32 %r8, %r8, 16;\n"
    b"    bra $L_tile;\n"
    b"$L_store:\n"
    b"    setp.lt.u32 %p2, %r5, ",
    ("dec", D0),
    b";\n"
    b"    setp.lt.u32 %p3, %r6, ",
    ("dec", D1),
    b";\n"
    b"    and.pred %p2, %p2, %p3;\n"
    b"    @!%p2 bra $L_done;\n"
    b"    mul.lo.u32 %r10, %r5, ",
    ("dec", D1),
    b";\n"
    b"    add.u32 %r10, %r10, %r6;\n"
    b"    cvt.u64.u32 %rd4, %r10;\n"
    b"    shl.b64 %rd4, %rd4, 2;\n"
    b"    add.s64 %rd4, %rd3, %rd4;\n"
    b"    st.global.f32 [%rd4], %f1;\n"
    b"$L_done:\n"
    b"    ret;\n"
    b"}\n",
]


def plantilla_ptx(op):
    return CABECERA + CONVERSION[op] + FIN


def emite_ptx(p):
    p.const(3, 0)
    g2.emite_piezas(p, CABECERA)
    p.cmp_const(OP, 12).salto("JEQ", "conv_f16")
    g2.emite_piezas(p, CONVERSION[13])
    p.jmp("conv_fin")
    p.etiqueta("conv_f16")
    g2.emite_piezas(p, CONVERSION[12])
    p.etiqueta("conv_fin")
    g2.emite_piezas(p, FIN)
    p.st(3, OUT_LEN)
    p.jmp("emision_fin")
    return p


def construye(llaves=None):
    # Validacion spec v3 + escritura confinada +
    # recibo, mismo esqueleto que gpu2-ptx v114.
    if llaves is None:
        llaves = LLAVES
    p = Q()
    p._contador = [0]

    def etiqueta_contador():
        p._contador[0] += 1
        return p._contador[0]
    p.etiqueta_contador = etiqueta_contador
    for d in llaves:
        p.n(d, 0, 0)
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, RUTA_B, RUTA_PTX)

    p.n("READFILE", 3, 4).st(3, BASE).st(4, TAM)

    # Cabecera: tamano exacto, magia, version 3,
    # reservado cero. Nada se escribe aun.
    p.cmp_const(TAM, 72).salto("JNE", "falla_cabecera")
    for desp, esperado in ((0, MAGIA), (8, VERSION),
                           (64, 0)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, TMPV)
        p.cmp_const(TMPV, esperado)
        p.salto("JNE", "falla_cabecera")
    for desp, slot in ((16, OP), (24, D0),
                       (32, BLOQUE_SLOT), (40, A),
                       (48, D1), (56, D2)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, slot)

    # op 12/13, bloque 256 exacto, a cero exacto,
    # M/N/K 1..4096 y trabajo acotado en 64 bits
    # sin envoltura (4096^3 cabe en u64).
    p.cmp_const(OP, 12).salto("JB", "falla_spec")
    p.cmp_const(OP, 14).salto("JAE", "falla_spec")
    p.cmp_const(BLOQUE_SLOT, BLOQUE)
    p.salto("JNE", "falla_spec")
    p.cmp_const(A, 0).salto("JNE", "falla_spec")
    for slot in (D0, D1, D2):
        p.cmp_const(slot, 1).salto("JB", "falla_spec")
        p.cmp_const(slot, DIM_MAX + 1)
        p.salto("JAE", "falla_spec")
    p.ld(1, D0).ld(2, D1).n("MUL", 1, 2).st(1, TOTAL)
    p.ld(1, TOTAL).ld(2, D2).n("MUL", 1, 2).st(1, TMPV)
    p.cmp_const(TMPV, TRABAJO_MAX + 1)
    p.salto("JAE", "falla_spec")

    p.pon(OUT_LEN, 0)
    emite_ptx(p)
    p.etiqueta("emision_fin")

    # FNV-1a64 de la salida exacta.
    p.pon(H, FNV_BASE).pon(FNV_I, 0)
    p.etiqueta("fnv_bucle")
    p.cmp_slot(FNV_I, OUT_LEN).salto("JAE", "fnv_fin")
    p.ld(7, FNV_I)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, OUT_B))
    p.ld(2, H).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, H)
    p.inc_slot(FNV_I).jmp("fnv_bucle")
    p.etiqueta("fnv_fin")

    # Escribe la salida entera, parciales en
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
    for slot in (OP, D0, BLOQUE_SLOT, D1, D2, A,
                 OUT_LEN, H):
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


# --- Oraculo Python: misma spec, PTX y semantica
# f16/bf16->f32 exacta, pa' verificar sin
# confiar en signos.
def empaqueta(op, m, n, k, bloque=BLOQUE, a=0):
    return struct.pack(
        "<9Q", MAGIA, VERSION, op, m, bloque,
        a & ((1 << 64) - 1), n, k, 0)


def grid(m, n):
    # Contrato de lanzamiento: bloque 16x16,
    # grid.x cubre columnas, grid.y filas.
    return ((n + TILE - 1) // TILE,
            (m + TILE - 1) // TILE)


def ptx_esperado(op, m, n, k):
    valores = {D0: m, BLOQUE_SLOT: BLOQUE,
               D1: n, D2: k, TOTAL: m * n}
    salida = b""
    for trozo in plantilla_ptx(op):
        if isinstance(trozo, bytes):
            salida += trozo
        else:
            salida += str(valores[trozo[1]]).encode()
    return salida


fnv1a64 = hg.fnv1a64


def salida_esperada(op, m, n, k, datos=None):
    if datos is None:
        datos = ptx_esperado(op, m, n, k)
    return [1, op, m, BLOQUE, n, k, 0,
            len(datos), fnv1a64(datos)]


def exacto_f16(bits):
    # Bits f16 finito -> Fraction exacta.
    # Subnormal: mantisa * 2^-24.
    signo = -1 if bits >> 15 else 1
    exp = (bits >> 10) & 0x1F
    mantisa = bits & 0x3FF
    assert exp != 0x1F, hex(bits)
    if exp == 0:
        return signo * Fraction(mantisa, 1 << 24)
    return signo * Fraction(
        (1 << 10) + mantisa, 1 << 10) \
        * Fraction(2) ** (exp - 15)


def exacto_bf16(bits):
    # Bits bf16 finito -> Fraction exacta.
    # Subnormal: mantisa * 2^-133.
    signo = -1 if bits >> 15 else 1
    exp = (bits >> 7) & 0xFF
    mantisa = bits & 0x7F
    assert exp != 0xFF, hex(bits)
    if exp == 0:
        return signo * Fraction(mantisa, 1 << 133)
    return signo * Fraction(
        (1 << 7) + mantisa, 1 << 7) \
        * Fraction(2) ** (exp - 127)


def f16_a_f32_bits(bits):
    # Conversion exacta f16->f32 de cvt.f32.f16:
    # cero con signo, subnormal a normal exacto,
    # inf a inf y NaN a NaN quieto con la carga
    # corrida 13 bits (contrato finito: inf/NaN
    # no se prometen en el kernel, aqui solo se
    # fija la conversion del oraculo).
    signo = (bits >> 15) << 31
    exp = (bits >> 10) & 0x1F
    mantisa = bits & 0x3FF
    if exp == 0x1F:
        if mantisa == 0:
            return signo | 0x7F800000
        return signo | 0x7F800000 \
            | (mantisa << 13) | 0x400000
    if exp == 0 and mantisa == 0:
        return signo
    return signo | g2._redondea_f32(
        abs(exacto_f16(bits)))


def bf16_a_f32_bits(bits):
    # Conversion exacta bf16->f32 del kernel:
    # los 16 bits son los altos de f32, correr
    # 16 a la izquierda es exacto pa' todo patron
    # (cero, subnormal, normal, inf y NaN).
    return (bits & 0xFFFF) << 16


def bits_f16(v):
    return struct.unpack(
        "<H", struct.pack("<e", v))[0]


def bits_bf16_de_f32(bits32):
    # Redondeo al mas cercano par f32->bf16, solo
    # pa' armar datos de prueba en el oraculo; el
    # kernel nunca convierte a bf16.
    if (bits32 >> 23) & 0xFF == 0xFF \
            and bits32 & 0x7FFFFF:
        return (bits32 >> 16) | 0x40
    redondeo = 0x7FFF + ((bits32 >> 16) & 1)
    return ((bits32 + redondeo) >> 16) & 0xFFFF


def simula(op, m, n, k, x, y):
    # Semantica del kernel sobre listas de bits
    # f16 (op 12) o bf16 (op 13): conversion
    # exacta a f32 y fma.rn.f32 en k ascendente
    # por elemento, que es el orden del tiling
    # (tiles de k ascendentes, kk 0..15 dentro;
    # el relleno cero aporta fma(0,0,acc)=acc).
    # Devuelve bits f32 de C MxN fila-mayor.
    exacto = exacto_f16 if op == 12 else exacto_bf16
    salida = []
    for fila in range(m):
        for col in range(n):
            acc = 0
            for kk in range(k):
                r = exacto(x[fila * k + kk]) \
                    * exacto(y[kk * n + col]) \
                    + g2._exacto(acc)
                acc = g2._redondea_f32(r)
            salida.append(acc)
    return salida


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "gpu3-ptx.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"gpu3-ptx.signos: {len(prog.nodes) + 1} nodos")
