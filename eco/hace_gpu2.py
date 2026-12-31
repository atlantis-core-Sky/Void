#!/usr/bin/env python3
# void v114 GPU f32/matmul/reducciones en signos,
# sin op nuevo: eco/gpu2-ptx es el sucesor f32 de
# gpu-ptx v100 (que queda intacto pa' regresion).
# Lee la especificacion VOID-GPU version 2 de
# argv[1] solo con llave disco.leer (READFILE), la
# valida entera y emite PTX sm_80 determinista en
# kernel.ptx en el cwd con llave archivo.escribir
# confinada. Sin red ni azar (SIN_RED_ENVIAR y
# SIN_AZAR); sin las dos llaves no compila en x86
# ni en ARM gen0/gen1, y SIN_DISCO tambien lo
# prohibe: minimo privilegio, como gpu-ptx.
#
# Especificacion v2 (binario, 9 u64 little-endian,
# 72 B exactos): magia "VOID-GPU", version=2, op,
# d0, bloque, a, d1, d2, reservado=0. Los op siguen
# la numeracion global de la spec: 1..4 son i32 v1
# y aqui se rechazan; v2 es 5..12, todo f32:
#   op 5  suma f32:   c[i] = x[i] + y[i]   (a = 0)
#   op 6  saxpy f32:  c[i] = a*x[i] + y[i] (fma)
#   op 7  relu f32:   c[i] = max(x[i], 0)  (a = 0)
#   op 8  escala f32: c[i] = a*x[i]
#   op 9  matmul f32: C = A*B, A MxK, B KxN,
#         C MxN fila-mayor, d0=M, d1=N, d2=K,
#         a = 0, un hilo por elemento de C en
#         grid-stride, k ascendente con fma.rn
#         (orden determinista, sin tiling)
#   op 10 reduccion suma f32: c[0] = suma x
#   op 11 reduccion max f32:  c[0] = max x
#         (a = 0 en ambas)
# En op != 9: d0 = n, d1 = d2 = 0. n 1..16777216.
# En matmul: M,N,K 1..4096 y M*N*K <= 2147483647.
# bloque potencia de dos 32..1024 en todo op.
# a es bits f32 en los 32 bits bajos (altos cero),
# finito (exponente != 255: sin inf ni NaN) y no
# cero (ni -0) en saxpy/escala; cero exacto en el
# resto. Otro n, otra dimension u otra op = otra
# especificacion y recompilar el PTX.
#
# ABI de buffers (p_x, p_y, p_c): elementwise usa
# x/y segun op (relu/escala no leen y), matmul
# x=A, y=B, c=C, reduccion x=entrada, c[0]=salida
# e y no se lee. Elementwise y matmul son
# grid-stride: cualquier grid >= 1. Reduccion:
# solo el bloque 0 trabaja (los demas salen), cada
# hilo suma/maxima x[tid], x[tid+bloque], ... y
# luego arbol en memoria compartida con stride
# bloque/2, bloque/4, ..., 1 y bar.sync: el orden
# de suma depende de bloque y es ese, exacto, en
# PTX y en SPIR-V. Entradas f32 finitas por
# contrato (la spec no trae datos que validar);
# con NaN/inf el resultado es el de la
# instruccion de cada backend, no prometido.
#
# Salida PRINT: 1, op, d0, bloque, d1, d2, a
# (bits), bytes del PTX y FNV-1a64 del PTX exacto,
# exit 0. Error: "0 <codigo>" exit 9 y kernel.ptx
# no se toca (5001 cabecera, 5002 spec, 5003
# salida). Entrada ausente: READFILE sale 3.
#
# Honesto: no hay GPU ni ptxas/CUDA en esta
# maquina ni en el telefono de prueba, asi que el
# PTX no se ejecuta ni se ensambla aqui; lo
# verificado es la emision byte a byte contra el
# oraculo, la gramatica PTX revisada fuera y la
# semantica f32 simulada exacta (redondeo a f32
# en cada operacion, fma de un solo redondeo).
# La compuerta de lanzamiento v111-v113 sigue
# solo pa' la spec v1: lanzar v2 con aprobacion
# queda pendiente. Sin emojis.
import os, struct, sys
from fractions import Fraction

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_gpu as hg
from hace_gpu import Q, pon_bytes, agrega_trozo
from hace_gpu import agrega_decimal

MAGIA = hg.MAGIA
VERSION = 2
N_MAX = hg.N_MAX
DIM_MAX = 4096
TRABAJO_MAX = 2147483647
RUTA_PTX = b"kernel.ptx\x00"
ERR_CABECERA = hg.ERR_CABECERA
ERR_SPEC = hg.ERR_SPEC
ERR_SALIDA = hg.ERR_SALIDA
FNV_BASE = hg.FNV_BASE
FNV_PRIMO = hg.FNV_PRIMO
LLAVES = hg.LLAVES
OUT_B = hg.OUT_B
ARENA_TAM = hg.ARENA_TAM
RUTA_B = hg.RUTA_B
(BASE, TAM, OP, D0, BLOQUE, A, TMPV, FD, ESCRITO,
 OUT_LEN, I, H, FNV_I, CODIGO, DEC_LEN, VAL,
 D1, D2, TOTAL) = range(19)

OPS = (5, 6, 7, 8, 9, 10, 11)
# 12 queda reservado: op 12 se rechaza hoy, no se
# promete; la numeracion deja hueco pa' crecer.


def _cabecera(bloque_hole=True):
    return [
        b".version 7.0\n.target sm_80\n"
        b".address_size 64\n\n"
        b".visible .entry void_kernel(\n"
        b"    .param .u64 p_x,\n"
        b"    .param .u64 p_y,\n"
        b"    .param .u64 p_c\n"
        b") .maxntid ",
        ("dec", BLOQUE),
        b", 1, 1\n{\n",
    ]


def _params():
    return [
        b"    ld.param.u64 %rd1, [p_x];\n"
        b"    ld.param.u64 %rd2, [p_y];\n"
        b"    ld.param.u64 %rd3, [p_c];\n",
    ]


def _grid_stride():
    # %r5 = indice global, %r7 = paso total.
    return [
        b"    mov.u32 %r1, %ctaid.x;\n"
        b"    mov.u32 %r2, %ntid.x;\n"
        b"    mul.lo.s32 %r3, %r1, %r2;\n"
        b"    mov.u32 %r4, %tid.x;\n"
        b"    add.s32 %r5, %r3, %r4;\n"
        b"    mov.u32 %r6, %nctaid.x;\n"
        b"    mul.lo.s32 %r7, %r6, %r2;\n",
    ]


# Piezas PTX compartidas: el oraculo arma el
# texto entero por op y el programa en signos
# emite el prefijo comun una sola vez y ramifica
# solo donde el kernel difiere, pa' no duplicar
# la plantilla siete veces en signos. Huecos:
# ("dec", slot) decimal y ("hexa",) bits de a.
CABECERA = _cabecera() + [
    b"    .reg .pred %p<4>;\n"
    b"    .reg .b32 %r<20>;\n"
    b"    .reg .b64 %rd<12>;\n"
    b"    .reg .f32 %f<5>;\n"
    b"    .shared .align 4 .b8 sdata[4096];\n",
] + _params()
GRIDSTRIDE = _grid_stride()
ELEM_ANTES = [
    b"    mov.u32 %r8, ", ("dec", D0),
    b";\n"
    b"$L_loop:\n"
    b"    setp.ge.s32 %p1, %r5, %r8;\n"
    b"    @%p1 bra $L_done;\n"
    b"    cvt.s64.s32 %rd4, %r5;\n"
    b"    shl.b64 %rd4, %rd4, 2;\n"
    b"    add.s64 %rd5, %rd1, %rd4;\n"
    b"    ld.global.f32 %f1, [%rd5];\n",
]
ELEM_CARGA_Y = [
    b"    add.s64 %rd6, %rd2, %rd4;\n"
    b"    ld.global.f32 %f2, [%rd6];\n",
]
ELEM_COMPUTO = {
    5: [b"    add.f32 %f3, %f1, %f2;\n"],
    6: [b"    fma.rn.f32 %f3, 0f", ("hexa",),
        b", %f1, %f2;\n"],
    7: [b"    max.f32 %f3, %f1, 0f00000000;\n"],
    8: [b"    mul.f32 %f3, 0f", ("hexa",),
        b", %f1;\n"],
}
ELEM_FIN = [
    b"    add.s64 %rd7, %rd3, %rd4;\n"
    b"    st.global.f32 [%rd7], %f3;\n"
    b"    add.s32 %r5, %r5, %r7;\n"
    b"    bra $L_loop;\n"
    b"$L_done:\n"
    b"    ret;\n"
    b"}\n",
]
MATMUL = [
    b"    mov.u32 %r8, ", ("dec", TOTAL),
    b";\n"
    b"$L_loop:\n"
    b"    setp.ge.u32 %p1, %r5, %r8;\n"
    b"    @%p1 bra $L_done;\n"
    b"    div.u32 %r9, %r5, ", ("dec", D1),
    b";\n"
    b"    rem.u32 %r10, %r5, ", ("dec", D1),
    b";\n"
    b"    mov.u32 %r11, 0;\n"
    b"    mov.f32 %f1, 0f00000000;\n"
    b"$L_k:\n"
    b"    setp.ge.u32 %p2, %r11, ", ("dec", D2),
    b";\n"
    b"    @%p2 bra $L_kdone;\n"
    b"    mul.lo.u32 %r12, %r9, ", ("dec", D2),
    b";\n"
    b"    add.u32 %r12, %r12, %r11;\n"
    b"    cvt.u64.u32 %rd4, %r12;\n"
    b"    shl.b64 %rd4, %rd4, 2;\n"
    b"    add.s64 %rd5, %rd1, %rd4;\n"
    b"    ld.global.f32 %f2, [%rd5];\n"
    b"    mul.lo.u32 %r13, %r11, ", ("dec", D1),
    b";\n"
    b"    add.u32 %r13, %r13, %r10;\n"
    b"    cvt.u64.u32 %rd6, %r13;\n"
    b"    shl.b64 %rd6, %rd6, 2;\n"
    b"    add.s64 %rd6, %rd2, %rd6;\n"
    b"    ld.global.f32 %f3, [%rd6];\n"
    b"    fma.rn.f32 %f1, %f2, %f3, %f1;\n"
    b"    add.u32 %r11, %r11, 1;\n"
    b"    bra $L_k;\n"
    b"$L_kdone:\n"
    b"    cvt.u64.u32 %rd4, %r5;\n"
    b"    shl.b64 %rd4, %rd4, 2;\n"
    b"    add.s64 %rd7, %rd3, %rd4;\n"
    b"    st.global.f32 [%rd7], %f1;\n"
    b"    add.u32 %r5, %r5, %r7;\n"
    b"    bra $L_loop;\n"
    b"$L_done:\n"
    b"    ret;\n"
    b"}\n",
]
RED_ANTES = [
    b"    mov.u32 %r1, %ctaid.x;\n"
    b"    setp.ne.u32 %p1, %r1, 0;\n"
    b"    @%p1 bra $L_done;\n"
    b"    mov.u32 %r4, %tid.x;\n"
    b"    mov.u32 %r2, ", ("dec", BLOQUE),
    b";\n"
    b"    mov.u32 %r5, %r4;\n"
    b"    mov.u32 %r8, ", ("dec", D0),
    b";\n"
    b"    mov.f32 %f1, ",
]
RED_IDENTIDAD = {10: [b"0f00000000"],
                 11: [b"0fff800000"]}
RED_MEDIO = [
    b";\n"
    b"$L_loop:\n"
    b"    setp.ge.s32 %p1, %r5, %r8;\n"
    b"    @%p1 bra $L_parcial;\n"
    b"    cvt.s64.s32 %rd4, %r5;\n"
    b"    shl.b64 %rd4, %rd4, 2;\n"
    b"    add.s64 %rd5, %rd1, %rd4;\n"
    b"    ld.global.f32 %f2, [%rd5];\n"
    b"    ",
]
RED_COMBINA = {10: [b"add.f32 %f1, %f1, %f2;\n"],
               11: [b"max.f32 %f1, %f1, %f2;\n"]}
RED_ARBOL_ANTES = [
    b"    add.s32 %r5, %r5, %r2;\n"
    b"    bra $L_loop;\n"
    b"$L_parcial:\n"
    b"    cvta.to.shared.u64 %rd4, sdata;\n"
    b"    cvt.u64.u32 %rd5, %r4;\n"
    b"    shl.b64 %rd5, %rd5, 2;\n"
    b"    add.s64 %rd6, %rd4, %rd5;\n"
    b"    st.shared.f32 [%rd6], %f1;\n"
    b"    bar.sync 0;\n"
    b"    shr.u32 %r9, %r2, 1;\n"
    b"$L_arbol:\n"
    b"    setp.eq.u32 %p2, %r9, 0;\n"
    b"    @%p2 bra $L_arbol_fin;\n"
    b"    setp.lt.u32 %p3, %r4, %r9;\n"
    b"    @!%p3 bra $L_salta;\n"
    b"    cvt.u64.u32 %rd5, %r4;\n"
    b"    shl.b64 %rd5, %rd5, 2;\n"
    b"    add.s64 %rd6, %rd4, %rd5;\n"
    b"    ld.shared.f32 %f2, [%rd6];\n"
    b"    add.u32 %r10, %r4, %r9;\n"
    b"    cvt.u64.u32 %rd5, %r10;\n"
    b"    shl.b64 %rd5, %rd5, 2;\n"
    b"    add.s64 %rd7, %rd4, %rd5;\n"
    b"    ld.shared.f32 %f3, [%rd7];\n"
    b"    ",
]
RED_COMBINA2 = {10: [b"add.f32 %f2, %f2, %f3;\n"],
                11: [b"max.f32 %f2, %f2, %f3;\n"]}
RED_FIN = [
    b"    st.shared.f32 [%rd6], %f2;\n"
    b"$L_salta:\n"
    b"    bar.sync 0;\n"
    b"    shr.u32 %r9, %r9, 1;\n"
    b"    bra $L_arbol;\n"
    b"$L_arbol_fin:\n"
    b"    setp.ne.u32 %p1, %r4, 0;\n"
    b"    @%p1 bra $L_done;\n"
    b"    ld.shared.f32 %f1, [%rd4];\n"
    b"    st.global.f32 [%rd3], %f1;\n"
    b"$L_done:\n"
    b"    ret;\n"
    b"}\n",
]


def plantilla_ptx(op):
    if op in (5, 6, 7, 8):
        piezas = CABECERA + GRIDSTRIDE + ELEM_ANTES
        if op in (5, 6):
            piezas += ELEM_CARGA_Y
        return piezas + ELEM_COMPUTO[op] + ELEM_FIN
    if op == 9:
        return CABECERA + GRIDSTRIDE + MATMUL
    return (CABECERA + RED_ANTES + RED_IDENTIDAD[op]
            + RED_MEDIO + RED_COMBINA[op]
            + RED_ARBOL_ANTES + RED_COMBINA2[op]
            + RED_FIN)


# Emision en signos con cursor en r3: trozo de
# 8 B en 4 nodos (constante, guarda indexada,
# avance) en vez de los 7 de agrega_trozo, que
# releia OUT_LEN de arena en cada trozo. El slot
# OUT_LEN se sincroniza solo en los huecos
# decimal/hexa, que lo usan, y al cerrar.
def agrega_trozo2(p, datos):
    for k in range(0, len(datos), 8):
        palabra = int.from_bytes(
            datos[k:k + 8].ljust(8, b"\x00"), "little")
        p.const(1, palabra)
        p.n("STORE64X", 1, voidc.pack_x(0, 3, 1, OUT_B))
        avance = min(8, len(datos) - k)
        p.const(7, avance).n("ADD", 3, 7)
    return p


def agrega_hexa(p, prefijo):
    # 8 digitos hex del slot A, mayor primero:
    # la forma 0f........ de constante f32 en PTX.
    # Entra y sale con OUT_LEN sincronizado; el
    # cursor r3 se recarga al final.
    for desplaza in (28, 24, 20, 16, 12, 8, 4, 0):
        p.ld(1, A).const(7, desplaza).n("SHR", 1, 7)
        p.const(7, 15).n("AND", 1, 7).st(1, VAL)
        p.cmp_const(VAL, 10)
        p.salto("JB", f"{prefijo}_d{desplaza}")
        p.ld(1, VAL).const(7, 87).n("ADD", 1, 7)
        p.st(1, VAL).jmp(f"{prefijo}_g{desplaza}")
        p.etiqueta(f"{prefijo}_d{desplaza}")
        p.ld(1, VAL).const(7, 48).n("ADD", 1, 7)
        p.st(1, VAL)
        p.etiqueta(f"{prefijo}_g{desplaza}")
        p.ld(7, OUT_LEN).ld(1, VAL)
        p.n("STORE8X", 1,
            voidc.pack_x(0, 7, 1, OUT_B))
        p.inc_slot(OUT_LEN)
    p.ld(3, OUT_LEN)
    return p


def emite_piezas(p, piezas):
    for trozo in piezas:
        if isinstance(trozo, bytes):
            agrega_trozo2(p, trozo)
        elif trozo[0] == "dec":
            p.st(3, OUT_LEN)
            agrega_decimal(
                p, trozo[1],
                f"dec_{p.etiqueta_contador()}")
            p.ld(3, OUT_LEN)
        else:
            p.st(3, OUT_LEN)
            agrega_hexa(
                p, f"hexa_{p.etiqueta_contador()}")
    return p


def emite_ptx(p):
    p.const(3, 0)
    emite_piezas(p, CABECERA)
    p.cmp_const(OP, 9).salto("JEQ", "forma_matmul")
    p.cmp_const(OP, 10).salto("JAE", "forma_red")
    # Elementwise 5..8.
    emite_piezas(p, GRIDSTRIDE + ELEM_ANTES)
    p.cmp_const(OP, 7).salto("JAE", "elem_sin_y")
    emite_piezas(p, ELEM_CARGA_Y)
    p.etiqueta("elem_sin_y")
    for op in (5, 6, 7, 8):
        p.cmp_const(OP, op).salto("JEQ", f"op{op}")
    p.jmp("falla_spec")
    for op in (5, 6, 7, 8):
        p.etiqueta(f"op{op}")
        emite_piezas(p, ELEM_COMPUTO[op])
        p.jmp("elem_fin")
    p.etiqueta("elem_fin")
    emite_piezas(p, ELEM_FIN)
    p.jmp("cierra_emision")
    # Matmul 9.
    p.etiqueta("forma_matmul")
    emite_piezas(p, GRIDSTRIDE + MATMUL)
    p.jmp("cierra_emision")
    # Reducciones 10/11: identidad y combina por
    # rama, el resto compartido.
    p.etiqueta("forma_red")
    emite_piezas(p, RED_ANTES)
    p.cmp_const(OP, 10).salto("JEQ", "red_id10")
    emite_piezas(p, RED_IDENTIDAD[11])
    p.jmp("red_medio")
    p.etiqueta("red_id10")
    emite_piezas(p, RED_IDENTIDAD[10])
    p.etiqueta("red_medio")
    emite_piezas(p, RED_MEDIO)
    p.cmp_const(OP, 10).salto("JEQ", "red_comb10")
    emite_piezas(p, RED_COMBINA[11])
    p.jmp("red_arbol")
    p.etiqueta("red_comb10")
    emite_piezas(p, RED_COMBINA[10])
    p.etiqueta("red_arbol")
    emite_piezas(p, RED_ARBOL_ANTES)
    p.cmp_const(OP, 10).salto("JEQ", "red_comb2_10")
    emite_piezas(p, RED_COMBINA2[11])
    p.jmp("red_fin")
    p.etiqueta("red_comb2_10")
    emite_piezas(p, RED_COMBINA2[10])
    p.etiqueta("red_fin")
    emite_piezas(p, RED_FIN)
    p.etiqueta("cierra_emision")
    p.st(3, OUT_LEN)
    p.jmp("emision_fin")
    return p


def construye_base(llaves, ruta, emite):
    # Validacion spec v2 + escritura confinada +
    # recibo, compartido por gpu2-ptx y
    # gpu2-spirv; emite(p) deja el kernel en arena
    # y salta a emision_fin.
    if llaves is None:
        llaves = LLAVES
    p = Q()
    # Contador pa' etiquetas de decimal unicas por
    # hueco repetido (matmul repite d1/d2).
    p._contador = [0]

    def etiqueta_contador():
        p._contador[0] += 1
        return p._contador[0]
    p.etiqueta_contador = etiqueta_contador
    for d in llaves:
        p.n(d, 0, 0)
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, RUTA_B, ruta)

    p.n("READFILE", 3, 4).st(3, BASE).st(4, TAM)

    # Cabecera: tamano exacto, magia, version 2,
    # reservado cero. Nada se escribe aun.
    p.cmp_const(TAM, 72).salto("JNE", "falla_cabecera")
    for desp, esperado in ((0, MAGIA), (8, VERSION),
                           (64, 0)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, TMPV)
        p.cmp_const(TMPV, esperado)
        p.salto("JNE", "falla_cabecera")
    for desp, slot in ((16, OP), (24, D0),
                       (32, BLOQUE), (40, A),
                       (48, D1), (56, D2)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, slot)

    # op 5..11, bloque potencia de dos 32..1024.
    p.cmp_const(OP, 5).salto("JB", "falla_spec")
    p.cmp_const(OP, 12).salto("JAE", "falla_spec")
    p.cmp_const(BLOQUE, 32).salto("JB", "falla_spec")
    p.cmp_const(BLOQUE, 1025).salto("JAE", "falla_spec")
    p.ld(1, BLOQUE).const(7, 1).n("SUB", 1, 7)
    p.ld(2, BLOQUE).n("AND", 1, 2).st(1, TMPV)
    p.cmp_const(TMPV, 0).salto("JNE", "falla_spec")

    p.cmp_const(OP, 9).salto("JEQ", "es_matmul")
    # Elementwise/reduccion: d0=n, d1=d2=0.
    p.cmp_const(D0, 1).salto("JB", "falla_spec")
    p.cmp_const(D0, N_MAX + 1).salto("JAE", "falla_spec")
    p.cmp_const(D1, 0).salto("JNE", "falla_spec")
    p.cmp_const(D2, 0).salto("JNE", "falla_spec")
    p.copia_slot(TOTAL, D0)
    p.cmp_const(OP, 6).salto("JEQ", "a_exige")
    p.cmp_const(OP, 8).salto("JEQ", "a_exige")
    p.cmp_const(A, 0).salto("JNE", "falla_spec")
    p.jmp("spec_ok")
    p.etiqueta("a_exige")
    # a: bits f32 bajos, altos cero, finito, no
    # cero ni -0 (magnitud distinta de cero).
    p.cmp_const(A, 1 << 32).salto("JAE", "falla_spec")
    p.ld(1, A).const(7, 0x7FFFFFFF).n("AND", 1, 7)
    p.st(1, TMPV)
    p.cmp_const(TMPV, 0).salto("JEQ", "falla_spec")
    p.ld(1, A).const(7, 23).n("SHR", 1, 7)
    p.const(7, 255).n("AND", 1, 7).st(1, TMPV)
    p.cmp_const(TMPV, 255).salto("JEQ", "falla_spec")
    p.jmp("spec_ok")

    p.etiqueta("es_matmul")
    for slot in (D0, D1, D2):
        p.cmp_const(slot, 1).salto("JB", "falla_spec")
        p.cmp_const(slot, DIM_MAX + 1)
        p.salto("JAE", "falla_spec")
    p.cmp_const(A, 0).salto("JNE", "falla_spec")
    # TOTAL = M*N (<= 4096*4096, cabe) y trabajo
    # M*N*K acotado, en 64 bits sin envoltura.
    p.ld(1, D0).ld(2, D1).n("MUL", 1, 2).st(1, TOTAL)
    p.ld(1, TOTAL).ld(2, D2).n("MUL", 1, 2).st(1, TMPV)
    p.cmp_const(TMPV, TRABAJO_MAX + 1)
    p.salto("JAE", "falla_spec")
    p.etiqueta("spec_ok")

    p.pon(OUT_LEN, 0)
    emite(p)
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
    for slot in (OP, D0, BLOQUE, D1, D2, A,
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


def construye(llaves=None):
    return construye_base(llaves, RUTA_PTX, emite_ptx)


# --- Oraculo Python: misma spec, PTX y semantica
# f32 exacta, pa' verificar sin confiar en signos.
def empaqueta(op, d0, bloque, a_bits=0, d1=0, d2=0):
    return struct.pack(
        "<9Q", MAGIA, VERSION, op, d0, bloque,
        a_bits & 0xFFFFFFFF, d1, d2, 0)


def bits_f32(v):
    return struct.unpack("<I", struct.pack("<f", v))[0]


def f32_de_bits(b):
    return struct.unpack("<f", struct.pack("<I", b))[0]


def ptx_esperado(op, d0, bloque, a_bits=0, d1=0, d2=0):
    valores = {D0: d0, BLOQUE: bloque, D1: d1,
               D2: d2, TOTAL: d0 * d1 if op == 9 else d0}
    salida = b""
    for trozo in plantilla_ptx(op):
        if isinstance(trozo, bytes):
            salida += trozo
        elif trozo[0] == "dec":
            salida += str(valores[trozo[1]]).encode()
        else:
            salida += f"{a_bits & 0xFFFFFFFF:08x}".encode()
    return salida


fnv1a64 = hg.fnv1a64


def salida_esperada(op, d0, bloque, a_bits=0, d1=0,
                    d2=0, datos=None):
    if datos is None:
        datos = ptx_esperado(op, d0, bloque, a_bits,
                             d1, d2)
    return [1, op, d0, bloque, d1, d2,
            a_bits & 0xFFFFFFFF, len(datos),
            fnv1a64(datos)]


def _redondea_f32(fr):
    # Fraction exacta -> bits f32, redondeo al mas
    # cercano par, con subnormales e infinito por
    # desbordamiento como IEEE 754.
    if fr == 0:
        return 0
    signo = 0
    if fr < 0:
        signo = 1 << 31
        fr = -fr
    # Exponente e tal que 2^e <= fr < 2^(e+1).
    e = fr.numerator.bit_length() \
        - fr.denominator.bit_length()
    if Fraction(2) ** e > fr:
        e -= 1
    elif Fraction(2) ** (e + 1) <= fr:
        e += 1
    if e >= -126:
        # Normal: mantisa de 24 bits.
        escalado = fr / Fraction(2) ** (e - 23)
        m = _entero_redondeado(escalado)
        if m == 1 << 24:
            m >>= 1
            e += 1
        if e > 127:
            return signo | 0x7F800000
        return signo | ((e + 127) << 23) | (m - (1 << 23))
    # Subnormal o cero: paso fijo 2^-149.
    escalado = fr / Fraction(2) ** -149
    m = _entero_redondeado(escalado)
    if m == 1 << 23:
        return signo | (1 << 23)
    return signo | m


def _entero_redondeado(fr):
    entero = fr.numerator // fr.denominator
    resto = fr - entero
    if resto > Fraction(1, 2) or (
            resto == Fraction(1, 2)
            and entero % 2 == 1):
        entero += 1
    return entero


def _exacto(bits):
    # Bits f32 finito -> Fraction exacta.
    signo = -1 if bits >> 31 else 1
    exp = (bits >> 23) & 0xFF
    mantisa = bits & 0x7FFFFF
    assert exp != 0xFF, hex(bits)
    if exp == 0:
        return signo * Fraction(mantisa, 1 << 149)
    return signo * Fraction(
        (1 << 23) + mantisa, 1 << 23) \
        * Fraction(2) ** (exp - 127)


def simula(op, d0, bloque, a_bits, x, y, d1=0, d2=0):
    # Semantica f32 del kernel sobre listas de
    # bits f32: lo que la GPU calcularia con
    # entradas finitas. Devuelve bits f32.
    if op in (5, 6, 7, 8):
        salida = []
        for i in range(d0):
            if op == 5:
                r = _exacto(x[i]) + _exacto(y[i])
            elif op == 6:
                r = _exacto(a_bits) * _exacto(x[i]) \
                    + _exacto(y[i])
            elif op == 7:
                salida.append(
                    x[i] if _exacto(x[i]) > 0 else 0)
                continue
            else:
                r = _exacto(a_bits) * _exacto(x[i])
            salida.append(_redondea_f32(r))
        return salida
    if op == 9:
        m, n, k = d0, d1, d2
        salida = []
        for fila in range(m):
            for col in range(n):
                acc = 0
                for kk in range(k):
                    r = _exacto(x[fila * k + kk]) \
                        * _exacto(y[kk * n + col]) \
                        + _exacto(acc)
                    acc = _redondea_f32(r)
                salida.append(acc)
        return salida
    # Reduccion: parcial por hilo y arbol exactos
    # como el kernel, con el bloque de la spec.
    parcial = []
    for tid in range(bloque):
        acc = 0 if op == 10 else 0xFF800000
        i = tid
        while i < d0:
            if op == 10:
                acc = _redondea_f32(
                    _exacto(acc) + _exacto(x[i]))
            else:
                if _exacto(x[i]) > _exacto(acc) \
                        if acc != 0xFF800000 else True:
                    acc = x[i]
            i += bloque
        parcial.append(acc)
    stride = bloque // 2
    while stride:
        for tid in range(stride):
            if op == 10:
                parcial[tid] = _redondea_f32(
                    _exacto(parcial[tid])
                    + _exacto(parcial[tid + stride]))
            else:
                a_, b_ = parcial[tid], \
                    parcial[tid + stride]
                if a_ == 0xFF800000:
                    parcial[tid] = b_
                elif b_ != 0xFF800000 and \
                        _exacto(b_) > _exacto(a_):
                    parcial[tid] = b_
        stride //= 2
    return [parcial[0]]


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "gpu2-ptx.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"gpu2-ptx.signos: {len(prog.nodes) + 1} nodos")
