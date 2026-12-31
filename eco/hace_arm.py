#!/usr/bin/env python3
# Ecosistema void v56 alcance ARM64: ensamblador cruzado
# en signos. `eco/arm64` lee config (argv[1], llave
# disco.leer): VOID-ARM64-1 / N (0..93) / ruta-salida.
# Codifica en signos, campo a campo (base | campos
# corridos), un programa AArch64 que calcula fib(N)
# iterativo en u64, lo pasa a decimal en la pila y lo
# escribe con svc write, y lo envuelve en ELF64
# e_machine=183 con un PT_LOAD R+X. La salida se abre
# por nombre confinado al cwd con llave
# archivo.escribir solo tras validar la config; N fuera
# de rango o magia mala sale 9 sin tocar la salida.
# Sin llave disco.leer o archivo.escribir no compila.
# Solo autoria: compilar corre signos -> grafo ->
# voidc-auto -> ELF x86-64; el ELF ARM64 lo emite el
# programa void en corrida. Sin emojis en codigo.
import os, struct, sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
from hace_firma import (P, CFG, CFGLEN, POS, I, J, T1, T2,
                        BYTEV, SAL_PQ, FD_REM, ESCRITO,
                        _cfg_byte, _cfg_copia, _cfg_ruta)

# Slots propios, tras los de hace_firma/hace_registro.
NVAL, CUR, WORD, TOTAL_OUT = 2600, 2601, 2602, 2603
OUT_B = 65536            # buffer del ELF ARM64 en arena
ARENA_TAM = 131072
BASE_VADDR = 0x400000
CABECERA = 120           # ELF64 64 B + un phdr 56 B
MAGIA_CFG = b"VOID-ARM64-1\n"

# Instrucciones AArch64 del programa fib: (base, campos)
# con campo = (valor, corrimiento); valor int, o
# ("n", corrimiento) pa' el N de la config. Los saltos
# llevan el desplazamiento ya resuelto por autoria; la
# codificacion campo a campo corre en signos.
def _insns():
    lista = []
    etiquetas = {}

    def pon(nombre=None):
        if nombre:
            etiquetas[nombre] = len(lista)
        return len(lista)

    def movz(rd, imm):
        if imm == "n":
            lista.append((0xD2800000, [("n", 5), (rd, 0)]))
        else:
            lista.append((0xD2800000,
                          [(imm, 5), (rd, 0)]))

    def mov(rd, rm):
        lista.append((0xAA0003E0, [(rm, 16), (rd, 0)]))

    def add_reg(rd, rn, rm):
        lista.append((0x8B000000,
                      [(rm, 16), (rn, 5), (rd, 0)]))

    def sub_reg(rd, rn, rm):
        lista.append((0xCB000000,
                      [(rm, 16), (rn, 5), (rd, 0)]))

    def add_imm(rd, rn, imm):
        lista.append((0x91000000,
                      [(imm, 10), (rn, 5), (rd, 0)]))

    def sub_imm(rd, rn, imm):
        lista.append((0xD1000000,
                      [(imm, 10), (rn, 5), (rd, 0)]))

    def cmp_reg(rn, rm):
        lista.append((0xEB00001F, [(rm, 16), (rn, 5)]))

    def cmp_imm(rn, imm):
        lista.append((0xF100001F, [(imm, 10), (rn, 5)]))

    def strb(rt, rn):
        lista.append((0x39000000, [(rn, 5), (rt, 0)]))

    def svc():
        lista.append((0xD4000001, []))

    saltos = []

    def b_cond(cond, destino):
        saltos.append((len(lista), "cond", cond, destino))
        lista.append(None)

    def b(destino):
        saltos.append((len(lista), "b", 0, destino))
        lista.append(None)

    movz(0, 0)                 # a = 0
    movz(1, 1)                 # b = 1
    movz(2, 0)                 # i = 0
    movz(3, "n")               # n de la config
    pon("bucle")
    cmp_reg(2, 3)
    b_cond(10, "listo")        # b.ge listo
    add_reg(4, 0, 1)           # t = a + b
    mov(0, 1)
    mov(1, 4)
    add_imm(2, 2, 1)
    b("bucle")
    pon("listo")
    sub_imm(31, 31, 64)        # sp -= 64
    add_imm(9, 31, 64)         # x9 = fin del buffer
    mov(10, 9)                 # x10 = cursor
    sub_imm(10, 10, 1)
    movz(6, 10)                # '\n'
    strb(6, 10)
    pon("digito")
    movz(7, 10)
    lista.append((0x9AC00800, [(7, 16), (0, 5), (5, 0)]))
    # msub x6, x5, x7, x0: resto = x0 - cociente * 10
    lista.append((0x9B008000,
                  [(7, 16), (0, 10), (5, 5), (6, 0)]))
    add_imm(6, 6, 48)          # '0' + resto
    sub_imm(10, 10, 1)
    strb(6, 10)
    mov(0, 5)
    cmp_imm(0, 0)
    b_cond(1, "digito")        # b.ne digito
    sub_reg(2, 9, 10)          # largo
    mov(1, 10)                 # ptr
    movz(0, 1)                 # fd stdout
    movz(8, 64)                # write
    svc()
    movz(0, 0)
    movz(8, 93)                # exit
    svc()
    for idx, tipo, cond, destino in saltos:
        desp = etiquetas[destino] - idx
        if tipo == "cond":
            lista[idx] = (0x54000000,
                          [(desp & 0x7FFFF, 5), (cond, 0)])
        else:
            lista[idx] = (0x14000000,
                          [(desp & 0x3FFFFFF, 0)])
    return lista


INSNS = _insns()
TOTAL_ELF = CABECERA + 4 * len(INSNS)


def palabras(n):
    # Oraculo de autoria: las mismas palabras que el
    # programa en signos codifica campo a campo.
    out = []
    for base, campos in INSNS:
        w = base
        for valor, corr in campos:
            if valor == "n":
                valor = n
            w |= (valor & 0xFFFFFFFF) << corr
        out.append(w & 0xFFFFFFFF)
    return out


def elf_esperado(n):
    # Oraculo ELF64 AArch64 byte a byte pa' las pruebas.
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    ehdr = ident + struct.pack(
        "<HHIQQQIHHHHHH", 2, 183, 1,
        BASE_VADDR + CABECERA, 64, 0, 0, 64, 56, 1,
        0, 0, 0)
    phdr = struct.pack(
        "<IIQQQQQQ", 1, 5, 0, BASE_VADDR, BASE_VADDR,
        TOTAL_ELF, TOTAL_ELF, 0x1000)
    codigo = b"".join(struct.pack("<I", w)
                       for w in palabras(n))
    return ehdr + phdr + codigo


def _pon_bytes(p, off, datos):
    for i, b in enumerate(datos):
        p.pon(I, off + i).const(1, b)
        p.st_byte_arena(1, OUT_B, I)
    return p


def _pon_u(p, off, valor, tam):
    return _pon_bytes(p, off,
                      valor.to_bytes(tam, "little"))


def _emite_palabra(p, base, campos):
    # WORD = base | campos corridos, en signos; luego la
    # subrutina emite la guarda LE y avanza CUR.
    p.pon(WORD, base)
    for valor, corr in campos:
        if valor == "n":
            p.ld(1, NVAL)
        else:
            p.const(1, valor)
        if corr:
            p.const(7, corr).n("SHL", 1, 7)
        p.ld(2, WORD).n("OR", 1, 2).st(1, WORD)
    return p.n("CALL", p.lab("emite"))


def _decimal_cero(p, dst, maximo):
    # Como _cfg_decimal pero 0 vale: fib(0) es borde real.
    ini, fin = p.nueva("arm_num"), p.nueva("arm_num_fin")
    p.pon(T1, 0).pon(T2, 0).etiqueta(ini)
    p.ld(1, POS).ld(2, CFGLEN).n("CMP", 1, 2)
    p.salto("JAE", "invalido")
    _cfg_byte(p).st(1, BYTEV)
    p.ld(1, BYTEV).const(7, 10).n("CMP", 1, 7)
    p.salto("JEQ", fin)
    p.ld(1, BYTEV).const(7, 48).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, BYTEV).const(7, 58).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, T1).const(7, 10).n("MUL", 1, 7)
    p.ld(2, BYTEV).n("ADD", 1, 2)
    p.const(7, 48).n("SUB", 1, 7).st(1, T1)
    p.ld(1, T1).const(7, maximo + 1).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.inc(T2).inc(POS).jmp(ini)
    p.etiqueta(fin)
    p.ld(1, T2).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "invalido")
    p.inc(POS).ld(1, T1).st(1, dst)
    return p


def construye(llaves=None):
    decl = llaves or ["LLAVE_DISCO_LEER",
                      "LLAVE_ARCHIVO_ESCRIBIR"]
    p = P(declaraciones=decl)
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    p.n("READFILE", 1, 2).st(1, CFG).st(2, CFGLEN)
    _cfg_copia(p)
    # Magia exacta, byte a byte en signos.
    for i, b in enumerate(MAGIA_CFG):
        p.pon(POS, i)
        _cfg_byte(p).const(7, b).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    p.pon(POS, len(MAGIA_CFG))
    _decimal_cero(p, NVAL, 93)
    _cfg_ruta(p, SAL_PQ)
    # Cabecera ELF64 + phdr en el buffer de salida.
    _pon_bytes(p, 0, b"\x7fELF" + bytes([2, 1, 1, 0])
               + b"\0" * 8)
    _pon_u(p, 16, 2, 2)                 # ET_EXEC
    _pon_u(p, 18, 183, 2)               # EM_AARCH64
    _pon_u(p, 20, 1, 4)
    _pon_u(p, 24, BASE_VADDR + CABECERA, 8)
    _pon_u(p, 32, 64, 8)                # phoff
    _pon_u(p, 40, 0, 8)
    _pon_u(p, 48, 0, 4)
    _pon_u(p, 52, 64, 2)
    _pon_u(p, 54, 56, 2)
    _pon_u(p, 56, 1, 2)
    _pon_u(p, 58, 0, 2)
    _pon_u(p, 60, 0, 2)
    _pon_u(p, 62, 0, 2)
    _pon_u(p, 64, 1, 4)                 # PT_LOAD
    _pon_u(p, 68, 5, 4)                 # R+X
    _pon_u(p, 72, 0, 8)
    _pon_u(p, 80, BASE_VADDR, 8)
    _pon_u(p, 88, BASE_VADDR, 8)
    _pon_u(p, 96, TOTAL_ELF, 8)
    _pon_u(p, 104, TOTAL_ELF, 8)
    _pon_u(p, 112, 0x1000, 8)
    # Codigo AArch64 codificado campo a campo en signos.
    p.pon(CUR, CABECERA)
    for base, campos in INSNS:
        _emite_palabra(p, base, campos)
    p.pon(TOTAL_OUT, TOTAL_ELF)
    # Escribe la salida confinada; error -errno visible.
    p.ld(4, SAL_PQ).archivo_abre_escribir(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JGE", "arm_abierto")
    p.n("MOV", 4, 1).jmp("arm_error")
    p.etiqueta("arm_abierto").st(1, FD_REM)
    p.pon(ESCRITO, 0).etiqueta("arm_escribe")
    p.ld(1, ESCRITO).ld(2, TOTAL_OUT).n("CMP", 1, 2)
    p.salto("JAE", "arm_escrito")
    p.ld(4, FD_REM)
    p.n("MOV", 5, 0).const(7, OUT_B).n("ADD", 5, 7)
    p.ld(2, ESCRITO).n("ADD", 5, 2)
    p.ld(7, TOTAL_OUT).ld(2, ESCRITO).n("SUB", 7, 2)
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", "arm_positivo")
    p.const(4, 0).jmp("arm_error")
    p.etiqueta("arm_positivo")
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JGE", "arm_suma")
    p.n("MOV", 4, 1).jmp("arm_error")
    p.etiqueta("arm_suma")
    p.ld(2, ESCRITO).n("ADD", 2, 1).st(2, ESCRITO)
    p.jmp("arm_escribe")
    p.etiqueta("arm_escrito")
    p.ld(4, FD_REM).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JGE", "arm_sync")
    p.n("MOV", 4, 1).jmp("arm_error")
    p.etiqueta("arm_sync")
    p.ld(4, FD_REM).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JGE", "arm_cerrado")
    p.n("MOV", 4, 1).jmp("arm_error")
    p.etiqueta("arm_cerrado")
    p.ld(1, NVAL).n("PRINT", 1)
    p.ld(1, TOTAL_OUT).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("invalido")
    p.const(1, 0).n("PRINT", 1)
    p.const(7, 9).n("EXIT", 7)
    p.etiqueta("arm_error").n("PRINT", 4)
    p.const(7, 9).n("EXIT", 7)
    # emite: WORD en LE a OUT_B+CUR, CUR += 4.
    p.etiqueta("emite").pon(J, 0)
    p.etiqueta("emite_byte")
    p.ld(1, J).const(7, 4).n("CMP", 1, 7)
    p.salto("JAE", "emite_fin")
    p.ld(1, WORD).ld(2, J).const(7, 8).n("MUL", 2, 7)
    p.n("SHR", 1, 2).const(7, 255).n("AND", 1, 7)
    p.st(1, T1)
    p.ld(1, CUR).ld(2, J).n("ADD", 1, 2).st(1, I)
    p.ld(1, T1).st_byte_arena(1, OUT_B, I)
    p.inc(J).jmp("emite_byte")
    p.etiqueta("emite_fin")
    p.ld(1, CUR).const(7, 4).n("ADD", 1, 7).st(1, CUR)
    p.n("RET")
    return p

# --- v57 backend ARM64 general, extendido en v67 ------
# Config: VOID-ARM64-GEN-1 / ruta-salida / registros
# numericos de 5 campos (op a b c d) separados por
# espacio o salto. op 0 define etiqueta a en la
# instruccion actual; el resto se guarda (max
# GEN_LIMITE, 4096 desde v67 pa' que quepa voidc
# corriendo en ARM, 8192 desde v73 y 16384
# desde v81 pa' que quepa
# el handler SIMD VEC/NEON de voidc-arm64,
# etiquetas 1..511 desde v81 pa' que quepa el
# handler EXTERNA de voidc-arm64) y una segunda
# pasada en signos
# valida rangos, resuelve etiquetas y codifica
# AArch64. Saltos b/bl/b.cond/cbz/cbnz/adr calculan
# desplazamiento en signos. v67 suma ops 28..36:
# movn, lslv/lsrv/asrv, ldr/str indexados por
# registro (x8 y byte) y brk. Buffers derivados del
# limite en _gen_layout: config, arreglos de campos,
# etiquetas y salida crecen juntos, sin numeros
# magicos sueltos en el cuerpo.
MAGIA_GEN = b"VOID-ARM64-GEN-1\n"
GEN_LIMITE = 16384
GEN_CFG_B = 32768


def _gen_layout(limite=GEN_LIMITE):
    cfg_cap = max(8192, limite * 24)
    ops_b = GEN_CFG_B + cfg_cap
    stride = limite * 8
    lab_b = ops_b + 5 * stride
    out_b = lab_b + 4096
    arena_tam = out_b + CABECERA + 4 * limite + 4096
    return cfg_cap, ops_b, stride, lab_b, out_b, arena_tam


(GEN_CFG_CAP, GEN_OPS_B, GEN_STRIDE, GEN_LAB_B,
 GEN_OUT_B, GEN_ARENA_TAM) = _gen_layout()
(G_COUNT, G_FIELD, G_TOK, G_OP, G_A, G_B, G_C, G_D,
 G_IDX, G_TGT, G_DESP) = range(2610, 2621)

# op: (base, [(campo, corrimiento, mascara), ...])
# campo: a/b/c/d, o especial desp26/desp19/adr.
GEN_TABLA = {
    1: (0xD2800000, [("c", 21, 3), ("b", 5, 0xFFFF),
                     ("a", 0, 31)]),          # movz
    2: (0xF2800000, [("c", 21, 3), ("b", 5, 0xFFFF),
                     ("a", 0, 31)]),          # movk
    3: (0xAA0003E0, [("b", 16, 31), ("a", 0, 31)]),
    4: (0x8B000000, [("c", 16, 31), ("b", 5, 31),
                     ("a", 0, 31)]),          # add reg
    5: (0xCB000000, [("c", 16, 31), ("b", 5, 31),
                     ("a", 0, 31)]),          # sub reg
    6: (0x9B007C00, [("c", 16, 31), ("b", 5, 31),
                     ("a", 0, 31)]),          # mul
    7: (0x91000000, [("c", 10, 0xFFF), ("b", 5, 31),
                     ("a", 0, 31)]),          # add imm
    8: (0xD1000000, [("c", 10, 0xFFF), ("b", 5, 31),
                     ("a", 0, 31)]),          # sub imm
    9: (0xEB00001F, [("b", 16, 31), ("a", 5, 31)]),
    10: (0xF100001F, [("b", 10, 0xFFF), ("a", 5, 31)]),
    11: (0x14000000, [("desp26", 0, 0x3FFFFFF)]),
    12: (0x54000000, [("desp19", 5, 0x7FFFF),
                      ("a", 0, 15)]),
    13: (0x94000000, [("desp26", 0, 0x3FFFFFF)]),
    14: (0xD65F0000, [("a", 5, 31)]),          # ret
    15: (0xF9400000, [("c8", 10, 0xFFF), ("b", 5, 31),
                      ("a", 0, 31)]),          # ldr
    16: (0xF9000000, [("c8", 10, 0xFFF), ("b", 5, 31),
                      ("a", 0, 31)]),          # str
    17: (0x39400000, [("c", 10, 0xFFF), ("b", 5, 31),
                      ("a", 0, 31)]),          # ldrb
    18: (0x39000000, [("c", 10, 0xFFF), ("b", 5, 31),
                      ("a", 0, 31)]),          # strb
    19: (0x9AC00800, [("c", 16, 31), ("b", 5, 31),
                      ("a", 0, 31)]),          # udiv
    20: (0x9B008000, [("c", 16, 31), ("d", 10, 31),
                      ("b", 5, 31), ("a", 0, 31)]),
    21: (0xD4000001, []),                      # svc
    22: (0x8A000000, [("c", 16, 31), ("b", 5, 31),
                      ("a", 0, 31)]),          # and
    23: (0xAA000000, [("c", 16, 31), ("b", 5, 31),
                      ("a", 0, 31)]),          # orr
    24: (0xCA000000, [("c", 16, 31), ("b", 5, 31),
                      ("a", 0, 31)]),          # eor
    25: (0x10000000, [("adr", 0, 0)]),         # adr
    26: (0xB4000000, [("desp19", 5, 0x7FFFF),
                      ("a", 0, 31)]),          # cbz
    27: (0xB5000000, [("desp19", 5, 0x7FFFF),
                      ("a", 0, 31)]),          # cbnz
    28: (0x92800000, [("c", 21, 3), ("b", 5, 0xFFFF),
                      ("a", 0, 31)]),          # movn
    29: (0x9AC02000, [("c", 16, 31), ("b", 5, 31),
                      ("a", 0, 31)]),          # lslv
    30: (0x9AC02400, [("c", 16, 31), ("b", 5, 31),
                      ("a", 0, 31)]),          # lsrv
    31: (0x9AC02800, [("c", 16, 31), ("b", 5, 31),
                      ("a", 0, 31)]),          # asrv
    32: (0xF8607800, [("c", 16, 31), ("b", 5, 31),
                      ("a", 0, 31)]),          # ldr [b+c*8]
    33: (0xF8207800, [("c", 16, 31), ("b", 5, 31),
                      ("a", 0, 31)]),          # str [b+c*8]
    34: (0x38606800, [("c", 16, 31), ("b", 5, 31),
                      ("a", 0, 31)]),          # ldrb [b+c]
    35: (0x38206800, [("c", 16, 31), ("b", 5, 31),
                      ("a", 0, 31)]),          # strb [b+c]
    36: (0xD4200000, []),                      # brk
}


def _gen_valida(op, a, b, c, d):
    reg = lambda v: 0 <= v <= 31
    if op in (1, 2, 28):
        return reg(a) and b <= 65535 and c in (0, 1, 2, 3)
    if op == 3:
        return reg(a) and reg(b)
    if op in (4, 5, 6, 19, 22, 23, 24, 29, 30, 31,
              32, 33, 34, 35):
        return reg(a) and reg(b) and reg(c)
    if op in (7, 8):
        return reg(a) and reg(b) and c <= 4095
    if op == 9:
        return reg(a) and reg(b)
    if op == 10:
        return reg(a) and b <= 4095
    if op in (11, 13):
        return a <= 511
    if op == 12:
        return a <= 15 and b <= 511
    if op == 14:
        return reg(a)
    if op in (15, 16):
        return reg(a) and reg(b) and c <= 32760 and c % 8 == 0
    if op in (17, 18):
        return reg(a) and reg(b) and c <= 4095
    if op == 20:
        return reg(a) and reg(b) and reg(c) and reg(d)
    if op in (21, 36):
        return True
    if op == 25:
        return reg(a) and b <= 511
    if op in (26, 27):
        return reg(a) and b <= 511
    return False


def palabras_general(registros, limite=GEN_LIMITE):
    etiquetas = {}
    insns = []
    for op, a, b, c, d in registros:
        if op == 0:
            assert a <= 511 and a not in etiquetas
            etiquetas[a] = len(insns)
        else:
            assert _gen_valida(op, a, b, c, d), (op, a, b, c, d)
            insns.append((op, a, b, c, d))
    assert 1 <= len(insns) <= limite
    out = []
    for idx, (op, a, b, c, d) in enumerate(insns):
        base, campos = GEN_TABLA[op]
        w = base
        vals = {"a": a, "b": b, "c": c, "d": d, "c8": c // 8}
        for campo, corr, mascara in campos:
            if campo in ("desp26", "desp19"):
                lab = a if op in (11, 13) else b
                assert lab in etiquetas
                valor = (etiquetas[lab] - idx) & mascara
            elif campo == "adr":
                assert b in etiquetas
                desp = ((etiquetas[b] - idx) * 4) & 0x1FFFFF
                valor = ((desp & 3) << 29) | ((desp >> 2) << 5) | a
                w |= valor
                continue
            else:
                valor = vals[campo] & mascara
            w |= valor << corr
        out.append(w & 0xFFFFFFFF)
    return out


def elf_general(registros, limite=GEN_LIMITE):
    codigo = b"".join(struct.pack("<I", w)
                       for w in palabras_general(
                           registros, limite))
    total = CABECERA + len(codigo)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    ehdr = ident + struct.pack(
        "<HHIQQQIHHHHHH", 2, 183, 1,
        BASE_VADDR + CABECERA, 64, 0, 0, 64, 56, 1,
        0, 0, 0)
    phdr = struct.pack(
        "<IIQQQQQQ", 1, 5, 0, BASE_VADDR, BASE_VADDR,
        total, total, 0x1000)
    return ehdr + phdr + codigo


def _gen_max(p, slot, maximo):
    p.ld(1, slot).const(7, maximo + 1).n("CMP", 1, 7)
    return p.salto("JAE", "invalido")


def _gen_campo(p, slot, corr, mascara):
    p.ld(1, slot).const(7, mascara).n("AND", 1, 7)
    if corr:
        p.const(7, corr).n("SHL", 1, 7)
    return p.ld(2, WORD).n("OR", 1, 2).st(1, WORD)


def _gen_cfg_copia(p, cap):
    # Como _cfg_copia de hace_firma pero con capacidad
    # derivada del limite: la config de voidc-arm64 no
    # cabe en los 8192 B historicos.
    p.ld(1, CFGLEN).const(7, cap + 1).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.pon(I, 0).etiqueta("cfg_copia")
    p.ld(1, I).ld(2, CFGLEN).n("CMP", 1, 2)
    p.salto("JAE", "cfg_copia_fin")
    p.ld_byte_ptr(1, CFG, I)
    p.st_byte_arena(1, GEN_CFG_B, I)
    p.inc(I).jmp("cfg_copia")
    p.etiqueta("cfg_copia_fin")
    p.n("MOV", 1, 0).const(7, GEN_CFG_B).n("ADD", 1, 7)
    return p.st(1, CFG)


def _gen_desp(p, lab_slot, mascara, corr, lab_b):
    # G_TGT = etiquetas[lab]; 9999 = ausente.
    p.ld_arr(1, lab_b, lab_slot).st(1, G_TGT)
    p.ld(1, G_TGT).const(7, 9999).n("CMP", 1, 7)
    p.salto("JEQ", "invalido")
    p.ld(1, G_TGT).ld(2, G_IDX).n("SUB", 1, 2).st(1, G_DESP)
    return _gen_campo(p, G_DESP, corr, mascara)


def construye_general(llaves=None, limite=GEN_LIMITE):
    decl = llaves or ["LLAVE_DISCO_LEER",
                      "LLAVE_ARCHIVO_ESCRIBIR"]
    (cfg_cap, ops_b, stride, lab_b, out_b,
     arena_tam) = _gen_layout(limite)
    p = P(declaraciones=decl)
    p.const(7, arena_tam).n("ALLOC", 0, 7)
    p.const(6, 0)
    p.n("READFILE", 1, 2).st(1, CFG).st(2, CFGLEN)
    _gen_cfg_copia(p, cfg_cap)
    for i, b in enumerate(MAGIA_GEN):
        p.pon(POS, i)
        _cfg_byte(p).const(7, b).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    p.pon(POS, len(MAGIA_GEN))
    _cfg_ruta(p, SAL_PQ)
    # Etiquetas ausentes = 9999.
    p.pon(I, 0).etiqueta("gen_lab_ini")
    p.ld(1, I).const(7, 512).n("CMP", 1, 7)
    p.salto("JAE", "gen_parse")
    p.const(1, 9999).st_arr(1, lab_b, I)
    p.inc(I).jmp("gen_lab_ini")
    p.pon(G_COUNT, 0).pon(G_FIELD, 0)
    # Parser: tokens decimales separados por blanco.
    p.etiqueta("gen_parse")
    p.etiqueta("gen_skip")
    p.ld(1, POS).ld(2, CFGLEN).n("CMP", 1, 2)
    p.salto("JAE", "gen_fin_parse")
    _cfg_byte(p).st(1, BYTEV)
    for blanco in (10, 32, 9, 13):
        p.ld(1, BYTEV).const(7, blanco).n("CMP", 1, 7)
        p.salto("JEQ", "gen_skip_inc")
    p.jmp("gen_token")
    p.etiqueta("gen_skip_inc").inc(POS).jmp("gen_skip")
    p.etiqueta("gen_token").pon(T1, 0).pon(T2, 0)
    p.etiqueta("gen_digito")
    p.ld(1, POS).ld(2, CFGLEN).n("CMP", 1, 2)
    p.salto("JAE", "gen_token_fin")
    _cfg_byte(p).st(1, BYTEV)
    for blanco in (10, 32, 9, 13):
        p.ld(1, BYTEV).const(7, blanco).n("CMP", 1, 7)
        p.salto("JEQ", "gen_token_fin")
    p.ld(1, BYTEV).const(7, 48).n("CMP", 1, 7)
    p.salto("JB", "invalido")
    p.ld(1, BYTEV).const(7, 58).n("CMP", 1, 7)
    p.salto("JAE", "invalido")
    p.ld(1, T1).const(7, 10).n("MUL", 1, 7)
    p.ld(2, BYTEV).n("ADD", 1, 2)
    p.const(7, 48).n("SUB", 1, 7).st(1, T1)
    _gen_max(p, T1, 1000000)
    p.inc(T2).inc(POS).jmp("gen_digito")
    p.etiqueta("gen_token_fin")
    p.ld(1, T2).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "invalido")
    p.copia_slot(G_TOK, T1)
    # Guarda el campo actual del registro.
    for campo, slot in enumerate((G_OP, G_A, G_B, G_C, G_D)):
        p.ld(1, G_FIELD).const(7, campo).n("CMP", 1, 7)
        p.salto("JEQ", f"gen_campo{campo}")
    p.jmp("invalido")
    for campo, slot in enumerate((G_OP, G_A, G_B, G_C, G_D)):
        p.etiqueta(f"gen_campo{campo}").copia_slot(slot, G_TOK)
        p.jmp("gen_campo_fin")
    p.etiqueta("gen_campo_fin").inc(G_FIELD)
    p.ld(1, G_FIELD).const(7, 5).n("CMP", 1, 7)
    p.salto("JB", "gen_parse")
    p.pon(G_FIELD, 0)
    # Registro completo: etiqueta o instruccion.
    p.ld(1, G_OP).const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", "gen_guarda")
    _gen_max(p, G_A, 511)
    p.ld_arr(1, lab_b, G_A).const(7, 9999)
    p.n("CMP", 1, 7).salto("JNE", "invalido")
    p.ld(1, G_COUNT).st_arr(1, lab_b, G_A)
    p.jmp("gen_parse")
    p.etiqueta("gen_guarda")
    _gen_max(p, G_COUNT, limite - 1)
    for j, slot in enumerate((G_OP, G_A, G_B, G_C, G_D)):
        p.ld(1, slot).st_arr(1, ops_b + j * stride, G_COUNT)
    p.inc(G_COUNT).jmp("gen_parse")
    p.etiqueta("gen_fin_parse")
    p.ld(1, G_FIELD).const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", "invalido")
    p.ld(1, G_COUNT).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "invalido")
    # Total y cabecera ELF.
    p.ld(1, G_COUNT).const(7, 4).n("MUL", 1, 7)
    p.const(7, CABECERA).n("ADD", 1, 7).st(1, TOTAL_OUT)
    def ponb(off, datos):
        for i, b in enumerate(datos):
            p.pon(I, off + i).const(1, b)
            p.st_byte_arena(1, out_b, I)
    def ponu(off, valor, tam):
        ponb(off, valor.to_bytes(tam, "little"))
    ponb(0, b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8)
    ponu(16, 2, 2); ponu(18, 183, 2); ponu(20, 1, 4)
    ponu(24, BASE_VADDR + CABECERA, 8); ponu(32, 64, 8)
    ponu(40, 0, 8); ponu(48, 0, 4); ponu(52, 64, 2)
    ponu(54, 56, 2); ponu(56, 1, 2); ponu(58, 0, 2)
    ponu(60, 0, 2); ponu(62, 0, 2); ponu(64, 1, 4)
    ponu(68, 5, 4); ponu(72, 0, 8)
    ponu(80, BASE_VADDR, 8); ponu(88, BASE_VADDR, 8)
    ponu(112, 0x1000, 8)
    for off in (96, 104):
        p.pon(J, 0).etiqueta(f"gen_total{off}")
        p.ld(1, J).const(7, 8).n("CMP", 1, 7)
        p.salto("JAE", f"gen_total{off}_fin")
        p.ld(1, TOTAL_OUT).ld(2, J).const(7, 8)
        p.n("MUL", 2, 7).n("SHR", 1, 2)
        p.const(7, 255).n("AND", 1, 7).st(1, T1)
        p.ld(1, J).const(7, off).n("ADD", 1, 7).st(1, I)
        p.ld(1, T1).st_byte_arena(1, out_b, I)
        p.inc(J).jmp(f"gen_total{off}")
        p.etiqueta(f"gen_total{off}_fin")
    # Segunda pasada: valida, resuelve y codifica.
    p.pon(CUR, CABECERA).pon(G_IDX, 0)
    p.etiqueta("gen_codifica")
    p.ld(1, G_IDX).ld(2, G_COUNT).n("CMP", 1, 2)
    p.salto("JAE", "gen_escribe")
    for j, slot in enumerate((G_OP, G_A, G_B, G_C, G_D)):
        p.ld_arr(1, ops_b + j * stride, G_IDX).st(1, slot)
    for op in GEN_TABLA:
        p.ld(1, G_OP).const(7, op).n("CMP", 1, 7)
        p.salto("JEQ", f"gen_op{op}")
    p.jmp("invalido")
    for op, (base, campos) in GEN_TABLA.items():
        p.etiqueta(f"gen_op{op}")
        # Validacion de rangos por forma.
        if op in (1, 2, 28):
            _gen_max(p, G_A, 31); _gen_max(p, G_B, 65535)
            _gen_max(p, G_C, 3)
        elif op == 3 or op == 9:
            _gen_max(p, G_A, 31); _gen_max(p, G_B, 31)
        elif op in (4, 5, 6, 19, 22, 23, 24, 29, 30, 31,
                    32, 33, 34, 35):
            _gen_max(p, G_A, 31); _gen_max(p, G_B, 31)
            _gen_max(p, G_C, 31)
        elif op in (7, 8):
            _gen_max(p, G_A, 31); _gen_max(p, G_B, 31)
            _gen_max(p, G_C, 4095)
        elif op == 10:
            _gen_max(p, G_A, 31); _gen_max(p, G_B, 4095)
        elif op in (11, 13):
            _gen_max(p, G_A, 511)
        elif op == 12:
            _gen_max(p, G_A, 15); _gen_max(p, G_B, 511)
        elif op == 14:
            _gen_max(p, G_A, 31)
        elif op in (15, 16):
            _gen_max(p, G_A, 31); _gen_max(p, G_B, 31)
            _gen_max(p, G_C, 32760)
            p.ld(1, G_C).const(7, 7).n("AND", 1, 7)
            p.const(7, 0).n("CMP", 1, 7)
            p.salto("JNE", "invalido")
        elif op in (17, 18):
            _gen_max(p, G_A, 31); _gen_max(p, G_B, 31)
            _gen_max(p, G_C, 4095)
        elif op == 20:
            for slot in (G_A, G_B, G_C, G_D):
                _gen_max(p, slot, 31)
        elif op == 25:
            _gen_max(p, G_A, 31); _gen_max(p, G_B, 511)
        elif op in (26, 27):
            _gen_max(p, G_A, 31); _gen_max(p, G_B, 511)
        p.pon(WORD, base)
        slots = {"a": G_A, "b": G_B, "c": G_C, "d": G_D}
        for campo, corr, mascara in campos:
            if campo in ("desp26", "desp19"):
                lab = G_A if op in (11, 13) else G_B
                _gen_desp(p, lab, mascara, corr, lab_b)
            elif campo == "adr":
                p.ld_arr(1, lab_b, G_B).st(1, G_TGT)
                p.ld(1, G_TGT).const(7, 9999).n("CMP", 1, 7)
                p.salto("JEQ", "invalido")
                p.ld(1, G_TGT).ld(2, G_IDX).n("SUB", 1, 2)
                p.const(7, 4).n("MUL", 1, 7).st(1, G_DESP)
                # immlo a bits 29-30, immhi a bits 5-23.
                p.ld(1, G_DESP).const(7, 3).n("AND", 1, 7)
                p.const(7, 29).n("SHL", 1, 7)
                p.ld(2, WORD).n("OR", 1, 2).st(1, WORD)
                p.ld(1, G_DESP).const(7, 2).n("SHR", 1, 7)
                p.const(7, 0x7FFFF).n("AND", 1, 7)
                p.const(7, 5).n("SHL", 1, 7)
                p.ld(2, WORD).n("OR", 1, 2).st(1, WORD)
                _gen_campo(p, G_A, 0, 31)
            elif campo == "c8":
                p.ld(1, G_C).const(7, 3).n("SHR", 1, 7)
                p.st(1, G_DESP)
                _gen_campo(p, G_DESP, corr, mascara)
            else:
                _gen_campo(p, slots[campo], corr, mascara)
        p.n("CALL", p.lab("gen_emite"))
        p.inc(G_IDX).jmp("gen_codifica")
    # Escribe salida confinada solo tras codificar todo.
    p.etiqueta("gen_escribe")
    p.ld(4, SAL_PQ).archivo_abre_escribir(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JGE", "gen_abierto")
    p.n("MOV", 4, 1).jmp("gen_error")
    p.etiqueta("gen_abierto").st(1, FD_REM)
    p.pon(ESCRITO, 0).etiqueta("gen_escribe_bucle")
    p.ld(1, ESCRITO).ld(2, TOTAL_OUT).n("CMP", 1, 2)
    p.salto("JAE", "gen_escrito")
    p.ld(4, FD_REM)
    p.n("MOV", 5, 0).const(7, out_b).n("ADD", 5, 7)
    p.ld(2, ESCRITO).n("ADD", 5, 2)
    p.ld(7, TOTAL_OUT).ld(2, ESCRITO).n("SUB", 7, 2)
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JNE", "gen_positivo")
    p.const(4, 0).jmp("gen_error")
    p.etiqueta("gen_positivo")
    p.const(7, 0).n("CMP", 1, 7).salto("JGE", "gen_suma")
    p.n("MOV", 4, 1).jmp("gen_error")
    p.etiqueta("gen_suma")
    p.ld(2, ESCRITO).n("ADD", 2, 1).st(2, ESCRITO)
    p.jmp("gen_escribe_bucle")
    p.etiqueta("gen_escrito")
    p.ld(4, FD_REM).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JGE", "gen_sync")
    p.n("MOV", 4, 1).jmp("gen_error")
    p.etiqueta("gen_sync")
    p.ld(4, FD_REM).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JGE", "gen_cerrado")
    p.n("MOV", 4, 1).jmp("gen_error")
    p.etiqueta("gen_cerrado")
    p.ld(1, G_COUNT).n("PRINT", 1)
    p.ld(1, TOTAL_OUT).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("invalido")
    p.const(1, 0).n("PRINT", 1)
    p.const(7, 9).n("EXIT", 7)
    p.etiqueta("gen_error").n("PRINT", 4)
    p.const(7, 9).n("EXIT", 7)
    p.etiqueta("gen_emite").pon(J, 0)
    p.etiqueta("gen_emite_byte")
    p.ld(1, J).const(7, 4).n("CMP", 1, 7)
    p.salto("JAE", "gen_emite_fin")
    p.ld(1, WORD).ld(2, J).const(7, 8).n("MUL", 2, 7)
    p.n("SHR", 1, 2).const(7, 255).n("AND", 1, 7).st(1, T1)
    p.ld(1, CUR).ld(2, J).n("ADD", 1, 2).st(1, I)
    p.ld(1, T1).st_byte_arena(1, out_b, I)
    p.inc(J).jmp("gen_emite_byte")
    p.etiqueta("gen_emite_fin")
    p.ld(1, CUR).const(7, 4).n("ADD", 1, 7).st(1, CUR)
    p.n("RET")
    return p
