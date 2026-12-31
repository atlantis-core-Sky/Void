#!/usr/bin/env python3
# void v177: prologo REX corregido
# (0x4D xor r8..r15 consigo: r4/r5 ya
# nacen en cero, sin fuga ASLR/argv).
# Autor del compilador void escrito EN void (FORMA=3).
# Este archivo es solo la herramienta de autoria: macros de ensamblador
# que escriben el grafo de signos ejemplos/voidc.signos. La logica del
# compilador (parseo varint, huella, llaves, emision x86-64/ELF) vive
# en ese grafo y corre en el binario void, no aqui. Desde v10
# compila las tres formas (caza/datos/revoca FORMA=1/2 y general
# FORMA=3) y se compila a si mismo en punto fijo byte a byte.
# v11: memoria indexada general LOAD/STORE X con SIB en signos.
# v12: SIMD general AVX2, nodo VEC=63 signo ~, sub-op en b[0:4].
# v13: hilos/canales, nodo HILO=64 signo @ y llave 65 signo §;
# op>=64 vive en segunda mascara S_MASK2 (la u64 se acabo en 63).
# v14: ancho AVX-512, nodo ANCHO=66 signo ≋, sub 5 bits con
# DETECTA=16 obligatorio antes de todo zmm; fallback AVX2 en
# el programa. disp8 EVEX comprimido x64.
# v17: red con llave, nodo RED=67 signo ⌁ y llave 68 signo ⚴;
# TCP solo 127.0.0.1 en la plantilla, sin llave no compila y
# SIN_RED_ENVIAR la prohibe. Sub-ops escucha/acepta/conecta/
# lee/escribe/cierra/puerto, resultado o -errno en a.
# v23: timers con llave, nodo TIEMPO=69 signo reloj y llave
# 70; AHORA/DUERME/CREA/ARMA/LEE/CIERRA timerfd monotonico,
# validacion/vida/emision aqui dentro, sin llave no compila.
# v138: PARED=6 reloj de pared segundos unix, misma llave.
# v26: archivo por nombre, nodo ARCHIVO=71 y llaves 72/73
# leer/escribir separadas; ruta relativa confinada al cwd
# por openat2 RESOLVE_BENEATH en la plantilla, validacion
# de llave por sub-op/vida/emision aqui dentro.
# v19: event loop en signos, sub-ops ESPERA=7 poll(ptr,nfds,
# timeout), APAGA=8 shutdown(fd,como), SUELTA=9 O_NONBLOCK;
# validacion/vida/emision aqui dentro, misma llave ⚴.
# v80 red externa segura minima sin TLS: EXTERNA=74 y
# llave 75 con destino/caducidad/id clavados en el grafo;
# validacion/vida/emision aqui dentro, plantilla con
# chequeo de caducidad/revocacion y recibo de 64 B.
# v90 EXTERNA6=79 IPv6 con llave en dos nodos
# 80/81 (direccion hi/lo BE + puerto/caducidad/
# id), misma revocacion fail-closed y recibo
# VOIDEXT2 de 96 B; validacion/vida/emision
# aqui dentro, plantilla parcheada por
# marcadores como v80.
# v95 red local IPv6: RED6=82 signo ⬤ y llave 83
# signo ⬥; solo servidor ::1 (sockaddr_in6 y
# V6ONLY en la plantilla), sub-ops de RED sin
# conecta/espera/epoll, validacion/vida/emision
# aqui dentro, sin llave red6 no compila y
# SIN_RED_ENVIAR lo prohibe.
# v85 azar del kernel: AZAR=76 con llave 77 separada
# y SIN_AZAR=78 que lo prohibe; getrandom(buf,largo,0)
# una syscall, bytes o -errno en a, sin llave no
# compila. Validacion/vida/emision aqui dentro.
# v121 canonico total de campos ignorados: FORMA y
# HUELLA b=0, declaracion de presencia a=b=0 (sin
# PRESUPUESTO en FORMA=3), b=0 en salto/call/
# etiqueta/PRINT/EXIT/PUSH/POP, RET a=b=0, UPPER
# VEC/ANCHO y BARRERA hilo a=0; plantilla 1/2 con
# b=0 en todo nodo, presencia a=0, huella al final
# y caza cerrada a ops 1..15. Ningun campo que el
# compilador ignora lleva valor: otra escritura
# del mismo ELF no compila.
# la partera voidc.py queda autoria historica y arranque en frio.
# Sin emojis en codigo.
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import voidc
O = voidc.OPS

# Arena del compilador void: r0 = base siempre. Globales en slots.
ARENA_TAM = 16777216
NODES_OFF = 65536       # nodo = 24 bytes (op,a,b), cap 100000
LABELS_OFF = 4194304    # entrada 16 bytes (id, offset)
FIX_OFF = 5242880       # entrada 16 bytes (pos, etiqueta)
CODE_OFF = 6291456      # ELF entero: cabecera 120 + codigo
# LICM v8: valor hoisteado por nodo CONST (8 B) y registro asignado
# (1 B, 0=ninguno, 1..3 = r11/rsi/rdi) en el hueco entre nodos y
# etiquetas. Tabla de cabezas de loop: 512 entradas de 64 B
# (ini, cuenta, 3 pares valor/registro). Candidatos temporales de
# un loop: 256 entradas de 24 B (nodo, valor, -).
HOIST_VAL_OFF = 2750000
HOIST_REG_OFF = 3550000
HEAD_OFF = 3660000
LIVE_IN_OFF = 2500000   # mascara viva por nodo (1 B, cap 100000)
LIVE_OUT_OFF = 2600000
CAND_OFF = 3700000
ACEPT_OFF = 3800000     # loops aceptados: 512 pares (ini, fin)
LABIDX_OFF = 3850000    # indice de nodo por etiqueta (8 B, cap 48000)
HOIST_REGS = [(3, 1), (6, 0), (7, 0)]  # r11, rsi, rdi (codigo, ext)
INT_PRINT = (1 << 63) | 1
INT_ERROR = (1 << 63) | 2
INT_ERROR255 = (1 << 63) | 6
INT_SIN = (1 << 63) | 3
INT_CON = (1 << 63) | 4
INT_DIG = (1 << 63) | 5

(S_IN, S_INLEN, S_POS, S_NN, S_CLEN, S_MASK, S_HUELLA, S_PAC, S_PAL,
 S_I, S_OP, S_A, S_B, S_T1, S_T2, S_T3, S_T4, S_VRES, S_VSHIFT,
 S_FNV, S_FI, S_FEND, S_LABC, S_FIXC, S_SID, S_SI, S_SRES, S_BYTE,
 S_PDST, S_PSRC, S_POP, S_PREG, S_PADDR, S_DCODE, S_DEXT, S_SCODE,
 S_SEXT, S_RCODE, S_REXT, S_ACODE, S_AEXT, S_K, S_REL, S_TGT,
 S_NOP, S_NA, S_NB, S_J, S_JOP, S_JA, S_JB, S_MAG, S_MS, S_MSUMA,
 S_QLO, S_QHI, S_REM, S_BIT, S_MHI,
 S_HREG, S_MREG, S_MVAL, S_HI, S_HJ, S_HK, S_HINI, S_HFIN, S_HT1,
 S_HT2, S_HT3, S_HT4, S_CANDC, S_ACEPTC, S_HEADN, S_DREG, S_DINI,
 S_ICMPOP, S_ICMPA, S_ICMPB, S_IETIQ, S_IBLOQUE, S_IREG, S_IINI,
 S_IT1, S_IT2, S_IT3, S_IT4,
 S_F_FORMA, S_F_N, S_F_REPS, S_F_UMBRAL, S_F_HUELLA, S_F_PRES,
 S_F_COL, S_F_SCAN, S_F_SEEN, S_F_T1, S_F_T2, S_F_CNT,
 S_XBASE, S_XIDX, S_XESC, S_XDISP, S_XMOD, S_XSIB, S_XREX,
 S_XTMP, S_VSUB, S_VSRC, S_VEX, S_VTMP, S_MASK2, S_DETECTA,
 S_EXT_A, S_EXT_B, S_EXT_N, S_EXT_CAD, S_EXT_ID,
 S_EXT6_HI, S_EXT6_LO, S_EXT6_META_A, S_EXT6_META_B,
 S_EXT6_N, S_EXT6_MN, S_EXT6_CAD, S_EXT6_PUERTO, S_VCNT,
 S_BANDERA) = [i * 8 for i in range(128)]

REG_A_OPS = ("CONST", "MOV", "ADD", "SUB", "MUL", "DIV", "MOD", "AND",
             "OR", "XOR", "SHL", "SHR", "CMP", "JZ", "JNZ", "LOAD8",
             "STORE8", "LOAD64", "STORE64", "ALLOC", "PRINT", "EXIT",
             "PUSH", "POP", "READFILE", "WRITEFILE", "LOAD8X",
             "STORE8X", "LOAD64X", "STORE64X", "ADD64X", "VEC")
REG_B_OPS = ("MOV", "ADD", "SUB", "MUL", "DIV", "MOD", "AND", "OR",
             "XOR", "SHL", "SHR", "CMP", "LOAD8", "STORE8", "LOAD64",
             "STORE64", "ALLOC", "READFILE", "WRITEFILE")
MASK_A = sum(1 << O[k] for k in REG_A_OPS)
MASK_B = sum(1 << O[k] for k in REG_B_OPS)
MASK_SALTO = sum(1 << O[k] for k in
                 ("JMP", "JEQ", "JNE", "JB", "JAE", "JL", "JGE", "CALL"))
def _mascara(nombres):
    return sum(1 << O[k] for k in nombres)
MASK_USO_A = _mascara(("ADD", "SUB", "MUL", "DIV", "MOD", "AND", "OR",
                       "XOR", "SHL", "SHR", "CMP", "STORE8", "STORE64",
                       "STORE8X", "STORE64X", "ADD64X", "WRITEFILE", "PRINT",
                       "PUSH"))
MASK_USO_B = _mascara(("ADD", "SUB", "MUL", "DIV", "MOD", "AND", "OR",
                       "XOR", "SHL", "SHR", "CMP", "STORE8", "STORE64",
                       "WRITEFILE", "MOV", "LOAD8", "LOAD64", "ALLOC"))
MASK_DEF_A = _mascara(("CONST", "MOV", "LOAD8", "LOAD64", "LOAD8X",
                       "LOAD64X", "ALLOC", "POP"))
MASK_BARRERA = _mascara(("JMP", "JZ", "JNZ", "JEQ", "JNE", "JB", "JAE",
                         "JL", "JGE", "LABEL", "CALL", "RET", "EXIT"))
MASK_PISADORES = _mascara(("CALL", "RET", "PRINT", "EXIT", "ALLOC",
                           "READFILE", "WRITEFILE"))
# v121: declaracion de presencia a=b=0. Ops <64 en
# la mascara baja; ops >=64 con bit op-64 en la
# alta (llaves 65/68/70/72/73/77, SIN_AZAR 78,
# LLAVE_RED6 83). LLAVE_EXTERNA/6/6B llevan
# destino y no viven aqui.
MASK_DECL_BAJA = _mascara((
    "SIN_DISCO", "ARENA", "SIN_RED_ENVIAR",
    "LLAVE_DISCO_LEER", "HUMANO_APRUEBA", "REGISTRO",
    "LLAVE_DISCO_ESCRIBIR"))
MASK_DECL_ALTA = sum(1 << (O[k] - 64) for k in (
    "LLAVE_HILO", "LLAVE_RED", "LLAVE_TIEMPO",
    "LLAVE_ARCHIVO_LEER", "LLAVE_ARCHIVO_ESCRIBIR",
    "LLAVE_AZAR", "SIN_AZAR", "LLAVE_RED6"))
# v121: b ignorado (destino/registro en a, RET
# nada) debe ser cero.
MASK_B_IGNORADO = _mascara((
    "JMP", "JEQ", "JNE", "JB", "JAE", "JL", "JGE",
    "LABEL", "PRINT", "EXIT", "CALL", "RET",
    "PUSH", "POP"))

class V:
    def __init__(self):
        self.nodes = [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0),
                      (O["ARENA"], 0, 0), (O["LLAVE_DISCO_LEER"], 0, 0),
                      (O["LLAVE_DISCO_ESCRIBIR"], 0, 0)]
        self.labels = {}
        self.uid = 0
    def lab(self, nombre):
        if nombre not in self.labels:
            self.labels[nombre] = len(self.labels) + 1
        return self.labels[nombre]
    def nueva(self, base="x"):
        self.uid += 1
        return f"{base}{self.uid}"
    def n(self, op, a=0, b=0):
        self.nodes.append((O[op], a, b)); return self
    def const(self, r, v): return self.n("CONST", r, v & 0xFFFFFFFFFFFFFFFF)
    def mov(self, d, s): return self.n("MOV", d, s)
    def etiqueta(self, nombre): return self.n("LABEL", self.lab(nombre))
    def salto(self, op, nombre): return self.n(op, self.lab(nombre))
    def jmp(self, nombre): return self.salto("JMP", nombre)
    def call(self, nombre): return self.salto("CALL", nombre)
    def jz(self, r, nombre): return self.n("JZ", r, self.lab(nombre))
    def jnz(self, r, nombre): return self.n("JNZ", r, self.lab(nombre))
    def addi(self, r, v):
        # pisa 7 si r!=7; si r==7 usa pila y no pisa ningun registro
        if v == 0: return self
        if r == 7:
            return (self.n("PUSH", 6).const(6, v).n("ADD", 7, 6)
                    .n("POP", 6))
        return self.const(7, v).n("ADD", r, 7)
    def subi(self, r, v):
        if r == 7:
            return (self.n("PUSH", 6).const(6, v).n("SUB", 7, 6)
                    .n("POP", 6))
        return self.const(7, v).n("SUB", r, 7)
    def cmpi(self, r, v):
        # POP no toca banderas x86: cmpi(7) conserva r6 y la comparacion
        if r == 7:
            return (self.n("PUSH", 6).const(6, v).n("CMP", 7, 6)
                    .n("POP", 6))
        return self.const(7, v).n("CMP", r, 7)
    def load_slot(self, r, off):
        # r = [G+off]; pisa r y 7 (6 si r==7). Nunca r=0.
        return self.mov(r, 0).addi(r, off).n("LOAD64", r, r)
    def store_slot(self, off, r):
        # [G+off] = r; pisa 7, conserva r y r6.
        if r == 7:
            return (self.n("PUSH", 6).mov(6, 0).addi(6, off)
                    .n("STORE64", 6, 7).n("POP", 6))
        return self.mov(7, 0).addi(7, off).n("STORE64", 7, r)
    def set_slot(self, off, v):
        return self.const(1, v).store_slot(off, 1)
    def copy_slot(self, dst, src):
        return self.load_slot(1, src).store_slot(dst, 1)
    def inc_slot(self, off):
        return self.load_slot(1, off).addi(1, 1).store_slot(off, 1)
    def error(self):
        return self.jmp("error_exit")
    def e8c(self, v):
        return self.const(1, v).call("e8")
    def e8r(self, r):
        if r != 1: self.mov(1, r)
        return self.call("e8")
    def plantilla(self, bs):
        for b in bs: self.e8c(b)
        return self
    def fixup(self, etiqueta_id):
        # etiqueta_id: int (id en grafo destino) ; r1 = id
        return self.const(1, etiqueta_id).call("agregar_fixup")
    def fixup_slot(self, off):
        return self.load_slot(1, off).call("agregar_fixup")
    def nodo_campo(self, r, indice_slot, campo):
        # r = nodes[indice].campo (0=op,8=a,16=b); pisa 5,6,7
        self.load_slot(5, indice_slot)
        self.const(7, 24).n("MUL", 5, 7)
        self.mov(6, 0).addi(6, NODES_OFF).n("ADD", 5, 6).addi(5, campo)
        return self.n("LOAD64", r, 5)
    def signos(self):
        return voidc.a_signos(voidc.con_huella(self.nodes))

def sub_e8(v):
    # e8: r1=byte -> code[code_len++]. Conserva r0,r2,r3,r4.
    v.etiqueta("e8")
    v.load_slot(6, S_CLEN)
    v.cmpi(6, 9000000).salto("JAE", "error_exit")
    v.mov(5, 0).addi(5, CODE_OFF).n("ADD", 5, 6).n("STORE8", 5, 1)
    v.addi(6, 1).store_slot(S_CLEN, 6).n("RET")

def sub_eN(v, nombre, nbytes):
    # e32/e64: r1=valor, emite nbytes LE. Conserva r0,r2,r3,r4.
    v.etiqueta(nombre).n("PUSH", 3).n("PUSH", 4).mov(3, 1).const(4, 0)
    v.etiqueta(nombre + "_l")
    v.mov(1, 3).const(7, 255).n("AND", 1, 7).call("e8")
    v.const(7, 8).n("SHR", 3, 7).addi(4, 1)
    v.cmpi(4, nbytes).salto("JL", nombre + "_l")
    v.n("POP", 4).n("POP", 3).n("RET")

def sub_varint(v):
    # leer_varint canonico como ARM v76: maximo 10
    # bytes, el decimo <= 1 (valor u64, sin envoltura
    # silenciosa: v120 caza que 2^64+25 compilaba
    # como 25) y grupo final no cero salvo un solo
    # byte (sin sobre-largos). Devuelve r1, avanza
    # S_POS. Conserva r2,r3,r4.
    v.etiqueta("leer_varint").set_slot(S_VRES, 0)
    v.set_slot(S_VSHIFT, 0).set_slot(S_VCNT, 0)
    v.etiqueta("lv_l")
    v.load_slot(5, S_POS).load_slot(6, S_INLEN).n("CMP", 5, 6)
    v.salto("JAE", "error_exit")
    v.load_slot(6, S_IN).n("ADD", 6, 5).n("LOAD8", 6, 6)   # r6=byte
    v.addi(5, 1).store_slot(S_POS, 5)
    v.inc_slot(S_VCNT)
    v.load_slot(5, S_VCNT).cmpi(5, 10)
    v.salto("JNE", "lv_norm")
    v.cmpi(6, 2).salto("JAE", "error_exit")
    v.etiqueta("lv_norm")
    v.mov(1, 6).const(7, 127).n("AND", 1, 7)
    v.load_slot(7, S_VSHIFT).n("SHL", 1, 7)
    v.load_slot(5, S_VRES).n("OR", 5, 1).store_slot(S_VRES, 5)
    v.cmpi(6, 128).salto("JB", "lv_fin")
    v.load_slot(1, S_VSHIFT).addi(1, 7).store_slot(S_VSHIFT, 1)
    v.jmp("lv_l")
    v.etiqueta("lv_fin")
    v.load_slot(5, S_VCNT).cmpi(5, 1)
    v.salto("JEQ", "lv_ret")
    v.jz(6, "error_exit")
    v.etiqueta("lv_ret").load_slot(1, S_VRES).n("RET")

def sub_buscar(v):
    # buscar: S_SID -> S_SRES indice o -1. Conserva r2,r3,r4.
    v.etiqueta("buscar").set_slot(S_SI, 0)
    v.etiqueta("bus_l")
    v.load_slot(1, S_SI).load_slot(5, S_LABC).n("CMP", 1, 5)
    v.salto("JAE", "bus_no")
    v.const(7, 16).n("MUL", 1, 7)
    v.mov(5, 0).addi(5, LABELS_OFF).n("ADD", 5, 1).n("LOAD64", 6, 5)
    v.load_slot(1, S_SID).n("CMP", 6, 1).salto("JEQ", "bus_si")
    v.inc_slot(S_SI).jmp("bus_l")
    v.etiqueta("bus_si").copy_slot(S_SRES, S_SI).n("RET")
    v.etiqueta("bus_no").set_slot(S_SRES, 0xFFFFFFFFFFFFFFFF).n("RET")

def sub_fixup(v):
    # agregar_fixup: r1=id etiqueta; anota (code_len,id) y emite 0,0,0,0
    v.etiqueta("agregar_fixup").store_slot(S_T4, 1)
    v.load_slot(5, S_FIXC).cmpi(5, 60000).salto("JAE", "error_exit")
    v.mov(6, 5).const(7, 16).n("MUL", 6, 7)
    v.mov(5, 0).addi(5, FIX_OFF).n("ADD", 5, 6)
    v.load_slot(6, S_CLEN).n("STORE64", 5, 6).addi(5, 8)
    v.load_slot(6, S_T4).n("STORE64", 5, 6)
    v.inc_slot(S_FIXC)
    for _ in range(4): v.e8c(0)
    v.n("RET")

def sub_reginfo(v):
    # reginfo: r1=registro void -> r1=codigo x86, r5=ext. Mapa VREG:
    # [rbx,r8,r9,r10,r12,r13,r14,r15] codigos [3,0,1,2,4,5,6,7].
    v.etiqueta("reginfo")
    v.cmpi(1, 0).salto("JNE", "ri_nz")
    v.const(1, 3).const(5, 0).n("RET")
    v.etiqueta("ri_nz").const(5, 1)
    v.cmpi(1, 4).salto("JAE", "ri_fin")
    v.addi(1, 3).const(7, 3).n("AND", 1, 7)
    v.etiqueta("ri_fin").n("RET")

def info_de(v, slot_reg, slot_code, slot_ext):
    v.load_slot(1, slot_reg).call("reginfo")
    v.store_slot(slot_code, 1).store_slot(slot_ext, 5)

def sub_rr(v, nombre, mul):
    # rr: S_POP opcode, S_PDST destino, S_PSRC fuente (registros void)
    # mul: rex(dst,src) 0f af modrm(dst,src); si no rex(src,dst) op modrm(src,dst)
    v.etiqueta(nombre)
    info_de(v, S_PDST, S_DCODE, S_DEXT)
    info_de(v, S_PSRC, S_SCODE, S_SEXT)
    if mul:
        v.load_slot(1, S_DEXT).const(7, 2).n("SHL", 1, 7)
        v.load_slot(5, S_SEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
        v.e8c(0x0F).e8c(0xAF)
        v.load_slot(1, S_DCODE).const(7, 3).n("SHL", 1, 7)
        v.load_slot(5, S_SCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    else:
        v.load_slot(1, S_SEXT).const(7, 2).n("SHL", 1, 7)
        v.load_slot(5, S_DEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
        v.load_slot(1, S_POP).call("e8")
        v.load_slot(1, S_SCODE).const(7, 3).n("SHL", 1, 7)
        v.load_slot(5, S_DCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    v.n("RET")

def sub_mem(v):
    # mem: S_POP/S_T3 opcode(s) (S_T3=-1 si uno), S_PREG, S_PADDR
    v.etiqueta("mem")
    info_de(v, S_PREG, S_RCODE, S_REXT)
    info_de(v, S_PADDR, S_ACODE, S_AEXT)
    v.load_slot(1, S_REXT).const(7, 2).n("SHL", 1, 7)
    v.load_slot(5, S_AEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
    v.load_slot(1, S_POP).call("e8")
    v.load_slot(1, S_T3).cmpi(1, 256).salto("JAE", "mem_uno").call("e8")
    v.etiqueta("mem_uno")
    # modrm = (0x40 si acode==5) | rcode<<3 | acode
    v.load_slot(1, S_RCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_ACODE).n("OR", 1, 5).store_slot(S_T1, 1)
    v.load_slot(5, S_ACODE).cmpi(5, 5).salto("JNE", "mem_mod")
    v.load_slot(1, S_T1).addi(1, 0x40).store_slot(S_T1, 1)
    v.etiqueta("mem_mod").load_slot(1, S_T1).call("e8")
    v.load_slot(5, S_ACODE).cmpi(5, 4).salto("JNE", "mem_sib")
    v.e8c(0x24)
    v.etiqueta("mem_sib")
    v.load_slot(5, S_ACODE).cmpi(5, 5).salto("JNE", "mem_fin")
    v.e8c(0)
    v.etiqueta("mem_fin").n("RET")

def sub_memx(v):
    # memx v11: S_POP/S_T3 opcode(s), S_PREG valor/destino,
    # S_PADDR paquete base|indice<<3|escala<<6|zigzag(disp)<<8.
    # Emite [base+indice*escala+disp] SIB directo en signos.
    v.etiqueta("memx")
    def campo(shift, mascara, slot):
        v.load_slot(1, S_PADDR)
        if shift:
            v.const(7, shift).n("SHR", 1, 7)
        v.const(7, mascara).n("AND", 1, 7).store_slot(slot, 1)
    campo(0, 7, S_XBASE); campo(3, 7, S_XIDX); campo(6, 3, S_XESC)
    campo(8, 0xFFFFFFFF, S_XTMP)                    # zigzag
    v.load_slot(1, S_XTMP).const(7, 1).n("AND", 1, 7)
    v.const(6, 0).n("SUB", 6, 1).store_slot(S_XDISP, 6)  # mascara signo
    v.load_slot(1, S_XTMP).const(7, 1).n("SHR", 1, 7)
    v.load_slot(5, S_XDISP).n("XOR", 1, 5).store_slot(S_XDISP, 1)
    info_de(v, S_PREG, S_RCODE, S_REXT)
    info_de(v, S_XBASE, S_ACODE, S_AEXT)
    info_de(v, S_XIDX, S_SCODE, S_SEXT)
    # REX = 0x48 | valor_ext<<2 | indice_ext<<1 | base_ext
    v.load_slot(1, S_REXT).const(7, 2).n("SHL", 1, 7)
    v.load_slot(5, S_SEXT).const(7, 1).n("SHL", 5, 7).n("OR", 1, 5)
    v.load_slot(5, S_AEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
    v.load_slot(1, S_POP).call("e8")
    v.load_slot(1, S_T3).cmpi(1, 256).salto("JAE", "memx_uno")
    v.call("e8")
    v.etiqueta("memx_uno")
    # mod segun disp y base r13 (acode 5 exige disp8 aun con 0)
    v.set_slot(S_XMOD, 0x80)
    v.load_slot(1, S_XDISP).cmpi(1, 128).salto("JB", "memx_d8")
    v.const(7, (1 << 64) - 128).n("CMP", 1, 7)
    v.salto("JAE", "memx_d8").jmp("memx_modrm")
    v.etiqueta("memx_d8").set_slot(S_XMOD, 0x40)
    v.load_slot(1, S_XDISP).jnz(1, "memx_modrm")
    v.load_slot(1, S_ACODE).cmpi(1, 5).salto("JEQ", "memx_modrm")
    v.set_slot(S_XMOD, 0)
    v.etiqueta("memx_modrm")
    v.load_slot(1, S_RCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_XMOD).n("OR", 1, 5).addi(1, 4).call("e8")
    v.load_slot(1, S_XESC).const(7, 6).n("SHL", 1, 7)
    v.load_slot(5, S_SCODE).const(7, 3).n("SHL", 5, 7).n("OR", 1, 5)
    v.load_slot(5, S_ACODE).n("OR", 1, 5).call("e8")   # SIB
    v.load_slot(1, S_XMOD).cmpi(1, 0x40).salto("JNE", "memx_d32")
    v.load_slot(1, S_XDISP).const(7, 255).n("AND", 1, 7)
    v.call("e8").jmp("memx_fin")
    v.etiqueta("memx_d32")
    v.load_slot(1, S_XMOD).cmpi(1, 0x80).salto("JNE", "memx_fin")
    v.load_slot(1, S_XDISP).call("e32")
    v.etiqueta("memx_fin").n("RET")

def sub_vec(v):
    # vec v12: emite AVX2 del nodo VEC (S_A, S_B) en signos.
    # ymm0..7 registros vec void, ymm15 scratch de reduccion.
    # No toca banderas ni r11/rsi/rdi: LICM y CMP previos viven.
    def campo(shift, mascara, slot):
        v.load_slot(1, S_B)
        if shift:
            v.const(7, shift).n("SHR", 1, 7)
        v.const(7, mascara).n("AND", 1, 7).store_slot(slot, 1)
    def e8_slot(slot):
        v.load_slot(1, slot).call("e8")
    def modrm(reg_slot, rm_slot):
        v.load_slot(1, reg_slot).const(7, 3).n("SHL", 1, 7)
        v.load_slot(5, rm_slot).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    def modrm_c(reg, rm_slot):
        v.load_slot(1, rm_slot).addi(1, 0xC0 | (reg << 3)).call("e8")
    def modrm_rc(reg_slot, rm):
        v.load_slot(1, reg_slot).const(7, 3).n("SHL", 1, 7)
        v.addi(1, 0xC0 | rm).call("e8")
    def vex2_a(pp):
        # C5, byte = 0x84|pp|((a^15)<<3): vvvv = a invertido
        v.e8c(0xC5)
        v.load_slot(1, S_A).const(7, 15).n("XOR", 1, 7)
        v.const(7, 3).n("SHL", 1, 7).addi(1, 0x84 | pp).call("e8")
    def vex3(byte2_slot, byte3_base, vvvv_a=False):
        # C4 byte2 byte3; byte3_base sin campo vvvv
        v.e8c(0xC4)
        e8_slot(byte2_slot)
        if vvvv_a:
            v.load_slot(1, S_A).const(7, 15).n("XOR", 1, 7)
            v.const(7, 3).n("SHL", 1, 7).addi(1, byte3_base)
            v.call("e8")
        else:
            v.e8c(byte3_base)
    def byte2_menos(base, slot_ext, shift):
        # S_VEX = base - (ext << shift)
        v.set_slot(S_VEX, base)
        v.load_slot(1, S_VEX)
        v.load_slot(5, slot_ext).const(7, shift).n("SHL", 5, 7)
        v.n("SUB", 1, 5).store_slot(S_VEX, 1)

    v.etiqueta("vec")
    campo(0, 15, S_VSUB)
    campo(4, 7, S_VSRC)
    v.load_slot(1, S_VSUB).cmpi(1, 15).salto("JEQ", "vec_upper")
    v.cmpi(1, 0).salto("JEQ", "vec_zero")
    for sub in (1, 2, 13):
        v.cmpi(1, sub).salto("JEQ", "vec_mem")
    for sub in (8, 9):
        v.cmpi(1, sub).salto("JEQ", "vec_esc")
    for sub in (10, 11):
        v.cmpi(1, sub).salto("JEQ", "vec_red")
    # registro-registro: ADDQ/ADDD/XOR/AND/SUBQ, MOV, MULLD
    v.cmpi(1, 7).salto("JEQ", "vec_mulld")
    v.cmpi(1, 12).salto("JEQ", "vec_mov")
    for sub, opcode in ((3, 0xD4), (4, 0xFE), (5, 0xEF),
                        (6, 0xDB), (14, 0xFB)):
        sig = v.nueva("vec_op_no")
        v.cmpi(1, sub).salto("JNE", sig)
        v.set_slot(S_POP, opcode).jmp("vec_reg")
        v.etiqueta(sig)
        v.load_slot(1, S_VSUB)
    v.error()  # inalcanzable tras validacion
    v.etiqueta("vec_reg")
    vex2_a(1)
    e8_slot(S_POP)
    modrm(S_A, S_VSRC)
    v.n("RET")
    v.etiqueta("vec_mov")
    v.plantilla(b"\xc5\xfd\x6f")
    modrm(S_A, S_VSRC)
    v.n("RET")
    v.etiqueta("vec_mulld")
    v.set_slot(S_VEX, 0xE2)
    vex3(S_VEX, 0x05, vvvv_a=True)
    v.e8c(0x40)
    modrm(S_A, S_VSRC)
    v.n("RET")
    v.etiqueta("vec_upper")
    v.plantilla(b"\xc5\xf8\x77").n("RET")
    v.etiqueta("vec_zero")
    vex2_a(1)
    v.e8c(0xEF)
    modrm(S_A, S_A)
    v.n("RET")
    # broadcast escalar: vmovq/d xmm_a, esc; vpbroadcastq/d ymm_a
    v.etiqueta("vec_esc")
    info_de(v, S_VSRC, S_SCODE, S_SEXT)
    byte2_menos(0xE1, S_SEXT, 5)
    v.load_slot(1, S_VSUB).cmpi(1, 8).salto("JEQ", "vec_bcastq")
    vex3(S_VEX, 0x79)
    v.e8c(0x6E)
    modrm(S_A, S_SCODE)
    v.plantilla(b"\xc4\xe2\x7d\x58")
    modrm(S_A, S_A)
    v.n("RET")
    v.etiqueta("vec_bcastq")
    vex3(S_VEX, 0xF9)
    v.e8c(0x6E)
    modrm(S_A, S_SCODE)
    v.plantilla(b"\xc4\xe2\x7d\x59")
    modrm(S_A, S_A)
    v.n("RET")
    # reduccion horizontal a escalar S_A desde vec S_VSRC
    v.etiqueta("vec_red")
    info_de(v, S_A, S_DCODE, S_DEXT)
    v.plantilla(b"\xc4\xc3\x7d\x39")
    modrm_rc(S_VSRC, 7)
    v.e8c(1)
    v.load_slot(1, S_VSUB).cmpi(1, 10).salto("JEQ", "vec_redq")
    v.plantilla(b"\xc5\x01\xfe")
    modrm_c(7, S_VSRC)
    byte2_menos(0x61, S_DEXT, 5)
    vex3(S_VEX, 0x79)
    v.e8c(0x7E)
    modrm_c(7, S_DCODE)
    for lane in (1, 2, 3):
        v.plantilla(b"\xc4\x63\x79\x16\xf8")
        v.e8c(lane)
        v.load_slot(1, S_DEXT).addi(1, 0x48).call("e8").e8c(0x01)
        modrm_c(0, S_DCODE)
    v.n("RET")
    v.etiqueta("vec_redq")
    v.plantilla(b"\xc5\x01\xd4")
    modrm_c(7, S_VSRC)
    byte2_menos(0x61, S_DEXT, 5)
    vex3(S_VEX, 0xF9)
    v.e8c(0x7E)
    modrm_c(7, S_DCODE)
    v.plantilla(b"\xc4\x63\xf9\x16\xf8\x01")
    v.load_slot(1, S_DEXT).addi(1, 0x48).call("e8").e8c(0x01)
    modrm_c(0, S_DCODE)
    v.n("RET")
    # memoria 32 B: LOAD/STORE/ADDQM [base+indice*escala+disp]
    v.etiqueta("vec_mem")
    campo(4, 7, S_XBASE)
    campo(7, 7, S_XIDX)
    campo(10, 3, S_XESC)
    campo(12, 0xFFFFFFFF, S_XTMP)
    v.load_slot(1, S_XTMP).const(7, 1).n("AND", 1, 7)
    v.const(6, 0).n("SUB", 6, 1).store_slot(S_XDISP, 6)
    v.load_slot(1, S_XTMP).const(7, 1).n("SHR", 1, 7)
    v.load_slot(5, S_XDISP).n("XOR", 1, 5).store_slot(S_XDISP, 1)
    info_de(v, S_XBASE, S_ACODE, S_AEXT)
    info_de(v, S_XIDX, S_SCODE, S_SEXT)
    # byte2 VEX = 0xE1 - indice_ext<<6 - base_ext<<5
    byte2_menos(0xE1, S_SEXT, 6)
    v.load_slot(1, S_VEX)
    v.load_slot(5, S_AEXT).const(7, 5).n("SHL", 5, 7)
    v.n("SUB", 1, 5).store_slot(S_VEX, 1)
    v.load_slot(1, S_VSUB).cmpi(1, 13).salto("JEQ", "vec_addqm")
    vex3(S_VEX, 0x7E)
    v.load_slot(1, S_VSUB).cmpi(1, 1).salto("JEQ", "vec_load")
    v.e8c(0x7F).jmp("vec_mem_modrm")
    v.etiqueta("vec_load")
    v.e8c(0x6F).jmp("vec_mem_modrm")
    v.etiqueta("vec_addqm")
    vex3(S_VEX, 0x05, vvvv_a=True)
    v.e8c(0xD4)
    v.etiqueta("vec_mem_modrm")
    v.set_slot(S_XMOD, 0x80)
    v.load_slot(1, S_XDISP).cmpi(1, 128).salto("JB", "vec_d8")
    v.const(7, (1 << 64) - 128).n("CMP", 1, 7)
    v.salto("JAE", "vec_d8").jmp("vec_modrm")
    v.etiqueta("vec_d8").set_slot(S_XMOD, 0x40)
    v.load_slot(1, S_XDISP).jnz(1, "vec_modrm")
    v.load_slot(1, S_ACODE).cmpi(1, 5).salto("JEQ", "vec_modrm")
    v.set_slot(S_XMOD, 0)
    v.etiqueta("vec_modrm")
    v.load_slot(1, S_A).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_XMOD).n("OR", 1, 5).addi(1, 4).call("e8")
    v.load_slot(1, S_XESC).const(7, 6).n("SHL", 1, 7)
    v.load_slot(5, S_SCODE).const(7, 3).n("SHL", 5, 7)
    v.n("OR", 1, 5)
    v.load_slot(5, S_ACODE).n("OR", 1, 5).call("e8")
    v.load_slot(1, S_XMOD).cmpi(1, 0x40).salto("JNE", "vec_d32")
    v.load_slot(1, S_XDISP).const(7, 255).n("AND", 1, 7)
    v.call("e8").jmp("vec_fin")
    v.etiqueta("vec_d32")
    v.load_slot(1, S_XMOD).cmpi(1, 0x80).salto("JNE", "vec_fin")
    v.load_slot(1, S_XDISP).call("e32")
    v.etiqueta("vec_fin").n("RET")


def sub_ancho(v):
    # ancho v14: emite EVEX zmm del nodo ANCHO (S_A, S_B) en
    # signos. Espejo de voidc._ancho: mismos bytes. DETECTA es
    # plantilla CPUID+XCR0 compartida; sin DETECTA antes no hay
    # zmm (validacion en main_verifica).
    def campo(shift, mascara, slot):
        v.load_slot(1, S_B)
        if shift:
            v.const(7, shift).n("SHR", 1, 7)
        v.const(7, mascara).n("AND", 1, 7).store_slot(slot, 1)
    def e8_slot(slot):
        v.load_slot(1, slot).call("e8")
    def modrm(reg_slot, rm_slot):
        v.load_slot(1, reg_slot).const(7, 3).n("SHL", 1, 7)
        v.load_slot(5, rm_slot).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    def p1(w, pp, vvvv_a):
        # P1 = W<<7 | ((vvvv^15)<<3) | 4 | pp; vvvv sin uso = 0
        # (campo 1111). vvvv_a: vvvv = registro destino S_A.
        if vvvv_a:
            v.load_slot(1, S_A).const(7, 15).n("XOR", 1, 7)
            v.const(7, 3).n("SHL", 1, 7)
            v.addi(1, (w << 7) | 4 | pp).call("e8")
        else:
            v.e8c((w << 7) | 0x78 | 4 | pp)
    def evex_reg(mm, w, pp, vvvv_a, opcode):
        # registro-registro: P0 = 0xF0|mm, P2 = 0x48 (LL=512)
        v.e8c(0x62).e8c(0xF0 | mm)
        p1(w, pp, vvvv_a)
        v.e8c(0x48).e8c(opcode)
        modrm(S_A, S_VSRC)

    v.etiqueta("ancho")
    campo(0, 31, S_VSUB)
    campo(5, 7, S_VSRC)
    v.load_slot(1, S_VSUB).cmpi(1, 16).salto("JEQ", "ancho_detecta")
    v.cmpi(1, 15).salto("JEQ", "ancho_upper")
    v.cmpi(1, 0).salto("JEQ", "ancho_zero")
    for sub in (1, 2, 13):
        v.cmpi(1, sub).salto("JEQ", "ancho_mem")
    for sub in (8, 9):
        v.cmpi(1, sub).salto("JEQ", "ancho_esc")
    for sub in (10, 11):
        v.cmpi(1, sub).salto("JEQ", "ancho_red")
    # registro-registro: ADDQ/ADDD/XOR/AND/SUBQ, MOV, MULLD
    v.cmpi(1, 7).salto("JEQ", "ancho_mulld")
    v.cmpi(1, 12).salto("JEQ", "ancho_mov")
    for sub, opcode, w in ((3, 0xD4, 1), (4, 0xFE, 0), (5, 0xEF, 1),
                           (6, 0xDB, 1), (14, 0xFB, 1)):
        sig = v.nueva("ancho_op_no")
        v.cmpi(1, sub).salto("JNE", sig)
        v.set_slot(S_POP, opcode).set_slot(S_T3, w).jmp("ancho_reg")
        v.etiqueta(sig)
        v.load_slot(1, S_VSUB)
    v.error()  # inalcanzable tras validacion
    v.etiqueta("ancho_reg")
    v.e8c(0x62).e8c(0xF1)
    # P1 con W en S_T3: (W<<7) | ((a^15)<<3) | 5
    v.load_slot(1, S_T3).const(7, 7).n("SHL", 1, 7)
    v.store_slot(S_VTMP, 1)
    v.load_slot(1, S_A).const(7, 15).n("XOR", 1, 7)
    v.const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_VTMP).n("OR", 1, 5).addi(1, 5).call("e8")
    v.e8c(0x48)
    e8_slot(S_POP)
    modrm(S_A, S_VSRC)
    v.n("RET")
    v.etiqueta("ancho_mov")
    evex_reg(1, 1, 1, False, 0x6F)
    v.n("RET")
    v.etiqueta("ancho_mulld")
    evex_reg(2, 0, 1, True, 0x40)
    v.n("RET")
    v.etiqueta("ancho_upper")
    v.plantilla(b"\xc5\xf8\x77").n("RET")
    v.etiqueta("ancho_detecta")
    v.plantilla(voidc.DETECTA_PLANTILLA)
    mov_de(v, S_A, 0)
    v.n("RET")
    v.etiqueta("ancho_zero")
    # vpxorq zmm_a, zmm_a, zmm_a: modrm a,a (src = a)
    v.copy_slot(S_VSRC, S_A)
    evex_reg(1, 1, 1, True, 0xEF)
    v.n("RET")
    # broadcast escalar directo: vpbroadcastq/d zmm, r64/r32
    v.etiqueta("ancho_esc")
    info_de(v, S_VSRC, S_SCODE, S_SEXT)
    v.e8c(0x62)
    v.set_slot(S_VEX, 0xF2)
    v.load_slot(1, S_VEX)
    v.load_slot(5, S_SEXT).const(7, 5).n("SHL", 5, 7)
    v.n("SUB", 1, 5).call("e8")
    v.load_slot(1, S_VSUB).cmpi(1, 8).salto("JEQ", "ancho_bcastq")
    v.e8c(0x7D).jmp("ancho_bcast_fin")
    v.etiqueta("ancho_bcastq").e8c(0xFD)
    v.etiqueta("ancho_bcast_fin")
    v.e8c(0x48).e8c(0x7C)
    modrm(S_A, S_SCODE)
    v.n("RET")
    # reduccion horizontal zmm -> escalar S_A desde zmm S_VSRC
    v.etiqueta("ancho_red")
    info_de(v, S_A, S_DCODE, S_DEXT)
    v.load_slot(1, S_VSUB).cmpi(1, 10).salto("JEQ", "ancho_redq")
    # REDD: vextracti32x8 ymm15, zmm_src, 1
    v.plantilla(b"\x62\xd3\x7d\x48\x3b")
    v.load_slot(1, S_VSRC).const(7, 3).n("SHL", 1, 7)
    v.addi(1, 0xC7).call("e8").e8c(1)
    v.plantilla(b"\xc5\x05\xfe")          # vpaddd ymm15,ymm15,src
    v.load_slot(1, S_VSRC).addi(1, 0xF8).call("e8")
    v.plantilla(b"\x62\x53\x7d\x28\x39\xfe\x01")
    v.plantilla(b"\xc4\x41\x09\xfe\xf7")  # vpaddd xmm14,xmm14,xmm15
    v.e8c(0xC4)
    v.load_slot(1, S_DEXT).const(7, 5).n("SHL", 1, 7)
    v.store_slot(S_VTMP, 1).const(1, 0x61)
    v.load_slot(5, S_VTMP).n("SUB", 1, 5).call("e8")
    v.e8c(0x79).e8c(0x7E)                 # vmovd escalar, xmm14
    v.load_slot(1, S_DCODE).addi(1, 0xF0).call("e8")
    for lane in (1, 2, 3):
        v.plantilla(b"\xc4\x63\x79\x16\xf0")
        v.e8c(lane)
        v.load_slot(1, S_DEXT).addi(1, 0x48).call("e8").e8c(0x01)
        v.load_slot(1, S_DCODE).addi(1, 0xC0).call("e8")
    v.n("RET")
    v.etiqueta("ancho_redq")
    v.plantilla(b"\x62\xd3\xfd\x48\x3b")
    v.load_slot(1, S_VSRC).const(7, 3).n("SHL", 1, 7)
    v.addi(1, 0xC7).call("e8").e8c(1)
    v.plantilla(b"\xc5\x05\xd4")          # vpaddq ymm15,ymm15,src
    v.load_slot(1, S_VSRC).addi(1, 0xF8).call("e8")
    v.plantilla(b"\x62\x53\xfd\x28\x39\xfe\x01")
    v.plantilla(b"\xc4\x41\x09\xd4\xf7")  # vpaddq xmm14,xmm14,xmm15
    v.e8c(0xC4)
    v.load_slot(1, S_DEXT).const(7, 5).n("SHL", 1, 7)
    v.store_slot(S_VTMP, 1).const(1, 0x61)
    v.load_slot(5, S_VTMP).n("SUB", 1, 5).call("e8")
    v.e8c(0xF9).e8c(0x7E)                 # vmovq escalar, xmm14
    v.load_slot(1, S_DCODE).addi(1, 0xF0).call("e8")
    v.plantilla(b"\xc4\x63\xf9\x16\xf0\x01")
    v.load_slot(1, S_DEXT).addi(1, 0x48).call("e8").e8c(0x01)
    v.load_slot(1, S_DCODE).addi(1, 0xC0).call("e8")
    v.n("RET")
    # memoria 64 B: LOAD/STORE/ADDQM [base+indice*escala+disp]
    v.etiqueta("ancho_mem")
    campo(5, 7, S_XBASE)
    campo(8, 7, S_XIDX)
    campo(11, 3, S_XESC)
    campo(13, 0xFFFFFFFF, S_XTMP)
    v.load_slot(1, S_XTMP).const(7, 1).n("AND", 1, 7)
    v.const(6, 0).n("SUB", 6, 1).store_slot(S_XDISP, 6)
    v.load_slot(1, S_XTMP).const(7, 1).n("SHR", 1, 7)
    v.load_slot(5, S_XDISP).n("XOR", 1, 5).store_slot(S_XDISP, 1)
    info_de(v, S_XBASE, S_ACODE, S_AEXT)
    info_de(v, S_XIDX, S_SCODE, S_SEXT)
    # P0 = 0xF1 - indice_ext<<6 - base_ext<<5
    v.e8c(0x62)
    v.set_slot(S_VEX, 0xF1)
    v.load_slot(1, S_VEX)
    v.load_slot(5, S_SEXT).const(7, 6).n("SHL", 5, 7)
    v.n("SUB", 1, 5)
    v.load_slot(5, S_AEXT).const(7, 5).n("SHL", 5, 7)
    v.n("SUB", 1, 5).call("e8")
    v.load_slot(1, S_VSUB).cmpi(1, 13).salto("JEQ", "ancho_addqm")
    v.e8c(0xFE)                           # P1 W1 vvvv1111 pp2
    v.e8c(0x48)
    v.load_slot(1, S_VSUB).cmpi(1, 1).salto("JEQ", "ancho_load")
    v.e8c(0x7F).jmp("ancho_mem_modrm")
    v.etiqueta("ancho_load")
    v.e8c(0x6F).jmp("ancho_mem_modrm")
    v.etiqueta("ancho_addqm")
    p1(1, 1, True)
    v.e8c(0x48).e8c(0xD4)
    v.etiqueta("ancho_mem_modrm")
    # mod EVEX: disp8 comprimido x64 solo si disp multiplo de
    # 64 en [-8192, 8128]; disp 0 sin base r13 va sin disp.
    v.set_slot(S_XMOD, 0x80)
    v.load_slot(1, S_XDISP).jnz(1, "ancho_disp_nz")
    v.load_slot(1, S_ACODE).cmpi(1, 5).salto("JEQ", "ancho_d8")
    v.set_slot(S_XMOD, 0).jmp("ancho_modrm")
    v.etiqueta("ancho_disp_nz")
    v.load_slot(1, S_XDISP).const(7, 63).n("AND", 1, 7)
    v.jnz(1, "ancho_modrm")               # no multiplo: disp32
    v.load_slot(1, S_XDISP).cmpi(1, 8192).salto("JB", "ancho_d8")
    v.const(7, (1 << 64) - 8192).n("CMP", 1, 7)
    v.salto("JAE", "ancho_d8").jmp("ancho_modrm")
    v.etiqueta("ancho_d8").set_slot(S_XMOD, 0x40)
    v.etiqueta("ancho_modrm")
    v.load_slot(1, S_A).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_XMOD).n("OR", 1, 5).addi(1, 4).call("e8")
    v.load_slot(1, S_XESC).const(7, 6).n("SHL", 1, 7)
    v.load_slot(5, S_SCODE).const(7, 3).n("SHL", 5, 7)
    v.n("OR", 1, 5)
    v.load_slot(5, S_ACODE).n("OR", 1, 5).call("e8")
    v.load_slot(1, S_XMOD).cmpi(1, 0x40).salto("JNE", "ancho_d32")
    v.load_slot(1, S_XDISP).const(7, 6).n("SHR", 1, 7)
    v.const(7, 255).n("AND", 1, 7)
    v.call("e8").jmp("ancho_fin")
    v.etiqueta("ancho_d32")
    v.load_slot(1, S_XMOD).cmpi(1, 0x80).salto("JNE", "ancho_fin")
    v.load_slot(1, S_XDISP).call("e32")
    v.etiqueta("ancho_fin").n("RET")



def sub_mov_x86(v):
    # mov_a_x86: S_PSRC void -> x86 codigo S_T2 (ext 0): rex,89,modrm
    v.etiqueta("mov_a_x86")
    info_de(v, S_PSRC, S_SCODE, S_SEXT)
    v.load_slot(1, S_SEXT).const(7, 2).n("SHL", 1, 7)
    v.addi(1, 0x48).call("e8").e8c(0x89)
    v.load_slot(1, S_SCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_T2).n("OR", 1, 5).addi(1, 0xC0).call("e8").n("RET")
    # mov_de_x86: x86 codigo S_T2 -> S_PDST void
    v.etiqueta("mov_de_x86")
    info_de(v, S_PDST, S_DCODE, S_DEXT)
    v.load_slot(1, S_DEXT).addi(1, 0x48).call("e8").e8c(0x89)
    v.load_slot(1, S_T2).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_DCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8").n("RET")

def fnv_byte(v, reg):
    # h = ((h ^ reg) * 16777619) & 0xffffffff ; reg != 1,7
    v.load_slot(1, S_FNV).n("XOR", 1, reg)
    v.const(7, 16777619).n("MUL", 1, 7)
    v.const(7, 0xFFFFFFFF).n("AND", 1, 7).store_slot(S_FNV, 1)

def bit_mask(v, op):
    # r1 = (present_mask >> op) & 1; op>=64 en la segunda mascara
    if op < 64:
        v.load_slot(1, S_MASK).const(7, op).n("SHR", 1, 7)
    else:
        v.load_slot(1, S_MASK2).const(7, op - 64).n("SHR", 1, 7)
    v.const(7, 1).n("AND", 1, 7)

def exige_llave(v, efecto, llave):
    ok = v.nueva("llave_ok")
    bit_mask(v, efecto); v.jz(1, ok)
    bit_mask(v, llave); v.jnz(1, ok)
    v.error(); v.etiqueta(ok)

def agrega_etiqueta(v, id_const=None, id_slot=None):
    # anota etiqueta nueva (id, offset=-1); duplicada = error si id_slot
    if id_slot is not None:
        v.copy_slot(S_SID, id_slot).call("buscar")
        v.load_slot(1, S_SRES).cmpi(1, 0xFFFFFFFFFFFFFFFF)
        v.salto("JNE", "error_exit")
        v.load_slot(6, S_A)
    else:
        v.const(6, id_const)
    v.load_slot(5, S_LABC).cmpi(5, 60000).salto("JAE", "error_exit")
    v.mov(1, 5).const(7, 16).n("MUL", 1, 7)
    v.mov(5, 0).addi(5, LABELS_OFF).n("ADD", 5, 1)
    v.n("STORE64", 5, 6).addi(5, 8)
    v.const(6, 0xFFFFFFFFFFFFFFFF).n("STORE64", 5, 6)
    v.inc_slot(S_LABC)

def main_parse(v):
    v.const(1, ARENA_TAM).n("ALLOC", 0, 1)          # r0 = arena
    v.n("READFILE", 1, 2)                            # argv[1] mmap
    v.store_slot(S_IN, 1).store_slot(S_INLEN, 2)
    v.set_slot(S_CLEN, 0).set_slot(S_MASK, 0).set_slot(S_MASK2, 0)
    v.set_slot(S_LABC, 0).set_slot(S_FIXC, 0)
    # magia a7 02
    v.load_slot(5, S_INLEN).cmpi(5, 4).salto("JB", "error_exit")
    v.load_slot(5, S_IN).n("LOAD8", 6, 5).cmpi(6, 0xA7)
    v.salto("JNE", "error_exit")
    v.addi(5, 1).n("LOAD8", 6, 5).cmpi(6, 0x02)
    v.salto("JNE", "error_exit")
    v.set_slot(S_POS, 2)
    v.call("leer_varint").store_slot(S_NN, 1)
    v.copy_slot(S_PAC, S_POS)
    v.load_slot(1, S_NN).cmpi(1, 3).salto("JB", "error_exit")
    v.cmpi(1, 100000).salto("JAE", "error_exit")
    # bucle de nodos
    v.set_slot(S_I, 0)
    v.etiqueta("parse_l")
    v.load_slot(1, S_I).load_slot(5, S_NN).n("CMP", 1, 5)
    v.salto("JAE", "parse_fin")
    # pos antes del ultimo nodo (para huella sobre bytes crudos)
    v.load_slot(5, S_NN).subi(5, 1).n("CMP", 1, 5)
    v.salto("JNE", "parse_noult")
    v.copy_slot(S_PAL, S_POS)
    v.etiqueta("parse_noult")
    v.call("leer_varint").store_slot(S_OP, 1)
    v.cmpi(1, 84).salto("JAE", "error_exit")
    v.call("leer_varint").store_slot(S_A, 1)
    v.call("leer_varint").store_slot(S_B, 1)
    # guarda nodo i
    v.load_slot(5, S_I).const(7, 24).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, NODES_OFF).n("ADD", 5, 6)
    v.load_slot(6, S_OP).n("STORE64", 5, 6).addi(5, 8)
    v.load_slot(6, S_A).n("STORE64", 5, 6).addi(5, 8)
    v.load_slot(6, S_B).n("STORE64", 5, 6)
    # present_mask |= 1 << op (op>=64 en S_MASK2, bit op-64)
    v.load_slot(1, S_OP).cmpi(1, 64).salto("JAE", "parse_mask2")
    v.const(1, 1).load_slot(7, S_OP).n("SHL", 1, 7)
    v.load_slot(5, S_MASK).n("OR", 5, 1).store_slot(S_MASK, 5)
    v.jmp("parse_mask_fin")
    v.etiqueta("parse_mask2")
    v.const(1, 1).load_slot(7, S_OP).subi(7, 64).n("SHL", 1, 7)
    v.load_slot(5, S_MASK2).n("OR", 5, 1).store_slot(S_MASK2, 5)
    v.etiqueta("parse_mask_fin")
    v.inc_slot(S_I).jmp("parse_l")
    v.etiqueta("parse_fin")
    v.load_slot(1, S_POS).load_slot(5, S_INLEN).n("CMP", 1, 5)
    v.salto("JNE", "error_exit")

def main_verifica(v):
    # nodo 0: FORMA=1/2 (caza/datos/revoca, v10) o FORMA=3 general
    v.set_slot(S_I, 0).nodo_campo(1, S_I, 0).cmpi(1, O["FORMA"])
    v.salto("JNE", "error_exit")
    v.nodo_campo(1, S_I, 16).jnz(1, "error_exit")  # FORMA b=0 v121
    v.nodo_campo(1, S_I, 8).store_slot(S_F_FORMA, 1)
    v.cmpi(1, 3).salto("JEQ", "verifica3")
    v.cmpi(1, 1).salto("JEQ", "forma12")
    v.cmpi(1, 2).salto("JEQ", "forma12")
    v.error()
    v.etiqueta("verifica3")
    v.load_slot(1, S_NN).subi(1, 1).store_slot(S_I, 1)
    v.nodo_campo(1, S_I, 0).cmpi(1, O["HUELLA"])
    v.salto("JNE", "error_exit")
    v.nodo_campo(1, S_I, 16).jnz(1, "error_exit")  # HUELLA b=0 v121
    v.nodo_campo(1, S_I, 8).store_slot(S_HUELLA, 1)
    # huella FNV-1a32 sobre encode(nodos sin huella):
    # a7 02 varint(N-1) + bytes crudos [pos_after_count, pos_before_last)
    v.set_slot(S_FNV, 2166136261)
    v.const(6, 0xA7); fnv_byte(v, 6)
    v.const(6, 0x02); fnv_byte(v, 6)
    v.load_slot(1, S_NN).subi(1, 1).store_slot(S_T1, 1)
    v.etiqueta("hu_var")
    v.load_slot(6, S_T1).const(7, 127).n("AND", 6, 7)
    v.load_slot(1, S_T1).const(7, 7).n("SHR", 1, 7).store_slot(S_T1, 1)
    v.jz(1, "hu_var_fin")
    v.const(7, 128).n("OR", 6, 7)
    fnv_byte(v, 6); v.jmp("hu_var")
    v.etiqueta("hu_var_fin"); fnv_byte(v, 6)
    v.copy_slot(S_FI, S_PAC)
    v.etiqueta("hu_l")
    v.load_slot(1, S_FI).load_slot(5, S_PAL).n("CMP", 1, 5)
    v.salto("JAE", "hu_fin")
    v.load_slot(6, S_IN).n("ADD", 6, 1).n("LOAD8", 6, 6)
    fnv_byte(v, 6)
    v.inc_slot(S_FI).jmp("hu_l")
    v.etiqueta("hu_fin")
    v.load_slot(1, S_FNV).load_slot(5, S_HUELLA).n("CMP", 1, 5)
    v.salto("JNE", "error_exit")
    # llaves basicas: efecto sin llave no compila
    exige_llave(v, O["PRINT"], O["REGISTRO"])
    exige_llave(v, O["ALLOC"], O["ARENA"])
    exige_llave(v, O["READFILE"], O["LLAVE_DISCO_LEER"])
    exige_llave(v, O["WRITEFILE"], O["LLAVE_DISCO_ESCRIBIR"])
    exige_llave(v, O["HILO"], O["LLAVE_HILO"])
    exige_llave(v, O["RED"], O["LLAVE_RED"])
    exige_llave(v, O["RED6"], O["LLAVE_RED6"])
    exige_llave(v, O["TIEMPO"], O["LLAVE_TIEMPO"])
    exige_llave(v, O["EXTERNA"], O["LLAVE_EXTERNA"])
    exige_llave(v, O["EXTERNA6"], O["LLAVE_EXTERNA6"])
    exige_llave(v, O["EXTERNA6"], O["LLAVE_EXTERNA6B"])
    exige_llave(v, O["AZAR"], O["LLAVE_AZAR"])
    bit_mask(v, O["EXIT"]); v.jz(1, "error_exit")
    ok = v.nueva("sindisco_ok")
    bit_mask(v, O["SIN_DISCO"]); v.jz(1, ok)
    bit_mask(v, O["READFILE"]); v.jnz(1, "error_exit")
    bit_mask(v, O["WRITEFILE"]); v.jnz(1, "error_exit")
    bit_mask(v, O["ARCHIVO"]); v.jnz(1, "error_exit")
    bit_mask(v, O["EXTERNA"]); v.jnz(1, "error_exit")
    bit_mask(v, O["EXTERNA6"]); v.jnz(1, "error_exit")
    v.etiqueta(ok)
    ok = v.nueva("sinred_ok")
    bit_mask(v, O["SIN_RED_ENVIAR"]); v.jz(1, ok)
    bit_mask(v, O["RED"]); v.jnz(1, "error_exit")
    bit_mask(v, O["RED6"]); v.jnz(1, "error_exit")
    bit_mask(v, O["EXTERNA"]); v.jnz(1, "error_exit")
    bit_mask(v, O["EXTERNA6"]); v.jnz(1, "error_exit")
    v.etiqueta(ok)
    ok = v.nueva("sinazar_ok")
    bit_mask(v, O["SIN_AZAR"]); v.jz(1, ok)
    bit_mask(v, O["AZAR"]); v.jnz(1, "error_exit")
    v.etiqueta(ok)
    # pasada 1: ops permitidas, registros, etiquetas sin duplicar
    v.set_slot(S_DETECTA, 0).set_slot(S_EXT_N, 0)
    v.set_slot(S_BANDERA, 0)
    v.set_slot(S_EXT_A, 0).set_slot(S_EXT_B, 0)
    v.set_slot(S_EXT6_N, 0).set_slot(S_EXT6_MN, 0)
    v.set_slot(S_I, 1)
    v.etiqueta("ver_l")
    v.load_slot(1, S_I).load_slot(5, S_NN).subi(5, 1).n("CMP", 1, 5)
    v.salto("JAE", "ver_fin")
    v.nodo_campo(1, S_I, 0).store_slot(S_OP, 1)
    v.nodo_campo(1, S_I, 8).store_slot(S_A, 1)
    v.nodo_campo(1, S_I, 16).store_slot(S_B, 1)
    # Banderas: salto condicional (37..42) solo tras
    # CMP o en cadena ininterrumpida desde un CMP
    # (sin LABEL en medio), como la semilla.
    no_cmp = v.nueva("band_no_cmp")
    rompe = v.nueva("band_rompe")
    sigue = v.nueva("band_ok")
    v.load_slot(1, S_OP).cmpi(1, O["CMP"])
    v.salto("JNE", no_cmp)
    v.set_slot(S_BANDERA, 1).jmp(sigue)
    v.etiqueta(no_cmp)
    v.load_slot(1, S_OP).cmpi(1, 37).salto("JB", rompe)
    v.cmpi(1, 43).salto("JAE", rompe)
    v.load_slot(1, S_BANDERA).jz(1, "error_exit").jmp(sigue)
    v.etiqueta(rompe)
    v.set_slot(S_BANDERA, 0)
    v.etiqueta(sigue)
    # op en 21..83 o declaracion {4,5,12,14,18,20}
    # (PRESUPUESTO=6 fuera de FORMA=3 desde v121:
    # su valor se ignoraba entero)
    v.load_slot(1, S_OP).cmpi(1, 21).salto("JB", "ver_decl")
    v.cmpi(1, 84).salto("JB", "ver_reg")
    v.error()
    v.etiqueta("ver_decl")
    for decl in (4, 5, 12, 14, 18, 20):
        v.cmpi(1, decl).salto("JEQ", "ver_reg")
    v.error()
    v.etiqueta("ver_reg")
    # v121 canonico: declaracion de presencia
    # a=b=0 (mascara baja op<64, alta bit op-64).
    sigue = v.nueva("decl_ok")
    alta = v.nueva("decl_alta")
    v.load_slot(1, S_OP).cmpi(1, 64).salto("JAE", alta)
    v.const(1, MASK_DECL_BAJA).load_slot(7, S_OP)
    v.n("SHR", 1, 7).const(7, 1).n("AND", 1, 7)
    v.jz(1, sigue)
    v.load_slot(1, S_A).jnz(1, "error_exit")
    v.load_slot(1, S_B).jnz(1, "error_exit").jmp(sigue)
    v.etiqueta(alta)
    v.const(1, MASK_DECL_ALTA).load_slot(7, S_OP)
    v.subi(7, 64).n("SHR", 1, 7)
    v.const(7, 1).n("AND", 1, 7).jz(1, sigue)
    v.load_slot(1, S_A).jnz(1, "error_exit")
    v.load_slot(1, S_B).jnz(1, "error_exit")
    v.etiqueta(sigue)
    # v121: b ignorado = 0 y RET a = 0.
    sigue = v.nueva("bign_ok")
    v.load_slot(1, S_OP).cmpi(1, 64).salto("JAE", sigue)
    v.const(1, MASK_B_IGNORADO).load_slot(7, S_OP)
    v.n("SHR", 1, 7).const(7, 1).n("AND", 1, 7)
    v.jz(1, sigue)
    v.load_slot(1, S_B).jnz(1, "error_exit")
    v.etiqueta(sigue)
    sigue = v.nueva("ret_ok")
    v.load_slot(1, S_OP).cmpi(1, O["RET"])
    v.salto("JNE", sigue)
    v.load_slot(1, S_A).jnz(1, "error_exit")
    v.etiqueta(sigue)
    for mascara, slot in ((MASK_A, S_A), (MASK_B, S_B)):
        sigue = v.nueva("reg_ok")
        v.const(1, mascara).load_slot(7, S_OP).n("SHR", 1, 7)
        v.const(7, 1).n("AND", 1, 7).jz(1, sigue)
        v.load_slot(1, slot).cmpi(1, 8).salto("JAE", "error_exit")
        v.etiqueta(sigue)
    # READFILE a != b
    sigue = v.nueva("rf_ok")
    v.load_slot(1, S_OP).cmpi(1, O["READFILE"]).salto("JNE", sigue)
    v.load_slot(1, S_A).load_slot(5, S_B).n("CMP", 1, 5)
    v.salto("JEQ", "error_exit")
    v.etiqueta(sigue)
    # indexada v11: b sin bits sobre 40 e indice != 4 (r12 no SIB)
    sigue = v.nueva("x_ok")
    v.load_slot(1, S_OP).cmpi(1, O["LOAD8X"]).salto("JB", sigue)
    v.cmpi(1, O["ADD64X"] + 1).salto("JAE", sigue)
    v.load_slot(1, S_B).const(7, 40).n("SHR", 1, 7)
    v.jnz(1, "error_exit")
    v.load_slot(1, S_B).const(7, 3).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).cmpi(1, 4)
    v.salto("JEQ", "error_exit")
    v.etiqueta(sigue)
    # SIMD v12: paquete segun sub-op, sin bits sobrantes. Memoria
    # (1,2,13): b<2^44 e indice != 4. ZERO/UPPER (0,15): b==sub.
    # Resto: b<128 (src de 3 bits). a<8 ya lo chequea MASK_A.
    sigue = v.nueva("vec_ok")
    v.load_slot(1, S_OP).cmpi(1, O["VEC"]).salto("JNE", sigue)
    v.load_slot(1, S_B).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    for sub in (1, 2, 13):
        mem = v.nueva("vec_mem")
        v.cmpi(1, sub).salto("JEQ", mem)
        v.jmp(mem + "_no"); v.etiqueta(mem)
        v.load_slot(1, S_B).const(7, 44).n("SHR", 1, 7)
        v.jnz(1, "error_exit")
        v.load_slot(1, S_B).const(7, 7).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).cmpi(1, 4)
        v.salto("JEQ", "error_exit").jmp(sigue)
        v.etiqueta(mem + "_no")
        v.load_slot(1, S_VSUB)
    for sub in (0, 15):
        cero = v.nueva("vec_cero")
        v.cmpi(1, sub).salto("JEQ", cero)
        v.jmp(cero + "_no"); v.etiqueta(cero)
        v.load_slot(1, S_B).load_slot(5, S_VSUB).n("CMP", 1, 5)
        v.salto("JNE", "error_exit")
        if sub == 15:  # UPPER ignora a: a=0 v121
            v.load_slot(1, S_A).jnz(1, "error_exit")
        v.jmp(sigue)
        v.etiqueta(cero + "_no")
        v.load_slot(1, S_VSUB)
    v.load_slot(1, S_B).const(7, 7).n("SHR", 1, 7)
    v.jnz(1, "error_exit")
    v.etiqueta(sigue)
    # hilo v13: a<8 explicito (su bit no cabe en MASK_A), sub<=6 y
    # paquete sin bits sobrantes: SALIDA b==2, ATOM b<1024,
    # ESPERA/FUTEX b<128, LANZA etiqueta en b>>4 (pasada 2).
    sigue = v.nueva("hilo_ok")
    v.load_slot(1, S_OP).cmpi(1, O["HILO"]).salto("JNE", sigue)
    v.load_slot(1, S_A).cmpi(1, 8).salto("JAE", "error_exit")
    v.load_slot(1, S_B).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1).cmpi(1, 8).salto("JAE", "error_exit")
    v.cmpi(1, 0).salto("JEQ", sigue)
    v.cmpi(1, 2).salto("JEQ", "ver_hilo_b2")
    v.cmpi(1, 7).salto("JNE", "ver_hilo_atom")
    v.load_slot(1, S_A).jnz(1, "error_exit")  # BARRERA a=0 v121
    v.etiqueta("ver_hilo_b2")
    v.load_slot(1, S_B).load_slot(5, S_VSUB).n("CMP", 1, 5)
    v.salto("JNE", "error_exit")
    v.jmp(sigue)
    v.etiqueta("ver_hilo_atom")
    v.load_slot(1, S_VSUB).cmpi(1, 3).salto("JEQ", "ver_hilo_1024")
    v.cmpi(1, 4).salto("JNE", "ver_hilo_128")
    v.etiqueta("ver_hilo_1024")
    v.load_slot(1, S_B).cmpi(1, 1024).salto("JAE", "error_exit")
    v.jmp(sigue)
    v.etiqueta("ver_hilo_128")
    v.load_slot(1, S_B).cmpi(1, 128).salto("JAE", "error_exit")
    v.etiqueta(sigue)
    # ancho v14: a<8 explicito, sub<=16, paquete sin bits
    # sobrantes y DETECTA antes del primer nodo zmm en orden
    # de grafo: sin despacho no compila.
    sigue = v.nueva("ancho_ok")
    v.load_slot(1, S_OP).cmpi(1, O["ANCHO"]).salto("JNE", sigue)
    v.load_slot(1, S_A).cmpi(1, 8).salto("JAE", "error_exit")
    v.load_slot(1, S_B).const(7, 31).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1).cmpi(1, 17).salto("JAE", "error_exit")
    v.cmpi(1, 16).salto("JNE", "ver_ancho_zmm")
    v.load_slot(1, S_B).cmpi(1, 16).salto("JNE", "error_exit")
    v.set_slot(S_DETECTA, 1).jmp(sigue)
    v.etiqueta("ver_ancho_zmm")
    v.load_slot(1, S_DETECTA).jz(1, "error_exit")
    for sub in (1, 2, 13):
        mem = v.nueva("ver_ancho_mem")
        v.load_slot(1, S_VSUB).cmpi(1, sub).salto("JEQ", mem)
        v.jmp(mem + "_no"); v.etiqueta(mem)
        v.load_slot(1, S_B).const(7, 45).n("SHR", 1, 7)
        v.jnz(1, "error_exit")
        v.load_slot(1, S_B).const(7, 8).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).cmpi(1, 4)
        v.salto("JEQ", "error_exit").jmp(sigue)
        v.etiqueta(mem + "_no")
    for sub in (0, 15):
        cero = v.nueva("ver_ancho_cero")
        v.load_slot(1, S_VSUB).cmpi(1, sub).salto("JEQ", cero)
        v.jmp(cero + "_no"); v.etiqueta(cero)
        v.load_slot(1, S_B).load_slot(5, S_VSUB).n("CMP", 1, 5)
        v.salto("JNE", "error_exit")
        if sub == 15:  # UPPER ignora a: a=0 v121
            v.load_slot(1, S_A).jnz(1, "error_exit")
        v.jmp(sigue)
        v.etiqueta(cero + "_no")
    v.load_slot(1, S_B).cmpi(1, 256).salto("JAE", "error_exit")
    v.etiqueta(sigue)
    # red v17+v19+v22: a<8 explicito, sub<=15 y paquete sin bits
    # sobrantes: io/epoll (3,4,7,11..15) b<8192, APAGA (8)
    # b<1024, EPOLL_CREA (10) b==10 exacto, resto b<128.
    sigue = v.nueva("red_ok")
    v.load_slot(1, S_OP).cmpi(1, O["RED"]).salto("JNE", sigue)
    v.load_slot(1, S_A).cmpi(1, 8).salto("JAE", "error_exit")
    v.load_slot(1, S_B).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    v.cmpi(1, 10).salto("JNE", "ver_red_no_crea")
    v.load_slot(1, S_B).cmpi(1, 10).salto("JNE", "error_exit")
    v.jmp(sigue)
    v.etiqueta("ver_red_no_crea")
    v.load_slot(1, S_VSUB)
    for sub in (3, 4, 7, 11, 12, 13, 14, 15):
        v.cmpi(1, sub).salto("JEQ", "ver_red_io")
    v.cmpi(1, 8).salto("JNE", "ver_red_128")
    v.load_slot(1, S_B).cmpi(1, 1024).salto("JAE", "error_exit")
    v.jmp(sigue)
    v.etiqueta("ver_red_io")
    v.load_slot(1, S_B).cmpi(1, 8192).salto("JAE", "error_exit")
    v.jmp(sigue)
    v.etiqueta("ver_red_128")
    v.load_slot(1, S_B).cmpi(1, 128).salto("JAE", "error_exit")
    v.etiqueta(sigue)
    # red6 v95: a<8 explicito, sub solo servidor
    # (0,1,3,4,5,6,8,9; conecta/espera/epoll no
    # existen) y paquete sin bits sobrantes como
    # RED: lee/escribe b<8192, apaga b<1024, resto
    # b<128, como red6_valido de la partera.
    sigue = v.nueva("red6_ok")
    v.load_slot(1, S_OP).cmpi(1, O["RED6"]).salto("JNE", sigue)
    v.load_slot(1, S_A).cmpi(1, 8).salto("JAE", "error_exit")
    v.load_slot(1, S_B).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    for sub in (0, 1, 5, 6, 9):
        v.cmpi(1, sub).salto("JEQ", "ver_red6_128")
        v.load_slot(1, S_VSUB)
    for sub in (3, 4):
        v.cmpi(1, sub).salto("JEQ", "ver_red6_io")
        v.load_slot(1, S_VSUB)
    v.cmpi(1, 8).salto("JNE", "error_exit")
    v.load_slot(1, S_B).cmpi(1, 1024).salto("JAE", "error_exit")
    v.jmp(sigue)
    v.etiqueta("ver_red6_io")
    v.load_slot(1, S_B).cmpi(1, 8192).salto("JAE", "error_exit")
    v.jmp(sigue)
    v.etiqueta("ver_red6_128")
    v.load_slot(1, S_B).cmpi(1, 128).salto("JAE", "error_exit")
    v.etiqueta(sigue)
    # tiempo v23+v138: a<8 explicito, sub<=6 y paquete sin
    # bits sobrantes: AHORA/CREA/PARED (0,2,6) b==sub
    # exacto, ARMA (3)
    # b<1024, resto b<128.
    sigue = v.nueva("tiempo_ok")
    v.load_slot(1, S_OP).cmpi(1, O["TIEMPO"]).salto("JNE", sigue)
    v.load_slot(1, S_A).cmpi(1, 8).salto("JAE", "error_exit")
    v.load_slot(1, S_B).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1).cmpi(1, 7).salto("JAE", "error_exit")
    v.cmpi(1, 0).salto("JEQ", "ver_tiempo_exacto")
    v.cmpi(1, 2).salto("JEQ", "ver_tiempo_exacto")
    v.cmpi(1, 6).salto("JEQ", "ver_tiempo_exacto")
    v.cmpi(1, 3).salto("JNE", "ver_tiempo_128")
    v.load_slot(1, S_B).cmpi(1, 1024).salto("JAE", "error_exit")
    v.jmp(sigue)
    v.etiqueta("ver_tiempo_exacto")
    v.load_slot(1, S_B).load_slot(5, S_VSUB).n("CMP", 1, 5)
    v.salto("JNE", "error_exit").jmp(sigue)
    v.etiqueta("ver_tiempo_128")
    v.load_slot(1, S_B).cmpi(1, 128).salto("JAE", "error_exit")
    v.etiqueta(sigue)
    # archivo v26+v129: a<8 explicito, sub<=12, paquete
    # sin bits sobrantes (en 9/10 b<65536, io/busca
    # 2/3/6 b<8192, trunca 11 b<1024, resto b<128,
    # candado 12 incluido) y llave por sub-op: leer
    # (0,2,9) exige llave leer, escribir (1,3,7,8,10,
    # 11,12 candado flock) exige llave escribir,
    # neutro (4,5,6) cualquiera. SIN_DISCO ya
    # prohibe todo ARCHIVO arriba.
    sigue = v.nueva("archivo_ok")
    v.load_slot(1, S_OP).cmpi(1, O["ARCHIVO"]).salto("JNE", sigue)
    v.load_slot(1, S_A).cmpi(1, 8).salto("JAE", "error_exit")
    v.load_slot(1, S_B).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1).cmpi(1, 13).salto("JAE", "error_exit")
    for sub in (9, 10):
        v.cmpi(1, sub).salto("JEQ", "ver_archivo_65536")
        v.load_slot(1, S_VSUB)
    for sub in (2, 3, 6):
        v.cmpi(1, sub).salto("JEQ", "ver_archivo_8192")
        v.load_slot(1, S_VSUB)
    v.cmpi(1, 11).salto("JEQ", "ver_archivo_1024")
    v.load_slot(1, S_B).cmpi(1, 128).salto("JAE", "error_exit")
    v.jmp("ver_archivo_llave")
    v.etiqueta("ver_archivo_65536")
    v.load_slot(1, S_B).cmpi(1, 65536).salto("JAE", "error_exit")
    v.jmp("ver_archivo_llave")
    v.etiqueta("ver_archivo_8192")
    v.load_slot(1, S_B).cmpi(1, 8192).salto("JAE", "error_exit")
    v.jmp("ver_archivo_llave")
    v.etiqueta("ver_archivo_1024")
    v.load_slot(1, S_B).cmpi(1, 1024).salto("JAE", "error_exit")
    v.etiqueta("ver_archivo_llave")
    v.load_slot(1, S_VSUB)
    for sub in (0, 2, 9):
        v.cmpi(1, sub).salto("JEQ", "ver_archivo_leer")
        v.load_slot(1, S_VSUB)
    for sub in (1, 3, 7, 8, 10, 11, 12):
        v.cmpi(1, sub).salto("JEQ", "ver_archivo_escribir")
        v.load_slot(1, S_VSUB)
    bit_mask(v, O["LLAVE_ARCHIVO_LEER"]); v.jnz(1, sigue)
    bit_mask(v, O["LLAVE_ARCHIVO_ESCRIBIR"])
    v.jz(1, "error_exit").jmp(sigue)
    v.etiqueta("ver_archivo_leer")
    bit_mask(v, O["LLAVE_ARCHIVO_LEER"])
    v.jz(1, "error_exit").jmp(sigue)
    v.etiqueta("ver_archivo_escribir")
    bit_mask(v, O["LLAVE_ARCHIVO_ESCRIBIR"])
    v.jz(1, "error_exit")
    v.etiqueta(sigue)
    # externa v80: a<8, sub<=3, paquete sin bits
    # sobrantes (io 1/2 b<8192, conecta/cierra b<128).
    sigue = v.nueva("externa_ok")
    v.load_slot(1, S_OP).cmpi(1, O["EXTERNA"])
    v.salto("JNE", sigue)
    v.load_slot(1, S_A).cmpi(1, 8).salto("JAE", "error_exit")
    v.load_slot(1, S_B).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1).cmpi(1, 4).salto("JAE", "error_exit")
    v.cmpi(1, 1).salto("JEQ", "ver_externa_io")
    v.cmpi(1, 2).salto("JNE", "ver_externa_128")
    v.etiqueta("ver_externa_io")
    v.load_slot(1, S_B).cmpi(1, 8192).salto("JAE", "error_exit")
    v.jmp(sigue)
    v.etiqueta("ver_externa_128")
    v.load_slot(1, S_B).cmpi(1, 128).salto("JAE", "error_exit")
    v.etiqueta(sigue)
    # llave externa v80: exactamente una, destino sano
    # (sin bits sobre puerto, puerto no cero, primer
    # octeto 1..223, caducidad e id no cero); se guarda
    # pa' clavar las constantes en la plantilla emitida.
    sigue = v.nueva("llave_ext_ok")
    v.load_slot(1, S_OP).cmpi(1, O["LLAVE_EXTERNA"])
    v.salto("JNE", sigue)
    v.inc_slot(S_EXT_N)
    v.load_slot(1, S_EXT_N).cmpi(1, 2).salto("JAE", "error_exit")
    v.copy_slot(S_EXT_A, S_A).copy_slot(S_EXT_B, S_B)
    v.load_slot(1, S_A).const(7, 48).n("SHR", 1, 7)
    v.jnz(1, "error_exit")
    v.load_slot(1, S_A).const(7, 32).n("SHR", 1, 7)
    v.const(7, 65535).n("AND", 1, 7).jz(1, "error_exit")
    v.load_slot(1, S_A).const(7, 255).n("AND", 1, 7)
    v.jz(1, "error_exit").cmpi(1, 224).salto("JAE", "error_exit")
    v.load_slot(1, S_B).const(7, 0xFFFFFFFF).n("AND", 1, 7)
    v.jz(1, "error_exit")
    v.load_slot(1, S_B).const(7, 32).n("SHR", 1, 7)
    v.jz(1, "error_exit")
    v.etiqueta(sigue)
    # externa6 v90: paquete como externa.
    sigue = v.nueva("externa6_ok")
    v.load_slot(1, S_OP).cmpi(1, O["EXTERNA6"])
    v.salto("JNE", sigue)
    v.load_slot(1, S_A).cmpi(1, 8).salto("JAE", "error_exit")
    v.load_slot(1, S_B).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1).cmpi(1, 4).salto("JAE", "error_exit")
    v.cmpi(1, 1).salto("JEQ", "ver_externa6_io")
    v.cmpi(1, 2).salto("JNE", "ver_externa6_128")
    v.etiqueta("ver_externa6_io")
    v.load_slot(1, S_B).cmpi(1, 8192).salto("JAE", "error_exit")
    v.jmp(sigue)
    v.etiqueta("ver_externa6_128")
    v.load_slot(1, S_B).cmpi(1, 128).salto("JAE", "error_exit")
    v.etiqueta(sigue)
    # llave externa6 direccion: exactamente una,
    # sin unspecified/multicast/link-site-local
    # sin scope ni v4-mapeada/compatible salvo
    # loopback ::1, como llave_externa6_valida.
    sigue = v.nueva("llave_ext6_ok")
    v.load_slot(1, S_OP).cmpi(1, O["LLAVE_EXTERNA6"])
    v.salto("JNE", sigue)
    v.inc_slot(S_EXT6_N)
    v.load_slot(1, S_EXT6_N).cmpi(1, 2).salto("JAE", "error_exit")
    v.copy_slot(S_EXT6_HI, S_A).copy_slot(S_EXT6_LO, S_B)
    no_cero = v.nueva("ext6_no_cero")
    v.load_slot(1, S_A).jnz(1, no_cero)
    v.load_slot(1, S_B).jz(1, "error_exit")
    v.etiqueta(no_cero)
    v.load_slot(1, S_A).const(7, 56).n("SHR", 1, 7)
    v.cmpi(1, 255).salto("JEQ", "error_exit")
    v.load_slot(1, S_A).const(7, 54).n("SHR", 1, 7)
    v.cmpi(1, 1018).salto("JEQ", "error_exit")
    v.cmpi(1, 1019).salto("JEQ", "error_exit")
    hi_no_cero = v.nueva("ext6_hi_ok")
    v.load_slot(1, S_A).jnz(1, hi_no_cero)
    v.load_slot(1, S_B).const(7, 32).n("SHR", 1, 7)
    v.cmpi(1, 65535).salto("JEQ", "error_exit")
    lo_alto = v.nueva("ext6_lo_alto")
    v.jnz(1, lo_alto)
    v.load_slot(1, S_B).cmpi(1, 1).salto("JNE", "error_exit")
    v.etiqueta(lo_alto)
    v.etiqueta(hi_no_cero)
    v.etiqueta(sigue)
    # llave externa6 meta: exactamente una, sin
    # bits sobrantes, puerto/caducidad/id no cero.
    sigue = v.nueva("llave_ext6b_ok")
    v.load_slot(1, S_OP).cmpi(1, O["LLAVE_EXTERNA6B"])
    v.salto("JNE", sigue)
    v.inc_slot(S_EXT6_MN)
    v.load_slot(1, S_EXT6_MN).cmpi(1, 2).salto("JAE", "error_exit")
    v.copy_slot(S_EXT6_META_A, S_A)
    v.copy_slot(S_EXT6_META_B, S_B)
    v.load_slot(1, S_A).const(7, 48).n("SHR", 1, 7)
    v.jnz(1, "error_exit")
    v.load_slot(1, S_A).const(7, 65535).n("AND", 1, 7)
    v.jz(1, "error_exit")
    v.load_slot(1, S_A).const(7, 16).n("SHR", 1, 7)
    v.jz(1, "error_exit")
    v.load_slot(1, S_B).const(7, 32).n("SHR", 1, 7)
    v.jnz(1, "error_exit")
    v.load_slot(1, S_B).jz(1, "error_exit")
    v.etiqueta(sigue)
    # azar v85: a<8 explicito, sub implicito 0 y
    # paquete b<1024 (buf/largo de 3 bits), como
    # azar_valido de la partera.
    sigue = v.nueva("azar_ok")
    v.load_slot(1, S_OP).cmpi(1, O["AZAR"])
    v.salto("JNE", sigue)
    v.load_slot(1, S_A).cmpi(1, 8).salto("JAE", "error_exit")
    v.load_slot(1, S_B).cmpi(1, 1024)
    v.salto("JAE", "error_exit")
    v.load_slot(1, S_B).const(7, 15).n("AND", 1, 7)
    v.jnz(1, "error_exit")
    v.etiqueta(sigue)
    # LABEL: id < 2^63, sin duplicar
    sigue = v.nueva("lab_ok")
    v.load_slot(1, S_OP).cmpi(1, O["LABEL"]).salto("JNE", sigue)
    v.load_slot(1, S_A).const(7, 1 << 63).n("CMP", 1, 7)
    v.salto("JAE", "error_exit")
    agrega_etiqueta(v, id_slot=S_A)
    v.etiqueta(sigue)
    v.inc_slot(S_I).jmp("ver_l")
    v.etiqueta("ver_fin")
    # pareja llave externa6 completa o ninguna
    v.load_slot(1, S_EXT6_N).load_slot(5, S_EXT6_MN)
    v.n("CMP", 1, 5).salto("JNE", "error_exit")
    # pasada 2: destinos de salto existen
    v.set_slot(S_I, 1)
    v.etiqueta("sal_l")
    v.load_slot(1, S_I).load_slot(5, S_NN).subi(5, 1).n("CMP", 1, 5)
    v.salto("JAE", "sal_fin")
    v.nodo_campo(1, S_I, 0).store_slot(S_OP, 1)
    v.nodo_campo(1, S_I, 8).store_slot(S_A, 1)
    v.nodo_campo(1, S_I, 16).store_slot(S_B, 1)
    sigue = v.nueva("sal_ok")
    v.const(1, MASK_SALTO).load_slot(7, S_OP).n("SHR", 1, 7)
    v.const(7, 1).n("AND", 1, 7).jz(1, "sal_reg")
    v.copy_slot(S_SID, S_A).call("buscar")
    v.load_slot(1, S_SRES).cmpi(1, 0xFFFFFFFFFFFFFFFF)
    v.salto("JEQ", "error_exit").jmp(sigue)
    v.etiqueta("sal_reg")
    # LANZA: destino etiqueta b>>4 existe
    v.load_slot(1, S_OP).cmpi(1, O["HILO"]).salto("JNE", "sal_jz")
    v.load_slot(1, S_B).const(7, 15).n("AND", 1, 7)
    v.jnz(1, sigue)
    v.load_slot(1, S_B).const(7, 4).n("SHR", 1, 7)
    v.store_slot(S_SID, 1).call("buscar")
    v.load_slot(1, S_SRES).cmpi(1, 0xFFFFFFFFFFFFFFFF)
    v.salto("JEQ", "error_exit").jmp(sigue)
    v.etiqueta("sal_jz")
    v.load_slot(1, S_OP).cmpi(1, O["JZ"]).salto("JEQ", "sal_b")
    v.cmpi(1, O["JNZ"]).salto("JNE", sigue)
    v.etiqueta("sal_b")
    v.copy_slot(S_SID, S_B).call("buscar")
    v.load_slot(1, S_SRES).cmpi(1, 0xFFFFFFFFFFFFFFFF)
    v.salto("JEQ", "error_exit")
    v.etiqueta(sigue)
    v.inc_slot(S_I).jmp("sal_l")
    v.etiqueta("sal_fin")
    for interno in (INT_PRINT, INT_ERROR, INT_ERROR255, INT_SIN, INT_CON, INT_DIG):
        agrega_etiqueta(v, id_const=interno)

def cabecera_elf(v):
    # ELF 64 + program header 56, filesz/memsz se parchan al final
    # en offsets 96 y 104. Entrada 0x400078, base 0x400000.
    h = bytearray(120)
    h[0:4] = b"\x7fELF"; h[4] = 2; h[5] = 1; h[6] = 1
    import struct
    struct.pack_into("<HHIQQQIHHHHHH", h, 16, 2, 62, 1, 0x400078,
                     64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into("<IIQQQ", h, 64, 1, 5, 0, 0x400000, 0x400000)
    struct.pack_into("<Q", h, 112, 0x1000)
    v.plantilla(bytes(h))

def prologo(v):
    # rbp = argv[1] o 0; registros void en cero. Igual que partera.
    # v188: con ALLOC, pagina contador de arena en rbp y argv[1]
    # en [rbp+8], igual que el oraculo src/voidc.py.
    v.plantilla(b"\x48\x83\x3c\x24\x02\x0f\x82"); v.fixup(INT_SIN)
    v.plantilla(b"\x48\x8b\x6c\x24\x10\xe9"); v.fixup(INT_CON)
    v.etiqueta_interna(INT_SIN); v.plantilla(b"\x48\x31\xed")
    v.etiqueta_interna(INT_CON)
    for c, e in voidc.VREG:
        v.plantilla(bytes([0x48 | (e << 2) | e, 0x31,
                           0xC0 | (c << 3) | c]))
    sin_alloc = v.nueva("prologo_sin_alloc")
    bit_mask(v, O["ALLOC"]); v.jz(1, sin_alloc)
    v.plantilla(b"\x41\x50\x41\x51\x41\x52"
                b"\x31\xff\xbe\x00\x10\x00\x00"
                b"\xba\x03\x00\x00\x00\x41\xba\x22\x00\x00\x00"
                b"\x49\xc7\xc0\xff\xff\xff\xff\x45\x31\xc9"
                b"\xb8\x09\x00\x00\x00\x0f\x05\x41\x5a\x41\x59\x41\x58"
                b"\x48\x3d\x01\xf0\xff\xff\x0f\x83")
    v.fixup(INT_ERROR255)
    v.plantilla(b"\x48\x89\x68\x08\x48\x89\xc5")
    v.etiqueta(sin_alloc)

def marca_interna(v, interno):
    # fija offset de etiqueta interna = code_len actual
    v.set_slot(S_SID, interno).call("buscar")
    v.load_slot(5, S_SRES).const(7, 16).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, LABELS_OFF + 8).n("ADD", 5, 6)
    v.load_slot(6, S_CLEN).n("STORE64", 5, 6)

V.etiqueta_interna = marca_interna

def rr_handler(v, opcode):
    v.copy_slot(S_PDST, S_A).copy_slot(S_PSRC, S_B)
    v.set_slot(S_POP, opcode).call("rr")

def mov_a(v, slot_src, x86_code):
    v.copy_slot(S_PSRC, slot_src).set_slot(S_T2, x86_code)
    v.call("mov_a_x86")

def mov_de(v, slot_dst, x86_code):
    v.copy_slot(S_PDST, slot_dst).set_slot(S_T2, x86_code)
    v.call("mov_de_x86")

def mem_handler(v, op1, op2, reg_slot, addr_slot):
    v.copy_slot(S_PREG, reg_slot).copy_slot(S_PADDR, addr_slot)
    v.set_slot(S_POP, op1).set_slot(S_T3, 256 if op2 is None else op2)
    v.call("mem")

def memx_handler(v, op1, op2):
    v.copy_slot(S_PREG, S_A).copy_slot(S_PADDR, S_B)
    v.set_slot(S_POP, op1).set_slot(S_T3, 256 if op2 is None else op2)
    v.call("memx")

def handlers(v):
    H = {}
    def h(nombre):
        def deco(fn): H[nombre] = fn; return fn
        return deco
    @h("CONST")
    def _():
        # v7: fusion de constante dentro de void. Si el siguiente nodo
        # consume esta constante y el registro muere despues, fusion
        # emite la forma inmediata/magica y devuelve 1: se salta el
        # nodo consumido. Si no, emite el CONST normal.
        v.call("ifconv").jnz(1, "nodo_sig")
        # v8 LICM: si esta constante vive en registro hoisteado del
        # loop, el consumidor usa ese registro y no hay movabs.
        v.mov(5, 0).addi(5, HOIST_REG_OFF)
        v.load_slot(6, S_I).n("ADD", 5, 6).n("LOAD8", 5, 5)
        v.store_slot(S_HREG, 5).jz(5, "hc_fusion")
        v.load_slot(1, S_I).addi(1, 1).store_slot(S_J, 1)
        v.nodo_campo(1, S_J, 0)
        v.cmpi(1, O["DIV"]).salto("JEQ", "hc_fusion")
        v.cmpi(1, O["MOD"]).salto("JEQ", "hc_fusion")
        v.call("hoist_uso").jnz(1, "hc_fundido")
        v.etiqueta("hc_fusion")
        v.call("fusion").jnz(1, "hc_fundido")
        v.call("emite_const").jmp("nodo_sig")
        v.etiqueta("hc_fundido").inc_slot(S_I).jmp("nodo_sig")
    @h("CMP")
    def _():
        v.call("ifconv").jnz(1, "nodo_sig")
        rr_handler(v, 0x39); v.jmp("nodo_sig")
    for nombre, opcode in (("MOV", 0x89), ("ADD", 0x01), ("SUB", 0x29),
                           ("AND", 0x21), ("OR", 0x09), ("XOR", 0x31)):
        H[nombre] = (lambda oc: lambda: (rr_handler(v, oc),
                                         v.jmp("nodo_sig")))(opcode)
    @h("MUL")
    def _():
        v.copy_slot(S_PDST, S_A).copy_slot(S_PSRC, S_B)
        v.call("rr_mul").jmp("nodo_sig")
    for nombre, resto in (("DIV", 0), ("MOD", 2)):
        def make(resto=resto):
            def fn():
                mov_a(v, S_A, 0)
                v.plantilla(b"\x31\xd2")
                info_de(v, S_B, S_SCODE, S_SEXT)
                v.load_slot(1, S_SEXT).addi(1, 0x48).call("e8").e8c(0xF7)
                v.load_slot(1, S_SCODE).addi(1, 0xC0 | (6 << 3)).call("e8")
                mov_de(v, S_A, resto); v.jmp("nodo_sig")
            return fn
        H[nombre] = make()
    for nombre, ext in (("SHL", 4), ("SHR", 5)):
        def make(ext=ext):
            def fn():
                mov_a(v, S_B, 1)
                info_de(v, S_A, S_DCODE, S_DEXT)
                v.load_slot(1, S_DEXT).addi(1, 0x48).call("e8").e8c(0xD3)
                v.load_slot(1, S_DCODE).addi(1, 0xC0 | (ext << 3))
                v.call("e8").jmp("nodo_sig")
            return fn
        H[nombre] = make()
    @h("JMP")
    def _(): v.e8c(0xE9); v.fixup_slot(S_A); v.jmp("nodo_sig")
    @h("CALL")
    def _(): v.e8c(0xE8); v.fixup_slot(S_A); v.jmp("nodo_sig")
    for nombre, cc in (("JEQ", 0x84), ("JNE", 0x85), ("JB", 0x82),
                       ("JAE", 0x83), ("JL", 0x8C), ("JGE", 0x8D)):
        def make(cc=cc):
            def fn():
                v.plantilla(bytes([0x0F, cc])); v.fixup_slot(S_A)
                v.jmp("nodo_sig")
            return fn
        H[nombre] = make()
    for nombre, cc in (("JZ", 0x84), ("JNZ", 0x85)):
        def make(cc=cc):
            def fn():
                info_de(v, S_A, S_DCODE, S_DEXT)
                v.load_slot(1, S_DEXT).const(7, 2).n("SHL", 1, 7)
                v.load_slot(5, S_DEXT).n("OR", 1, 5).addi(1, 0x48)
                v.call("e8").e8c(0x85)
                v.load_slot(1, S_DCODE).const(7, 3).n("SHL", 1, 7)
                v.load_slot(5, S_DCODE).n("OR", 1, 5).addi(1, 0xC0)
                v.call("e8").plantilla(bytes([0x0F, cc]))
                v.fixup_slot(S_B); v.jmp("nodo_sig")
            return fn
        H[nombre] = make()
    @h("LABEL")
    def _():
        # v8 LICM: cargas hoisteadas antes de marcar el offset, asi
        # el salto de vuelta aterriza despues de cargar una sola vez.
        v.call("hoist_cabeza")
        v.copy_slot(S_SID, S_A).call("buscar")
        v.load_slot(5, S_SRES).const(7, 16).n("MUL", 5, 7)
        v.mov(6, 0).addi(6, LABELS_OFF + 8).n("ADD", 5, 6)
        v.load_slot(6, S_CLEN).n("STORE64", 5, 6).jmp("nodo_sig")
    H["LOAD8"] = lambda: (mem_handler(v, 0x0F, 0xB6, S_A, S_B),
                           v.jmp("nodo_sig"))
    H["STORE8"] = lambda: (mem_handler(v, 0x88, None, S_B, S_A),
                            v.jmp("nodo_sig"))
    H["LOAD64"] = lambda: (mem_handler(v, 0x8B, None, S_A, S_B),
                            v.jmp("nodo_sig"))
    H["STORE64"] = lambda: (mem_handler(v, 0x89, None, S_B, S_A),
                             v.jmp("nodo_sig"))
    H["LOAD8X"] = lambda: (memx_handler(v, 0x0F, 0xB6),
                            v.jmp("nodo_sig"))
    H["STORE8X"] = lambda: (memx_handler(v, 0x88, None),
                             v.jmp("nodo_sig"))
    H["LOAD64X"] = lambda: (memx_handler(v, 0x8B, None),
                             v.jmp("nodo_sig"))
    H["STORE64X"] = lambda: (memx_handler(v, 0x89, None),
                              v.jmp("nodo_sig"))
    H["ADD64X"] = lambda: (memx_handler(v, 0x01, None),
                            v.jmp("nodo_sig"))
    H["VEC"] = lambda: (v.call("vec"), v.jmp("nodo_sig"))
    H["ANCHO"] = lambda: (v.call("ancho"), v.jmp("nodo_sig"))
    @h("HILO")
    def _():
        # hilo v13: elige plantilla por sub-op y emite en signos.
        # S_VSUB=sub, S_VSRC=src/addr, S_XIDX=val de ATOM.
        def campo(shift, mascara, slot):
            v.load_slot(1, S_B)
            if shift:
                v.const(7, shift).n("SHR", 1, 7)
            v.const(7, mascara).n("AND", 1, 7).store_slot(slot, 1)
        campo(0, 15, S_VSUB); campo(4, 7, S_VSRC)
        campo(7, 7, S_XIDX)
        for sub, nombre in ((0, "lanza"), (1, "espera"), (2, "salida"),
                            (3, "atom_suma"), (4, "atom_cas"),
                            (5, "futex_espera"), (6, "futex_despierta"),
                            (7, "barrera")):
            v.load_slot(1, S_VSUB).cmpi(1, sub)
            v.salto("JEQ", "hilo_" + nombre)
        v.error()  # inalcanzable tras validacion
        v.etiqueta("hilo_lanza")
        v.plantilla(voidc.LANZA_PRE)
        info_de(v, S_A, S_DCODE, S_DEXT)
        v.load_slot(1, S_DEXT).const(7, 2).n("SHL", 1, 7)
        v.load_slot(5, S_DEXT).n("OR", 1, 5).addi(1, 0x48)
        v.call("e8").e8c(0x31)                    # xor a,a (hijo)
        v.load_slot(1, S_DCODE).const(7, 3).n("SHL", 1, 7)
        v.load_slot(5, S_DCODE).n("OR", 1, 5).addi(1, 0xC0)
        v.call("e8").e8c(0xE9)                    # jmp etiqueta
        v.load_slot(1, S_B).const(7, 4).n("SHR", 1, 7)
        v.store_slot(S_T1, 1)
        v.fixup_slot(S_T1)
        v.plantilla(voidc.LANZA_POST)
        mov_de(v, S_A, 0); v.jmp("nodo_sig")
        v.etiqueta("hilo_espera")
        mov_a(v, S_VSRC, 0)
        v.plantilla(voidc.ESPERA_PLANTILLA)
        mov_de(v, S_A, 0); v.jmp("nodo_sig")
        v.etiqueta("hilo_salida")
        v.plantilla(voidc.SALIDA_PRE)
        mov_a(v, S_A, 1)
        v.plantilla(voidc.SALIDA_POST).jmp("nodo_sig")
        for sub, nombre in ((3, "atom_suma"), (4, "atom_cas")):
            v.etiqueta("hilo_" + nombre)
            if sub == 3:
                mov_a(v, S_XIDX, 0)
            else:
                mov_a(v, S_A, 0); mov_a(v, S_XIDX, 1)
            for addr in range(8):
                sig = v.nueva("hilo_atom_no")
                v.load_slot(1, S_VSRC).cmpi(1, addr)
                v.salto("JNE", sig)
                v.plantilla(voidc.plantilla_atom(sub, addr))
                v.jmp("hilo_atom_fin" + nombre)
                v.etiqueta(sig)
            v.error()
            v.etiqueta("hilo_atom_fin" + nombre)
            mov_de(v, S_A, 0); v.jmp("nodo_sig")
        v.etiqueta("hilo_futex_espera")
        v.plantilla(voidc.FUTEX_ESPERA_PRE)
        mov_a(v, S_A, 7); mov_a(v, S_VSRC, 2)
        v.plantilla(voidc.FUTEX_ESPERA_POST).jmp("nodo_sig")
        v.etiqueta("hilo_barrera")
        v.plantilla(b"\x0f\xae\xf0").jmp("nodo_sig")
        v.etiqueta("hilo_futex_despierta")
        mov_a(v, S_A, 7); mov_a(v, S_VSRC, 2)
        v.plantilla(voidc.FUTEX_DESPIERTA_POST).jmp("nodo_sig")
    @h("RED")
    def _():
        # red v17: elige plantilla por sub-op y emite en signos.
        # S_VSUB=sub, S_VSRC=fd/puerto, S_XIDX=buf, S_XBASE=len.
        # r8/r9/r10 void se empujan antes y se restauran despues;
        # el destino a se escribe al final desde rax, asi a puede
        # ser el mismo registro que la fuente sin pisarla antes.
        def campo(shift, mascara, slot):
            v.load_slot(1, S_B)
            if shift:
                v.const(7, shift).n("SHR", 1, 7)
            v.const(7, mascara).n("AND", 1, 7).store_slot(slot, 1)
        campo(0, 15, S_VSUB); campo(4, 7, S_VSRC)
        campo(7, 7, S_XIDX); campo(10, 7, S_XBASE)
        v.plantilla(voidc.RED_PRE)
        for sub, nombre in ((0, "escucha"), (1, "acepta"),
                            (2, "conecta"), (3, "lee"),
                            (4, "escribe"), (5, "cierra"),
                            (6, "puerto"), (7, "espera"),
                            (8, "apaga"), (9, "suelta"),
                            (10, "epoll_crea"), (11, "epoll_agrega"),
                            (12, "epoll_cambia"), (13, "epoll_quita"),
                            (14, "epoll_espera"),
                            (15, "epoll_espera0")):
            v.load_slot(1, S_VSUB).cmpi(1, sub)
            v.salto("JEQ", "red_" + nombre)
        v.error()  # inalcanzable tras validacion
        v.etiqueta("red_escucha")
        mov_a(v, S_VSRC, 0)
        v.plantilla(voidc.ESCUCHA_PLANTILLA).jmp("red_fin")
        v.etiqueta("red_conecta")
        mov_a(v, S_VSRC, 0)
        v.plantilla(voidc.CONECTA_PLANTILLA).jmp("red_fin")
        for sub, nombre, plantilla in (
                (3, "lee", voidc.LEE_RED_PLANTILLA),
                (4, "escribe", voidc.ESCRIBE_RED_PLANTILLA),
                (7, "espera", voidc.POLL_RED_PLANTILLA),
                (8, "apaga", voidc.APAGA_RED_PLANTILLA),
                (11, "epoll_agrega",
                 voidc.EPOLL_AGREGA_RED_PLANTILLA),
                (12, "epoll_cambia",
                 voidc.EPOLL_CAMBIA_RED_PLANTILLA),
                (13, "epoll_quita",
                 voidc.EPOLL_QUITA_RED_PLANTILLA),
                (14, "epoll_espera",
                 voidc.EPOLL_ESPERA_RED_PLANTILLA),
                (15, "epoll_espera0",
                 voidc.EPOLL_ESPERA0_RED_PLANTILLA)):
            v.etiqueta("red_" + nombre)
            mov_a(v, S_VSRC, 7); mov_a(v, S_XIDX, 6)
            mov_a(v, S_XBASE, 2)
            v.plantilla(plantilla).jmp("red_fin")
        v.etiqueta("red_epoll_crea")
        v.plantilla(voidc.EPOLL_CREA_RED_PLANTILLA).jmp("red_fin")
        for nombre, plantilla in (
                ("acepta", voidc.ACEPTA_RED_PLANTILLA),
                ("cierra", voidc.CIERRA_RED_PLANTILLA),
                ("puerto", voidc.PUERTO_RED_PLANTILLA),
                ("suelta", voidc.SUELTA_RED_PLANTILLA)):
            v.etiqueta("red_" + nombre)
            mov_a(v, S_VSRC, 7)
            v.plantilla(plantilla).jmp("red_fin")
        v.etiqueta("red_fin")
        v.plantilla(voidc.RED_POST)
        mov_de(v, S_A, 0); v.jmp("nodo_sig")
    @h("RED6")
    def _():
        # red6 v95: plantilla por sub-op servidor
        # ::1; escucha/puerto plantilla in6 de la
        # partera, resto compartida con RED.
        def campo(shift, mascara, slot):
            v.load_slot(1, S_B)
            if shift:
                v.const(7, shift).n("SHR", 1, 7)
            v.const(7, mascara).n("AND", 1, 7).store_slot(slot, 1)
        campo(0, 15, S_VSUB); campo(4, 7, S_VSRC)
        campo(7, 7, S_XIDX); campo(10, 7, S_XBASE)
        v.plantilla(voidc.RED_PRE)
        for sub, nombre in ((0, "escucha"), (1, "acepta"),
                            (3, "lee"), (4, "escribe"),
                            (5, "cierra"), (6, "puerto"),
                            (8, "apaga"), (9, "suelta")):
            v.load_slot(1, S_VSUB).cmpi(1, sub)
            v.salto("JEQ", "red6_" + nombre)
        v.error()  # inalcanzable tras validacion
        v.etiqueta("red6_escucha")
        mov_a(v, S_VSRC, 0)
        v.plantilla(voidc.ESCUCHA6_PLANTILLA).jmp("red6_fin")
        for sub, nombre, plantilla in (
                (3, "lee", voidc.LEE_RED6_PLANTILLA),
                (4, "escribe", voidc.ESCRIBE_RED6_PLANTILLA),
                (8, "apaga", voidc.APAGA_RED6_PLANTILLA)):
            v.etiqueta("red6_" + nombre)
            mov_a(v, S_VSRC, 7); mov_a(v, S_XIDX, 6)
            mov_a(v, S_XBASE, 2)
            v.plantilla(plantilla).jmp("red6_fin")
        for nombre, plantilla in (
                ("acepta", voidc.ACEPTA_RED6_PLANTILLA),
                ("cierra", voidc.CIERRA_RED6_PLANTILLA),
                ("puerto", voidc.PUERTO_RED6_PLANTILLA),
                ("suelta", voidc.SUELTA_RED6_PLANTILLA)):
            v.etiqueta("red6_" + nombre)
            mov_a(v, S_VSRC, 7)
            v.plantilla(plantilla).jmp("red6_fin")
        v.etiqueta("red6_fin")
        v.plantilla(voidc.RED_POST)
        mov_de(v, S_A, 0); v.jmp("nodo_sig")
    @h("TIEMPO")
    def _():
        # tiempo v23: plantilla por sub-op, mismas reglas que
        # RED. S_VSUB=sub, S_VSRC=src/fd, S_XIDX=ms en ARMA.
        def campo(shift, mascara, slot):
            v.load_slot(1, S_B)
            if shift:
                v.const(7, shift).n("SHR", 1, 7)
            v.const(7, mascara).n("AND", 1, 7).store_slot(slot, 1)
        campo(0, 15, S_VSUB); campo(4, 7, S_VSRC)
        campo(7, 7, S_XIDX)
        v.plantilla(voidc.RED_PRE)
        for sub, nombre in ((0, "ahora"), (1, "duerme"),
                            (2, "crea"), (3, "arma"),
                            (4, "lee"), (5, "cierra"),
                            (6, "pared")):
            v.load_slot(1, S_VSUB).cmpi(1, sub)
            v.salto("JEQ", "tiempo_" + nombre)
        v.error()  # inalcanzable tras validacion
        v.etiqueta("tiempo_ahora")
        v.plantilla(voidc.AHORA_PLANTILLA).jmp("tiempo_fin")
        v.etiqueta("tiempo_crea")
        v.plantilla(voidc.TIMER_CREA_TIEMPO_PLANTILLA).jmp("tiempo_fin")
        v.etiqueta("tiempo_pared")
        v.plantilla(voidc.PARED_PLANTILLA).jmp("tiempo_fin")
        v.etiqueta("tiempo_arma")
        mov_a(v, S_VSRC, 7); mov_a(v, S_XIDX, 6)
        v.plantilla(voidc.ARMA_TIEMPO_PLANTILLA).jmp("tiempo_fin")
        for nombre, plantilla in (
                ("duerme", voidc.DUERME_PLANTILLA),
                ("lee", voidc.LEE_TIEMPO_PLANTILLA),
                ("cierra", voidc.CIERRA_TIEMPO_PLANTILLA)):
            v.etiqueta("tiempo_" + nombre)
            mov_a(v, S_VSRC, 7)
            v.plantilla(plantilla).jmp("tiempo_fin")
        v.etiqueta("tiempo_fin")
        v.plantilla(voidc.RED_POST)
        mov_de(v, S_A, 0); v.jmp("nodo_sig")
    @h("ARCHIVO")
    def _():
        # archivo v26: plantilla por sub-op, mismas reglas
        # que RED. S_VSUB=sub, S_VSRC=ruta/fd, S_XIDX=buf/pos/
        # largo, S_XBASE=largo/desde, S_XESC=pos en *_EN.
        def campo(shift, mascara, slot):
            v.load_slot(1, S_B)
            if shift:
                v.const(7, shift).n("SHR", 1, 7)
            v.const(7, mascara).n("AND", 1, 7).store_slot(slot, 1)
        campo(0, 15, S_VSUB); campo(4, 7, S_VSRC)
        campo(7, 7, S_XIDX); campo(10, 7, S_XBASE)
        campo(13, 7, S_XESC)
        v.plantilla(voidc.RED_PRE)
        for sub, nombre in ((0, "abre_leer"),
                            (1, "abre_escribir"), (2, "lee"),
                            (3, "escribe"), (4, "cierra"),
                            (5, "tamano"), (6, "busca"),
                            (7, "sincroniza"),
                            (8, "abre_agregar"), (9, "lee_en"),
                            (10, "escribe_en"), (11, "trunca"),
                            (12, "candado")):
            v.load_slot(1, S_VSUB).cmpi(1, sub)
            v.salto("JEQ", "archivo_" + nombre)
        v.error()  # inalcanzable tras validacion
        for nombre, plantilla in (
                ("abre_leer", voidc.ABRE_LEER_PLANTILLA),
                ("abre_escribir", voidc.ABRE_ESCRIBIR_PLANTILLA),
                ("abre_agregar", voidc.ABRE_AGREGAR_PLANTILLA),
                ("cierra", voidc.CIERRA_ARCHIVO_PLANTILLA),
                ("tamano", voidc.TAMANO_ARCHIVO_PLANTILLA),
                ("sincroniza",
                 voidc.SINCRONIZA_ARCHIVO_PLANTILLA),
                ("candado", voidc.CANDADO_ARCHIVO_PLANTILLA)):
            v.etiqueta("archivo_" + nombre)
            mov_a(v, S_VSRC, 7)
            v.plantilla(plantilla).jmp("archivo_fin")
        for nombre, plantilla in (
                ("lee", voidc.LEE_ARCHIVO_PLANTILLA),
                ("escribe",
                 voidc.ESCRIBE_ARCHIVO_G_PLANTILLA),
                ("busca", voidc.BUSCA_ARCHIVO_PLANTILLA)):
            v.etiqueta("archivo_" + nombre)
            mov_a(v, S_VSRC, 7); mov_a(v, S_XIDX, 6)
            mov_a(v, S_XBASE, 2)
            v.plantilla(plantilla).jmp("archivo_fin")
        for nombre, plantilla in (
                ("lee_en", voidc.LEE_EN_ARCHIVO_PLANTILLA),
                ("escribe_en",
                 voidc.ESCRIBE_EN_ARCHIVO_PLANTILLA)):
            v.etiqueta("archivo_" + nombre)
            mov_a(v, S_VSRC, 7); mov_a(v, S_XIDX, 6)
            mov_a(v, S_XBASE, 1); mov_a(v, S_XESC, 2)
            v.plantilla(plantilla).jmp("archivo_fin")
        v.etiqueta("archivo_trunca")
        mov_a(v, S_VSRC, 7); mov_a(v, S_XIDX, 6)
        v.plantilla(voidc.TRUNCA_ARCHIVO_PLANTILLA).jmp("archivo_fin")
        v.etiqueta("archivo_fin")
        v.plantilla(voidc.RED_POST)
        mov_de(v, S_A, 0); v.jmp("nodo_sig")
    @h("EXTERNA")
    def _():
        # externa v80: plantilla por sub-op con las
        # constantes de la llave clavadas como inmediatos.
        # La plantilla se genera con marcadores y aqui se
        # emite parcheando cada marcador desde los slots
        # que verificacion capturo de la llave del grafo:
        # destino/huella/llave_b por e64, caducidad/id e32.
        def campo(shift, mascara, slot):
            v.load_slot(1, S_B)
            if shift:
                v.const(7, shift).n("SHR", 1, 7)
            v.const(7, mascara).n("AND", 1, 7).store_slot(slot, 1)
        campo(0, 15, S_VSUB); campo(4, 7, S_VSRC)
        campo(7, 7, S_XIDX); campo(10, 7, S_XBASE)
        v.load_slot(1, S_EXT_B).const(7, 0xFFFFFFFF)
        v.n("AND", 1, 7).store_slot(S_EXT_CAD, 1)
        v.load_slot(1, S_EXT_B).const(7, 32).n("SHR", 1, 7)
        v.store_slot(S_EXT_ID, 1)
        llave_ph = (voidc.EXT_PH_ID << 32) | voidc.EXT_PH_CAD
        marcas = [
            (voidc.EXT_PH_DESTINO.to_bytes(8, "little"),
             S_EXT_A, "e64"),
            (llave_ph.to_bytes(8, "little"), S_EXT_B, "e64"),
            (voidc.EXT_PH_HUELLA.to_bytes(8, "little"),
             S_HUELLA, "e64"),
            (voidc.EXT_PH_CAD.to_bytes(4, "little"),
             S_EXT_CAD, "e32"),
            (voidc.EXT_PH_ID.to_bytes(4, "little"),
             S_EXT_ID, "e32")]
        def emite_ph(bs):
            while bs:
                hallazgos = [(bs.find(m), -len(m), m, slot, fn)
                             for m, slot, fn in marcas
                             if bs.find(m) >= 0]
                if not hallazgos:
                    v.plantilla(bs); return
                pos, _, marca, slot, fn = min(hallazgos)
                if pos:
                    v.plantilla(bs[:pos])
                v.load_slot(1, slot).call(fn)
                bs = bs[pos + len(marca):]
        v.plantilla(voidc.RED_PRE)
        for sub, nombre in ((0, "conecta"), (1, "lee"),
                            (2, "escribe"), (3, "cierra")):
            v.load_slot(1, S_VSUB).cmpi(1, sub)
            v.salto("JEQ", "externa_" + nombre)
        v.error()  # inalcanzable tras validacion
        v.etiqueta("externa_conecta")
        mov_a(v, S_VSRC, 7)
        emite_ph(voidc.plantilla_externa_conecta(
            voidc.EXT_PH_DESTINO, llave_ph,
            voidc.EXT_PH_HUELLA))
        v.jmp("externa_fin")
        for sub, nombre in ((1, "lee"), (2, "escribe")):
            v.etiqueta("externa_" + nombre)
            mov_a(v, S_VSRC, 7); mov_a(v, S_XIDX, 6)
            mov_a(v, S_XBASE, 2)
            emite_ph(voidc.plantilla_externa_io(sub, llave_ph))
            v.jmp("externa_fin")
        v.etiqueta("externa_cierra")
        mov_a(v, S_VSRC, 7)
        v.plantilla(voidc.CIERRA_EXTERNA_PLANTILLA)
        v.etiqueta("externa_fin")
        v.plantilla(voidc.RED_POST)
        mov_de(v, S_A, 0); v.jmp("nodo_sig")
    @h("EXTERNA6")
    def _():
        # externa6 v90: como externa, plantilla con
        # hi/lo/meta/huella por e64 y puerto/
        # caducidad/id por e32 desde los slots que
        # verificacion capturo de la llave pareja.
        def campo(shift, mascara, slot):
            v.load_slot(1, S_B)
            if shift:
                v.const(7, shift).n("SHR", 1, 7)
            v.const(7, mascara).n("AND", 1, 7).store_slot(slot, 1)
        campo(0, 15, S_VSUB); campo(4, 7, S_VSRC)
        campo(7, 7, S_XIDX); campo(10, 7, S_XBASE)
        v.load_slot(1, S_EXT6_META_A).const(7, 16)
        v.n("SHR", 1, 7).store_slot(S_EXT6_CAD, 1)
        v.load_slot(1, S_EXT6_META_A).const(7, 65535)
        v.n("AND", 1, 7).store_slot(S_EXT6_PUERTO, 1)
        llave_ph = (voidc.EXT_PH_ID << 32) | voidc.EXT_PH_CAD
        marcas = [
            (voidc.EXT6_PH_HI.to_bytes(8, "little"),
             S_EXT6_HI, "e64"),
            (voidc.EXT6_PH_LO.to_bytes(8, "little"),
             S_EXT6_LO, "e64"),
            (voidc.EXT6_PH_META_A.to_bytes(8, "little"),
             S_EXT6_META_A, "e64"),
            (voidc.EXT6_PH_META_B.to_bytes(8, "little"),
             S_EXT6_META_B, "e64"),
            (voidc.EXT_PH_HUELLA.to_bytes(8, "little"),
             S_HUELLA, "e64"),
            (voidc.EXT6_PH_PUERTO.to_bytes(4, "little"),
             S_EXT6_PUERTO, "e32"),
            (voidc.EXT_PH_CAD.to_bytes(4, "little"),
             S_EXT6_CAD, "e32"),
            (voidc.EXT_PH_ID.to_bytes(4, "little"),
             S_EXT6_META_B, "e32")]
        def emite_ph(bs):
            while bs:
                hallazgos = [(bs.find(m), -len(m), m, slot, fn)
                             for m, slot, fn in marcas
                             if bs.find(m) >= 0]
                if not hallazgos:
                    v.plantilla(bs); return
                pos, _, marca, slot, fn = min(hallazgos)
                if pos:
                    v.plantilla(bs[:pos])
                v.load_slot(1, slot).call(fn)
                bs = bs[pos + len(marca):]
        v.plantilla(voidc.RED_PRE)
        for sub, nombre in ((0, "conecta"), (1, "lee"),
                            (2, "escribe"), (3, "cierra")):
            v.load_slot(1, S_VSUB).cmpi(1, sub)
            v.salto("JEQ", "externa6_" + nombre)
        v.error()
        v.etiqueta("externa6_conecta")
        mov_a(v, S_VSRC, 7)
        emite_ph(voidc.plantilla_externa6_conecta(
            voidc.EXT6_PH_HI, voidc.EXT6_PH_LO,
            voidc.EXT6_PH_META_A, voidc.EXT6_PH_META_B,
            voidc.EXT_PH_HUELLA,
            puerto=voidc.EXT6_PH_PUERTO,
            cad=voidc.EXT_PH_CAD,
            id_llave=voidc.EXT_PH_ID))
        v.jmp("externa6_fin")
        for sub, nombre in ((1, "lee"), (2, "escribe")):
            v.etiqueta("externa6_" + nombre)
            mov_a(v, S_VSRC, 7); mov_a(v, S_XIDX, 6)
            mov_a(v, S_XBASE, 2)
            emite_ph(voidc.plantilla_externa_io(
                sub, llave_ph, familia="externa6"))
            v.jmp("externa6_fin")
        v.etiqueta("externa6_cierra")
        mov_a(v, S_VSRC, 7)
        v.plantilla(voidc.CIERRA_EXTERNA6_PLANTILLA)
        v.etiqueta("externa6_fin")
        v.plantilla(voidc.RED_POST)
        mov_de(v, S_A, 0); v.jmp("nodo_sig")
    @h("AZAR")
    def _():
        # azar v85: buf/largo del paquete, plantilla
        # getrandom de la partera, destino desde rax.
        def campo(shift, slot):
            v.load_slot(1, S_B)
            v.const(7, shift).n("SHR", 1, 7)
            v.const(7, 7).n("AND", 1, 7)
            v.store_slot(slot, 1)
        campo(4, S_VSRC); campo(7, S_XIDX)
        v.plantilla(voidc.RED_PRE)
        mov_a(v, S_VSRC, 7); mov_a(v, S_XIDX, 6)
        v.plantilla(voidc.AZAR_PLANTILLA)
        v.plantilla(voidc.RED_POST)
        mov_de(v, S_A, 0); v.jmp("nodo_sig")
    @h("ALLOC")
    def _():
        # v188 espejo oraculo: 1..66846720 y huella align8
        # acumulada (lock xadd [rbp]) <= 66846720, si no 255
        # sin escribir destino.
        v.plantilla(b"\x41\x50\x41\x51\x41\x52")
        mov_a(v, S_B, 6)
        v.plantilla(b"\x48\x8d\x46\xff\x48\x3d\xff\xff\xfb\x03\x0f\x87")
        v.fixup(INT_ERROR255)
        v.plantilla(b"\x48\x8d\x4e\x07\x48\x83\xe1\xf8\x48\x89\xc8"
                    b"\xf0\x48\x0f\xc1\x4d\x00\x48\x01\xc8"
                    b"\x48\x3d\x00\x00\xfc\x03\x0f\x87")
        v.fixup(INT_ERROR255)
        v.plantilla(b"\x31\xff\xba\x03\x00\x00\x00\x41\xba\x22\x00\x00\x00"
                    b"\x49\xc7\xc0\xff\xff\xff\xff\x45\x31\xc9"
                    b"\xb8\x09\x00\x00\x00\x0f\x05\x41\x5a\x41\x59\x41\x58"
                    b"\x48\x3d\x01\xf0\xff\xff\x0f\x83")
        v.fixup(INT_ERROR255)
        mov_de(v, S_A, 0); v.jmp("nodo_sig")
    @h("PRINT")
    def _():
        mov_a(v, S_A, 0); v.e8c(0xE8); v.fixup(INT_PRINT)
        v.jmp("nodo_sig")
    @h("EXIT")
    def _():
        # vzeroupper seguro al salir si el programa uso SIMD
        sin = v.nueva("exit_sin_vec")
        emite = v.nueva("exit_con_vec")
        bit_mask(v, O["VEC"]); v.jnz(1, emite)
        bit_mask(v, O["ANCHO"]); v.jz(1, sin)
        v.etiqueta(emite)
        v.plantilla(b"\xc5\xf8\x77")
        v.etiqueta(sin)
        mov_a(v, S_A, 7)
        con = v.nueva("exit_con_hilo")
        bit_mask(v, O["HILO"]); v.jnz(1, con)
        v.plantilla(b"\xb8\x3c\x00\x00\x00\x0f\x05")
        v.jmp("nodo_sig")
        v.etiqueta(con)
        v.plantilla(b"\xb8\xe7\x00\x00\x00\x0f\x05")
        v.jmp("nodo_sig")
    @h("RET")
    def _(): v.e8c(0xC3).jmp("nodo_sig")
    for nombre, base in (("PUSH", 0x50), ("POP", 0x58)):
        def make(base=base):
            def fn():
                info_de(v, S_A, S_DCODE, S_DEXT)
                v.load_slot(1, S_DEXT).jz(1, f"h{base}_sin")
                v.e8c(0x41)
                v.etiqueta(f"h{base}_sin")
                v.load_slot(1, S_DCODE).addi(1, base).call("e8")
                v.jmp("nodo_sig")
            return fn
        H[nombre] = make()
    def emite_rdi_argv(nombre):
        # rdi=argv[1]: [rbp+8] con ALLOC (v188), rbp sin ALLOC.
        con = v.nueva(nombre + "_con_alloc")
        fin = v.nueva(nombre + "_argv_fin")
        bit_mask(v, O["ALLOC"]); v.jnz(1, con)
        v.plantilla(b"\x48\x89\xef").jmp(fin)
        v.etiqueta(con); v.plantilla(b"\x48\x8b\x7d\x08")
        v.etiqueta(fin)
    @h("READFILE")
    def _():
        v.plantilla(b"\x41\x50\x41\x51\x41\x52")
        emite_rdi_argv("readfile")
        v.plantilla(b"\x31\xf6\x31\xd2"
                    b"\xb8\x02\x00\x00\x00\x0f\x05\x48\x85\xc0\x0f\x88")
        v.fixup(INT_ERROR)
        v.plantilla(b"\x48\x81\xec\xb0\x00\x00\x00"
                    b"\x48\x89\x84\x24\xa0\x00\x00\x00\x48\x89\xc7\x48\x89\xe6"
                    b"\xb8\x05\x00\x00\x00\x0f\x05\x48\x85\xc0\x0f\x88")
        v.fixup(INT_ERROR)
        v.plantilla(b"\x48\x8b\x74\x24\x30\x48\x89\xb4\x24\xa8\x00\x00\x00"
                    b"\x31\xff\xba\x01\x00\x00\x00\x41\xba\x02\x00\x00\x00"
                    b"\x4c\x8b\x84\x24\xa0\x00\x00\x00\x45\x31\xc9"
                    b"\xb8\x09\x00\x00\x00\x0f\x05\x48\x85\xc0\x0f\x88")
        v.fixup(INT_ERROR)
        v.plantilla(b"\x48\x8b\x94\x24\xa8\x00\x00\x00"
                    b"\x48\x81\xc4\xb0\x00\x00\x00\x41\x5a\x41\x59\x41\x58")
        mov_de(v, S_B, 2); mov_de(v, S_A, 0); v.jmp("nodo_sig")
    @h("WRITEFILE")
    def _():
        emite_rdi_argv("writefile")
        v.plantilla(b"\xbe\x41\x02\x00\x00\xba\xa4\x01\x00\x00"
                    b"\xb8\x02\x00\x00\x00\x0f\x05\x48\x85\xc0\x0f\x88")
        v.fixup(INT_ERROR)
        v.e8c(0x50)
        mov_a(v, S_A, 6); mov_a(v, S_B, 2)
        v.plantilla(b"\x48\x8b\x3c\x24\xb8\x01\x00\x00\x00\x0f\x05"
                    b"\x5f\xb8\x03\x00\x00\x00\x0f\x05").jmp("nodo_sig")
    for decl in ("ARENA", "PRESUPUESTO_MS", "REGISTRO", "SIN_DISCO",
                 "SIN_RED_ENVIAR", "LLAVE_DISCO_LEER",
                 "LLAVE_DISCO_ESCRIBIR", "HUMANO_APRUEBA",
                 "LLAVE_HILO", "LLAVE_RED", "LLAVE_TIEMPO",
                 "LLAVE_ARCHIVO_LEER", "LLAVE_ARCHIVO_ESCRIBIR",
                 "LLAVE_EXTERNA", "LLAVE_AZAR",
                 "SIN_AZAR", "LLAVE_EXTERNA6",
                 "LLAVE_EXTERNA6B", "LLAVE_RED6"):
        H[decl] = lambda: v.jmp("nodo_sig")
    return H

def main_codegen(v):
    v.call("licm")
    cabecera_elf(v)
    prologo(v)
    H = handlers(v)
    v.set_slot(S_I, 1)
    v.etiqueta("gen_l")
    v.load_slot(1, S_I).load_slot(5, S_NN).subi(5, 1).n("CMP", 1, 5)
    v.salto("JAE", "gen_fin")
    v.nodo_campo(1, S_I, 0).store_slot(S_OP, 1)
    v.nodo_campo(1, S_I, 8).store_slot(S_A, 1)
    v.nodo_campo(1, S_I, 16).store_slot(S_B, 1)
    orden = sorted(H, key=lambda k: O[k])
    for nombre in orden:
        v.load_slot(1, S_OP).cmpi(1, O[nombre])
        v.salto("JEQ", "h_" + nombre)
    v.error()
    for nombre in orden:
        v.etiqueta("h_" + nombre); H[nombre]()
    v.etiqueta("nodo_sig")
    v.inc_slot(S_I).jmp("gen_l")
    v.etiqueta("gen_fin")
    # epilogo: caida exit 0, error3, print_u64_nl (igual partera)
    bit_mask(v, O["VEC"]); v.jnz(1, "gen_fin_con_vec")
    bit_mask(v, O["ANCHO"]); v.jz(1, "gen_fin_sin_vec")
    v.etiqueta("gen_fin_con_vec")
    v.plantilla(b"\xc5\xf8\x77")
    v.etiqueta("gen_fin_sin_vec")
    bit_mask(v, O["HILO"]); v.jz(1, "gen_fin_sin_hilo")
    v.plantilla(b"\xb8\xe7\x00\x00\x00\xbf\xff\x00\x00\x00\x0f\x05")
    v.etiqueta("gen_fin_sin_hilo")
    v.plantilla(b"\xb8\x3c\x00\x00\x00\xbf\xff\x00\x00\x00\x0f\x05")
    v.etiqueta_interna(INT_ERROR255)
    v.plantilla(b"\xb8\xe7\x00\x00\x00\xbf\xff\x00\x00\x00\x0f\x05")
    v.etiqueta_interna(INT_ERROR)
    v.plantilla(b"\xb8\x3c\x00\x00\x00\xbf\x03\x00\x00\x00\x0f\x05")
    v.etiqueta_interna(INT_PRINT)
    v.plantilla(b"\x48\x83\xec\x40\x48\x8d\x74\x24\x40\xb9\x0a\x00\x00\x00"
                b"\x48\xff\xce\xc6\x06\x0a")
    v.etiqueta_interna(INT_DIG)
    v.plantilla(b"\x31\xd2\x48\xf7\xf1\x80\xc2\x30\x48\xff\xce\x88\x16"
                b"\x48\x85\xc0\x0f\x85")
    v.fixup(INT_DIG)
    v.plantilla(b"\x48\x89\xe2\x48\x83\xc2\x40\x48\x29\xf2"
                b"\xb8\x01\x00\x00\x00\xbf\x01\x00\x00\x00\x0f\x05"
                b"\x48\x83\xc4\x40\xc3")
    # resuelve fixups: rel32 = destino - (pos + 4)
    v.set_slot(S_I, 0)
    v.etiqueta("fix_l")
    v.load_slot(1, S_I).load_slot(5, S_FIXC).n("CMP", 1, 5)
    v.salto("JAE", "fix_fin")
    v.mov(5, 1).const(7, 16).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, FIX_OFF).n("ADD", 5, 6)
    v.n("LOAD64", 1, 5).store_slot(S_T1, 1)          # pos
    v.addi(5, 8).n("LOAD64", 1, 5).store_slot(S_SID, 1)
    v.call("buscar")
    v.load_slot(1, S_SRES).cmpi(1, 0xFFFFFFFFFFFFFFFF)
    v.salto("JEQ", "error_exit")
    v.mov(5, 1).const(7, 16).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, LABELS_OFF + 8).n("ADD", 5, 6)
    v.n("LOAD64", 1, 5).store_slot(S_TGT, 1)
    v.cmpi(1, 0xFFFFFFFFFFFFFFFF).salto("JEQ", "error_exit")
    v.load_slot(5, S_T1).addi(5, 4).n("SUB", 1, 5).store_slot(S_REL, 1)
    v.set_slot(S_K, 0)
    v.etiqueta("fix_b")
    v.load_slot(1, S_K).cmpi(1, 4).salto("JAE", "fix_bfin")
    v.mov(5, 0).addi(5, CODE_OFF)
    v.load_slot(6, S_T1).n("ADD", 5, 6)
    v.load_slot(6, S_K).n("ADD", 5, 6)               # destino byte
    v.load_slot(6, S_REL)
    v.load_slot(1, S_K).const(7, 3).n("SHL", 1, 7)   # k*8
    v.mov(7, 1).n("SHR", 6, 7)
    v.const(7, 255).n("AND", 6, 7)
    v.n("STORE8", 5, 6)
    v.inc_slot(S_K).jmp("fix_b")
    v.etiqueta("fix_bfin")
    v.inc_slot(S_I).jmp("fix_l")
    v.etiqueta("fix_fin")
    # parcha filesz/memsz = code_len en cabecera
    for off in (96, 104):
        v.mov(5, 0).addi(5, CODE_OFF + off)
        v.load_slot(6, S_CLEN).n("STORE64", 5, 6)
    # recibo: nodos y bytes; escribe ELF sobre el mismo argv[1]
    v.load_slot(1, S_NN).n("PRINT", 1)
    v.load_slot(1, S_CLEN).n("PRINT", 1)
    v.mov(1, 0).addi(1, CODE_OFF)
    v.load_slot(2, S_CLEN)
    v.n("WRITEFILE", 1, 2)
    v.const(1, 0).n("EXIT", 1)
    v.etiqueta("error_exit")
    v.const(1, 9).n("PRINT", 1).n("EXIT", 1)

def sub_emite_const(v):
    # emite_const: CONST S_A = S_B como mov inmediato. Conserva r0.
    # emite_valor: S_B en registro x86 S_DCODE/S_DEXT (LICM).
    v.etiqueta("emite_const")
    info_de(v, S_A, S_DCODE, S_DEXT)
    v.jmp("emite_valor")
    v.etiqueta("emite_valor")
    v.load_slot(1, S_B).const(7, 1 << 32).n("CMP", 1, 7)
    v.salto("JAE", "ec_grande")
    v.load_slot(1, S_DEXT).jz(1, "ec_sinrex")
    v.addi(1, 0x40).call("e8")
    v.etiqueta("ec_sinrex")
    v.load_slot(1, S_DCODE).addi(1, 0xB8).call("e8")
    v.load_slot(1, S_B).call("e32").n("RET")
    v.etiqueta("ec_grande")
    v.load_slot(1, S_DEXT).addi(1, 0x48).call("e8")
    v.load_slot(1, S_DCODE).addi(1, 0xB8).call("e8")
    v.load_slot(1, S_B).call("e64").n("RET")

def en_mascara_g(v, mascara, slot_op):
    # r1 = bit op de la mascara. Pisa r1,r7.
    v.const(1, mascara).load_slot(7, slot_op).n("SHR", 1, 7)
    v.const(7, 1).n("AND", 1, 7)

def sub_muere(v):
    # muere: S_DREG registro, S_DINI indice tras el consumidor.
    # Devuelve r1=1 si el registro no esta vivo a la salida del
    # consumidor (live_out CFG real, v8). Conserva r0,r2,r3,r4.
    v.etiqueta("muere")
    v.mov(5, 0).addi(5, LIVE_OUT_OFF)
    v.load_slot(6, S_DINI).subi(6, 1).n("ADD", 5, 6)
    v.n("LOAD8", 1, 5)
    v.load_slot(7, S_DREG).n("SHR", 1, 7)
    v.const(7, 1).n("AND", 1, 7)
    v.jz(1, "mu_si")
    v.const(1, 0).n("RET")
    v.etiqueta("mu_si").const(1, 1).n("RET")

def sub_fusion(v):
    # fusion v7: CONST r,imm seguido de un nodo que consume r como
    # fuente b y destino distinto. Si r muere despues (se redefine
    # antes de cualquier uso, etiqueta o salto), emite la forma
    # inmediata y devuelve 1. DIV/MOD por constante sin div: 1,
    # potencia de dos y magia de Hacker Delight calculada aqui en
    # void (division larga bit a bit, d < 2^31). Si algo no calza
    # devuelve 0 y el CONST se emite normal. Conserva r0.
    alu_ext = {"ADD": 0, "OR": 1, "AND": 4, "SUB": 5, "XOR": 6,
               "CMP": 7}

    def slot_cmp(slot, val):
        v.load_slot(1, slot).cmpi(1, val)
    def en_mascara(mascara, slot_op):
        # r1 = bit op de la mascara
        v.const(1, mascara).load_slot(7, slot_op).n("SHR", 1, 7)
        v.const(7, 1).n("AND", 1, 7)
    def rex_dst():
        info_de(v, S_NA, S_DCODE, S_DEXT)
        v.load_slot(1, S_DEXT).addi(1, 0x48).call("e8")
    def modrm(ext):
        v.load_slot(1, S_DCODE).addi(1, 0xC0 | (ext << 3)).call("e8")
    def imm8_o_32(op8, op32, ext, slot_imm=S_B):
        # rex, op8/op32, modrm, imm8 si cabe con signo, si no imm32
        lab_i8 = v.nueva("fu_i8")
        rex_dst()
        v.load_slot(1, slot_imm).cmpi(1, 128).salto("JB", lab_i8)
        v.const(7, (1 << 64) - 128).n("CMP", 1, 7)
        v.salto("JAE", lab_i8)
        v.e8c(op32); modrm(ext)
        v.load_slot(1, slot_imm).call("e32").jmp("fu_si")
        v.etiqueta(lab_i8)
        v.e8c(op8); modrm(ext)
        v.load_slot(1, slot_imm).const(7, 255).n("AND", 1, 7)
        v.call("e8").jmp("fu_si")

    v.etiqueta("fusion")
    v.load_slot(1, S_I).addi(1, 1).store_slot(S_J, 1)
    v.load_slot(5, S_NN).subi(5, 1).n("CMP", 1, 5)
    v.salto("JAE", "fu_no")
    v.nodo_campo(1, S_J, 0).store_slot(S_NOP, 1)
    v.nodo_campo(1, S_J, 8).store_slot(S_NA, 1)
    v.nodo_campo(1, S_J, 16).store_slot(S_NB, 1)
    v.load_slot(1, S_NB).load_slot(5, S_A).n("CMP", 1, 5)
    v.salto("JNE", "fu_no")
    v.load_slot(1, S_NA).n("CMP", 1, 5).salto("JEQ", "fu_no")
    # limites de inmediato segun op consumidora
    for nombre in list(alu_ext) + ["MUL"]:
        slot_cmp(S_NOP, O[nombre]); v.salto("JEQ", "fu_lim32")
    slot_cmp(S_NOP, O["MOV"]); v.salto("JEQ", "fu_muere")
    for nombre in ("SHL", "SHR"):
        slot_cmp(S_NOP, O[nombre]); v.salto("JEQ", "fu_limshift")
    for nombre in ("DIV", "MOD"):
        slot_cmp(S_NOP, O[nombre]); v.salto("JEQ", "fu_limdiv")
    v.jmp("fu_no")
    v.etiqueta("fu_lim32")
    v.load_slot(1, S_B).const(7, 0x80000000).n("CMP", 1, 7)
    v.salto("JB", "fu_muere")
    v.const(7, (1 << 64) - 0x80000000).n("CMP", 1, 7)
    v.salto("JAE", "fu_muere").jmp("fu_no")
    v.etiqueta("fu_limshift")
    slot_cmp(S_B, 64); v.salto("JB", "fu_muere").jmp("fu_no")
    v.etiqueta("fu_limdiv")
    slot_cmp(S_B, 1); v.salto("JB", "fu_no")
    slot_cmp(S_B, 1 << 31); v.salto("JB", "fu_muere").jmp("fu_no")
    # escaneo de muerte de r=S_A desde I+2
    v.etiqueta("fu_muere")
    v.copy_slot(S_DREG, S_A)
    v.load_slot(1, S_I).addi(1, 2).store_slot(S_DINI, 1)
    v.call("muere").jz(1, "fu_no")
    # emision segun op consumidora
    v.etiqueta("fu_emite")
    for nombre, ext in alu_ext.items():
        slot_cmp(S_NOP, O[nombre])
        v.salto("JNE", "fu_e_" + nombre + "_no")
        imm8_o_32(0x83, 0x81, ext)
        v.etiqueta("fu_e_" + nombre + "_no")
    slot_cmp(S_NOP, O["MUL"]); v.salto("JNE", "fu_e_mul_no")
    # imul dst,dst,imm: rex con ext en ambos campos
    info_de(v, S_NA, S_DCODE, S_DEXT)
    v.load_slot(1, S_DEXT).const(7, 2).n("SHL", 1, 7)
    v.load_slot(5, S_DEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
    v.load_slot(1, S_B).cmpi(1, 128).salto("JB", "fu_mul8")
    v.const(7, (1 << 64) - 128).n("CMP", 1, 7)
    v.salto("JAE", "fu_mul8")
    v.e8c(0x69)
    v.load_slot(1, S_DCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_DCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    v.load_slot(1, S_B).call("e32").jmp("fu_si")
    v.etiqueta("fu_mul8")
    v.e8c(0x6B)
    v.load_slot(1, S_DCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_DCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    v.load_slot(1, S_B).const(7, 255).n("AND", 1, 7)
    v.call("e8").jmp("fu_si")
    v.etiqueta("fu_e_mul_no")
    slot_cmp(S_NOP, O["MOV"]); v.salto("JNE", "fu_e_mov_no")
    v.copy_slot(S_A, S_NA).call("emite_const").jmp("fu_si")
    v.etiqueta("fu_e_mov_no")
    for nombre, ext in (("SHL", 4), ("SHR", 5)):
        slot_cmp(S_NOP, O[nombre])
        v.salto("JNE", "fu_e_" + nombre + "_no")
        rex_dst(); v.e8c(0xC1); modrm(ext)
        v.load_slot(1, S_B).call("e8").jmp("fu_si")
        v.etiqueta("fu_e_" + nombre + "_no")
    # DIV/MOD por constante
    slot_cmp(S_B, 1); v.salto("JNE", "fu_div_pow2")
    slot_cmp(S_NOP, O["DIV"]); v.salto("JEQ", "fu_si")
    # xor dst,dst: REX con R y B (rex_dst solo pone B, para
    # formas imm; aqui el campo reg tambien es dst)
    info_de(v, S_NA, S_DCODE, S_DEXT)
    v.load_slot(1, S_DEXT).const(7, 2).n("SHL", 1, 7)
    v.load_slot(5, S_DEXT).n("OR", 1, 5).addi(1, 0x48)
    v.call("e8").e8c(0x31)
    v.load_slot(1, S_DCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_DCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    v.jmp("fu_si")
    v.etiqueta("fu_div_pow2")
    v.load_slot(1, S_B).subi(1, 1).load_slot(5, S_B).n("AND", 1, 5)
    v.jnz(1, "fu_div_magia")
    # k = log2(d)
    v.set_slot(S_MS, 0).copy_slot(S_T1, S_B)
    v.etiqueta("fu_k")
    slot_cmp(S_T1, 2); v.salto("JB", "fu_k_fin")
    v.load_slot(1, S_T1).const(7, 1).n("SHR", 1, 7)
    v.store_slot(S_T1, 1).inc_slot(S_MS).jmp("fu_k")
    v.etiqueta("fu_k_fin")
    slot_cmp(S_NOP, O["MOD"]); v.salto("JEQ", "fu_mod_pow2")
    rex_dst(); v.e8c(0xC1); modrm(5)
    v.load_slot(1, S_MS).call("e8").jmp("fu_si")
    v.etiqueta("fu_mod_pow2")
    v.load_slot(1, S_B).subi(1, 1).store_slot(S_T1, 1)
    imm8_o_32(0x83, 0x81, 4, slot_imm=S_T1)
    v.etiqueta("fu_div_magia")
    v.copy_slot(S_MVAL, S_B).call("magia").jz(1, "fu_no")
    v.jmp("fu_magia_emite")
    v.etiqueta("fu_magia_emite")
    mov_a(v, S_NA, 0)                       # rax = n
    v.load_slot(1, S_HREG).jz(1, "fu_mg_movabs")
    for idx, (cod, ext) in enumerate(HOIST_REGS, 1):
        v.cmpi(1, idx).salto("JNE", f"fu_mg_h{idx}_no")
        v.plantilla(bytes([0x48 | ext, 0xF7, 0xE0 | cod]))
        v.jmp("fu_mg_mulhi")
        v.etiqueta(f"fu_mg_h{idx}_no")
        v.load_slot(1, S_HREG)
    v.etiqueta("fu_mg_movabs")
    v.plantilla(b"\x48\xb9")
    v.load_slot(1, S_MAG).call("e64")       # rcx = magia
    v.plantilla(b"\x48\xf7\xe1")            # mul rcx, rdx = mulhi
    v.etiqueta("fu_mg_mulhi")
    slot_cmp(S_MSUMA, 0); v.salto("JEQ", "fu_mg_shift")
    mov_a(v, S_NA, 0)
    v.plantilla(b"\x48\x29\xd0\x48\xd1\xe8\x48\x01\xc2")
    slot_cmp(S_MS, 2); v.salto("JB", "fu_mg_fin")
    v.load_slot(1, S_MS).subi(1, 1).store_slot(S_T1, 1)
    v.plantilla(b"\x48\xc1\xea")
    v.load_slot(1, S_T1).call("e8").jmp("fu_mg_fin")
    v.etiqueta("fu_mg_shift")
    slot_cmp(S_MS, 0); v.salto("JEQ", "fu_mg_fin")
    v.plantilla(b"\x48\xc1\xea")
    v.load_slot(1, S_MS).call("e8")
    v.etiqueta("fu_mg_fin")
    slot_cmp(S_NOP, O["DIV"]); v.salto("JNE", "fu_mg_mod")
    mov_de(v, S_NA, 2); v.jmp("fu_si")      # dst = q
    v.etiqueta("fu_mg_mod")
    v.plantilla(b"\x48\x69\xc2")            # imul rax, rdx, d
    v.load_slot(1, S_B).call("e32")
    rex_dst(); v.e8c(0x29); modrm(0)        # sub dst, rax
    v.etiqueta("fu_si")
    v.const(1, 1).n("RET")
    v.etiqueta("fu_no")
    v.const(1, 0).n("RET")

def sub_magia(v):
    # magia: S_MVAL=d (>1, no potencia de dos, <2^31) ->
    # r1=1 y S_MAG/S_MS/S_MSUMA, o r1=0. Busca s con
    # m = ceil(2^(64+s)/d), e = d-1-rem <= 2^s (Hacker Delight),
    # division larga bit a bit en void. Conserva r0,r2,r3,r4.
    v.etiqueta("magia")
    v.set_slot(S_MS, 0)
    v.etiqueta("mg_s")
    v.load_slot(1, S_MS).cmpi(1, 65).salto("JAE", "mg_no")
    v.set_slot(S_QLO, 0).set_slot(S_QHI, 0).set_slot(S_REM, 0)
    v.load_slot(1, S_MS).addi(1, 63).store_slot(S_BIT, 1)
    v.etiqueta("mg_bit")
    v.load_slot(1, S_REM).n("ADD", 1, 1).addi(1, 1)
    v.store_slot(S_REM, 1)
    v.load_slot(5, S_MVAL).n("CMP", 1, 5).salto("JB", "mg_bit_sig")
    v.n("SUB", 1, 5).store_slot(S_REM, 1)
    v.load_slot(1, S_BIT).cmpi(1, 64); v.salto("JAE", "mg_bit_hi")
    v.const(1, 1).load_slot(7, S_BIT).n("SHL", 1, 7)
    v.load_slot(5, S_QLO).n("OR", 5, 1).store_slot(S_QLO, 5)
    v.jmp("mg_bit_sig")
    v.etiqueta("mg_bit_hi")
    v.load_slot(1, S_BIT).subi(1, 64).store_slot(S_T1, 1)
    v.const(1, 1).load_slot(7, S_T1).n("SHL", 1, 7)
    v.load_slot(5, S_QHI).n("OR", 5, 1).store_slot(S_QHI, 5)
    v.etiqueta("mg_bit_sig")
    v.load_slot(1, S_BIT).subi(1, 1).store_slot(S_BIT, 1)
    v.cmpi(1, 0xFFFFFFFFFFFFFFFF).salto("JNE", "mg_bit")
    # e = d-1-rem en S_T1
    v.load_slot(1, S_MVAL).subi(1, 1).load_slot(5, S_REM).n("SUB", 1, 5)
    v.store_slot(S_T1, 1)
    v.load_slot(1, S_MS).cmpi(1, 31); v.salto("JAE", "mg_m")
    v.const(1, 1).load_slot(7, S_MS).n("SHL", 1, 7)
    v.load_slot(5, S_T1).n("CMP", 1, 5).salto("JB", "mg_s_sig")
    v.etiqueta("mg_m")
    v.load_slot(1, S_QLO).addi(1, 1).store_slot(S_MAG, 1)
    v.copy_slot(S_MHI, S_QHI)
    v.load_slot(1, S_QLO).cmpi(1, 0xFFFFFFFFFFFFFFFF)
    v.salto("JNE", "mg_m_ok")
    v.inc_slot(S_MHI)
    v.etiqueta("mg_m_ok")
    v.load_slot(1, S_MHI).cmpi(1, 0); v.salto("JNE", "mg_m_suma")
    v.load_slot(1, S_MS).cmpi(1, 64); v.salto("JAE", "mg_s_sig")
    v.set_slot(S_MSUMA, 0).jmp("mg_si")
    v.etiqueta("mg_m_suma")
    v.load_slot(1, S_MHI).cmpi(1, 1); v.salto("JNE", "mg_s_sig")
    v.load_slot(1, S_MS).cmpi(1, 1); v.salto("JB", "mg_s_sig")
    v.set_slot(S_MSUMA, 1).jmp("mg_si")
    v.etiqueta("mg_s_sig")
    v.inc_slot(S_MS).jmp("mg_s")
    v.etiqueta("mg_si").const(1, 1).n("RET")
    v.etiqueta("mg_no").const(1, 0).n("RET")



def sub_buscar_idx(v):
    # buscar_idx: S_SID etiqueta -> r1 indice de nodo o -1 (labidx).
    v.etiqueta("buscar_idx").call("buscar")
    v.load_slot(1, S_SRES).cmpi(1, 0xFFFFFFFFFFFFFFFF)
    v.salto("JEQ", "bi_ret")
    v.mov(5, 1).const(7, 8).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, LABIDX_OFF).n("ADD", 5, 6)
    v.n("LOAD64", 1, 5)
    v.etiqueta("bi_ret").n("RET")

def _tabla_carga(v, off, slot_idx, escala, campo, slot_dst):
    v.load_slot(5, slot_idx)
    if escala != 1:
        v.const(7, escala).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, off).n("ADD", 5, 6)
    if campo:
        v.addi(5, campo)
    v.n("LOAD64", 1, 5).store_slot(slot_dst, 1)

def _tabla_guarda(v, off, slot_idx, escala, campo, slot_src):
    v.load_slot(5, slot_idx)
    if escala != 1:
        v.const(7, escala).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, off).n("ADD", 5, 6)
    if campo:
        v.addi(5, campo)
    v.load_slot(6, slot_src).n("STORE64", 5, 6)

def _nodo_a(v, slot_idx, campo, slot_dst):
    v.nodo_campo(1, slot_idx, campo).store_slot(slot_dst, 1)

def _cmp_slots(v, a, b):
    v.load_slot(1, a).load_slot(5, b).n("CMP", 1, 5)

def _cmp_val(v, slot, val):
    v.load_slot(1, slot).cmpi(1, val)

def sub_hoist_cabeza(v):
    # hoist_cabeza: si S_I es cabeza de loop aceptado, emite las
    # cargas de constantes hoisteadas. Conserva S_I y S_A.
    v.etiqueta("hoist_cabeza")
    _cmp_val(v, S_HEADN, 0); v.salto("JEQ", "hca_ret")
    v.set_slot(S_HK, 0)
    v.etiqueta("hca_l")
    _cmp_slots(v, S_HK, S_HEADN); v.salto("JAE", "hca_ret")
    _tabla_carga(v, HEAD_OFF, S_HK, 64, 0, S_HT1)
    _cmp_slots(v, S_HT1, S_I); v.salto("JNE", "hca_sig")
    _tabla_carga(v, HEAD_OFF, S_HK, 64, 8, S_HT2)   # cuenta
    v.set_slot(S_HT3, 0)
    v.etiqueta("hca_carga")
    _cmp_slots(v, S_HT3, S_HT2); v.salto("JAE", "hca_ret")
    # valor = entrada[16 + t*16], reg = entrada[24 + t*16]
    v.load_slot(5, S_HK).const(7, 64).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, HEAD_OFF + 16).n("ADD", 5, 6)
    v.load_slot(6, S_HT3).const(7, 16).n("MUL", 6, 7).n("ADD", 5, 6)
    v.n("LOAD64", 1, 5).store_slot(S_B, 1)
    v.addi(5, 8).n("LOAD64", 1, 5).store_slot(S_HT4, 1)
    for idx, (cod, ext) in enumerate(HOIST_REGS, 1):
        _cmp_val(v, S_HT4, idx); v.salto("JNE", f"hca_r{idx}_no")
        v.set_slot(S_DCODE, cod).set_slot(S_DEXT, ext)
        v.etiqueta(f"hca_r{idx}_no")
    v.call("emite_valor")
    v.inc_slot(S_HT3).jmp("hca_carga")
    v.etiqueta("hca_sig")
    v.inc_slot(S_HK).jmp("hca_l")
    v.etiqueta("hca_ret").n("RET")

def sub_hoist_uso(v):
    # hoist_uso: CONST hoisteado en S_I, registro S_HREG (1..3).
    # Emite el nodo consumidor usando el registro hoisteado y
    # devuelve 1; 0 si la op no es de las hoisteables.
    v.etiqueta("hoist_uso")
    v.load_slot(1, S_I).addi(1, 1).store_slot(S_J, 1)
    _nodo_a(v, S_J, 0, S_NOP)
    _nodo_a(v, S_J, 8, S_NA)
    for idx, (cod, ext) in enumerate(HOIST_REGS, 1):
        _cmp_val(v, S_HREG, idx); v.salto("JNE", f"hu_r{idx}_no")
        v.set_slot(S_SCODE, cod).set_slot(S_SEXT, ext)
        v.etiqueta(f"hu_r{idx}_no")
    info_de(v, S_NA, S_DCODE, S_DEXT)
    for nombre, opcode in (("ADD", 0x01), ("SUB", 0x29),
                           ("AND", 0x21), ("OR", 0x09),
                           ("XOR", 0x31), ("CMP", 0x39)):
        _cmp_val(v, S_NOP, O[nombre])
        v.salto("JNE", "hu_" + nombre + "_no")
        v.load_slot(1, S_SEXT).const(7, 2).n("SHL", 1, 7)
        v.load_slot(5, S_DEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
        v.e8c(opcode)
        v.load_slot(1, S_SCODE).const(7, 3).n("SHL", 1, 7)
        v.load_slot(5, S_DCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8")
        v.jmp("hu_si")
        v.etiqueta("hu_" + nombre + "_no")
    _cmp_val(v, S_NOP, O["MUL"]); v.salto("JNE", "hu_mul_no")
    v.load_slot(1, S_DEXT).const(7, 2).n("SHL", 1, 7)
    v.load_slot(5, S_SEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
    v.e8c(0x0F).e8c(0xAF)
    v.load_slot(1, S_DCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_SCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    v.jmp("hu_si")
    v.etiqueta("hu_mul_no")
    _cmp_val(v, S_NOP, O["MOV"]); v.salto("JNE", "hu_no")
    v.load_slot(1, S_SEXT).const(7, 2).n("SHL", 1, 7)
    v.load_slot(5, S_DEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
    v.e8c(0x89)
    v.load_slot(1, S_SCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_DCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    v.etiqueta("hu_si").const(1, 1).n("RET")
    v.etiqueta("hu_no").const(1, 0).n("RET")

def sub_licm(v):
    # licm v8: constantes grandes de un loop se cargan una vez antes
    # de su cabeza en r11/rsi/rdi y el consumidor usa ese registro,
    # en vez de un movabs por vuelta. Solo loops sin call/syscall/
    # salida dentro, sin saltos desde fuera a ninguna etiqueta del
    # loop y sin solapar otro loop aceptado. Maximo 3 constantes
    # distintas por loop; si no, no se hoistea. La constante debe
    # morir tras el consumo (sub_muere). Analisis en void.
    mask_back = _mascara(("JMP", "JEQ", "JNE", "JB", "JAE", "JL",
                          "JGE", "JZ", "JNZ"))
    mask_saltos = mask_back | (1 << O["CALL"])
    v.etiqueta("licm")
    v.set_slot(S_ACEPTC, 0).set_slot(S_HEADN, 0).set_slot(S_HREG, 0)
    # cero hoist_reg[0..NN)
    v.set_slot(S_HI, 0)
    v.etiqueta("li_zero")
    _cmp_slots(v, S_HI, S_NN); v.salto("JAE", "li_lab")
    v.mov(5, 0).addi(5, HOIST_REG_OFF)
    v.load_slot(6, S_HI).n("ADD", 5, 6)
    v.const(1, 0).n("STORE8", 5, 1)
    v.mov(5, 0).addi(5, LIVE_OUT_OFF)
    v.load_slot(6, S_HI).n("ADD", 5, 6)
    v.const(1, 255).n("STORE8", 5, 1)
    v.inc_slot(S_HI).jmp("li_zero")
    v.etiqueta("li_lab")
    _cmp_val(v, S_LABC, 40000); v.salto("JAE", "li_fin")
    # labidx: indice de nodo por etiqueta
    v.set_slot(S_HI, 0)
    v.etiqueta("li_lab_l")
    _cmp_slots(v, S_HI, S_LABC); v.salto("JAE", "li_outer")
    _tabla_carga(v, LABELS_OFF, S_HI, 16, 0, S_HT1)
    v.set_slot(S_HT2, 0xFFFFFFFFFFFFFFFF).set_slot(S_HJ, 1)
    v.etiqueta("li_lab_scan")
    v.load_slot(1, S_HJ).load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5); v.salto("JAE", "li_lab_guarda")
    _nodo_a(v, S_HJ, 0, S_HT3)
    _cmp_val(v, S_HT3, O["LABEL"]); v.salto("JNE", "li_lab_sig")
    _nodo_a(v, S_HJ, 8, S_HT3)
    _cmp_slots(v, S_HT3, S_HT1); v.salto("JNE", "li_lab_sig")
    v.copy_slot(S_HT2, S_HJ).jmp("li_lab_guarda")
    v.etiqueta("li_lab_sig")
    v.inc_slot(S_HJ).jmp("li_lab_scan")
    v.etiqueta("li_lab_guarda")
    _tabla_guarda(v, LABIDX_OFF, S_HI, 8, 0, S_HT2)
    v.inc_slot(S_HI).jmp("li_lab_l")
    # bucle externo: fin = salto hacia atras
    v.etiqueta("li_outer")
    v.call("live")
    v.set_slot(S_HI, 1)
    v.etiqueta("li_fin_l")
    v.load_slot(1, S_HI).load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5); v.salto("JAE", "li_fin")
    _nodo_a(v, S_HI, 0, S_HT1)
    en_mascara_g(v, mask_back, S_HT1); v.jz(1, "li_fin_sig")
    # destino -> S_SID (b si JZ/JNZ, a si no)
    _cmp_val(v, S_HT1, O["JZ"]); v.salto("JEQ", "li_dst_b")
    _cmp_val(v, S_HT1, O["JNZ"]); v.salto("JEQ", "li_dst_b")
    _nodo_a(v, S_HI, 8, S_SID); v.jmp("li_dst_ok")
    v.etiqueta("li_dst_b")
    _nodo_a(v, S_HI, 16, S_SID)
    v.etiqueta("li_dst_ok")
    v.call("buscar_idx").store_slot(S_HINI, 1)
    _cmp_val(v, S_HINI, 0xFFFFFFFFFFFFFFFF)
    v.salto("JEQ", "li_fin_sig")
    _cmp_slots(v, S_HINI, S_HI); v.salto("JAE", "li_fin_sig")
    v.copy_slot(S_HFIN, S_HI)
    # sin solapar loop aceptado
    v.set_slot(S_HK, 0)
    v.etiqueta("li_ov")
    _cmp_slots(v, S_HK, S_ACEPTC); v.salto("JAE", "li_pis")
    _tabla_carga(v, ACEPT_OFF, S_HK, 16, 0, S_HT1)
    _tabla_carga(v, ACEPT_OFF, S_HK, 16, 8, S_HT2)
    _cmp_slots(v, S_HFIN, S_HT1); v.salto("JB", "li_ov_sig")
    # ini > b2  <=>  b2 < ini
    _cmp_slots(v, S_HT2, S_HINI); v.salto("JB", "li_ov_sig")
    v.jmp("li_fin_sig")
    v.etiqueta("li_ov_sig")
    v.inc_slot(S_HK).jmp("li_ov")
    # sin pisadores dentro
    v.etiqueta("li_pis")
    v.copy_slot(S_HJ, S_HINI)
    v.etiqueta("li_pis_l")
    _cmp_slots(v, S_HFIN, S_HJ); v.salto("JB", "li_fuera")
    _nodo_a(v, S_HJ, 0, S_HT1)
    en_mascara_g(v, MASK_PISADORES, S_HT1); v.jnz(1, "li_fin_sig")
    _cmp_val(v, S_HT1, O["HILO"]); v.salto("JEQ", "li_fin_sig")
    _cmp_val(v, S_HT1, O["RED"]); v.salto("JEQ", "li_fin_sig")
    _cmp_val(v, S_HT1, O["TIEMPO"]); v.salto("JEQ", "li_fin_sig")
    _cmp_val(v, S_HT1, O["ARCHIVO"]); v.salto("JEQ", "li_fin_sig")
    _cmp_val(v, S_HT1, O["EXTERNA"]); v.salto("JEQ", "li_fin_sig")
    _cmp_val(v, S_HT1, O["EXTERNA6"]); v.salto("JEQ", "li_fin_sig")
    _cmp_val(v, S_HT1, O["AZAR"]); v.salto("JEQ", "li_fin_sig")
    _cmp_val(v, S_HT1, O["RED6"]); v.salto("JEQ", "li_fin_sig")
    v.inc_slot(S_HJ).jmp("li_pis_l")
    # sin saltos desde fuera a etiquetas del loop
    v.etiqueta("li_fuera")
    v.set_slot(S_HJ, 1)
    v.etiqueta("li_fuera_l")
    v.load_slot(1, S_HJ).load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5); v.salto("JAE", "li_cand")
    _cmp_slots(v, S_HJ, S_HINI); v.salto("JB", "li_fuera_chk")
    _cmp_slots(v, S_HFIN, S_HJ); v.salto("JB", "li_fuera_chk")
    v.jmp("li_fuera_sig")
    v.etiqueta("li_fuera_chk")
    _nodo_a(v, S_HJ, 0, S_HT1)
    _cmp_val(v, S_HT1, O["HILO"]); v.salto("JNE", "li_fuera_salto")
    _nodo_a(v, S_HJ, 16, S_HT1)
    v.load_slot(1, S_HT1).const(7, 15).n("AND", 1, 7)
    v.jnz(1, "li_fuera_sig")
    v.load_slot(1, S_HT1).const(7, 4).n("SHR", 1, 7)
    v.store_slot(S_SID, 1).jmp("li_f_dst_ok")
    v.etiqueta("li_fuera_salto")
    en_mascara_g(v, mask_saltos, S_HT1); v.jz(1, "li_fuera_sig")
    _cmp_val(v, S_HT1, O["JZ"]); v.salto("JEQ", "li_f_dst_b")
    _cmp_val(v, S_HT1, O["JNZ"]); v.salto("JEQ", "li_f_dst_b")
    _nodo_a(v, S_HJ, 8, S_SID); v.jmp("li_f_dst_ok")
    v.etiqueta("li_f_dst_b")
    _nodo_a(v, S_HJ, 16, S_SID)
    v.etiqueta("li_f_dst_ok")
    v.call("buscar_idx").store_slot(S_HT1, 1)
    _cmp_val(v, S_HT1, 0xFFFFFFFFFFFFFFFF)
    v.salto("JEQ", "li_fuera_sig")
    _cmp_slots(v, S_HT1, S_HINI); v.salto("JB", "li_fuera_sig")
    _cmp_slots(v, S_HFIN, S_HT1); v.salto("JB", "li_fuera_sig")
    v.jmp("li_fin_sig")
    v.etiqueta("li_fuera_sig")
    v.inc_slot(S_HJ).jmp("li_fuera_l")
    # candidatos
    v.etiqueta("li_cand")
    v.set_slot(S_CANDC, 0).set_slot(S_HT4, 0)
    v.copy_slot(S_HJ, S_HINI)
    v.etiqueta("li_cand_l")
    _cmp_slots(v, S_HJ, S_HFIN); v.salto("JAE", "li_commit")
    _nodo_a(v, S_HJ, 0, S_IT1)
    _cmp_val(v, S_IT1, O["CONST"]); v.salto("JNE", "li_cand_sig")
    _nodo_a(v, S_HJ, 8, S_IT2)
    _nodo_a(v, S_HJ, 16, S_IT3)
    v.load_slot(1, S_HJ).addi(1, 1).store_slot(S_K, 1)
    _nodo_a(v, S_K, 0, S_NOP)
    _nodo_a(v, S_K, 8, S_NA)
    _nodo_a(v, S_K, 16, S_NB)
    _cmp_slots(v, S_NB, S_IT2); v.salto("JNE", "li_cand_sig")
    _cmp_slots(v, S_NA, S_IT2); v.salto("JEQ", "li_cand_sig")
    v.copy_slot(S_DREG, S_IT2)
    v.load_slot(1, S_HJ).addi(1, 2).store_slot(S_DINI, 1)
    v.call("muere").jz(1, "li_cand_sig")
    # clasifica valor -> S_HT1
    for nombre in ("ADD", "SUB", "AND", "OR", "XOR", "CMP", "MUL"):
        _cmp_val(v, S_NOP, O[nombre])
        v.salto("JEQ", "li_cl_alu")
    _cmp_val(v, S_NOP, O["MOV"]); v.salto("JEQ", "li_cl_mov")
    _cmp_val(v, S_NOP, O["DIV"]); v.salto("JEQ", "li_cl_div")
    _cmp_val(v, S_NOP, O["MOD"]); v.salto("JEQ", "li_cl_div")
    v.jmp("li_cand_sig")
    v.etiqueta("li_cl_alu")
    _cmp_val(v, S_IT3, 0x80000000); v.salto("JB", "li_cand_sig")
    _cmp_val(v, S_IT3, (1 << 64) - 0x80000000)
    v.salto("JAE", "li_cand_sig")
    v.copy_slot(S_HT1, S_IT3).jmp("li_cand_guarda")
    v.etiqueta("li_cl_mov")
    _cmp_val(v, S_IT3, 1 << 32); v.salto("JB", "li_cand_sig")
    _cmp_val(v, S_IT3, (1 << 64) - 0x80000000)
    v.salto("JAE", "li_cand_sig")
    v.copy_slot(S_HT1, S_IT3).jmp("li_cand_guarda")
    v.etiqueta("li_cl_div")
    _cmp_val(v, S_IT3, 2); v.salto("JB", "li_cand_sig")
    _cmp_val(v, S_IT3, 1 << 31); v.salto("JAE", "li_cand_sig")
    v.load_slot(1, S_IT3).subi(1, 1).load_slot(5, S_IT3)
    v.n("AND", 1, 5); v.jz(1, "li_cand_sig")
    v.copy_slot(S_MVAL, S_IT3).call("magia").jz(1, "li_cand_sig")
    _cmp_val(v, S_MAG, 1 << 32); v.salto("JB", "li_cand_sig")
    _cmp_val(v, S_MAG, (1 << 64) - 0x80000000)
    v.salto("JAE", "li_cand_sig")
    v.copy_slot(S_HT1, S_MAG)
    v.etiqueta("li_cand_guarda")
    _cmp_val(v, S_CANDC, 256); v.salto("JAE", "li_fin_sig")
    _tabla_guarda(v, CAND_OFF, S_CANDC, 24, 0, S_HJ)
    _tabla_guarda(v, CAND_OFF, S_CANDC, 24, 8, S_HT1)
    v.inc_slot(S_CANDC)
    # distinta?
    v.set_slot(S_HK, 0)
    v.etiqueta("li_dist")
    _cmp_slots(v, S_HK, S_HT4); v.salto("JAE", "li_dist_nueva")
    v.load_slot(5, S_HEADN).const(7, 64).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, HEAD_OFF + 16).n("ADD", 5, 6)
    v.load_slot(6, S_HK).const(7, 16).n("MUL", 6, 7).n("ADD", 5, 6)
    v.n("LOAD64", 1, 5).load_slot(5, S_HT1).n("CMP", 1, 5)
    v.salto("JEQ", "li_cand_sig")
    v.inc_slot(S_HK).jmp("li_dist")
    v.etiqueta("li_dist_nueva")
    _cmp_val(v, S_HT4, 3); v.salto("JAE", "li_fin_sig")
    v.load_slot(5, S_HEADN).const(7, 64).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, HEAD_OFF + 16).n("ADD", 5, 6)
    v.load_slot(6, S_HT4).const(7, 16).n("MUL", 6, 7).n("ADD", 5, 6)
    v.load_slot(6, S_HT1).n("STORE64", 5, 6)
    v.inc_slot(S_HT4)
    v.etiqueta("li_cand_sig")
    v.inc_slot(S_HJ).jmp("li_cand_l")
    # commit
    v.etiqueta("li_commit")
    _cmp_val(v, S_CANDC, 0); v.salto("JEQ", "li_fin_sig")
    _cmp_val(v, S_HEADN, 512); v.salto("JAE", "li_fin_sig")
    _cmp_val(v, S_ACEPTC, 512); v.salto("JAE", "li_fin_sig")
    _tabla_guarda(v, HEAD_OFF, S_HEADN, 64, 0, S_HINI)
    _tabla_guarda(v, HEAD_OFF, S_HEADN, 64, 8, S_HT4)
    for t in range(3):
        v.set_slot(S_HT1, t + 1)
        _tabla_guarda(v, HEAD_OFF, S_HEADN, 64, 24 + t * 16, S_HT1)
    v.inc_slot(S_HEADN)
    _tabla_guarda(v, ACEPT_OFF, S_ACEPTC, 16, 0, S_HINI)
    _tabla_guarda(v, ACEPT_OFF, S_ACEPTC, 16, 8, S_HFIN)
    v.inc_slot(S_ACEPTC)
    # marca candidatos: hoist_val[nodo]=valor, hoist_reg[nodo]=reg
    v.set_slot(S_HK, 0)
    v.etiqueta("li_marca")
    _cmp_slots(v, S_HK, S_CANDC); v.salto("JAE", "li_fin_sig")
    _tabla_carga(v, CAND_OFF, S_HK, 24, 0, S_HT1)   # nodo
    _tabla_carga(v, CAND_OFF, S_HK, 24, 8, S_HT2)   # valor
    # busca reg por valor en la entrada recien comprometida
    v.set_slot(S_HT3, 0)
    v.etiqueta("li_marca_busca")
    v.load_slot(5, S_HEADN).subi(5, 1).const(7, 64).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, HEAD_OFF + 16).n("ADD", 5, 6)
    v.load_slot(6, S_HT3).const(7, 16).n("MUL", 6, 7).n("ADD", 5, 6)
    v.n("LOAD64", 1, 5).load_slot(5, S_HT2).n("CMP", 1, 5)
    v.salto("JEQ", "li_marca_ok")
    v.inc_slot(S_HT3).jmp("li_marca_busca")
    v.etiqueta("li_marca_ok")
    _tabla_guarda(v, HOIST_VAL_OFF, S_HT1, 8, 0, S_HT2)
    v.mov(5, 0).addi(5, HOIST_REG_OFF)
    v.load_slot(6, S_HT1).n("ADD", 5, 6)
    v.load_slot(1, S_HT3).addi(1, 1).n("STORE8", 5, 1)
    v.inc_slot(S_HK).jmp("li_marca")
    v.etiqueta("li_fin_sig")
    v.inc_slot(S_HI).jmp("li_fin_l")
    v.etiqueta("li_fin").n("RET")


def sub_live(v):
    # live v8: vida de los 8 registros void a la entrada/salida de
    # cada nodo sobre el CFG real (saltos, call/ret entre sitios de
    # llamada). Mascara de 1 byte por nodo en LIVE_IN/OUT_OFF.
    # Iteracion en reversa hasta punto fijo. Con mas de 64 CALL,
    # RET marca todo vivo. Requiere labidx ya construido.
    alu = _mascara(("ADD", "SUB", "MUL", "DIV", "MOD", "AND", "OR",
                    "XOR", "SHL", "SHR"))
    uso_ab = _mascara(("CMP", "STORE8", "STORE64", "WRITEFILE"))
    uso_a = _mascara(("JZ", "JNZ", "PRINT", "EXIT", "PUSH"))
    def_b = _mascara(("MOV", "LOAD8", "LOAD64", "ALLOC"))
    jcc = _mascara(("JEQ", "JNE", "JB", "JAE", "JL", "JGE", "CALL"))
    def byte_carga(off, slot_idx, slot_dst):
        v.mov(5, 0).addi(5, off)
        v.load_slot(6, slot_idx).n("ADD", 5, 6)
        v.n("LOAD8", 1, 5).store_slot(slot_dst, 1)
    def byte_guarda(off, slot_idx, slot_src):
        v.mov(5, 0).addi(5, off)
        v.load_slot(6, slot_idx).n("ADD", 5, 6)
        v.load_slot(1, slot_src).n("STORE8", 5, 1)
    def bit_reg(slot_reg, slot_dst):
        v.const(1, 1).load_slot(7, slot_reg).n("SHL", 1, 7)
        v.store_slot(slot_dst, 1)
    v.etiqueta("live")
    # cero live_in/out y cuenta CALL
    v.set_slot(S_HI, 0).set_slot(S_HT4, 0)
    v.etiqueta("vi_zero")
    _cmp_slots(v, S_HI, S_NN); v.salto("JAE", "vi_pass0")
    v.set_slot(S_HT1, 0)
    byte_guarda(LIVE_IN_OFF, S_HI, S_HT1)
    byte_guarda(LIVE_OUT_OFF, S_HI, S_HT1)
    v.load_slot(1, S_HI).load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5); v.salto("JAE", "vi_zero_sig")
    _nodo_a(v, S_HI, 0, S_HT1)
    _cmp_val(v, S_HT1, O["CALL"]); v.salto("JNE", "vi_zero_sig")
    v.inc_slot(S_HT4)
    v.etiqueta("vi_zero_sig")
    v.inc_slot(S_HI).jmp("vi_zero")
    # pasadas en reversa: S_HK = pasada, S_IT4 = cambio
    v.etiqueta("vi_pass0")
    v.set_slot(S_HK, 0)
    v.etiqueta("vi_pass")
    _cmp_slots(v, S_NN, S_HK); v.salto("JB", "vi_fin")
    v.set_slot(S_IT4, 0)
    v.load_slot(1, S_NN).subi(1, 2).store_slot(S_HI, 1)
    v.etiqueta("vi_nodo")
    _cmp_val(v, S_HI, 1); v.salto("JB", "vi_pass_fin")
    _nodo_a(v, S_HI, 0, S_IT1)
    _nodo_a(v, S_HI, 8, S_IT2)
    _nodo_a(v, S_HI, 16, S_IT3)
    # uso -> S_HT1, def -> S_HT2
    v.set_slot(S_HT1, 0).set_slot(S_HT2, 0)
    _cmp_val(v, S_IT1, O["CONST"]); v.salto("JEQ", "vi_def_a")
    _cmp_val(v, S_IT1, O["POP"]); v.salto("JEQ", "vi_def_a")
    _cmp_val(v, S_IT1, O["LOAD8X"]); v.salto("JEQ", "vi_x_load")
    _cmp_val(v, S_IT1, O["LOAD64X"]); v.salto("JEQ", "vi_x_load")
    _cmp_val(v, S_IT1, O["STORE8X"]); v.salto("JEQ", "vi_x_store")
    _cmp_val(v, S_IT1, O["STORE64X"]); v.salto("JEQ", "vi_x_store")
    _cmp_val(v, S_IT1, O["ADD64X"]); v.salto("JEQ", "vi_x_store")
    _cmp_val(v, S_IT1, O["VEC"]); v.salto("JEQ", "vi_vec")
    _cmp_val(v, S_IT1, O["ANCHO"]); v.salto("JEQ", "vi_ancho")
    _cmp_val(v, S_IT1, O["HILO"]); v.salto("JEQ", "vi_hilo")
    _cmp_val(v, S_IT1, O["RED"]); v.salto("JEQ", "vi_red")
    _cmp_val(v, S_IT1, O["RED6"]); v.salto("JEQ", "vi_red")
    _cmp_val(v, S_IT1, O["TIEMPO"]); v.salto("JEQ", "vi_tiempo")
    _cmp_val(v, S_IT1, O["ARCHIVO"]); v.salto("JEQ", "vi_archivo")
    _cmp_val(v, S_IT1, O["EXTERNA"]); v.salto("JEQ", "vi_externa")
    _cmp_val(v, S_IT1, O["EXTERNA6"]); v.salto("JEQ", "vi_externa")
    _cmp_val(v, S_IT1, O["AZAR"]); v.salto("JEQ", "vi_azar")
    en_mascara_g(v, def_b, S_IT1); v.jnz(1, "vi_def_b")
    en_mascara_g(v, alu, S_IT1); v.jnz(1, "vi_alu")
    en_mascara_g(v, uso_ab, S_IT1); v.jnz(1, "vi_uso_ab")
    en_mascara_g(v, uso_a, S_IT1); v.jnz(1, "vi_uso_a")
    _cmp_val(v, S_IT1, O["READFILE"]); v.salto("JEQ", "vi_rf")
    v.jmp("vi_succ")
    v.etiqueta("vi_def_a")
    bit_reg(S_IT2, S_HT2); v.jmp("vi_succ")
    v.etiqueta("vi_def_b")
    bit_reg(S_IT3, S_HT1); bit_reg(S_IT2, S_HT2); v.jmp("vi_succ")
    # indexada: uso base+indice (+valor si guarda), def destino si carga
    v.etiqueta("vi_x_load")
    bit_reg(S_IT2, S_HT2); v.jmp("vi_x_uso")
    v.etiqueta("vi_x_store")
    bit_reg(S_IT2, S_HT1)
    v.etiqueta("vi_x_uso")
    v.load_slot(1, S_IT3).const(7, 7).n("AND", 1, 7)
    v.store_slot(S_XBASE, 1)
    v.load_slot(1, S_IT3).const(7, 3).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).store_slot(S_XIDX, 1)
    for slot in (S_XBASE, S_XIDX):
        bit_reg(slot, S_XTMP)
        v.load_slot(1, S_HT1).load_slot(5, S_XTMP).n("OR", 1, 5)
        v.store_slot(S_HT1, 1)
    v.jmp("vi_succ")
    # SIMD: memoria usa base+indice, broadcast el escalar fuente,
    # reduccion define el escalar a; resto no toca escalares.
    v.etiqueta("vi_vec")
    v.load_slot(1, S_IT3).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    for sub in (1, 2, 13):
        sig = v.nueva("vi_vec_mem_no")
        v.cmpi(1, sub).salto("JNE", sig)
        v.load_slot(1, S_IT3).const(7, 4).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).store_slot(S_XBASE, 1)
        v.load_slot(1, S_IT3).const(7, 7).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).store_slot(S_XIDX, 1)
        for slot in (S_XBASE, S_XIDX):
            bit_reg(slot, S_XTMP)
            v.load_slot(1, S_HT1).load_slot(5, S_XTMP).n("OR", 1, 5)
            v.store_slot(S_HT1, 1)
        v.jmp("vi_succ")
        v.etiqueta(sig)
        v.load_slot(1, S_VSUB)
    for sub in (8, 9):
        sig = v.nueva("vi_vec_esc_no")
        v.cmpi(1, sub).salto("JNE", sig)
        v.load_slot(1, S_IT3).const(7, 4).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).store_slot(S_VSRC, 1)
        bit_reg(S_VSRC, S_HT1)
        v.jmp("vi_succ")
        v.etiqueta(sig)
        v.load_slot(1, S_VSUB)
    for sub in (10, 11):
        sig = v.nueva("vi_vec_red_no")
        v.cmpi(1, sub).salto("JNE", sig)
        bit_reg(S_IT2, S_HT2)
        v.jmp("vi_succ")
        v.etiqueta(sig)
        v.load_slot(1, S_VSUB)
    v.jmp("vi_succ")
    # ancho: como vec con sub de 5 bits; DETECTA define a.
    v.etiqueta("vi_ancho")
    v.load_slot(1, S_IT3).const(7, 31).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    for sub in (1, 2, 13):
        sig = v.nueva("vi_ancho_mem_no")
        v.cmpi(1, sub).salto("JNE", sig)
        v.load_slot(1, S_IT3).const(7, 5).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).store_slot(S_XBASE, 1)
        v.load_slot(1, S_IT3).const(7, 8).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).store_slot(S_XIDX, 1)
        for slot in (S_XBASE, S_XIDX):
            bit_reg(slot, S_XTMP)
            v.load_slot(1, S_HT1).load_slot(5, S_XTMP).n("OR", 1, 5)
            v.store_slot(S_HT1, 1)
        v.jmp("vi_succ")
        v.etiqueta(sig)
        v.load_slot(1, S_VSUB)
    for sub in (8, 9):
        sig = v.nueva("vi_ancho_esc_no")
        v.cmpi(1, sub).salto("JNE", sig)
        v.load_slot(1, S_IT3).const(7, 5).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).store_slot(S_VSRC, 1)
        bit_reg(S_VSRC, S_HT1)
        v.jmp("vi_succ")
        v.etiqueta(sig)
        v.load_slot(1, S_VSUB)
    for sub in (10, 11, 16):
        sig = v.nueva("vi_ancho_red_no")
        v.cmpi(1, sub).salto("JNE", sig)
        bit_reg(S_IT2, S_HT2)
        v.jmp("vi_succ")
        v.etiqueta(sig)
        v.load_slot(1, S_VSUB)
    v.jmp("vi_succ")
    # hilo: LANZA uso=255 def=a; ESPERA uso=src def=a; SALIDA
    # uso=a; ATOM uso=addr+val (+a en CAS) def=a; FUTEX uso=a+src
    v.etiqueta("vi_hilo")
    v.load_slot(1, S_IT3).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    v.load_slot(1, S_IT3).const(7, 4).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).store_slot(S_VSRC, 1)
    v.load_slot(1, S_IT3).const(7, 7).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).store_slot(S_XIDX, 1)
    def uso_or(slot):
        bit_reg(slot, S_XTMP)
        v.load_slot(1, S_HT1).load_slot(5, S_XTMP).n("OR", 1, 5)
        v.store_slot(S_HT1, 1)
    v.load_slot(1, S_VSUB).cmpi(1, 0).salto("JNE", "vi_hilo_1")
    v.set_slot(S_HT1, 255)
    bit_reg(S_IT2, S_HT2); v.jmp("vi_succ")
    v.etiqueta("vi_hilo_1").cmpi(1, 1).salto("JNE", "vi_hilo_2")
    bit_reg(S_VSRC, S_HT1)
    bit_reg(S_IT2, S_HT2); v.jmp("vi_succ")
    v.etiqueta("vi_hilo_2").cmpi(1, 2).salto("JNE", "vi_hilo_atom")
    bit_reg(S_IT2, S_HT1); v.jmp("vi_succ")
    v.etiqueta("vi_hilo_atom")
    v.load_slot(1, S_VSUB).cmpi(1, 5).salto("JAE", "vi_hilo_futex")
    uso_or(S_VSRC); uso_or(S_XIDX)
    v.load_slot(1, S_VSUB).cmpi(1, 4).salto("JNE", "vi_hilo_atom_def")
    uso_or(S_IT2)
    v.etiqueta("vi_hilo_atom_def")
    bit_reg(S_IT2, S_HT2); v.jmp("vi_succ")
    v.etiqueta("vi_hilo_futex")
    v.load_slot(1, S_VSUB).cmpi(1, 7).salto("JEQ", "vi_succ")
    uso_or(S_IT2); uso_or(S_VSRC); v.jmp("vi_succ")
    # red: uso=src (+buf+len en LEE/ESCRIBE), def=a
    v.etiqueta("vi_red")
    v.load_slot(1, S_IT3).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    v.load_slot(1, S_IT3).const(7, 4).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).store_slot(S_VSRC, 1)
    def uso_or_red(slot):
        bit_reg(slot, S_XTMP)
        v.load_slot(1, S_HT1).load_slot(5, S_XTMP).n("OR", 1, 5)
        v.store_slot(S_HT1, 1)
    v.load_slot(1, S_VSUB).cmpi(1, 10).salto("JEQ", "vi_red_def")
    uso_or_red(S_VSRC)
    v.load_slot(1, S_VSUB)
    for sub in (3, 4, 7, 11, 12, 13, 14, 15):
        v.cmpi(1, sub).salto("JEQ", "vi_red_io")
    v.cmpi(1, 8).salto("JNE", "vi_red_def")
    v.etiqueta("vi_red_io")
    v.load_slot(1, S_IT3).const(7, 7).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).store_slot(S_XIDX, 1)
    uso_or_red(S_XIDX)
    v.load_slot(1, S_IT3).const(7, 10).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).store_slot(S_XBASE, 1)
    uso_or_red(S_XBASE)
    v.etiqueta("vi_red_def")
    bit_reg(S_IT2, S_HT2); v.jmp("vi_succ")
    # tiempo: uso=src (+ms en ARMA), AHORA/CREA/PARED sin
    # uso, def=a
    v.etiqueta("vi_tiempo")
    v.load_slot(1, S_IT3).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    v.load_slot(1, S_IT3).const(7, 4).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).store_slot(S_VSRC, 1)
    def uso_or_tiempo(slot):
        bit_reg(slot, S_XTMP)
        v.load_slot(1, S_HT1).load_slot(5, S_XTMP).n("OR", 1, 5)
        v.store_slot(S_HT1, 1)
    v.load_slot(1, S_VSUB).cmpi(1, 0).salto("JEQ", "vi_tiempo_def")
    v.cmpi(1, 2).salto("JEQ", "vi_tiempo_def")
    v.cmpi(1, 6).salto("JEQ", "vi_tiempo_def")
    uso_or_tiempo(S_VSRC)
    v.load_slot(1, S_VSUB).cmpi(1, 3).salto("JNE", "vi_tiempo_def")
    v.load_slot(1, S_IT3).const(7, 7).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).store_slot(S_XIDX, 1)
    uso_or_tiempo(S_XIDX)
    v.etiqueta("vi_tiempo_def")
    bit_reg(S_IT2, S_HT2); v.jmp("vi_succ")
    # archivo: uso=ruta/fd siempre, +x en io/busca/trunca/en,
    # +y en io/busca/en, +pos en en; def=a
    v.etiqueta("vi_archivo")
    v.load_slot(1, S_IT3).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    def campo_vi(shift, slot):
        v.load_slot(1, S_IT3).const(7, shift).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).store_slot(slot, 1)
    campo_vi(4, S_VSRC); campo_vi(7, S_XIDX)
    campo_vi(10, S_XBASE); campo_vi(13, S_XESC)
    def uso_or_archivo(slot):
        bit_reg(slot, S_XTMP)
        v.load_slot(1, S_HT1).load_slot(5, S_XTMP).n("OR", 1, 5)
        v.store_slot(S_HT1, 1)
    uso_or_archivo(S_VSRC)
    v.load_slot(1, S_VSUB)
    for sub in (2, 3, 6, 9, 10, 11):
        v.cmpi(1, sub).salto("JEQ", "vi_archivo_x")
        v.load_slot(1, S_VSUB)
    v.jmp("vi_archivo_def")
    v.etiqueta("vi_archivo_x")
    uso_or_archivo(S_XIDX)
    v.load_slot(1, S_VSUB)
    for sub in (2, 3, 6, 9, 10):
        v.cmpi(1, sub).salto("JEQ", "vi_archivo_y")
        v.load_slot(1, S_VSUB)
    v.jmp("vi_archivo_def")
    v.etiqueta("vi_archivo_y")
    uso_or_archivo(S_XBASE)
    v.load_slot(1, S_VSUB).cmpi(1, 9).salto("JEQ", "vi_archivo_z")
    v.cmpi(1, 10).salto("JNE", "vi_archivo_def")
    v.etiqueta("vi_archivo_z")
    uso_or_archivo(S_XESC)
    v.etiqueta("vi_archivo_def")
    bit_reg(S_IT2, S_HT2); v.jmp("vi_succ")
    v.etiqueta("vi_externa")
    v.load_slot(1, S_IT3).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    def campo_ve(shift, slot):
        v.load_slot(1, S_IT3).const(7, shift).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).store_slot(slot, 1)
    campo_ve(4, S_VSRC); campo_ve(7, S_XIDX)
    campo_ve(10, S_XBASE)
    def uso_or_externa(slot):
        bit_reg(slot, S_XTMP)
        v.load_slot(1, S_HT1).load_slot(5, S_XTMP).n("OR", 1, 5)
        v.store_slot(S_HT1, 1)
    uso_or_externa(S_VSRC)
    v.load_slot(1, S_VSUB).cmpi(1, 1).salto("JEQ", "vi_externa_io")
    v.cmpi(1, 2).salto("JNE", "vi_externa_def")
    v.etiqueta("vi_externa_io")
    uso_or_externa(S_XIDX); uso_or_externa(S_XBASE)
    v.etiqueta("vi_externa_def")
    bit_reg(S_IT2, S_HT2); v.jmp("vi_succ")
    # azar: uso=buf+largo, def=a
    v.etiqueta("vi_azar")
    def campo_va(shift, slot):
        v.load_slot(1, S_IT3).const(7, shift)
        v.n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7)
        v.store_slot(slot, 1)
    campo_va(4, S_VSRC); campo_va(7, S_XIDX)
    def uso_or_azar(slot):
        bit_reg(slot, S_XTMP)
        v.load_slot(1, S_HT1).load_slot(5, S_XTMP)
        v.n("OR", 1, 5).store_slot(S_HT1, 1)
    uso_or_azar(S_VSRC); uso_or_azar(S_XIDX)
    bit_reg(S_IT2, S_HT2); v.jmp("vi_succ")
    v.etiqueta("vi_alu")
    bit_reg(S_IT2, S_HT1)
    bit_reg(S_IT3, S_HT3)
    v.load_slot(1, S_HT1).load_slot(5, S_HT3).n("OR", 1, 5)
    v.store_slot(S_HT1, 1)
    bit_reg(S_IT2, S_HT2); v.jmp("vi_succ")
    v.etiqueta("vi_uso_ab")
    bit_reg(S_IT2, S_HT1)
    bit_reg(S_IT3, S_HT3)
    v.load_slot(1, S_HT1).load_slot(5, S_HT3).n("OR", 1, 5)
    v.store_slot(S_HT1, 1); v.jmp("vi_succ")
    v.etiqueta("vi_uso_a")
    bit_reg(S_IT2, S_HT1); v.jmp("vi_succ")
    v.etiqueta("vi_rf")
    bit_reg(S_IT2, S_HT2)
    bit_reg(S_IT3, S_HT3)
    v.load_slot(1, S_HT2).load_slot(5, S_HT3).n("OR", 1, 5)
    v.store_slot(S_HT2, 1)
    # sucesores -> out en S_HT3
    v.etiqueta("vi_succ")
    v.set_slot(S_HT3, 0)
    _cmp_val(v, S_IT1, O["HILO"]); v.salto("JNE", "vi_s_normal")
    v.load_slot(1, S_VSUB).cmpi(1, 0).salto("JEQ", "vi_s_lanza")
    v.cmpi(1, 2).salto("JEQ", "vi_calc")
    v.jmp("vi_s_next")
    v.etiqueta("vi_s_lanza")
    v.load_slot(1, S_IT3).const(7, 4).n("SHR", 1, 7)
    v.store_slot(S_SID, 1).call("buscar_idx")
    v.store_slot(S_K, 1)
    _cmp_val(v, S_K, 0xFFFFFFFFFFFFFFFF); v.salto("JEQ", "vi_s_next")
    byte_carga(LIVE_IN_OFF, S_K, S_HT3)
    v.jmp("vi_s_next")
    v.etiqueta("vi_s_normal")
    _cmp_val(v, S_IT1, O["JMP"]); v.salto("JEQ", "vi_s_jmp")
    en_mascara_g(v, jcc, S_IT1); v.jnz(1, "vi_s_jcc")
    _cmp_val(v, S_IT1, O["JZ"]); v.salto("JEQ", "vi_s_jz")
    _cmp_val(v, S_IT1, O["JNZ"]); v.salto("JEQ", "vi_s_jz")
    _cmp_val(v, S_IT1, O["RET"]); v.salto("JEQ", "vi_s_ret")
    _cmp_val(v, S_IT1, O["EXIT"]); v.salto("JEQ", "vi_calc")
    v.jmp("vi_s_next")
    v.etiqueta("vi_s_jmp")
    v.copy_slot(S_SID, S_IT2).call("buscar_idx")
    v.store_slot(S_K, 1)
    _cmp_val(v, S_K, 0xFFFFFFFFFFFFFFFF); v.salto("JEQ", "vi_calc")
    byte_carga(LIVE_IN_OFF, S_K, S_HT3)
    v.jmp("vi_calc")
    v.etiqueta("vi_s_jcc")
    v.copy_slot(S_SID, S_IT2).call("buscar_idx")
    v.store_slot(S_K, 1)
    _cmp_val(v, S_K, 0xFFFFFFFFFFFFFFFF); v.salto("JEQ", "vi_s_next")
    byte_carga(LIVE_IN_OFF, S_K, S_HT3)
    v.jmp("vi_s_next")
    v.etiqueta("vi_s_jz")
    v.copy_slot(S_SID, S_IT3).call("buscar_idx")
    v.store_slot(S_K, 1)
    _cmp_val(v, S_K, 0xFFFFFFFFFFFFFFFF); v.salto("JEQ", "vi_s_next")
    byte_carga(LIVE_IN_OFF, S_K, S_HT3)
    v.jmp("vi_s_next")
    v.etiqueta("vi_s_ret")
    v.const(1, 64).load_slot(5, S_HT4).n("CMP", 1, 5)
    v.salto("JB", "vi_ret_todo")
    # out |= live_in[call+1] por cada CALL
    v.set_slot(S_HJ, 1)
    v.etiqueta("vi_ret_l")
    v.load_slot(1, S_HJ).load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5); v.salto("JAE", "vi_calc")
    _nodo_a(v, S_HJ, 0, S_K)
    _cmp_val(v, S_K, O["CALL"]); v.salto("JNE", "vi_ret_sig")
    v.load_slot(1, S_HJ).addi(1, 1).store_slot(S_K, 1)
    byte_carga(LIVE_IN_OFF, S_K, S_J)
    v.load_slot(1, S_HT3).load_slot(5, S_J).n("OR", 1, 5)
    v.store_slot(S_HT3, 1)
    v.etiqueta("vi_ret_sig")
    v.inc_slot(S_HJ).jmp("vi_ret_l")
    v.etiqueta("vi_ret_todo")
    v.set_slot(S_HT3, 255); v.jmp("vi_calc")
    v.etiqueta("vi_s_next")
    v.load_slot(1, S_HI).addi(1, 1).store_slot(S_K, 1)
    _cmp_slots(v, S_K, S_NN); v.salto("JAE", "vi_calc")
    byte_carga(LIVE_IN_OFF, S_K, S_J)
    v.load_slot(1, S_HT3).load_slot(5, S_J).n("OR", 1, 5)
    v.store_slot(S_HT3, 1)
    # inn = uso | (out & ~def) -> S_J ; compara y guarda
    v.etiqueta("vi_calc")
    v.load_slot(1, S_HT2).const(7, 255).n("XOR", 1, 7)
    v.load_slot(5, S_HT3).n("AND", 1, 5)
    v.load_slot(5, S_HT1).n("OR", 1, 5).store_slot(S_J, 1)
    byte_carga(LIVE_OUT_OFF, S_HI, S_K)
    _cmp_slots(v, S_K, S_HT3); v.salto("JNE", "vi_cambio")
    byte_carga(LIVE_IN_OFF, S_HI, S_K)
    _cmp_slots(v, S_K, S_J); v.salto("JEQ", "vi_nodo_sig")
    v.etiqueta("vi_cambio")
    byte_guarda(LIVE_OUT_OFF, S_HI, S_HT3)
    byte_guarda(LIVE_IN_OFF, S_HI, S_J)
    v.set_slot(S_IT4, 1)
    v.etiqueta("vi_nodo_sig")
    v.load_slot(1, S_HI).subi(1, 1).store_slot(S_HI, 1)
    v.jmp("vi_nodo")
    v.etiqueta("vi_pass_fin")
    _cmp_val(v, S_IT4, 0); v.salto("JEQ", "vi_fin")
    v.inc_slot(S_HK).jmp("vi_pass")
    v.etiqueta("vi_fin").n("RET")


def sub_ifconv(v):
    # ifconv v8: CMP + salto condicional sobre bloque corto de
    # ADD/MOV hasta su etiqueta se emite sin salto, lea+cmov por
    # operacion. Solo si banderas tras la etiqueta estan muertas y
    # la etiqueta no es cabeza de loop. Devuelve 1 y deja S_I en
    # etiqueta-1 si emitio; 0 sin emitir nada si no calza.
    jcc_ops = _mascara(("JEQ", "JNE", "JB", "JAE", "JL", "JGE"))
    back_ops = _mascara(("JMP", "JEQ", "JNE", "JB", "JAE", "JL",
                         "JGE", "JZ", "JNZ"))
    ponen = _mascara(("ADD", "SUB", "MUL", "DIV", "MOD", "AND", "OR",
                      "XOR", "SHL", "SHR", "CMP", "PRINT", "ALLOC",
                      "READFILE", "WRITEFILE", "EXIT", "JZ", "JNZ"))
    saltos = back_ops | (1 << O["CALL"])
    # S_IT1=tipo cmp (0 reg,1 imm,2 hoist), S_ICMPA=dst cmp,
    # S_ICMPB=src/imm/hoistreg, S_K=k indice salto, S_IETIQ,
    # S_IBLOQUE=m indice etiqueta, bloque en CAND_OFF (tipo,dst,src)
    v.etiqueta("ifconv")
    _cmp_val(v, S_OP, O["CMP"]); v.salto("JEQ", "ic_cmp")
    _cmp_val(v, S_OP, O["CONST"]); v.salto("JNE", "ic_no")
    # CONST + CMP
    v.load_slot(1, S_I).addi(1, 1).store_slot(S_K, 1)
    _nodo_a(v, S_K, 0, S_NOP)
    _cmp_val(v, S_NOP, O["CMP"]); v.salto("JNE", "ic_no")
    _nodo_a(v, S_K, 8, S_ICMPA)
    _nodo_a(v, S_K, 16, S_NB)
    _cmp_slots(v, S_NB, S_A); v.salto("JNE", "ic_no")
    _cmp_slots(v, S_ICMPA, S_A); v.salto("JEQ", "ic_no")
    v.copy_slot(S_DREG, S_A)
    v.load_slot(1, S_I).addi(1, 2).store_slot(S_DINI, 1)
    v.call("muere").jz(1, "ic_no")
    # hoisteada?
    v.mov(5, 0).addi(5, HOIST_REG_OFF)
    v.load_slot(6, S_I).n("ADD", 5, 6).n("LOAD8", 5, 5)
    v.store_slot(S_ICMPB, 5).jz(5, "ic_imm")
    v.set_slot(S_IT1, 2)
    v.load_slot(1, S_I).addi(1, 2).store_slot(S_K, 1)
    v.jmp("ic_salto")
    v.etiqueta("ic_imm")
    _cmp_val(v, S_B, 0x80000000); v.salto("JB", "ic_imm_ok")
    _cmp_val(v, S_B, (1 << 64) - 0x80000000)
    v.salto("JB", "ic_no")
    v.etiqueta("ic_imm_ok")
    v.set_slot(S_IT1, 1).copy_slot(S_ICMPB, S_B)
    v.load_slot(1, S_I).addi(1, 2).store_slot(S_K, 1)
    v.jmp("ic_salto")
    v.etiqueta("ic_cmp")
    v.set_slot(S_IT1, 0)
    v.copy_slot(S_ICMPA, S_A).copy_slot(S_ICMPB, S_B)
    v.load_slot(1, S_I).addi(1, 1).store_slot(S_K, 1)
    # salto condicional en S_K
    v.etiqueta("ic_salto")
    v.load_slot(1, S_K).load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5); v.salto("JAE", "ic_no")
    _nodo_a(v, S_K, 0, S_ICMPOP)
    en_mascara_g(v, jcc_ops, S_ICMPOP); v.jz(1, "ic_no")
    _nodo_a(v, S_K, 8, S_IETIQ)
    v.copy_slot(S_SID, S_IETIQ).call("buscar_idx")
    v.store_slot(S_IBLOQUE, 1)
    _cmp_val(v, S_IBLOQUE, 0xFFFFFFFFFFFFFFFF)
    v.salto("JEQ", "ic_no")
    _cmp_slots(v, S_K, S_IBLOQUE); v.salto("JAE", "ic_no")
    # etiqueta no cabeza de loop: ningun salto hacia atras a ella
    v.set_slot(S_HJ, 1)
    v.etiqueta("ic_cabeza")
    v.load_slot(1, S_HJ).load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5); v.salto("JAE", "ic_bloque")
    _cmp_slots(v, S_IBLOQUE, S_HJ); v.salto("JAE", "ic_cabeza_sig")
    _nodo_a(v, S_HJ, 0, S_HT1)
    en_mascara_g(v, back_ops, S_HT1); v.jz(1, "ic_cabeza_sig")
    _cmp_val(v, S_HT1, O["JZ"]); v.salto("JEQ", "ic_cab_b")
    _cmp_val(v, S_HT1, O["JNZ"]); v.salto("JEQ", "ic_cab_b")
    _nodo_a(v, S_HJ, 8, S_SID); v.jmp("ic_cab_ok")
    v.etiqueta("ic_cab_b")
    _nodo_a(v, S_HJ, 16, S_SID)
    v.etiqueta("ic_cab_ok")
    v.call("buscar_idx").store_slot(S_HT1, 1)
    _cmp_slots(v, S_HT1, S_IBLOQUE); v.salto("JEQ", "ic_no")
    v.etiqueta("ic_cabeza_sig")
    v.inc_slot(S_HJ).jmp("ic_cabeza")
    # bloque 1..3 ops hasta la etiqueta
    v.etiqueta("ic_bloque")
    v.set_slot(S_HT4, 0)
    v.load_slot(1, S_K).addi(1, 1).store_slot(S_HJ, 1)
    v.etiqueta("ic_bloque_l")
    _nodo_a(v, S_HJ, 0, S_NOP)
    _cmp_val(v, S_NOP, O["LABEL"]); v.salto("JEQ", "ic_bloque_fin")
    _cmp_val(v, S_HT4, 3); v.salto("JAE", "ic_no")
    _nodo_a(v, S_HJ, 8, S_NA)
    _nodo_a(v, S_HJ, 16, S_NB)
    _cmp_val(v, S_NOP, O["ADD"]); v.salto("JEQ", "ic_b_add")
    _cmp_val(v, S_NOP, O["MOV"]); v.salto("JEQ", "ic_b_mov")
    _cmp_val(v, S_NOP, O["CONST"]); v.salto("JEQ", "ic_b_const")
    v.jmp("ic_no")
    v.etiqueta("ic_b_add")
    v.set_slot(S_HT1, 1).jmp("ic_b_guarda")
    v.etiqueta("ic_b_mov")
    _cmp_slots(v, S_NA, S_NB); v.salto("JEQ", "ic_no")
    v.set_slot(S_HT1, 0).jmp("ic_b_guarda")
    v.etiqueta("ic_b_guarda")
    _tabla_guarda(v, CAND_OFF, S_HT4, 24, 0, S_HT1)
    _tabla_guarda(v, CAND_OFF, S_HT4, 24, 8, S_NA)
    _tabla_guarda(v, CAND_OFF, S_HT4, 24, 16, S_NB)
    v.inc_slot(S_HT4).inc_slot(S_HJ).jmp("ic_bloque_l")
    v.etiqueta("ic_b_const")
    # CONST x,k; ADD/SUB dst,x con x muerto e imm32
    v.load_slot(1, S_HJ).addi(1, 1).store_slot(S_K, 1)
    _nodo_a(v, S_K, 0, S_HT1)
    _cmp_val(v, S_HT1, O["ADD"]); v.salto("JEQ", "ic_bc_ok")
    _cmp_val(v, S_HT1, O["SUB"]); v.salto("JNE", "ic_no")
    v.etiqueta("ic_bc_ok")
    _nodo_a(v, S_K, 8, S_HT2)
    _nodo_a(v, S_K, 16, S_HT3)
    _cmp_slots(v, S_HT3, S_NA); v.salto("JNE", "ic_no")
    _cmp_slots(v, S_HT2, S_NA); v.salto("JEQ", "ic_no")
    _cmp_val(v, S_NB, 0x80000000); v.salto("JB", "ic_bc_imm")
    _cmp_val(v, S_NB, (1 << 64) - 0x80000000)
    v.salto("JB", "ic_no")
    v.etiqueta("ic_bc_imm")
    v.copy_slot(S_DREG, S_NA)
    v.load_slot(1, S_HJ).addi(1, 2).store_slot(S_DINI, 1)
    v.call("muere").jz(1, "ic_no")
    # disp = imm o -imm, dentro de int32
    v.copy_slot(S_HT3, S_NB)
    _cmp_val(v, S_HT1, O["ADD"]); v.salto("JEQ", "ic_bc_disp")
    v.const(1, 0).load_slot(5, S_NB).n("SUB", 1, 5)
    v.store_slot(S_HT3, 1)
    _cmp_val(v, S_HT3, 0x80000000); v.salto("JAE", "ic_no")
    v.etiqueta("ic_bc_disp")
    v.set_slot(S_HT1, 2)
    _tabla_guarda(v, CAND_OFF, S_HT4, 24, 0, S_HT1)
    _tabla_guarda(v, CAND_OFF, S_HT4, 24, 8, S_HT2)
    _tabla_guarda(v, CAND_OFF, S_HT4, 24, 16, S_HT3)
    v.inc_slot(S_HT4)
    v.load_slot(1, S_HJ).addi(1, 2).store_slot(S_HJ, 1)
    v.jmp("ic_bloque_l")
    v.etiqueta("ic_bloque_fin")
    _cmp_val(v, S_HT4, 0); v.salto("JEQ", "ic_no")
    _cmp_slots(v, S_HJ, S_IBLOQUE); v.salto("JNE", "ic_no")
    # banderas muertas tras la etiqueta
    v.load_slot(1, S_IBLOQUE).addi(1, 1).store_slot(S_HJ, 1)
    v.etiqueta("ic_flags")
    v.load_slot(1, S_HJ).load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5); v.salto("JAE", "ic_emite")
    _nodo_a(v, S_HJ, 0, S_HT1)
    en_mascara_g(v, ponen, S_HT1); v.jnz(1, "ic_emite")
    _cmp_val(v, S_HT1, O["HILO"]); v.salto("JEQ", "ic_emite")
    _cmp_val(v, S_HT1, O["ANCHO"]); v.salto("JEQ", "ic_emite")
    _cmp_val(v, S_HT1, O["RED"]); v.salto("JEQ", "ic_emite")
    _cmp_val(v, S_HT1, O["TIEMPO"]); v.salto("JEQ", "ic_emite")
    _cmp_val(v, S_HT1, O["ARCHIVO"]); v.salto("JEQ", "ic_emite")
    _cmp_val(v, S_HT1, O["EXTERNA"]); v.salto("JEQ", "ic_emite")
    _cmp_val(v, S_HT1, O["EXTERNA6"]); v.salto("JEQ", "ic_emite")
    _cmp_val(v, S_HT1, O["AZAR"]); v.salto("JEQ", "ic_emite")
    _cmp_val(v, S_HT1, O["RED6"]); v.salto("JEQ", "ic_emite")
    en_mascara_g(v, saltos, S_HT1); v.jnz(1, "ic_no")
    _cmp_val(v, S_HT1, O["LABEL"]); v.salto("JEQ", "ic_no")
    _cmp_val(v, S_HT1, O["RET"]); v.salto("JEQ", "ic_no")
    v.inc_slot(S_HJ).jmp("ic_flags")
    # emision: CMP
    v.etiqueta("ic_emite")
    _cmp_val(v, S_IT1, 0); v.salto("JEQ", "ic_e_reg")
    _cmp_val(v, S_IT1, 2); v.salto("JEQ", "ic_e_hoist")
    # cmp imm (test si 0)
    info_de(v, S_ICMPA, S_DCODE, S_DEXT)
    _cmp_val(v, S_ICMPB, 0); v.salto("JNE", "ic_e_imm")
    v.load_slot(1, S_DEXT).const(7, 2).n("SHL", 1, 7)
    v.load_slot(5, S_DEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
    v.e8c(0x85)
    v.load_slot(1, S_DCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_DCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    v.jmp("ic_e_cc")
    v.etiqueta("ic_e_imm")
    v.load_slot(1, S_DEXT).addi(1, 0x48).call("e8")
    _cmp_val(v, S_ICMPB, 128); v.salto("JB", "ic_e_imm8")
    _cmp_val(v, S_ICMPB, (1 << 64) - 128)
    v.salto("JAE", "ic_e_imm8")
    v.e8c(0x81)
    v.load_slot(1, S_DCODE).addi(1, 0xC0 | (7 << 3)).call("e8")
    v.load_slot(1, S_ICMPB).call("e32").jmp("ic_e_cc")
    v.etiqueta("ic_e_imm8")
    v.e8c(0x83)
    v.load_slot(1, S_DCODE).addi(1, 0xC0 | (7 << 3)).call("e8")
    v.load_slot(1, S_ICMPB).const(7, 255).n("AND", 1, 7)
    v.call("e8").jmp("ic_e_cc")
    v.etiqueta("ic_e_reg")
    v.copy_slot(S_PDST, S_ICMPA).copy_slot(S_PSRC, S_ICMPB)
    v.set_slot(S_POP, 0x39).call("rr").jmp("ic_e_cc")
    v.etiqueta("ic_e_hoist")
    for idx, (cod, ext) in enumerate(HOIST_REGS, 1):
        _cmp_val(v, S_ICMPB, idx); v.salto("JNE", f"ic_e_h{idx}_no")
        v.set_slot(S_SCODE, cod).set_slot(S_SEXT, ext)
        v.etiqueta(f"ic_e_h{idx}_no")
    info_de(v, S_ICMPA, S_DCODE, S_DEXT)
    v.load_slot(1, S_SEXT).const(7, 2).n("SHL", 1, 7)
    v.load_slot(5, S_DEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
    v.e8c(0x39)
    v.load_slot(1, S_SCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_DCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    # cc de ejecutar = cc del salto xor 1
    v.etiqueta("ic_e_cc")
    for nombre, cc in (("JEQ", 0x84), ("JNE", 0x85), ("JB", 0x82),
                       ("JAE", 0x83), ("JL", 0x8C), ("JGE", 0x8D)):
        _cmp_val(v, S_ICMPOP, O[nombre])
        v.salto("JNE", "ic_cc_" + nombre + "_no")
        v.set_slot(S_ICMPOP, cc ^ 1)
        v.etiqueta("ic_cc_" + nombre + "_no")
    # bloque lea+cmov
    v.set_slot(S_HK, 0)
    v.etiqueta("ic_e_bloque")
    _cmp_slots(v, S_HK, S_HT4); v.salto("JAE", "ic_e_fin")
    _tabla_carga(v, CAND_OFF, S_HK, 24, 0, S_IT2)
    _tabla_carga(v, CAND_OFF, S_HK, 24, 8, S_IT3)
    _tabla_carga(v, CAND_OFF, S_HK, 24, 16, S_J)
    info_de(v, S_IT3, S_DCODE, S_DEXT)
    _cmp_val(v, S_IT2, 0); v.salto("JEQ", "ic_e_mov")
    _cmp_val(v, S_IT2, 1); v.salto("JEQ", "ic_e_addreg")
    # lea rax,[dst+disp]
    v.load_slot(1, S_DEXT).addi(1, 0x48).call("e8").e8c(0x8D)
    _cmp_val(v, S_J, 0); v.salto("JNE", "ic_e_disp_nz")
    _cmp_val(v, S_DCODE, 5); v.salto("JEQ", "ic_e_disp8")
    v.load_slot(1, S_DCODE).cmpi(1, 4); v.salto("JEQ", "ic_e_disp_sib")
    v.load_slot(1, S_DCODE).call("e8").jmp("ic_e_cmov")
    v.etiqueta("ic_e_disp_sib")
    v.e8c(4).e8c(0x24).jmp("ic_e_cmov")
    v.etiqueta("ic_e_disp_nz")
    _cmp_val(v, S_J, 128); v.salto("JB", "ic_e_disp8")
    _cmp_val(v, S_J, (1 << 64) - 128); v.salto("JAE", "ic_e_disp8")
    # disp32: mod 0x80
    v.load_slot(1, S_DCODE).cmpi(1, 4); v.salto("JEQ", "ic_e_d32_sib")
    v.load_slot(1, S_DCODE).addi(1, 0x80).call("e8")
    v.jmp("ic_e_d32_val")
    v.etiqueta("ic_e_d32_sib")
    v.e8c(0x84).e8c(0x24)
    v.etiqueta("ic_e_d32_val")
    v.load_slot(1, S_J).call("e32").jmp("ic_e_cmov")
    v.etiqueta("ic_e_disp8")
    v.load_slot(1, S_DCODE).cmpi(1, 4); v.salto("JEQ", "ic_e_d8_sib")
    v.load_slot(1, S_DCODE).addi(1, 0x40).call("e8")
    v.jmp("ic_e_d8_val")
    v.etiqueta("ic_e_d8_sib")
    v.e8c(0x44).e8c(0x24)
    v.etiqueta("ic_e_d8_val")
    v.load_slot(1, S_J).const(7, 255).n("AND", 1, 7)
    v.call("e8").jmp("ic_e_cmov")
    v.etiqueta("ic_e_addreg")
    # lea rax,[dst+src]
    info_de(v, S_J, S_SCODE, S_SEXT)
    v.load_slot(1, S_SEXT).const(7, 1).n("SHL", 1, 7)
    v.load_slot(5, S_DEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
    v.e8c(0x8D)
    _cmp_val(v, S_DCODE, 5); v.salto("JEQ", "ic_e_ar_mod40")
    v.e8c(4).jmp("ic_e_ar_sib")
    v.etiqueta("ic_e_ar_mod40")
    v.e8c(0x44)
    v.etiqueta("ic_e_ar_sib")
    v.load_slot(1, S_SCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_DCODE).n("OR", 1, 5).call("e8")
    _cmp_val(v, S_DCODE, 5); v.salto("JNE", "ic_e_cmov")
    v.e8c(0).jmp("ic_e_cmov")
    v.etiqueta("ic_e_mov")
    info_de(v, S_J, S_SCODE, S_SEXT)
    v.load_slot(1, S_DEXT).const(7, 2).n("SHL", 1, 7)
    v.load_slot(5, S_SEXT).n("OR", 1, 5).addi(1, 0x48).call("e8")
    v.e8c(0x0F)
    v.load_slot(1, S_ICMPOP).subi(1, 0x40).call("e8")
    v.load_slot(1, S_DCODE).const(7, 3).n("SHL", 1, 7)
    v.load_slot(5, S_SCODE).n("OR", 1, 5).addi(1, 0xC0).call("e8")
    v.jmp("ic_e_sig")
    v.etiqueta("ic_e_cmov")
    # cmov cc dst,rax
    v.load_slot(1, S_DEXT).const(7, 2).n("SHL", 1, 7)
    v.addi(1, 0x48).call("e8").e8c(0x0F)
    v.load_slot(1, S_ICMPOP).subi(1, 0x40).call("e8")
    v.load_slot(1, S_DCODE).const(7, 3).n("SHL", 1, 7)
    v.addi(1, 0xC0).call("e8")
    v.etiqueta("ic_e_sig")
    v.inc_slot(S_HK).jmp("ic_e_bloque")
    v.etiqueta("ic_e_fin")
    v.load_slot(1, S_IBLOQUE).subi(1, 1).store_slot(S_I, 1)
    v.const(1, 1).n("RET")
    v.etiqueta("ic_no").const(1, 0).n("RET")

# v10: FORMA=1/2 dentro de voidc-en-void. La validacion (llaves,
# huella, minimo privilegio, valores) corre en signos; las plantillas
# x86 de caza/datos/revoca viven en el grafo y void parchea N, reps,
# umbral y huella al emitir. La partera ya no compila nada en runtime.
def _f12_valores(n, reps, umbral):
    col = ((n + 63) // 64) * 64
    scan = ((n + 31) // 32) * 32
    return dict(n=n, reps=reps, umbral=umbral, col=col, scan=scan,
                **{"2col": 2 * col, "n303": n - 303})

def _f12_recon(base, sitios, vals):
    out = bytearray(base)
    for off, ancho, kind in sitios:
        out[off:off + ancho] = vals[kind].to_bytes(ancho, "little")
    return bytes(out)

def _f12_plantillas():
    import struct as _s
    grande = voidc.codegen(10000000, 20, 80, False)
    s_grande = [(94, 4, "2col"), (127, 4, "col"), (217, 4, "n303"),
                (234, 4, "n303"), (241, 4, "umbral"), (257, 4, "reps"),
                (341, 4, "scan"), (545, 4, "reps"), (575, 1, "umbral"),
                (622, 4, "n")]
    for n, reps, umb in ((10000000, 20, 80), (1234567, 3, 0),
                         (304, 1, 100)):
        assert _f12_recon(grande, s_grande, _f12_valores(n, reps, umb)) \
            == voidc.codegen(n, reps, umb, False), (n, reps, umb)
    chica = voidc.codegen(200, 20, 80, False)
    s_chica = [(94, 4, "2col"), (127, 4, "col"), (196, 4, "n"),
               (207, 4, "umbral"), (223, 4, "reps"), (307, 4, "scan"),
               (511, 4, "reps"), (541, 1, "umbral"), (588, 4, "n")]
    for n, reps, umb in ((200, 20, 80), (1, 1, 0), (303, 7, 100)):
        assert _f12_recon(chica, s_chica, _f12_valores(n, reps, umb)) \
            == voidc.codegen(n, reps, umb, False), (n, reps, umb)
    datos = voidc.codegen(0, 1, 80, True)
    s_datos = [(263, 4, "umbral"), (279, 4, "reps"), (748, 4, "reps"),
               (768, 1, "umbral")]
    for reps, umb in ((1, 80), (999, 0), (2, 100)):
        vals = dict(reps=reps, umbral=umb)
        assert _f12_recon(datos, s_datos, vals) \
            == voidc.codegen(0, reps, umb, True), (reps, umb)
    huella0 = 1168074219
    token0 = ("⍰" + str(huella0)).encode("utf-8") + b"\0"
    revoca = voidc.codegen_iam(80, huella0)[:-len(token0)]
    s_revoca = [(184, 1, "umbral"), (314, 4, "huella"),
                (451, 4, "huella"), (617, 4, "huella")]
    for umb, huella in ((80, huella0), (0, 1), (100, 4294967295)):
        vals = dict(umbral=umb, huella=huella)
        token = ("⍰" + str(huella)).encode("utf-8") + b"\0"
        assert _f12_recon(revoca, s_revoca, vals) + token \
            == voidc.codegen_iam(umb, huella), (umb, huella)
    return ((grande, s_grande), (chica, s_chica),
            (datos, s_datos), (revoca, s_revoca))

def sub_forma12(v):
    grande, chica, datos, revoca = _f12_plantillas()
    slots = dict(n=S_F_N, reps=S_F_REPS, umbral=S_F_UMBRAL,
                 huella=S_F_HUELLA, col=S_F_COL, scan=S_F_SCAN)

    def valor(kind):
        if kind == "2col":
            v.load_slot(1, S_F_COL).n("ADD", 1, 1)
        elif kind == "n303":
            v.load_slot(1, S_F_N).subi(1, 303)
        else:
            v.load_slot(1, slots[kind])

    def emite(plantilla):
        base, sitios = plantilla
        pos = 0
        for off, ancho, kind in sitios:
            v.plantilla(base[pos:off])
            valor(kind)
            v.call("e32" if ancho == 4 else "e8")
            pos = off + ancho
        v.plantilla(base[pos:])

    def presente(nombre):
        bit_mask(v, O[nombre])

    def exige(nombre):
        presente(nombre); v.jz(1, "error_exit")

    def prohibe(nombre):
        presente(nombre); v.jnz(1, "error_exit")

    def mascara_ok(mascara, requerido):
        # requerido: (mask & mascara) == mascara
        # permitido: (mask & mascara) == mask
        v.load_slot(1, S_MASK).const(7, mascara).n("AND", 1, 7)
        if requerido:
            v.cmpi(1, mascara)
        else:
            v.load_slot(5, S_MASK).n("CMP", 1, 5)
        v.salto("JNE", "error_exit")

    def fnv_varint(slot):
        loop = v.nueva("f12_vl"); sinbit = v.nueva("f12_vb")
        v.copy_slot(S_F_T2, slot)
        v.etiqueta(loop)
        v.load_slot(6, S_F_T2).const(7, 127).n("AND", 6, 7)
        v.load_slot(1, S_F_T2).const(7, 7).n("SHR", 1, 7)
        v.store_slot(S_F_T2, 1).jz(1, sinbit)
        v.addi(6, 128)
        v.etiqueta(sinbit)
        fnv_byte(v, 6)
        v.load_slot(1, S_F_T2).jnz(1, loop)

    v.etiqueta("forma12")
    # extraccion + duplicados + op conocida
    for slot in (S_F_N, S_F_REPS, S_F_UMBRAL, S_F_PRES, S_F_HUELLA,
                 S_F_SEEN):
        v.set_slot(slot, 0)
    v.set_slot(S_I, 0)
    v.etiqueta("f12_xl")
    v.load_slot(1, S_I).load_slot(5, S_NN).n("CMP", 1, 5)
    v.salto("JAE", "f12_xfin")
    v.nodo_campo(1, S_I, 0).store_slot(S_OP, 1)
    v.nodo_campo(1, S_I, 8).store_slot(S_A, 1)
    v.nodo_campo(1, S_I, 16).store_slot(S_B, 1)
    v.load_slot(1, S_OP).cmpi(1, 1).salto("JB", "error_exit")
    v.cmpi(1, 58).salto("JAE", "error_exit")
    # v121 canonico plantilla: b=0 en todo nodo,
    # a=0 en declaracion de presencia y huella
    # solo al final.
    v.load_slot(1, S_B).jnz(1, "error_exit")
    sigue = v.nueva("f12_pres_ok")
    v.const(1, _mascara((
        "FLUJO_CAZA", "LLAVE_RED_LEER", "SIN_DISCO",
        "ARENA", "EFECTO_DISCO", "EFECTO_RED_ENVIAR",
        "SIN_RED_ENVIAR", "LLAVE_DISCO_LEER",
        "FUENTE_ARCHIVO", "ACCION_REVOCA_SIM",
        "LLAVE_SESION_REVOCAR", "HUMANO_APRUEBA",
        "SOMBRA", "REGISTRO")))
    v.load_slot(7, S_OP).n("SHR", 1, 7)
    v.const(7, 1).n("AND", 1, 7).jz(1, sigue)
    v.load_slot(1, S_A).jnz(1, "error_exit")
    v.etiqueta(sigue)
    sigue = v.nueva("f12_hu_ok")
    v.load_slot(1, S_OP).cmpi(1, O["HUELLA"])
    v.salto("JNE", sigue)
    v.load_slot(1, S_I).addi(1, 1)
    v.load_slot(5, S_NN).n("CMP", 1, 5)
    v.salto("JNE", "error_exit")
    v.etiqueta(sigue)
    v.const(1, 1).load_slot(7, S_OP).n("SHL", 1, 7)
    v.load_slot(5, S_F_SEEN).n("AND", 5, 1).jnz(5, "error_exit")
    v.load_slot(5, S_F_SEEN).n("OR", 5, 1).store_slot(S_F_SEEN, 5)
    for nombre, slot in (("FORMA", S_F_FORMA), ("N", S_F_N),
                         ("REPS", S_F_REPS),
                         ("PRUEBA_RIESGO", S_F_UMBRAL),
                         ("PRESUPUESTO_MS", S_F_PRES),
                         ("HUELLA", S_F_HUELLA)):
        sigue = v.nueva("f12_px")
        v.load_slot(1, S_OP).cmpi(1, O[nombre]).salto("JNE", sigue)
        v.copy_slot(slot, S_A)
        v.etiqueta(sigue)
    v.inc_slot(S_I).jmp("f12_xl")
    v.etiqueta("f12_xfin")
    # huella: re-codifica el grafo sin el nodo huella y compara
    presente("HUELLA"); v.jz(1, "f12_sinhuella")
    v.set_slot(S_FNV, 2166136261)
    v.const(6, 0xA7); fnv_byte(v, 6)
    v.const(6, 0x02); fnv_byte(v, 6)
    v.load_slot(1, S_NN).subi(1, 1).store_slot(S_F_CNT, 1)
    fnv_varint(S_F_CNT)
    v.set_slot(S_I, 0)
    v.etiqueta("f12_hl")
    v.load_slot(1, S_I).load_slot(5, S_NN).n("CMP", 1, 5)
    v.salto("JAE", "f12_hfin")
    v.nodo_campo(1, S_I, 0).store_slot(S_OP, 1)
    v.nodo_campo(1, S_I, 8).store_slot(S_A, 1)
    v.nodo_campo(1, S_I, 16).store_slot(S_B, 1)
    v.load_slot(1, S_OP).cmpi(1, O["HUELLA"]).salto("JEQ", "f12_hsig")
    fnv_varint(S_OP); fnv_varint(S_A); fnv_varint(S_B)
    v.etiqueta("f12_hsig")
    v.inc_slot(S_I).jmp("f12_hl")
    v.etiqueta("f12_hfin")
    v.load_slot(1, S_FNV).load_slot(5, S_F_HUELLA).n("CMP", 1, 5)
    v.salto("JNE", "error_exit")
    v.etiqueta("f12_sinhuella")
    # prohibiciones duras
    presente("SIN_DISCO"); v.jz(1, "f12_sd_ok")
    prohibe("EFECTO_DISCO")
    v.etiqueta("f12_sd_ok")
    presente("SIN_RED_ENVIAR"); v.jz(1, "f12_sr_ok")
    prohibe("EFECTO_RED_ENVIAR")
    v.etiqueta("f12_sr_ok")
    # accion revoca (FORMA=2)
    presente("ACCION_REVOCA_SIM"); v.jz(1, "f12_caza")
    exige("HUMANO_APRUEBA"); exige("LLAVE_SESION_REVOCAR")
    exige("HUELLA")
    permitidos = _mascara(("ACCION_REVOCA_SIM", "LLAVE_SESION_REVOCAR",
                           "HUMANO_APRUEBA", "SOMBRA", "REGISTRO",
                           "FORMA", "LLAVE_DISCO_LEER", "SIN_RED_ENVIAR",
                           "ARENA", "PRESUPUESTO_MS", "PRUEBA_RIESGO",
                           "FUENTE_ARCHIVO", "REPS", "HUELLA"))
    mascara_ok(permitidos, False)
    requeridos = _mascara(("FORMA", "SOMBRA", "REGISTRO",
                           "LLAVE_DISCO_LEER", "SIN_RED_ENVIAR", "ARENA",
                           "PRESUPUESTO_MS", "PRUEBA_RIESGO",
                           "FUENTE_ARCHIVO", "REPS"))
    mascara_ok(requeridos, True)
    v.load_slot(1, S_F_FORMA).cmpi(1, 2).salto("JNE", "error_exit")
    v.load_slot(1, S_F_REPS).cmpi(1, 1).salto("JNE", "error_exit")
    v.load_slot(1, S_F_UMBRAL).cmpi(1, 101).salto("JAE", "error_exit")
    v.load_slot(1, S_F_PRES).jz(1, "error_exit")
    cabecera_elf(v)
    emite(revoca)
    # token de aprobacion: signo humano + huella decimal + NUL
    v.plantilla("⍰".encode("utf-8"))
    v.copy_slot(S_F_T1, S_F_HUELLA).set_slot(S_F_CNT, 0)
    v.etiqueta("f12_tok_l")
    v.load_slot(1, S_F_T1).const(7, 10).n("MOD", 1, 7).addi(1, 48)
    v.mov(5, 0).addi(5, 4000)
    v.load_slot(6, S_F_CNT).n("ADD", 5, 6).n("STORE8", 5, 1)
    v.inc_slot(S_F_CNT)
    v.load_slot(1, S_F_T1).const(7, 10).n("DIV", 1, 7)
    v.store_slot(S_F_T1, 1).jnz(1, "f12_tok_l")
    v.copy_slot(S_F_T2, S_F_CNT)
    v.etiqueta("f12_tok_e")
    v.load_slot(1, S_F_T2).subi(1, 1).store_slot(S_F_T2, 1)
    v.mov(5, 0).addi(5, 4000).n("ADD", 5, 1).n("LOAD8", 1, 5)
    v.call("e8")
    v.load_slot(1, S_F_T2).jnz(1, "f12_tok_e")
    v.e8c(0)
    v.jmp("f12_fin")
    # flujo caza (FORMA=1, o 2 sin accion: igual que la partera)
    v.etiqueta("f12_caza")
    iam = _mascara(("ACCION_REVOCA_SIM", "LLAVE_SESION_REVOCAR",
                    "HUMANO_APRUEBA", "SOMBRA", "REGISTRO"))
    v.load_slot(1, S_MASK).const(7, iam).n("AND", 1, 7)
    v.jnz(1, "error_exit")
    # v121: caza cerrada a ops 1..15; un nodo
    # general ahi se ignoraba entero.
    mascara_ok((1 << 16) - 2, False)
    requeridos = _mascara(("FORMA", "FLUJO_CAZA", "ARENA",
                           "PRESUPUESTO_MS", "PRUEBA_RIESGO", "REPS"))
    mascara_ok(requeridos, True)
    v.load_slot(1, S_F_UMBRAL).cmpi(1, 101).salto("JAE", "error_exit")
    v.load_slot(1, S_F_PRES).jz(1, "error_exit")
    v.load_slot(1, S_F_REPS).jz(1, "error_exit")
    v.cmpi(1, 1 << 31).salto("JAE", "error_exit")
    presente("FUENTE_ARCHIVO"); v.jz(1, "f12_sinarch")
    exige("LLAVE_DISCO_LEER"); prohibe("SIN_DISCO"); prohibe("N")
    cabecera_elf(v)
    emite(datos)
    v.jmp("f12_fin")
    v.etiqueta("f12_sinarch")
    exige("N"); prohibe("LLAVE_DISCO_LEER")
    v.load_slot(1, S_F_N).jz(1, "error_exit")
    v.cmpi(1, 1 << 30).salto("JAE", "error_exit")
    v.load_slot(1, S_F_N).addi(1, 63)
    v.const(7, 6).n("SHR", 1, 7).const(7, 6).n("SHL", 1, 7)
    v.store_slot(S_F_COL, 1)
    v.load_slot(1, S_F_N).addi(1, 31)
    v.const(7, 5).n("SHR", 1, 7).const(7, 5).n("SHL", 1, 7)
    v.store_slot(S_F_SCAN, 1)
    cabecera_elf(v)
    v.load_slot(1, S_F_N).cmpi(1, 304).salto("JB", "f12_chica")
    emite(grande)
    v.jmp("f12_fin")
    v.etiqueta("f12_chica")
    emite(chica)
    # fin: parcha tamano ELF, recibo, escribe in-place, sale 0
    v.etiqueta("f12_fin")
    for off in (96, 104):
        v.mov(5, 0).addi(5, CODE_OFF + off)
        v.load_slot(6, S_CLEN).n("STORE64", 5, 6)
    v.load_slot(1, S_NN).n("PRINT", 1)
    v.load_slot(1, S_CLEN).n("PRINT", 1)
    v.mov(1, 0).addi(1, CODE_OFF)
    v.load_slot(2, S_CLEN)
    v.n("WRITEFILE", 1, 2)
    v.const(1, 0).n("EXIT", 1)


def construye():
    v = V()
    main_parse(v)
    main_verifica(v)
    main_codegen(v)
    sub_forma12(v)
    sub_e8(v); sub_eN(v, "e32", 4); sub_eN(v, "e64", 8)
    sub_varint(v); sub_buscar(v); sub_fixup(v); sub_reginfo(v)
    sub_rr(v, "rr", False); sub_rr(v, "rr_mul", True)
    sub_mem(v); sub_memx(v); sub_mov_x86(v); sub_vec(v); sub_ancho(v)
    sub_emite_const(v); sub_muere(v); sub_magia(v); sub_fusion(v)
    sub_buscar_idx(v); sub_hoist_cabeza(v); sub_hoist_uso(v)
    sub_licm(v); sub_live(v); sub_ifconv(v)
    return v

if __name__ == "__main__":
    v = construye()
    destino = os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "ejemplos", "voidc.signos")
    open(destino, "w", encoding="utf-8").write(v.signos() + "\n")
    print("voidc.signos", len(v.nodes) + 1, "nodos -> ejemplos/voidc.signos")
