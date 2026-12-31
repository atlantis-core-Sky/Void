#!/usr/bin/env python3
# Autor del conversor signos->grafo escrito EN void (FORMA=3).
# Herramienta de autoria con macros: escribe el grafo de signos
# ejemplos/signos.signos. La logica (parseo UTF-8 de signos IA,
# numeros u64, varints VOID2) corre en el binario void, no aqui.
# Con esto la conversion de signos deja de vivir en la partera:
# signos.signos -> [binario signos] -> grafo .void -> [voidc-auto]
# -> ELF, sin que ningun idioma humano toque el camino.
# v121 texto canonico total: una linea, un LF
# final opcional, sin espacios, numero decimal
# sin cero a la izquierda, omision exacta de
# a_signos (a=b=0 solo signo, b=0 solo a, b>0
# a:b con a explicito) y UTF-8 minimo (sin
# sobre-largo de signo ASCII/2 bytes). Otra
# escritura del mismo grafo no convierte.
# Sin emojis en codigo.
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import voidc, hace_voidc
from hace_voidc import (V, S_IN, S_INLEN, S_POS, S_NN, S_OP, S_A, S_B,
                        S_T1, S_T2, S_T3, S_T4)
O = voidc.OPS

ARENA_TAM = 16777216
NODES_OFF = 65536        # nodo = 24 bytes (op,a,b), cap 200000
OUT_OFF = 8388608        # grafo VOID2 de salida
S_OLEN = S_T1            # bytes escritos en salida
S_CP = S_T2              # codepoint del signo actual
S_CNT = S_T3             # digitos leidos en numero actual
S_VAL = S_T4             # valor u64 en construccion
S_ACNT = 40             # digitos de A (slot libre)


def byte_actual(v, r):
    # r = byte en POS; exige POS < INLEN (el llamador chequea).
    # Pisa r, 5, 6, 7. Nunca r=0.
    v.load_slot(5, S_IN).load_slot(6, S_POS).n("ADD", 5, 6)
    return v.n("LOAD8", r, 5)


def hay_byte(v, destino_no):
    # Salta a destino_no si POS >= INLEN. Pisa 1, 5, 7.
    v.load_slot(1, S_POS).load_slot(5, S_INLEN).n("CMP", 1, 5)
    return v.salto("JAE", destino_no)


def numero(v, slot_dst, exige):
    # Decimal u64 exacto en slot_dst: pasar de
    # 2^64-1 es error, no envoltura silenciosa
    # (v120: 2^64+25 convertia a 25). Si exige y
    # no hay digito: error. Pisa 1, 5, 6, 7.
    ini, fin = v.nueva("num"), v.nueva("numfin")
    v.set_slot(S_VAL, 0).set_slot(S_CNT, 0)
    v.etiqueta(ini)
    hay_byte(v, fin)
    byte_actual(v, 1)
    v.cmpi(1, 48).salto("JB", fin)
    # byte <= 57 o fin: cmp 58, JB sigue; si no, fin.
    ok = v.nueva("numok")
    v.cmpi(1, 58).salto("JB", ok).jmp(fin)
    v.etiqueta(ok)
    v.subi(1, 48).store_slot(S_CP, 1)     # digito guardado
    # Cero a la izquierda v121: ya hubo digito y
    # el valor sigue en 0 (primer digito fue 0).
    v.load_slot(1, S_CNT).jz(1, ok + "_lz")
    v.load_slot(1, S_VAL).jz(1, "error_exit")
    v.etiqueta(ok + "_lz")
    # Overflow: VAL >= 1844674407370955162 ya no
    # cabe; VAL == 1844674407370955161 solo admite
    # digito <= 5 (2^64-1 = ...161*10+5).
    v.load_slot(1, S_VAL)
    v.cmpi(1, 1844674407370955162)
    v.salto("JAE", "error_exit")
    v.cmpi(1, 1844674407370955161)
    sigue = v.nueva("numsig")
    v.salto("JNE", sigue)
    v.load_slot(5, S_CP).cmpi(5, 6)
    v.salto("JAE", "error_exit")
    v.etiqueta(sigue)
    v.load_slot(1, S_VAL).const(7, 10).n("MUL", 1, 7)
    v.load_slot(5, S_CP).n("ADD", 1, 5).store_slot(S_VAL, 1)
    v.inc_slot(S_CNT).inc_slot(S_POS).jmp(ini)
    v.etiqueta(fin)
    if exige:
        v.load_slot(1, S_CNT).jz(1, "error_exit")
    return v.copy_slot(slot_dst, S_VAL)


def decodifica_signo(v):
    # Lee un signo UTF-8 en POS, deja su op en S_OP y avanza POS.
    # ASCII (%, =, <), 2 bytes y 3 bytes; 4 bytes o continuacion
    # rota o signo desconocido: error, archivo intacto.
    hay_byte(v, "error_exit")
    byte_actual(v, 1).store_slot(S_CP, 1)          # b0 provisional
    v.cmpi(1, 128).salto("JB", "sg_ascii")
    v.cmpi(1, 224).salto("JB", "sg_2b")
    v.cmpi(1, 240).salto("JB", "sg_3b")
    v.jmp("error_exit")
    # 2 bytes: cp = ((b0&31)<<6) | (b1&63)
    v.etiqueta("sg_2b")
    v.load_slot(1, S_POS).addi(1, 1).load_slot(5, S_INLEN)
    v.n("CMP", 1, 5).salto("JAE", "error_exit")
    v.inc_slot(S_POS)
    byte_actual(v, 1)
    v.mov(6, 1).const(7, 192).n("AND", 6, 7).cmpi(6, 128)
    v.salto("JNE", "error_exit")
    v.const(7, 63).n("AND", 1, 7).store_slot(S_CP, 1)
    v.load_slot(1, S_POS).subi(1, 1).store_slot(S_POS, 1)
    byte_actual(v, 1)
    v.const(7, 31).n("AND", 1, 7).const(7, 6).n("SHL", 1, 7)
    v.load_slot(5, S_CP).n("OR", 1, 5).store_slot(S_CP, 1)
    v.load_slot(1, S_POS).addi(1, 2).store_slot(S_POS, 1)
    # UTF-8 minimo v121: 2 bytes solo pa' cp>=128
    # (C0/C1 sobre-largo de ASCII no convierte).
    v.load_slot(1, S_CP).cmpi(1, 128)
    v.salto("JB", "error_exit")
    v.jmp("sg_busca")
    # 3 bytes: cp = ((b0&15)<<12) | ((b1&63)<<6) | (b2&63)
    v.etiqueta("sg_3b")
    v.load_slot(1, S_POS).addi(1, 2).load_slot(5, S_INLEN)
    v.n("CMP", 1, 5).salto("JAE", "error_exit")
    v.load_slot(1, S_CP).const(7, 15).n("AND", 1, 7)
    v.const(7, 12).n("SHL", 1, 7).store_slot(S_CP, 1)
    for desp, shift in ((1, 6), (2, 0)):
        v.load_slot(1, S_POS).addi(1, desp).store_slot(S_POS, 1)
        byte_actual(v, 1)
        v.mov(6, 1).const(7, 192).n("AND", 6, 7).cmpi(6, 128)
        v.salto("JNE", "error_exit")
        v.const(7, 63).n("AND", 1, 7)
        if shift:
            v.const(7, shift).n("SHL", 1, 7)
        v.load_slot(5, S_CP).n("OR", 1, 5).store_slot(S_CP, 1)
        v.load_slot(1, S_POS).subi(1, desp).store_slot(S_POS, 1)
    v.load_slot(1, S_POS).addi(1, 3).store_slot(S_POS, 1)
    # UTF-8 minimo v121: 3 bytes solo pa' cp>=2048
    # y fuera de surrogates D800..DFFF.
    v.load_slot(1, S_CP).cmpi(1, 2048)
    v.salto("JB", "error_exit")
    v.cmpi(1, 0xD800).salto("JB", "sg_busca")
    v.cmpi(1, 0xE000).salto("JB", "error_exit")
    v.jmp("sg_busca")
    v.etiqueta("sg_ascii")
    v.inc_slot(S_POS)
    # Busca cp en la tabla de signos; desconocido = error.
    v.etiqueta("sg_busca")
    for op, signo in sorted(voidc.SIGNOS.items()):
        sig = v.nueva("sgn")
        v.load_slot(1, S_CP).cmpi(1, ord(signo)).salto("JNE", sig)
        v.set_slot(S_OP, op).jmp("sg_fin")
        v.etiqueta(sig)
    v.jmp("error_exit")
    v.etiqueta("sg_fin")
    return v


def sub_e8(v):
    # e8: r1=byte -> salida[OLEN++]. Conserva r0,r2,r3,r4.
    v.etiqueta("e8")
    v.load_slot(6, S_OLEN)
    v.cmpi(6, 8000000).salto("JAE", "error_exit")
    v.mov(5, 0).addi(5, OUT_OFF).n("ADD", 5, 6).n("STORE8", 5, 1)
    v.addi(6, 1).store_slot(S_OLEN, 6).n("RET")


def sub_varint_out(v):
    # varint_out: r1=valor -> salida. Pisa 1,3,5,6,7.
    v.etiqueta("varint_out").mov(3, 1)
    v.etiqueta("vo_l")
    v.mov(1, 3).const(7, 127).n("AND", 1, 7)
    v.const(7, 7).n("SHR", 3, 7)
    v.jz(3, "vo_ult")
    v.addi(1, 128).call("e8").jmp("vo_l")
    v.etiqueta("vo_ult").call("e8").n("RET")


def construye():
    v = V()
    v.const(1, ARENA_TAM).n("ALLOC", 0, 1)        # r0 = arena
    v.n("READFILE", 1, 2)                          # argv[1] signos
    v.store_slot(S_IN, 1).store_slot(S_INLEN, 2)
    v.set_slot(S_POS, 0).set_slot(S_NN, 0).set_slot(S_OLEN, 0)
    hay_byte(v, "error_exit")                      # vacio: error
    # Bucle de nodos: signo [A] [:B] (separador signo ...)*
    v.etiqueta("nodo")
    v.load_slot(1, S_NN).cmpi(1, 200000).salto("JAE", "error_exit")
    decodifica_signo(v)
    numero(v, S_A, exige=False)
    v.copy_slot(S_ACNT, S_CNT)
    v.set_slot(S_B, 0)
    hay_byte(v, "sin_colon")
    byte_actual(v, 1).cmpi(1, 58).salto("JNE", "sin_colon")
    # Con colon v121: A explicito y B no cero.
    v.load_slot(1, S_ACNT).jz(1, "error_exit")
    v.inc_slot(S_POS)
    numero(v, S_B, exige=True)
    v.load_slot(1, S_B).jz(1, "error_exit")
    v.jmp("guarda")
    v.etiqueta("sin_colon")
    # Sin colon v121: A explicito solo si no cero
    # (a=b=0 es solo el signo).
    v.load_slot(1, S_ACNT).jz(1, "guarda")
    v.load_slot(1, S_A).jz(1, "error_exit")
    v.etiqueta("guarda")
    v.load_slot(5, S_NN).const(7, 24).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, NODES_OFF).n("ADD", 5, 6)
    v.load_slot(6, S_OP).n("STORE64", 5, 6).addi(5, 8)
    v.load_slot(6, S_A).n("STORE64", 5, 6).addi(5, 8)
    v.load_slot(6, S_B).n("STORE64", 5, 6)
    v.inc_slot(S_NN)
    hay_byte(v, "codifica")                        # EOF: fin bueno
    # Un solo LF final opcional v121; cualquier
    # otro espacio no convierte.
    byte_actual(v, 1).cmpi(1, 10).salto("JNE", "separador")
    v.inc_slot(S_POS)
    hay_byte(v, "codifica")
    v.jmp("error_exit")
    v.etiqueta("separador")
    byte_actual(v, 1).cmpi(1, 0xC2).salto("JNE", "error_exit")
    v.inc_slot(S_POS)
    hay_byte(v, "error_exit")
    byte_actual(v, 1).cmpi(1, 0xB7).salto("JNE", "error_exit")
    v.inc_slot(S_POS)
    hay_byte(v, "error_exit")                      # separador final
    v.jmp("nodo")
    # Codifica VOID2: magia a7 02 + varint NN + nodos varint.
    v.etiqueta("codifica")
    v.e8c(0xA7).e8c(0x02)
    v.load_slot(1, S_NN).call("varint_out")
    v.set_slot(S_POS, 0)                           # reusa POS de indice
    v.etiqueta("cod_l")
    v.load_slot(1, S_POS).load_slot(5, S_NN).n("CMP", 1, 5)
    v.salto("JAE", "escribe")
    for campo in (0, 8, 16):
        v.load_slot(5, S_POS).const(7, 24).n("MUL", 5, 7)
        v.mov(6, 0).addi(6, NODES_OFF + campo).n("ADD", 5, 6)
        v.n("LOAD64", 1, 5).call("varint_out")
    v.inc_slot(S_POS).jmp("cod_l")
    v.etiqueta("escribe")
    v.mov(1, 0).addi(1, OUT_OFF).load_slot(2, S_OLEN)
    v.n("WRITEFILE", 1, 2)                         # in-place
    v.load_slot(1, S_NN).n("PRINT", 1)             # nodos convertidos
    v.const(1, 0).n("EXIT", 1)
    v.etiqueta("error_exit")
    v.const(1, 9).n("EXIT", 1)
    sub_e8(v)
    sub_varint_out(v)
    return v


if __name__ == "__main__":
    v = construye()
    destino = os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "ejemplos", "signos.signos")
    open(destino, "w", encoding="utf-8").write(v.signos() + "\n")
    print("signos.signos", len(v.nodes) + 1, "nodos -> ejemplos/signos.signos")
