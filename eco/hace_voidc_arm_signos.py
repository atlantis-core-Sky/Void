#!/usr/bin/env python3
# void v95: autocompilado ARM RED6=82 servidor
# ::1 con LLAVE_RED6=83 (solo escucha/acepta/lee/
# escribe/cierra/puerto/apaga/suelta, plantillas
# del oraculo gen0, SIN_RED_ENVIAR lo prohibe,
# sin llave no compila);
# void v90: autocompilado ARM EXTERNA6 IPv6
# (llave 80/81, recibo VOIDEXT2 96 B);
# v81 autocompilado ARM EXTERNA
# (v80 x86, v79 ANCHO NEON, v78 VEC/HILO/TIEMPO).
# eco/voidc-arm.signos es un compilador escrito EN
# void FORMA=3 (builder V de src/hace_voidc.py, solo
# macros de autoria en Python): corre en ARM64, lee
# el grafo VOID2 de argv[1] con READFILE, valida
# magia, varints canonicos, huella FNV-1a 32 y
# llaves, emite ELF64 ARM64 determinista en buffer
# y solo al final lo escribe in-place con WRITEFILE
# sobre el mismo argv[1], como voidc x86. Rechazo:
# exit 9, stdout vacio y el archivo queda intacto
# (nada se escribe antes de validar y emitir todo).
# Subconjunto: nucleo escalar 21..56
# (CONST..WRITEFILE), indexadas 58..62, VEC=63
# NEON sin llave (computo puro), HILO=64 con
# LLAVE_HILO (LANZA/ESPERA/SALIDA/atomicos/
# futex/barrera, EXIT y caida exit_group),
# RED=67 con LLAVE_RED, TIEMPO=69 con
# LLAVE_TIEMPO y ARCHIVO=71 con llaves leer/
# escribir separadas, mas declaraciones REGISTRO/
# ARENA/SIN_DISCO/SIN_RED_ENVIAR/PRESUPUESTO_MS/
# HUMANO_APRUEBA/LLAVE_DISCO_LEER/ESCRIBIR/
# LLAVE_HILO/LLAVE_TIEMPO, mas ANCHO=66 NEON
# sin llave (64 B en 4 q por registro ancho,
# mitad baja = vec, DETECTA=1 siempre y
# obligatorio antes del primer nodo ancho
# no-DETECTA, UPPER ceroa bytes 16..63;
# semantica y mezcla VEC/ANCHO en el oraculo),
# mas EXTERNA=74 con LLAVE_EXTERNA=75, misma
# semantica v80 x86: exactamente una llave
# validada (destino IPv4:puerto, caducidad, id),
# destino/cad/id/huella como inmediatos
# movz/movk fijos parcheados desde la llave al
# emitir la plantilla del oraculo, chequeo de
# caducidad/revocacion fail-closed antes de
# conectar/leer/escribir, recibo 64 B y
# SIN_RED_ENVIAR/SIN_DISCO la prohiben, mas
# AZAR=76 v85 con llave 77 separada y SIN_AZAR=78
# que lo prohibe: getrandom(buf,largo,0) 278,
# flags clavados, bytes o -errno en a, misma
# semantica x86; sin llave no compila.
# El autocompilado ya cubre todo lo que gen0
# compila en ARM.
# La emision espeja byte a byte al oraculo de
# eco/hace_voidc_arm.py pa' el subconjunto (prologo
# argv solo con efecto disco, registros void en
# x19..x26, plantillas PRINT/READFILE/WRITEFILE de
# ese oraculo, caida exit 0, cabecera ELF 120 B),
# asi gen0=voidc-arm64 compila este grafo a gen1 y
# gen1 compilando el mismo grafo da gen2 == gen1.
# Limites: entrada <= 2 MiB, nodos <= 99999
# (limite comun de todas las cadenas),
# salida <= 524416 palabras; pasarse es exit 9 sin
# tocar el archivo. Sin emojis en codigo.
import hashlib, os, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc, hace_voidc, hace_voidc_arm as hv
O = voidc.OPS

# Layout de la arena (mmap 16 MiB, r0 = base).
# Slots de 8 B al inicio; nodos de 24 B (op,a,b);
# etiquetas de 16 B (id,posicion en palabras);
# fixups de 24 B (posicion,kind,etiqueta); salida
# ELF entero despues de la cabecera de 120 B.
ARENA_TAM = 16777216
MAXN = 99999  # limite comun de nodos (todas las cadenas)
IN_CAP = 2097152  # v184: igual WASM ENTRADA_MAX
OUT_CAP = 524416            # palabras de 4 B
NODES_OFF = 65536
LABELS_OFF = NODES_OFF + MAXN * 24
FIX_OFF = LABELS_OFF + MAXN * 16
CODE_OFF = FIX_OFF + MAXN * 24
assert CODE_OFF + OUT_CAP * 4 <= ARENA_TAM
CABECERA = 120
BASE_VADDR = 0x400000

(S_IN, S_INLEN, S_POS, S_NN, S_PAC, S_PAL, S_I,
 S_OP, S_A, S_B, S_MASK, S_HUELLA, S_FNV, S_T1,
 S_T2, S_VRES, S_VSHIFT, S_VCNT, S_LABC, S_FIXC,
 S_OUTPOS, S_PRINTPOS, S_XA, S_XB, S_SID, S_SRES,
 S_FWORD, S_FKIND, S_FLAB, S_CREG, S_CVAL, S_CIDX,
 S_CCHUNK, S_CFIRST, S_BASE, S_COND, S_TOTAL,
 S_DESP, S_DEST, S_FPOS, S_EFECTOS, S_SUB,
 S_RS0, S_RS1, S_RS2, S_RS3, S_IXB, S_IXI,
 S_IXS, S_IXD, S_VA, S_VA1, S_VS, S_VS1, S_XS,
 S_VSUB, S_VECMEM, S_VA2, S_VA3, S_VS2, S_VS3,
 S_VSCR, S_EXT_A, S_EXT_B, S_EXT6_HI, S_EXT6_LO,
 S_EXT6_META_A, S_EXT6_META_B, S_BANDERA) = \
    [i * 8 for i in range(69)]

# v121: PRESUPUESTO=6 fuera de FORMA=3;
# declaracion de presencia a=b=0 y b ignorado
# = 0, como x86/gen0.
DECL = (4, 5, 12, 14, 18, 20, 57, 65, 68, 70,
        72, 73, 75, 77, 78, 80, 81, 83)
DECL_PRESENCIA = tuple(op for op in DECL
                       if op not in (75, 80, 81))
B_IGNORADO = (34, 37, 38, 39, 40, 41, 42, 43, 49,
              50, 51, 52, 53, 54)
SALTO_A = hv.SALTO_A
ALU = {23: 0x8B000000, 24: 0xCB000000,
       25: 0x9B007C00, 28: 0x8A000000,
       29: 0xAA000000, 30: 0xCA000000,
       31: 0x9AC02000, 32: 0x9AC02400}


class W(hace_voidc.V):
    # Builder V: nodos FORMA=3 con REGISTRO, ARENA y
    # llaves disco leer/escribir ya declaradas. Los
    # metodos de abajo son macros: cada uno escribe
    # nodos void; la logica corre en el grafo.
    pass


def emite_palabra(v, palabra):
    v.const(1, palabra).call("emite")
    return v


def emite_campos(v, base, campos=()):
    # r1 = base | campos (slot << corr); emite.
    # Conserva r2,r3,r4 (emite tambien).
    v.const(1, base)
    for slot, corr in campos:
        v.load_slot(5, slot)
        if corr:
            v.const(7, corr).n("SHL", 5, 7)
        v.n("OR", 1, 5)
    v.call("emite")
    return v



def emite_plantilla(v, plantilla):
    # Piezas del oraculo: entero = palabra fija;
    # tupla (base, campo, corr) con xa/xb/rs en
    # corr, o (base, ((campo, corr), ...)) VEC/
    # ANCHO con va..va3/vs..vs3/xa/xs/vscr, o
    # ("k", reg, fuente, trozo) EXTERNA: movz/movk
    # fijo del trozo de la llave guardada en
    # S_EXT_A/S_EXT_B/S_HUELLA (cad/id salen de
    # S_EXT_B), parcheado aqui en signos.
    slots = {"xa": S_XA, "xb": S_XB,
             "rs0": S_RS0, "rs1": S_RS1,
             "rs2": S_RS2, "rs3": S_RS3,
             "va": S_VA, "va1": S_VA1,
             "va2": S_VA2, "va3": S_VA3,
             "vs": S_VS, "vs1": S_VS1,
             "vs2": S_VS2, "vs3": S_VS3,
             "xs": S_XS, "vscr": S_VSCR}
    for pieza in plantilla:
        if isinstance(pieza, tuple) \
                and pieza[0] == "k":
            _, reg_k, fuente, trozo = pieza
            slots_k = {"destino": S_EXT_A,
                       "hi6": S_EXT6_HI,
                       "lo6": S_EXT6_LO,
                       "meta6a": S_EXT6_META_A,
                       "meta6b": S_EXT6_META_B,
                       "id6": S_EXT6_META_B,
                       "puerto6": S_EXT6_META_A}
            if fuente in slots_k:
                v.load_slot(5, slots_k[fuente])
            elif fuente == "huella":
                v.load_slot(5, S_HUELLA)
            elif fuente == "cad6":
                v.load_slot(5, S_EXT6_META_A)
                v.const(7, 16).n("SHR", 5, 7)
            else:
                v.load_slot(5, S_EXT_B)
                if fuente == "cad":
                    v.const(7, 0xFFFFFFFF)
                    v.n("AND", 5, 7)
                elif fuente == "id":
                    v.const(7, 32).n("SHR", 5, 7)
            if trozo:
                v.const(7, 16 * trozo).n("SHR", 5, 7)
            v.const(7, 0xFFFF).n("AND", 5, 7)
            v.const(7, 5).n("SHL", 5, 7)
            base_k = (0xD2800000 if trozo == 0
                      else 0xF2800000)
            v.const(1, base_k | (trozo << 21) | reg_k)
            v.n("OR", 1, 5).call("emite")
        elif isinstance(pieza, tuple):
            base, campo = pieza[0], pieza[1]
            if isinstance(campo, tuple):
                emite_campos(v, base, [
                    (slots[c], corr)
                    for c, corr in campo])
            else:
                emite_campos(v, base,
                             [(slots[campo], pieza[2])])
        else:
            emite_palabra(v, pieza)
    return v


def fixup(v, base, kind, reg_etiqueta=None,
          campos=()):
    # Anota (outpos, kind, etiqueta) y emite la
    # palabra base con sus campos; el parcheo al
    # final ORa el desplazamiento. kind 2 = imm19
    # (condicional/cbz), 3 = plantilla PRINT, el
    # resto imm26, como el oraculo.
    v.const(1, base)
    for slot, corr in campos:
        v.load_slot(5, slot)
        if corr:
            v.const(7, corr).n("SHL", 5, 7)
        v.n("OR", 1, 5)
    v.store_slot(S_FWORD, 1)
    v.set_slot(S_FKIND, kind)
    if reg_etiqueta is None:
        v.set_slot(S_FLAB, 0)
    else:
        v.store_slot(S_FLAB, reg_etiqueta)
    v.call("agregar_fixup")
    return v


def bit_presente(v, op):
    # r1 = mask & (1 << op); cero si ausente.
    v.const(1, 1 << op).load_slot(5, S_MASK)
    v.n("AND", 1, 5)
    return v


def exige_llave(v, efecto, llave):
    ok = v.nueva("llave_ok")
    bit_presente(v, efecto).jz(1, ok)
    bit_presente(v, llave).jz(1, "error_exit")
    v.etiqueta(ok)
    return v


def marca_efecto(v, bit):
    v.load_slot(1, S_EFECTOS).const(7, bit)
    v.n("OR", 1, 7).store_slot(S_EFECTOS, 1)
    return v


def efecto_presente(v, bit):
    v.load_slot(1, S_EFECTOS).const(7, bit)
    v.n("AND", 1, 7)
    return v


def fnv_byte(v, reg):
    # S_FNV = (S_FNV ^ reg) * primo, mascara 32.
    v.load_slot(1, S_FNV).n("XOR", 1, reg)
    v.const(7, 16777619).n("MUL", 1, 7)
    v.const(7, 0xFFFFFFFF).n("AND", 1, 7)
    v.store_slot(S_FNV, 1)
    return v


def sub_varint(v):
    # leer_varint canonico como el oraculo: maximo
    # 10 bytes, el decimo <= 1, grupo final no cero
    # salvo un solo byte. Devuelve r1, avanza S_POS.
    # Conserva r2,r3,r4.
    v.etiqueta("leer_varint")
    v.set_slot(S_VRES, 0).set_slot(S_VSHIFT, 0)
    v.set_slot(S_VCNT, 0)
    v.etiqueta("lv_l")
    v.load_slot(5, S_POS).load_slot(6, S_INLEN)
    v.n("CMP", 5, 6).salto("JAE", "error_exit")
    v.load_slot(6, S_IN).n("ADD", 6, 5)
    v.n("LOAD8", 6, 6)              # r6 = byte
    v.addi(5, 1).store_slot(S_POS, 5)
    v.inc_slot(S_VCNT)
    v.load_slot(5, S_VCNT).cmpi(5, 10)
    v.salto("JNE", "lv_norm")
    v.cmpi(6, 2).salto("JAE", "error_exit")
    v.etiqueta("lv_norm")
    v.mov(1, 6).const(7, 127).n("AND", 1, 7)
    v.load_slot(7, S_VSHIFT).n("SHL", 1, 7)
    v.load_slot(5, S_VRES).n("OR", 5, 1)
    v.store_slot(S_VRES, 5)
    v.cmpi(6, 128).salto("JB", "lv_fin")
    v.load_slot(1, S_VSHIFT).addi(1, 7)
    v.store_slot(S_VSHIFT, 1).jmp("lv_l")
    v.etiqueta("lv_fin")
    v.load_slot(5, S_VCNT).cmpi(5, 1)
    v.salto("JEQ", "lv_ret")
    v.jz(6, "error_exit")
    v.etiqueta("lv_ret").load_slot(1, S_VRES)
    v.n("RET")
    return v


def sub_buscar(v):
    # buscar: S_SID -> S_SRES indice o -1. Conserva
    # r2,r3,r4 (los usa con pila).
    v.etiqueta("buscar")
    v.n("PUSH", 2).n("PUSH", 3).n("PUSH", 4)
    v.load_slot(2, S_SID).const(3, 0)
    v.load_slot(4, S_LABC)
    v.etiqueta("bus_l")
    v.n("CMP", 3, 4).salto("JAE", "bus_no")
    v.mov(5, 3).const(7, 16).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, LABELS_OFF).n("ADD", 5, 6)
    v.n("LOAD64", 6, 5)
    v.n("CMP", 6, 2).salto("JEQ", "bus_si")
    v.addi(3, 1).jmp("bus_l")
    v.etiqueta("bus_si").store_slot(S_SRES, 3)
    v.jmp("bus_fin")
    v.etiqueta("bus_no").set_slot(S_SRES, -1)
    v.etiqueta("bus_fin")
    v.n("POP", 4).n("POP", 3).n("POP", 2).n("RET")
    return v


def sub_emite(v):
    # emite: r1 = palabra -> salida[outpos++], en
    # buffer; pasarse de OUT_CAP rechaza antes de
    # escribir el archivo. Conserva r2,r3,r4.
    v.etiqueta("emite")
    v.const(7, 0xFFFFFFFF).n("AND", 1, 7)
    v.load_slot(6, S_OUTPOS).cmpi(6, OUT_CAP)
    v.salto("JAE", "error_exit")
    v.mov(5, 6).const(7, 4).n("MUL", 5, 7)
    v.mov(7, 0).addi(7, CODE_OFF).n("ADD", 5, 7)
    v.n("STORE64", 5, 1)
    v.addi(6, 1).store_slot(S_OUTPOS, 6).n("RET")
    return v


def sub_fixup(v):
    # agregar_fixup: guarda (outpos, S_FKIND,
    # S_FLAB) y emite S_FWORD. Conserva r2,r3,r4.
    v.etiqueta("agregar_fixup")
    v.load_slot(5, S_FIXC).cmpi(5, MAXN)
    v.salto("JAE", "error_exit")
    v.mov(6, 5).const(7, 24).n("MUL", 6, 7)
    v.mov(5, 0).addi(5, FIX_OFF).n("ADD", 6, 5)
    v.load_slot(5, S_OUTPOS).n("STORE64", 6, 5)
    v.addi(6, 8)
    v.load_slot(5, S_FKIND).n("STORE64", 6, 5)
    v.addi(6, 8)
    v.load_slot(5, S_FLAB).n("STORE64", 6, 5)
    v.inc_slot(S_FIXC)
    v.load_slot(1, S_FWORD).call("emite").n("RET")
    return v


def sub_const_reg(v):
    # emite_const_reg: S_CREG registro destino del
    # programa emitido, S_CVAL valor u64; movz/movk
    # por trozos de 16 no cero, movz 0 si cero,
    # como el oraculo. Conserva r2,r3,r4.
    v.etiqueta("emite_const_reg")
    v.load_slot(1, S_CVAL).jnz(1, "ecr_nz")
    v.const(1, 0xD2800000).load_slot(5, S_CREG)
    v.n("OR", 1, 5).call("emite").n("RET")
    v.etiqueta("ecr_nz")
    v.set_slot(S_CFIRST, 1).set_slot(S_CIDX, 0)
    v.etiqueta("ecr_l")
    v.load_slot(5, S_CIDX).cmpi(5, 4)
    v.salto("JAE", "ecr_fin")
    v.load_slot(1, S_CVAL)
    v.load_slot(5, S_CIDX).const(7, 16)
    v.n("MUL", 5, 7).mov(7, 5).n("SHR", 1, 7)
    v.const(7, 0xFFFF).n("AND", 1, 7)
    v.store_slot(S_CCHUNK, 1).jz(1, "ecr_sig")
    v.load_slot(1, S_CFIRST).jz(1, "ecr_movk")
    # set_slot pisa r1: primero la bandera, luego base.
    v.set_slot(S_CFIRST, 0).const(1, 0xD2800000)
    v.jmp("ecr_campos")
    v.etiqueta("ecr_movk").const(1, 0xF2800000)
    v.etiqueta("ecr_campos")
    v.load_slot(5, S_CREG).n("OR", 1, 5)
    v.load_slot(5, S_CCHUNK).const(7, 5)
    v.n("SHL", 5, 7).n("OR", 1, 5)
    v.load_slot(5, S_CIDX).const(7, 21)
    v.n("SHL", 5, 7).n("OR", 1, 5)
    v.call("emite")
    v.etiqueta("ecr_sig").inc_slot(S_CIDX)
    v.jmp("ecr_l")
    v.etiqueta("ecr_fin").n("RET")
    return v


def main_parse(v):
    v.const(1, ARENA_TAM).n("ALLOC", 0, 1)
    v.n("READFILE", 1, 2)
    v.store_slot(S_IN, 1).store_slot(S_INLEN, 2)
    v.set_slot(S_MASK, 0).set_slot(S_LABC, 0)
    v.set_slot(S_FIXC, 0)
    v.load_slot(5, S_INLEN)
    v.cmpi(5, IN_CAP + 1).salto("JAE", "error_exit")
    v.cmpi(5, 2).salto("JB", "error_exit")
    v.load_slot(5, S_IN).n("LOAD8", 6, 5)
    v.cmpi(6, 0xA7).salto("JNE", "error_exit")
    v.addi(5, 1).n("LOAD8", 6, 5)
    v.cmpi(6, 0x02).salto("JNE", "error_exit")
    v.set_slot(S_POS, 2)
    v.call("leer_varint").store_slot(S_NN, 1)
    v.copy_slot(S_PAC, S_POS)
    v.load_slot(1, S_NN).cmpi(1, 3)
    v.salto("JB", "error_exit")
    v.cmpi(1, MAXN + 1).salto("JAE", "error_exit")
    v.set_slot(S_I, 0)
    v.etiqueta("parse_l")
    v.load_slot(1, S_I).load_slot(5, S_NN)
    v.n("CMP", 1, 5).salto("JAE", "parse_fin")
    v.load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5).salto("JNE", "parse_noult")
    v.copy_slot(S_PAL, S_POS)
    v.etiqueta("parse_noult")
    v.call("leer_varint").store_slot(S_OP, 1)
    v.call("leer_varint").store_slot(S_A, 1)
    v.call("leer_varint").store_slot(S_B, 1)
    v.load_slot(5, S_I).const(7, 24).n("MUL", 5, 7)
    v.mov(6, 0).addi(6, NODES_OFF).n("ADD", 5, 6)
    v.load_slot(6, S_OP).n("STORE64", 5, 6)
    v.addi(5, 8)
    v.load_slot(6, S_A).n("STORE64", 5, 6)
    v.addi(5, 8)
    v.load_slot(6, S_B).n("STORE64", 5, 6)
    # Mascara de ops presentes (op < 64; el resto
    # se rechaza en validacion).
    v.load_slot(1, S_OP).cmpi(1, 64)
    v.salto("JAE", "parse_mask_fin")
    v.const(1, 1).load_slot(7, S_OP).n("SHL", 1, 7)
    v.load_slot(5, S_MASK).n("OR", 5, 1)
    v.store_slot(S_MASK, 5)
    v.etiqueta("parse_mask_fin")
    v.inc_slot(S_I).jmp("parse_l")
    v.etiqueta("parse_fin")
    v.load_slot(1, S_POS).load_slot(5, S_INLEN)
    v.n("CMP", 1, 5).salto("JNE", "error_exit")
    return v


def main_huella(v):
    # FORMA=3 al frente, HUELLA al final, FNV-1a 32
    # canonica sobre a7 02 varint(n-1) + bytes
    # crudos de los triples sin el ultimo.
    v.set_slot(S_I, 0).nodo_campo(1, S_I, 0)
    v.cmpi(1, O["FORMA"]).salto("JNE", "error_exit")
    v.nodo_campo(1, S_I, 8).cmpi(1, 3)
    v.salto("JNE", "error_exit")
    v.nodo_campo(1, S_I, 16).jnz(1, "error_exit")
    v.load_slot(1, S_NN).subi(1, 1).store_slot(S_I, 1)
    v.nodo_campo(1, S_I, 0).cmpi(1, O["HUELLA"])
    v.salto("JNE", "error_exit")
    v.nodo_campo(1, S_I, 16).jnz(1, "error_exit")
    v.nodo_campo(1, S_I, 8).store_slot(S_HUELLA, 1)
    v.set_slot(S_FNV, 2166136261)
    v.const(6, 0xA7)
    fnv_byte(v, 6)
    v.const(6, 0x02)
    fnv_byte(v, 6)
    v.load_slot(1, S_NN).subi(1, 1)
    v.store_slot(S_T1, 1)
    v.etiqueta("hu_var")
    v.load_slot(6, S_T1).const(7, 127)
    v.n("AND", 6, 7)
    v.load_slot(1, S_T1).const(7, 7).n("SHR", 1, 7)
    v.store_slot(S_T1, 1).jz(1, "hu_var_fin")
    v.const(7, 128).n("OR", 6, 7)
    fnv_byte(v, 6)
    v.jmp("hu_var")
    v.etiqueta("hu_var_fin")
    fnv_byte(v, 6)
    v.copy_slot(S_T1, S_PAC)
    v.etiqueta("hu_l")
    v.load_slot(1, S_T1).load_slot(5, S_PAL)
    v.n("CMP", 1, 5).salto("JAE", "hu_fin")
    v.load_slot(6, S_IN).n("ADD", 6, 1)
    v.n("LOAD8", 6, 6)
    fnv_byte(v, 6)
    v.inc_slot(S_T1).jmp("hu_l")
    v.etiqueta("hu_fin")
    v.load_slot(1, S_FNV).load_slot(5, S_HUELLA)
    v.n("CMP", 1, 5).salto("JNE", "error_exit")
    return v


def carga_nodo(v):
    # r2 = op, r3 = a, r4 = b del nodo S_I.
    v.nodo_campo(2, S_I, 0)
    v.nodo_campo(3, S_I, 8)
    v.nodo_campo(4, S_I, 16)
    return v


def main_valida(v):
    # Llaves: efecto sin llave no compila; SIN_DISCO
    # prohibe READFILE/WRITEFILE/ARCHIVO/EXTERNA y
    # SIN_RED_ENVIAR prohibe RED/EXTERNA; EXIT
    # presente. S_EFECTOS bits: 1 RED, 2 ARCHIVO
    # cualquiera, 4 ARCHIVO leer, 8 ARCHIVO
    # escribir, 16 llave red, 32 llave archivo
    # leer, 64 llave archivo escribir, 128 HILO,
    # 256 llave hilo, 512 TIEMPO, 1024 llave
    # tiempo, 2048 DETECTA visto, 4096 EXTERNA,
    # 8192 llave externa, 16384 llave azar, 32768
    # efecto azar, 65536 sin azar, 131072
    # EXTERNA6, 262144 llave externa6, 524288
    # llave externa6b, 1048576 RED6, 2097152
    # llave red6 (ops >63 no caben en S_MASK u64).
    v.set_slot(S_EFECTOS, 0)
    exige_llave(v, O["PRINT"], O["REGISTRO"])
    exige_llave(v, O["ALLOC"], O["ARENA"])
    exige_llave(v, O["READFILE"], O["LLAVE_DISCO_LEER"])
    exige_llave(v, O["WRITEFILE"],
                O["LLAVE_DISCO_ESCRIBIR"])
    bit_presente(v, O["EXIT"]).jz(1, "error_exit")
    ok = v.nueva("sindisco_ok")
    bit_presente(v, O["SIN_DISCO"]).jz(1, ok)
    bit_presente(v, O["READFILE"]).jnz(1, "error_exit")
    bit_presente(v, O["WRITEFILE"]).jnz(1, "error_exit")
    v.etiqueta(ok)
    # Pasada de cuerpo: subconjunto, registros,
    # etiquetas sin duplicar.
    v.set_slot(S_I, 1).set_slot(S_BANDERA, 0)
    v.etiqueta("val_l")
    v.load_slot(1, S_I).load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5).salto("JAE", "val_fin")
    carga_nodo(v)
    # Banderas: condicional (37..42) solo tras CMP
    # o en cadena ininterrumpida desde un CMP
    # (sin LABEL en medio), como gen0/x86/WASM.
    v.cmpi(2, O["CMP"]).salto("JNE", "val_band_no_cmp")
    v.set_slot(S_BANDERA, 1).jmp("val_band_ok")
    v.etiqueta("val_band_no_cmp")
    v.cmpi(2, 37).salto("JB", "val_band_rompe")
    v.cmpi(2, 43).salto("JAE", "val_band_rompe")
    v.load_slot(1, S_BANDERA).jz(1, "error_exit")
    v.jmp("val_band_ok")
    v.etiqueta("val_band_rompe")
    v.set_slot(S_BANDERA, 0)
    v.etiqueta("val_band_ok")
    # v121 canonico: declaracion de presencia
    # a=b=0, b ignorado = 0 y RET a = 0.
    for op_decl in DECL_PRESENCIA:
        sig = v.nueva("val_canon_decl")
        v.cmpi(2, op_decl).salto("JNE", sig)
        v.jnz(3, "error_exit").jnz(4, "error_exit")
        v.jmp("val_canon_decl_ok")
        v.etiqueta(sig)
    v.etiqueta("val_canon_decl_ok")
    for op_b in B_IGNORADO:
        sig = v.nueva("val_canon_b")
        v.cmpi(2, op_b).salto("JNE", sig)
        v.jnz(4, "error_exit")
        v.jmp("val_canon_b_ok")
        v.etiqueta(sig)
    v.etiqueta("val_canon_b_ok")
    sigue = v.nueva("val_canon_ret")
    v.cmpi(2, O["RET"]).salto("JNE", sigue)
    v.jnz(3, "error_exit")
    v.etiqueta(sigue)
    # LLAVE_EXTERNA=75: exactamente una, validada
    # como llave_externa_valida x86; se guarda
    # pa' los inmediatos de la plantilla.
    v.cmpi(2, O["LLAVE_EXTERNA"])
    v.salto("JNE", "val_no_llave_ext")
    efecto_presente(v, 8192).jnz(1, "error_exit")
    v.mov(1, 3).const(7, 48).n("SHR", 1, 7)
    v.jnz(1, "error_exit")     # bits sobre puerto
    v.mov(1, 3).const(7, 32).n("SHR", 1, 7)
    v.const(7, 0xFFFF).n("AND", 1, 7)
    v.jz(1, "error_exit")      # puerto cero
    v.mov(1, 3).const(7, 0xFF).n("AND", 1, 7)
    v.jz(1, "error_exit")      # octeto 0.x
    v.cmpi(1, 224).salto("JAE", "error_exit")
    v.mov(1, 4).const(7, 0xFFFFFFFF).n("AND", 1, 7)
    v.jz(1, "error_exit")      # caducidad cero
    v.mov(1, 4).const(7, 32).n("SHR", 1, 7)
    v.jz(1, "error_exit")      # id cero
    v.store_slot(S_EXT_A, 3).store_slot(S_EXT_B, 4)
    marca_efecto(v, 8192).jmp("val_sig")
    v.etiqueta("val_no_llave_ext")
    # LLAVE_EXTERNA6=80 direccion hi/lo: una sola,
    # sin unspecified/multicast/link-site-local
    # sin scope ni v4-mapeada/compatible salvo
    # loopback ::1, como llave_externa6_valida.
    v.cmpi(2, O["LLAVE_EXTERNA6"])
    v.salto("JNE", "val_no_llave_ext6")
    efecto_presente(v, 262144).jnz(1, "error_exit")
    v.mov(1, 3).jnz(1, "val_ext6_no_cero")
    v.mov(1, 4).jz(1, "error_exit")
    v.etiqueta("val_ext6_no_cero")
    v.mov(1, 3).const(7, 56).n("SHR", 1, 7)
    v.cmpi(1, 255).salto("JEQ", "error_exit")
    v.mov(1, 3).const(7, 54).n("SHR", 1, 7)
    v.cmpi(1, 1018).salto("JEQ", "error_exit")
    v.cmpi(1, 1019).salto("JEQ", "error_exit")
    v.mov(1, 3).jnz(1, "val_ext6_guarda")
    v.mov(1, 4).const(7, 32).n("SHR", 1, 7)
    v.cmpi(1, 65535).salto("JEQ", "error_exit")
    v.jnz(1, "val_ext6_guarda")
    v.cmpi(4, 1).salto("JNE", "error_exit")
    v.etiqueta("val_ext6_guarda")
    v.store_slot(S_EXT6_HI, 3)
    v.store_slot(S_EXT6_LO, 4)
    marca_efecto(v, 262144).jmp("val_sig")
    v.etiqueta("val_no_llave_ext6")
    # LLAVE_EXTERNA6B=81 meta: una sola, sin bits
    # sobrantes, puerto/caducidad/id no cero.
    v.cmpi(2, O["LLAVE_EXTERNA6B"])
    v.salto("JNE", "val_no_llave_ext6b")
    efecto_presente(v, 524288).jnz(1, "error_exit")
    v.mov(1, 3).const(7, 48).n("SHR", 1, 7)
    v.jnz(1, "error_exit")
    v.mov(1, 3).const(7, 0xFFFF).n("AND", 1, 7)
    v.jz(1, "error_exit")
    v.mov(1, 3).const(7, 16).n("SHR", 1, 7)
    v.jz(1, "error_exit")
    v.mov(1, 4).const(7, 32).n("SHR", 1, 7)
    v.jnz(1, "error_exit")
    v.mov(1, 4).jz(1, "error_exit")
    v.store_slot(S_EXT6_META_A, 3)
    v.store_slot(S_EXT6_META_B, 4)
    marca_efecto(v, 524288).jmp("val_sig")
    v.etiqueta("val_no_llave_ext6b")
    for decl, bit in ((O["LLAVE_RED"], 16),
                      (O["LLAVE_ARCHIVO_LEER"], 32),
                      (O["LLAVE_ARCHIVO_ESCRIBIR"], 64),
                      (O["LLAVE_HILO"], 256),
                      (O["LLAVE_TIEMPO"], 1024),
                      (O["LLAVE_AZAR"], 16384),
                      (O["LLAVE_RED6"], 2097152),
                      (O["SIN_AZAR"], 65536)):
        sig = v.nueva("val_llave")
        v.cmpi(2, decl).salto("JNE", sig)
        marca_efecto(v, bit).jmp("val_sig")
        v.etiqueta(sig)
    for decl in DECL:
        v.cmpi(2, decl).salto("JEQ", "val_sig")
    v.cmpi(2, 21).salto("JB", "error_exit")
    v.cmpi(2, 57).salto("JB", "val_rango_ok")
    v.cmpi(2, 58).salto("JB", "error_exit")
    v.cmpi(2, 65).salto("JB", "val_rango_ok")
    v.cmpi(2, O["ANCHO"]).salto("JEQ", "val_rango_ok")
    v.cmpi(2, O["RED"]).salto("JEQ", "val_rango_ok")
    v.cmpi(2, O["TIEMPO"]).salto("JEQ", "val_rango_ok")
    v.cmpi(2, O["ARCHIVO"]).salto("JEQ", "val_rango_ok")
    v.cmpi(2, O["EXTERNA"]).salto("JEQ", "val_rango_ok")
    v.cmpi(2, O["EXTERNA6"]).salto("JEQ", "val_rango_ok")
    v.cmpi(2, O["AZAR"]).salto("JEQ", "val_rango_ok")
    v.cmpi(2, O["RED6"]).salto("JNE", "error_exit")
    v.etiqueta("val_rango_ok")
    # LABEL: registra id, posicion -1 por ahora.
    v.cmpi(2, O["LABEL"]).salto("JNE", "val_nolab")
    v.cmpi(3, 1 << 63).salto("JAE", "error_exit")
    v.store_slot(S_SID, 3).call("buscar")
    v.load_slot(1, S_SRES).cmpi(1, -1)
    v.salto("JNE", "error_exit")
    v.load_slot(5, S_LABC).mov(6, 5)
    v.const(7, 16).n("MUL", 6, 7)
    v.mov(5, 0).addi(5, LABELS_OFF).n("ADD", 6, 5)
    v.n("STORE64", 6, 3).addi(6, 8)
    v.const(5, -1).n("STORE64", 6, 5)
    v.inc_slot(S_LABC).jmp("val_sig")
    v.etiqueta("val_nolab")
    # Registro a: todo menos saltos/call/ret.
    for op in SALTO_A + (O["RET"],):
        v.cmpi(2, op).salto("JEQ", "val_b")
    v.cmpi(3, 8).salto("JAE", "error_exit")
    v.etiqueta("val_b")
    # Registro b: 22..33, 44..48, READFILE/WRITEFILE.
    v.cmpi(2, O["READFILE"]).salto("JEQ", "val_breg")
    v.cmpi(2, O["WRITEFILE"]).salto("JEQ", "val_breg")
    v.cmpi(2, 22).salto("JB", "val_rf")
    v.cmpi(2, 34).salto("JB", "val_breg")
    v.cmpi(2, 44).salto("JB", "val_rf")
    v.cmpi(2, 49).salto("JAE", "val_rf")
    v.etiqueta("val_breg")
    v.cmpi(4, 8).salto("JAE", "error_exit")
    v.etiqueta("val_rf")
    v.cmpi(2, O["READFILE"]).salto("JNE", "val_ix")
    v.n("CMP", 3, 4).salto("JEQ", "error_exit")
    v.jmp("val_sig")
    # Indexadas: paquete de 40 bits exacto e
    # indice != 4 (ley v11, como x86/WASM y como
    # ya hacen VEC/ANCHO abajo).
    v.etiqueta("val_ix")
    v.cmpi(2, 58).salto("JB", "val_red")
    v.cmpi(2, 63).salto("JAE", "val_red")
    v.mov(1, 4).const(7, 40).n("SHR", 1, 7)
    v.jnz(1, "error_exit")
    v.mov(1, 4).const(7, 3).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).cmpi(1, 4)
    v.salto("JEQ", "error_exit").jmp("val_sig")
    # RED: paquete como red_valido; marca efecto.
    v.etiqueta("val_red")
    v.cmpi(2, O["RED"]).salto("JNE", "val_red6")
    marca_efecto(v, 1)
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_SUB, 1)
    v.cmpi(1, 10).salto("JNE", "val_red_no_crea")
    v.cmpi(4, 10).salto("JNE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_red_no_crea")
    for sub in (3, 4, 7, 11, 12, 13, 14, 15):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_red_8192")
    v.load_slot(1, S_SUB).cmpi(1, 8)
    v.salto("JEQ", "val_red_1024")
    v.cmpi(4, 128).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_red_8192")
    v.cmpi(4, 8192).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_red_1024")
    v.cmpi(4, 1024).salto("JAE", "error_exit")
    v.jmp("val_sig")
    # RED6 v95: solo sub-ops servidor (0,1,3,4,5,
    # 6,8,9), paquete como red6_valido; marca
    # efecto 1048576.
    v.etiqueta("val_red6")
    v.cmpi(2, O["RED6"]).salto("JNE", "val_archivo")
    marca_efecto(v, 1048576)
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_SUB, 1)
    for sub in (0, 1, 5, 6, 9):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_red6_128")
    for sub in (3, 4):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_red6_8192")
    v.load_slot(1, S_SUB).cmpi(1, 8)
    v.salto("JNE", "error_exit")
    v.cmpi(4, 1024).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_red6_8192")
    v.cmpi(4, 8192).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_red6_128")
    v.cmpi(4, 128).salto("JAE", "error_exit")
    v.jmp("val_sig")
    # ARCHIVO: paquete como archivo_valido; marca
    # cualquiera/leer/escribir por sub-op.
    v.etiqueta("val_archivo")
    v.cmpi(2, O["ARCHIVO"]).salto("JNE", "val_vec")
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_SUB, 1).cmpi(1, 13)
    v.salto("JAE", "error_exit")
    marca_efecto(v, 2)
    for sub in (0, 2, 9):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_archivo_leer")
    for sub in (1, 3, 7, 8, 10, 11, 12):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_archivo_escribir")
    v.jmp("val_archivo_pack")
    v.etiqueta("val_archivo_leer")
    marca_efecto(v, 4).jmp("val_archivo_pack")
    v.etiqueta("val_archivo_escribir")
    marca_efecto(v, 8)
    v.etiqueta("val_archivo_pack")
    for sub in (9, 10):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_archivo_65536")
    for sub in (2, 3, 6):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_archivo_8192")
    v.load_slot(1, S_SUB).cmpi(1, 11)
    v.salto("JEQ", "val_archivo_1024")
    v.cmpi(4, 128).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_archivo_65536")
    v.cmpi(4, 65536).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_archivo_8192")
    v.cmpi(4, 8192).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_archivo_1024")
    v.cmpi(4, 1024).salto("JAE", "error_exit")
    v.jmp("val_sig")
    # VEC: paquete como vec_valido; memoria 1/2/13
    # b>>44 cero e indice != 4, ZERO/UPPER exacto,
    # resto b<128. Sin llave: computo puro.
    v.etiqueta("val_vec")
    v.cmpi(2, O["VEC"]).salto("JNE", "val_ancho")
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_SUB, 1)
    for sub in (1, 2, 13):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_vec_mem")
    for sub in (0, 15):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_vec_exacto")
    v.cmpi(4, 128).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_vec_exacto")
    v.load_slot(1, S_SUB).n("CMP", 4, 1)
    v.salto("JNE", "error_exit")
    # UPPER/BARRERA ignora a: a=0 v121.
    sigue = v.nueva("val_vec_a0")
    v.load_slot(1, S_SUB).cmpi(1, 15)
    v.salto("JNE", sigue).jnz(3, "error_exit")
    v.etiqueta(sigue).jmp("val_sig")
    v.etiqueta("val_vec_mem")
    v.mov(1, 4).const(7, 44).n("SHR", 1, 7)
    v.jnz(1, "error_exit")
    v.mov(1, 4).const(7, 7).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).cmpi(1, 4)
    v.salto("JEQ", "error_exit").jmp("val_sig")
    # ANCHO: paquete como ancho_valido y DETECTA
    # antes del primer nodo ancho no-DETECTA
    # (bit 2048, orden de programa). Memoria
    # 1/2/13 b>>45 cero e indice != 4, ZERO/
    # UPPER/DETECTA exacto, resto b<256. Sin
    # llave: computo puro.
    v.etiqueta("val_ancho")
    v.cmpi(2, O["ANCHO"]).salto("JNE", "val_hilo")
    v.mov(1, 4).const(7, 31).n("AND", 1, 7)
    v.store_slot(S_SUB, 1).cmpi(1, 17)
    v.salto("JAE", "error_exit")
    v.load_slot(1, S_SUB).cmpi(1, 16)
    v.salto("JEQ", "val_ancho_detecta")
    efecto_presente(v, 2048).jz(1, "error_exit")
    for sub in (1, 2, 13):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_ancho_mem")
    for sub in (0, 15):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_ancho_exacto")
    v.cmpi(4, 256).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_ancho_detecta")
    v.cmpi(4, 16).salto("JNE", "error_exit")
    marca_efecto(v, 2048).jmp("val_sig")
    v.etiqueta("val_ancho_exacto")
    v.load_slot(1, S_SUB).n("CMP", 4, 1)
    v.salto("JNE", "error_exit")
    # UPPER/BARRERA ignora a: a=0 v121.
    sigue = v.nueva("val_ancho_a0")
    v.load_slot(1, S_SUB).cmpi(1, 15)
    v.salto("JNE", sigue).jnz(3, "error_exit")
    v.etiqueta(sigue).jmp("val_sig")
    v.etiqueta("val_ancho_mem")
    v.mov(1, 4).const(7, 45).n("SHR", 1, 7)
    v.jnz(1, "error_exit")
    v.mov(1, 4).const(7, 8).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).cmpi(1, 4)
    v.salto("JEQ", "error_exit").jmp("val_sig")
    # HILO: sub 0..7, LANZA etiqueta libre, SALIDA/
    # BARRERA exacto, atomicos b<1024, resto b<128.
    v.etiqueta("val_hilo")
    v.cmpi(2, O["HILO"]).salto("JNE", "val_tiempo")
    marca_efecto(v, 128)
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_SUB, 1).cmpi(1, 8)
    v.salto("JAE", "error_exit")
    v.load_slot(1, S_SUB).jz(1, "val_sig")
    for sub in (2, 7):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_hilo_exacto")
    for sub in (3, 4):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_hilo_1024")
    v.cmpi(4, 128).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_hilo_exacto")
    v.load_slot(1, S_SUB).n("CMP", 4, 1)
    v.salto("JNE", "error_exit")
    # UPPER/BARRERA ignora a: a=0 v121.
    sigue = v.nueva("val_hilo_a0")
    v.load_slot(1, S_SUB).cmpi(1, 7)
    v.salto("JNE", sigue).jnz(3, "error_exit")
    v.etiqueta(sigue).jmp("val_sig")
    v.etiqueta("val_hilo_1024")
    v.cmpi(4, 1024).salto("JAE", "error_exit")
    v.jmp("val_sig")
    # TIEMPO: sub 0..6, AHORA/CREA/PARED exacto, ARMA
    # b<1024, resto b<128.
    v.etiqueta("val_tiempo")
    v.cmpi(2, O["TIEMPO"]).salto("JNE", "val_externa")
    marca_efecto(v, 512)
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_SUB, 1).cmpi(1, 7)
    v.salto("JAE", "error_exit")
    for sub in (0, 2, 6):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_tiempo_exacto")
    v.load_slot(1, S_SUB).cmpi(1, 3)
    v.salto("JEQ", "val_tiempo_1024")
    v.cmpi(4, 128).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_tiempo_exacto")
    v.load_slot(1, S_SUB).n("CMP", 4, 1)
    v.salto("JNE", "error_exit").jmp("val_sig")
    v.etiqueta("val_tiempo_1024")
    v.cmpi(4, 1024).salto("JAE", "error_exit")
    v.jmp("val_sig")
    # EXTERNA: sub 0..3, lee/escribe b<8192,
    # conecta/cierra b<128, como externa_valido.
    v.etiqueta("val_externa")
    v.cmpi(2, O["EXTERNA"]).salto("JEQ", "val_externa_si")
    v.cmpi(2, O["EXTERNA6"]).salto("JNE", "val_azar")
    marca_efecto(v, 131072).jmp("val_externa_pack")
    v.etiqueta("val_externa_si")
    marca_efecto(v, 4096)
    v.etiqueta("val_externa_pack")
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_SUB, 1).cmpi(1, 4)
    v.salto("JAE", "error_exit")
    for sub in (1, 2):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", "val_externa_8192")
    v.cmpi(4, 128).salto("JAE", "error_exit")
    v.jmp("val_sig")
    v.etiqueta("val_externa_8192")
    v.cmpi(4, 8192).salto("JAE", "error_exit")
    v.jmp("val_sig")
    # AZAR v85: sub implicito 0 y b<1024, como
    # azar_valido x86.
    v.etiqueta("val_azar")
    v.cmpi(2, O["AZAR"]).salto("JNE", "val_sig")
    marca_efecto(v, 32768)
    v.cmpi(4, 1024).salto("JAE", "error_exit")
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.jnz(1, "error_exit")
    v.etiqueta("val_sig").inc_slot(S_I).jmp("val_l")
    v.etiqueta("val_fin")
    # Llaves RED/ARCHIVO y prohibiciones.
    efecto_presente(v, 1).jz(1, "val_sin_red_ok")
    efecto_presente(v, 16).jz(1, "error_exit")
    bit_presente(v, O["SIN_RED_ENVIAR"])
    v.jnz(1, "error_exit")
    v.etiqueta("val_sin_red_ok")
    # RED6 exige llave red6; SIN_RED_ENVIAR lo
    # prohibe aunque haya llave, como x86.
    efecto_presente(v, 1048576).jz(1, "val_sin_red6_ok")
    efecto_presente(v, 2097152).jz(1, "error_exit")
    bit_presente(v, O["SIN_RED_ENVIAR"])
    v.jnz(1, "error_exit")
    v.etiqueta("val_sin_red6_ok")
    efecto_presente(v, 4).jz(1, "val_arch_esc_ok")
    efecto_presente(v, 32).jz(1, "error_exit")
    v.etiqueta("val_arch_esc_ok")
    efecto_presente(v, 8).jz(1, "val_arch_cual_ok")
    efecto_presente(v, 64).jz(1, "error_exit")
    v.etiqueta("val_arch_cual_ok")
    efecto_presente(v, 2).jz(1, "val_arch_llave_ok")
    efecto_presente(v, 96).jz(1, "error_exit")
    bit_presente(v, O["SIN_DISCO"])
    v.jnz(1, "error_exit")
    v.etiqueta("val_arch_llave_ok")
    efecto_presente(v, 128).jz(1, "val_hilo_llave_ok")
    efecto_presente(v, 256).jz(1, "error_exit")
    v.etiqueta("val_hilo_llave_ok")
    efecto_presente(v, 512).jz(1, "val_tiempo_llave_ok")
    efecto_presente(v, 1024).jz(1, "error_exit")
    v.etiqueta("val_tiempo_llave_ok")
    # EXTERNA exige llave externa; SIN_RED_ENVIAR
    # y SIN_DISCO la prohiben, como x86.
    efecto_presente(v, 4096).jz(1, "val_ext_llave_ok")
    efecto_presente(v, 8192).jz(1, "error_exit")
    bit_presente(v, O["SIN_RED_ENVIAR"])
    v.jnz(1, "error_exit")
    bit_presente(v, O["SIN_DISCO"])
    v.jnz(1, "error_exit")
    v.etiqueta("val_ext_llave_ok")
    # EXTERNA6 exige pareja completa (media llave
    # rechaza aun sin efecto); SIN_RED_ENVIAR y
    # SIN_DISCO lo prohiben, como x86.
    efecto_presente(v, 262144)
    v.jnz(1, "val_ext6_par_meta")
    efecto_presente(v, 524288).jnz(1, "error_exit")
    v.jmp("val_ext6_par_ok")
    v.etiqueta("val_ext6_par_meta")
    efecto_presente(v, 524288).jz(1, "error_exit")
    v.etiqueta("val_ext6_par_ok")
    efecto_presente(v, 131072).jz(1, "val_ext6_llave_ok")
    efecto_presente(v, 262144).jz(1, "error_exit")
    efecto_presente(v, 524288).jz(1, "error_exit")
    bit_presente(v, O["SIN_RED_ENVIAR"])
    v.jnz(1, "error_exit")
    bit_presente(v, O["SIN_DISCO"])
    v.jnz(1, "error_exit")
    v.etiqueta("val_ext6_llave_ok")
    # AZAR exige llave azar; SIN_AZAR lo prohibe
    # aunque haya llave, como x86.
    efecto_presente(v, 32768).jz(1, "val_azar_llave_ok")
    efecto_presente(v, 16384).jz(1, "error_exit")
    efecto_presente(v, 65536).jnz(1, "error_exit")
    v.etiqueta("val_azar_llave_ok")
    # Destinos de salto existen.
    v.set_slot(S_I, 1)
    v.etiqueta("sal_l")
    v.load_slot(1, S_I).load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5).salto("JAE", "sal_fin")
    carga_nodo(v)
    for op in SALTO_A:
        v.cmpi(2, op).salto("JEQ", "sal_a")
    v.cmpi(2, O["JZ"]).salto("JEQ", "sal_b")
    v.cmpi(2, O["JNZ"]).salto("JEQ", "sal_b")
    v.cmpi(2, O["HILO"]).salto("JNE", "sal_sig")
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.jnz(1, "sal_sig")
    v.mov(1, 4).const(7, 4).n("SHR", 1, 7)
    v.store_slot(S_SID, 1).jmp("sal_busca")
    v.jmp("sal_sig")
    v.etiqueta("sal_a").store_slot(S_SID, 3)
    v.jmp("sal_busca")
    v.etiqueta("sal_b").store_slot(S_SID, 4)
    v.etiqueta("sal_busca").call("buscar")
    v.load_slot(1, S_SRES).cmpi(1, -1)
    v.salto("JEQ", "error_exit")
    v.etiqueta("sal_sig").inc_slot(S_I).jmp("sal_l")
    v.etiqueta("sal_fin")
    return v


def main_emite(v):
    v.set_slot(S_FIXC, 0)
    v.set_slot(S_OUTPOS, CABECERA // 4)
    # Con efecto disco, prologo captura argv[1] en
    # x27 del programa emitido; sin disco, no.
    v.const(1, (1 << O["READFILE"])
            | (1 << O["WRITEFILE"]))
    v.load_slot(5, S_MASK).n("AND", 1, 5)
    v.jz(1, "em_prologo_cero")
    for palabra in hv.PROLOGO_ARGV:
        emite_palabra(v, palabra)
    v.etiqueta("em_prologo_cero")
    for r in range(8):
        emite_palabra(v, 0xD2800000 | (19 + r))
    # Con ALLOC, prologo contador arena v188 (x28).
    v.const(1, 1 << O["ALLOC"])
    v.load_slot(5, S_MASK).n("AND", 1, 5)
    v.jz(1, "em_prologo_arena_fin")
    for palabra in hv.PLANTILLA_ARENA_PROLOGO:
        emite_palabra(v, palabra)
    v.etiqueta("em_prologo_arena_fin")
    v.set_slot(S_I, 1)
    v.etiqueta("em_l")
    v.load_slot(1, S_I).load_slot(5, S_NN).subi(5, 1)
    v.n("CMP", 1, 5).salto("JAE", "em_fin")
    carga_nodo(v)
    v.mov(1, 3).addi(1, 19).store_slot(S_XA, 1)
    v.mov(1, 4).addi(1, 19).store_slot(S_XB, 1)
    v.cmpi(2, 21).salto("JB", "em_sig")
    v.cmpi(2, 57).salto("JB", "em_despacha")
    v.cmpi(2, 58).salto("JB", "em_sig")
    v.cmpi(2, 65).salto("JB", "em_despacha")
    v.cmpi(2, O["ANCHO"]).salto("JEQ", "em_despacha")
    v.cmpi(2, O["RED"]).salto("JEQ", "em_despacha")
    v.cmpi(2, O["TIEMPO"]).salto("JEQ", "em_despacha")
    v.cmpi(2, O["ARCHIVO"]).salto("JEQ", "em_despacha")
    v.cmpi(2, O["EXTERNA"]).salto("JEQ", "em_despacha")
    v.cmpi(2, O["EXTERNA6"]).salto("JEQ", "em_despacha")
    v.cmpi(2, O["AZAR"]).salto("JEQ", "em_despacha")
    v.cmpi(2, O["RED6"]).salto("JNE", "em_sig")
    v.etiqueta("em_despacha")
    for op in range(21, 57):
        v.cmpi(2, op).salto("JEQ", f"op{op}")
    for op in range(58, 63):
        v.cmpi(2, op).salto("JEQ", "op_ix")
    v.cmpi(2, O["VEC"]).salto("JEQ", "op63")
    v.cmpi(2, O["HILO"]).salto("JEQ", "op64")
    v.cmpi(2, O["ANCHO"]).salto("JEQ", "op66")
    v.cmpi(2, O["RED"]).salto("JEQ", "op67")
    v.cmpi(2, O["TIEMPO"]).salto("JEQ", "op69")
    v.cmpi(2, O["ARCHIVO"]).salto("JEQ", "op71")
    v.cmpi(2, O["EXTERNA"]).salto("JEQ", "op74")
    v.cmpi(2, O["EXTERNA6"]).salto("JEQ", "op79")
    v.cmpi(2, O["AZAR"]).salto("JEQ", "op76")
    v.cmpi(2, O["RED6"]).salto("JEQ", "op82")
    v.jmp("error_exit")
    # LABEL: posicion actual de salida.
    v.etiqueta("op43").store_slot(S_SID, 3)
    v.call("buscar")
    v.load_slot(5, S_SRES).mov(6, 5)
    v.const(7, 16).n("MUL", 6, 7)
    v.mov(5, 0).addi(5, LABELS_OFF + 8)
    v.n("ADD", 6, 5)
    v.load_slot(5, S_OUTPOS).n("STORE64", 6, 5)
    v.jmp("em_sig")
    # CONST a,b.
    v.etiqueta("op21").copy_slot(S_CREG, S_XA)
    v.store_slot(S_CVAL, 4).call("emite_const_reg")
    v.jmp("em_sig")
    # MOV a,b.
    v.etiqueta("op22")
    emite_campos(v, 0xAA0003E0, [(S_XB, 16), (S_XA, 0)])
    v.jmp("em_sig")
    # ALU a op= b: base por op, camino comun.
    for op, base in ALU.items():
        v.etiqueta(f"op{op}").set_slot(S_BASE, base)
        v.jmp("alu_comun")
    v.etiqueta("alu_comun")
    v.load_slot(1, S_BASE)
    for slot, corr in ((S_XB, 16), (S_XA, 5),
                       (S_XA, 0)):
        v.load_slot(5, slot)
        if corr:
            v.const(7, corr).n("SHL", 5, 7)
        v.n("OR", 1, 5)
    v.call("emite").jmp("em_sig")
    # CMP a,b.
    v.etiqueta("op33")
    emite_campos(v, 0xEB00001F, [(S_XB, 16), (S_XA, 5)])
    v.jmp("em_sig")
    # DIV/MOD: cbnz divisor, brk si cero, como el
    # oraculo (la trampa x86, no un cero silencioso).
    v.etiqueta("op26")
    emite_campos(v, 0xB5000040, [(S_XB, 0)])
    emite_palabra(v, 0xD4200000)
    emite_campos(v, 0x9AC00800,
                 [(S_XB, 16), (S_XA, 5), (S_XA, 0)])
    v.jmp("em_sig")
    v.etiqueta("op27")
    emite_campos(v, 0xB5000040, [(S_XB, 0)])
    emite_palabra(v, 0xD4200000)
    emite_campos(v, 0x9AC00809, [(S_XB, 16), (S_XA, 5)])
    emite_campos(v, 0x9B008120,
                 [(S_XB, 16), (S_XA, 10), (S_XA, 0)])
    v.jmp("em_sig")
    # Saltos, llamada y condicionales.
    v.etiqueta("op34")
    fixup(v, 0x14000000, 0, reg_etiqueta=3)
    v.jmp("em_sig")
    v.etiqueta("op51")
    emite_palabra(v, 0xD10043FF)
    emite_palabra(v, 0xF90003FE)
    fixup(v, 0x94000000, 1, reg_etiqueta=3)
    emite_palabra(v, 0xF94003FE)
    emite_palabra(v, 0x910043FF)
    v.jmp("em_sig")
    for op, cond in hv.COND_SALTO.items():
        v.etiqueta(f"op{op}").set_slot(S_COND, cond)
        v.jmp("cond_comun")
    v.etiqueta("cond_comun")
    v.const(1, 0x54000000).load_slot(5, S_COND)
    v.n("OR", 1, 5).store_slot(S_FWORD, 1)
    v.set_slot(S_FKIND, 2).store_slot(S_FLAB, 3)
    v.call("agregar_fixup").jmp("em_sig")
    v.etiqueta("op35")
    fixup(v, 0xB4000000, 2, reg_etiqueta=4,
          campos=[(S_XA, 0)])
    v.jmp("em_sig")
    v.etiqueta("op36")
    fixup(v, 0xB5000000, 2, reg_etiqueta=4,
          campos=[(S_XA, 0)])
    v.jmp("em_sig")
    # RET, PUSH, POP.
    v.etiqueta("op52")
    emite_palabra(v, 0xD65F03C0)
    v.jmp("em_sig")
    v.etiqueta("op53")
    emite_palabra(v, 0xD10043FF)
    emite_campos(v, 0xF90003E0, [(S_XA, 0)])
    v.jmp("em_sig")
    v.etiqueta("op54")
    emite_campos(v, 0xF94003E0, [(S_XA, 0)])
    emite_palabra(v, 0x910043FF)
    v.jmp("em_sig")
    # Memoria simple.
    for op, base, campos in (
            (44, 0x39400000, [(S_XB, 5), (S_XA, 0)]),
            (45, 0x39000000, [(S_XA, 5), (S_XB, 0)]),
            (46, 0xF9400000, [(S_XB, 5), (S_XA, 0)]),
            (47, 0xF9000000, [(S_XA, 5), (S_XB, 0)])):
        v.etiqueta(f"op{op}")
        emite_campos(v, base, campos)
        v.jmp("em_sig")
    # PRINT a: guarda x30, bl plantilla, restaura.
    v.etiqueta("op49")
    emite_palabra(v, 0xD10043FF)
    emite_palabra(v, 0xF90003FE)
    emite_campos(v, 0xAA0003E0, [(S_XA, 16)])
    fixup(v, 0x94000000, 3)
    emite_palabra(v, 0xF94003FE)
    emite_palabra(v, 0x910043FF)
    v.jmp("em_sig")
    # ALLOC a=dst, b=tamano: plantilla v188 del
    # oraculo (1..ARENA_TOTAL, acumulado align8,
    # 255 sin escribir destino).
    v.etiqueta("op48")
    emite_plantilla(v, hv.PLANTILLA_ALLOC)
    v.jmp("em_sig")
    # EXIT a: con HILO es exit_group, como x86.
    v.etiqueta("op50")
    emite_campos(v, 0xAA0003E0, [(S_XA, 16)])
    efecto_presente(v, 128).jz(1, "op50_exit")
    emite_palabra(v, 0xD2800BC8).jmp("op50_svc")
    v.etiqueta("op50_exit")
    emite_palabra(v, 0xD2800BA8)
    v.etiqueta("op50_svc")
    emite_palabra(v, 0xD4000001)
    v.jmp("em_sig")
    # READFILE/WRITEFILE: plantilla del oraculo.
    v.etiqueta("op55")
    emite_plantilla(v, hv.PLANTILLA_READFILE)
    v.jmp("em_sig")
    v.etiqueta("op56")
    emite_plantilla(v, hv.PLANTILLA_WRITEFILE)
    v.jmp("em_sig")
    # Indexadas: addr = base + indice*escala + disp
    # en x9 emitido, como el oraculo. b empaqueta
    # base|indice<<3|escala_log2<<6|zigzag(disp)<<8.
    v.etiqueta("op_ix")
    v.cmpi(2, O["VEC"]).salto("JEQ", "ix_addr")
    v.cmpi(2, O["ANCHO"]).salto("JEQ", "ix_addr")
    v.set_slot(S_VECMEM, 0)
    v.etiqueta("ix_addr")
    v.mov(1, 4).const(7, 7).n("AND", 1, 7)
    v.addi(1, 19).store_slot(S_IXB, 1)
    v.mov(1, 4).const(7, 3).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).addi(1, 19)
    v.store_slot(S_IXI, 1)
    v.mov(1, 4).const(7, 6).n("SHR", 1, 7)
    v.const(7, 3).n("AND", 1, 7)
    v.store_slot(S_IXS, 1)
    v.mov(1, 4).const(7, 8).n("SHR", 1, 7)
    v.const(7, 0xFFFFFFFF).n("AND", 1, 7)
    v.mov(5, 1).const(7, 1).n("SHR", 5, 7)
    v.mov(6, 1).const(7, 1).n("AND", 6, 7)
    v.const(1, 0).n("SUB", 1, 6).n("XOR", 1, 5)
    v.store_slot(S_IXD, 1)
    v.load_slot(1, S_IXS).jnz(1, "ix_escala")
    emite_campos(v, 0x8B000009,
                 [(S_IXI, 16), (S_IXB, 5)])
    v.jmp("ix_disp")
    v.etiqueta("ix_escala")
    v.const(1, 1).load_slot(7, S_IXS).n("SHL", 1, 7)
    v.const(7, 5).n("SHL", 1, 7)
    v.const(5, 0xD280000A).n("OR", 1, 5)
    v.call("emite")
    emite_campos(v, 0x9B0A7C0A, [(S_IXI, 5)])
    emite_campos(v, 0x8B0A0009, [(S_IXB, 5)])
    v.etiqueta("ix_disp")
    v.load_slot(1, S_IXD).jz(1, "ix_mem")
    v.set_slot(S_CREG, 10).copy_slot(S_CVAL, S_IXD)
    v.call("emite_const_reg")
    emite_palabra(v, 0x8B0A0129)
    v.etiqueta("ix_mem")
    v.load_slot(1, S_VECMEM).cmpi(1, 1)
    v.salto("JEQ", "op63_mem2")
    v.load_slot(1, S_VECMEM).cmpi(1, 2)
    v.salto("JEQ", "op66_mem2")
    for op, base in ((58, 0x39400120),
                     (59, 0x39000120),
                     (60, 0xF9400120),
                     (61, 0xF9000120)):
        sig = v.nueva("ix_op")
        v.cmpi(2, op).salto("JNE", sig)
        emite_campos(v, base, [(S_XA, 0)])
        v.jmp("em_sig")
        v.etiqueta(sig)
    emite_palabra(v, 0xF940012A)
    emite_campos(v, 0x8B00014A, [(S_XA, 16)])
    emite_palabra(v, 0xF900012A)
    v.jmp("em_sig")
    # VEC: par NEON va/va1 destino, vs/vs1 fuente,
    # xs escalar fuente; memoria 1/2/13 va por el
    # camino indexado con b>>4 y S_VECMEM=1.
    v.etiqueta("op63")
    v.mov(1, 3).n("ADD", 1, 3).store_slot(S_VA, 1)
    v.addi(1, 1).store_slot(S_VA1, 1)
    v.addi(1, 15).store_slot(S_VA2, 1)
    v.addi(1, 1).store_slot(S_VA3, 1)
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    v.mov(1, 4).const(7, 4).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).store_slot(S_T1, 1)
    v.n("ADD", 1, 1).store_slot(S_VS, 1)
    v.addi(1, 1).store_slot(S_VS1, 1)
    v.load_slot(1, S_T1).addi(1, 19)
    v.store_slot(S_XS, 1)
    for sub in (1, 2, 13):
        v.load_slot(1, S_VSUB).cmpi(1, sub)
        v.salto("JEQ", "op63_mem")
    for sub in sorted(hv.PLANTILLAS_VEC):
        v.load_slot(1, S_VSUB).cmpi(1, sub)
        v.salto("JEQ", f"op63_{sub}")
    v.jmp("error_exit")
    for sub in sorted(hv.PLANTILLAS_VEC):
        v.etiqueta(f"op63_{sub}")
        emite_plantilla(v, hv.PLANTILLAS_VEC[sub])
        v.jmp("em_sig")
    v.etiqueta("op63_mem")
    v.set_slot(S_VECMEM, 1)
    v.const(7, 4).n("SHR", 4, 7).jmp("op_ix")
    v.etiqueta("op63_mem2")
    for sub in sorted(hv.PLANTILLAS_VEC_MEM):
        v.load_slot(1, S_VSUB).cmpi(1, sub)
        v.salto("JEQ", f"op63_m{sub}")
    v.jmp("error_exit")
    for sub in sorted(hv.PLANTILLAS_VEC_MEM):
        v.etiqueta(f"op63_m{sub}")
        emite_plantilla(v, hv.PLANTILLAS_VEC_MEM[sub])
        v.jmp("em_sig")
    # ANCHO: 4 q va..va3 destino, vs..vs3 fuente,
    # xs escalar fuente, vscr q del ancho
    # siguiente pa' derramar en ADDQM; memoria
    # 1/2/13 va por el camino indexado con b>>5
    # y S_VECMEM=2.
    v.etiqueta("op66")
    v.mov(1, 3).n("ADD", 1, 3).store_slot(S_VA, 1)
    v.addi(1, 1).store_slot(S_VA1, 1)
    v.addi(1, 15).store_slot(S_VA2, 1)
    v.addi(1, 1).store_slot(S_VA3, 1)
    v.mov(1, 3).addi(1, 1)
    v.const(7, 7).n("AND", 1, 7).n("ADD", 1, 1)
    v.addi(1, 16).store_slot(S_VSCR, 1)
    v.mov(1, 4).const(7, 31).n("AND", 1, 7)
    v.store_slot(S_VSUB, 1)
    v.mov(1, 4).const(7, 5).n("SHR", 1, 7)
    v.const(7, 7).n("AND", 1, 7).store_slot(S_T1, 1)
    v.n("ADD", 1, 1).store_slot(S_VS, 1)
    v.addi(1, 1).store_slot(S_VS1, 1)
    v.addi(1, 15).store_slot(S_VS2, 1)
    v.addi(1, 1).store_slot(S_VS3, 1)
    v.load_slot(1, S_T1).addi(1, 19)
    v.store_slot(S_XS, 1)
    for sub in (1, 2, 13):
        v.load_slot(1, S_VSUB).cmpi(1, sub)
        v.salto("JEQ", "op66_mem")
    for sub in sorted(hv.PLANTILLAS_ANCHO):
        v.load_slot(1, S_VSUB).cmpi(1, sub)
        v.salto("JEQ", f"op66_{sub}")
    v.jmp("error_exit")
    for sub in sorted(hv.PLANTILLAS_ANCHO):
        v.etiqueta(f"op66_{sub}")
        emite_plantilla(v, hv.PLANTILLAS_ANCHO[sub])
        v.jmp("em_sig")
    v.etiqueta("op66_mem")
    v.set_slot(S_VECMEM, 2)
    v.const(7, 5).n("SHR", 4, 7).jmp("op_ix")
    v.etiqueta("op66_mem2")
    for sub in sorted(hv.PLANTILLAS_ANCHO_MEM):
        v.load_slot(1, S_VSUB).cmpi(1, sub)
        v.salto("JEQ", f"op66_m{sub}")
    v.jmp("error_exit")
    for sub in sorted(hv.PLANTILLAS_ANCHO_MEM):
        v.etiqueta(f"op66_m{sub}")
        emite_plantilla(
            v, hv.PLANTILLAS_ANCHO_MEM[sub])
        v.jmp("em_sig")
    # HILO: fuentes rs0/rs1; LANZA emite pre,
    # mov xa,0 y salto del hijo a b>>4, luego post.
    v.etiqueta("op64")
    for corr, slot in ((4, S_RS0), (7, S_RS1)):
        v.mov(1, 4).const(7, corr).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).addi(1, 19)
        v.store_slot(slot, 1)
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_SUB, 1).jz(1, "op64_0")
    for sub in range(1, 8):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", f"op64_{sub}")
    v.jmp("error_exit")
    v.etiqueta("op64_0")
    for palabra in hv.LANZA_PRE:
        emite_palabra(v, palabra)
    emite_campos(v, 0xD2800000, [(S_XA, 0)])
    v.mov(3, 4).const(7, 4).n("SHR", 3, 7)
    fixup(v, 0x14000000, 0, reg_etiqueta=3)
    emite_plantilla(v, hv.LANZA_POST)
    v.jmp("em_sig")
    for sub in range(1, 8):
        v.etiqueta(f"op64_{sub}")
        emite_plantilla(v, hv.PLANTILLAS_HILO[sub])
        v.jmp("em_sig")
    # TIEMPO: fuentes rs0/rs1 y plantilla sub-op.
    v.etiqueta("op69")
    for corr, slot in ((4, S_RS0), (7, S_RS1)):
        v.mov(1, 4).const(7, corr).n("SHR", 1, 7)
        v.const(7, 7).n("AND", 1, 7).addi(1, 19)
        v.store_slot(slot, 1)
    v.mov(1, 4).const(7, 15).n("AND", 1, 7)
    v.store_slot(S_SUB, 1)
    for sub in range(7):
        v.load_slot(1, S_SUB).cmpi(1, sub)
        v.salto("JEQ", f"op69_{sub}")
    v.jmp("error_exit")
    for sub in range(7):
        v.etiqueta(f"op69_{sub}")
        emite_plantilla(v, hv.PLANTILLAS_TIEMPO[sub])
        v.jmp("em_sig")
    # RED/ARCHIVO/EXTERNA: fuentes rs0..rs3 del
    # paquete b y plantilla de la sub-op del
    # oraculo (EXTERNA parchea la llave en
    # emite_plantilla, piezas "k").
    for op, nombre, plantillas in (
            (O["RED"], "op67", hv.PLANTILLAS_RED),
            (O["ARCHIVO"], "op71",
             hv.PLANTILLAS_ARCHIVO),
            (O["EXTERNA"], "op74",
             hv.PLANTILLAS_EXTERNA),
            (O["EXTERNA6"], "op79",
             hv.PLANTILLAS_EXTERNA6),
            (O["AZAR"], "op76",
             {0: hv.PLANTILLA_AZAR}),
            (O["RED6"], "op82",
             hv.PLANTILLAS_RED6)):
        v.etiqueta(nombre)
        for corr, slot in ((4, S_RS0), (7, S_RS1),
                           (10, S_RS2), (13, S_RS3)):
            v.mov(1, 4).const(7, corr).n("SHR", 1, 7)
            v.const(7, 7).n("AND", 1, 7).addi(1, 19)
            v.store_slot(slot, 1)
        v.mov(1, 4).const(7, 15).n("AND", 1, 7)
        v.store_slot(S_SUB, 1)
        for sub in sorted(plantillas):
            v.load_slot(1, S_SUB).cmpi(1, sub)
            v.salto("JEQ", f"{nombre}_{sub}")
        v.jmp("error_exit")
        for sub in sorted(plantillas):
            v.etiqueta(f"{nombre}_{sub}")
            emite_plantilla(v, plantillas[sub])
            v.jmp("em_sig")
    v.etiqueta("em_sig").inc_slot(S_I).jmp("em_l")
    # Caida exit 0 y plantilla PRINT siempre, como
    # el oraculo.
    v.etiqueta("em_fin")
    emite_palabra(v, 0xD2801FE0)
    efecto_presente(v, 128).jz(1, "em_fin_exit")
    emite_palabra(v, 0xD2800BC8).jmp("em_fin_svc")
    v.etiqueta("em_fin_exit")
    emite_palabra(v, 0xD2800BA8)
    v.etiqueta("em_fin_svc")
    emite_palabra(v, 0xD4000001)
    v.copy_slot(S_PRINTPOS, S_OUTPOS)
    for palabra in hv.PLANTILLA_PRINT:
        emite_palabra(v, palabra)
    return v


def main_parchea(v):
    v.set_slot(S_I, 0)
    v.etiqueta("par_l")
    v.load_slot(1, S_I).load_slot(5, S_FIXC)
    v.n("CMP", 1, 5).salto("JAE", "par_fin")
    # Entrada fixup S_I: pos, kind, etiqueta.
    v.load_slot(5, S_I).mov(6, 5)
    v.const(7, 24).n("MUL", 6, 7)
    v.mov(5, 0).addi(5, FIX_OFF).n("ADD", 6, 5)
    v.n("LOAD64", 1, 6).store_slot(S_FPOS, 1)
    v.addi(6, 8).n("LOAD64", 1, 6)
    v.store_slot(S_FKIND, 1)
    v.addi(6, 8).n("LOAD64", 1, 6)
    v.store_slot(S_FLAB, 1)
    v.load_slot(1, S_FKIND).cmpi(1, 3)
    v.salto("JNE", "par_label")
    v.copy_slot(S_DEST, S_PRINTPOS)
    v.jmp("par_desp")
    v.etiqueta("par_label")
    v.copy_slot(S_SID, S_FLAB).call("buscar")
    v.load_slot(5, S_SRES).mov(6, 5)
    v.const(7, 16).n("MUL", 6, 7)
    v.mov(5, 0).addi(5, LABELS_OFF + 8)
    v.n("ADD", 6, 5).n("LOAD64", 1, 6)
    v.store_slot(S_DEST, 1)
    v.etiqueta("par_desp")
    v.load_slot(1, S_DEST).load_slot(5, S_FPOS)
    v.n("SUB", 1, 5).store_slot(S_DESP, 1)
    v.load_slot(1, S_FKIND).cmpi(1, 2)
    v.salto("JEQ", "par_19")
    v.load_slot(1, S_DESP)
    v.cmpi(1, -33554432).salto("JL", "error_exit")
    v.cmpi(1, 33554432).salto("JGE", "error_exit")
    v.const(7, 0x3FFFFFF).n("AND", 1, 7)
    v.store_slot(S_T2, 1).jmp("par_word")
    v.etiqueta("par_19")
    v.load_slot(1, S_DESP)
    v.cmpi(1, -262144).salto("JL", "error_exit")
    v.cmpi(1, 262144).salto("JGE", "error_exit")
    v.const(7, 0x7FFFF).n("AND", 1, 7)
    v.const(7, 5).n("SHL", 1, 7).store_slot(S_T2, 1)
    v.etiqueta("par_word")
    v.load_slot(5, S_FPOS).mov(6, 5)
    v.const(7, 4).n("MUL", 6, 7)
    v.mov(5, 0).addi(5, CODE_OFF).n("ADD", 6, 5)
    v.n("LOAD64", 1, 6).load_slot(5, S_T2)
    v.n("OR", 1, 5).n("STORE64", 6, 1)
    v.inc_slot(S_I).jmp("par_l")
    v.etiqueta("par_fin")
    return v


def main_escribe(v):
    # Cabecera ELF64 + PT_LOAD R+X (15 palabras u64,
    # filesz/memsz = total) y WRITEFILE in-place.
    # Recien aqui se toca el archivo.
    v.load_slot(1, S_OUTPOS).const(7, 4)
    v.n("MUL", 1, 7).store_slot(S_TOTAL, 1)
    cabecera = [
        0x00010102464C457F, 0, 0x0000000100B70002,
        BASE_VADDR + CABECERA, 64, 0,
        0x0038004000000000, 1, 0x0000000500000001,
        0, BASE_VADDR, BASE_VADDR, None, None, 0x1000]
    for i, palabra in enumerate(cabecera):
        if palabra is None:
            v.load_slot(1, S_TOTAL)
        else:
            v.const(1, palabra)
        v.mov(5, 0).addi(5, CODE_OFF + 8 * i)
        v.n("STORE64", 5, 1)
    v.mov(1, 0).addi(1, CODE_OFF)
    v.load_slot(2, S_TOTAL)
    v.n("WRITEFILE", 1, 2)
    v.const(1, 0).n("EXIT", 1)
    v.etiqueta("error_exit")
    v.const(1, 9).n("EXIT", 1)
    return v


def construye():
    v = W()
    main_parse(v)
    main_huella(v)
    main_valida(v)
    main_emite(v)
    main_parchea(v)
    main_escribe(v)
    sub_varint(v)
    sub_buscar(v)
    sub_emite(v)
    sub_fixup(v)
    sub_const_reg(v)
    return v


def grafo():
    # Grafo binario VOID2 con huella, pa' gen0.
    return voidc.encode(voidc.con_huella(
        construye().nodes))


def escribe_signos():
    ruta = os.path.join(ECO, "voidc-arm.signos")
    texto = construye().signos() + "\n"
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(texto)
    return ruta, texto


if __name__ == "__main__":
    prog = construye()
    ruta, texto = escribe_signos()
    datos = texto.encode("utf-8")
    print(f"eco/voidc-arm.signos: {len(prog.nodes) + 1} "
          f"nodos con huella, {len(datos)} B signos, "
          f"grafo {len(grafo())} B, sha256 "
          f"{hashlib.sha256(datos).hexdigest()[:16]}")
