#!/usr/bin/env python3
# Ecosistema void v64 verificador independiente del DAG:
# eco/verifica-dag, escrito EN void (signos), lee de un
# archivo la salida numerica completa del enlazador sin
# solucion (explicacion v62 6200 + DAG v63 6300 + codigo)
# con llave disco.leer y la verifica sin confiar en el
# enlazador: cabeceras y codigo consistentes, conteos,
# indices exactos/de rango en orden de aprendizaje,
# seq/causa/cuenta/antecedentes validos, payload exacto
# ascendente y terminos de rango sanos por causa,
# rango derivado de su exacta (rep/aux contra miembros),
# sin payloads duplicados, y la explicacion impresa es
# exactamente las hasta 8 incompatibilidades mas chicas
# del DAG (cuenta, rango antes que exacta, indice) con
# payload identico al nodo. Valido: imprime 6400 codigo
# n_nodos aristas n_exactas n_rangos huella y sale 0.
# Invalido: imprime 6401 error posicion y sale 9.
# v65: eco/verifica-dag-fuente lee paquete enlaza exacto
# + "dag\n" + esa salida numerica y ademas re-deriva las
# hojas/terminos contra registro/app del paquete en
# signos: indices de modulo validos y cada causa exacta
# y de rango probada contra nombre/version/deps de los
# modulos y requisitos de la app (ver valida_fuente_
# oraculo). Valido: 6500 codigo n_nodos aristas
# n_exactas n_rangos n_mods huella_fuente huella_dag,
# huella_fuente FNV-1a por byte del paquete hasta antes
# de "dag\n". Invalido: 6501 error posicion, sale 9.
# Limites acotados v65: mods <= 1024, requisitos por
# modulo <= 32, requisitos app <= 64, nombre <= 128,
# componente de version < 2097152, linea <= 16384,
# campo auxiliar <= 4096, archivo <= 16777216.
# v66: exacta causa5 se re-deriva contra fuente: existe
# un nombre destino no miembro (de app o de un miembro)
# tal que toda candidata que cumple requisitos app +
# miembros esta bloqueada por un nodo anterior del DAG
# (exacta subconjunto o rango cuyos terminos casan
# miembros+candidata). Sin ese nombre, error 56.
# Honesto: no se verifica el contenido
# de main/frag ni nodos/huella del manifiesto, solo se
# saltan por largo (bytes del manifiesto si calza el
# largo del frag). Solo autoria: compilar corre signos
# -> grafo -> voidc-auto -> ELF. Sin emojis en codigo.
import os, re, sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
from hace_firma import P

FNV_BASE = 14695981039346656037
FNV_PRIMO = 1099511628211
MASCARA = (1 << 64) - 1
ARENA_TAM = 4194304
NUMS_OFF = 65536
MAX_NUMS = 262144
META_OFF = NUMS_OFF + MAX_NUMS * 8
MAX_NODOS = 8192
PRINT_OFF = META_OFF + MAX_NODOS * 16 * 8
# v65 fuente: arena mayor solo en modo fuente; el modo
# v64 queda byte a byte igual.
ARENA_FUENTE_TAM = 16777216
MAX_MODS = 1024
MAX_DEPS_MOD = 32
MAX_APP_REQS = 64
MAX_NOMBRE = 128
MAX_COMP_VERSION = 2097152
MAX_LINEA = 16384
MAX_CAMPO = 4096
MOD_OFF = PRINT_OFF + 8192
DEP_OFF = MOD_OFF + MAX_MODS * 16 * 8
APP_OFF = DEP_OFF + MAX_MODS * MAX_DEPS_MOD * 8 * 8
SCRATCH_OFF = APP_OFF + 8192
FIELD_OFF = SCRATCH_OFF
MEM_OFF = FIELD_OFF + 4096
assert SCRATCH_OFF + 16384 < ARENA_FUENTE_TAM

(SRC_PTR, SRC_LEN, POSB, NNUM, POS, ERR, ERRPOS, CODE,
 NEX, NRG, NPR, NNODES, EDGES, CHECK, SEQ, NEXTEX,
 NEXTRG, CUR_TIPO, CUR_IND, CUR_CAUSA, CUR_CUENTA,
 CUR_PPOS, CUR_NANT, CUR_OVER, CUR_ANT, K, J, I2, TMP,
 TMP2, TMP3, TMPIDX, VAL, BYTEV, H_TIPO, H_IND,
 H_CUENTA, H_PPOS, V_TIPO, V_CUENTA, V_POS, V_CAUSA,
 V_I, V_J, V_TMP, V_TMP2, V_PREV, A_TIPO, A_IND,
 A_CAUSA, A_CUENTA, A_PPOS, A_NANT, P_TIPO, P_IND,
 P_CUENTA, P_PPOS, FOUND, COUNTLESS, NODESEQ, M_TIPO,
 M_IND, M_CUENTA, M_PPOS, M_HASH, REL_I, REL_J,
 REL_TMP, REL_TMP2, REL_FOUND, HASH_CUR, HASH_I,
 CODE2, FINAL, T_BASE, T_TIPO, T_REP, T_AUX, T_AUX2,
 T_OP, INNUM, M_RANK, P_RANK) = range(83)


def _err(p, codigo, pos=POS):
    p.pon(ERR, codigo).copia_slot(ERRPOS, pos)
    return p.jmp("invalido")


def _ok(p):
    return p.nueva("ok")


def exige_eq_const(p, slot, valor, codigo, pos=POS):
    ok = _ok(p)
    p.ld(1, slot).const(7, valor).n("CMP", 1, 7)
    p.salto("JEQ", ok)
    _err(p, codigo, pos)
    return p.etiqueta(ok)


def exige_ne_const(p, slot, valor, codigo, pos=POS):
    ok = _ok(p)
    p.ld(1, slot).const(7, valor).n("CMP", 1, 7)
    p.salto("JNE", ok)
    _err(p, codigo, pos)
    return p.etiqueta(ok)


def exige_menor_const(p, slot, valor, codigo, pos=POS):
    # slot < valor
    ok = _ok(p)
    p.ld(1, slot).const(7, valor).n("CMP", 1, 7)
    p.salto("JB", ok)
    _err(p, codigo, pos)
    return p.etiqueta(ok)


def exige_menorig_const(p, slot, valor, codigo, pos=POS):
    return exige_menor_const(p, slot, valor + 1, codigo, pos)


def exige_mayor_const(p, slot, valor, codigo, pos=POS):
    # slot > valor
    ok = _ok(p)
    p.const(1, valor).ld(2, slot).n("CMP", 1, 2)
    p.salto("JB", ok)
    _err(p, codigo, pos)
    return p.etiqueta(ok)


def exige_mayorig_const(p, slot, valor, codigo, pos=POS):
    ok = _ok(p)
    p.ld(1, slot).const(7, valor).n("CMP", 1, 7)
    p.salto("JAE", ok)
    _err(p, codigo, pos)
    return p.etiqueta(ok)


def exige_eq(p, a, b, codigo, pos=POS):
    ok = _ok(p)
    p.ld(1, a).ld(2, b).n("CMP", 1, 2)
    p.salto("JEQ", ok)
    _err(p, codigo, pos)
    return p.etiqueta(ok)


def exige_ne(p, a, b, codigo, pos=POS):
    ok = _ok(p)
    p.ld(1, a).ld(2, b).n("CMP", 1, 2)
    p.salto("JNE", ok)
    _err(p, codigo, pos)
    return p.etiqueta(ok)


def exige_menor(p, a, b, codigo, pos=POS):
    ok = _ok(p)
    p.ld(1, a).ld(2, b).n("CMP", 1, 2)
    p.salto("JB", ok)
    _err(p, codigo, pos)
    return p.etiqueta(ok)


def exige_menorig(p, a, b, codigo, pos=POS):
    ok = _ok(p)
    p.ld(1, b).ld(2, a).n("CMP", 1, 2)
    p.salto("JAE", ok)
    _err(p, codigo, pos)
    return p.etiqueta(ok)


def suma_const(p, dst, src, valor):
    p.ld(1, src).const(7, valor).n("ADD", 1, 7)
    return p.st(1, dst)


def suma_slots(p, dst, a, b):
    p.ld(1, a).ld(2, b).n("ADD", 1, 2)
    return p.st(1, dst)


def num_en(p, dst, idx):
    p.ld_arr(1, NUMS_OFF, idx)
    return p.st(1, dst)


def num_en_off(p, dst, base, off):
    suma_const(p, TMPIDX, base, off)
    return num_en(p, dst, TMPIDX)


def carga(p, dst, codigo=4):
    exige_menor(p, POS, NNUM, codigo)
    num_en(p, dst, POS)
    return p.inc(POS)


def meta_idx(p, nodo, campo):
    p.ld(1, nodo).const(7, 16).n("MUL", 1, 7)
    p.const(7, campo).n("ADD", 1, 7)
    return p.st(1, TMPIDX)


def meta_carga(p, dst, nodo, campo):
    meta_idx(p, nodo, campo)
    p.ld_arr(1, META_OFF, TMPIDX)
    return p.st(1, dst)


def meta_guarda(p, valor, nodo, campo):
    meta_idx(p, nodo, campo)
    p.ld(1, valor)
    return p.st_arr(1, META_OFF, TMPIDX)


def print_carga(p, dst, k, campo):
    meta_idx(p, k, campo)
    p.ld_arr(1, PRINT_OFF, TMPIDX)
    return p.st(1, dst)


def print_guarda(p, valor, k, campo):
    meta_idx(p, k, campo)
    p.ld(1, valor)
    return p.st_arr(1, PRINT_OFF, TMPIDX)


def _payload_len(p, dst, tipo, cuenta):
    # dst = cuenta si exacta, cuenta*14 si rango.
    es_rango, fin = p.nueva("plen_r"), p.nueva("plen_f")
    p.ld(1, tipo).const(7, 1).n("CMP", 1, 7)
    p.salto("JEQ", es_rango)
    p.copia_slot(dst, cuenta).jmp(fin)
    p.etiqueta(es_rango)
    p.ld(1, cuenta).const(7, 14).n("MUL", 1, 7).st(1, dst)
    return p.etiqueta(fin)


def _valida_payload(p):
    # Subrutina: V_TIPO/V_CUENTA/V_POS/V_CAUSA (99 =
    # explicacion, sin causa). Invalido salta a invalido.
    p.etiqueta("valida_payload")
    es_rango = p.nueva("vp_rango")
    p.ld(1, V_TIPO).const(7, 1).n("CMP", 1, 7)
    p.salto("JEQ", es_rango)
    # Exacta: cuenta <= 8, indices ascendentes < 2^31.
    exige_menorig_const(p, V_CUENTA, 8, 21)
    p.pon(V_I, 0).pon(V_PREV, 0)
    bucle, fin = p.nueva("vp_ex"), p.nueva("vp_ex_f")
    p.etiqueta(bucle)
    p.ld(1, V_I).ld(2, V_CUENTA).n("CMP", 1, 2)
    p.salto("JAE", fin)
    suma_slots(p, TMPIDX, V_POS, V_I)
    num_en(p, V_TMP, TMPIDX)
    exige_menor_const(p, V_TMP, 1 << 31, 22)
    primero = p.nueva("vp_ex_1")
    p.ld(1, V_I).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", primero)
    exige_menor(p, V_PREV, V_TMP, 23)
    p.etiqueta(primero)
    p.copia_slot(V_PREV, V_TMP).inc(V_I).jmp(bucle)
    p.etiqueta(fin).n("RET")
    # Rango: 1..8 terminos de 14 numeros.
    p.etiqueta(es_rango)
    exige_mayorig_const(p, V_CUENTA, 1, 24)
    exige_menorig_const(p, V_CUENTA, 8, 24)
    p.pon(V_I, 0)
    bucle, fin = p.nueva("vp_rg"), p.nueva("vp_rg_f")
    p.etiqueta(bucle)
    p.ld(1, V_I).ld(2, V_CUENTA).n("CMP", 1, 2)
    p.salto("JAE", fin)
    p.ld(1, V_I).const(7, 14).n("MUL", 1, 7)
    p.ld(2, V_POS).n("ADD", 1, 2).st(1, T_BASE)
    num_en_off(p, T_TIPO, T_BASE, 0)
    num_en_off(p, T_REP, T_BASE, 1)
    num_en_off(p, T_AUX, T_BASE, 8)
    num_en_off(p, T_AUX2, T_BASE, 9)
    num_en_off(p, T_OP, T_BASE, 10)
    exige_menorig_const(p, T_TIPO, 3, 25)
    exige_menor_const(p, T_REP, 1 << 31, 25)
    # Componentes lo/hi acotados y lo <= hi lexicografico.
    for off in (2, 3, 4, 5, 6, 7, 11, 12, 13):
        num_en_off(p, V_TMP, T_BASE, off)
        exige_menorig_const(p, V_TMP, 4194304, 26)
    lex_ok = p.nueva("vp_lex_ok")
    for k in range(3):
        num_en_off(p, V_TMP, T_BASE, 2 + k)
        num_en_off(p, V_TMP2, T_BASE, 5 + k)
        menor = p.nueva("vp_lex_m")
        p.ld(1, V_TMP).ld(2, V_TMP2).n("CMP", 1, 2)
        p.salto("JB", lex_ok)
        p.salto("JEQ", menor)
        _err(p, 27, V_POS)
        p.etiqueta(menor)
    p.etiqueta(lex_ok)
    # Reglas por tipo de termino.
    casos = [p.nueva(f"vp_t{t}") for t in range(4)]
    tras = p.nueva("vp_tras")
    for t in range(4):
        p.ld(1, T_TIPO).const(7, t).n("CMP", 1, 7)
        p.salto("JEQ", casos[t])
    _err(p, 25, V_POS)
    # tipo 0 requisito: aux indice, aux2=0, op 0..4.
    p.etiqueta(casos[0])
    exige_menor_const(p, T_AUX, 1 << 31, 28)
    exige_eq_const(p, T_AUX2, 0, 28)
    exige_menorig_const(p, T_OP, 4, 28)
    p.jmp(tras)
    # tipo 1 violador: aux/aux2/op/requisito en cero.
    p.etiqueta(casos[1])
    for slot in (T_AUX, T_AUX2, T_OP):
        exige_eq_const(p, slot, 0, 29)
    for off in (11, 12, 13):
        num_en_off(p, V_TMP, T_BASE, off)
        exige_eq_const(p, V_TMP, 0, 29)
    p.jmp(tras)
    # tipo 2 falta/ciclo: aux/aux2 huella, op=largo
    # 1..255, requisito en cero.
    p.etiqueta(casos[2])
    exige_mayorig_const(p, T_OP, 1, 30)
    exige_menorig_const(p, T_OP, 255, 30)
    for off in (11, 12, 13):
        num_en_off(p, V_TMP, T_BASE, off)
        exige_eq_const(p, V_TMP, 0, 30)
    p.jmp(tras)
    # tipo 3 equivalente: todo el resto en cero.
    p.etiqueta(casos[3])
    for slot in (T_AUX, T_AUX2, T_OP):
        exige_eq_const(p, slot, 0, 31)
    for off in (11, 12, 13):
        num_en_off(p, V_TMP, T_BASE, off)
        exige_eq_const(p, V_TMP, 0, 31)
    p.etiqueta(tras)
    # Causa manda el tipo de termino (99 = explicacion).
    sin_causa = p.nueva("vp_sin_causa")
    p.ld(1, V_CAUSA).const(7, 99).n("CMP", 1, 7)
    p.salto("JEQ", sin_causa)
    # causa 1 -> [2]; 2 -> [0..]; 3 -> [0,1];
    # 4 -> [2..]; 5 -> [3..]; 0 imposible en rango.
    reglas = ((1, (2,)), (2, (0,)), (4, (2,)), (5, (3,)))
    for causa, tipos in reglas:
        sigue = p.nueva("vp_causa")
        p.ld(1, V_CAUSA).const(7, causa).n("CMP", 1, 7)
        p.salto("JNE", sigue)
        exige_eq_const(p, T_TIPO, tipos[0], 32)
        p.jmp(sin_causa)
        p.etiqueta(sigue)
    # causa 3: primer termino tipo 0, segundo tipo 1.
    sigue = p.nueva("vp_causa3")
    p.ld(1, V_CAUSA).const(7, 3).n("CMP", 1, 7)
    p.salto("JNE", sigue)
    primero = p.nueva("vp_c3_1")
    p.ld(1, V_I).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", primero)
    exige_eq_const(p, T_TIPO, 1, 32)
    p.jmp(sin_causa)
    p.etiqueta(primero)
    exige_eq_const(p, T_TIPO, 0, 32)
    p.jmp(sin_causa)
    p.etiqueta(sigue)
    _err(p, 32, V_POS)
    p.etiqueta(sin_causa)
    p.inc(V_I).jmp(bucle)
    p.etiqueta(fin).n("RET")
    return p


def _miembro(p, valor, base, cuenta, codigo):
    # REL_FOUND=1 si valor esta en num[base..base+cuenta).
    p.pon(REL_FOUND, 0).pon(REL_J, 0)
    bucle, fin = p.nueva("miem"), p.nueva("miem_f")
    p.etiqueta(bucle)
    p.ld(1, REL_J).ld(2, cuenta).n("CMP", 1, 2)
    p.salto("JAE", fin)
    suma_slots(p, TMPIDX, base, REL_J)
    num_en(p, REL_TMP2, TMPIDX)
    hallado = p.nueva("miem_h")
    p.ld(1, REL_TMP2).ld(2, valor).n("CMP", 1, 2)
    p.salto("JEQ", hallado)
    p.inc(REL_J).jmp(bucle)
    p.etiqueta(hallado).pon(REL_FOUND, 1)
    p.etiqueta(fin)
    return exige_eq_const(p, REL_FOUND, 1, codigo)



# --- v65 signos: slots fuente ---
# Bloques por subrutina: una subrutina nunca pisa los
# slots de su llamador; F_IDX es temporal de acceso a
# arreglos y nadie guarda valor vivo en el entre llamadas.
(F_NMODS, F_NDEPS, F_NAPP, F_HUELLA, F_DAGPOS, F_POS,
 F_LINE_S, F_LINE_E, F_NFIELD, F_I, F_J, F_K, F_TMP,
 F_TMP2, F_TMP3, F_IDX, F_LEN, F_VAL, F_BYTE,
 F_NAME_OFF, F_NAME_LEN, F_VER0, F_VER1, F_VER2,
 F_DEP_START, F_CURMOD, F_BYTES_FIELD, F_SCAN, F_END,
 F_OK, F_TMP4, F_TMP5, F_COUNT, F_OFF_TMP, F_LEN_TMP,
 F_HASH_TMP) = range(100, 136)
(PV_OFF, PV_LEN, PV_I, PV_VAL, PV_DIG, PV_BYTE,
 PV_VER0, PV_VER1, PV_VER2, PV_TMP) = range(140, 150)
(NV_OFF, NV_LEN, NV_I, NV_BYTE, NV_TMP) = range(155, 160)
(CV_OFF, CV_LEN, CV_ESPACIO, CV_VACIO, CV_I,
 CV_BYTE, CV_TMP) = range(165, 172)
(NUM_OFF, NUM_LEN, NUM_MAX, NUM_VAL, NUM_I,
 NUM_BYTE, NUM_TMP) = range(175, 182)
(PD_OFF, PD_LEN, PD_OWNER, PD_LIMITE, PD_ES_APP,
 PD_COUNT, PD_POS, PD_END, PD_NAME_OFF, PD_NAME_LEN,
 PD_NAME_HASH, PD_OP, PD_REQ0, PD_REQ1, PD_REQ2,
 PD_I, PD_BYTE, PD_TMP, PD_VAL, PD_DIG,
 PD_IDX, PD_TMP2) = range(185, 207)
(LN_START, LN_BYTE, LN_TMP) = range(210, 213)
(NA_OFF, NA_LEN, NB_OFF, NB_LEN, NE_RES, NE_I,
 NE_B1, NE_B2, NE_TMP) = range(220, 229)
(CU_VER0, CU_VER1, CU_VER2, CU_OP, CU_REQ0, CU_REQ1,
 CU_REQ2, CU_RES) = range(240, 248)
(HN_OFF, HN_LEN, HN_RES, HN_I, HN_BYTE,
 HN_TMP) = range(260, 266)
(MD_MOD, MD_OFF, MD_LEN, MD_RES, MD_I, MD_DEP,
 MD_START, MD_COUNT, MD_TMP_OFF, MD_TMP_LEN) = \
    range(280, 290)
(MI_MOD, MI_OFF, MI_LEN, MI_OP, MI_REQ0, MI_REQ1,
 MI_REQ2, MI_RES, MI_I, MI_DEP, MI_START, MI_COUNT,
 MI_TMP_OFF, MI_TMP_LEN, MI_TMP_OP, MI_TMP_REQ0,
 MI_TMP_REQ1, MI_TMP_REQ2) = range(300, 318)
(NP_OFF, NP_LEN, NP_RES, NP_I, NP_TMP_OFF,
 NP_TMP_LEN) = range(330, 336)
(CA_OFF, CA_LEN, CA_VER0, CA_VER1, CA_VER2, CA_RES,
 CA_I, CA_TMP_OFF, CA_TMP_LEN, CA_OP, CA_REQ0,
 CA_REQ1, CA_REQ2) = range(350, 363)
(EQ_A, EQ_B, EQ_RES, EQ_I, EQ_J, EQ_FOUND,
 EQ_A_OFF, EQ_A_LEN, EQ_B_OFF, EQ_B_LEN,
 EQ_SRC_START, EQ_SRC_COUNT, EQ_DST_START,
 EQ_DST_COUNT, EQ_DEP_I, EQ_DEP_J, EQ_SRC_OFF,
 EQ_SRC_LEN, EQ_SRC_OP, EQ_SRC_REQ0, EQ_SRC_REQ1,
 EQ_SRC_REQ2, EQ_DST_OFF, EQ_DST_LEN, EQ_DST_OP,
 EQ_DST_REQ0, EQ_DST_REQ1, EQ_DST_REQ2, EQ_VER_A0,
 EQ_VER_A1, EQ_VER_A2, EQ_VER_B0, EQ_VER_B1,
 EQ_VER_B2, EQ_OP, EQ_REQ0, EQ_REQ1, EQ_REQ2,
 EQ_CUM_A, EQ_CUM_B, EQ_TMP_OFF, EQ_TMP_LEN) = \
    range(380, 422)
(MM_REP, MM_MODE, MM_OFF, MM_LEN, MM_OP, MM_REQ0,
 MM_REQ1, MM_REQ2, MM_LO0, MM_LO1, MM_LO2, MM_HI0,
 MM_HI1, MM_HI2, MM_FOUND, MM_I, MM_VER0, MM_VER1,
 MM_VER2, MM_NAME_OFF, MM_NAME_LEN, MM_TMP_OFF,
 MM_TMP_LEN, MM_OK) = range(440, 464)
(CE_OFF, CE_LEN, CE_MODE, CE_NMEM, CE_PPOS,
 CE_CUENTA, CE_RES, CE_I, CE_J, CE_K, CE_OK,
 CE_VER0, CE_VER1, CE_VER2, CE_TMP_OFF, CE_TMP_LEN,
 CE_OP, CE_REQ0, CE_REQ1, CE_REQ2, CE_MOD, CE_DEP,
 CE_START, CE_COUNT, CE_TMP, CE_TMP2) = range(480, 506)
(S_SEQ, S_TIPO, S_CAUSA, S_CUENTA, S_PPOS, S_I, S_J,
 S_K, S_TMP, S_TMP2, S_TMP3, S_OK, S_OK2, S_MOD,
 S_MOD2, S_NAME_OFF, S_NAME_LEN, S_NAME2_OFF,
 S_NAME2_LEN, S_VER0, S_VER1, S_VER2, S_LO0, S_LO1,
 S_LO2, S_HI0, S_HI1, S_HI2, S_AUX, S_REP, S_OP,
 S_REQ0, S_REQ1, S_REQ2, S_HASH, S_DEST_LEN,
 S_DEP_START, S_DEP_COUNT, S_COUNT, S_EXP_LO0,
 S_EXP_LO1, S_EXP_LO2, S_EXP_HI0, S_EXP_HI1,
 S_EXP_HI2, S_PACKED, S_TMP_OK) = range(530, 577)
(S_TERM_TIPO, S_TERM_REP, S_TERM_LO0, S_TERM_LO1,
 S_TERM_LO2, S_TERM_HI0, S_TERM_HI1, S_TERM_HI2,
 S_TERM_AUX, S_TERM_AUX2, S_TERM_OP, S_TERM_REQ0,
 S_TERM_REQ1, S_TERM_REQ2) = range(590, 604)
# v66 marco causa5: bloques propios por subrutina.
(FR_RES, FR_SEQ, FR_NMEM, FR_OFF, FR_LEN, FR_I,
 FR_J, FR_K, FR_MOD, FR_MOD2, FR_OK, FR_OK2,
 FR_VER0, FR_VER1, FR_VER2, FR_TMP_OFF, FR_TMP_LEN,
 FR_OP, FR_REQ0, FR_REQ1, FR_REQ2, FR_DEP,
 FR_START, FR_COUNT, FR_CAND, FR_SRC_I, FR_SRC_J,
 FR_SRC_MOD, FR_SRC_START, FR_SRC_COUNT) = \
    range(610, 640)
(BL_RES, BL_SEQ, BL_NMEM, BL_EXTRA, BL_I, BL_J,
 BL_K, BL_TIPO, BL_CUENTA, BL_PPOS, BL_TMP,
 BL_ENTRY, BL_OK) = range(640, 653)
(CT_RES, CT_ENTRY, CT_BASE, CT_TIPO, CT_REP,
 CT_LO0, CT_LO1, CT_LO2, CT_HI0, CT_HI1, CT_HI2,
 CT_AUX, CT_AUX2, CT_OP, CT_REQ0, CT_REQ1, CT_REQ2,
 CT_VER0, CT_VER1, CT_VER2, CT_OFF, CT_LEN,
 CT_OFF2, CT_LEN2, CT_I, CT_DEP, CT_START,
 CT_COUNT, CT_HASH) = range(660, 689)


def si_eq(p, a, b, etiqueta):
    p.ld(1, a).ld(2, b).n("CMP", 1, 2)
    return p.salto("JEQ", etiqueta)


def si_ne(p, a, b, etiqueta):
    p.ld(1, a).ld(2, b).n("CMP", 1, 2)
    return p.salto("JNE", etiqueta)


def si_lt(p, a, b, etiqueta):
    p.ld(1, a).ld(2, b).n("CMP", 1, 2)
    return p.salto("JB", etiqueta)


def si_ge(p, a, b, etiqueta):
    p.ld(1, a).ld(2, b).n("CMP", 1, 2)
    return p.salto("JAE", etiqueta)


def si_gt(p, a, b, etiqueta):
    p.ld(1, b).ld(2, a).n("CMP", 1, 2)
    return p.salto("JB", etiqueta)


def si_le(p, a, b, etiqueta):
    p.ld(1, b).ld(2, a).n("CMP", 1, 2)
    return p.salto("JAE", etiqueta)


def si_eq_c(p, slot, valor, etiqueta):
    p.ld(1, slot).const(7, valor).n("CMP", 1, 7)
    return p.salto("JEQ", etiqueta)


def si_ne_c(p, slot, valor, etiqueta):
    p.ld(1, slot).const(7, valor).n("CMP", 1, 7)
    return p.salto("JNE", etiqueta)


def si_lt_c(p, slot, valor, etiqueta):
    p.ld(1, slot).const(7, valor).n("CMP", 1, 7)
    return p.salto("JB", etiqueta)


def si_ge_c(p, slot, valor, etiqueta):
    p.ld(1, slot).const(7, valor).n("CMP", 1, 7)
    return p.salto("JAE", etiqueta)


def resta_c(p, dst, src, valor):
    p.ld(1, src).const(7, valor).n("SUB", 1, 7)
    return p.st(1, dst)


def mul_c(p, dst, src, valor):
    p.ld(1, src).const(7, valor).n("MUL", 1, 7)
    return p.st(1, dst)


def resta_slots(p, dst, a, b):
    p.ld(1, a).ld(2, b).n("SUB", 1, 2)
    return p.st(1, dst)


def byte_en(p, dst, idx_slot):
    p.ld_byte_ptr(1, SRC_PTR, idx_slot)
    return p.st(1, dst)


def arr_carga(p, dst, off, idx_slot):
    p.ld_arr(1, off, idx_slot)
    return p.st(1, dst)


def arr_guarda(p, src, off, idx_slot):
    p.ld(1, src)
    return p.st_arr(1, off, idx_slot)


def _registro_carga(p, dst, idx_slot, campo, off, paso):
    mul_c(p, F_IDX, idx_slot, paso)
    suma_const(p, F_IDX, F_IDX, campo)
    return arr_carga(p, dst, off, F_IDX)


def _registro_guarda(p, src, idx_slot, campo, off, paso):
    mul_c(p, F_IDX, idx_slot, paso)
    suma_const(p, F_IDX, F_IDX, campo)
    return arr_guarda(p, src, off, F_IDX)


def mod_carga(p, dst, mod_slot, campo):
    return _registro_carga(p, dst, mod_slot, campo,
                           MOD_OFF, 16)


def mod_guarda(p, src, mod_slot, campo):
    return _registro_guarda(p, src, mod_slot, campo,
                            MOD_OFF, 16)


def dep_carga(p, dst, dep_slot, campo):
    return _registro_carga(p, dst, dep_slot, campo,
                           DEP_OFF, 8)


def dep_guarda(p, src, dep_slot, campo):
    return _registro_guarda(p, src, dep_slot, campo,
                            DEP_OFF, 8)


def app_carga(p, dst, app_slot, campo):
    return _registro_carga(p, dst, app_slot, campo,
                           APP_OFF, 8)


def app_guarda(p, src, app_slot, campo):
    return _registro_guarda(p, src, app_slot, campo,
                            APP_OFF, 8)


def campo_carga(p, off_dst, len_dst, indice):
    p.pon(F_IDX, indice * 2)
    arr_carga(p, off_dst, FIELD_OFF, F_IDX)
    p.inc(F_IDX)
    return arr_carga(p, len_dst, FIELD_OFF, F_IDX)


def nombre_carga_mod(p, mod_slot, off_dst, len_dst):
    mod_carga(p, off_dst, mod_slot, 0)
    return mod_carga(p, len_dst, mod_slot, 1)


def ver_carga_mod(p, mod_slot, ver_slots):
    for k in range(3):
        mod_carga(p, ver_slots[k], mod_slot, 3 + k)
    return p


def salta_ver(p, a_slots, b_slots, menor, igual, mayor):
    # Version a contra b, lexicografico.
    for k in range(3):
        si_lt(p, a_slots[k], b_slots[k], menor)
        si_gt(p, a_slots[k], b_slots[k], mayor)
    return p.jmp(igual)


def exige_ver_eq(p, a_slots, b_slots, codigo):
    for k in range(3):
        exige_eq(p, a_slots[k], b_slots[k], codigo, S_SEQ)
    return p


def llama(p, nombre):
    return p.n("CALL", p.lab(nombre))


def _sub_hash_name(p):
    p.etiqueta("f_hash_name")
    p.pon(HN_RES, FNV_BASE).pon(HN_I, 0)
    bucle, fin = p.nueva("hn"), p.nueva("hn_f")
    p.etiqueta(bucle)
    si_ge(p, HN_I, HN_LEN, fin)
    suma_slots(p, HN_TMP, HN_OFF, HN_I)
    byte_en(p, HN_BYTE, HN_TMP)
    p.ld(1, HN_RES).ld(2, HN_BYTE).n("XOR", 1, 2)
    p.const(7, FNV_PRIMO).n("MUL", 1, 7).st(1, HN_RES)
    p.inc(HN_I).jmp(bucle)
    p.etiqueta(fin).n("RET")
    return p


def _sub_name_eq(p):
    p.etiqueta("f_name_eq")
    p.pon(NE_RES, 0)
    fin, ok, bucle = p.nueva("ne_f"), p.nueva("ne_ok"), p.nueva("ne")
    si_ne(p, NA_LEN, NB_LEN, fin)
    p.pon(NE_I, 0)
    p.etiqueta(bucle)
    si_ge(p, NE_I, NA_LEN, ok)
    suma_slots(p, NE_TMP, NA_OFF, NE_I)
    byte_en(p, NE_B1, NE_TMP)
    suma_slots(p, NE_TMP, NB_OFF, NE_I)
    byte_en(p, NE_B2, NE_TMP)
    si_ne(p, NE_B1, NE_B2, fin)
    p.inc(NE_I).jmp(bucle)
    p.etiqueta(ok).pon(NE_RES, 1)
    p.etiqueta(fin).n("RET")
    return p


def _sub_cumple(p):
    p.etiqueta("f_cumple")
    p.pon(CU_RES, 0)
    uno, fin = p.nueva("cu_uno"), p.nueva("cu_f")
    casos = [p.nueva(f"cu_op{op}") for op in range(5)]
    for op in range(5):
        si_eq_c(p, CU_OP, op, casos[op])
    p.jmp(fin)
    ver = (CU_VER0, CU_VER1, CU_VER2)
    req = (CU_REQ0, CU_REQ1, CU_REQ2)
    # op 0>= 1<= 2> 3< 4== : destino menor/igual/mayor
    destinos = ((fin, uno, uno), (uno, uno, fin),
                (fin, fin, uno), (uno, fin, fin),
                (fin, uno, fin))
    for op in range(5):
        p.etiqueta(casos[op])
        salta_ver(p, ver, req, *destinos[op])
    p.etiqueta(uno).pon(CU_RES, 1)
    p.etiqueta(fin).n("RET")
    return p


def _pon_name_eq(p, a_off, a_len, b_off, b_len):
    p.copia_slot(NA_OFF, a_off).copia_slot(NA_LEN, a_len)
    p.copia_slot(NB_OFF, b_off).copia_slot(NB_LEN, b_len)
    return llama(p, "f_name_eq")


def _pon_cumple(p, ver_slots, op_slot, req_slots):
    for k in range(3):
        p.copia_slot((CU_VER0, CU_VER1, CU_VER2)[k],
                     ver_slots[k])
        p.copia_slot((CU_REQ0, CU_REQ1, CU_REQ2)[k],
                     req_slots[k])
    p.copia_slot(CU_OP, op_slot)
    return llama(p, "f_cumple")


def _sub_mod_depende(p):
    p.etiqueta("f_mod_depende")
    p.pon(MD_RES, 0)
    mod_carga(p, MD_START, MD_MOD, 6)
    mod_carga(p, MD_COUNT, MD_MOD, 7)
    p.pon(MD_I, 0)
    bucle, fin, hallado = (p.nueva("md"), p.nueva("md_f"),
                           p.nueva("md_h"))
    p.etiqueta(bucle)
    si_ge(p, MD_I, MD_COUNT, fin)
    suma_slots(p, MD_DEP, MD_START, MD_I)
    dep_carga(p, MD_TMP_OFF, MD_DEP, 0)
    dep_carga(p, MD_TMP_LEN, MD_DEP, 1)
    _pon_name_eq(p, MD_OFF, MD_LEN, MD_TMP_OFF, MD_TMP_LEN)
    si_eq_c(p, NE_RES, 1, hallado)
    p.inc(MD_I).jmp(bucle)
    p.etiqueta(hallado).pon(MD_RES, 1)
    p.etiqueta(fin).n("RET")
    return p


def _sub_mod_impone(p):
    p.etiqueta("f_mod_impone")
    p.pon(MI_RES, 0)
    mod_carga(p, MI_START, MI_MOD, 6)
    mod_carga(p, MI_COUNT, MI_MOD, 7)
    p.pon(MI_I, 0)
    bucle, fin, hallado, sigue = (
        p.nueva("mi"), p.nueva("mi_f"), p.nueva("mi_h"),
        p.nueva("mi_s"))
    p.etiqueta(bucle)
    si_ge(p, MI_I, MI_COUNT, fin)
    suma_slots(p, MI_DEP, MI_START, MI_I)
    dep_carga(p, MI_TMP_OFF, MI_DEP, 0)
    dep_carga(p, MI_TMP_LEN, MI_DEP, 1)
    _pon_name_eq(p, MI_OFF, MI_LEN, MI_TMP_OFF, MI_TMP_LEN)
    si_ne_c(p, NE_RES, 1, sigue)
    dep_carga(p, MI_TMP_OP, MI_DEP, 3)
    si_ne(p, MI_TMP_OP, MI_OP, sigue)
    for k in range(3):
        dep_carga(p, (MI_TMP_REQ0, MI_TMP_REQ1,
                      MI_TMP_REQ2)[k], MI_DEP, 4 + k)
        si_ne(p, (MI_TMP_REQ0, MI_TMP_REQ1, MI_TMP_REQ2)[k],
              (MI_REQ0, MI_REQ1, MI_REQ2)[k], sigue)
    p.jmp(hallado)
    p.etiqueta(sigue).inc(MI_I).jmp(bucle)
    p.etiqueta(hallado).pon(MI_RES, 1)
    p.etiqueta(fin).n("RET")
    return p


def _sub_nombre_presente(p):
    p.etiqueta("f_nombre_presente")
    p.pon(NP_RES, 0).pon(NP_I, 0)
    bucle, fin, hallado = (p.nueva("np"), p.nueva("np_f"),
                           p.nueva("np_h"))
    p.etiqueta(bucle)
    si_ge(p, NP_I, F_NMODS, fin)
    nombre_carga_mod(p, NP_I, NP_TMP_OFF, NP_TMP_LEN)
    _pon_name_eq(p, NP_OFF, NP_LEN, NP_TMP_OFF, NP_TMP_LEN)
    si_eq_c(p, NE_RES, 1, hallado)
    p.inc(NP_I).jmp(bucle)
    p.etiqueta(hallado).pon(NP_RES, 1)
    p.etiqueta(fin).n("RET")
    return p


def _sub_candidato_app(p):
    p.etiqueta("f_candidato_app")
    p.pon(CA_RES, 1).pon(CA_I, 0)
    bucle, fin, sigue, falla = (
        p.nueva("ca"), p.nueva("ca_f"), p.nueva("ca_s"),
        p.nueva("ca_no"))
    p.etiqueta(bucle)
    si_ge(p, CA_I, F_NAPP, fin)
    app_carga(p, CA_TMP_OFF, CA_I, 0)
    app_carga(p, CA_TMP_LEN, CA_I, 1)
    _pon_name_eq(p, CA_OFF, CA_LEN, CA_TMP_OFF, CA_TMP_LEN)
    si_ne_c(p, NE_RES, 1, sigue)
    app_carga(p, CA_OP, CA_I, 3)
    for k in range(3):
        app_carga(p, (CA_REQ0, CA_REQ1, CA_REQ2)[k],
                  CA_I, 4 + k)
    _pon_cumple(p, (CA_VER0, CA_VER1, CA_VER2), CA_OP,
                (CA_REQ0, CA_REQ1, CA_REQ2))
    si_ne_c(p, CU_RES, 1, falla)
    p.etiqueta(sigue).inc(CA_I).jmp(bucle)
    p.etiqueta(falla).pon(CA_RES, 0)
    p.etiqueta(fin).n("RET")
    return p


def _sub_equivalente(p):
    # Mismo nombre, mismo conjunto de triples dep y mismo
    # perfil ante todo req app/registro sobre ese nombre,
    # como modulos.equivalente.
    p.etiqueta("f_equivalente")
    p.pon(EQ_RES, 0)
    fin = p.nueva("eq_f")
    nombre_carga_mod(p, EQ_A, EQ_A_OFF, EQ_A_LEN)
    nombre_carga_mod(p, EQ_B, EQ_B_OFF, EQ_B_LEN)
    _pon_name_eq(p, EQ_A_OFF, EQ_A_LEN, EQ_B_OFF, EQ_B_LEN)
    si_ne_c(p, NE_RES, 1, fin)
    # Conjunto de deps: A dentro de B y B dentro de A.
    for src, dst in ((EQ_A, EQ_B), (EQ_B, EQ_A)):
        mod_carga(p, EQ_SRC_START, src, 6)
        mod_carga(p, EQ_SRC_COUNT, src, 7)
        mod_carga(p, EQ_DST_START, dst, 6)
        mod_carga(p, EQ_DST_COUNT, dst, 7)
        p.pon(EQ_I, 0)
        bucle_i, fin_i = p.nueva("eq_i"), p.nueva("eq_i_f")
        p.etiqueta(bucle_i)
        si_ge(p, EQ_I, EQ_SRC_COUNT, fin_i)
        suma_slots(p, EQ_DEP_I, EQ_SRC_START, EQ_I)
        dep_carga(p, EQ_SRC_OFF, EQ_DEP_I, 0)
        dep_carga(p, EQ_SRC_LEN, EQ_DEP_I, 1)
        dep_carga(p, EQ_SRC_OP, EQ_DEP_I, 3)
        for k in range(3):
            dep_carga(p, (EQ_SRC_REQ0, EQ_SRC_REQ1,
                          EQ_SRC_REQ2)[k], EQ_DEP_I, 4 + k)
        p.pon(EQ_FOUND, 0).pon(EQ_J, 0)
        bucle_j, fin_j, sigue_j = (
            p.nueva("eq_j"), p.nueva("eq_j_f"),
            p.nueva("eq_j_s"))
        p.etiqueta(bucle_j)
        si_ge(p, EQ_J, EQ_DST_COUNT, fin_j)
        suma_slots(p, EQ_DEP_J, EQ_DST_START, EQ_J)
        dep_carga(p, EQ_DST_OFF, EQ_DEP_J, 0)
        dep_carga(p, EQ_DST_LEN, EQ_DEP_J, 1)
        _pon_name_eq(p, EQ_SRC_OFF, EQ_SRC_LEN,
                     EQ_DST_OFF, EQ_DST_LEN)
        si_ne_c(p, NE_RES, 1, sigue_j)
        dep_carga(p, EQ_DST_OP, EQ_DEP_J, 3)
        si_ne(p, EQ_DST_OP, EQ_SRC_OP, sigue_j)
        for k in range(3):
            dep_carga(p, (EQ_DST_REQ0, EQ_DST_REQ1,
                          EQ_DST_REQ2)[k], EQ_DEP_J, 4 + k)
            si_ne(p, (EQ_DST_REQ0, EQ_DST_REQ1,
                      EQ_DST_REQ2)[k],
                  (EQ_SRC_REQ0, EQ_SRC_REQ1, EQ_SRC_REQ2)[k],
                  sigue_j)
        p.pon(EQ_FOUND, 1).jmp(fin_j)
        p.etiqueta(sigue_j).inc(EQ_J).jmp(bucle_j)
        p.etiqueta(fin_j)
        si_ne_c(p, EQ_FOUND, 1, fin)
        p.inc(EQ_I).jmp(bucle_i)
        p.etiqueta(fin_i)
    # Perfil: reqs app y de todo el registro sobre nombre.
    ver_carga_mod(p, EQ_A, (EQ_VER_A0, EQ_VER_A1, EQ_VER_A2))
    ver_carga_mod(p, EQ_B, (EQ_VER_B0, EQ_VER_B1, EQ_VER_B2))
    for es_app in (True, False):
        p.pon(EQ_I, 0)
        bucle, fin_b, sigue = (
            p.nueva("eq_p"), p.nueva("eq_p_f"),
            p.nueva("eq_p_s"))
        p.etiqueta(bucle)
        si_ge(p, EQ_I, F_NAPP if es_app else F_NDEPS, fin_b)
        carga = app_carga if es_app else dep_carga
        carga(p, EQ_TMP_OFF, EQ_I, 0)
        carga(p, EQ_TMP_LEN, EQ_I, 1)
        _pon_name_eq(p, EQ_B_OFF, EQ_B_LEN,
                     EQ_TMP_OFF, EQ_TMP_LEN)
        si_ne_c(p, NE_RES, 1, sigue)
        carga(p, EQ_OP, EQ_I, 3)
        for k in range(3):
            carga(p, (EQ_REQ0, EQ_REQ1, EQ_REQ2)[k],
                  EQ_I, 4 + k)
        _pon_cumple(p, (EQ_VER_A0, EQ_VER_A1, EQ_VER_A2),
                    EQ_OP, (EQ_REQ0, EQ_REQ1, EQ_REQ2))
        p.copia_slot(EQ_CUM_A, CU_RES)
        _pon_cumple(p, (EQ_VER_B0, EQ_VER_B1, EQ_VER_B2),
                    EQ_OP, (EQ_REQ0, EQ_REQ1, EQ_REQ2))
        p.copia_slot(EQ_CUM_B, CU_RES)
        si_ne(p, EQ_CUM_A, EQ_CUM_B, fin)
        p.etiqueta(sigue).inc(EQ_I).jmp(bucle)
        p.etiqueta(fin_b)
    p.pon(EQ_RES, 1)
    p.etiqueta(fin).n("RET")
    return p


def _sub_minmax(p):
    # MM_MODE 0 depende destino, 1 impone op/req destino,
    # 2 equivalente al rep. Lo/hi entre mismo nombre.
    p.etiqueta("f_minmax")
    p.pon(MM_FOUND, 0).pon(MM_I, 0)
    nombre_carga_mod(p, MM_REP, MM_NAME_OFF, MM_NAME_LEN)
    bucle, fin, sigue = (p.nueva("mm"), p.nueva("mm_f"),
                         p.nueva("mm_s"))
    p.etiqueta(bucle)
    si_ge(p, MM_I, F_NMODS, fin)
    nombre_carga_mod(p, MM_I, MM_TMP_OFF, MM_TMP_LEN)
    _pon_name_eq(p, MM_NAME_OFF, MM_NAME_LEN,
                 MM_TMP_OFF, MM_TMP_LEN)
    si_ne_c(p, NE_RES, 1, sigue)
    p.pon(MM_OK, 0)
    casos = [p.nueva(f"mm_m{m}") for m in range(3)]
    tras = p.nueva("mm_tras")
    for m in range(3):
        si_eq_c(p, MM_MODE, m, casos[m])
    p.jmp(sigue)
    p.etiqueta(casos[0])
    p.copia_slot(MD_MOD, MM_I).copia_slot(MD_OFF, MM_OFF)
    p.copia_slot(MD_LEN, MM_LEN)
    llama(p, "f_mod_depende")
    p.copia_slot(MM_OK, MD_RES).jmp(tras)
    p.etiqueta(casos[1])
    p.copia_slot(MI_MOD, MM_I).copia_slot(MI_OFF, MM_OFF)
    p.copia_slot(MI_LEN, MM_LEN).copia_slot(MI_OP, MM_OP)
    for k in range(3):
        p.copia_slot((MI_REQ0, MI_REQ1, MI_REQ2)[k],
                     (MM_REQ0, MM_REQ1, MM_REQ2)[k])
    llama(p, "f_mod_impone")
    p.copia_slot(MM_OK, MI_RES).jmp(tras)
    p.etiqueta(casos[2])
    p.copia_slot(EQ_A, MM_I).copia_slot(EQ_B, MM_REP)
    llama(p, "f_equivalente")
    p.copia_slot(MM_OK, EQ_RES)
    p.etiqueta(tras)
    si_ne_c(p, MM_OK, 1, sigue)
    ver_carga_mod(p, MM_I, (MM_VER0, MM_VER1, MM_VER2))
    primero = p.nueva("mm_1")
    si_eq_c(p, MM_FOUND, 0, primero)
    menor, tras_lo = p.nueva("mm_menor"), p.nueva("mm_tlo")
    salta_ver(p, (MM_VER0, MM_VER1, MM_VER2),
              (MM_LO0, MM_LO1, MM_LO2), menor, tras_lo,
              tras_lo)
    p.etiqueta(menor)
    for k in range(3):
        p.copia_slot((MM_LO0, MM_LO1, MM_LO2)[k],
                     (MM_VER0, MM_VER1, MM_VER2)[k])
    p.etiqueta(tras_lo)
    mayor, tras_hi = p.nueva("mm_mayor"), p.nueva("mm_thi")
    salta_ver(p, (MM_VER0, MM_VER1, MM_VER2),
              (MM_HI0, MM_HI1, MM_HI2), tras_hi, tras_hi,
              mayor)
    p.etiqueta(mayor)
    for k in range(3):
        p.copia_slot((MM_HI0, MM_HI1, MM_HI2)[k],
                     (MM_VER0, MM_VER1, MM_VER2)[k])
    p.etiqueta(tras_hi).jmp(sigue)
    p.etiqueta(primero)
    for k in range(3):
        p.copia_slot((MM_LO0, MM_LO1, MM_LO2)[k],
                     (MM_VER0, MM_VER1, MM_VER2)[k])
        p.copia_slot((MM_HI0, MM_HI1, MM_HI2)[k],
                     (MM_VER0, MM_VER1, MM_VER2)[k])
    p.pon(MM_FOUND, 1)
    p.etiqueta(sigue).inc(MM_I).jmp(bucle)
    p.etiqueta(fin).n("RET")
    return p


def _sub_candidato_existe(p):
    # CE_MODE 0 solo app, 1 app + reqs de miembros en
    # MEM_OFF sobre destino, 2 app + reqs de terminos.
    p.etiqueta("f_candidato_existe")
    p.pon(CE_RES, 0).pon(CE_I, 0)
    bucle, fin, sigue, hallado = (
        p.nueva("ce"), p.nueva("ce_f"), p.nueva("ce_s"),
        p.nueva("ce_h"))
    p.etiqueta(bucle)
    si_ge(p, CE_I, F_NMODS, fin)
    nombre_carga_mod(p, CE_I, CE_TMP_OFF, CE_TMP_LEN)
    _pon_name_eq(p, CE_OFF, CE_LEN, CE_TMP_OFF, CE_TMP_LEN)
    si_ne_c(p, NE_RES, 1, sigue)
    ver_carga_mod(p, CE_I, (CE_VER0, CE_VER1, CE_VER2))
    p.copia_slot(CA_OFF, CE_OFF).copia_slot(CA_LEN, CE_LEN)
    for k in range(3):
        p.copia_slot((CA_VER0, CA_VER1, CA_VER2)[k],
                     (CE_VER0, CE_VER1, CE_VER2)[k])
    llama(p, "f_candidato_app")
    si_ne_c(p, CA_RES, 1, sigue)
    p.pon(CE_OK, 1)
    modo1, modo2, tras = (p.nueva("ce_m1"), p.nueva("ce_m2"),
                          p.nueva("ce_tras"))
    si_eq_c(p, CE_MODE, 1, modo1)
    si_eq_c(p, CE_MODE, 2, modo2)
    p.jmp(tras)
    # Modo 1: miembros.
    p.etiqueta(modo1).pon(CE_J, 0)
    bucle_j, fin_j = p.nueva("ce_j"), p.nueva("ce_j_f")
    p.etiqueta(bucle_j)
    si_ge(p, CE_J, CE_NMEM, tras)
    arr_carga(p, CE_MOD, MEM_OFF, CE_J)
    mod_carga(p, CE_START, CE_MOD, 6)
    mod_carga(p, CE_COUNT, CE_MOD, 7)
    p.pon(CE_K, 0)
    bucle_k, sigue_k = p.nueva("ce_k"), p.nueva("ce_k_s")
    p.etiqueta(bucle_k)
    si_ge(p, CE_K, CE_COUNT, fin_j)
    suma_slots(p, CE_DEP, CE_START, CE_K)
    dep_carga(p, CE_TMP_OFF, CE_DEP, 0)
    dep_carga(p, CE_TMP_LEN, CE_DEP, 1)
    _pon_name_eq(p, CE_OFF, CE_LEN, CE_TMP_OFF, CE_TMP_LEN)
    si_ne_c(p, NE_RES, 1, sigue_k)
    dep_carga(p, CE_OP, CE_DEP, 3)
    for k in range(3):
        dep_carga(p, (CE_REQ0, CE_REQ1, CE_REQ2)[k],
                  CE_DEP, 4 + k)
    _pon_cumple(p, (CE_VER0, CE_VER1, CE_VER2), CE_OP,
                (CE_REQ0, CE_REQ1, CE_REQ2))
    si_eq_c(p, CU_RES, 1, sigue_k)
    p.pon(CE_OK, 0).jmp(tras)
    p.etiqueta(sigue_k).inc(CE_K).jmp(bucle_k)
    p.etiqueta(fin_j).inc(CE_J).jmp(bucle_j)
    # Modo 2: terminos del nodo.
    p.etiqueta(modo2).pon(CE_J, 0)
    bucle_t, sigue_t = p.nueva("ce_t"), p.nueva("ce_t_s")
    p.etiqueta(bucle_t)
    si_ge(p, CE_J, CE_CUENTA, tras)
    mul_c(p, CE_TMP, CE_J, 14)
    suma_slots(p, CE_TMP, CE_PPOS, CE_TMP)
    num_en_off(p, CE_OP, CE_TMP, 10)
    for k in range(3):
        num_en_off(p, (CE_REQ0, CE_REQ1, CE_REQ2)[k],
                   CE_TMP, 11 + k)
    _pon_cumple(p, (CE_VER0, CE_VER1, CE_VER2), CE_OP,
                (CE_REQ0, CE_REQ1, CE_REQ2))
    si_eq_c(p, CU_RES, 1, sigue_t)
    p.pon(CE_OK, 0).jmp(tras)
    p.etiqueta(sigue_t).inc(CE_J).jmp(bucle_t)
    p.etiqueta(tras)
    si_eq_c(p, CE_OK, 1, hallado)
    p.etiqueta(sigue).inc(CE_I).jmp(bucle)
    p.etiqueta(hallado).pon(CE_RES, 1)
    p.etiqueta(fin).n("RET")
    return p



def _sub_casa_termino(p):
    # CT_ENTRY casa el termino en CT_BASE (posicion en
    # numeros): nombre/version en rango y predicado por
    # tipo, como casa_termino del oraculo.
    p.etiqueta("f_casa_termino")
    p.pon(CT_RES, 0)
    fin = p.nueva("ct_f")
    destinos = (CT_TIPO, CT_REP, CT_LO0, CT_LO1, CT_LO2,
                CT_HI0, CT_HI1, CT_HI2, CT_AUX, CT_AUX2,
                CT_OP, CT_REQ0, CT_REQ1, CT_REQ2)
    for k, destino in enumerate(destinos):
        num_en_off(p, destino, CT_BASE, k)
    ver_carga_mod(p, CT_ENTRY, (CT_VER0, CT_VER1, CT_VER2))
    menor, dentro = p.nueva("ct_menor"), p.nueva("ct_dentro")
    salta_ver(p, (CT_VER0, CT_VER1, CT_VER2),
              (CT_LO0, CT_LO1, CT_LO2), menor, dentro,
              dentro)
    p.etiqueta(menor).jmp(fin)
    p.etiqueta(dentro)
    mayor, dentro2 = p.nueva("ct_mayor"), p.nueva("ct_dentro2")
    salta_ver(p, (CT_VER0, CT_VER1, CT_VER2),
              (CT_HI0, CT_HI1, CT_HI2), dentro2, dentro2,
              mayor)
    p.etiqueta(mayor).jmp(fin)
    p.etiqueta(dentro2)
    casos = [p.nueva(f"ct_t{t}") for t in range(4)]
    for t in range(4):
        si_eq_c(p, CT_TIPO, t, casos[t])
    p.jmp(fin)
    # Tipo 3 equivalente: f_equivalente ya exige nombre.
    p.etiqueta(casos[3])
    p.copia_slot(EQ_A, CT_ENTRY).copia_slot(EQ_B, CT_REP)
    llama(p, "f_equivalente")
    p.copia_slot(CT_RES, EQ_RES).jmp(fin)
    # Tipos 0/1/2: mismo nombre que el rep.
    for t in range(3):
        p.etiqueta(casos[t])
        nombre_carga_mod(p, CT_ENTRY, CT_OFF, CT_LEN)
        nombre_carga_mod(p, CT_REP, CT_OFF2, CT_LEN2)
        _pon_name_eq(p, CT_OFF, CT_LEN, CT_OFF2, CT_LEN2)
        si_ne_c(p, NE_RES, 1, fin)
        if t == 1:
            p.pon(CT_RES, 1).jmp(fin)
        elif t == 0:
            nombre_carga_mod(p, CT_AUX, CT_OFF, CT_LEN)
            _pon_impone(p, CT_ENTRY, CT_OFF, CT_LEN, CT_OP,
                        (CT_REQ0, CT_REQ1, CT_REQ2))
            p.copia_slot(CT_RES, MI_RES).jmp(fin)
        else:
            # Depende de destino por huella FNV + largo.
            p.ld(1, CT_AUX2).const(7, 32).n("SHL", 1, 7)
            p.ld(2, CT_AUX).n("OR", 1, 2).st(1, CT_HASH)
            mod_carga(p, CT_START, CT_ENTRY, 6)
            mod_carga(p, CT_COUNT, CT_ENTRY, 7)
            p.pon(CT_I, 0)
            bucle, sigue, hallado = (
                p.nueva("ct_dep"), p.nueva("ct_dep_s"),
                p.nueva("ct_dep_h"))
            p.etiqueta(bucle)
            si_ge(p, CT_I, CT_COUNT, fin)
            suma_slots(p, CT_DEP, CT_START, CT_I)
            dep_carga(p, CT_OFF, CT_DEP, 0)
            dep_carga(p, CT_LEN, CT_DEP, 1)
            si_ne(p, CT_LEN, CT_OP, sigue)
            p.copia_slot(HN_OFF, CT_OFF)
            p.copia_slot(HN_LEN, CT_LEN)
            llama(p, "f_hash_name")
            si_eq(p, HN_RES, CT_HASH, hallado)
            p.etiqueta(sigue).inc(CT_I).jmp(bucle)
            p.etiqueta(hallado).pon(CT_RES, 1)
            p.jmp(fin)
    p.etiqueta(fin).n("RET")
    return p


def _sub_bloqueado(p):
    # BL_RES=1 si algun nodo anterior a BL_SEQ bloquea
    # el conjunto miembros MEM_OFF[0..BL_NMEM) mas
    # BL_EXTRA (centinela 4294967295 = sin extra):
    # exacta subconjunto o rango con cada termino
    # casado por alguna entrada del conjunto.
    # BL_ENTRY es la bandera hallado por miembro/termino.
    p.etiqueta("f_bloqueado")
    p.pon(BL_RES, 0).pon(BL_I, 0)
    bucle, fin, hallado = (p.nueva("bl"), p.nueva("bl_f"),
                           p.nueva("bl_h"))
    p.etiqueta(bucle)
    si_ge(p, BL_I, BL_SEQ, fin)
    meta_carga(p, BL_TIPO, BL_I, 0)
    meta_carga(p, BL_CUENTA, BL_I, 3)
    meta_carga(p, BL_PPOS, BL_I, 4)
    es_rango = p.nueva("bl_rango")
    si_eq_c(p, BL_TIPO, 1, es_rango)
    # Exacta: cada miembro del payload en el conjunto.
    p.pon(BL_OK, 1).pon(BL_J, 0)
    bucle_j, fin_j, sigue_j = (p.nueva("bl_ex"),
                               p.nueva("bl_ex_f"),
                               p.nueva("bl_ex_s"))
    p.etiqueta(bucle_j)
    si_ge(p, BL_J, BL_CUENTA, fin_j)
    suma_slots(p, BL_TMP, BL_PPOS, BL_J)
    num_en(p, BL_ENTRY, BL_TMP)
    si_eq(p, BL_ENTRY, BL_EXTRA, sigue_j)
    p.copia_slot(BL_TMP, BL_ENTRY).pon(BL_ENTRY, 0)
    p.pon(BL_K, 0)
    bucle_k, fin_k, hallado_k = (p.nueva("bl_ex_k"),
                                 p.nueva("bl_ex_k_f"),
                                 p.nueva("bl_ex_k_h"))
    p.etiqueta(bucle_k)
    si_ge(p, BL_K, BL_NMEM, fin_k)
    arr_carga(p, CT_ENTRY, MEM_OFF, BL_K)
    si_eq(p, CT_ENTRY, BL_TMP, hallado_k)
    p.inc(BL_K).jmp(bucle_k)
    p.etiqueta(hallado_k).pon(BL_ENTRY, 1)
    p.etiqueta(fin_k)
    si_eq_c(p, BL_ENTRY, 1, sigue_j)
    p.pon(BL_OK, 0).jmp(fin_j)
    p.etiqueta(sigue_j).inc(BL_J).jmp(bucle_j)
    p.etiqueta(fin_j)
    si_eq_c(p, BL_OK, 1, hallado)
    p.inc(BL_I).jmp(bucle)
    # Rango: cada termino casado por alguna entrada.
    p.etiqueta(es_rango).pon(BL_OK, 1).pon(BL_J, 0)
    bucle_j, fin_j, sigue_j = (p.nueva("bl_rg"),
                               p.nueva("bl_rg_f"),
                               p.nueva("bl_rg_s"))
    p.etiqueta(bucle_j)
    si_ge(p, BL_J, BL_CUENTA, fin_j)
    p.pon(BL_ENTRY, 0)
    sin_extra = p.nueva("bl_sin_extra")
    si_eq_c(p, BL_EXTRA, 4294967295, sin_extra)
    mul_c(p, CT_BASE, BL_J, 14)
    suma_slots(p, CT_BASE, BL_PPOS, CT_BASE)
    p.copia_slot(CT_ENTRY, BL_EXTRA)
    llama(p, "f_casa_termino")
    si_ne_c(p, CT_RES, 1, sin_extra)
    p.pon(BL_ENTRY, 1).jmp(sigue_j)
    p.etiqueta(sin_extra).pon(BL_K, 0)
    bucle_k, fin_k, sigue_k = (p.nueva("bl_rg_k"),
                               p.nueva("bl_rg_k_f"),
                               p.nueva("bl_rg_k_s"))
    p.etiqueta(bucle_k)
    si_ge(p, BL_K, BL_NMEM, fin_k)
    arr_carga(p, CT_ENTRY, MEM_OFF, BL_K)
    mul_c(p, CT_BASE, BL_J, 14)
    suma_slots(p, CT_BASE, BL_PPOS, CT_BASE)
    llama(p, "f_casa_termino")
    si_ne_c(p, CT_RES, 1, sigue_k)
    p.pon(BL_ENTRY, 1).jmp(sigue_j)
    p.etiqueta(sigue_k).inc(BL_K).jmp(bucle_k)
    p.etiqueta(fin_k)
    p.etiqueta(sigue_j)
    ok_j = p.nueva("bl_rg_ok")
    si_eq_c(p, BL_ENTRY, 1, ok_j)
    p.pon(BL_OK, 0).jmp(fin_j)
    p.etiqueta(ok_j).inc(BL_J).jmp(bucle_j)
    p.etiqueta(fin_j)
    si_eq_c(p, BL_OK, 1, hallado)
    p.inc(BL_I).jmp(bucle)
    p.etiqueta(hallado).pon(BL_RES, 1)
    p.etiqueta(fin).n("RET")
    return p


def _sub_marco_destino(p):
    # FR_OK=1 si el destino FR_OFF/FR_LEN prueba el
    # marco: no es nombre de miembro y toda candidata
    # que cumple app + requisitos de miembros sobre el
    # destino esta bloqueada por un nodo anterior a
    # FR_SEQ. Miembros en MEM_OFF[0..FR_NMEM).
    p.etiqueta("f_marco_destino")
    p.pon(FR_OK, 0).pon(FR_I, 0)
    fin = p.nueva("frd_f")
    bucle, fin_b = p.nueva("frd_m"), p.nueva("frd_m_f")
    p.etiqueta(bucle)
    si_ge(p, FR_I, FR_NMEM, fin_b)
    arr_carga(p, FR_MOD, MEM_OFF, FR_I)
    nombre_carga_mod(p, FR_MOD, FR_TMP_OFF, FR_TMP_LEN)
    _pon_name_eq(p, FR_OFF, FR_LEN, FR_TMP_OFF, FR_TMP_LEN)
    si_eq_c(p, NE_RES, 1, fin)
    p.inc(FR_I).jmp(bucle)
    p.etiqueta(fin_b).pon(FR_OK, 1).pon(FR_CAND, 0)
    bucle_c, sigue_c = p.nueva("frd_c"), p.nueva("frd_c_s")
    p.etiqueta(bucle_c)
    si_ge(p, FR_CAND, F_NMODS, fin)
    nombre_carga_mod(p, FR_CAND, FR_TMP_OFF, FR_TMP_LEN)
    _pon_name_eq(p, FR_OFF, FR_LEN, FR_TMP_OFF, FR_TMP_LEN)
    si_ne_c(p, NE_RES, 1, sigue_c)
    ver_carga_mod(p, FR_CAND, (FR_VER0, FR_VER1, FR_VER2))
    p.copia_slot(CA_OFF, FR_OFF).copia_slot(CA_LEN, FR_LEN)
    for k in range(3):
        p.copia_slot((CA_VER0, CA_VER1, CA_VER2)[k],
                     (FR_VER0, FR_VER1, FR_VER2)[k])
    llama(p, "f_candidato_app")
    si_ne_c(p, CA_RES, 1, sigue_c)
    # Requisitos de miembros sobre el destino.
    p.pon(FR_OK2, 1).pon(FR_J, 0)
    bucle_j, fin_j = p.nueva("frd_j"), p.nueva("frd_j_f")
    p.etiqueta(bucle_j)
    si_ge(p, FR_J, FR_NMEM, fin_j)
    arr_carga(p, FR_MOD, MEM_OFF, FR_J)
    mod_carga(p, FR_START, FR_MOD, 6)
    mod_carga(p, FR_COUNT, FR_MOD, 7)
    p.pon(FR_K, 0)
    bucle_k, sigue_k = p.nueva("frd_k"), p.nueva("frd_k_s")
    p.etiqueta(bucle_k)
    si_ge(p, FR_K, FR_COUNT, fin_j)
    suma_slots(p, FR_DEP, FR_START, FR_K)
    dep_carga(p, FR_TMP_OFF, FR_DEP, 0)
    dep_carga(p, FR_TMP_LEN, FR_DEP, 1)
    _pon_name_eq(p, FR_OFF, FR_LEN, FR_TMP_OFF, FR_TMP_LEN)
    si_ne_c(p, NE_RES, 1, sigue_k)
    dep_carga(p, FR_OP, FR_DEP, 3)
    for k in range(3):
        dep_carga(p, (FR_REQ0, FR_REQ1, FR_REQ2)[k],
                  FR_DEP, 4 + k)
    _pon_cumple(p, (FR_VER0, FR_VER1, FR_VER2), FR_OP,
                (FR_REQ0, FR_REQ1, FR_REQ2))
    si_eq_c(p, CU_RES, 1, sigue_k)
    p.pon(FR_OK2, 0).jmp(fin_j)
    p.etiqueta(sigue_k).inc(FR_K).jmp(bucle_k)
    p.etiqueta(fin_j)
    si_ne_c(p, FR_OK2, 1, sigue_c)
    # Candidata valida: debe estar bloqueada antes.
    p.copia_slot(BL_SEQ, FR_SEQ)
    p.copia_slot(BL_NMEM, FR_NMEM)
    p.copia_slot(BL_EXTRA, FR_CAND)
    llama(p, "f_bloqueado")
    si_eq_c(p, BL_RES, 1, sigue_c)
    p.pon(FR_OK, 0).jmp(fin)
    p.etiqueta(sigue_c).inc(FR_CAND).jmp(bucle_c)
    p.etiqueta(fin).n("RET")
    return p


def _sub_marco(p):
    # FR_RES=1 si algun destino de app o de un miembro
    # prueba el marco causa5 (ver f_marco_destino).
    p.etiqueta("f_marco")
    p.pon(FR_RES, 0).pon(FR_SRC_I, 0)
    fin, hallado = p.nueva("fr_f"), p.nueva("fr_h")
    bucle, fin_b = p.nueva("fr_app"), p.nueva("fr_app_f")
    p.etiqueta(bucle)
    si_ge(p, FR_SRC_I, F_NAPP, fin_b)
    app_carga(p, FR_OFF, FR_SRC_I, 0)
    app_carga(p, FR_LEN, FR_SRC_I, 1)
    llama(p, "f_marco_destino")
    si_eq_c(p, FR_OK, 1, hallado)
    p.inc(FR_SRC_I).jmp(bucle)
    p.etiqueta(fin_b).pon(FR_SRC_I, 0)
    bucle, fin_b = p.nueva("fr_mem"), p.nueva("fr_mem_f")
    p.etiqueta(bucle)
    si_ge(p, FR_SRC_I, FR_NMEM, fin_b)
    arr_carga(p, FR_SRC_MOD, MEM_OFF, FR_SRC_I)
    mod_carga(p, FR_SRC_START, FR_SRC_MOD, 6)
    mod_carga(p, FR_SRC_COUNT, FR_SRC_MOD, 7)
    p.pon(FR_SRC_J, 0)
    bucle_j, fin_j = p.nueva("fr_dep"), p.nueva("fr_dep_f")
    p.etiqueta(bucle_j)
    si_ge(p, FR_SRC_J, FR_SRC_COUNT, fin_j)
    suma_slots(p, FR_DEP, FR_SRC_START, FR_SRC_J)
    dep_carga(p, FR_OFF, FR_DEP, 0)
    dep_carga(p, FR_LEN, FR_DEP, 1)
    llama(p, "f_marco_destino")
    si_eq_c(p, FR_OK, 1, hallado)
    p.inc(FR_SRC_J).jmp(bucle_j)
    p.etiqueta(fin_j).inc(FR_SRC_I).jmp(bucle)
    p.etiqueta(fin_b).jmp(fin)
    p.etiqueta(hallado).pon(FR_RES, 1)
    p.etiqueta(fin).n("RET")
    return p


def _es_nombre_byte(p, byte_slot, ok):
    # Salta a ok si byte en [a-z0-9_-]; si no, cae.
    for lo, hi in ((97, 123), (48, 58)):
        fuera = p.nueva("nb_fuera")
        si_lt_c(p, byte_slot, lo, fuera)
        si_lt_c(p, byte_slot, hi, ok)
        p.etiqueta(fuera)
    si_eq_c(p, byte_slot, 95, ok)
    si_eq_c(p, byte_slot, 45, ok)
    return p


def _sub_linea(p):
    # Linea [F_LINE_S,F_LINE_E), campos en FIELD_OFF.
    p.etiqueta("f_linea")
    p.copia_slot(F_LINE_S, F_POS).copia_slot(F_SCAN, F_POS)
    bucle, fin_scan, error = (p.nueva("ln"), p.nueva("ln_fs"),
                              p.nueva("ln_err"))
    p.etiqueta(bucle)
    si_ge(p, F_SCAN, SRC_LEN, error)
    byte_en(p, LN_BYTE, F_SCAN)
    si_eq_c(p, LN_BYTE, 10, fin_scan)
    p.inc(F_SCAN).jmp(bucle)
    p.etiqueta(error)
    _err(p, 43, F_SCAN)
    p.etiqueta(fin_scan)
    p.copia_slot(F_LINE_E, F_SCAN)
    suma_const(p, F_POS, F_SCAN, 1)
    resta_slots(p, F_LEN, F_LINE_E, F_LINE_S)
    exige_menorig_const(p, F_LEN, MAX_LINEA, 44, F_LINE_S)
    # Imprimible 32..126.
    p.pon(F_I, 0)
    bucle, fin = p.nueva("ln_imp"), p.nueva("ln_imp_f")
    p.etiqueta(bucle)
    si_ge(p, F_I, F_LEN, fin)
    suma_slots(p, F_TMP, F_LINE_S, F_I)
    byte_en(p, LN_BYTE, F_TMP)
    exige_mayorig_const(p, LN_BYTE, 32, 41, F_LINE_S)
    exige_menorig_const(p, LN_BYTE, 126, 41, F_LINE_S)
    p.inc(F_I).jmp(bucle)
    p.etiqueta(fin)
    # Campos separados por '|', maximo 16.
    p.pon(F_NFIELD, 0)
    p.copia_slot(LN_START, F_LINE_S)
    p.copia_slot(F_I, F_LINE_S)
    bucle, guarda, fin = (p.nueva("ln_campo"),
                          p.nueva("ln_guarda"),
                          p.nueva("ln_campo_f"))
    p.etiqueta(bucle)
    si_ge(p, F_I, F_LINE_E, guarda)
    byte_en(p, LN_BYTE, F_I)
    si_eq_c(p, LN_BYTE, 124, guarda)
    p.inc(F_I).jmp(bucle)
    p.etiqueta(guarda)
    exige_menor_const(p, F_NFIELD, 16, 41, F_LINE_S)
    mul_c(p, F_IDX, F_NFIELD, 2)
    arr_guarda(p, LN_START, FIELD_OFF, F_IDX)
    p.inc(F_IDX)
    resta_slots(p, F_TMP, F_I, LN_START)
    arr_guarda(p, F_TMP, FIELD_OFF, F_IDX)
    p.inc(F_NFIELD)
    si_ge(p, F_I, F_LINE_E, fin)
    suma_const(p, LN_START, F_I, 1)
    p.inc(F_I).jmp(bucle)
    p.etiqueta(fin).n("RET")
    return p


def _sub_nombre_valida(p):
    p.etiqueta("f_nombre_valida")
    exige_mayorig_const(p, NV_LEN, 1, 42, NV_OFF)
    exige_menorig_const(p, NV_LEN, MAX_NOMBRE, 44, NV_OFF)
    p.pon(NV_I, 0)
    bucle, fin, ok = (p.nueva("nv"), p.nueva("nv_f"),
                      p.nueva("nv_ok"))
    p.etiqueta(bucle)
    si_ge(p, NV_I, NV_LEN, fin)
    suma_slots(p, NV_TMP, NV_OFF, NV_I)
    byte_en(p, NV_BYTE, NV_TMP)
    _es_nombre_byte(p, NV_BYTE, ok)
    _err(p, 42, NV_OFF)
    p.etiqueta(ok).inc(NV_I).jmp(bucle)
    p.etiqueta(fin).n("RET")
    return p


def _sub_version_valida(p):
    # PV_OFF/PV_LEN exacto a.b.c -> PV_VER0..2.
    p.etiqueta("f_version_valida")
    p.pon(PV_I, 0)
    for comp in range(3):
        p.pon(PV_VAL, 0).pon(PV_DIG, 0)
        bucle, fin = p.nueva("pv"), p.nueva("pv_f")
        p.etiqueta(bucle)
        si_ge(p, PV_I, PV_LEN, fin)
        suma_slots(p, PV_TMP, PV_OFF, PV_I)
        byte_en(p, PV_BYTE, PV_TMP)
        si_lt_c(p, PV_BYTE, 48, fin)
        si_ge_c(p, PV_BYTE, 58, fin)
        mul_c(p, PV_VAL, PV_VAL, 10)
        suma_slots(p, PV_VAL, PV_VAL, PV_BYTE)
        resta_c(p, PV_VAL, PV_VAL, 48)
        p.inc(PV_DIG).inc(PV_I)
        exige_menorig_const(p, PV_DIG, 7, 42, PV_OFF)
        p.jmp(bucle)
        p.etiqueta(fin)
        exige_mayorig_const(p, PV_DIG, 1, 42, PV_OFF)
        exige_menor_const(p, PV_VAL, MAX_COMP_VERSION,
                          44, PV_OFF)
        p.copia_slot((PV_VER0, PV_VER1, PV_VER2)[comp],
                     PV_VAL)
        if comp < 2:
            exige_menor(p, PV_I, PV_LEN, 42, PV_OFF)
            suma_slots(p, PV_TMP, PV_OFF, PV_I)
            byte_en(p, PV_BYTE, PV_TMP)
            exige_eq_const(p, PV_BYTE, 46, 42, PV_OFF)
            p.inc(PV_I)
    exige_eq(p, PV_I, PV_LEN, 42, PV_OFF)
    p.n("RET")
    return p


def _sub_campo_valida(p):
    p.etiqueta("f_campo_valida")
    exige_menorig_const(p, CV_LEN, MAX_CAMPO, 44, CV_OFF)
    no_vacio = p.nueva("cv_no_vacio")
    si_ne_c(p, CV_LEN, 0, no_vacio)
    exige_eq_const(p, CV_VACIO, 1, 41, CV_OFF)
    p.etiqueta(no_vacio)
    p.pon(CV_I, 0)
    bucle, fin, sigue = (p.nueva("cv"), p.nueva("cv_f"),
                         p.nueva("cv_s"))
    p.etiqueta(bucle)
    si_ge(p, CV_I, CV_LEN, fin)
    suma_slots(p, CV_TMP, CV_OFF, CV_I)
    byte_en(p, CV_BYTE, CV_TMP)
    si_eq_c(p, CV_ESPACIO, 1, sigue)
    exige_ne_const(p, CV_BYTE, 32, 41, CV_OFF)
    p.etiqueta(sigue).inc(CV_I).jmp(bucle)
    p.etiqueta(fin).n("RET")
    return p


def _sub_numero_valida(p):
    p.etiqueta("f_numero_valida")
    exige_mayorig_const(p, NUM_LEN, 1, 41, NUM_OFF)
    exige_menorig_const(p, NUM_LEN, 10, 41, NUM_OFF)
    p.pon(NUM_VAL, 0).pon(NUM_I, 0)
    bucle, fin = p.nueva("num"), p.nueva("num_f")
    p.etiqueta(bucle)
    si_ge(p, NUM_I, NUM_LEN, fin)
    suma_slots(p, NUM_TMP, NUM_OFF, NUM_I)
    byte_en(p, NUM_BYTE, NUM_TMP)
    exige_mayorig_const(p, NUM_BYTE, 48, 41, NUM_OFF)
    exige_menorig_const(p, NUM_BYTE, 57, 41, NUM_OFF)
    mul_c(p, NUM_VAL, NUM_VAL, 10)
    suma_slots(p, NUM_VAL, NUM_VAL, NUM_BYTE)
    resta_c(p, NUM_VAL, NUM_VAL, 48)
    p.inc(NUM_I).jmp(bucle)
    p.etiqueta(fin)
    exige_menorig(p, NUM_VAL, NUM_MAX, 44, NUM_OFF)
    p.n("RET")
    return p


def _sub_deps(p):
    # PD_OFF/PD_LEN deps texto; appende a DEP o APP.
    p.etiqueta("f_deps")
    p.pon(PD_COUNT, 0)
    p.copia_slot(PD_POS, PD_OFF)
    suma_slots(p, PD_END, PD_OFF, PD_LEN)
    fin = p.nueva("pd_f")
    # "-" pelado: cero requisitos.
    no_guion = p.nueva("pd_no_guion")
    si_ne_c(p, PD_LEN, 1, no_guion)
    byte_en(p, PD_BYTE, PD_OFF)
    si_eq_c(p, PD_BYTE, 45, fin)
    p.etiqueta(no_guion)
    grupo = p.nueva("pd_grupo")
    p.etiqueta(grupo)
    p.copia_slot(PD_NAME_OFF, PD_POS)
    bucle_nombre, fin_nombre, ok_nombre = (
        p.nueva("pd_nombre"), p.nueva("pd_nombre_f"),
        p.nueva("pd_nombre_ok"))
    p.etiqueta(bucle_nombre)
    si_ge(p, PD_POS, PD_END, fin_nombre)
    byte_en(p, PD_BYTE, PD_POS)
    _es_nombre_byte(p, PD_BYTE, ok_nombre)
    p.jmp(fin_nombre)
    p.etiqueta(ok_nombre).inc(PD_POS).jmp(bucle_nombre)
    p.etiqueta(fin_nombre)
    resta_slots(p, PD_NAME_LEN, PD_POS, PD_NAME_OFF)
    exige_mayorig_const(p, PD_NAME_LEN, 1, 42, PD_OFF)
    exige_menorig_const(p, PD_NAME_LEN, MAX_NOMBRE,
                        44, PD_OFF)
    p.copia_slot(HN_OFF, PD_NAME_OFF)
    p.copia_slot(HN_LEN, PD_NAME_LEN)
    llama(p, "f_hash_name")
    p.copia_slot(PD_NAME_HASH, HN_RES)
    req = p.nueva("pd_req")
    p.etiqueta(req)
    exige_menor(p, PD_POS, PD_END, 42, PD_OFF)
    byte_en(p, PD_BYTE, PD_POS)
    # Operador: >=0 <=1 >2 <3 ==4.
    casos = []
    for nombre in ("mayorig", "menorig", "mayor",
                   "menor", "igual"):
        casos.append(p.nueva("pd_op_" + nombre))
    tras_op = p.nueva("pd_tras_op")
    si_eq_c(p, PD_BYTE, 62, casos[2])
    si_eq_c(p, PD_BYTE, 60, casos[3])
    si_eq_c(p, PD_BYTE, 61, casos[4])
    _err(p, 42, PD_OFF)
    # > o >=
    p.etiqueta(casos[2]).pon(PD_OP, 2).inc(PD_POS)
    sigue = p.nueva("pd_op_s1")
    si_ge(p, PD_POS, PD_END, sigue)
    byte_en(p, PD_BYTE, PD_POS)
    si_ne_c(p, PD_BYTE, 61, sigue)
    p.pon(PD_OP, 0).inc(PD_POS)
    p.etiqueta(sigue).jmp(tras_op)
    # < o <=
    p.etiqueta(casos[3]).pon(PD_OP, 3).inc(PD_POS)
    sigue = p.nueva("pd_op_s2")
    si_ge(p, PD_POS, PD_END, sigue)
    byte_en(p, PD_BYTE, PD_POS)
    si_ne_c(p, PD_BYTE, 61, sigue)
    p.pon(PD_OP, 1).inc(PD_POS)
    p.etiqueta(sigue).jmp(tras_op)
    # == obligatorio
    p.etiqueta(casos[4]).pon(PD_OP, 4).inc(PD_POS)
    exige_menor(p, PD_POS, PD_END, 42, PD_OFF)
    byte_en(p, PD_BYTE, PD_POS)
    exige_eq_const(p, PD_BYTE, 61, 42, PD_OFF)
    p.inc(PD_POS)
    p.etiqueta(tras_op)
    # Version a.b.c en el flujo.
    for comp in range(3):
        p.pon(PD_VAL, 0).pon(PD_DIG, 0)
        bucle, fin_comp = p.nueva("pd_ver"), p.nueva("pd_ver_f")
        p.etiqueta(bucle)
        si_ge(p, PD_POS, PD_END, fin_comp)
        byte_en(p, PD_BYTE, PD_POS)
        si_lt_c(p, PD_BYTE, 48, fin_comp)
        si_ge_c(p, PD_BYTE, 58, fin_comp)
        mul_c(p, PD_VAL, PD_VAL, 10)
        suma_slots(p, PD_VAL, PD_VAL, PD_BYTE)
        resta_c(p, PD_VAL, PD_VAL, 48)
        p.inc(PD_DIG).inc(PD_POS)
        exige_menorig_const(p, PD_DIG, 7, 42, PD_OFF)
        p.jmp(bucle)
        p.etiqueta(fin_comp)
        exige_mayorig_const(p, PD_DIG, 1, 42, PD_OFF)
        exige_menor_const(p, PD_VAL, MAX_COMP_VERSION,
                          44, PD_OFF)
        p.copia_slot((PD_REQ0, PD_REQ1, PD_REQ2)[comp],
                     PD_VAL)
        if comp < 2:
            exige_menor(p, PD_POS, PD_END, 42, PD_OFF)
            byte_en(p, PD_BYTE, PD_POS)
            exige_eq_const(p, PD_BYTE, 46, 42, PD_OFF)
            p.inc(PD_POS)
    # Guarda requisito con limite acotado.
    exige_menor(p, PD_COUNT, PD_LIMITE, 44, PD_OFF)
    es_app, tras_guarda = p.nueva("pd_app"), p.nueva("pd_gf")
    si_eq_c(p, PD_ES_APP, 1, es_app)
    p.copia_slot(PD_IDX, F_NDEPS)
    dep_guarda(p, PD_NAME_OFF, PD_IDX, 0)
    dep_guarda(p, PD_NAME_LEN, PD_IDX, 1)
    dep_guarda(p, PD_NAME_HASH, PD_IDX, 2)
    dep_guarda(p, PD_OP, PD_IDX, 3)
    for k in range(3):
        dep_guarda(p, (PD_REQ0, PD_REQ1, PD_REQ2)[k],
                   PD_IDX, 4 + k)
    dep_guarda(p, PD_OWNER, PD_IDX, 7)
    p.inc(F_NDEPS).jmp(tras_guarda)
    p.etiqueta(es_app)
    p.copia_slot(PD_IDX, F_NAPP)
    app_guarda(p, PD_NAME_OFF, PD_IDX, 0)
    app_guarda(p, PD_NAME_LEN, PD_IDX, 1)
    app_guarda(p, PD_NAME_HASH, PD_IDX, 2)
    app_guarda(p, PD_OP, PD_IDX, 3)
    for k in range(3):
        app_guarda(p, (PD_REQ0, PD_REQ1, PD_REQ2)[k],
                   PD_IDX, 4 + k)
    app_guarda(p, PD_OWNER, PD_IDX, 7)
    p.inc(F_NAPP)
    p.etiqueta(tras_guarda).inc(PD_COUNT)
    si_ge(p, PD_POS, PD_END, fin)
    byte_en(p, PD_BYTE, PD_POS)
    coma, punto_coma = p.nueva("pd_coma"), p.nueva("pd_pc")
    si_eq_c(p, PD_BYTE, 44, coma)
    si_eq_c(p, PD_BYTE, 59, punto_coma)
    _err(p, 42, PD_OFF)
    p.etiqueta(coma).inc(PD_POS).jmp(req)
    p.etiqueta(punto_coma).inc(PD_POS).jmp(grupo)
    p.etiqueta(fin).n("RET")
    return p


def _campo_exige(p, indice, literal, codigo):
    campo_carga(p, F_OFF_TMP, F_LEN_TMP, indice)
    exige_eq_const(p, F_LEN_TMP, len(literal), codigo,
                   F_LINE_S)
    for k, c in enumerate(literal.encode()):
        suma_const(p, F_TMP, F_OFF_TMP, k)
        byte_en(p, F_BYTE, F_TMP)
        exige_eq_const(p, F_BYTE, c, codigo, F_LINE_S)
    return p


def _campo_es(p, indice, literal):
    # F_OK = 1 si campo calza literal.
    campo_carga(p, F_OFF_TMP, F_LEN_TMP, indice)
    p.pon(F_OK, 1)
    fin = p.nueva("campo_es_f")
    no = p.nueva("campo_es_no")
    si_ne_c(p, F_LEN_TMP, len(literal), no)
    for k, c in enumerate(literal.encode()):
        suma_const(p, F_TMP, F_OFF_TMP, k)
        byte_en(p, F_BYTE, F_TMP)
        si_ne_c(p, F_BYTE, c, no)
    p.jmp(fin)
    p.etiqueta(no).pon(F_OK, 0)
    p.etiqueta(fin)
    return p


def _valida_campo(p, indice, espacio=0, vacio=0):
    campo_carga(p, CV_OFF, CV_LEN, indice)
    p.pon(CV_ESPACIO, espacio).pon(CV_VACIO, vacio)
    return llama(p, "f_campo_valida")


def _valida_nombre_campo(p, indice):
    campo_carga(p, NV_OFF, NV_LEN, indice)
    return llama(p, "f_nombre_valida")


def _valida_version_campo(p, indice):
    campo_carga(p, PV_OFF, PV_LEN, indice)
    return llama(p, "f_version_valida")


def _valida_numero_campo(p, indice):
    campo_carga(p, NUM_OFF, NUM_LEN, indice)
    p.pon(NUM_MAX, 16777216)
    return llama(p, "f_numero_valida")


def _deps_campo(p, indice, owner_slot, limite, es_app):
    campo_carga(p, PD_OFF, PD_LEN, indice)
    if owner_slot is None:
        p.pon(PD_OWNER, 4294967295)
    else:
        p.copia_slot(PD_OWNER, owner_slot)
    p.pon(PD_LIMITE, limite).pon(PD_ES_APP, es_app)
    return llama(p, "f_deps")


def _espera_literal(p, literal, codigo):
    for c in literal:
        exige_menor(p, F_POS, SRC_LEN, codigo, F_POS)
        byte_en(p, F_BYTE, F_POS)
        exige_eq_const(p, F_BYTE, c, codigo, F_POS)
        p.inc(F_POS)
    return p


def _salta_bloque(p):
    # F_LEN bytes + '\n' exacto.
    suma_slots(p, F_TMP, F_POS, F_LEN)
    exige_menor(p, F_TMP, SRC_LEN, 43, F_POS)
    byte_en(p, F_BYTE, F_TMP)
    exige_eq_const(p, F_BYTE, 10, 43, F_POS)
    suma_const(p, F_POS, F_TMP, 1)
    return p


def _parse_fuente(p):
    # Paquete enlaza exacto + "dag\n"; deja POSB en los
    # numeros y huella sobre el paquete sin el marcador.
    p.pon(F_NMODS, 0).pon(F_NDEPS, 0).pon(F_NAPP, 0)
    p.pon(F_POS, 0)
    _espera_literal(p, b"VOID-ENLACE1\n", 40)
    llama(p, "f_linea")
    exige_eq_const(p, F_NFIELD, 6, 41, F_LINE_S)
    _campo_exige(p, 0, "app", 41)
    _valida_nombre_campo(p, 1)
    _valida_version_campo(p, 2)
    _valida_campo(p, 3)
    _deps_campo(p, 4, None, MAX_APP_REQS, 1)
    _valida_campo(p, 5)
    llama(p, "f_linea")
    exige_eq_const(p, F_NFIELD, 2, 41, F_LINE_S)
    _campo_exige(p, 0, "main", 41)
    _valida_numero_campo(p, 1)
    p.copia_slot(F_LEN, NUM_VAL)
    _salta_bloque(p)
    bucle_mod, fin_mod = p.nueva("parse_mod"), p.nueva("parse_fin")
    p.etiqueta(bucle_mod)
    llama(p, "f_linea")
    no_fin = p.nueva("parse_no_fin")
    si_ne_c(p, F_NFIELD, 1, no_fin)
    _campo_es(p, 0, "fin")
    si_eq_c(p, F_OK, 1, fin_mod)
    p.etiqueta(no_fin)
    exige_eq_const(p, F_NFIELD, 12, 40, F_LINE_S)
    _campo_exige(p, 0, "mod", 40)
    exige_menor_const(p, F_NMODS, MAX_MODS, 44, F_LINE_S)
    p.copia_slot(F_CURMOD, F_NMODS)
    campo_carga(p, F_NAME_OFF, F_NAME_LEN, 1)
    p.copia_slot(NV_OFF, F_NAME_OFF)
    p.copia_slot(NV_LEN, F_NAME_LEN)
    llama(p, "f_nombre_valida")
    mod_guarda(p, F_NAME_OFF, F_CURMOD, 0)
    mod_guarda(p, F_NAME_LEN, F_CURMOD, 1)
    p.copia_slot(HN_OFF, F_NAME_OFF)
    p.copia_slot(HN_LEN, F_NAME_LEN)
    llama(p, "f_hash_name")
    mod_guarda(p, HN_RES, F_CURMOD, 2)
    _valida_version_campo(p, 2)
    for k in range(3):
        mod_guarda(p, (PV_VER0, PV_VER1, PV_VER2)[k],
                   F_CURMOD, 3 + k)
    _valida_campo(p, 3)
    _valida_numero_campo(p, 4)
    _valida_numero_campo(p, 5)
    p.copia_slot(F_BYTES_FIELD, NUM_VAL)
    # Huella manifiesto: 16 hex, no se compara al frag.
    campo_carga(p, F_OFF_TMP, F_LEN_TMP, 6)
    exige_eq_const(p, F_LEN_TMP, 16, 41, F_LINE_S)
    p.pon(F_J, 0)
    bucle_hex, fin_hex, ok_hex = (
        p.nueva("parse_hex"), p.nueva("parse_hex_f"),
        p.nueva("parse_hex_ok"))
    p.etiqueta(bucle_hex)
    si_ge_c(p, F_J, 16, fin_hex)
    suma_slots(p, F_TMP, F_OFF_TMP, F_J)
    byte_en(p, F_BYTE, F_TMP)
    for lo, hi in ((48, 58), (97, 103), (65, 71)):
        fuera = p.nueva("parse_hex_fuera")
        si_lt_c(p, F_BYTE, lo, fuera)
        si_lt_c(p, F_BYTE, hi, ok_hex)
        p.etiqueta(fuera)
    _err(p, 41, F_LINE_S)
    p.etiqueta(ok_hex).inc(F_J).jmp(bucle_hex)
    p.etiqueta(fin_hex)
    _valida_campo(p, 7)
    p.copia_slot(F_DEP_START, F_NDEPS)
    _deps_campo(p, 8, F_CURMOD, MAX_DEPS_MOD, 0)
    mod_guarda(p, F_DEP_START, F_CURMOD, 6)
    mod_guarda(p, PD_COUNT, F_CURMOD, 7)
    _valida_campo(p, 9)
    _valida_campo(p, 10)
    _valida_campo(p, 11, espacio=1, vacio=1)
    llama(p, "f_linea")
    exige_eq_const(p, F_NFIELD, 2, 41, F_LINE_S)
    _campo_exige(p, 0, "frag", 41)
    _valida_numero_campo(p, 1)
    exige_eq(p, NUM_VAL, F_BYTES_FIELD, 41, F_LINE_S)
    p.copia_slot(F_LEN, NUM_VAL)
    _salta_bloque(p)
    p.inc(F_NMODS).jmp(bucle_mod)
    p.etiqueta(fin_mod)
    p.copia_slot(F_DAGPOS, F_POS)
    _espera_literal(p, b"dag\n", 43)
    p.pon(F_HUELLA, FNV_BASE).pon(F_I, 0)
    bucle, fin = p.nueva("parse_huella"), p.nueva("parse_huella_f")
    p.etiqueta(bucle)
    si_ge(p, F_I, F_DAGPOS, fin)
    byte_en(p, F_BYTE, F_I)
    p.ld(1, F_HUELLA).ld(2, F_BYTE).n("XOR", 1, 2)
    p.const(7, FNV_PRIMO).n("MUL", 1, 7).st(1, F_HUELLA)
    p.inc(F_I).jmp(bucle)
    p.etiqueta(fin)
    p.copia_slot(POSB, F_POS)
    return p


def _carga_termino(p, idx_slot):
    mul_c(p, S_TMP2, idx_slot, 14)
    suma_slots(p, S_TMP, S_PPOS, S_TMP2)
    destinos = (S_TERM_TIPO, S_TERM_REP, S_TERM_LO0,
                S_TERM_LO1, S_TERM_LO2, S_TERM_HI0,
                S_TERM_HI1, S_TERM_HI2, S_TERM_AUX,
                S_TERM_AUX2, S_TERM_OP, S_TERM_REQ0,
                S_TERM_REQ1, S_TERM_REQ2)
    for k, destino in enumerate(destinos):
        num_en_off(p, destino, S_TMP, k)
    return p


def _miembro_carga(p, idx_slot, destino):
    suma_slots(p, S_TMP, S_PPOS, idx_slot)
    return num_en(p, destino, S_TMP)


def _hash_termino_en(p, hash_dst, len_dst):
    p.ld(1, S_TERM_AUX2).const(7, 32).n("SHL", 1, 7)
    p.ld(2, S_TERM_AUX).n("OR", 1, 2).st(1, hash_dst)
    return p.copia_slot(len_dst, S_TERM_OP)


def _guarda_termino(p):
    p.copia_slot(S_REP, S_TERM_REP)
    p.copia_slot(S_AUX, S_TERM_AUX)
    p.copia_slot(S_OP, S_TERM_OP)
    for k in range(3):
        p.copia_slot((S_REQ0, S_REQ1, S_REQ2)[k],
                     (S_TERM_REQ0, S_TERM_REQ1,
                      S_TERM_REQ2)[k])
        p.copia_slot((S_LO0, S_LO1, S_LO2)[k],
                     (S_TERM_LO0, S_TERM_LO1, S_TERM_LO2)[k])
        p.copia_slot((S_HI0, S_HI1, S_HI2)[k],
                     (S_TERM_HI0, S_TERM_HI1, S_TERM_HI2)[k])
    return _hash_termino_en(p, S_HASH, S_DEST_LEN)


def _pon_depende(p, mod_slot, off_slot, len_slot):
    p.copia_slot(MD_MOD, mod_slot)
    p.copia_slot(MD_OFF, off_slot).copia_slot(MD_LEN, len_slot)
    return llama(p, "f_mod_depende")


def _pon_impone(p, mod_slot, off_slot, len_slot,
                op_slot, req_slots):
    p.copia_slot(MI_MOD, mod_slot)
    p.copia_slot(MI_OFF, off_slot).copia_slot(MI_LEN, len_slot)
    p.copia_slot(MI_OP, op_slot)
    for k in range(3):
        p.copia_slot((MI_REQ0, MI_REQ1, MI_REQ2)[k],
                     req_slots[k])
    return llama(p, "f_mod_impone")


def _pon_nombre_presente(p, off_slot, len_slot):
    p.copia_slot(NP_OFF, off_slot).copia_slot(NP_LEN, len_slot)
    return llama(p, "f_nombre_presente")


def _pon_candidato(p, modo, off_slot, len_slot):
    p.pon(CE_MODE, modo)
    p.copia_slot(CE_OFF, off_slot).copia_slot(CE_LEN, len_slot)
    p.copia_slot(CE_NMEM, S_CUENTA)
    p.copia_slot(CE_PPOS, S_PPOS)
    p.copia_slot(CE_CUENTA, S_CUENTA)
    return llama(p, "f_candidato_existe")


def _minmax_ok(p, modo, rep_slot, off_slot, len_slot,
               op_slot, req_slots, lo_slots, hi_slots,
               ok_dst):
    p.pon(MM_MODE, modo).copia_slot(MM_REP, rep_slot)
    if off_slot is None:
        p.pon(MM_OFF, 0).pon(MM_LEN, 0)
    else:
        p.copia_slot(MM_OFF, off_slot)
        p.copia_slot(MM_LEN, len_slot)
    if op_slot is None:
        p.pon(MM_OP, 0).pon(MM_REQ0, 0)
        p.pon(MM_REQ1, 0).pon(MM_REQ2, 0)
    else:
        p.copia_slot(MM_OP, op_slot)
        for k in range(3):
            p.copia_slot((MM_REQ0, MM_REQ1, MM_REQ2)[k],
                         req_slots[k])
    llama(p, "f_minmax")
    p.pon(ok_dst, 1)
    no, fin = p.nueva("mmok_no"), p.nueva("mmok_f")
    si_ne_c(p, MM_FOUND, 1, no)
    for k in range(3):
        si_ne(p, (MM_LO0, MM_LO1, MM_LO2)[k], lo_slots[k], no)
        si_ne(p, (MM_HI0, MM_HI1, MM_HI2)[k], hi_slots[k], no)
    p.jmp(fin)
    p.etiqueta(no).pon(ok_dst, 0)
    p.etiqueta(fin)
    return p


def _despacked(p, packed_slot, ver_slots):
    p.ld(1, packed_slot).const(7, 42).n("SHR", 1, 7)
    p.st(1, ver_slots[0])
    p.ld(1, packed_slot).const(7, 21).n("SHR", 1, 7)
    p.const(7, 2097151).n("AND", 1, 7).st(1, ver_slots[1])
    p.ld(1, packed_slot).const(7, 2097151).n("AND", 1, 7)
    return p.st(1, ver_slots[2])


def _valida_fuente(p):
    # Segunda pasada sobre nodos ya validados en forma:
    # hojas exactas y terminos contra registro/app.
    p.pon(S_SEQ, 0)
    bucle, fin, siguiente = (p.nueva("f_nodo"),
                             p.nueva("f_nodo_f"),
                             p.nueva("f_nodo_sig"))
    p.etiqueta(bucle)
    si_ge(p, S_SEQ, NNODES, fin)
    meta_carga(p, S_TIPO, S_SEQ, 0)
    meta_carga(p, S_CAUSA, S_SEQ, 2)
    meta_carga(p, S_CUENTA, S_SEQ, 3)
    meta_carga(p, S_PPOS, S_SEQ, 4)
    # Indices de modulo validos.
    es_rango_idx = p.nueva("f_idx_rango")
    tras_idx = p.nueva("f_idx_tras")
    si_eq_c(p, S_TIPO, 1, es_rango_idx)
    p.pon(S_I, 0)
    bucle_i, fin_i = p.nueva("f_idx_ex"), p.nueva("f_idx_ex_f")
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_CUENTA, tras_idx)
    _miembro_carga(p, S_I, S_MOD)
    exige_menor(p, S_MOD, F_NMODS, 45, S_SEQ)
    p.inc(S_I).jmp(bucle_i)
    p.etiqueta(es_rango_idx).pon(S_I, 0)
    bucle_i = p.nueva("f_idx_rg")
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_CUENTA, tras_idx)
    _carga_termino(p, S_I)
    exige_menor(p, S_TERM_REP, F_NMODS, 45, S_SEQ)
    no_aux = p.nueva("f_idx_no_aux")
    si_ne_c(p, S_TERM_TIPO, 0, no_aux)
    exige_menor(p, S_TERM_AUX, F_NMODS, 45, S_SEQ)
    p.etiqueta(no_aux).inc(S_I).jmp(bucle_i)
    p.etiqueta(tras_idx)
    ex = [p.nueva(f"f_ex{c}") for c in range(6)]
    rg = [p.nueva(f"f_rg{c}") for c in range(6)]
    es_rango = p.nueva("f_es_rango")
    si_eq_c(p, S_TIPO, 1, es_rango)
    for c in range(6):
        si_eq_c(p, S_CAUSA, c, ex[c])
    _err(p, 45, S_SEQ)
    p.etiqueta(es_rango)
    for c in range(1, 6):
        si_eq_c(p, S_CAUSA, c, rg[c])
    _err(p, 45, S_SEQ)

    # Exacta causa0: destino app sin candidata.
    p.etiqueta(ex[0]).pon(S_OK, 0).pon(S_I, 0)
    bucle_i, fin_i, hallado = (
        p.nueva("f_ex0"), p.nueva("f_ex0_f"),
        p.nueva("f_ex0_h"))
    p.etiqueta(bucle_i)
    si_ge(p, S_I, F_NAPP, fin_i)
    app_carga(p, S_NAME_OFF, S_I, 0)
    app_carga(p, S_NAME_LEN, S_I, 1)
    _pon_candidato(p, 0, S_NAME_OFF, S_NAME_LEN)
    si_eq_c(p, CE_RES, 0, hallado)
    p.inc(S_I).jmp(bucle_i)
    p.etiqueta(hallado).pon(S_OK, 1)
    p.etiqueta(fin_i)
    exige_eq_const(p, S_OK, 1, 46, S_SEQ)
    p.jmp(siguiente)

    # Exacta causa1: [f] depende nombre ausente.
    p.etiqueta(ex[1])
    p.pon(S_I, 0)
    _miembro_carga(p, S_I, S_MOD)
    mod_carga(p, S_DEP_START, S_MOD, 6)
    mod_carga(p, S_DEP_COUNT, S_MOD, 7)
    p.pon(S_OK, 0).pon(S_I, 0)
    bucle_i, fin_i, hallado, sigue = (
        p.nueva("f_ex1"), p.nueva("f_ex1_f"),
        p.nueva("f_ex1_h"), p.nueva("f_ex1_s"))
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_DEP_COUNT, fin_i)
    suma_slots(p, S_K, S_DEP_START, S_I)
    dep_carga(p, S_NAME_OFF, S_K, 0)
    dep_carga(p, S_NAME_LEN, S_K, 1)
    _pon_nombre_presente(p, S_NAME_OFF, S_NAME_LEN)
    si_eq_c(p, NP_RES, 0, hallado)
    p.etiqueta(sigue).inc(S_I).jmp(bucle_i)
    p.etiqueta(hallado).pon(S_OK, 1)
    p.etiqueta(fin_i)
    exige_eq_const(p, S_OK, 1, 47, S_SEQ)
    p.jmp(siguiente)

    # Exacta causa2: destino comun sin candidata.
    p.etiqueta(ex[2])
    p.pon(S_I, 0)
    bucle_i, fin_i = p.nueva("f_ex2_mem"), p.nueva("f_ex2_mem_f")
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_CUENTA, fin_i)
    _miembro_carga(p, S_I, S_MOD)
    arr_guarda(p, S_MOD, MEM_OFF, S_I)
    p.inc(S_I).jmp(bucle_i)
    p.etiqueta(fin_i).pon(S_I, 0)
    _miembro_carga(p, S_I, S_MOD)
    mod_carga(p, S_DEP_START, S_MOD, 6)
    mod_carga(p, S_DEP_COUNT, S_MOD, 7)
    p.pon(S_OK, 0).pon(S_I, 0)
    bucle_i, fin_i, hallado, sigue_i = (
        p.nueva("f_ex2"), p.nueva("f_ex2_f"),
        p.nueva("f_ex2_h"), p.nueva("f_ex2_s"))
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_DEP_COUNT, fin_i)
    suma_slots(p, S_K, S_DEP_START, S_I)
    dep_carga(p, S_NAME_OFF, S_K, 0)
    dep_carga(p, S_NAME_LEN, S_K, 1)
    p.pon(S_OK2, 1).pon(S_J, 0)
    bucle_j, fin_j, sigue_j = (p.nueva("f_ex2_j"),
                               p.nueva("f_ex2_j_f"),
                               p.nueva("f_ex2_j_s"))
    p.etiqueta(bucle_j)
    si_ge(p, S_J, S_CUENTA, fin_j)
    _miembro_carga(p, S_J, S_MOD)
    _pon_depende(p, S_MOD, S_NAME_OFF, S_NAME_LEN)
    si_eq_c(p, MD_RES, 1, sigue_j)
    p.pon(S_OK2, 0).jmp(fin_j)
    p.etiqueta(sigue_j).inc(S_J).jmp(bucle_j)
    p.etiqueta(fin_j)
    si_ne_c(p, S_OK2, 1, sigue_i)
    _pon_candidato(p, 1, S_NAME_OFF, S_NAME_LEN)
    si_eq_c(p, CE_RES, 0, hallado)
    p.etiqueta(sigue_i).inc(S_I).jmp(bucle_i)
    p.etiqueta(hallado).pon(S_OK, 1)
    p.etiqueta(fin_i)
    exige_eq_const(p, S_OK, 1, 48, S_SEQ)
    p.jmp(siguiente)

    # Exacta causa3: par con req violado en una direccion.
    p.etiqueta(ex[3]).pon(S_I, 0)
    _miembro_carga(p, S_I, S_MOD)
    p.pon(S_I, 1)
    _miembro_carga(p, S_I, S_MOD2)
    p.pon(S_OK, 0)
    fin_sec = p.nueva("f_ex3_f")
    for src, dst in ((S_MOD, S_MOD2), (S_MOD2, S_MOD)):
        si_eq_c(p, S_OK, 1, fin_sec)
        nombre_carga_mod(p, dst, S_NAME_OFF, S_NAME_LEN)
        ver_carga_mod(p, dst, (S_VER0, S_VER1, S_VER2))
        mod_carga(p, S_DEP_START, src, 6)
        mod_carga(p, S_DEP_COUNT, src, 7)
        p.pon(S_I, 0)
        bucle_i, fin_i, sigue, hallado = (
            p.nueva("f_ex3"), p.nueva("f_ex3_i_f"),
            p.nueva("f_ex3_s"), p.nueva("f_ex3_h"))
        p.etiqueta(bucle_i)
        si_ge(p, S_I, S_DEP_COUNT, fin_i)
        suma_slots(p, S_K, S_DEP_START, S_I)
        dep_carga(p, S_NAME2_OFF, S_K, 0)
        dep_carga(p, S_NAME2_LEN, S_K, 1)
        _pon_name_eq(p, S_NAME_OFF, S_NAME_LEN,
                     S_NAME2_OFF, S_NAME2_LEN)
        si_ne_c(p, NE_RES, 1, sigue)
        dep_carga(p, S_OP, S_K, 3)
        for k in range(3):
            dep_carga(p, (S_REQ0, S_REQ1, S_REQ2)[k],
                      S_K, 4 + k)
        _pon_cumple(p, (S_VER0, S_VER1, S_VER2), S_OP,
                    (S_REQ0, S_REQ1, S_REQ2))
        si_eq_c(p, CU_RES, 0, hallado)
        p.etiqueta(sigue).inc(S_I).jmp(bucle_i)
        p.etiqueta(hallado).pon(S_OK, 1)
        p.etiqueta(fin_i)
    p.etiqueta(fin_sec)
    exige_eq_const(p, S_OK, 1, 49, S_SEQ)
    p.jmp(siguiente)

    # Exacta causa4: ciclo contenido, nombres distintos.
    p.etiqueta(ex[4]).pon(S_I, 0)
    bucle_i, fin_i = p.nueva("f_ex4_i"), p.nueva("f_ex4_i_f")
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_CUENTA, fin_i)
    _miembro_carga(p, S_I, S_MOD)
    nombre_carga_mod(p, S_MOD, S_NAME_OFF, S_NAME_LEN)
    suma_const(p, S_J, S_I, 1)
    bucle_j, fin_j = p.nueva("f_ex4_j"), p.nueva("f_ex4_j_f")
    p.etiqueta(bucle_j)
    si_ge(p, S_J, S_CUENTA, fin_j)
    _miembro_carga(p, S_J, S_MOD2)
    nombre_carga_mod(p, S_MOD2, S_NAME2_OFF, S_NAME2_LEN)
    _pon_name_eq(p, S_NAME_OFF, S_NAME_LEN,
                 S_NAME2_OFF, S_NAME2_LEN)
    exige_eq_const(p, NE_RES, 0, 50, S_SEQ)
    p.inc(S_J).jmp(bucle_j)
    p.etiqueta(fin_j).inc(S_I).jmp(bucle_i)
    p.etiqueta(fin_i).pon(S_I, 0)
    bucle_i, fin_i = p.nueva("f_ex4_m"), p.nueva("f_ex4_m_f")
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_CUENTA, fin_i)
    _miembro_carga(p, S_I, S_MOD)
    nombre_carga_mod(p, S_MOD, S_NAME_OFF, S_NAME_LEN)
    p.pon(S_OK, 0).pon(S_OK2, 0).pon(S_J, 0)
    bucle_j, fin_j, sigue_j = (
        p.nueva("f_ex4_n"), p.nueva("f_ex4_n_f"),
        p.nueva("f_ex4_n_s"))
    p.etiqueta(bucle_j)
    si_ge(p, S_J, S_CUENTA, fin_j)
    si_eq(p, S_J, S_I, sigue_j)
    _miembro_carga(p, S_J, S_MOD2)
    nombre_carga_mod(p, S_MOD2, S_NAME2_OFF, S_NAME2_LEN)
    _pon_depende(p, S_MOD, S_NAME2_OFF, S_NAME2_LEN)
    no_ok = p.nueva("f_ex4_no_ok")
    si_ne_c(p, MD_RES, 1, no_ok)
    p.pon(S_OK, 1)
    p.etiqueta(no_ok)
    _pon_depende(p, S_MOD2, S_NAME_OFF, S_NAME_LEN)
    no_ok2 = p.nueva("f_ex4_no_ok2")
    si_ne_c(p, MD_RES, 1, no_ok2)
    p.pon(S_OK2, 1)
    p.etiqueta(no_ok2)
    p.etiqueta(sigue_j).inc(S_J).jmp(bucle_j)
    p.etiqueta(fin_j)
    exige_eq_const(p, S_OK, 1, 50, S_SEQ)
    exige_eq_const(p, S_OK2, 1, 50, S_SEQ)
    p.inc(S_I).jmp(bucle_i)
    p.etiqueta(fin_i)
    p.jmp(siguiente)

    # Exacta causa5 v66: re-derivar el marco contra
    # fuente (destino cuyas candidatas validas estan
    # bloqueadas por nodos anteriores).
    p.etiqueta(ex[5]).pon(S_I, 0)
    bucle_i, fin_i = p.nueva("f_ex5_mem"), p.nueva("f_ex5_mem_f")
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_CUENTA, fin_i)
    _miembro_carga(p, S_I, S_MOD)
    arr_guarda(p, S_MOD, MEM_OFF, S_I)
    p.inc(S_I).jmp(bucle_i)
    p.etiqueta(fin_i)
    p.copia_slot(FR_SEQ, S_SEQ)
    p.copia_slot(FR_NMEM, S_CUENTA)
    llama(p, "f_marco")
    exige_eq_const(p, FR_RES, 1, 56, S_SEQ)
    p.jmp(siguiente)

    # Rango causa1: falta con lo/hi de fuentes.
    p.etiqueta(rg[1]).pon(S_I, 0)
    _carga_termino(p, S_I)
    _guarda_termino(p)
    mod_carga(p, S_DEP_START, S_REP, 6)
    mod_carga(p, S_DEP_COUNT, S_REP, 7)
    p.pon(S_OK, 0).pon(S_I, 0)
    bucle_i, fin_i, hallado, sigue = (
        p.nueva("f_rg1"), p.nueva("f_rg1_f"),
        p.nueva("f_rg1_h"), p.nueva("f_rg1_s"))
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_DEP_COUNT, fin_i)
    suma_slots(p, S_K, S_DEP_START, S_I)
    dep_carga(p, S_NAME_OFF, S_K, 0)
    dep_carga(p, S_NAME_LEN, S_K, 1)
    dep_carga(p, S_TMP3, S_K, 2)
    si_ne(p, S_TMP3, S_HASH, sigue)
    si_ne(p, S_NAME_LEN, S_DEST_LEN, sigue)
    _pon_nombre_presente(p, S_NAME_OFF, S_NAME_LEN)
    si_ne_c(p, NP_RES, 0, sigue)
    _minmax_ok(p, 0, S_REP, S_NAME_OFF, S_NAME_LEN,
               None, None, (S_LO0, S_LO1, S_LO2),
               (S_HI0, S_HI1, S_HI2), S_TMP_OK)
    si_eq_c(p, S_TMP_OK, 1, hallado)
    p.etiqueta(sigue).inc(S_I).jmp(bucle_i)
    p.etiqueta(hallado).pon(S_OK, 1)
    p.etiqueta(fin_i)
    exige_eq_const(p, S_OK, 1, 51, S_SEQ)
    p.jmp(siguiente)

    # Rango causa2: fuentes sobre destino comun.
    p.etiqueta(rg[2]).pon(S_I, 0)
    _carga_termino(p, S_I)
    nombre_carga_mod(p, S_TERM_AUX, S_NAME_OFF, S_NAME_LEN)
    p.pon(S_I, 0)
    bucle_i, fin_i = p.nueva("f_rg2"), p.nueva("f_rg2_f")
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_CUENTA, fin_i)
    _carga_termino(p, S_I)
    nombre_carga_mod(p, S_TERM_AUX,
                     S_NAME2_OFF, S_NAME2_LEN)
    _pon_name_eq(p, S_NAME_OFF, S_NAME_LEN,
                 S_NAME2_OFF, S_NAME2_LEN)
    exige_eq_const(p, NE_RES, 1, 52, S_SEQ)
    _pon_impone(p, S_TERM_REP, S_NAME_OFF, S_NAME_LEN,
                S_TERM_OP,
                (S_TERM_REQ0, S_TERM_REQ1, S_TERM_REQ2))
    exige_eq_const(p, MI_RES, 1, 52, S_SEQ)
    _minmax_ok(p, 1, S_TERM_REP, S_NAME_OFF, S_NAME_LEN,
               S_TERM_OP,
               (S_TERM_REQ0, S_TERM_REQ1, S_TERM_REQ2),
               (S_TERM_LO0, S_TERM_LO1, S_TERM_LO2),
               (S_TERM_HI0, S_TERM_HI1, S_TERM_HI2),
               S_TMP_OK)
    exige_eq_const(p, S_TMP_OK, 1, 52, S_SEQ)
    p.inc(S_I).jmp(bucle_i)
    p.etiqueta(fin_i)
    _pon_candidato(p, 2, S_NAME_OFF, S_NAME_LEN)
    exige_eq_const(p, CE_RES, 0, 52, S_SEQ)
    p.jmp(siguiente)

    # Rango causa3: par + violador derivado.
    p.etiqueta(rg[3]).pon(S_I, 0)
    _carga_termino(p, S_I)
    _guarda_termino(p)
    p.pon(S_I, 1)
    _carga_termino(p, S_I)
    exige_eq(p, S_TERM_REP, S_AUX, 53, S_SEQ)
    nombre_carga_mod(p, S_AUX, S_NAME_OFF, S_NAME_LEN)
    ver_carga_mod(p, S_AUX, (S_VER0, S_VER1, S_VER2))
    _pon_impone(p, S_REP, S_NAME_OFF, S_NAME_LEN, S_OP,
                (S_REQ0, S_REQ1, S_REQ2))
    exige_eq_const(p, MI_RES, 1, 53, S_SEQ)
    _minmax_ok(p, 1, S_REP, S_NAME_OFF, S_NAME_LEN, S_OP,
               (S_REQ0, S_REQ1, S_REQ2),
               (S_LO0, S_LO1, S_LO2),
               (S_HI0, S_HI1, S_HI2), S_TMP_OK)
    exige_eq_const(p, S_TMP_OK, 1, 53, S_SEQ)
    # Packed req 21 bits por componente.
    p.ld(1, S_REQ0).const(7, 42).n("SHL", 1, 7)
    p.st(1, S_PACKED)
    p.ld(1, S_REQ1).const(7, 21).n("SHL", 1, 7)
    p.ld(2, S_PACKED).n("OR", 1, 2).st(1, S_PACKED)
    p.ld(1, S_PACKED).ld(2, S_REQ2).n("OR", 1, 2)
    p.st(1, S_PACKED)
    casos = [p.nueva(f"f_rg3_op{op}") for op in range(5)]
    tras = p.nueva("f_rg3_tras")
    for op in range(5):
        si_eq_c(p, S_OP, op, casos[op])
    _err(p, 53, S_SEQ)
    # op0 >=: [0, packed(req)-1], req != 0.0.0
    p.etiqueta(casos[0])
    op0_ok = p.nueva("f_rg3_op0_ok")
    si_ne_c(p, S_PACKED, 0, op0_ok)
    _err(p, 53, S_SEQ)
    p.etiqueta(op0_ok)
    p.pon(S_EXP_LO0, 0).pon(S_EXP_LO1, 0).pon(S_EXP_LO2, 0)
    resta_c(p, S_PACKED, S_PACKED, 1)
    _despacked(p, S_PACKED,
               (S_EXP_HI0, S_EXP_HI1, S_EXP_HI2))
    p.jmp(tras)
    # op1 <=: [packed(req)+1, infinito]
    p.etiqueta(casos[1])
    suma_const(p, S_PACKED, S_PACKED, 1)
    _despacked(p, S_PACKED,
               (S_EXP_LO0, S_EXP_LO1, S_EXP_LO2))
    for slot in (S_EXP_HI0, S_EXP_HI1, S_EXP_HI2):
        p.pon(slot, 2097152)
    p.jmp(tras)
    # op2 >: [0, req]
    p.etiqueta(casos[2])
    p.pon(S_EXP_LO0, 0).pon(S_EXP_LO1, 0).pon(S_EXP_LO2, 0)
    for k in range(3):
        p.copia_slot((S_EXP_HI0, S_EXP_HI1, S_EXP_HI2)[k],
                     (S_REQ0, S_REQ1, S_REQ2)[k])
    p.jmp(tras)
    # op3 <: [req, infinito]
    p.etiqueta(casos[3])
    for k in range(3):
        p.copia_slot((S_EXP_LO0, S_EXP_LO1, S_EXP_LO2)[k],
                     (S_REQ0, S_REQ1, S_REQ2)[k])
        p.pon((S_EXP_HI0, S_EXP_HI1, S_EXP_HI2)[k], 2097152)
    p.jmp(tras)
    # op4 ==: no es rango contiguo.
    p.etiqueta(casos[4])
    _err(p, 53, S_SEQ)
    p.etiqueta(tras)
    exige_ver_eq(p, (S_EXP_LO0, S_EXP_LO1, S_EXP_LO2),
                 (S_TERM_LO0, S_TERM_LO1, S_TERM_LO2), 53)
    exige_ver_eq(p, (S_EXP_HI0, S_EXP_HI1, S_EXP_HI2),
                 (S_TERM_HI0, S_TERM_HI1, S_TERM_HI2), 53)
    menor, dentro = p.nueva("f_rg3_menor"), p.nueva("f_rg3_dentro")
    salta_ver(p, (S_VER0, S_VER1, S_VER2),
              (S_EXP_LO0, S_EXP_LO1, S_EXP_LO2),
              menor, dentro, dentro)
    p.etiqueta(menor)
    _err(p, 53, S_SEQ)
    p.etiqueta(dentro)
    mayor, dentro2 = (p.nueva("f_rg3_mayor"),
                      p.nueva("f_rg3_dentro2"))
    salta_ver(p, (S_VER0, S_VER1, S_VER2),
              (S_EXP_HI0, S_EXP_HI1, S_EXP_HI2),
              dentro2, dentro2, mayor)
    p.etiqueta(mayor)
    _err(p, 53, S_SEQ)
    p.etiqueta(dentro2)
    _pon_cumple(p, (S_VER0, S_VER1, S_VER2), S_OP,
                (S_REQ0, S_REQ1, S_REQ2))
    exige_eq_const(p, CU_RES, 0, 53, S_SEQ)
    p.jmp(siguiente)

    # Rango causa4: ciclo por aristas.
    p.etiqueta(rg[4]).pon(S_I, 0)
    bucle_i, fin_i = p.nueva("f_rg4_d"), p.nueva("f_rg4_d_f")
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_CUENTA, fin_i)
    _carga_termino(p, S_I)
    _hash_termino_en(p, S_HASH, S_DEST_LEN)
    suma_const(p, S_J, S_I, 1)
    bucle_j, fin_j, sigue_j = (
        p.nueva("f_rg4_e"), p.nueva("f_rg4_e_f"),
        p.nueva("f_rg4_e_s"))
    p.etiqueta(bucle_j)
    si_ge(p, S_J, S_CUENTA, fin_j)
    _carga_termino(p, S_J)
    _hash_termino_en(p, S_TMP3, S_TMP2)
    si_ne(p, S_TMP3, S_HASH, sigue_j)
    si_ne(p, S_TMP2, S_DEST_LEN, sigue_j)
    _err(p, 54, S_SEQ)
    p.etiqueta(sigue_j).inc(S_J).jmp(bucle_j)
    p.etiqueta(fin_j).inc(S_I).jmp(bucle_i)
    p.etiqueta(fin_i).pon(S_I, 0)
    bucle_i, fin_i = p.nueva("f_rg4"), p.nueva("f_rg4_f")
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_CUENTA, fin_i)
    _carga_termino(p, S_I)
    _guarda_termino(p)
    mod_carga(p, S_DEP_START, S_REP, 6)
    mod_carga(p, S_DEP_COUNT, S_REP, 7)
    p.pon(S_OK, 0).pon(S_J, 0)
    bucle_j, fin_j, hallado, sigue_j = (
        p.nueva("f_rg4_j"), p.nueva("f_rg4_j_f"),
        p.nueva("f_rg4_h"), p.nueva("f_rg4_j_s"))
    p.etiqueta(bucle_j)
    si_ge(p, S_J, S_DEP_COUNT, fin_j)
    suma_slots(p, S_K, S_DEP_START, S_J)
    dep_carga(p, S_NAME_OFF, S_K, 0)
    dep_carga(p, S_NAME_LEN, S_K, 1)
    dep_carga(p, S_TMP3, S_K, 2)
    si_ne(p, S_TMP3, S_HASH, sigue_j)
    si_ne(p, S_NAME_LEN, S_DEST_LEN, sigue_j)
    # Destino es nombre de algun rep.
    p.pon(S_OK2, 0).pon(S_K, 0)
    bucle_k, fin_k, sigue_k, hallado_k = (
        p.nueva("f_rg4_k"), p.nueva("f_rg4_k_f"),
        p.nueva("f_rg4_k_s"), p.nueva("f_rg4_k_h"))
    p.etiqueta(bucle_k)
    si_ge(p, S_K, S_CUENTA, fin_k)
    _carga_termino(p, S_K)
    nombre_carga_mod(p, S_TERM_REP,
                     S_NAME2_OFF, S_NAME2_LEN)
    _pon_name_eq(p, S_NAME_OFF, S_NAME_LEN,
                 S_NAME2_OFF, S_NAME2_LEN)
    si_eq_c(p, NE_RES, 1, hallado_k)
    p.etiqueta(sigue_k).inc(S_K).jmp(bucle_k)
    p.etiqueta(hallado_k).pon(S_OK2, 1)
    p.etiqueta(fin_k)
    si_ne_c(p, S_OK2, 1, sigue_j)
    _minmax_ok(p, 0, S_REP, S_NAME_OFF, S_NAME_LEN,
               None, None, (S_LO0, S_LO1, S_LO2),
               (S_HI0, S_HI1, S_HI2), S_TMP_OK)
    si_eq_c(p, S_TMP_OK, 1, hallado)
    p.etiqueta(sigue_j).inc(S_J).jmp(bucle_j)
    p.etiqueta(hallado).pon(S_OK, 1)
    p.etiqueta(fin_j)
    exige_eq_const(p, S_OK, 1, 54, S_SEQ)
    p.inc(S_I).jmp(bucle_i)
    p.etiqueta(fin_i)
    p.jmp(siguiente)

    # Rango causa5: equivalentes al rep.
    p.etiqueta(rg[5]).pon(S_I, 0)
    bucle_i, fin_i = p.nueva("f_rg5"), p.nueva("f_rg5_f")
    p.etiqueta(bucle_i)
    si_ge(p, S_I, S_CUENTA, fin_i)
    _carga_termino(p, S_I)
    _minmax_ok(p, 2, S_TERM_REP, None, None, None, None,
               (S_TERM_LO0, S_TERM_LO1, S_TERM_LO2),
               (S_TERM_HI0, S_TERM_HI1, S_TERM_HI2),
               S_TMP_OK)
    exige_eq_const(p, S_TMP_OK, 1, 55, S_SEQ)
    p.inc(S_I).jmp(bucle_i)
    p.etiqueta(fin_i)

    p.etiqueta(siguiente).inc(S_SEQ).jmp(bucle)
    p.etiqueta(fin)
    return p


def construye(llaves=None, fuente=False):
    decl = llaves if llaves is not None else ["LLAVE_DISCO_LEER"]
    p = P(declaraciones=decl)
    p.const(7, ARENA_FUENTE_TAM if fuente else ARENA_TAM)
    p.n("ALLOC", 0, 7)
    p.const(6, 0)
    p.n("READFILE", 1, 2).st(1, SRC_PTR).st(2, SRC_LEN)
    exige_menorig_const(p, SRC_LEN, 16777216, 1)
    if fuente:
        # Paquete exacto + "dag\n"; POSB queda en numeros.
        _parse_fuente(p)
    else:
        p.pon(POSB, 0)
    # Parseo: enteros decimales separados por espacio.
    p.pon(NNUM, 0).pon(INNUM, 0).pon(VAL, 0)
    p.etiqueta("parsea")
    p.ld(1, POSB).ld(2, SRC_LEN).n("CMP", 1, 2)
    p.salto("JAE", "parsea_fin")
    p.ld_byte_ptr(1, SRC_PTR, POSB).st(1, BYTEV)
    p.inc(POSB)
    for ws in (9, 10, 13, 32):
        es_ws = p.nueva("ws")
        p.ld(1, BYTEV).const(7, ws).n("CMP", 1, 7)
        p.salto("JEQ", es_ws)
        continue_ws = p.nueva("ws_no")
        p.jmp(continue_ws)
        p.etiqueta(es_ws)
        guarda = p.nueva("ws_g")
        p.ld(1, INNUM).const(7, 0).n("CMP", 1, 7)
        p.salto("JEQ", "parsea")
        exige_menor_const(p, NNUM, MAX_NUMS, 3)
        p.ld(1, VAL).st_arr(1, NUMS_OFF, NNUM)
        p.inc(NNUM).pon(INNUM, 0).jmp("parsea")
        p.etiqueta(continue_ws)
    # Digito o error.
    p.ld(1, BYTEV).const(7, 48).n("CMP", 1, 7)
    p.salto("JB", "mal_byte")
    p.ld(1, BYTEV).const(7, 58).n("CMP", 1, 7)
    p.salto("JAE", "mal_byte")
    ya = p.nueva("dig_ya")
    p.ld(1, INNUM).const(7, 1).n("CMP", 1, 7)
    p.salto("JEQ", ya)
    p.pon(VAL, 0).pon(INNUM, 1)
    p.etiqueta(ya)
    exige_menorig_const(p, VAL, 429496729, 2)
    p.ld(1, VAL).const(7, 10).n("MUL", 1, 7)
    p.ld(2, BYTEV).n("ADD", 1, 2)
    p.const(7, 48).n("SUB", 1, 7).st(1, VAL)
    exige_menorig_const(p, VAL, 4294967295, 2)
    p.jmp("parsea")
    p.etiqueta("mal_byte")
    _err(p, 2, POSB)
    p.etiqueta("parsea_fin")
    sin_num = p.nueva("sin_num")
    p.ld(1, INNUM).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", sin_num)
    exige_menor_const(p, NNUM, MAX_NUMS, 3)
    p.ld(1, VAL).st_arr(1, NUMS_OFF, NNUM)
    p.inc(NNUM)
    p.etiqueta(sin_num)
    # Cabecera v62.
    p.pon(POS, 0)
    carga(p, TMP)
    exige_eq_const(p, TMP, 6200, 5)
    carga(p, CODE)
    # codigo en 20..22
    exige_mayorig_const(p, CODE, 20, 6)
    exige_menorig_const(p, CODE, 22, 6)
    carga(p, NEX)
    carga(p, NRG)
    carga(p, NPR)
    exige_menorig_const(p, NEX, 4096, 7)
    exige_menorig_const(p, NRG, 4096, 7)
    suma_slots(p, NNODES, NEX, NRG)
    exige_menorig_const(p, NNODES, MAX_NODOS, 7)
    # NPR = min(8, NNODES)
    p.ld(1, NNODES).const(7, 8).n("CMP", 1, 7)
    chico = p.nueva("npr_chico")
    p.salto("JB", chico)
    exige_eq_const(p, NPR, 8, 8)
    tras_npr = p.nueva("npr_tras")
    p.jmp(tras_npr)
    p.etiqueta(chico)
    exige_eq(p, NPR, NNODES, 8)
    p.etiqueta(tras_npr)
    # Explicacion impresa: guardar y validar payload.
    p.pon(K, 0)
    p.etiqueta("ex_bucle")
    p.ld(1, K).ld(2, NPR).n("CMP", 1, 2)
    p.salto("JAE", "ex_fin")
    carga(p, H_TIPO)
    carga(p, H_IND)
    carga(p, H_CUENTA)
    exige_menorig_const(p, H_TIPO, 1, 9)
    exige_menorig_const(p, H_IND, 4095, 9)
    p.copia_slot(H_PPOS, POS)
    p.copia_slot(V_TIPO, H_TIPO)
    p.copia_slot(V_CUENTA, H_CUENTA)
    p.copia_slot(V_POS, H_PPOS)
    p.pon(V_CAUSA, 99)
    # El payload debe caber antes de validarlo.
    _payload_len(p, TMP, H_TIPO, H_CUENTA)
    suma_slots(p, TMP2, POS, TMP)
    exige_menorig(p, TMP2, NNUM, 4)
    p.n("CALL", p.lab("valida_payload"))
    print_guarda(p, H_TIPO, K, 0)
    print_guarda(p, H_IND, K, 1)
    print_guarda(p, H_CUENTA, K, 2)
    print_guarda(p, H_PPOS, K, 3)
    _payload_len(p, TMP, H_TIPO, H_CUENTA)
    suma_slots(p, POS, POS, TMP)
    p.inc(K).jmp("ex_bucle")
    p.etiqueta("ex_fin")
    # Cabecera v63.
    carga(p, TMP)
    exige_eq_const(p, TMP, 6300, 10)
    carga(p, CODE2)
    exige_eq(p, CODE2, CODE, 10)
    carga(p, TMP)
    exige_eq(p, TMP, NNODES, 10)
    # DAG nodo a nodo.
    p.pon(SEQ, 0).pon(NEXTEX, 0).pon(NEXTRG, 0).pon(EDGES, 0)
    p.etiqueta("dag_bucle")
    p.ld(1, SEQ).ld(2, NNODES).n("CMP", 1, 2)
    p.salto("JAE", "dag_fin")
    carga(p, TMP)
    exige_eq(p, TMP, SEQ, 11)
    carga(p, CUR_TIPO)
    carga(p, CUR_IND)
    carga(p, CUR_CAUSA)
    carga(p, CUR_CUENTA)
    carga(p, CUR_NANT)
    carga(p, CUR_OVER)
    exige_menorig_const(p, CUR_TIPO, 1, 12)
    exige_menorig_const(p, CUR_CAUSA, 5, 12)
    exige_menorig_const(p, CUR_CUENTA, 8, 12)
    exige_menorig_const(p, CUR_NANT, 8, 12)
    # Indice en orden de aprendizaje por tipo.
    es_rango = p.nueva("dag_rango")
    tras_ind = p.nueva("dag_ind_tras")
    p.ld(1, CUR_TIPO).const(7, 1).n("CMP", 1, 7)
    p.salto("JEQ", es_rango)
    exige_eq(p, CUR_IND, NEXTEX, 13)
    p.inc(NEXTEX).jmp(tras_ind)
    p.etiqueta(es_rango)
    exige_eq(p, CUR_IND, NEXTRG, 13)
    p.inc(NEXTRG)
    p.etiqueta(tras_ind)
    # Cuenta/antecedentes por tipo y causa.
    # Rango: causa != 0, cuenta>=1, causa1->1, causa3->2,
    # nant<=1, over=0. Exacta: causa0->0, 1->1, 2/4->>=1,
    # 3->2; nant solo en causa5; over>0 exige nant=8.
    es_rango = p.nueva("dag_rango2")
    tras_reglas = p.nueva("dag_reglas_tras")
    p.ld(1, CUR_TIPO).const(7, 1).n("CMP", 1, 7)
    p.salto("JEQ", es_rango)
    # exacta
    for causa, cuenta in ((0, 0), (1, 1), (3, 2)):
        sigue = p.nueva("dag_ex_causa")
        p.ld(1, CUR_CAUSA).const(7, causa).n("CMP", 1, 7)
        p.salto("JNE", sigue)
        exige_eq_const(p, CUR_CUENTA, cuenta, 14)
        p.etiqueta(sigue)
    for causa in (2, 4):
        sigue = p.nueva("dag_ex_causa")
        p.ld(1, CUR_CAUSA).const(7, causa).n("CMP", 1, 7)
        p.salto("JNE", sigue)
        exige_mayorig_const(p, CUR_CUENTA, 1, 14)
        p.etiqueta(sigue)
    es_marco = p.nueva("dag_marco")
    p.ld(1, CUR_CAUSA).const(7, 5).n("CMP", 1, 7)
    p.salto("JEQ", es_marco)
    exige_eq_const(p, CUR_NANT, 0, 15)
    exige_eq_const(p, CUR_OVER, 0, 15)
    p.jmp(tras_reglas)
    p.etiqueta(es_marco)
    sin_over = p.nueva("dag_sin_over")
    p.ld(1, CUR_OVER).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", sin_over)
    exige_eq_const(p, CUR_NANT, 8, 15)
    p.etiqueta(sin_over).jmp(tras_reglas)
    p.etiqueta(es_rango)
    exige_ne_const(p, CUR_CAUSA, 0, 14)
    exige_mayorig_const(p, CUR_CUENTA, 1, 14)
    sigue = p.nueva("dag_rg_c1")
    p.ld(1, CUR_CAUSA).const(7, 1).n("CMP", 1, 7)
    p.salto("JNE", sigue)
    exige_eq_const(p, CUR_CUENTA, 1, 14)
    p.etiqueta(sigue)
    sigue = p.nueva("dag_rg_c3")
    p.ld(1, CUR_CAUSA).const(7, 3).n("CMP", 1, 7)
    p.salto("JNE", sigue)
    exige_eq_const(p, CUR_CUENTA, 2, 14)
    p.etiqueta(sigue)
    exige_menorig_const(p, CUR_NANT, 1, 15)
    exige_eq_const(p, CUR_OVER, 0, 15)
    p.etiqueta(tras_reglas)
    # Antecedentes: < seq, distintos, guardados en meta.
    meta_guarda(p, CUR_TIPO, SEQ, 0)
    meta_guarda(p, CUR_IND, SEQ, 1)
    meta_guarda(p, CUR_CAUSA, SEQ, 2)
    meta_guarda(p, CUR_CUENTA, SEQ, 3)
    meta_guarda(p, CUR_NANT, SEQ, 5)
    meta_guarda(p, CUR_OVER, SEQ, 6)
    suma_slots(p, EDGES, EDGES, CUR_NANT)
    p.pon(J, 0).pon(CUR_ANT, 0)
    p.etiqueta("ant_bucle")
    p.ld(1, J).ld(2, CUR_NANT).n("CMP", 1, 2)
    p.salto("JAE", "ant_fin")
    carga(p, TMP)
    exige_menor(p, TMP, SEQ, 16)
    primero = p.nueva("ant_1")
    p.ld(1, J).const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", primero)
    p.copia_slot(CUR_ANT, TMP)
    p.etiqueta(primero)
    # distinto de los anteriores
    p.pon(I2, 0)
    p.etiqueta("ant_dist")
    p.ld(1, I2).ld(2, J).n("CMP", 1, 2)
    p.salto("JAE", "ant_dist_fin")
    suma_const(p, TMP3, I2, 8)
    meta_carga(p, TMP2, SEQ, 0)  # placeholder, se pisa abajo
    # meta[SEQ][8+I2] via indice calculado a mano
    p.ld(1, SEQ).const(7, 16).n("MUL", 1, 7)
    p.ld(2, TMP3).n("ADD", 1, 2).st(1, TMPIDX)
    p.ld_arr(1, META_OFF, TMPIDX).st(1, TMP2)
    exige_ne(p, TMP2, TMP, 16)
    p.inc(I2).jmp("ant_dist")
    p.etiqueta("ant_dist_fin")
    suma_const(p, TMP3, J, 8)
    p.ld(1, SEQ).const(7, 16).n("MUL", 1, 7)
    p.ld(2, TMP3).n("ADD", 1, 2).st(1, TMPIDX)
    p.ld(1, TMP).st_arr(1, META_OFF, TMPIDX)
    p.inc(J).jmp("ant_bucle")
    p.etiqueta("ant_fin")
    # Payload del nodo.
    p.copia_slot(CUR_PPOS, POS)
    meta_guarda(p, CUR_PPOS, SEQ, 4)
    _payload_len(p, TMP, CUR_TIPO, CUR_CUENTA)
    suma_slots(p, TMP2, POS, TMP)
    exige_menorig(p, TMP2, NNUM, 4)
    p.copia_slot(V_TIPO, CUR_TIPO)
    p.copia_slot(V_CUENTA, CUR_CUENTA)
    p.copia_slot(V_POS, CUR_PPOS)
    p.copia_slot(V_CAUSA, CUR_CAUSA)
    p.n("CALL", p.lab("valida_payload"))
    # Huella del payload pa' duplicados.
    p.pon(HASH_CUR, FNV_BASE)
    for slot in (CUR_TIPO, CUR_CUENTA):
        p.ld(1, HASH_CUR).ld(2, slot).n("XOR", 1, 2)
        p.const(7, FNV_PRIMO).n("MUL", 1, 7).st(1, HASH_CUR)
    _payload_len(p, TMP, CUR_TIPO, CUR_CUENTA)
    p.pon(HASH_I, 0)
    p.etiqueta("hash_bucle")
    p.ld(1, HASH_I).ld(2, TMP).n("CMP", 1, 2)
    p.salto("JAE", "hash_fin")
    suma_slots(p, TMPIDX, CUR_PPOS, HASH_I)
    num_en(p, TMP2, TMPIDX)
    p.ld(1, HASH_CUR).ld(2, TMP2).n("XOR", 1, 2)
    p.const(7, FNV_PRIMO).n("MUL", 1, 7).st(1, HASH_CUR)
    p.inc(HASH_I).jmp("hash_bucle")
    p.etiqueta("hash_fin")
    meta_guarda(p, HASH_CUR, SEQ, 7)
    _payload_len(p, TMP, CUR_TIPO, CUR_CUENTA)
    suma_slots(p, POS, POS, TMP)
    p.inc(SEQ).jmp("dag_bucle")
    p.etiqueta("dag_fin")
    exige_eq(p, NEXTEX, NEX, 13)
    exige_eq(p, NEXTRG, NRG, 13)
    carga(p, FINAL)
    exige_eq(p, FINAL, CODE, 17)
    exige_eq(p, POS, NNUM, 17)
    # Segunda pasada: rango deriva de su exacta.
    p.pon(SEQ, 0)
    p.etiqueta("rel_bucle")
    p.ld(1, SEQ).ld(2, NNODES).n("CMP", 1, 2)
    p.salto("JAE", "rel_fin")
    meta_carga(p, CUR_TIPO, SEQ, 0)
    meta_carga(p, CUR_CAUSA, SEQ, 2)
    meta_carga(p, CUR_CUENTA, SEQ, 3)
    meta_carga(p, CUR_PPOS, SEQ, 4)
    meta_carga(p, CUR_NANT, SEQ, 5)
    sigue = p.nueva("rel_sigue")
    p.ld(1, CUR_TIPO).const(7, 1).n("CMP", 1, 7)
    p.salto("JNE", sigue)
    p.ld(1, CUR_NANT).const(7, 1).n("CMP", 1, 7)
    p.salto("JNE", sigue)
    meta_carga(p, CUR_ANT, SEQ, 8)
    meta_carga(p, A_TIPO, CUR_ANT, 0)
    meta_carga(p, A_CAUSA, CUR_ANT, 2)
    meta_carga(p, A_CUENTA, CUR_ANT, 3)
    meta_carga(p, A_PPOS, CUR_ANT, 4)
    exige_eq_const(p, A_TIPO, 0, 33)
    exige_eq(p, A_CAUSA, CUR_CAUSA, 33)
    # Por causa.
    casos = {c: p.nueva(f"rel_c{c}") for c in (1, 2, 3, 4, 5)}
    for c in (1, 2, 3, 4, 5):
        p.ld(1, CUR_CAUSA).const(7, c).n("CMP", 1, 7)
        p.salto("JEQ", casos[c])
    _err(p, 33)
    # causa1: rep del termino = miembro exacto.
    p.etiqueta(casos[1])
    exige_eq_const(p, A_CUENTA, 1, 34)
    num_en_off(p, REL_TMP, CUR_PPOS, 1)
    num_en(p, REL_TMP2, A_PPOS)
    exige_eq(p, REL_TMP, REL_TMP2, 34)
    p.jmp(sigue)
    # causa2: cada rep es miembro de la exacta.
    p.etiqueta(casos[2])
    p.pon(REL_I, 0)
    p.etiqueta("rel_c2")
    p.ld(1, REL_I).ld(2, CUR_CUENTA).n("CMP", 1, 2)
    p.salto("JAE", sigue)
    p.ld(1, REL_I).const(7, 14).n("MUL", 1, 7)
    p.ld(2, CUR_PPOS).n("ADD", 1, 2)
    p.const(7, 1).n("ADD", 1, 7).st(1, TMPIDX)
    num_en(p, REL_TMP, TMPIDX)
    _miembro(p, REL_TMP, A_PPOS, A_CUENTA, 34)
    p.inc(REL_I).jmp("rel_c2")
    # causa3: {rep, aux} = miembros, violador rep = aux.
    p.etiqueta(casos[3])
    exige_eq_const(p, A_CUENTA, 2, 34)
    num_en_off(p, REL_TMP, CUR_PPOS, 1)       # rep req
    num_en_off(p, TMP3, CUR_PPOS, 8)          # aux destino
    num_en_off(p, TMP, CUR_PPOS, 15)          # rep violador
    exige_eq(p, TMP, TMP3, 34)
    _miembro(p, REL_TMP, A_PPOS, A_CUENTA, 34)
    _miembro(p, TMP3, A_PPOS, A_CUENTA, 34)
    exige_ne(p, REL_TMP, TMP3, 34)
    p.jmp(sigue)
    # causa4: reps distintos y miembros, misma cuenta.
    p.etiqueta(casos[4])
    exige_eq(p, CUR_CUENTA, A_CUENTA, 34)
    p.pon(REL_I, 0)
    p.etiqueta("rel_c4")
    p.ld(1, REL_I).ld(2, CUR_CUENTA).n("CMP", 1, 2)
    p.salto("JAE", sigue)
    p.ld(1, REL_I).const(7, 14).n("MUL", 1, 7)
    p.ld(2, CUR_PPOS).n("ADD", 1, 2)
    p.const(7, 1).n("ADD", 1, 7).st(1, TMPIDX)
    num_en(p, REL_TMP, TMPIDX)
    _miembro(p, REL_TMP, A_PPOS, A_CUENTA, 34)
    # distinto de reps anteriores: REL_J < REL_I
    p.pon(REL_J, 0)
    p.etiqueta("rel_c4_dist")
    p.ld(1, REL_J).ld(2, REL_I).n("CMP", 1, 2)
    p.salto("JAE", "rel_c4_dist_fin")
    p.ld(1, REL_J).const(7, 14).n("MUL", 1, 7)
    p.ld(2, CUR_PPOS).n("ADD", 1, 2)
    p.const(7, 1).n("ADD", 1, 7).st(1, TMPIDX)
    num_en(p, REL_TMP2, TMPIDX)
    exige_ne(p, REL_TMP2, REL_TMP, 34)
    p.inc(REL_J).jmp("rel_c4_dist")
    p.etiqueta("rel_c4_dist_fin")
    p.inc(REL_I).jmp("rel_c4")
    # causa5: reps en orden = miembros exactos.
    p.etiqueta(casos[5])
    exige_eq(p, CUR_CUENTA, A_CUENTA, 34)
    p.pon(REL_I, 0)
    p.etiqueta("rel_c5")
    p.ld(1, REL_I).ld(2, CUR_CUENTA).n("CMP", 1, 2)
    p.salto("JAE", sigue)
    p.ld(1, REL_I).const(7, 14).n("MUL", 1, 7)
    p.ld(2, CUR_PPOS).n("ADD", 1, 2)
    p.const(7, 1).n("ADD", 1, 7).st(1, TMPIDX)
    num_en(p, REL_TMP, TMPIDX)
    suma_slots(p, TMPIDX, A_PPOS, REL_I)
    num_en(p, REL_TMP2, TMPIDX)
    exige_eq(p, REL_TMP, REL_TMP2, 34)
    p.inc(REL_I).jmp("rel_c5")
    p.etiqueta(sigue)
    p.inc(SEQ).jmp("rel_bucle")
    p.etiqueta("rel_fin")
    # Sin payloads duplicados del mismo tipo.
    p.pon(SEQ, 0)
    p.etiqueta("dup_bucle")
    p.ld(1, SEQ).ld(2, NNODES).n("CMP", 1, 2)
    p.salto("JAE", "dup_fin")
    meta_carga(p, CUR_TIPO, SEQ, 0)
    meta_carga(p, CUR_CUENTA, SEQ, 3)
    meta_carga(p, CUR_PPOS, SEQ, 4)
    meta_carga(p, HASH_CUR, SEQ, 7)
    p.pon(NODESEQ, 0)
    p.etiqueta("dup_prev")
    p.ld(1, NODESEQ).ld(2, SEQ).n("CMP", 1, 2)
    p.salto("JAE", "dup_prev_fin")
    meta_carga(p, M_TIPO, NODESEQ, 0)
    meta_carga(p, M_CUENTA, NODESEQ, 3)
    meta_carga(p, M_PPOS, NODESEQ, 4)
    meta_carga(p, M_HASH, NODESEQ, 7)
    salta = p.nueva("dup_salta")
    p.ld(1, M_TIPO).ld(2, CUR_TIPO).n("CMP", 1, 2)
    p.salto("JNE", salta)
    p.ld(1, M_CUENTA).ld(2, CUR_CUENTA).n("CMP", 1, 2)
    p.salto("JNE", salta)
    p.ld(1, M_HASH).ld(2, HASH_CUR).n("CMP", 1, 2)
    p.salto("JNE", salta)
    # Misma huella: comparar payload entero.
    _payload_len(p, TMP, CUR_TIPO, CUR_CUENTA)
    p.pon(FOUND, 0).pon(J, 0)
    p.etiqueta("dup_cmp")
    p.ld(1, J).ld(2, TMP).n("CMP", 1, 2)
    p.salto("JAE", "dup_cmp_fin")
    suma_slots(p, TMPIDX, CUR_PPOS, J)
    num_en(p, TMP2, TMPIDX)
    suma_slots(p, TMPIDX, M_PPOS, J)
    num_en(p, TMP3, TMPIDX)
    difiere = p.nueva("dup_dif")
    p.ld(1, TMP2).ld(2, TMP3).n("CMP", 1, 2)
    p.salto("JNE", difiere)
    p.inc(J).jmp("dup_cmp")
    p.etiqueta(difiere).pon(FOUND, 1)
    p.etiqueta("dup_cmp_fin")
    exige_eq_const(p, FOUND, 1, 35)
    p.etiqueta(salta)
    p.inc(NODESEQ).jmp("dup_prev")
    p.etiqueta("dup_prev_fin")
    p.inc(SEQ).jmp("dup_bucle")
    p.etiqueta("dup_fin")
    # Explicacion = las mas chicas del DAG, payload igual.
    p.pon(K, 0)
    p.etiqueta("sel_bucle")
    p.ld(1, K).ld(2, NPR).n("CMP", 1, 2)
    p.salto("JAE", "sel_fin")
    print_carga(p, P_TIPO, K, 0)
    print_carga(p, P_IND, K, 1)
    print_carga(p, P_CUENTA, K, 2)
    print_carga(p, P_PPOS, K, 3)
    p.pon(P_RANK, 1)
    pr = p.nueva("sel_pr")
    p.ld(1, P_TIPO).const(7, 1).n("CMP", 1, 7)
    p.salto("JNE", pr)
    p.pon(P_RANK, 0)
    p.etiqueta(pr)
    p.pon(FOUND, 0).pon(COUNTLESS, 0).pon(NODESEQ, 0)
    p.etiqueta("sel_nodo")
    p.ld(1, NODESEQ).ld(2, NNODES).n("CMP", 1, 2)
    p.salto("JAE", "sel_nodo_fin")
    meta_carga(p, M_TIPO, NODESEQ, 0)
    meta_carga(p, M_IND, NODESEQ, 1)
    meta_carga(p, M_CUENTA, NODESEQ, 3)
    meta_carga(p, M_PPOS, NODESEQ, 4)
    p.pon(M_RANK, 1)
    mr = p.nueva("sel_mr")
    p.ld(1, M_TIPO).const(7, 1).n("CMP", 1, 7)
    p.salto("JNE", mr)
    p.pon(M_RANK, 0)
    p.etiqueta(mr)
    # Clave menor que la impresa?
    menor = p.nueva("sel_menor")
    no_menor = p.nueva("sel_no_menor")
    p.ld(1, M_CUENTA).ld(2, P_CUENTA).n("CMP", 1, 2)
    p.salto("JB", menor)
    p.salto("JNE", no_menor)
    p.ld(1, M_RANK).ld(2, P_RANK).n("CMP", 1, 2)
    p.salto("JB", menor)
    p.salto("JNE", no_menor)
    p.ld(1, M_IND).ld(2, P_IND).n("CMP", 1, 2)
    p.salto("JB", menor)
    p.jmp(no_menor)
    p.etiqueta(menor).inc(COUNTLESS)
    p.etiqueta(no_menor)
    # Mismo nodo impreso?
    no_match = p.nueva("sel_no_match")
    p.ld(1, M_TIPO).ld(2, P_TIPO).n("CMP", 1, 2)
    p.salto("JNE", no_match)
    p.ld(1, M_IND).ld(2, P_IND).n("CMP", 1, 2)
    p.salto("JNE", no_match)
    p.pon(FOUND, 1)
    exige_eq(p, M_CUENTA, P_CUENTA, 36)
    _payload_len(p, TMP, P_TIPO, P_CUENTA)
    p.pon(J, 0)
    p.etiqueta("sel_cmp")
    p.ld(1, J).ld(2, TMP).n("CMP", 1, 2)
    p.salto("JAE", "sel_cmp_fin")
    suma_slots(p, TMPIDX, P_PPOS, J)
    num_en(p, TMP2, TMPIDX)
    suma_slots(p, TMPIDX, M_PPOS, J)
    num_en(p, TMP3, TMPIDX)
    exige_eq(p, TMP2, TMP3, 36)
    p.inc(J).jmp("sel_cmp")
    p.etiqueta("sel_cmp_fin")
    p.etiqueta(no_match)
    p.inc(NODESEQ).jmp("sel_nodo")
    p.etiqueta("sel_nodo_fin")
    exige_eq_const(p, FOUND, 1, 36)
    exige_eq(p, COUNTLESS, K, 37)
    p.inc(K).jmp("sel_bucle")
    p.etiqueta("sel_fin")
    if fuente:
        _valida_fuente(p)
    # Huella de todos los numeros, palabra a palabra.
    p.pon(CHECK, FNV_BASE).pon(I2, 0)
    p.etiqueta("check_bucle")
    p.ld(1, I2).ld(2, NNUM).n("CMP", 1, 2)
    p.salto("JAE", "check_fin")
    num_en(p, TMP, I2)
    p.ld(1, CHECK).ld(2, TMP).n("XOR", 1, 2)
    p.const(7, FNV_PRIMO).n("MUL", 1, 7).st(1, CHECK)
    p.inc(I2).jmp("check_bucle")
    p.etiqueta("check_fin")
    if fuente:
        p.const(1, 6500).n("PRINT", 1)
        for slot in (CODE, NNODES, EDGES, NEX, NRG,
                     F_NMODS, F_HUELLA, CHECK):
            p.ld(1, slot).n("PRINT", 1)
    else:
        p.const(1, 6400).n("PRINT", 1)
        for slot in (CODE, NNODES, EDGES, NEX, NRG, CHECK):
            p.ld(1, slot).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("invalido")
    p.const(1, 6501 if fuente else 6401).n("PRINT", 1)
    p.ld(1, ERR).n("PRINT", 1)
    p.ld(1, ERRPOS).n("PRINT", 1)
    p.const(7, 9).n("EXIT", 7)
    _valida_payload(p)
    if fuente:
        for sub in (_sub_linea, _sub_nombre_valida,
                    _sub_version_valida, _sub_campo_valida,
                    _sub_numero_valida, _sub_deps,
                    _sub_hash_name, _sub_name_eq,
                    _sub_cumple, _sub_mod_depende,
                    _sub_mod_impone, _sub_nombre_presente,
                    _sub_candidato_app, _sub_equivalente,
                    _sub_minmax, _sub_candidato_existe,
                    _sub_casa_termino, _sub_bloqueado,
                    _sub_marco_destino, _sub_marco):
            sub(p)
    return p


class ErrorDag(Exception):
    def __init__(self, codigo, pos=0):
        super().__init__(f"dag invalido {codigo} en {pos}")
        self.codigo = codigo
        self.pos = pos


def _payload_oraculo(nums, pos, tipo, cuenta, causa):
    if tipo == 0:
        if cuenta > 8:
            raise ErrorDag(21, pos)
        payload = nums[pos:pos + cuenta]
        if any(v >= 1 << 31 for v in payload):
            raise ErrorDag(22, pos)
        if any(b <= a for a, b in zip(payload, payload[1:])):
            raise ErrorDag(23, pos)
        return payload
    if not 1 <= cuenta <= 8:
        raise ErrorDag(24, pos)
    payload = nums[pos:pos + cuenta * 14]
    for i in range(cuenta):
        t = payload[i * 14:(i + 1) * 14]
        tipo_t, rep = t[0], t[1]
        lo, hi = t[2:5], t[5:8]
        aux, aux2, op, req = t[8], t[9], t[10], t[11:14]
        if tipo_t > 3 or rep >= 1 << 31:
            raise ErrorDag(25, pos)
        if any(v > 4194304 for v in lo + hi + req):
            raise ErrorDag(26, pos)
        if lo > hi:
            raise ErrorDag(27, pos)
        if tipo_t == 0:
            if aux >= 1 << 31 or aux2 or op > 4:
                raise ErrorDag(28, pos)
        elif tipo_t == 1:
            if aux or aux2 or op or any(req):
                raise ErrorDag(29, pos)
        elif tipo_t == 2:
            if not 1 <= op <= 255 or any(req):
                raise ErrorDag(30, pos)
        else:
            if aux or aux2 or op or any(req):
                raise ErrorDag(31, pos)
        if causa != 99:
            esperado = {1: (2,), 2: (0,), 4: (2,), 5: (3,)}
            if causa in esperado:
                if tipo_t != esperado[causa][0]:
                    raise ErrorDag(32, pos)
            elif causa == 3:
                if tipo_t != (0 if i == 0 else 1):
                    raise ErrorDag(32, pos)
            else:
                raise ErrorDag(32, pos)
    return payload


def valida_oraculo(nums):
    # Espejo Python del verificador en signos.
    pos = 0

    def carga(codigo=4):
        nonlocal pos
        if pos >= len(nums):
            raise ErrorDag(codigo, pos)
        v = nums[pos]
        pos += 1
        return v

    if carga(5) != 6200:
        raise ErrorDag(5, 0)
    code = carga()
    if not 20 <= code <= 22:
        raise ErrorDag(6, pos)
    nex, nrg, npr = carga(), carga(), carga()
    if nex > 4096 or nrg > 4096 or nex + nrg > MAX_NODOS:
        raise ErrorDag(7, pos)
    nnodes = nex + nrg
    if npr != min(8, nnodes):
        raise ErrorDag(8, pos)
    impresas = []
    for _ in range(npr):
        tipo, indice, cuenta = carga(), carga(), carga()
        if tipo > 1 or indice > 4095:
            raise ErrorDag(9, pos)
        largo = cuenta if tipo == 0 else cuenta * 14
        if pos + largo > len(nums):
            raise ErrorDag(4, pos)
        payload = _payload_oraculo(nums, pos, tipo, cuenta, 99)
        pos += largo
        impresas.append((tipo, indice, cuenta, payload))
    if carga(10) != 6300 or carga(10) != code \
            or carga(10) != nnodes:
        raise ErrorDag(10, pos)
    nodos = []
    next_ex = next_rg = 0
    edges = 0
    for seq in range(nnodes):
        if carga(11) != seq:
            raise ErrorDag(11, pos)
        tipo, indice, causa, cuenta, nant, over = \
            [carga() for _ in range(6)]
        if tipo > 1 or causa > 5 or cuenta > 8 or nant > 8:
            raise ErrorDag(12, pos)
        if tipo == 0:
            if indice != next_ex:
                raise ErrorDag(13, pos)
            next_ex += 1
            if (causa, cuenta) in ((0, 0), (1, 1), (3, 2)) \
                    or causa in (2, 4) and cuenta >= 1 \
                    or causa == 5:
                pass
            else:
                # cuenta exacta por causa, como en signos
                if causa in (0, 1, 3) or cuenta < 1:
                    raise ErrorDag(14, pos)
            if causa != 5 and (nant or over):
                raise ErrorDag(15, pos)
            if over and nant != 8:
                raise ErrorDag(15, pos)
        else:
            if indice != next_rg:
                raise ErrorDag(13, pos)
            next_rg += 1
            if causa == 0 or cuenta < 1 \
                    or causa == 1 and cuenta != 1 \
                    or causa == 3 and cuenta != 2:
                raise ErrorDag(14, pos)
            if nant > 1 or over:
                raise ErrorDag(15, pos)
        ants = [carga() for _ in range(nant)]
        if any(a >= seq for a in ants) \
                or len(set(ants)) != len(ants):
            raise ErrorDag(16, pos)
        edges += nant
        largo = cuenta if tipo == 0 else cuenta * 14
        if pos + largo > len(nums):
            raise ErrorDag(4, pos)
        payload = _payload_oraculo(nums, pos, tipo, cuenta,
                                   causa)
        pos += largo
        nodos.append(dict(seq=seq, tipo=tipo, indice=indice,
                          causa=causa, cuenta=cuenta,
                          ants=ants, over=over,
                          payload=payload))
    if next_ex != nex or next_rg != nrg:
        raise ErrorDag(13, pos)
    if carga(17) != code or pos != len(nums):
        raise ErrorDag(17, pos)
    # Rango deriva de su exacta.
    for nodo in nodos:
        if nodo["tipo"] != 1 or len(nodo["ants"]) != 1:
            continue
        padre = nodos[nodo["ants"][0]]
        if padre["tipo"] != 0 or padre["causa"] != nodo["causa"]:
            raise ErrorDag(33, nodo["seq"])
        reps = [nodo["payload"][i * 14 + 1]
                for i in range(nodo["cuenta"])]
        miembros = padre["payload"]
        causa = nodo["causa"]
        if causa == 1:
            if padre["cuenta"] != 1 or reps != miembros:
                raise ErrorDag(34, nodo["seq"])
        elif causa == 2:
            if any(r not in miembros for r in reps):
                raise ErrorDag(34, nodo["seq"])
        elif causa == 3:
            aux = nodo["payload"][8]
            viol = nodo["payload"][15]
            if padre["cuenta"] != 2 or viol != aux \
                    or reps[0] == aux \
                    or reps[0] not in miembros \
                    or aux not in miembros:
                raise ErrorDag(34, nodo["seq"])
        elif causa == 4:
            if nodo["cuenta"] != padre["cuenta"] \
                    or len(set(reps)) != len(reps) \
                    or any(r not in miembros for r in reps):
                raise ErrorDag(34, nodo["seq"])
        elif causa == 5:
            if nodo["cuenta"] != padre["cuenta"] \
                    or reps != miembros:
                raise ErrorDag(34, nodo["seq"])
    vistos = set()
    for nodo in nodos:
        clave = (nodo["tipo"], tuple(nodo["payload"]))
        if clave in vistos:
            raise ErrorDag(35, nodo["seq"])
        vistos.add(clave)
    # Explicacion = mas chicas del DAG.
    orden = sorted(
        nodos,
        key=lambda n: (n["cuenta"], 0 if n["tipo"] == 1 else 1,
                       n["indice"]))
    esperadas = [(n["tipo"], n["indice"], n["cuenta"],
                  n["payload"]) for n in orden[:npr]]
    if impresas != esperadas:
        raise ErrorDag(37, 0)
    huella = FNV_BASE
    for v in nums:
        huella = ((huella ^ v) * FNV_PRIMO) & MASCARA
    return (6400, code, nnodes, edges, nex, nrg, huella)


# --- v65 oraculo fuente: espejo del verificador en signos ---
# Codigos fuente: 40 estructura, 41 linea/campo, 42
# nombre/version/deps formato, 43 bloque/fin/dag, 44
# limite acotado, 45 indice de modulo, 46..50 exacta
# causa 0..4, 51..55 rango causa 1..5.

OPS_TEXTO = {">=": 0, "<=": 1, ">": 2, "<": 3, "==": 4}
INFINITO_VER = (2097152, 2097152, 2097152)


def _fnv_bytes(datos):
    h = FNV_BASE
    for b in datos:
        h = ((h ^ b) * FNV_PRIMO) & MASCARA
    return h


def _nombre_oraculo(texto, pos):
    if not re.fullmatch(r"[a-z0-9_-]+", texto or ""):
        raise ErrorDag(42, pos)
    if len(texto) > MAX_NOMBRE:
        raise ErrorDag(44, pos)
    return texto


def _version_oraculo(texto, pos):
    partes = texto.split(".")
    if len(partes) != 3:
        raise ErrorDag(42, pos)
    salida = []
    for parte in partes:
        if not parte.isdigit() or len(parte) > 7:
            raise ErrorDag(42, pos)
        valor = int(parte)
        if valor >= MAX_COMP_VERSION:
            raise ErrorDag(44, pos)
        salida.append(valor)
    return tuple(salida)


def _campo_oraculo(texto, pos, espacio=False, vacio=False):
    if len(texto) > MAX_CAMPO:
        raise ErrorDag(44, pos)
    if not texto and not vacio:
        raise ErrorDag(41, pos)
    minimo = 32 if espacio else 33
    if any(not minimo <= ord(c) <= 126 for c in texto):
        raise ErrorDag(41, pos)
    return texto


def _numero_oraculo(texto, pos, maximo=16777216):
    if not texto.isdigit() or len(texto) > 10:
        raise ErrorDag(41, pos)
    valor = int(texto)
    if valor > maximo:
        raise ErrorDag(44, pos)
    return valor


def _deps_oraculo(texto, pos, limite):
    # [(destino, op, version)] en orden de aparicion.
    if texto == "-":
        return []
    salida = []
    for grupo in texto.split(";"):
        m = re.fullmatch(
            r"([a-z0-9_-]+)((?:>=|<=|>|<|==)[0-9.]+"
            r"(?:,(?:>=|<=|>|<|==)[0-9.]+)*)", grupo)
        if not m:
            raise ErrorDag(42, pos)
        nombre = _nombre_oraculo(m.group(1), pos)
        for req in m.group(2).split(","):
            mm = re.fullmatch(r"(>=|<=|>|<|==)([0-9.]+)", req)
            salida.append((nombre, OPS_TEXTO[mm.group(1)],
                           _version_oraculo(mm.group(2), pos)))
            if len(salida) > limite:
                raise ErrorDag(44, pos)
    return salida


def _parse_paquete_oraculo(datos):
    if not isinstance(datos, (bytes, bytearray)):
        raise ErrorDag(40, 0)
    datos = bytes(datos)
    if len(datos) > 16777216:
        raise ErrorDag(44, 0)
    pos = 0
    magia = b"VOID-ENLACE1\n"
    if datos[:len(magia)] != magia:
        raise ErrorDag(40, 0)
    pos = len(magia)

    def linea():
        nonlocal pos
        fin = datos.find(b"\n", pos)
        if fin < 0:
            raise ErrorDag(43, pos)
        cruda = datos[pos:fin]
        inicio = pos
        pos = fin + 1
        if len(cruda) > MAX_LINEA:
            raise ErrorDag(44, inicio)
        if any(not 32 <= b <= 126 for b in cruda):
            raise ErrorDag(41, inicio)
        return cruda.decode("ascii"), inicio

    def salta(largo, inicio):
        nonlocal pos
        if pos + largo >= len(datos) \
                or datos[pos + largo:pos + largo + 1] != b"\n":
            raise ErrorDag(43, inicio)
        pos += largo + 1

    texto, inicio = linea()
    campos = texto.split("|")
    if len(campos) != 6 or campos[0] != "app":
        raise ErrorDag(41, inicio)
    _nombre_oraculo(campos[1], inicio)
    _version_oraculo(campos[2], inicio)
    _campo_oraculo(campos[3], inicio)
    app_reqs = _deps_oraculo(campos[4], inicio, MAX_APP_REQS)
    _campo_oraculo(campos[5], inicio)

    texto, inicio = linea()
    campos = texto.split("|")
    if len(campos) != 2 or campos[0] != "main":
        raise ErrorDag(41, inicio)
    salta(_numero_oraculo(campos[1], inicio), inicio)

    mods = []
    while True:
        texto, inicio = linea()
        campos = texto.split("|")
        if campos == ["fin"]:
            break
        if len(campos) != 12 or campos[0] != "mod":
            raise ErrorDag(40, inicio)
        if len(mods) >= MAX_MODS:
            raise ErrorDag(44, inicio)
        nombre = _nombre_oraculo(campos[1], inicio)
        version = _version_oraculo(campos[2], inicio)
        _campo_oraculo(campos[3], inicio)
        _numero_oraculo(campos[4], inicio)
        nbytes = _numero_oraculo(campos[5], inicio)
        if not re.fullmatch(r"[0-9a-fA-F]{16}", campos[6]):
            raise ErrorDag(41, inicio)
        _campo_oraculo(campos[7], inicio)
        deps = _deps_oraculo(campos[8], inicio, MAX_DEPS_MOD)
        _campo_oraculo(campos[9], inicio)
        _campo_oraculo(campos[10], inicio)
        _campo_oraculo(campos[11], inicio, espacio=True,
                       vacio=True)
        texto_frag, inicio_frag = linea()
        campos_frag = texto_frag.split("|")
        if len(campos_frag) != 2 or campos_frag[0] != "frag":
            raise ErrorDag(41, inicio_frag)
        largo = _numero_oraculo(campos_frag[1], inicio_frag)
        if largo != nbytes:
            raise ErrorDag(41, inicio_frag)
        salta(largo, inicio_frag)
        mods.append(dict(nombre=nombre, version=version,
                         deps=deps))
    if pos != len(datos):
        raise ErrorDag(43, pos)
    return dict(app_reqs=app_reqs, mods=mods,
                huella=_fnv_bytes(datos))


def _cumple_oraculo(version, op, req):
    if op == 0:
        return version >= req
    if op == 1:
        return version <= req
    if op == 2:
        return version > req
    if op == 3:
        return version < req
    return version == req


def _nodos_oraculo(nums):
    # Solo tras valida_oraculo: extrae nodos del DAG.
    pos = 5
    for _ in range(nums[4]):
        tipo, cuenta = nums[pos], nums[pos + 2]
        pos += 3 + (cuenta if tipo == 0 else cuenta * 14)
    nnodes = nums[pos + 2]
    pos += 3
    nodos = []
    for seq in range(nnodes):
        tipo, causa, cuenta, nant = (nums[pos + 1],
                                     nums[pos + 3],
                                     nums[pos + 4],
                                     nums[pos + 5])
        largo = cuenta if tipo == 0 else cuenta * 14
        payload = nums[pos + 7 + nant:
                       pos + 7 + nant + largo]
        nodos.append(dict(seq=seq, tipo=tipo, causa=causa,
                          cuenta=cuenta, payload=payload))
        pos += 7 + nant + largo
    return nodos


def _rango_violador_oraculo(op, req):
    # Rango [lo,hi] de versiones que violan op req, como
    # lo codifica modulos.explicacion (packed 21 bits).
    # == no es rango contiguo; >=0.0.0 no se viola.
    def packed(v):
        return (v[0] << 42) | (v[1] << 21) | v[2]

    def desde(valor):
        return (valor >> 42, (valor >> 21) & 0x1FFFFF,
                valor & 0x1FFFFF)

    if op == 0:
        if req == (0, 0, 0):
            return None
        return (0, 0, 0), desde(packed(req) - 1)
    if op == 1:
        return desde(packed(req) + 1), INFINITO_VER
    if op == 2:
        return (0, 0, 0), req
    if op == 3:
        return req, INFINITO_VER
    return None


def valida_fuente_oraculo(paquete_bytes, nums):
    # Espejo Python de eco/verifica-dag-fuente: paquete
    # exacto + DAG valido v64 + hojas contra fuente.
    fuente = _parse_paquete_oraculo(paquete_bytes)
    veredicto = valida_oraculo(nums)
    mods = fuente["mods"]
    app_reqs = fuente["app_reqs"]
    n_mods = len(mods)
    nombres = {m["nombre"] for m in mods}

    def depende(mod, destino):
        return any(d == destino for d, _, _ in mod["deps"])

    def impone(mod, destino, op, req):
        return (destino, op, req) in mod["deps"]

    def cumple_app(nombre, version):
        return all(_cumple_oraculo(version, op, req)
                   for d, op, req in app_reqs if d == nombre)

    def minmax(rep, predicado):
        versiones = [m["version"] for m in mods
                     if m["nombre"] == rep["nombre"]
                     and predicado(m)]
        if not versiones:
            return None
        return min(versiones), max(versiones)

    def equivalente(entrada, rep):
        if entrada["nombre"] != rep["nombre"]:
            return False
        if set(entrada["deps"]) != set(rep["deps"]):
            return False
        nombre = rep["nombre"]
        requisitos = [(op, req) for d, op, req in app_reqs
                      if d == nombre]
        for m in mods:
            requisitos.extend(
                (op, req) for d, op, req in m["deps"]
                if d == nombre)
        return all(
            _cumple_oraculo(entrada["version"], op, req)
            == _cumple_oraculo(rep["version"], op, req)
            for op, req in requisitos)

    nodos_dag = _nodos_oraculo(nums)

    def casa_termino(t, entrada):
        tipo, rep = t[0], mods[t[1]]
        lo, hi = tuple(t[2:5]), tuple(t[5:8])
        if not lo <= entrada["version"] <= hi:
            return False
        if tipo == 3:
            return equivalente(entrada, rep)
        if entrada["nombre"] != rep["nombre"]:
            return False
        if tipo == 1:
            return True
        if tipo == 0:
            return impone(entrada, mods[t[8]]["nombre"],
                          t[10], tuple(t[11:14]))
        huella = t[8] | (t[9] << 32)
        return any(_fnv_bytes(d.encode()) == huella
                   and len(d.encode()) == t[10]
                   for d, _, _ in entrada["deps"])

    def bloqueado(seq, conjunto):
        # Algun nodo anterior bloquea el conjunto de
        # indices: exacta subconjunto o rango casado.
        for previo in nodos_dag:
            if previo["seq"] >= seq:
                break
            if previo["tipo"] == 0:
                if set(previo["payload"]) <= set(conjunto):
                    return True
            else:
                terminos = [previo["payload"][i * 14:
                                              (i + 1) * 14]
                            for i in range(previo["cuenta"])]
                if all(any(casa_termino(t, mods[i])
                           for i in conjunto)
                       for t in terminos):
                    return True
        return False

    def marco_ok(seq, miembros):
        # v66: existe destino no miembro (app o miembro)
        # cuyas candidatas que cumplen app + miembros
        # estan bloqueadas por nodos anteriores.
        nombres_m = {mods[i]["nombre"] for i in miembros}
        destinos = []
        for d, _, _ in app_reqs:
            if d not in destinos:
                destinos.append(d)
        for i in miembros:
            for d, _, _ in mods[i]["deps"]:
                if d not in destinos:
                    destinos.append(d)
        for destino in destinos:
            if destino in nombres_m:
                continue
            reqs = [(op, req) for i in miembros
                    for d, op, req in mods[i]["deps"]
                    if d == destino]
            ok = True
            for idx, m in enumerate(mods):
                if m["nombre"] != destino:
                    continue
                if not cumple_app(destino, m["version"]):
                    continue
                if not all(_cumple_oraculo(m["version"],
                                           op, req)
                           for op, req in reqs):
                    continue
                if not bloqueado(seq, list(miembros) + [idx]):
                    ok = False
                    break
            if ok:
                return True
        return False

    for nodo in nodos_dag:
        seq, tipo, causa = (nodo["seq"], nodo["tipo"],
                            nodo["causa"])
        cuenta, payload = nodo["cuenta"], nodo["payload"]
        if tipo == 0:
            miembros = payload
            if any(i >= n_mods for i in miembros):
                raise ErrorDag(45, seq)
            if causa == 0:
                destinos = {d for d, _, _ in app_reqs}
                if not any(
                        not any(m["nombre"] == d and
                                cumple_app(d, m["version"])
                                for m in mods)
                        for d in destinos):
                    raise ErrorDag(46, seq)
            elif causa == 1:
                f = mods[miembros[0]]
                if not any(d not in nombres
                           for d, _, _ in f["deps"]):
                    raise ErrorDag(47, seq)
            elif causa == 2:
                primero = mods[miembros[0]]
                destinos = []
                for d, _, _ in primero["deps"]:
                    if d not in destinos:
                        destinos.append(d)
                ok = False
                for destino in destinos:
                    if not all(depende(mods[i], destino)
                               for i in miembros):
                        continue
                    reqs = [(op, req) for i in miembros
                            for d, op, req in mods[i]["deps"]
                            if d == destino]
                    if not any(
                            m["nombre"] == destino
                            and cumple_app(destino,
                                           m["version"])
                            and all(_cumple_oraculo(
                                m["version"], op, req)
                                for op, req in reqs)
                            for m in mods):
                        ok = True
                        break
                if not ok:
                    raise ErrorDag(48, seq)
            elif causa == 3:
                a, b = (mods[miembros[0]],
                        mods[miembros[1]])
                ok = any(
                    d == b["nombre"] and not _cumple_oraculo(
                        b["version"], op, req)
                    for d, op, req in a["deps"]) or any(
                    d == a["nombre"] and not _cumple_oraculo(
                        a["version"], op, req)
                    for d, op, req in b["deps"])
                if not ok:
                    raise ErrorDag(49, seq)
            elif causa == 4:
                nombres_m = [mods[i]["nombre"]
                             for i in miembros]
                ok = len(set(nombres_m)) == len(nombres_m)
                for i in miembros:
                    if not any(j != i and depende(
                            mods[i], mods[j]["nombre"])
                            for j in miembros):
                        ok = False
                    if not any(j != i and depende(
                            mods[j], mods[i]["nombre"])
                            for j in miembros):
                        ok = False
                if not ok:
                    raise ErrorDag(50, seq)
            elif causa == 5:
                if not marco_ok(seq, miembros):
                    raise ErrorDag(56, seq)
            continue
        terminos = [payload[i * 14:(i + 1) * 14]
                    for i in range(cuenta)]
        for t in terminos:
            if t[1] >= n_mods or (t[0] == 0 and t[8] >= n_mods):
                raise ErrorDag(45, seq)
        if causa == 1:
            t = terminos[0]
            rep = mods[t[1]]
            huella = t[8] | (t[9] << 32)
            lo, hi = tuple(t[2:5]), tuple(t[5:8])
            ok = False
            for destino, _, _ in rep["deps"]:
                if _fnv_bytes(destino.encode()) != huella \
                        or len(destino.encode()) != t[10]:
                    continue
                if destino in nombres:
                    continue
                if minmax(rep, lambda m, d=destino:
                          depende(m, d)) == (lo, hi):
                    ok = True
                    break
            if not ok:
                raise ErrorDag(51, seq)
        elif causa == 2:
            destino = mods[terminos[0][8]]["nombre"]
            ok = all(mods[t[8]]["nombre"] == destino
                     for t in terminos)
            for t in terminos:
                rep = mods[t[1]]
                op, req = t[10], tuple(t[11:14])
                if not impone(rep, destino, op, req):
                    ok = False
                if minmax(rep, lambda m, op=op, req=req:
                          impone(m, destino, op, req)) \
                        != (tuple(t[2:5]), tuple(t[5:8])):
                    ok = False
            reqs = [(t[10], tuple(t[11:14]))
                    for t in terminos]
            if any(m["nombre"] == destino
                   and cumple_app(destino, m["version"])
                   and all(_cumple_oraculo(m["version"],
                                           op, req)
                           for op, req in reqs)
                   for m in mods):
                ok = False
            if not ok:
                raise ErrorDag(52, seq)
        elif causa == 3:
            t0, t1 = terminos
            rep, aux = mods[t0[1]], mods[t0[8]]
            op, req = t0[10], tuple(t0[11:14])
            violador = _rango_violador_oraculo(op, req)
            ok = t1[1] == t0[8] and violador is not None
            if ok:
                ok = impone(rep, aux["nombre"], op, req)
                ok = ok and minmax(
                    rep, lambda m: impone(
                        m, aux["nombre"], op, req)) \
                    == (tuple(t0[2:5]), tuple(t0[5:8]))
                ok = ok and violador == (tuple(t1[2:5]),
                                         tuple(t1[5:8]))
                ok = ok and violador[0] <= aux["version"] \
                    <= violador[1]
                ok = ok and not _cumple_oraculo(
                    aux["version"], op, req)
            if not ok:
                raise ErrorDag(53, seq)
        elif causa == 4:
            reps = [mods[t[1]] for t in terminos]
            nombres_rep = {m["nombre"] for m in reps}
            huellas = [(t[8] | (t[9] << 32), t[10])
                       for t in terminos]
            ok = len(set(huellas)) == len(huellas)
            for t, rep in zip(terminos, reps):
                huella = t[8] | (t[9] << 32)
                lo, hi = tuple(t[2:5]), tuple(t[5:8])
                termino_ok = False
                for destino, _, _ in rep["deps"]:
                    if _fnv_bytes(destino.encode()) != huella \
                            or len(destino.encode()) != t[10]:
                        continue
                    if destino not in nombres_rep:
                        continue
                    if minmax(rep, lambda m, d=destino:
                              depende(m, d)) == (lo, hi):
                        termino_ok = True
                        break
                if not termino_ok:
                    ok = False
            if not ok:
                raise ErrorDag(54, seq)
        elif causa == 5:
            ok = True
            for t in terminos:
                rep = mods[t[1]]
                versiones = [m["version"] for m in mods
                             if equivalente(m, rep)]
                if (min(versiones), max(versiones)) \
                        != (tuple(t[2:5]), tuple(t[5:8])):
                    ok = False
            if not ok:
                raise ErrorDag(55, seq)
    return (6500, veredicto[1], veredicto[2], veredicto[3],
            veredicto[4], veredicto[5], n_mods,
            fuente["huella"], veredicto[6])
