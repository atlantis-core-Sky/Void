#!/usr/bin/env python3
# void v166: Ed25519 en signos, sin op nuevo.
# Pieza pa' la pareja tls-cliente-ed25519 /
# tls-servidor-ed25519: SHA-512 en signos,
# aritmetica de campo mod 2^255-19 con
# miembros de 32 bits, punto Edwards
# extendido (a=-1), firma determinista
# RFC 8032 desde semilla de 32 B y
# verificacion estricta [S]B = R +
# [H(R||A||M)]A con S < L, codificaciones
# canonicas (y < p, x=0 sin signo),
# punto en la curva y veto de orden
# chico ([8]P identidad) en A y R.
# v175: campo, pow, escalar y reduccion
# mod L siempre operan y eligen por
# mascara, sin saltos por bit secreto.
# Solo emite con la bandera
# ed25519 de hace_tls; programas viejos
# no lo llaman. Sin emojis.
import os, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_firma as hf
from hace_firma import (MSG, MLEN, I, J, POS, T1, T2,
                        T3, T4, T5, T6, BYTEV,
                        BLOQUE, NBLOQUES, A_, B_,
                        C_, D_, E_)

P255 = 2 ** 255 - 19
L255 = (2 ** 252
        + 27742317777372353535851937790883648493)
D255 = (-121665 * pow(121666, -1, P255)) % P255
D2_255 = (2 * D255) % P255
I255 = pow(2, (P255 - 1) // 4, P255)
BY255 = 4 * pow(5, -1, P255) % P255
BX255 = pow((BY255 * BY255 - 1)
            * pow(D255 * BY255 * BY255 + 1, -1,
                  P255),
            (P255 + 3) // 8, P255)
if BX255 & 1:
    BX255 = P255 - BX255
PL = [0xFFFFFFED] + [0xFFFFFFFF] * 6 + [0x7FFFFFFF]
LL = [(L255 >> (32 * i)) & 0xFFFFFFFF
      for i in range(8)]
M32 = 0xFFFFFFFF
MASCARA = (1 << 64) - 1

# Slots tras los de hace_tls (GEN_SHARED_LEN
# = 2990): solo la pareja ed25519 los usa.
(ED_A, ED_B, ED_DST, ED_I, ED_J, ED_CARRY,
 ED_TMP, ED_TMP2, ED_OK, ED_SIGN, ED_BIT,
 ED_PTR1, ED_PTR2, ED_PTR3, ED_MSG_LEN,
 ED_CONT, ED_GE, ED_SHA_LISTO, ED_MUL_Q,
 ED_MUL_OUT, ED_POW_IN, ED_POW_OUT,
 ED_AJ) = range(2991, 2991 + 23)

# Buffers tras GEN_PEER384_B (121920+96) en
# el hueco comun cliente/servidor, antes de
# CERT_B (131072) y de ARENA_TAM cliente.
ED_RR = 122112           # fe resultado, 64 B
ED_T = 122176            # producto 16 miembros
ED_F0 = 122368           # 16 temporales fe
def _f(i):
    return ED_F0 + 64 * i
ED_P_RES = 123456        # puntos extendidos
ED_P_Q = 123712
ED_P_TMP = 123968
ED_P_A = 124224
ED_P_R = 124480
ED_P_LHS = 124736
ED_P_RHS = 124992
ED_P_CHK = 125248
ED_P_RHS2 = 125504
ED_D_B = 125760          # d, 2d, I, Bx, By, cero
ED_D2_B = 125824
ED_I_B = 125888
ED_BX_B = 125952
ED_BY_B = 126016
ED_ZERO_B = 126080
ED_HASH_B = 126144       # digest SHA-512, 64 B
ED_MSG_B = 126208        # mensaje hash, 512 B
ED_SEED_B = 126720       # semilla, 32 B
ED_PUB_B = 126752        # publica fijada, 32 B
ED_SIG_B = 126784        # firma, 64 B
ED_AENC_B = 126848       # A codificada, 32 B
ED_RENC_B = 126880       # R codificada, 32 B
ED_PREFIX_B = 126912     # prefijo RFC 8032
ED_SCAL_B = 126944       # escalar bytes, 32 B
ED_A_SCAL_B = 126976     # a con clamp, 32 B
ED_SC_IN = 127008        # 16 miembros escalar
ED_SC_RES = 127136       # 8 miembros
ED_SC_A = 127200
ED_SC_K = 127264
ED_SC_S = 127328
ED_SC_TMP = 127392
ED_SC_R = 127456
ED_EXP_B = 127520        # exponente fe, 32 B
ED_FE_IN_B = 127552      # fe codificado entrada
ED_FE_OUT_B = 127584     # fe codificado salida
ED_W_B = 127616          # W SHA-512, 80 u64
ED_K_B = 128256          # K SHA-512, 80 u64
ED_BLK_B = 128896        # bloque SHA-512
ED_H_B = 129024          # H SHA-512, 8 u64
ED_SHA_OUT_B = 129088    # digest, 64 B
ED_PIN_B = 129152        # pin SPKI Ed, 32 B
ED_CERT_B = 129216       # cert Ed servidor, 832 B
ED_RUTA_B = 130048       # ruta clave Ed cwd


def _llama(p, nombre):
    return p.n("CALL", p.lab(nombre))


def pon_bytes(p, off, datos):
    for i, b in enumerate(datos):
        p.pon(ED_I, i).const(1, b)
        p.st_byte_arena(1, off, ED_I)
    return p


def copia_ed(p, dst, src, largo):
    # largo constante o ("slot", slot).
    p.pon(ED_I, 0)
    bucle = p.nueva("ed_copia")
    fin = p.nueva("ed_copia_fin")
    p.etiqueta(bucle)
    p.ld(1, ED_I)
    if isinstance(largo, tuple):
        p.ld(7, largo[1])
    else:
        p.const(7, largo)
    p.n("CMP", 1, 7).salto("JAE", fin)
    p.ld_byte_arena(1, src, ED_I)
    p.st_byte_arena(1, dst, ED_I)
    p.inc(ED_I).jmp(bucle)
    p.etiqueta(fin)
    return p


def fe_pon(p, off, valor):
    for i in range(8):
        p.pon(ED_I, i)
        p.const(1, (valor >> (32 * i)) & M32)
        p.st_arr(1, off, ED_I)
    return p


def fe_copia(p, src, dst):
    if src == dst:
        return p
    for i in range(8):
        p.pon(ED_I, i).ld_arr(1, src, ED_I)
        p.st_arr(1, dst, ED_I)
    return p


def fe_op(p, sub, a, b, dst):
    p.pon(ED_A, a)
    if b is not None:
        p.pon(ED_B, b)
    p.pon(ED_DST, dst)
    return _llama(p, sub)


def constantes(p):
    # Constantes de curva y bandera SHA-512.
    # Quien compone las emite una vez.
    fe_pon(p, ED_D_B, D255)
    fe_pon(p, ED_D2_B, D2_255)
    fe_pon(p, ED_I_B, I255)
    fe_pon(p, ED_BX_B, BX255)
    fe_pon(p, ED_BY_B, BY255)
    fe_pon(p, ED_ZERO_B, 0)
    p.pon(ED_SHA_LISTO, 0)
    return p


def _fe_ld_var(p, ptr_slot, i, dst):
    p.pon(ED_I, i)
    p.ld_arr_var(1, ptr_slot, ED_I).st(1, dst)
    return p


def _fe_st_var(p, ptr_slot, i, src):
    p.pon(ED_I, i).ld(1, src)
    p.st_arr_var(1, ptr_slot, ED_I)
    return p


def _sub_fe(p):
    # ed_fe_ajusta: ED_AJ[0..7] -= p si >= p,
    # dos veces. v175 resta siempre a ED_T y
    # elige por mascara segun borrow.
    p.etiqueta("ed_fe_ajusta")
    for _ in range(2):
        p.pon(ED_CARRY, 0)
        for i in range(8):
            _fe_ld_var(p, ED_AJ, i, ED_TMP)
            p.ld(1, ED_TMP).const(7, PL[i])
            p.n("SUB", 1, 7)
            p.ld(2, ED_CARRY).n("SUB", 1, 2)
            p.st(1, ED_TMP)
            p.ld(1, ED_TMP).const(7, 63)
            p.n("SHR", 1, 7).st(1, ED_CARRY)
            p.ld(1, ED_TMP).mascara32(1)
            p.pon(ED_I, i).st_arr(1, ED_T, ED_I)
        p.ld(1, ED_CARRY).const(7, 1)
        p.n("SUB", 1, 7).st(1, ED_GE)
        for i in range(8):
            _fe_ld_var(p, ED_AJ, i, ED_TMP)
            p.pon(ED_I, i).ld_arr(1, ED_T, ED_I)
            p.st(1, ED_TMP2)
            p.ld(1, ED_TMP).ld(2, ED_TMP2)
            p.n("XOR", 1, 2).ld(2, ED_GE)
            p.n("AND", 1, 2).ld(2, ED_TMP)
            p.n("XOR", 2, 1).st(2, ED_TMP)
            _fe_st_var(p, ED_AJ, i, ED_TMP)
    p.n("RET")
    # ed_fe_copia_rr: ED_DST = ED_RR
    p.etiqueta("ed_fe_copia_rr")
    for i in range(8):
        p.pon(ED_I, i).ld_arr(1, ED_RR, ED_I)
        p.st_arr_var(1, ED_DST, ED_I)
    p.n("RET")
    # suma mod p
    p.etiqueta("ed_fe_suma").pon(ED_CARRY, 0)
    for i in range(8):
        _fe_ld_var(p, ED_A, i, ED_TMP)
        _fe_ld_var(p, ED_B, i, ED_TMP2)
        p.ld(1, ED_TMP).ld(2, ED_TMP2).n("ADD", 1, 2)
        p.ld(2, ED_CARRY).n("ADD", 1, 2).st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, 32).n("SHR", 1, 7)
        p.st(1, ED_CARRY)
        p.ld(1, ED_TMP).mascara32(1).st(1, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, ED_RR, ED_I)
    p.ld(1, ED_CARRY).const(7, 38).n("MUL", 1, 7)
    p.st(1, ED_CARRY)
    for i in range(8):
        p.pon(ED_I, i).ld_arr(1, ED_RR, ED_I)
        p.st(1, ED_TMP)
        p.ld(1, ED_TMP).ld(2, ED_CARRY)
        p.n("ADD", 1, 2).st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, 32).n("SHR", 1, 7)
        p.st(1, ED_CARRY)
        p.ld(1, ED_TMP).mascara32(1).st(1, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, ED_RR, ED_I)
    p.pon(ED_AJ, ED_RR)
    _llama(p, "ed_fe_ajusta")
    _llama(p, "ed_fe_copia_rr")
    p.n("RET")
    # resta mod p
    p.etiqueta("ed_fe_resta").pon(ED_CARRY, 0)
    for i in range(8):
        _fe_ld_var(p, ED_A, i, ED_TMP)
        _fe_ld_var(p, ED_B, i, ED_TMP2)
        p.ld(1, ED_TMP).ld(2, ED_TMP2).n("SUB", 1, 2)
        p.ld(2, ED_CARRY).n("SUB", 1, 2).st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, 63).n("SHR", 1, 7)
        p.st(1, ED_CARRY)
        p.ld(1, ED_TMP).mascara32(1).st(1, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, ED_RR, ED_I)
    # v175: siempre suma p a ED_T y elige
    # por mascara = -borrow.
    p.copia_slot(ED_GE, ED_CARRY).pon(ED_CARRY, 0)
    for i in range(8):
        p.pon(ED_I, i).ld_arr(1, ED_RR, ED_I)
        p.st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, PL[i])
        p.n("ADD", 1, 7)
        p.ld(2, ED_CARRY).n("ADD", 1, 2)
        p.st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, 32)
        p.n("SHR", 1, 7).st(1, ED_CARRY)
        p.ld(1, ED_TMP).mascara32(1).st(1, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, ED_T, ED_I)
    p.const(1, 0).ld(2, ED_GE).n("SUB", 1, 2)
    p.st(1, ED_GE)
    for i in range(8):
        p.pon(ED_I, i).ld_arr(1, ED_RR, ED_I)
        p.st(1, ED_TMP)
        p.pon(ED_I, i).ld_arr(1, ED_T, ED_I)
        p.st(1, ED_TMP2)
        p.ld(1, ED_TMP).ld(2, ED_TMP2)
        p.n("XOR", 1, 2).ld(2, ED_GE)
        p.n("AND", 1, 2).ld(2, ED_TMP)
        p.n("XOR", 2, 1).st(2, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, ED_RR, ED_I)
    _llama(p, "ed_fe_copia_rr")
    p.n("RET")
    # mul mod p: producto 16 miembros y
    # fold 2^256 = 38 (como fe_mul v84).
    p.etiqueta("ed_fe_mul")
    for i in range(16):
        p.pon(ED_I, i).const(1, 0)
        p.st_arr(1, ED_T, ED_I)
    for i in range(8):
        p.pon(ED_CARRY, 0)
        for j in range(8):
            _fe_ld_var(p, ED_A, i, ED_TMP)
            _fe_ld_var(p, ED_B, j, ED_TMP2)
            p.ld(1, ED_TMP).ld(2, ED_TMP2)
            p.n("MUL", 1, 2).st(1, ED_TMP)
            p.pon(ED_I, i + j)
            p.ld_arr(1, ED_T, ED_I)
            p.ld(2, ED_TMP).n("ADD", 1, 2)
            p.ld(2, ED_CARRY).n("ADD", 1, 2)
            p.st(1, ED_TMP)
            p.ld(1, ED_TMP).const(7, 32)
            p.n("SHR", 1, 7).st(1, ED_CARRY)
            p.ld(1, ED_TMP).mascara32(1)
            p.pon(ED_I, i + j)
            p.st_arr(1, ED_T, ED_I)
        p.pon(ED_I, i + 8).ld(1, ED_CARRY)
        p.st_arr(1, ED_T, ED_I)
    p.pon(ED_CARRY, 0)
    for i in range(8):
        p.pon(ED_I, i + 8).ld_arr(1, ED_T, ED_I)
        p.st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, 38).n("MUL", 1, 7)
        p.st(1, ED_TMP)
        p.pon(ED_I, i).ld_arr(1, ED_T, ED_I)
        p.st(1, ED_TMP2)
        p.ld(1, ED_TMP).ld(2, ED_TMP2)
        p.n("ADD", 1, 2)
        p.ld(2, ED_CARRY).n("ADD", 1, 2)
        p.st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, 32).n("SHR", 1, 7)
        p.st(1, ED_CARRY)
        p.ld(1, ED_TMP).mascara32(1).st(1, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, ED_RR, ED_I)
    p.ld(1, ED_CARRY).const(7, 38).n("MUL", 1, 7)
    p.st(1, ED_CARRY)
    for i in range(8):
        p.pon(ED_I, i).ld_arr(1, ED_RR, ED_I)
        p.st(1, ED_TMP)
        p.ld(1, ED_TMP).ld(2, ED_CARRY)
        p.n("ADD", 1, 2).st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, 32).n("SHR", 1, 7)
        p.st(1, ED_CARRY)
        p.ld(1, ED_TMP).mascara32(1).st(1, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, ED_RR, ED_I)
    p.pon(ED_AJ, ED_RR)
    _llama(p, "ed_fe_ajusta")
    _llama(p, "ed_fe_copia_rr")
    p.n("RET")
    # pow: ED_POW_IN ^ exponente ED_EXP_B
    # (32 B LE) -> ED_POW_OUT. Cuadrado y
    # multiplica MSB a LSB, bits 254..0.
    p.etiqueta("ed_fe_pow")
    fe_pon(p, _f(14), 1)
    # base a _f(15)
    p.ld(1, ED_POW_IN).st(1, ED_PTR1)
    for i in range(8):
        _fe_ld_var(p, ED_PTR1, i, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, _f(15), ED_I)
    p.pon(ED_BIT, 254)
    p.etiqueta("ed_pow_bucle")
    fe_op(p, "ed_fe_mul", _f(14), _f(14), _f(14))
    _bit_de(p, ED_EXP_B, ED_BIT, ED_TMP)
    # v175: multiplica siempre por base o 1
    # elegido con mascara = -bit publico.
    p.const(1, 0).ld(2, ED_TMP).n("SUB", 1, 2)
    p.st(1, ED_GE)
    for i in range(8):
        p.pon(ED_I, i).ld_arr(1, _f(15), ED_I)
        p.st(1, ED_TMP)
        p.const(1, 1 if i == 0 else 0)
        p.st(1, ED_TMP2)
        p.ld(1, ED_TMP2).ld(2, ED_TMP)
        p.n("XOR", 1, 2).ld(2, ED_GE)
        p.n("AND", 1, 2).ld(2, ED_TMP2)
        p.n("XOR", 2, 1).st(2, ED_TMP2)
        p.pon(ED_I, i).ld(1, ED_TMP2)
        p.st_arr(1, _f(11), ED_I)
    fe_op(p, "ed_fe_mul", _f(14), _f(11), _f(14))
    p.dec(ED_BIT)
    p.ld(1, ED_BIT).const(7, -1).n("CMP", 1, 7)
    p.salto("JNE", "ed_pow_bucle")
    p.ld(1, ED_POW_OUT).st(1, ED_PTR1)
    for i in range(8):
        p.pon(ED_I, i).ld_arr(1, _f(14), ED_I)
        p.st(1, ED_TMP)
        _fe_st_var(p, ED_PTR1, i, ED_TMP)
    p.n("RET")
    return p


def _bit_de(p, off, bit_slot, dst):
    p.ld(1, bit_slot).const(7, 3).n("SHR", 1, 7)
    p.st(1, ED_TMP2)
    p.ld_byte_arena(1, off, ED_TMP2).st(1, dst)
    p.ld(1, bit_slot).const(7, 7).n("AND", 1, 7)
    p.st(1, ED_TMP2)
    p.ld(1, dst).ld(2, ED_TMP2).n("SHR", 1, 2)
    p.const(7, 1).n("AND", 1, 7).st(1, dst)
    return p


def fe_pow(p, entrada, exponente, salida):
    pon_bytes(p, ED_EXP_B,
              exponente.to_bytes(32, "little"))
    p.pon(ED_POW_IN, entrada)
    p.pon(ED_POW_OUT, salida)
    return _llama(p, "ed_fe_pow")


def fe_inv(p, entrada, salida):
    return fe_pow(p, entrada, P255 - 2, salida)


def _punto_copia(p, src, dst):
    if src == dst:
        return p
    for i in range(32):
        p.pon(ED_I, i).ld_arr(1, src, ED_I)
        p.st_arr(1, dst, ED_I)
    return p


def _sub_puntos(p):
    # Suma extendida a=-1: ED_PTR1 + ED_PTR2
    # -> ED_PTR3 (alias seguro: temporales
    # antes de guardar). X+0 Y+64 Z+128
    # T+192, cada coordenada fe de 64 B.
    p.etiqueta("ed_punto_suma")
    # F0=Y1-X1 F1=Y2-X2 F2=Y1+X1 F3=Y2+X2
    for dst, a_off, b_off, sub in (
            (0, 64, 0, "ed_fe_resta"),
            (2, 64, 0, "ed_fe_suma")):
        p.ld(1, ED_PTR1).const(7, a_off)
        p.n("ADD", 1, 7).st(1, ED_A)
        p.ld(1, ED_PTR1).const(7, b_off)
        p.n("ADD", 1, 7).st(1, ED_B)
        p.pon(ED_DST, _f(dst))
        _llama(p, sub)
    for dst, a_off, b_off, sub in (
            (1, 64, 0, "ed_fe_resta"),
            (3, 64, 0, "ed_fe_suma")):
        p.ld(1, ED_PTR2).const(7, a_off)
        p.n("ADD", 1, 7).st(1, ED_A)
        p.ld(1, ED_PTR2).const(7, b_off)
        p.n("ADD", 1, 7).st(1, ED_B)
        p.pon(ED_DST, _f(dst))
        _llama(p, sub)
    fe_op(p, "ed_fe_mul", _f(0), _f(1), _f(4))   # A
    fe_op(p, "ed_fe_mul", _f(2), _f(3), _f(5))   # B
    p.ld(1, ED_PTR1).const(7, 192).n("ADD", 1, 7)
    p.st(1, ED_A)
    p.ld(1, ED_PTR2).const(7, 192).n("ADD", 1, 7)
    p.st(1, ED_B)
    p.pon(ED_DST, _f(6))
    _llama(p, "ed_fe_mul")                       # T1T2
    fe_op(p, "ed_fe_mul", ED_D2_B, _f(6), _f(6))  # C
    p.ld(1, ED_PTR1).const(7, 128).n("ADD", 1, 7)
    p.st(1, ED_A)
    p.ld(1, ED_PTR2).const(7, 128).n("ADD", 1, 7)
    p.st(1, ED_B)
    p.pon(ED_DST, _f(7))
    _llama(p, "ed_fe_mul")
    fe_op(p, "ed_fe_suma", _f(7), _f(7), _f(7))  # D
    fe_op(p, "ed_fe_resta", _f(5), _f(4), _f(8))  # E
    fe_op(p, "ed_fe_resta", _f(7), _f(6), _f(9))  # F
    fe_op(p, "ed_fe_suma", _f(7), _f(6), _f(10))  # G
    fe_op(p, "ed_fe_suma", _f(5), _f(4), _f(11))  # H
    fe_op(p, "ed_fe_mul", _f(8), _f(9), _f(0))   # X3
    fe_op(p, "ed_fe_mul", _f(10), _f(11), _f(1))  # Y3
    fe_op(p, "ed_fe_mul", _f(8), _f(11), _f(2))  # T3
    fe_op(p, "ed_fe_mul", _f(9), _f(10), _f(3))  # Z3
    for src, off in ((0, 0), (1, 64), (3, 128),
                     (2, 192)):
        for i in range(8):
            p.pon(ED_I, i)
            p.ld_arr(1, _f(src), ED_I).st(1, ED_TMP)
            p.ld(1, ED_PTR3).const(7, off)
            p.n("ADD", 1, 7).st(1, ED_PTR1)
            _fe_st_var(p, ED_PTR1, i, ED_TMP)
    p.n("RET")
    # Doble extendido: ED_PTR1 -> ED_PTR3.
    p.etiqueta("ed_punto_doble")
    p.ld(1, ED_PTR1).st(1, ED_A)
    p.ld(1, ED_PTR1).st(1, ED_B)
    p.pon(ED_DST, _f(0))
    _llama(p, "ed_fe_mul")                       # A=X^2
    p.ld(1, ED_PTR1).const(7, 64).n("ADD", 1, 7)
    p.st(1, ED_A).st(1, ED_B)
    p.pon(ED_DST, _f(1))
    _llama(p, "ed_fe_mul")                       # B=Y^2
    p.ld(1, ED_PTR1).const(7, 128).n("ADD", 1, 7)
    p.st(1, ED_A).st(1, ED_B)
    p.pon(ED_DST, _f(2))
    _llama(p, "ed_fe_mul")
    fe_op(p, "ed_fe_suma", _f(2), _f(2), _f(2))  # C
    fe_op(p, "ed_fe_resta", ED_ZERO_B, _f(0),
          _f(3))                                  # D=-A
    p.ld(1, ED_PTR1).st(1, ED_A)
    p.ld(1, ED_PTR1).const(7, 64).n("ADD", 1, 7)
    p.st(1, ED_B)
    p.pon(ED_DST, _f(4))
    _llama(p, "ed_fe_suma")
    fe_op(p, "ed_fe_mul", _f(4), _f(4), _f(4))
    fe_op(p, "ed_fe_resta", _f(4), _f(0), _f(4))
    fe_op(p, "ed_fe_resta", _f(4), _f(1), _f(4))  # E
    fe_op(p, "ed_fe_suma", _f(3), _f(1), _f(5))   # G
    fe_op(p, "ed_fe_resta", _f(5), _f(2), _f(6))  # F
    fe_op(p, "ed_fe_resta", _f(3), _f(1), _f(7))  # H
    fe_op(p, "ed_fe_mul", _f(4), _f(6), _f(8))    # X3
    fe_op(p, "ed_fe_mul", _f(5), _f(7), _f(9))    # Y3
    fe_op(p, "ed_fe_mul", _f(4), _f(7), _f(10))   # T3
    fe_op(p, "ed_fe_mul", _f(6), _f(5), _f(11))   # Z3
    for src, off in ((8, 0), (9, 64), (11, 128),
                     (10, 192)):
        for i in range(8):
            p.pon(ED_I, i)
            p.ld_arr(1, _f(src), ED_I).st(1, ED_TMP)
            p.ld(1, ED_PTR3).const(7, off)
            p.n("ADD", 1, 7).st(1, ED_PTR1)
            _fe_st_var(p, ED_PTR1, i, ED_TMP)
    p.n("RET")
    # Escalar: ED_SCAL_B (32 B LE) * punto
    # ED_MUL_Q -> ED_MUL_OUT. Doble y suma
    # MSB a LSB bits 254..0.
    p.etiqueta("ed_escalar_mul")
    fe_pon(p, ED_P_RES, 0)
    fe_pon(p, ED_P_RES + 64, 1)
    fe_pon(p, ED_P_RES + 128, 1)
    fe_pon(p, ED_P_RES + 192, 0)
    p.pon(ED_BIT, 254)
    p.etiqueta("ed_mul_bucle")
    p.pon(ED_PTR1, ED_P_RES)
    p.pon(ED_PTR3, ED_P_TMP)
    _llama(p, "ed_punto_doble")
    _punto_copia(p, ED_P_TMP, ED_P_RES)
    _bit_de(p, ED_SCAL_B, ED_BIT, ED_TMP)
    p.copia_slot(ED_SIGN, ED_TMP)
    # v175: suma siempre a ED_P_CHK y elige
    # el acumulador por mascara = -bit.
    p.pon(ED_PTR1, ED_P_RES)
    p.copia_slot(ED_PTR2, ED_MUL_Q)
    p.pon(ED_PTR3, ED_P_CHK)
    _llama(p, "ed_punto_suma")
    p.const(1, 0).ld(2, ED_SIGN).n("SUB", 1, 2)
    p.st(1, ED_GE)
    for i in range(32):
        p.pon(ED_I, i).ld_arr(1, ED_P_RES, ED_I)
        p.st(1, ED_TMP)
        p.pon(ED_I, i).ld_arr(1, ED_P_CHK, ED_I)
        p.st(1, ED_TMP2)
        p.ld(1, ED_TMP).ld(2, ED_TMP2)
        p.n("XOR", 1, 2).ld(2, ED_GE)
        p.n("AND", 1, 2).ld(2, ED_TMP)
        p.n("XOR", 2, 1).st(2, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, ED_P_RES, ED_I)
    p.dec(ED_BIT)
    p.ld(1, ED_BIT).const(7, -1).n("CMP", 1, 7)
    p.salto("JNE", "ed_mul_bucle")
    p.ld(1, ED_MUL_OUT).st(1, ED_PTR3)
    for i in range(32):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_P_RES, ED_I).st(1, ED_TMP)
        p.pon(ED_J, i)
        p.ld(1, ED_TMP)
        p.st_arr_var(1, ED_PTR3, ED_J)
    p.n("RET")
    return p


def pon_base(p, punto):
    fe_copia(p, ED_BX_B, punto)
    fe_copia(p, ED_BY_B, punto + 64)
    fe_pon(p, punto + 128, 1)
    fe_op(p, "ed_fe_mul", ED_BX_B, ED_BY_B,
          punto + 192)
    return p


def codifica(p, punto, destino):
    # destino 32 B: y LE + signo de x.
    fe_inv(p, punto + 128, _f(12))
    fe_op(p, "ed_fe_mul", punto, _f(12), _f(13))
    fe_op(p, "ed_fe_mul", punto + 64, _f(12),
          _f(12))
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, _f(12), ED_I).st(1, ED_TMP)
        for k in range(4):
            p.ld(1, ED_TMP)
            if k:
                p.const(7, 8 * k).n("SHR", 1, 7)
            p.const(7, 255).n("AND", 1, 7)
            p.st(1, ED_TMP2)
            p.pon(ED_J, 4 * i + k)
            p.ld(1, ED_TMP2)
            p.st_byte_arena(1, destino, ED_J)
    p.pon(ED_I, 0)
    p.ld_arr(1, _f(13), ED_I).st(1, ED_TMP)
    p.ld(1, ED_TMP).const(7, 1).n("AND", 1, 7)
    p.const(7, 7).n("SHL", 1, 7).st(1, ED_TMP)
    p.pon(ED_J, 31)
    p.ld_byte_arena(1, destino, ED_J).st(1, ED_TMP2)
    p.ld(1, ED_TMP2).const(7, 127).n("AND", 1, 7)
    p.ld(2, ED_TMP).n("OR", 1, 2).st(1, ED_TMP)
    p.pon(ED_J, 31).ld(1, ED_TMP)
    p.st_byte_arena(1, destino, ED_J)
    return p


def _fe_igual(p, a, b):
    # ED_OK = 1 si a == b miembro a miembro.
    p.pon(ED_OK, 0)
    for i in range(8):
        p.pon(ED_I, i).ld_arr(1, a, ED_I)
        p.ld_arr(2, b, ED_I).n("XOR", 1, 2)
        p.ld(2, ED_OK).n("OR", 1, 2).st(1, ED_OK)
    p.ld(1, ED_OK).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("ed_fe_igual")
    fin = p.nueva("ed_fe_igual_fin")
    p.salto("JEQ", ok)
    p.pon(ED_OK, 0).jmp(fin)
    p.etiqueta(ok).pon(ED_OK, 1)
    p.etiqueta(fin)
    return p


def _fe_es_cero(p, a):
    return _fe_igual(p, a, ED_ZERO_B)


def decodifica(p, codificado, punto, falla):
    # Estricto: y canonica < p, raiz valida,
    # x=0 sin signo, ecuacion de la curva y
    # orden no chico. Todo descalce falla().
    p.pon(ED_J, 31)
    p.ld_byte_arena(1, codificado, ED_J)
    p.st(1, ED_SIGN)
    p.ld(1, ED_SIGN).const(7, 7).n("SHR", 1, 7)
    p.st(1, ED_SIGN)
    # y a _f(12) miembros, signo fuera.
    for i in range(8):
        p.pon(ED_TMP, 0)
        for k in range(4):
            p.pon(ED_J, 4 * i + k)
            p.ld_byte_arena(1, codificado, ED_J)
            p.st(1, ED_TMP2)
            if i == 7 and k == 3:
                p.ld(1, ED_TMP2).const(7, 127)
                p.n("AND", 1, 7).st(1, ED_TMP2)
            if k:
                p.ld(1, ED_TMP2)
                p.const(7, 8 * k).n("SHL", 1, 7)
                p.st(1, ED_TMP2)
            p.ld(1, ED_TMP).ld(2, ED_TMP2)
            p.n("OR", 1, 2).st(1, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, _f(12), ED_I)
    # y < p canonica.
    p.pon(ED_GE, 1)
    for i in range(7, -1, -1):
        sig = p.nueva("ed_y_sig")
        p.ld(1, ED_GE).const(7, 1).n("CMP", 1, 7)
        p.salto("JNE", sig)
        p.pon(ED_I, i)
        p.ld_arr(1, _f(12), ED_I)
        p.const(7, PL[i]).n("CMP", 1, 7)
        menor = p.nueva("ed_y_menor")
        mayor = p.nueva("ed_y_mayor")
        p.salto("JB", menor)
        p.salto("JNE", mayor)
        p.jmp(sig)
        p.etiqueta(menor).pon(ED_GE, 0).jmp(sig)
        p.etiqueta(mayor).pon(ED_GE, 2)
        p.etiqueta(sig)
    p.ld(1, ED_GE).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("ed_y_ok")
    p.salto("JEQ", ok)
    falla(p)
    p.etiqueta(ok)
    # xx = (y^2-1)/(d*y^2+1) en _f(13)
    fe_op(p, "ed_fe_mul", _f(12), _f(12), _f(13))
    fe_pon(p, _f(0), 1)
    fe_op(p, "ed_fe_resta", _f(13), _f(0), _f(1))
    fe_op(p, "ed_fe_mul", ED_D_B, _f(13), _f(2))
    fe_op(p, "ed_fe_suma", _f(2), _f(0), _f(2))
    fe_inv(p, _f(2), _f(2))
    fe_op(p, "ed_fe_mul", _f(1), _f(2), _f(13))
    fe_pow(p, _f(13), (P255 + 3) // 8, _f(0))
    fe_op(p, "ed_fe_mul", _f(0), _f(0), _f(1))
    _fe_igual(p, _f(1), _f(13))
    p.ld(1, ED_OK).const(7, 1).n("CMP", 1, 7)
    raiz = p.nueva("ed_raiz_ok")
    p.salto("JEQ", raiz)
    fe_op(p, "ed_fe_mul", _f(0), ED_I_B, _f(0))
    fe_op(p, "ed_fe_mul", _f(0), _f(0), _f(1))
    _fe_igual(p, _f(1), _f(13))
    p.ld(1, ED_OK).const(7, 1).n("CMP", 1, 7)
    p.salto("JEQ", raiz)
    falla(p)
    p.etiqueta(raiz)
    _fe_es_cero(p, _f(0))
    p.ld(1, ED_OK).const(7, 1).n("CMP", 1, 7)
    no_cero = p.nueva("ed_x_no_cero")
    p.salto("JNE", no_cero)
    p.ld(1, ED_SIGN).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", no_cero)
    falla(p)
    p.etiqueta(no_cero)
    p.pon(ED_I, 0)
    p.ld_arr(1, _f(0), ED_I).st(1, ED_TMP)
    p.ld(1, ED_TMP).const(7, 1).n("AND", 1, 7)
    p.ld(2, ED_SIGN).n("CMP", 1, 2)
    signo_ok = p.nueva("ed_signo_ok")
    p.salto("JEQ", signo_ok)
    fe_op(p, "ed_fe_resta", ED_ZERO_B, _f(0), _f(0))
    p.etiqueta(signo_ok)
    fe_copia(p, _f(0), punto)
    fe_copia(p, _f(12), punto + 64)
    fe_pon(p, punto + 128, 1)
    fe_op(p, "ed_fe_mul", punto, punto + 64,
          punto + 192)
    # Ecuacion: -x^2 + y^2 = 1 + d x^2 y^2.
    fe_op(p, "ed_fe_mul", punto, punto, _f(1))
    fe_op(p, "ed_fe_mul", punto + 64, punto + 64,
          _f(2))
    fe_op(p, "ed_fe_resta", _f(2), _f(1), _f(3))
    fe_op(p, "ed_fe_mul", _f(1), _f(2), _f(4))
    fe_op(p, "ed_fe_mul", ED_D_B, _f(4), _f(4))
    fe_pon(p, _f(5), 1)
    fe_op(p, "ed_fe_suma", _f(5), _f(4), _f(4))
    _fe_igual(p, _f(3), _f(4))
    p.ld(1, ED_OK).const(7, 1).n("CMP", 1, 7)
    ec_ok = p.nueva("ed_ec_ok")
    p.salto("JEQ", ec_ok)
    falla(p)
    p.etiqueta(ec_ok)
    # Orden chico: [8]P identidad veta.
    pon_bytes(p, ED_SCAL_B,
              bytes([8]) + bytes(31))
    p.pon(ED_MUL_Q, punto)
    p.pon(ED_MUL_OUT, ED_P_CHK)
    _llama(p, "ed_escalar_mul")
    _fe_es_cero(p, ED_P_CHK)
    p.ld(1, ED_OK).const(7, 1).n("CMP", 1, 7)
    no_id = p.nueva("ed_no_identidad")
    p.salto("JNE", no_id)
    _fe_igual(p, ED_P_CHK + 64, ED_P_CHK + 128)
    p.ld(1, ED_OK).const(7, 1).n("CMP", 1, 7)
    p.salto("JNE", no_id)
    falla(p)
    p.etiqueta(no_id)
    return p


def _bytes_a_miembros(p, src, dst, miembros):
    for i in range(miembros):
        p.pon(ED_TMP, 0)
        for k in range(4):
            p.pon(ED_J, 4 * i + k)
            p.ld_byte_arena(1, src, ED_J)
            p.st(1, ED_TMP2)
            if k:
                p.ld(1, ED_TMP2)
                p.const(7, 8 * k).n("SHL", 1, 7)
                p.st(1, ED_TMP2)
            p.ld(1, ED_TMP).ld(2, ED_TMP2)
            p.n("OR", 1, 2).st(1, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, dst, ED_I)
    return p


def _miembros_a_bytes(p, src, dst, miembros):
    for i in range(miembros):
        p.pon(ED_I, i)
        p.ld_arr(1, src, ED_I).st(1, ED_TMP)
        for k in range(4):
            p.ld(1, ED_TMP)
            if k:
                p.const(7, 8 * k).n("SHR", 1, 7)
            p.const(7, 255).n("AND", 1, 7)
            p.st(1, ED_TMP2)
            p.pon(ED_J, 4 * i + k)
            p.ld(1, ED_TMP2)
            p.st_byte_arena(1, dst, ED_J)
    return p


def _sub_escalar(p):
    # ed_reduce_l: ED_SC_IN (16 miembros) mod
    # L -> ED_SC_RES (8), bit a bit 511..0.
    p.etiqueta("ed_reduce_l")
    for i in range(8):
        p.pon(ED_I, i).const(1, 0)
        p.st_arr(1, ED_SC_RES, ED_I)
    p.pon(ED_CONT, 511)
    p.etiqueta("ed_red_bucle")
    # bit = ED_SC_IN[cont>>5] >> (cont&31) & 1
    p.ld(1, ED_CONT).const(7, 5).n("SHR", 1, 7)
    p.st(1, ED_I)
    p.ld_arr(1, ED_SC_IN, ED_I).st(1, ED_TMP)
    p.ld(1, ED_CONT).const(7, 31).n("AND", 1, 7)
    p.st(1, ED_TMP2)
    p.ld(1, ED_TMP).ld(2, ED_TMP2).n("SHR", 1, 2)
    p.const(7, 1).n("AND", 1, 7).st(1, ED_CARRY)
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_RES, ED_I).st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, 31).n("SHR", 1, 7)
        p.st(1, ED_TMP2)
        p.ld(1, ED_TMP).const(7, 1).n("SHL", 1, 7)
        p.mascara32(1)
        p.ld(2, ED_CARRY).n("OR", 1, 2)
        p.pon(ED_I, i)
        p.st_arr(1, ED_SC_RES, ED_I)
        p.copia_slot(ED_CARRY, ED_TMP2)
    # v175: siempre resta L a ED_SC_TMP y
    # elige por mascara segun borrow.
    p.pon(ED_CARRY, 0)
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_RES, ED_I).st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, LL[i])
        p.n("SUB", 1, 7)
        p.ld(2, ED_CARRY).n("SUB", 1, 2)
        p.st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, 63)
        p.n("SHR", 1, 7).st(1, ED_CARRY)
        p.ld(1, ED_TMP).mascara32(1)
        p.pon(ED_I, i)
        p.st_arr(1, ED_SC_TMP, ED_I)
    p.ld(1, ED_CARRY).const(7, 1)
    p.n("SUB", 1, 7).st(1, ED_GE)
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_RES, ED_I).st(1, ED_TMP)
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_TMP, ED_I).st(1, ED_TMP2)
        p.ld(1, ED_TMP).ld(2, ED_TMP2)
        p.n("XOR", 1, 2).ld(2, ED_GE)
        p.n("AND", 1, 2).ld(2, ED_TMP)
        p.n("XOR", 2, 1).st(2, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, ED_SC_RES, ED_I)
    p.dec(ED_CONT)
    p.ld(1, ED_CONT).const(7, -1).n("CMP", 1, 7)
    p.salto("JNE", "ed_red_bucle")
    p.n("RET")
    # ed_addmod_l: ED_PTR1 + ED_PTR2 mod L
    # -> ED_PTR3 (miembros, alias seguro).
    p.etiqueta("ed_addmod_l")
    p.pon(ED_CARRY, 0)
    for i in range(8):
        _fe_ld_var(p, ED_PTR1, i, ED_TMP)
        _fe_ld_var(p, ED_PTR2, i, ED_TMP2)
        p.ld(1, ED_TMP).ld(2, ED_TMP2)
        p.n("ADD", 1, 2)
        p.ld(2, ED_CARRY).n("ADD", 1, 2)
        p.st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, 32).n("SHR", 1, 7)
        p.st(1, ED_CARRY)
        p.ld(1, ED_TMP).mascara32(1)
        p.pon(ED_I, i)
        p.st_arr(1, ED_SC_TMP, ED_I)
    # v175: siempre resta L a ED_SC_R; elige
    # si acarreo alto o suma >= L, por mascara.
    p.copia_slot(ED_SIGN, ED_CARRY)
    p.pon(ED_CARRY, 0)
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_TMP, ED_I).st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, LL[i])
        p.n("SUB", 1, 7)
        p.ld(2, ED_CARRY).n("SUB", 1, 2)
        p.st(1, ED_TMP)
        p.ld(1, ED_TMP).const(7, 63)
        p.n("SHR", 1, 7).st(1, ED_CARRY)
        p.ld(1, ED_TMP).mascara32(1)
        p.pon(ED_I, i)
        p.st_arr(1, ED_SC_R, ED_I)
    p.const(1, 1).ld(2, ED_CARRY).n("SUB", 1, 2)
    p.ld(2, ED_SIGN).n("OR", 1, 2)
    p.const(2, 0).n("SUB", 2, 1).st(2, ED_GE)
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_TMP, ED_I).st(1, ED_TMP)
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_R, ED_I).st(1, ED_TMP2)
        p.ld(1, ED_TMP).ld(2, ED_TMP2)
        p.n("XOR", 1, 2).ld(2, ED_GE)
        p.n("AND", 1, 2).ld(2, ED_TMP)
        p.n("XOR", 2, 1).st(2, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, ED_SC_TMP, ED_I)
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_TMP, ED_I).st(1, ED_TMP)
        _fe_st_var(p, ED_PTR3, i, ED_TMP)
    p.n("RET")
    return p


def _addmod(p, a, b, dst):
    p.pon(ED_PTR1, a).pon(ED_PTR2, b)
    p.pon(ED_PTR3, dst)
    return _llama(p, "ed_addmod_l")


def _hash_a_escalar(p, destino):
    # ED_MSG_B[0..ED_MSG_LEN) -> SHA-512 ->
    # mod L -> destino (8 miembros).
    p.n("MOV", 1, 0).const(7, ED_MSG_B)
    p.n("ADD", 1, 7).st(1, MSG)
    p.copia_slot(MLEN, ED_MSG_LEN)
    _llama(p, "ed_sha512")
    copia_ed(p, ED_HASH_B, ED_SHA_OUT_B, 64)
    _bytes_a_miembros(p, ED_HASH_B, ED_SC_IN, 16)
    _llama(p, "ed_reduce_l")
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_RES, ED_I)
        p.st_arr(1, destino, ED_I)
    return p


def deriva_publica(p, semilla, publica):
    # A = [a]B codificada desde la semilla;
    # deja a con clamp y prefijo pa' firmar.
    copia_ed(p, ED_MSG_B, semilla, 32)
    p.pon(ED_MSG_LEN, 32)
    p.n("MOV", 1, 0).const(7, ED_MSG_B)
    p.n("ADD", 1, 7).st(1, MSG)
    p.copia_slot(MLEN, ED_MSG_LEN)
    _llama(p, "ed_sha512")
    copia_ed(p, ED_A_SCAL_B, ED_SHA_OUT_B, 32)
    copia_ed(p, ED_PREFIX_B, ED_SHA_OUT_B + 32, 32)
    p.pon(ED_J, 0)
    p.ld_byte_arena(1, ED_A_SCAL_B, ED_J)
    p.st(1, ED_TMP)
    p.ld(1, ED_TMP).const(7, 248).n("AND", 1, 7)
    p.st(1, ED_TMP)
    p.pon(ED_J, 0).ld(1, ED_TMP)
    p.st_byte_arena(1, ED_A_SCAL_B, ED_J)
    p.pon(ED_J, 31)
    p.ld_byte_arena(1, ED_A_SCAL_B, ED_J)
    p.st(1, ED_TMP)
    p.ld(1, ED_TMP).const(7, 63).n("AND", 1, 7)
    p.const(7, 64).n("OR", 1, 7).st(1, ED_TMP)
    p.pon(ED_J, 31).ld(1, ED_TMP)
    p.st_byte_arena(1, ED_A_SCAL_B, ED_J)
    copia_ed(p, ED_SCAL_B, ED_A_SCAL_B, 32)
    pon_base(p, ED_P_Q)
    p.pon(ED_MUL_Q, ED_P_Q)
    p.pon(ED_MUL_OUT, ED_P_A)
    _llama(p, "ed_escalar_mul")
    codifica(p, ED_P_A, publica)
    return p


def firma(p, semilla, publica, msg, msg_len,
          firma_out):
    # Firma RFC 8032 de msg[0..msg_len slot)
    # a firma_out (64 B). La publica tiene
    # que ser la derivada de la semilla.
    deriva_publica(p, semilla, ED_AENC_B)
    copia_ed(p, ED_MSG_B, ED_PREFIX_B, 32)
    copia_ed(p, ED_MSG_B + 32, msg,
             ("slot", msg_len))
    p.ld(1, msg_len).const(7, 32).n("ADD", 1, 7)
    p.st(1, ED_MSG_LEN)
    _hash_a_escalar(p, ED_SC_R)
    _miembros_a_bytes(p, ED_SC_R, ED_SCAL_B, 8)
    pon_base(p, ED_P_Q)
    p.pon(ED_MUL_Q, ED_P_Q)
    p.pon(ED_MUL_OUT, ED_P_R)
    _llama(p, "ed_escalar_mul")
    codifica(p, ED_P_R, ED_RENC_B)
    copia_ed(p, ED_MSG_B, ED_RENC_B, 32)
    copia_ed(p, ED_MSG_B + 32, publica, 32)
    copia_ed(p, ED_MSG_B + 64, msg,
             ("slot", msg_len))
    p.ld(1, msg_len).const(7, 64).n("ADD", 1, 7)
    p.st(1, ED_MSG_LEN)
    _hash_a_escalar(p, ED_SC_K)
    # a mod L en ED_SC_A
    copia_ed(p, ED_HASH_B, ED_A_SCAL_B, 32)
    copia_ed(p, ED_HASH_B + 32, ED_ZERO_B, 32)
    _bytes_a_miembros(p, ED_HASH_B, ED_SC_IN, 16)
    _llama(p, "ed_reduce_l")
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_RES, ED_I)
        p.st_arr(1, ED_SC_A, ED_I)
    # S = r + k*a mod L, doble y suma.
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_R, ED_I)
        p.st_arr(1, ED_SC_S, ED_I)
    p.pon(ED_CONT, 0)
    bucle = p.nueva("ed_s_bucle")
    sig = p.nueva("ed_s_sig")
    p.etiqueta(bucle)
    p.ld(1, ED_CONT).const(7, 5).n("SHR", 1, 7)
    p.st(1, ED_I)
    p.ld_arr(1, ED_SC_K, ED_I).st(1, ED_TMP)
    p.ld(1, ED_CONT).const(7, 31).n("AND", 1, 7)
    p.st(1, ED_TMP2)
    p.ld(1, ED_TMP).ld(2, ED_TMP2).n("SHR", 1, 2)
    p.const(7, 1).n("AND", 1, 7).st(1, ED_TMP)
    p.copia_slot(ED_OK, ED_TMP)
    # v175: addmod siempre a ED_SC_TMP y
    # elige S por mascara = -bit de k.
    _addmod(p, ED_SC_S, ED_SC_A, ED_SC_TMP)
    p.const(1, 0).ld(2, ED_OK).n("SUB", 1, 2)
    p.st(1, ED_GE)
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_S, ED_I).st(1, ED_TMP)
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_TMP, ED_I).st(1, ED_TMP2)
        p.ld(1, ED_TMP).ld(2, ED_TMP2)
        p.n("XOR", 1, 2).ld(2, ED_GE)
        p.n("AND", 1, 2).ld(2, ED_TMP)
        p.n("XOR", 2, 1).st(2, ED_TMP)
        p.pon(ED_I, i).ld(1, ED_TMP)
        p.st_arr(1, ED_SC_S, ED_I)
    p.etiqueta(sig)
    p.ld(1, ED_CONT).const(7, 252)
    p.n("CMP", 1, 7)
    fin = p.nueva("ed_s_fin")
    p.salto("JEQ", fin)
    _addmod(p, ED_SC_A, ED_SC_A, ED_SC_A)
    p.inc(ED_CONT).jmp(bucle)
    p.etiqueta(fin)
    copia_ed(p, firma_out, ED_RENC_B, 32)
    _miembros_a_bytes(p, ED_SC_S, firma_out + 32, 8)
    return p


def verifica(p, publica, firma_in, msg, msg_len,
             falla):
    # [S]B = R + [H(R||A||M)]A estricto.
    copia_ed(p, ED_AENC_B, publica, 32)
    copia_ed(p, ED_RENC_B, firma_in, 32)
    # S < L
    _bytes_a_miembros(p, firma_in + 32, ED_SC_S, 8)
    p.pon(ED_GE, 1)
    for i in range(7, -1, -1):
        sig = p.nueva("ed_s_lt_sig")
        p.ld(1, ED_GE).const(7, 1).n("CMP", 1, 7)
        p.salto("JNE", sig)
        p.pon(ED_I, i)
        p.ld_arr(1, ED_SC_S, ED_I)
        p.const(7, LL[i]).n("CMP", 1, 7)
        menor = p.nueva("ed_s_lt_menor")
        mayor = p.nueva("ed_s_lt_mayor")
        p.salto("JB", menor)
        p.salto("JNE", mayor)
        p.jmp(sig)
        p.etiqueta(menor).pon(ED_GE, 0).jmp(sig)
        p.etiqueta(mayor).pon(ED_GE, 2)
        p.etiqueta(sig)
    p.ld(1, ED_GE).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("ed_s_lt_ok")
    p.salto("JEQ", ok)
    falla(p)
    p.etiqueta(ok)
    decodifica(p, ED_AENC_B, ED_P_A, falla)
    decodifica(p, ED_RENC_B, ED_P_R, falla)
    copia_ed(p, ED_MSG_B, ED_RENC_B, 32)
    copia_ed(p, ED_MSG_B + 32, ED_AENC_B, 32)
    copia_ed(p, ED_MSG_B + 64, msg,
             ("slot", msg_len))
    p.ld(1, msg_len).const(7, 64).n("ADD", 1, 7)
    p.st(1, ED_MSG_LEN)
    _hash_a_escalar(p, ED_SC_K)
    # LHS = [S]B
    copia_ed(p, ED_SCAL_B, firma_in + 32, 32)
    pon_base(p, ED_P_Q)
    p.pon(ED_MUL_Q, ED_P_Q)
    p.pon(ED_MUL_OUT, ED_P_LHS)
    _llama(p, "ed_escalar_mul")
    # RHS = R + [k]A
    _miembros_a_bytes(p, ED_SC_K, ED_SCAL_B, 8)
    p.pon(ED_MUL_Q, ED_P_A)
    p.pon(ED_MUL_OUT, ED_P_RHS2)
    _llama(p, "ed_escalar_mul")
    p.pon(ED_PTR1, ED_P_R)
    p.pon(ED_PTR2, ED_P_RHS2)
    p.pon(ED_PTR3, ED_P_RHS)
    _llama(p, "ed_punto_suma")
    # Proyectivo: X1*Z2=X2*Z1, Y1*Z2=Y2*Z1.
    fe_op(p, "ed_fe_mul", ED_P_LHS, ED_P_RHS + 128,
          _f(0))
    fe_op(p, "ed_fe_mul", ED_P_RHS, ED_P_LHS + 128,
          _f(1))
    _fe_igual(p, _f(0), _f(1))
    p.ld(1, ED_OK).const(7, 1).n("CMP", 1, 7)
    x_ok = p.nueva("ed_x_ok")
    p.salto("JEQ", x_ok)
    falla(p)
    p.etiqueta(x_ok)
    fe_op(p, "ed_fe_mul", ED_P_LHS + 64,
          ED_P_RHS + 128, _f(0))
    fe_op(p, "ed_fe_mul", ED_P_RHS + 64,
          ED_P_LHS + 128, _f(1))
    _fe_igual(p, _f(0), _f(1))
    p.ld(1, ED_OK).const(7, 1).n("CMP", 1, 7)
    y_ok = p.nueva("ed_y_ok")
    p.salto("JEQ", y_ok)
    falla(p)
    p.etiqueta(y_ok)
    return p


def _k_sha512():
    primos = []
    n = 2
    while len(primos) < 80:
        if all(n % q for q in primos
               if q * q <= n):
            primos.append(n)
        n += 1
    salida = []
    for primo in primos:
        x = primo << 192
        r = round(x ** (1 / 3))
        while (r + 1) ** 3 <= x:
            r += 1
        while r ** 3 > x:
            r -= 1
        salida.append(r & (2 ** 64 - 1))
    return salida


_IV_SHA512 = (
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
    0x510E527FADE682D1, 0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179)


def _rotr64(p, dst, src, n):
    p.ld(1, src).const(7, n).n("SHR", 1, 7)
    p.ld(2, src).const(7, 64 - n).n("SHL", 2, 7)
    p.n("OR", 1, 2)
    return p.st(1, dst)


def _suma64(p, dst, slots):
    p.ld(1, slots[0])
    for slot in slots[1:]:
        p.ld(2, slot).n("ADD", 1, 2)
    return p.st(1, dst)


def _sub_sha512(p):
    # SHA-512 FIPS 180-4 en signos: MSG/MLEN
    # entran, ED_SHA_OUT_B sale (64 B). Pisa
    # I,J,POS,T1..T6,a..h y W/K propios.
    F_, G_, H_ = E_ + 1, E_ + 2, E_ + 3
    p.etiqueta("ed_sha512")
    p.ld(1, ED_SHA_LISTO).const(7, 0)
    p.n("CMP", 1, 7)
    p.salto("JNE", "ed512_k_lista")
    for i, k in enumerate(_k_sha512()):
        p.const(1, k)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 6, 1, ED_K_B + i * 8))
    p.pon(ED_SHA_LISTO, 1)
    p.etiqueta("ed512_k_lista")
    for i, h in enumerate(_IV_SHA512):
        p.pon(ED_I, i).const(1, h)
        p.st_arr(1, ED_H_B, ED_I)
    p.ld(1, MLEN).const(7, 144).n("ADD", 1, 7)
    p.const(7, 128).n("DIV", 1, 7).st(1, NBLOQUES)
    p.pon(BLOQUE, 0)
    p.etiqueta("ed512_bloque")
    p.ld(1, BLOQUE).ld(2, NBLOQUES).n("CMP", 1, 2)
    p.salto("JAE", "ed512_fin")
    p.pon(I, 0)
    p.etiqueta("ed512_byte")
    p.ld(1, I).const(7, 128).n("CMP", 1, 7)
    p.salto("JAE", "ed512_w")
    p.ld(1, BLOQUE).const(7, 128).n("MUL", 1, 7)
    p.ld(2, I).n("ADD", 1, 2).st(1, POS)
    p.ld(1, POS).ld(2, MLEN).n("CMP", 1, 2)
    p.salto("JB", "ed512_byte_msg")
    p.salto("JEQ", "ed512_byte_80")
    p.ld(1, NBLOQUES).const(7, 128).n("MUL", 1, 7)
    p.st(1, T1)
    p.ld(1, T1).const(7, 8).n("SUB", 1, 7).st(1, T2)
    p.ld(1, POS).ld(2, T2).n("CMP", 1, 2)
    p.salto("JB", "ed512_byte_cero")
    p.ld(1, T1).const(7, 1).n("SUB", 1, 7)
    p.ld(2, POS).n("SUB", 1, 2)
    p.const(7, 8).n("MUL", 1, 7).st(1, T3)
    p.ld(1, MLEN).const(7, 8).n("MUL", 1, 7)
    p.ld(2, T3).n("SHR", 1, 2)
    p.const(7, 255).n("AND", 1, 7).st(1, BYTEV)
    p.jmp("ed512_byte_guarda")
    p.etiqueta("ed512_byte_msg")
    p.ld_byte_ptr(1, MSG, POS).st(1, BYTEV)
    p.jmp("ed512_byte_guarda")
    p.etiqueta("ed512_byte_80").pon(BYTEV, 0x80)
    p.jmp("ed512_byte_guarda")
    p.etiqueta("ed512_byte_cero").pon(BYTEV, 0)
    p.etiqueta("ed512_byte_guarda")
    p.ld(1, BYTEV).st_byte_arena(1, ED_BLK_B, I)
    p.inc(I).jmp("ed512_byte")
    p.etiqueta("ed512_w").pon(I, 0)
    p.etiqueta("ed512_w16")
    p.ld(1, I).const(7, 16).n("CMP", 1, 7)
    p.salto("JAE", "ed512_w80_ini")
    p.pon(T1, 0).pon(J, 0)
    p.etiqueta("ed512_w16_byte")
    p.ld(1, J).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", "ed512_w16_fin")
    p.ld(1, I).const(7, 8).n("MUL", 1, 7)
    p.ld(2, J).n("ADD", 1, 2).st(1, POS)
    p.ld_byte_arena(1, ED_BLK_B, POS).st(1, BYTEV)
    p.ld(1, T1).const(7, 8).n("SHL", 1, 7)
    p.ld(2, BYTEV).n("OR", 1, 2).st(1, T1)
    p.inc(J).jmp("ed512_w16_byte")
    p.etiqueta("ed512_w16_fin")
    p.ld(1, T1).st_arr(1, ED_W_B, I)
    p.inc(I).jmp("ed512_w16")
    p.etiqueta("ed512_w80_ini").pon(I, 16)
    p.etiqueta("ed512_w80")
    p.ld(1, I).const(7, 80).n("CMP", 1, 7)
    p.salto("JAE", "ed512_rondas_ini")
    for resta, destino in ((15, T4), (2, T5)):
        p.ld(1, I).const(7, resta).n("SUB", 1, 7)
        p.st(1, J)
        p.ld_arr(1, ED_W_B, J).st(1, destino)
    _rotr64(p, T1, T4, 1)
    _rotr64(p, T2, T4, 8)
    p.ld(1, T4).const(7, 7).n("SHR", 1, 7).st(1, T3)
    p.xor_slots(T1, [T1, T2, T3])
    _rotr64(p, T2, T5, 19)
    _rotr64(p, T3, T5, 61)
    p.ld(1, T5).const(7, 6).n("SHR", 1, 7).st(1, T6)
    p.xor_slots(T2, [T2, T3, T6])
    p.ld(1, I).const(7, 16).n("SUB", 1, 7).st(1, J)
    p.ld_arr(1, ED_W_B, J).st(1, T3)
    p.ld(1, I).const(7, 7).n("SUB", 1, 7).st(1, J)
    p.ld_arr(1, ED_W_B, J).st(1, T4)
    _suma64(p, T1, [T3, T1, T4, T2])
    p.ld(1, T1).st_arr(1, ED_W_B, I)
    p.inc(I).jmp("ed512_w80")
    p.etiqueta("ed512_rondas_ini")
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_H_B, ED_I).st(1, A_ + i)
    p.pon(I, 0)
    p.etiqueta("ed512_ronda")
    p.ld(1, I).const(7, 80).n("CMP", 1, 7)
    p.salto("JAE", "ed512_suma_h")
    _rotr64(p, T1, E_, 14)
    _rotr64(p, T2, E_, 18)
    _rotr64(p, T3, E_, 41)
    p.xor_slots(T1, [T1, T2, T3])
    p.y_slots(T2, E_, F_)
    p.ld(1, E_).const(7, -1).n("XOR", 1, 7)
    p.st(1, T3)
    p.y_slots(T3, T3, G_)
    p.xor_slots(T2, [T2, T3])
    p.ld_arr(1, ED_K_B, I).st(1, T3)
    p.ld_arr(1, ED_W_B, I).st(1, T4)
    _suma64(p, T1, [H_, T1, T2, T3, T4])
    _rotr64(p, T2, A_, 28)
    _rotr64(p, T3, A_, 34)
    _rotr64(p, T4, A_, 39)
    p.xor_slots(T2, [T2, T3, T4])
    p.y_slots(T3, A_, B_)
    p.y_slots(T4, A_, C_)
    p.y_slots(T5, B_, C_)
    p.xor_slots(T3, [T3, T4, T5])
    _suma64(p, T2, [T2, T3])
    p.copia_slot(H_, G_).copia_slot(G_, F_)
    p.copia_slot(F_, E_)
    _suma64(p, E_, [D_, T1])
    p.copia_slot(D_, C_).copia_slot(C_, B_)
    p.copia_slot(B_, A_)
    _suma64(p, A_, [T1, T2])
    p.inc(I).jmp("ed512_ronda")
    p.etiqueta("ed512_suma_h")
    for i in range(8):
        p.pon(ED_I, i)
        p.ld_arr(1, ED_H_B, ED_I)
        p.ld(2, A_ + i).n("ADD", 1, 2)
        p.st_arr(1, ED_H_B, ED_I)
    p.inc(BLOQUE).jmp("ed512_bloque")
    p.etiqueta("ed512_fin").pon(I, 0)
    p.etiqueta("ed512_digest")
    p.ld(1, I).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", "ed512_listo")
    p.pon(J, 0)
    p.etiqueta("ed512_digest_byte")
    p.ld(1, J).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", "ed512_digest_fin")
    p.ld(1, I).const(7, 8).n("MUL", 1, 7)
    p.ld(2, J).n("ADD", 1, 2).st(1, POS)
    p.ld_arr(1, ED_H_B, I)
    p.const(7, 56).ld(2, J).const(4, 8)
    p.n("MUL", 2, 4).n("SUB", 7, 2).n("SHR", 1, 7)
    p.const(7, 255).n("AND", 1, 7)
    p.st_byte_arena(1, ED_SHA_OUT_B, POS)
    p.inc(J).jmp("ed512_digest_byte")
    p.etiqueta("ed512_digest_fin")
    p.inc(I).jmp("ed512_digest")
    p.etiqueta("ed512_listo").n("RET")
    return p


def subrutinas(p):
    _sub_fe(p)
    _sub_puntos(p)
    _sub_escalar(p)
    _sub_sha512(p)
    return p
