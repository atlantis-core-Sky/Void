#!/usr/bin/env python3
# void v175: endurecimiento tiempo constante
# P-256/P-384: Montgomery siempre resta/suma
# y elige por mascara, pow siempre multiplica
# por base o uno elegido, escalar homogeneo
# completo (RCB a=-3) siempre dobla+suma y
# elige acumulador por mascara, cmp sin
# salida temprana. Rechazo de k/r/s=0 y
# exito/fallo siguen observables por diseno.
# void v165: ecdh_p384()/clave_publica384()
# componen aritmetica P-384 en signos pa'
# ECDH secp384r1 en el handshake (grupo
# negociado, punto del par validado en la
# curva, compartido X de 48 B). No tiempo
# constante, declarado como P-256. Sin op
# nuevo; programas viejos no lo llaman.
# void v162: ecdh_p256() compone la misma
# aritmetica P-256 pa' ECDH secp256r1 en el
# handshake general (grupo negociado, punto
# del par validado en la curva, compartido
# X de 32 B). No es tiempo constante: el
# escalar secreto salta bits en cero, mismo
# nivel declarado que firmar v142. Sin op
# nuevo; programas viejos no lo llaman.
# void v142: la pieza ECDSA de v141 se reusa
# pa' TLS: verifica() la comparte iam-es256
# (signos byte a byte identicos) y el cliente
# TLS ECDSA; firma() y clave_publica() firman
# CertificateVerify en el servidor TLS ECDSA
# con k fresco de azar del kernel y s bajo.
# Honesto: firmar NO es tiempo constante
# (k y d secretos, ver firma()); mismo nivel
# declarado que la firma RSA-PSS de v89, sin
# HSM. Sin op nuevo.
# void v141: IAM ES256 en signos, sin op nuevo.
# Keycloak ligero no cabe honesto en esta
# maquina (sin Java ni Docker y RAM justa, ver
# RECIBO v141): en vez de fingir un proveedor,
# eco/iam-es256 verifica en signos el token
# JWT ES256 que un IdP real (Keycloak con
# firma ES256, Entra, Okta) emite: ECDSA
# P-256 + SHA-256 enteros en signos, sin
# biblioteca cripto en el binario.
#
# Entradas del cwd con archivo.leer confinado
# (el operador las protege; quien reemplace la
# clave reemplaza al emisor, como el pin/CRL
# de v104/v139):
#   iam-es256-config.txt  exacto:
#     VOID-ES256-1\niss=<iss esperado>\n
#     iss 1..200 de [A-Za-z0-9:._/-]
#   iam-es256-clave.bin   64 B X||Y crudos
#     (JWK x/y decodificados) del emisor
#   iam-es256-token.txt   JWT compacto ASCII
#     hasta 8192 B, un \n final opcional
# Llaves: archivo.leer + tiempo (reloj de
# pared pa' exp/nbf); sin una no compila.
#
# Verificacion en signos, fail-closed:
# base64url estricto sin relleno y bits
# sobrantes en cero, header y payload con
# parser JSON estricto en signos (gramatica
# completa, escapes/UTF-8 validados, claves
# duplicadas rechazadas en todo objeto tras
# decodificar escapes, profundidad <=32):
# solo el nivel superior cuenta pa' "alg"
# ES256 y "typ" JWT exactos y unicos (crit
# rechazado), "iss" unico igual al de
# config, "exp" entero unico mayor que la
# pared, "nbf" opcional unico no futuro;
# firma de 64 B r||s con 1<=r,s<n y s bajo
# canonico (s<=n/2: un emisor que no
# normalice s se rechaza), punto Q en la
# curva y x,y<p, y
# ECDSA completo: w=s^-1 mod n, u1=e*w,
# u2=r*w, u1*G+u2*Q, x mod n == r, con
# e=SHA-256(header.payload) en signos.
# Aritmetica Montgomery CIOS de 8 miembros
# de 32 bits (mod p y mod n), Jacobiano con
# adicion mixta y casos infinito/igual/
# opuesto, inversos por Fermat. Todo dato
# verificado es publico (clave, firma,
# token): no hay secreto que filtrar por
# tiempo en un verificador; firmar en
# signos queda fuera a proposito (k y d
# secretos pedirian tiempo constante).
#
# Salida: exito "1 <exp>" exit 0. Error
# "0 <codigo>" exit 9: 4101 clave, 4102
# token/base64, 4103 alg/typ, 4104 iss,
# 4105 exp/nbf/pared, 4106 firma/punto,
# 4107 config.
#
# Limites honestos: una sola clave de emisor
# en archivo (sin JWKS por red, sin kid, sin
# rotacion doble: rotar es reemplazar el
# archivo), sin aud/azp/roles (la autorizacion fina
# es del llamador tras el 1), sin OCSP ni
# revocacion de token, pared del sistema.
# Sin emojis.
import os, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_firma as hf

P256 = int("FFFFFFFF000000010000000000000000"
           "00000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
N256 = int("FFFFFFFF00000000FFFFFFFFFFFFFFFF"
           "BCE6FAADA7179E84F3B9CAC2FC632551", 16)
GX = int("6B17D1F2E12C4247F8BCE6E563A440F277"
         "037D812DEB33A0F4A13945D898C296", 16)
GY = int("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162B"
         "CE33576B315ECECBB6406837BF51F5", 16)
B256 = int("5AC635D8AA3A93E7B3EBBD55769886BC65"
           "1D06B0CC53B0F63BCE3C3E27D2604B", 16)
R256 = 1 << 256
MPRIME_P = (-pow(P256, -1, 1 << 32)) & 0xFFFFFFFF
MPRIME_N = (-pow(N256, -1, 1 << 32)) & 0xFFFFFFFF
M32 = 0xFFFFFFFF
MASCARA = (1 << 64) - 1

ERR_CLAVE = 4101
ERR_TOKEN = 4102
ERR_ALG = 4103
ERR_ISS = 4104
ERR_VIGENCIA = 4105
ERR_FIRMA = 4106
ERR_CONFIG = 4107

# Arena: slots de hace_firma (SHA) 0..223,
# bloque/digest 2048/2112, slots propios
# desde 272 (byte 2176) hasta byte 8192,
# buffers desde 8192.
TOKEN_B = 8192
TOKEN_MAX = 8192
HDR_B = 16384
HDR_MAX = 512
PAY_B = 16896
PAY_MAX = 4096
SIG_B = 20992
CLAVE_B = 21056
CFG_B = 21120
CFG_MAX = 512
RUTA_B = 21632
ISS_B = 21760
ISS_MAX = 200
NEEDLE_B = 22016
ARENA_TAM = 32768
# JSON estricto JWT: decodificado y pool de
# claves del objeto abierto, tras NEEDLE_B
# (libre tras leer archivos) hasta ARENA_TAM.
JDEC_B = NEEDLE_B
JDEC_MAX = 4096
JPOOL_B = JDEC_B + JDEC_MAX
JPOOL_MAX = ARENA_TAM - JPOOL_B
JDEPTH_MAX = 32

_sig = [272]
SLOTS = {}


def _slot(nombre):
    SLOTS[nombre] = _sig[0]
    _sig[0] += 1
    return SLOTS[nombre]


def _arr(nombre, miembros=8):
    base = _sig[0]
    SLOTS[nombre] = base
    _sig[0] += miembros
    return base


# Variables.
(CODIGO, TMPB, IO_FD, IO_OFF, IO_RES, CFG_LEN,
 CLAVE_LEN, TOK_LEN, DOTN, DOT1, DOT2, HLEN,
 PLEN, SLEN, HDR_LEN, PAY_LEN, SIG_LEN, ISS_LEN,
 SEG_PTR, PARED, EXP_V, NBF_V, HAY_NBF,
 BUS_POS, BUS_J, BUS_IDX, BUS_A, BUS_B, BUS_OK,
 BUS_COUNT, BUS_FIRST, NEEDLE_LEN, NUM_POS,
 NUM_VAL, NUM_NDIG, NUM_C, B64_I, B64_ACC,
 B64_NBITS, B64_OUTPOS, B64_REM, B64_OUT,
 B64_C, B64_V, PARSE_V, MA, MB, MMOD, MOUT,
 MPRIME, MTOFF, MI, MJ, MCARRY, MSUM, MMC,
 MBORROW, MTMP, CMP_RES, CMP_I, PEXP_OFF,
 PMOD_OFF, PMPRIME, PONE_OFF, POUT_OFF, PBIT,
 P_IDX, P_LIMB, P_SHIFT, P_I, SBIT, S_OFF,
 S_IDX, S_SHIFT, AINF, BINF, CERO_RES) = [
    _slot(f"v{i}") for i in range(77)]

# Arreglos de 8 miembros de 32 bits.
(P_LIMBS, N_LIMBS, R2P, R2N, ONE_MONT_P,
 ONE_MONT_N, ONE_PLAIN, B_MONT, GX_MONT,
 GY_MONT, EXP_P, EXP_N, QX, QY, R_ARR, S_ARR,
 E_ARR, SINV, EM, RM, U1, U2, AX, AY, AZ,
 BX, BY, BZ, BAX, BAY, RX, ZINV, PRES,
 PBASE) = [_arr(f"a{i}") for i in range(34)]
F = [_arr(f"f{i}") for i in range(12)]
MT = _arr("mt", 10)
# v175: candidato cola/sub, operando pow y
# punto candidato del escalar homogeneo.
MT2 = _arr("mt2", 8)
PSEL = _arr("psel", 8)
(HX, HY, HZ) = [_arr(f"h{i}", 8) for i in range(3)]
# v142: firma ECDSA pa' TLS (tls-servidor-ecdsa).
# Slots tras los de v141: iam-es256 no cambia.
INTENTOS = _slot("intentos")
(D_ARR, K_ARR, KINV, DM, KM, PROD_N, SUM_N,
 SM) = [_arr(f"s{i}") for i in range(8)]
assert _sig[0] * 8 <= TOKEN_B, _sig[0]
# Slots del parser JSON JWT en el hueco libre de
# la arena de iam-es256 (832..1023, antes de
# TOKEN_B), asignados a mano pa' no desplazar
# los slots P-384/TLS que _arr asigna despues:
# en iam-es256 no se emite P-384 y en TLS no se
# emite el parser, asi que comparten arena.
assert _sig[0] == 832, _sig[0]
(JPTR, JLEN, JPOS, JERR, JERR_NUM, JDEPTH, JPOOL,
 JCH, JCP, JSAVE_CP, JT1, JT2, JT3, JCAP, JDEC_LEN,
 JKEY_LEN, JKEY_ID, JMODE, JSEEN_ALG, JSEEN_TYP,
 JSEEN_ISS, JSEEN_EXP, JHEX_N, JHEX_V, JUTF_N,
 JUTF_LO, JUTF_HI, JNUM_VAL, JNUM_INT, JNUM_NEG,
 JNUM_OVER, JSCAN, JENTRY_LEN, JCMP_I,
 JMATCH) = range(832, 832 + 35)
JFRAME_POOL = 896
assert JFRAME_POOL + JDEPTH_MAX + 1 <= 1024


def falla(p, codigo):
    p.pon(CODIGO, codigo).jmp("error")
    return p


def pon_bytes(p, off, datos):
    for i, b in enumerate(datos):
        p.pon(TMPB, i).const(1, b)
        p.st_byte_arena(1, off, TMPB)
    return p


def byte_en(p, off, idx_slot, dst_slot):
    p.ld_byte_arena(1, off, idx_slot).st(1, dst_slot)
    return p


def pon_arr(p, base, valor):
    for i in range(8):
        p.pon(base + i, (valor >> (32 * i)) & M32)
    return p


def copia_arr(p, src, dst):
    for i in range(8):
        p.ld(1, src + i).st(1, dst + i)
    return p


def cero_arr(p, base):
    for i in range(8):
        p.pon(base + i, 0)
    return p


def es_cero(p, base, dst):
    p.pon(dst, 0)
    for i in range(8):
        p.ld(1, dst).ld(2, base + i).n("OR", 1, 2)
        p.st(1, dst)
    return p


def cmp_arr(p, a, b, dst):
    # dst = -1/0/1 segun a vs b. v175 sin
    # salida temprana: resta completa,
    # borrow y OR de diferencias.
    p.pon(MBORROW, 0).pon(CERO_RES, 0)
    for i in range(8):
        p.ld(1, a + i).ld(2, b + i).n("SUB", 1, 2)
        p.ld(2, MBORROW).n("SUB", 1, 2).st(1, MTMP)
        p.ld(1, MTMP).const(7, 63).n("SHR", 1, 7)
        p.st(1, MBORROW)
        p.ld(1, MTMP).const(7, M32).n("AND", 1, 7)
        p.ld(2, CERO_RES).n("OR", 1, 2)
        p.st(1, CERO_RES)
    # mayor = (or != 0) & (borrow == 0)
    p.ld(1, CERO_RES).const(2, 0).n("SUB", 2, 1)
    p.ld(1, CERO_RES).n("OR", 1, 2)
    p.const(7, 63).n("SHR", 1, 7).st(1, MTMP)
    p.const(1, 1).ld(2, MBORROW).n("SUB", 1, 2)
    p.ld(2, MTMP).n("AND", 1, 2).st(1, MTMP)
    # dst = mayor - borrow
    p.ld(1, MTMP).ld(2, MBORROW).n("SUB", 1, 2)
    p.st(1, dst)
    return p


def _pon_off(p, slot, base):
    return p.pon(slot, base * 8)


def mul_call(p, a, b, out, mod_base, mprime):
    _pon_off(p, MA, a)
    _pon_off(p, MB, b)
    _pon_off(p, MMOD, mod_base)
    _pon_off(p, MOUT, out)
    p.pon(MPRIME, mprime)
    return p.n("CALL", p.lab("mont_mul"))


def add_call(p, a, b, out, mod_base):
    _pon_off(p, MA, a)
    _pon_off(p, MB, b)
    _pon_off(p, MMOD, mod_base)
    _pon_off(p, MOUT, out)
    return p.n("CALL", p.lab("addmod"))


def sub_call(p, a, b, out, mod_base):
    _pon_off(p, MA, a)
    _pon_off(p, MB, b)
    _pon_off(p, MMOD, mod_base)
    _pon_off(p, MOUT, out)
    return p.n("CALL", p.lab("submod"))


def mul_p(p, a, b, out):
    return mul_call(p, a, b, out, P_LIMBS, MPRIME_P)


def add_p(p, a, b, out):
    return add_call(p, a, b, out, P_LIMBS)


def sub_p(p, a, b, out):
    return sub_call(p, a, b, out, P_LIMBS)


def mul_n(p, a, b, out):
    return mul_call(p, a, b, out, N_LIMBS,
                    MPRIME_N)


def add_n(p, a, b, out):
    return add_call(p, a, b, out, N_LIMBS)


def constantes(p):
    # Constantes de curva en Montgomery. Quien
    # compone (iam-es256 v141, TLS ECDSA v142)
    # las emite una vez tras ALLOC.
    pon_arr(p, P_LIMBS, P256)
    pon_arr(p, N_LIMBS, N256)
    pon_arr(p, R2P, (R256 * R256) % P256)
    pon_arr(p, R2N, (R256 * R256) % N256)
    pon_arr(p, ONE_MONT_P, R256 % P256)
    pon_arr(p, ONE_MONT_N, R256 % N256)
    pon_arr(p, ONE_PLAIN, 1)
    pon_arr(p, B_MONT, B256 * R256 % P256)
    pon_arr(p, GX_MONT, GX * R256 % P256)
    pon_arr(p, GY_MONT, GY * R256 % P256)
    pon_arr(p, EXP_P, P256 - 2)
    pon_arr(p, EXP_N, N256 - 2)
    return p


def pow_call(p, base, exp_base, mod_base, mprime,
             one_base, out):
    copia_arr(p, base, PBASE)
    _pon_off(p, PEXP_OFF, exp_base)
    _pon_off(p, PMOD_OFF, mod_base)
    p.pon(PMPRIME, mprime)
    _pon_off(p, PONE_OFF, one_base)
    _pon_off(p, POUT_OFF, out)
    return p.n("CALL", p.lab("powmod"))


def lee_archivo(p, ruta, buf_off, maximo, len_slot,
                codigo, exacto=None):
    pon_bytes(p, RUTA_B, ruta + b"\x00")
    p.n("MOV", 4, 0).const(7, RUTA_B).n("ADD", 4, 7)
    p.archivo_abre_leer(1, 4).st(1, IO_FD)
    p.ld(1, IO_FD).const(7, 1 << 63).n("CMP", 1, 7)
    ok = p.nueva("lee_ok_fd")
    p.salto("JB", ok)
    falla(p, codigo)
    p.etiqueta(ok)
    p.ld(4, IO_FD).archivo_tamano(1, 4).st(1, len_slot)
    p.ld(1, len_slot).const(7, 1 << 63).n("CMP", 1, 7)
    ok = p.nueva("lee_ok_tam")
    p.salto("JB", ok)
    falla(p, codigo)
    p.etiqueta(ok)
    if exacto is not None:
        p.ld(1, len_slot).const(7, exacto).n("CMP", 1, 7)
        ok = p.nueva("lee_ok_exacto")
        p.salto("JEQ", ok)
        falla(p, codigo)
        p.etiqueta(ok)
    else:
        p.ld(1, len_slot).const(7, 0).n("CMP", 1, 7)
        ok = p.nueva("lee_ok_no0")
        p.salto("JNE", ok)
        falla(p, codigo)
        p.etiqueta(ok)
        p.ld(1, len_slot).const(7, maximo + 1)
        p.n("CMP", 1, 7)
        ok = p.nueva("lee_ok_max")
        p.salto("JB", ok)
        falla(p, codigo)
        p.etiqueta(ok)
    p.pon(IO_OFF, 0)
    bucle = p.nueva("lee_bucle")
    fin = p.nueva("lee_fin")
    p.etiqueta(bucle)
    p.ld(1, IO_OFF).ld(2, len_slot).n("CMP", 1, 2)
    p.salto("JAE", fin)
    p.ld(4, IO_FD)
    p.n("MOV", 5, 0).const(7, buf_off).n("ADD", 5, 7)
    p.ld(7, IO_OFF).n("ADD", 5, 7)
    p.ld(3, len_slot).ld(7, IO_OFF).n("SUB", 3, 7)
    p.archivo_lee(1, 4, 5, 3).st(1, IO_RES)
    p.ld(1, IO_RES).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("lee_ok_res")
    p.salto("JNE", ok)
    falla(p, codigo)
    p.etiqueta(ok)
    p.ld(1, IO_RES).const(7, 1 << 63).n("CMP", 1, 7)
    ok = p.nueva("lee_ok_pos")
    p.salto("JB", ok)
    falla(p, codigo)
    p.etiqueta(ok)
    p.ld(1, IO_OFF).ld(2, IO_RES).n("ADD", 1, 2)
    p.st(1, IO_OFF).jmp(bucle)
    p.etiqueta(fin)
    # Ni un byte mas que el tamano medido.
    p.ld(4, IO_FD)
    p.n("MOV", 5, 0).const(7, NEEDLE_B).n("ADD", 5, 7)
    p.const(3, 1)
    p.archivo_lee(1, 4, 5, 3).st(1, IO_RES)
    p.ld(1, IO_RES).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("lee_ok_eof")
    p.salto("JEQ", ok)
    falla(p, codigo)
    p.etiqueta(ok)
    p.ld(4, IO_FD).archivo_cierra(1, 4)
    return p


def b64_valor(p, codigo):
    # B64_C -> B64_V o falla.
    fin = p.nueva("b64v_fin")
    rangos = ((65, 91, 65), (97, 123, 71),
              (48, 58, -4))
    for lo, hi, resta in rangos:
        sig = p.nueva("b64v_sig")
        p.ld(1, B64_C).const(7, lo).n("CMP", 1, 7)
        p.salto("JB", sig)
        p.ld(1, B64_C).const(7, hi).n("CMP", 1, 7)
        p.salto("JAE", sig)
        p.ld(1, B64_C).const(7, resta & MASCARA)
        p.n("SUB", 1, 7).st(1, B64_V).jmp(fin)
        p.etiqueta(sig)
    p.ld(1, B64_C).const(7, 45).n("CMP", 1, 7)
    sig = p.nueva("b64v_sig2")
    p.salto("JNE", sig)
    p.pon(B64_V, 62).jmp(fin)
    p.etiqueta(sig)
    p.ld(1, B64_C).const(7, 95).n("CMP", 1, 7)
    ok = p.nueva("b64v_ok")
    p.salto("JEQ", ok)
    falla(p, codigo)
    p.etiqueta(ok)
    p.pon(B64_V, 63)
    p.etiqueta(fin)
    return p


def b64_decodifica(p, src_ptr_slot, src_len_slot,
                   dst_off, dst_len_slot, maximo,
                   codigo):
    p.ld(1, src_len_slot).const(7, 3).n("AND", 1, 7)
    p.st(1, B64_REM)
    p.ld(1, B64_REM).const(7, 1).n("CMP", 1, 7)
    ok = p.nueva("b64_ok_rem")
    p.salto("JNE", ok)
    falla(p, codigo)
    p.etiqueta(ok)
    p.ld(1, src_len_slot).const(7, 2).n("SHR", 1, 7)
    p.const(7, 3).n("MUL", 1, 7).st(1, B64_OUT)
    p.ld(1, B64_REM).const(7, 0).n("CMP", 1, 7)
    sin_rem = p.nueva("b64_sin_rem")
    p.salto("JEQ", sin_rem)
    p.ld(1, B64_OUT).ld(2, B64_REM).n("ADD", 1, 2)
    p.const(7, 1).n("SUB", 1, 7).st(1, B64_OUT)
    p.etiqueta(sin_rem)
    p.ld(1, B64_OUT).const(7, maximo + 1)
    p.n("CMP", 1, 7)
    ok = p.nueva("b64_ok_max")
    p.salto("JB", ok)
    falla(p, codigo)
    p.etiqueta(ok)
    p.copia_slot(dst_len_slot, B64_OUT)
    p.pon(B64_I, 0).pon(B64_ACC, 0)
    p.pon(B64_NBITS, 0).pon(B64_OUTPOS, 0)
    bucle = p.nueva("b64_bucle")
    fin = p.nueva("b64_fin")
    p.etiqueta(bucle)
    p.ld(1, B64_I).ld(2, src_len_slot).n("CMP", 1, 2)
    p.salto("JAE", fin)
    p.ld_byte_ptr(1, src_ptr_slot, B64_I).st(1, B64_C)
    b64_valor(p, codigo)
    p.ld(1, B64_ACC).const(7, 6).n("SHL", 1, 7)
    p.ld(2, B64_V).n("OR", 1, 2).st(1, B64_ACC)
    p.ld(1, B64_NBITS).const(7, 6).n("ADD", 1, 7)
    p.st(1, B64_NBITS)
    p.ld(1, B64_NBITS).const(7, 8).n("CMP", 1, 7)
    sig = p.nueva("b64_sig")
    p.salto("JB", sig)
    p.ld(1, B64_NBITS).const(7, 8).n("SUB", 1, 7)
    p.st(1, B64_NBITS)
    p.ld(1, B64_ACC).ld(2, B64_NBITS).n("SHR", 1, 2)
    p.const(7, 255).n("AND", 1, 7)
    p.st_byte_arena(1, dst_off, B64_OUTPOS)
    p.inc(B64_OUTPOS)
    # acc &= (1<<nbits)-1
    p.ld(1, B64_NBITS)
    p.const(2, 1).n("SHL", 2, 1)
    p.const(7, 1).n("SUB", 2, 7)
    p.ld(1, B64_ACC).n("AND", 1, 2).st(1, B64_ACC)
    p.etiqueta(sig)
    p.inc(B64_I).jmp(bucle)
    p.etiqueta(fin)
    p.ld(1, B64_OUTPOS).ld(2, B64_OUT).n("CMP", 1, 2)
    ok = p.nueva("b64_ok_out")
    p.salto("JEQ", ok)
    falla(p, codigo)
    p.etiqueta(ok)
    p.ld(1, B64_ACC).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("b64_ok_acc")
    p.salto("JEQ", ok)
    falla(p, codigo)
    p.etiqueta(ok)
    return p


def parsea_be(p, buf_off, base):
    for i in range(8):
        p.pon(PARSE_V, 0)
        for k in range(4):
            p.pon(TMPB, (7 - i) * 4 + k)
            p.ld_byte_arena(1, buf_off, TMPB)
            p.st(1, BUS_A)
            p.ld(1, PARSE_V).const(7, 8).n("SHL", 1, 7)
            p.ld(2, BUS_A).n("OR", 1, 2).st(1, PARSE_V)
        p.ld(1, PARSE_V).st(1, base + i)
    return p


def dobla_punto(p, x, y, z, inf):
    fin = p.nueva("dobla_fin")
    p.ld(1, inf).const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", fin)
    es_cero(p, y, CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    sigue = p.nueva("dobla_sigue")
    p.salto("JNE", sigue)
    p.pon(inf, 1).jmp(fin)
    p.etiqueta(sigue)
    mul_p(p, z, z, F[0])          # delta
    mul_p(p, y, y, F[1])          # gamma
    mul_p(p, x, F[1], F[2])       # beta
    sub_p(p, x, F[0], F[3])
    add_p(p, x, F[0], F[4])
    mul_p(p, F[3], F[4], F[5])
    add_p(p, F[5], F[5], F[6])
    add_p(p, F[5], F[6], F[5])   # alpha
    mul_p(p, F[5], F[5], F[6])   # alpha^2
    add_p(p, F[2], F[2], F[7])   # 2beta
    add_p(p, F[7], F[7], F[7])   # 4beta
    copia_arr(p, F[7], F[9])
    add_p(p, F[7], F[7], F[7])   # 8beta
    sub_p(p, F[6], F[7], F[8])   # X'
    add_p(p, y, z, F[6])
    mul_p(p, F[6], F[6], F[6])
    sub_p(p, F[6], F[1], F[6])
    sub_p(p, F[6], F[0], F[6])   # Z'
    sub_p(p, F[9], F[8], F[3])   # 4beta-X'
    mul_p(p, F[5], F[3], F[3])
    mul_p(p, F[1], F[1], F[4])   # gamma^2
    add_p(p, F[4], F[4], F[4])
    add_p(p, F[4], F[4], F[4])
    add_p(p, F[4], F[4], F[4])   # 8gamma^2
    sub_p(p, F[3], F[4], F[4])   # Y'
    copia_arr(p, F[8], x)
    copia_arr(p, F[4], y)
    copia_arr(p, F[6], z)
    p.etiqueta(fin)
    return p


def suma_mixta(p, x, y, z, inf, ax, ay):
    fin = p.nueva("mixta_fin")
    p.ld(1, inf).const(7, 0).n("CMP", 1, 7)
    sigue = p.nueva("mixta_sigue")
    p.salto("JEQ", sigue)
    copia_arr(p, ax, x)
    copia_arr(p, ay, y)
    copia_arr(p, ONE_MONT_P, z)
    p.pon(inf, 0).jmp(fin)
    p.etiqueta(sigue)
    mul_p(p, z, z, F[0])          # Z1Z1
    mul_p(p, ax, F[0], F[1])      # U2
    mul_p(p, ay, z, F[2])
    mul_p(p, F[2], F[0], F[2])    # S2
    sub_p(p, F[1], x, F[3])       # H
    es_cero(p, F[3], CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    normal = p.nueva("mixta_normal")
    p.salto("JNE", normal)
    cmp_arr(p, F[2], y, CMP_RES)
    p.ld(1, CMP_RES).const(7, 0).n("CMP", 1, 7)
    opuesto = p.nueva("mixta_opuesto")
    p.salto("JNE", opuesto)
    copia_arr(p, ax, x)
    copia_arr(p, ay, y)
    copia_arr(p, ONE_MONT_P, z)
    p.pon(inf, 0)
    dobla_punto(p, x, y, z, inf)
    p.jmp(fin)
    p.etiqueta(opuesto)
    p.pon(inf, 1).jmp(fin)
    p.etiqueta(normal)
    mul_p(p, F[3], F[3], F[4])    # HH
    add_p(p, F[4], F[4], F[5])
    add_p(p, F[5], F[5], F[5])   # I=4HH
    mul_p(p, F[3], F[5], F[6])    # J
    sub_p(p, F[2], y, F[7])
    add_p(p, F[7], F[7], F[7])   # r
    mul_p(p, x, F[5], F[8])       # V
    mul_p(p, F[7], F[7], F[9])    # r^2
    sub_p(p, F[9], F[6], F[9])
    add_p(p, F[8], F[8], F[10])
    sub_p(p, F[9], F[10], F[9])   # X'
    add_p(p, z, F[3], F[11])
    mul_p(p, F[11], F[11], F[11])
    sub_p(p, F[11], F[0], F[11])
    sub_p(p, F[11], F[4], F[11])  # Z'=2*Z*H
    sub_p(p, F[8], F[9], F[10])   # V-X'
    mul_p(p, F[7], F[10], F[10])
    mul_p(p, y, F[6], F[1])
    add_p(p, F[1], F[1], F[1])    # 2YJ
    sub_p(p, F[10], F[1], F[10])  # Y'
    copia_arr(p, F[9], x)
    copia_arr(p, F[10], y)
    copia_arr(p, F[11], z)
    p.etiqueta(fin)
    return p


def _sel_arr(p, dst, cand, mask_slot, miembros=8):
    # dst ^= mascara & (dst ^ cand), miembro
    # a miembro, sin salto por el secreto.
    for i in range(miembros):
        p.ld(1, dst + i).ld(2, cand + i)
        p.n("XOR", 1, 2).ld(2, mask_slot)
        p.n("AND", 1, 2).ld(2, dst + i)
        p.n("XOR", 2, 1).st(2, dst + i)
    return p


def _dobla_hom(p, x, y, z):
    # Doble homogeneo completo RCB a=-3 en
    # el sitio (x=X/Z, y=Y/Z, Montgomery).
    # Sin casos: identidad y y=0 salen bien.
    mul_p(p, x, x, F[0])          # xx
    mul_p(p, y, y, F[1])          # yy
    mul_p(p, z, z, F[2])          # zz
    mul_p(p, x, y, F[3])
    add_p(p, F[3], F[3], F[3])    # xy2
    mul_p(p, x, z, F[4])
    add_p(p, F[4], F[4], F[4])    # xz2
    mul_p(p, B_MONT, F[2], F[5])
    sub_p(p, F[5], F[4], F[5])    # bzz_part
    add_p(p, F[5], F[5], F[6])
    add_p(p, F[6], F[5], F[6])    # bzz3
    sub_p(p, F[1], F[6], F[7])    # ym
    add_p(p, F[1], F[6], F[8])    # yp
    mul_p(p, F[8], F[7], F[9])    # y_frag
    mul_p(p, F[7], F[3], F[10])   # x_frag
    add_p(p, F[2], F[2], F[11])
    add_p(p, F[11], F[2], F[11])  # zz3
    mul_p(p, B_MONT, F[4], F[5])
    add_p(p, F[11], F[0], F[3])
    sub_p(p, F[5], F[3], F[5])    # bxz2_part
    add_p(p, F[5], F[5], F[6])
    add_p(p, F[6], F[5], F[6])    # bxz6
    add_p(p, F[0], F[0], F[3])
    add_p(p, F[3], F[0], F[3])
    sub_p(p, F[3], F[11], F[3])   # xx3-zz3
    mul_p(p, F[3], F[6], F[7])
    add_p(p, F[9], F[7], F[9])    # Y'
    mul_p(p, y, z, F[4])
    add_p(p, F[4], F[4], F[4])    # yz2
    mul_p(p, F[6], F[4], F[8])
    sub_p(p, F[10], F[8], F[10])  # X'
    mul_p(p, F[4], F[1], F[7])
    add_p(p, F[7], F[7], F[7])
    add_p(p, F[7], F[7], F[7])    # Z'
    copia_arr(p, F[10], x)
    copia_arr(p, F[9], y)
    copia_arr(p, F[7], z)
    return p


def _suma_mixta_hom(p, x, y, z, ax, ay):
    # (x,y,z) homogeneo + (ax,ay) afin ->
    # HX,HY,HZ. Completa RCB a=-3; el afin
    # nunca es identidad en el escalar.
    mul_p(p, x, ax, F[0])         # xx
    mul_p(p, y, ay, F[1])         # yy
    add_p(p, x, y, F[2])
    add_p(p, ax, ay, F[3])
    mul_p(p, F[2], F[3], F[2])
    add_p(p, F[0], F[1], F[3])
    sub_p(p, F[2], F[3], F[2])    # xy_pairs
    mul_p(p, ay, z, F[3])
    add_p(p, F[3], y, F[3])       # yz_pairs
    mul_p(p, ax, z, F[4])
    add_p(p, F[4], x, F[4])       # xz_pairs
    mul_p(p, B_MONT, z, F[5])
    sub_p(p, F[4], F[5], F[5])    # bz_part
    add_p(p, F[5], F[5], F[6])
    add_p(p, F[6], F[5], F[6])    # bz3
    sub_p(p, F[1], F[6], F[7])    # ym
    add_p(p, F[1], F[6], F[8])    # yp
    add_p(p, z, z, F[9])
    add_p(p, F[9], z, F[9])       # z3=3z
    mul_p(p, B_MONT, F[4], F[10])
    add_p(p, F[9], F[0], F[11])
    sub_p(p, F[10], F[11], F[10])  # bxz_part
    add_p(p, F[10], F[10], F[11])
    add_p(p, F[11], F[10], F[11])  # bxz3
    add_p(p, F[0], F[0], F[5])
    add_p(p, F[5], F[0], F[5])
    sub_p(p, F[5], F[9], F[5])    # xx3-z3
    # Z' = ym*yz + xy*xx3 (F[9] ya libre).
    mul_p(p, F[7], F[3], F[10])
    mul_p(p, F[2], F[5], F[9])
    add_p(p, F[10], F[9], HZ)
    # X' = yp*xy - yz*bxz3.
    mul_p(p, F[8], F[2], F[9])
    mul_p(p, F[3], F[11], F[10])
    sub_p(p, F[9], F[10], HX)
    # Y' = yp*ym + xx3*bxz3.
    mul_p(p, F[8], F[7], F[9])
    mul_p(p, F[5], F[11], F[10])
    add_p(p, F[9], F[10], HY)
    return p

def multiplica_escalar(p, escalar, ax, ay,
                       x, y, z, inf):
    # v175: homogeneo completo, siempre
    # dobla + suma mixta y elige el
    # acumulador con mascara = -bit. Al
    # salir convierte a Jacobiano de
    # siempre (Xj=X*Z, Yj=Y*Z^2, Zj=Z).
    cero_arr(p, x)
    copia_arr(p, ONE_MONT_P, y)
    cero_arr(p, z)
    _pon_off(p, S_OFF, escalar)
    p.pon(SBIT, 255)
    bucle = p.nueva("esc_bucle")
    fin = p.nueva("esc_fin")
    p.etiqueta(bucle)
    _dobla_hom(p, x, y, z)
    p.ld(1, SBIT).const(7, 5).n("SHR", 1, 7)
    p.st(1, S_IDX)
    p.ld_arr_var(1, S_OFF, S_IDX).st(1, BUS_A)
    p.ld(1, SBIT).const(7, 31).n("AND", 1, 7)
    p.st(1, S_SHIFT)
    p.ld(1, BUS_A).ld(2, S_SHIFT).n("SHR", 1, 2)
    p.const(7, 1).n("AND", 1, 7).st(1, inf)
    _suma_mixta_hom(p, x, y, z, ax, ay)
    p.const(1, 0).ld(2, inf).n("SUB", 1, 2)
    p.st(1, CMP_RES)
    _sel_arr(p, x, HX, CMP_RES)
    _sel_arr(p, y, HY, CMP_RES)
    _sel_arr(p, z, HZ, CMP_RES)
    p.ld(1, SBIT).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", fin)
    p.dec(SBIT).jmp(bucle)
    p.etiqueta(fin)
    mul_p(p, x, z, F[0])
    mul_p(p, z, z, F[1])
    mul_p(p, y, F[1], F[2])
    copia_arr(p, F[0], x)
    copia_arr(p, F[2], y)
    es_cero(p, z, CERO_RES)
    p.ld(1, CERO_RES).const(2, 0).n("SUB", 2, 1)
    p.ld(1, CERO_RES).n("OR", 1, 2)
    p.const(7, 63).n("SHR", 1, 7).st(1, MTMP)
    p.const(1, 1).ld(2, MTMP).n("SUB", 1, 2)
    p.st(1, inf)
    return p


def a_afin(p, x, y, z, out_x, out_y):
    pow_call(p, z, EXP_P, P_LIMBS, MPRIME_P,
             ONE_MONT_P, ZINV)
    mul_p(p, ZINV, ZINV, F[0])
    mul_p(p, F[0], ZINV, F[1])
    mul_p(p, x, F[0], out_x)
    mul_p(p, y, F[1], out_y)
    return p


def arr_a_be(p, arr, buf_off):
    # Arreglo plano de 8 miembros -> 32 B BE.
    for pos in range(32):
        miembro = (31 - pos) // 4
        corr = ((31 - pos) % 4) * 8
        p.pon(TMPB, pos)
        p.ld(1, arr + miembro)
        if corr:
            p.const(7, corr).n("SHR", 1, 7)
        p.const(7, 255).n("AND", 1, 7)
        p.st_byte_arena(1, buf_off, TMPB)
    return p


def _exige_rango_n(p, arr, error):
    # 1 <= arr < n, o error(p) fail-closed.
    cmp_arr(p, arr, N_LIMBS, CMP_RES)
    p.ld(1, CMP_RES).const(7, MASCARA)
    p.n("CMP", 1, 7)
    ok = p.nueva("rango_n_ok")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    es_cero(p, arr, CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("rango_n_no0")
    p.salto("JNE", ok)
    error(p)
    p.etiqueta(ok)
    return p


def verifica(p, q_buf, r_buf, s_buf, digest_buf,
             error):
    # ECDSA P-256 completo en signos: Q X||Y de
    # 64 B, r/s/digest de 32 B BE en arena.
    # error(p) emite el rechazo fail-closed del
    # programa que compone (4106 en iam-es256,
    # 2002 en TLS). Constantes ya emitidas y
    # _subrutinas al final del programa.
    parsea_be(p, q_buf, QX)
    parsea_be(p, q_buf + 32, QY)
    parsea_be(p, r_buf, R_ARR)
    parsea_be(p, s_buf, S_ARR)
    parsea_be(p, digest_buf, E_ARR)
    for arr, mod in ((QX, P_LIMBS), (QY, P_LIMBS),
                     (R_ARR, N_LIMBS),
                     (S_ARR, N_LIMBS)):
        cmp_arr(p, arr, mod, CMP_RES)
        p.ld(1, CMP_RES).const(7, MASCARA)
        p.n("CMP", 1, 7)
        ok = p.nueva("rango_ok")
        p.salto("JEQ", ok)
        error(p)
        p.etiqueta(ok)
    for arr in (R_ARR, S_ARR):
        es_cero(p, arr, CERO_RES)
        p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
        ok = p.nueva("rs_ok_cero")
        p.salto("JNE", ok)
        error(p)
        p.etiqueta(ok)
    # Q a Montgomery y en la curva.
    mul_p(p, QX, R2P, QX)
    mul_p(p, QY, R2P, QY)
    mul_p(p, QY, QY, F[0])
    mul_p(p, QX, QX, F[1])
    mul_p(p, F[1], QX, F[2])
    add_p(p, QX, QX, F[3])
    add_p(p, F[3], QX, F[3])
    sub_p(p, F[2], F[3], F[2])
    add_p(p, F[2], B_MONT, F[2])
    cmp_arr(p, F[0], F[2], CMP_RES)
    p.ld(1, CMP_RES).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("curva_ok")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    # u1, u2 mod n.
    mul_call(p, S_ARR, R2N, SINV, N_LIMBS, MPRIME_N)
    pow_call(p, SINV, EXP_N, N_LIMBS, MPRIME_N,
             ONE_MONT_N, SINV)
    cmp_arr(p, E_ARR, N_LIMBS, CMP_RES)
    p.ld(1, CMP_RES).const(7, MASCARA).n("CMP", 1, 7)
    e_ok = p.nueva("e_ok")
    p.salto("JEQ", e_ok)
    sub_call(p, E_ARR, N_LIMBS, E_ARR, N_LIMBS)
    p.etiqueta(e_ok)
    mul_call(p, E_ARR, R2N, EM, N_LIMBS, MPRIME_N)
    mul_call(p, EM, SINV, U1, N_LIMBS, MPRIME_N)
    mul_call(p, U1, ONE_PLAIN, U1, N_LIMBS, MPRIME_N)
    mul_call(p, R_ARR, R2N, RM, N_LIMBS, MPRIME_N)
    mul_call(p, RM, SINV, U2, N_LIMBS, MPRIME_N)
    mul_call(p, U2, ONE_PLAIN, U2, N_LIMBS, MPRIME_N)
    multiplica_escalar(p, U1, GX_MONT, GY_MONT,
                       AX, AY, AZ, AINF)
    multiplica_escalar(p, U2, QX, QY,
                       BX, BY, BZ, BINF)
    p.ld(1, AINF).const(7, 0).n("CMP", 1, 7)
    a_no_inf = p.nueva("a_no_inf")
    p.salto("JEQ", a_no_inf)
    p.ld(1, BINF).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("alguno_ok")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    copia_arr(p, BX, AX)
    copia_arr(p, BY, AY)
    copia_arr(p, BZ, AZ)
    p.pon(AINF, 0)
    listo = p.nueva("suma_lista")
    p.jmp(listo)
    p.etiqueta(a_no_inf)
    p.ld(1, BINF).const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", listo)
    a_afin(p, BX, BY, BZ, BAX, BAY)
    suma_mixta(p, AX, AY, AZ, AINF, BAX, BAY)
    p.ld(1, AINF).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("suma_ok")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    p.etiqueta(listo)
    a_afin(p, AX, AY, AZ, BAX, BAY)
    mul_p(p, BAX, ONE_PLAIN, RX)
    cmp_arr(p, RX, N_LIMBS, CMP_RES)
    p.ld(1, CMP_RES).const(7, MASCARA).n("CMP", 1, 7)
    x_ok = p.nueva("x_ok")
    p.salto("JEQ", x_ok)
    sub_call(p, RX, N_LIMBS, RX, N_LIMBS)
    p.etiqueta(x_ok)
    cmp_arr(p, RX, R_ARR, CMP_RES)
    p.ld(1, CMP_RES).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("firma_ok")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    return p


def clave_publica(p, d_buf, q_buf, error):
    # Q = d*G en signos, X||Y de 64 B BE a
    # q_buf. d fuera de [1,n) o infinito: error.
    parsea_be(p, d_buf, D_ARR)
    _exige_rango_n(p, D_ARR, error)
    multiplica_escalar(p, D_ARR, GX_MONT, GY_MONT,
                       AX, AY, AZ, AINF)
    p.ld(1, AINF).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("q_ok_inf")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    a_afin(p, AX, AY, AZ, BAX, BAY)
    mul_p(p, BAX, ONE_PLAIN, RX)
    arr_a_be(p, RX, q_buf)
    mul_p(p, BAY, ONE_PLAIN, RX)
    arr_a_be(p, RX, q_buf + 32)
    return p


def ecdh_p256(p, d_buf, q_buf, out_buf, error):
    # ECDH secp256r1 en signos (v162): d de
    # 32 B BE en [1,n), Q del par X||Y de 64 B
    # con x,y<p y en la curva; compartido es
    # la X afin de d*Q, 32 B BE a out_buf.
    # Infinito o punto fuera: error(p).
    # Honesto: no tiempo constante (escalar
    # secreto), declarado como firmar v142.
    parsea_be(p, d_buf, D_ARR)
    _exige_rango_n(p, D_ARR, error)
    parsea_be(p, q_buf, QX)
    parsea_be(p, q_buf + 32, QY)
    for arr in (QX, QY):
        cmp_arr(p, arr, P_LIMBS, CMP_RES)
        p.ld(1, CMP_RES).const(7, MASCARA)
        p.n("CMP", 1, 7)
        ok = p.nueva("ecdh_rango_ok")
        p.salto("JEQ", ok)
        error(p)
        p.etiqueta(ok)
    mul_p(p, QX, R2P, QX)
    mul_p(p, QY, R2P, QY)
    mul_p(p, QY, QY, F[0])
    mul_p(p, QX, QX, F[1])
    mul_p(p, F[1], QX, F[2])
    add_p(p, QX, QX, F[3])
    add_p(p, F[3], QX, F[3])
    sub_p(p, F[2], F[3], F[2])
    add_p(p, F[2], B_MONT, F[2])
    cmp_arr(p, F[0], F[2], CMP_RES)
    p.ld(1, CMP_RES).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("ecdh_curva_ok")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    multiplica_escalar(p, D_ARR, QX, QY,
                       AX, AY, AZ, AINF)
    p.ld(1, AINF).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("ecdh_no_inf")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    a_afin(p, AX, AY, AZ, BAX, BAY)
    mul_p(p, BAX, ONE_PLAIN, RX)
    es_cero(p, RX, CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("ecdh_no_cero")
    p.salto("JNE", ok)
    error(p)
    p.etiqueta(ok)
    arr_a_be(p, RX, out_buf)
    return p


def escalar_valido(p, d_buf, dst_slot):
    # dst=1 si d_buf (32 B BE) esta en [1,n).
    parsea_be(p, d_buf, D_ARR)
    cmp_arr(p, D_ARR, N_LIMBS, CMP_RES)
    p.ld(1, CMP_RES).const(7, MASCARA)
    p.n("CMP", 1, 7)
    p.pon(dst_slot, 0)
    # Banderas: el pon rompe la cadena CMP->salto;
    # repetir el CMP (r1 intacto) antes del JEQ.
    p.const(7, MASCARA).n("CMP", 1, 7)
    ok = p.nueva("esc_menor_n")
    p.salto("JEQ", ok)
    fin = p.nueva("esc_valido_fin")
    p.jmp(fin)
    p.etiqueta(ok)
    es_cero(p, D_ARR, CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", fin)
    p.pon(dst_slot, 1)
    p.etiqueta(fin)
    return p


def firma(p, d_buf, digest_buf, dibuja_k, k_buf,
          r_buf, s_buf, error):
    # Firma ECDSA P-256 en signos (v142, pa'
    # CertificateVerify TLS): r/s de 32 B BE a
    # r_buf/s_buf, s bajo (s <= n/2). dibuja_k(p)
    # llena k_buf con 32 B de azar fresco del
    # kernel (llave azar de quien compone) en
    # cada intento; k fuera de [1,n), r=0 o s=0
    # redibuja, tope 64 intentos y luego error.
    # Honesto: NO es tiempo constante (la
    # multiplicacion escalar salta bits en cero
    # y Montgomery no es de tiempo fijo); k y d
    # son secretos y un observador de tiempo
    # local podria filtrarlos. Es el mismo nivel
    # que la firma RSA-PSS en signos de v89,
    # declarado, no produccion con HSM.
    parsea_be(p, d_buf, D_ARR)
    _exige_rango_n(p, D_ARR, error)
    parsea_be(p, digest_buf, E_ARR)
    cmp_arr(p, E_ARR, N_LIMBS, CMP_RES)
    p.ld(1, CMP_RES).const(7, MASCARA).n("CMP", 1, 7)
    e_ok = p.nueva("firma_e_ok")
    p.salto("JEQ", e_ok)
    sub_call(p, E_ARR, N_LIMBS, E_ARR, N_LIMBS)
    p.etiqueta(e_ok)
    p.pon(INTENTOS, 0)
    bucle = p.nueva("firma_bucle")
    listo = p.nueva("firma_listo")
    p.etiqueta(bucle)
    p.ld(1, INTENTOS).const(7, 64).n("CMP", 1, 7)
    sigue = p.nueva("firma_sigue")
    p.salto("JB", sigue)
    error(p)
    p.etiqueta(sigue)
    p.inc(INTENTOS)
    dibuja_k(p)
    parsea_be(p, k_buf, K_ARR)
    # k en [1,n) o redibuja (sin error: el azar
    # manda, no el par).
    cmp_arr(p, K_ARR, N_LIMBS, CMP_RES)
    p.ld(1, CMP_RES).const(7, MASCARA).n("CMP", 1, 7)
    p.salto("JNE", bucle)
    es_cero(p, K_ARR, CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", bucle)
    multiplica_escalar(p, K_ARR, GX_MONT, GY_MONT,
                       AX, AY, AZ, AINF)
    p.ld(1, AINF).const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", bucle)
    a_afin(p, AX, AY, AZ, BAX, BAY)
    mul_p(p, BAX, ONE_PLAIN, R_ARR)
    cmp_arr(p, R_ARR, N_LIMBS, CMP_RES)
    p.ld(1, CMP_RES).const(7, MASCARA).n("CMP", 1, 7)
    r_ok = p.nueva("firma_r_ok")
    p.salto("JEQ", r_ok)
    sub_call(p, R_ARR, N_LIMBS, R_ARR, N_LIMBS)
    p.etiqueta(r_ok)
    es_cero(p, R_ARR, CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", bucle)
    # s = k^-1 (e + r*d) mod n, en Montgomery.
    mul_n(p, R_ARR, R2N, RM)
    mul_n(p, D_ARR, R2N, DM)
    mul_n(p, RM, DM, PROD_N)
    mul_n(p, E_ARR, R2N, EM)
    add_n(p, EM, PROD_N, SUM_N)
    mul_n(p, K_ARR, R2N, KM)
    pow_call(p, KM, EXP_N, N_LIMBS, MPRIME_N,
             ONE_MONT_N, KINV)
    mul_n(p, SUM_N, KINV, SM)
    mul_n(p, SM, ONE_PLAIN, S_ARR)
    es_cero(p, S_ARR, CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", bucle)
    # s bajo: si s > n/2, s = n - s. v175
    # siempre resta y elige por mascara
    # segun cmp aritmetico (1 = mayor).
    pon_arr(p, PROD_N, N256 // 2)
    cmp_arr(p, S_ARR, PROD_N, CMP_RES)
    sub_call(p, N_LIMBS, S_ARR, SUM_N, N_LIMBS)
    p.ld(1, CMP_RES).const(7, 1).n("ADD", 1, 7)
    p.const(7, 1).n("SHR", 1, 7)
    p.const(2, 0).n("SUB", 2, 1).st(2, CMP_RES)
    _sel_arr(p, S_ARR, SUM_N, CMP_RES)
    arr_a_be(p, R_ARR, r_buf)
    arr_a_be(p, S_ARR, s_buf)
    p.jmp(listo)
    p.etiqueta(listo)
    return p


def _cola_condicional(p, prefijo):
    # v175: siempre resta modulo a MT2 y
    # elige por mascara si MT[8] != 0 o
    # no hubo borrow; copia a MOUT y RET.
    _pon_off(p, MTMP, MT2)
    p.pon(MBORROW, 0).pon(MJ, 0)
    bucle = p.nueva(prefijo + "_rbucle")
    rfin = p.nueva(prefijo + "_rfin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", rfin)
    p.ld_arr_var(1, MTOFF, MJ)
    p.ld_arr_var(2, MMOD, MJ)
    p.n("SUB", 1, 2).ld(2, MBORROW).n("SUB", 1, 2)
    p.st(1, MSUM)
    p.ld(1, MSUM).const(7, 63).n("SHR", 1, 7)
    p.st(1, MBORROW)
    p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
    p.st_arr_var(1, MTMP, MJ)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(rfin)
    # toma = (MT[8] != 0) | (1 - borrow)
    p.ld(1, MT + 8).const(2, 0).n("SUB", 2, 1)
    p.ld(1, MT + 8).n("OR", 1, 2)
    p.const(7, 63).n("SHR", 1, 7).st(1, CMP_RES)
    p.const(1, 1).ld(2, MBORROW).n("SUB", 1, 2)
    p.ld(2, CMP_RES).n("OR", 1, 2)
    p.const(2, 0).n("SUB", 2, 1).st(2, CMP_RES)
    _sel_arr(p, MT, MT2, CMP_RES, 8)
    p.pon(MJ, 0)
    bucle = p.nueva(prefijo + "_cbucle")
    cfin = p.nueva(prefijo + "_cfin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", cfin)
    p.ld_arr_var(1, MTOFF, MJ)
    p.st_arr_var(1, MOUT, MJ)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(cfin)
    p.n("RET")
    return p


def _subrutinas(p):
    # mont_mul CIOS: MA*MB*R^-1 mod MMOD -> MOUT.
    p.etiqueta("mont_mul")
    _pon_off(p, MTOFF, MT)
    for i in range(10):
        p.pon(MT + i, 0)
    p.pon(MI, 0)
    bucle_i = p.nueva("mm_i")
    fin_i = p.nueva("mm_fin_i")
    p.etiqueta(bucle_i)
    p.ld(1, MI).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", fin_i)
    for fase in (0, 1):
        if fase == 1:
            p.ld(1, MT).ld(2, MPRIME).n("MUL", 1, 2)
            p.const(7, M32).n("AND", 1, 7).st(1, MMC)
        p.pon(MCARRY, 0).pon(MJ, 0)
        bucle_j = p.nueva("mm_j")
        fin_j = p.nueva("mm_fin_j")
        p.etiqueta(bucle_j)
        p.ld(1, MJ).const(7, 8).n("CMP", 1, 7)
        p.salto("JAE", fin_j)
        if fase == 0:
            p.ld_arr_var(1, MA, MI)
            p.ld_arr_var(2, MB, MJ)
        else:
            p.ld(1, MMC)
            p.ld_arr_var(2, MMOD, MJ)
        p.n("MUL", 1, 2)
        p.ld_arr_var(3, MTOFF, MJ)
        p.n("ADD", 1, 3)
        p.ld(2, MCARRY).n("ADD", 1, 2).st(1, MSUM)
        p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
        p.st_arr_var(1, MTOFF, MJ)
        p.ld(1, MSUM).const(7, 32).n("SHR", 1, 7)
        p.st(1, MCARRY)
        p.inc(MJ).jmp(bucle_j)
        p.etiqueta(fin_j)
        p.ld(1, MT + 8).ld(2, MCARRY).n("ADD", 1, 2)
        p.st(1, MSUM)
        p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
        p.st(1, MT + 8)
        p.ld(1, MSUM).const(7, 32).n("SHR", 1, 7)
        p.st(1, MTMP)
        if fase == 0:
            p.copia_slot(MT + 9, MTMP)
        else:
            p.ld(1, MT + 9).ld(2, MTMP).n("ADD", 1, 2)
            p.st(1, MT + 9)
    for i in range(9):
        p.ld(1, MT + i + 1).st(1, MT + i)
    p.pon(MT + 9, 0)
    p.inc(MI).jmp(bucle_i)
    p.etiqueta(fin_i)
    _cola_condicional(p, "mm")
    # addmod: (MA+MB) mod MMOD -> MOUT.
    p.etiqueta("addmod")
    _pon_off(p, MTOFF, MT)
    for i in range(10):
        p.pon(MT + i, 0)
    p.pon(MCARRY, 0).pon(MJ, 0)
    bucle = p.nueva("add_bucle")
    fin = p.nueva("add_fin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", fin)
    p.ld_arr_var(1, MA, MJ)
    p.ld_arr_var(2, MB, MJ)
    p.n("ADD", 1, 2)
    p.ld(2, MCARRY).n("ADD", 1, 2).st(1, MSUM)
    p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
    p.st_arr_var(1, MTOFF, MJ)
    p.ld(1, MSUM).const(7, 32).n("SHR", 1, 7)
    p.st(1, MCARRY)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(fin)
    p.copia_slot(MT + 8, MCARRY)
    _cola_condicional(p, "add")
    # submod: (MA-MB) mod MMOD -> MOUT.
    p.etiqueta("submod")
    _pon_off(p, MTOFF, MT)
    for i in range(10):
        p.pon(MT + i, 0)
    p.pon(MBORROW, 0).pon(MJ, 0)
    bucle = p.nueva("sub_bucle")
    fin = p.nueva("sub_fin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", fin)
    p.ld_arr_var(1, MA, MJ)
    p.ld_arr_var(2, MB, MJ)
    p.n("SUB", 1, 2)
    p.ld(2, MBORROW).n("SUB", 1, 2).st(1, MSUM)
    p.ld(1, MSUM).const(7, 63).n("SHR", 1, 7)
    p.st(1, MBORROW)
    p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
    p.st_arr_var(1, MTOFF, MJ)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(fin)
    # v175: siempre suma modulo a MT2 y
    # elige por mascara = -borrow.
    p.copia_slot(CMP_RES, MBORROW)
    _pon_off(p, MTMP, MT2)
    p.pon(MCARRY, 0).pon(MJ, 0)
    bucle = p.nueva("submod_abucle")
    afin = p.nueva("submod_afin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", afin)
    p.ld_arr_var(1, MTOFF, MJ)
    p.ld_arr_var(2, MMOD, MJ)
    p.n("ADD", 1, 2)
    p.ld(2, MCARRY).n("ADD", 1, 2).st(1, MSUM)
    p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
    p.st_arr_var(1, MTMP, MJ)
    p.ld(1, MSUM).const(7, 32).n("SHR", 1, 7)
    p.st(1, MCARRY)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(afin)
    p.const(1, 0).ld(2, CMP_RES).n("SUB", 1, 2)
    p.st(1, CMP_RES)
    _sel_arr(p, MT, MT2, CMP_RES, 8)
    p.pon(MJ, 0)
    bucle = p.nueva("submod_cbucle")
    cfin = p.nueva("submod_cfin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", cfin)
    p.ld_arr_var(1, MTOFF, MJ)
    p.st_arr_var(1, MOUT, MJ)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(cfin)
    p.n("RET")
    p.etiqueta("powmod")
    p.pon(P_I, 0)
    bucle = p.nueva("pow_ini")
    fin = p.nueva("pow_ini_fin")
    p.etiqueta(bucle)
    p.ld(1, P_I).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", fin)
    p.ld_arr_var(1, PONE_OFF, P_I)
    _pon_off(p, MTMP, PRES)
    p.st_arr_var(1, MTMP, P_I)
    p.inc(P_I).jmp(bucle)
    p.etiqueta(fin)
    p.pon(PBIT, 255)
    bucle = p.nueva("pow_bucle")
    fin = p.nueva("pow_fin")
    p.etiqueta(bucle)
    _pon_off(p, MA, PRES)
    _pon_off(p, MB, PRES)
    _pon_off(p, MOUT, PRES)
    p.copia_slot(MMOD, PMOD_OFF)
    p.copia_slot(MPRIME, PMPRIME)
    p.n("CALL", p.lab("mont_mul"))
    p.ld(1, PBIT).const(7, 5).n("SHR", 1, 7)
    p.st(1, P_IDX)
    p.ld_arr_var(1, PEXP_OFF, P_IDX).st(1, P_LIMB)
    p.ld(1, PBIT).const(7, 31).n("AND", 1, 7)
    p.st(1, P_SHIFT)
    p.ld(1, P_LIMB).ld(2, P_SHIFT).n("SHR", 1, 2)
    p.const(7, 1).n("AND", 1, 7).st(1, CMP_RES)
    # v175: multiplica siempre por base o
    # uno Montgomery elegido con mascara.
    p.pon(P_I, 0)
    sel_bucle = p.nueva("powmod_sel")
    sel_fin = p.nueva("powmod_sel_fin")
    p.etiqueta(sel_bucle)
    p.ld(1, P_I).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", sel_fin)
    p.ld_arr_var(1, PONE_OFF, P_I).st(1, MSUM)
    _pon_off(p, MTMP, PBASE)
    p.ld_arr_var(1, MTMP, P_I)
    p.ld(2, MSUM).n("XOR", 1, 2)
    p.const(2, 0).ld(3, CMP_RES).n("SUB", 2, 3)
    p.n("AND", 1, 2).ld(2, MSUM).n("XOR", 2, 1)
    _pon_off(p, MTMP, PSEL)
    p.st_arr_var(2, MTMP, P_I)
    p.inc(P_I).jmp(sel_bucle)
    p.etiqueta(sel_fin)
    _pon_off(p, MA, PRES)
    _pon_off(p, MB, PSEL)
    _pon_off(p, MOUT, PRES)
    p.copia_slot(MMOD, PMOD_OFF)
    p.copia_slot(MPRIME, PMPRIME)
    p.n("CALL", p.lab("mont_mul"))
    p.ld(1, PBIT).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", fin)
    p.dec(PBIT).jmp(bucle)
    p.etiqueta(fin)
    p.pon(P_I, 0)
    bucle = p.nueva("pow_copia")
    cfin = p.nueva("pow_copia_fin")
    p.etiqueta(bucle)
    p.ld(1, P_I).const(7, 8).n("CMP", 1, 7)
    p.salto("JAE", cfin)
    _pon_off(p, MTMP, PRES)
    p.ld_arr_var(1, MTMP, P_I)
    p.st_arr_var(1, POUT_OFF, P_I)
    p.inc(P_I).jmp(bucle)
    p.etiqueta(cfin)
    p.n("RET")
    return p


def _exige_byte(p, buf_off, idx_slot, valor, codigo):
    byte_en(p, buf_off, idx_slot, BUS_A)
    p.ld(1, BUS_A).const(7, valor).n("CMP", 1, 7)
    ok = p.nueva("exige_ok")
    p.salto("JEQ", ok)
    falla(p, codigo)
    p.etiqueta(ok)
    return p



# --- JSON estricto pa' header/payload JWT ---
# Parser recursivo en signos (CALL/RET, profundidad
# maxima JDEPTH_MAX): objeto/array/string/numero/
# literal con gramatica JSON completa, blancos solo
# 0x20/0x09/0x0A/0x0D, strings con escapes y
# UTF-8 validados (sin controles sin escapar, sin
# surrogates sueltos, sin sobrelargos) y claves
# duplicadas rechazadas en TODO objeto tras
# decodificar escapes (la clave decodificada en
# UTF-8 se guarda en el pool del objeto abierto;
# al cerrar, el pool retrocede). Solo el nivel
# superior interpreta alg/typ/crit (header) e
# iss/exp/nbf (payload): lo anidado o dentro de
# un string no cuenta como claim. crit se rechaza
# (sin extensiones soportadas). exp/nbf: entero
# JSON sin signo ni fraccion/exponente, <=
# 99999999999 como antes. El resto de claims se
# valida gramaticalmente y se ignora, como antes
# (sin aud/azp/roles: autorizacion del llamador).
# JMODE 0=header (JERR=4103), 1=payload (JERR=
# 4102; iss 4104, exp/nbf 4105). Todo fallo es
# fail-closed al codigo de error del programa.

def _j_falla(p, codigo=None):
    if codigo is None:
        p.ld(1, JERR).st(1, CODIGO).jmp("error")
    else:
        falla(p, codigo)
    return p


def _j_peek(p):
    # JCH = byte en JPOS o MASCARA si EOF.
    eof = p.nueva("j_peek_eof")
    fin = p.nueva("j_peek_fin")
    p.ld(1, JPOS).ld(2, JLEN).n("CMP", 1, 2)
    p.salto("JAE", eof)
    p.ld_byte_ptr(1, JPTR, JPOS).st(1, JCH)
    p.jmp(fin)
    p.etiqueta(eof).pon(JCH, MASCARA)
    p.etiqueta(fin)
    return p


def _j_cmp_ch(p, valor):
    return p.ld(1, JCH).const(7, valor).n("CMP", 1, 7)


def _j_expect(p, valor, codigo=None):
    _j_peek(p)
    _j_cmp_ch(p, valor)
    ok = p.nueva("j_expect_ok")
    p.salto("JEQ", ok)
    _j_falla(p, codigo)
    p.etiqueta(ok).inc(JPOS)
    return p


def _j_append(p, src):
    # Anexa el byte en src a lo decodificado.
    sin_cap = p.nueva("j_app_sincap")
    fin = p.nueva("j_app_fin")
    p.ld(1, JCAP).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", sin_cap)
    p.ld(1, JDEC_LEN).const(7, JDEC_MAX)
    p.n("CMP", 1, 7)
    ok = p.nueva("j_app_ok")
    p.salto("JB", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.ld(1, src)
    p.st_byte_arena(1, JDEC_B, JDEC_LEN)
    p.etiqueta(sin_cap).inc(JDEC_LEN)
    p.etiqueta(fin)
    return p


def _j_dec_eq(p, datos):
    # JMATCH = 1 si lo decodificado == datos.
    fin = p.nueva("j_deceq_fin")
    p.pon(JMATCH, 0)
    p.ld(1, JDEC_LEN).const(7, len(datos))
    p.n("CMP", 1, 7).salto("JNE", fin)
    for i, b in enumerate(datos):
        p.pon(JT1, i)
        byte_en(p, JDEC_B, JT1, JT2)
        p.ld(1, JT2).const(7, b).n("CMP", 1, 7)
        p.salto("JNE", fin)
    p.pon(JMATCH, 1)
    p.etiqueta(fin)
    return p


def _j_key_id(p):
    # Solo nivel superior: identifica la clave.
    fin = p.nueva("j_keyid_fin")
    payload = p.nueva("j_keyid_payload")
    p.pon(JKEY_ID, 0)
    p.ld(1, JMODE).const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", payload)
    for ident, nombre in ((1, b"alg"), (2, b"typ"),
                          (6, b"crit")):
        _j_dec_eq(p, nombre)
        sig = p.nueva("j_keyid_sig")
        p.ld(1, JMATCH).const(7, 0).n("CMP", 1, 7)
        p.salto("JEQ", sig)
        p.pon(JKEY_ID, ident).jmp(fin)
        p.etiqueta(sig)
    p.jmp(fin)
    p.etiqueta(payload)
    for ident, nombre in ((3, b"iss"), (4, b"exp"),
                          (5, b"nbf")):
        _j_dec_eq(p, nombre)
        sig = p.nueva("j_keyid_sig")
        p.ld(1, JMATCH).const(7, 0).n("CMP", 1, 7)
        p.salto("JEQ", sig)
        p.pon(JKEY_ID, ident).jmp(fin)
        p.etiqueta(sig)
    p.etiqueta(fin)
    return p


def _j_key_register(p):
    # Rechaza clave duplicada en el objeto abierto
    # y la anexa al pool: [len_lo, len_hi, bytes].
    bucle = p.nueva("j_reg_bucle")
    fin_scan = p.nueva("j_reg_fin_scan")
    p.ld_arr(1, JFRAME_POOL * 8, JDEPTH).st(1, JSCAN)
    p.etiqueta(bucle)
    p.ld(1, JSCAN).ld(2, JPOOL).n("CMP", 1, 2)
    p.salto("JAE", fin_scan)
    byte_en(p, JPOOL_B, JSCAN, JT1)
    p.inc(JSCAN)
    byte_en(p, JPOOL_B, JSCAN, JT2)
    p.inc(JSCAN)
    p.ld(1, JT2).const(7, 8).n("SHL", 1, 7)
    p.ld(2, JT1).n("OR", 1, 2).st(1, JENTRY_LEN)
    p.ld(1, JENTRY_LEN).ld(2, JKEY_LEN)
    p.n("CMP", 1, 2)
    distinto = p.nueva("j_reg_distinto")
    p.salto("JNE", distinto)
    # Misma longitud: compara byte a byte.
    p.pon(JCMP_I, 0).pon(JMATCH, 1)
    cmp_bucle = p.nueva("j_reg_cmp")
    cmp_fin = p.nueva("j_reg_cmp_fin")
    p.etiqueta(cmp_bucle)
    p.ld(1, JCMP_I).ld(2, JKEY_LEN).n("CMP", 1, 2)
    p.salto("JAE", cmp_fin)
    p.ld(1, JSCAN).ld(2, JCMP_I).n("ADD", 1, 2)
    p.st(1, JT3)
    byte_en(p, JPOOL_B, JT3, JT1)
    byte_en(p, JDEC_B, JCMP_I, JT2)
    p.ld(1, JT1).ld(2, JT2).n("CMP", 1, 2)
    igual = p.nueva("j_reg_igual")
    p.salto("JEQ", igual)
    p.pon(JMATCH, 0).jmp(cmp_fin)
    p.etiqueta(igual).inc(JCMP_I).jmp(cmp_bucle)
    p.etiqueta(cmp_fin)
    p.ld(1, JMATCH).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", distinto)
    # Duplicada: codigo segun claim si es de nivel
    # superior conocido; si no, el generico JERR.
    for ident, codigo in ((1, ERR_ALG), (2, ERR_ALG),
                          (6, ERR_ALG), (3, ERR_ISS),
                          (4, ERR_VIGENCIA),
                          (5, ERR_VIGENCIA)):
        p.ld(1, JKEY_ID).const(7, ident)
        p.n("CMP", 1, 7)
        sig = p.nueva("j_reg_dup_sig")
        p.salto("JNE", sig)
        falla(p, codigo)
        p.etiqueta(sig)
    _j_falla(p)
    p.etiqueta(distinto)
    p.ld(1, JSCAN).ld(2, JENTRY_LEN).n("ADD", 1, 2)
    p.st(1, JSCAN).jmp(bucle)
    p.etiqueta(fin_scan)
    # Anexa la clave al pool con cota fail-closed.
    p.ld(1, JPOOL).ld(2, JKEY_LEN).n("ADD", 1, 2)
    p.const(7, 2).n("ADD", 1, 7)
    p.const(7, JPOOL_MAX + 1).n("CMP", 1, 7)
    ok = p.nueva("j_reg_ok_pool")
    p.salto("JB", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.ld(1, JKEY_LEN).const(7, 255).n("AND", 1, 7)
    p.st_byte_arena(1, JPOOL_B, JPOOL)
    p.inc(JPOOL)
    p.ld(1, JKEY_LEN).const(7, 8).n("SHR", 1, 7)
    p.st_byte_arena(1, JPOOL_B, JPOOL)
    p.inc(JPOOL)
    p.pon(JCMP_I, 0)
    copia = p.nueva("j_reg_copia")
    copia_fin = p.nueva("j_reg_copia_fin")
    p.etiqueta(copia)
    p.ld(1, JCMP_I).ld(2, JKEY_LEN).n("CMP", 1, 2)
    p.salto("JAE", copia_fin)
    byte_en(p, JDEC_B, JCMP_I, JT1)
    p.ld(1, JT1).st_byte_arena(1, JPOOL_B, JPOOL)
    p.inc(JPOOL).inc(JCMP_I).jmp(copia)
    p.etiqueta(copia_fin)
    return p


def _j_encode_cp(p):
    # Anexa JCP como UTF-8 a lo decodificado.
    fin = p.nueva("j_enc_fin")
    # 1 byte
    p.ld(1, JCP).const(7, 0x80).n("CMP", 1, 7)
    sig = p.nueva("j_enc_sig")
    p.salto("JAE", sig)
    p.copia_slot(JT1, JCP)
    _j_append(p, JT1)
    p.jmp(fin)
    p.etiqueta(sig)
    # 2 bytes
    p.ld(1, JCP).const(7, 0x800).n("CMP", 1, 7)
    sig = p.nueva("j_enc_sig")
    p.salto("JAE", sig)
    p.ld(1, JCP).const(7, 6).n("SHR", 1, 7)
    p.const(7, 0xC0).n("OR", 1, 7).st(1, JT1)
    _j_append(p, JT1)
    p.ld(1, JCP).const(7, 0x3F).n("AND", 1, 7)
    p.const(7, 0x80).n("OR", 1, 7).st(1, JT1)
    _j_append(p, JT1)
    p.jmp(fin)
    p.etiqueta(sig)
    # 3 bytes
    p.ld(1, JCP).const(7, 0x10000).n("CMP", 1, 7)
    sig = p.nueva("j_enc_sig")
    p.salto("JAE", sig)
    for corr, prefijo in ((12, 0xE0), (6, 0x80),
                          (0, 0x80)):
        p.ld(1, JCP)
        if corr:
            p.const(7, corr).n("SHR", 1, 7)
        if prefijo == 0x80:
            p.const(7, 0x3F).n("AND", 1, 7)
        p.const(7, prefijo).n("OR", 1, 7).st(1, JT1)
        _j_append(p, JT1)
    p.jmp(fin)
    p.etiqueta(sig)
    # 4 bytes
    for corr, prefijo in ((18, 0xF0), (12, 0x80),
                          (6, 0x80), (0, 0x80)):
        p.ld(1, JCP)
        if corr:
            p.const(7, corr).n("SHR", 1, 7)
        if prefijo == 0x80:
            p.const(7, 0x3F).n("AND", 1, 7)
        p.const(7, prefijo).n("OR", 1, 7).st(1, JT1)
        _j_append(p, JT1)
    p.etiqueta(fin)
    return p


def _json_subrutinas(p):
    # Blancos JSON.
    p.etiqueta("json_skip_ws")
    bucle = p.nueva("j_ws_bucle")
    fin = p.nueva("j_ws_fin")
    p.etiqueta(bucle)
    _j_peek(p)
    for c in (32, 9, 10, 13):
        sig = p.nueva("j_ws_sig")
        _j_cmp_ch(p, c)
        p.salto("JNE", sig)
        p.inc(JPOS).jmp(bucle)
        p.etiqueta(sig)
    p.etiqueta(fin).n("RET")

    # 4 hex -> JCP (consume; falla si no hex).
    p.etiqueta("json_hex4")
    p.pon(JHEX_V, 0).pon(JHEX_N, 0)
    bucle = p.nueva("j_hex_bucle")
    fin = p.nueva("j_hex_fin")
    p.etiqueta(bucle)
    p.ld(1, JHEX_N).const(7, 4).n("CMP", 1, 7)
    p.salto("JAE", fin)
    _j_peek(p)
    hecho = p.nueva("j_hex_hecho")
    for lo, hi, resta in ((48, 58, 48), (97, 103, 87),
                          (65, 71, 55)):
        sig = p.nueva("j_hex_sig")
        p.ld(1, JCH).const(7, lo).n("CMP", 1, 7)
        p.salto("JB", sig)
        p.ld(1, JCH).const(7, hi).n("CMP", 1, 7)
        p.salto("JAE", sig)
        p.ld(1, JCH).const(7, resta).n("SUB", 1, 7)
        p.st(1, JT1).jmp(hecho)
        p.etiqueta(sig)
    _j_falla(p)
    p.etiqueta(hecho)
    p.ld(1, JHEX_V).const(7, 4).n("SHL", 1, 7)
    p.ld(2, JT1).n("OR", 1, 2).st(1, JHEX_V)
    p.inc(JPOS).inc(JHEX_N).jmp(bucle)
    p.etiqueta(fin)
    p.copia_slot(JCP, JHEX_V).n("RET")

    # String: JCAP=1 captura decodificado en JDEC_B.
    p.etiqueta("json_string")
    _j_expect(p, 34)
    p.pon(JDEC_LEN, 0)
    bucle = p.nueva("j_str_bucle")
    p.etiqueta(bucle)
    _j_peek(p)
    _j_cmp_ch(p, 34)
    no_cierre = p.nueva("j_str_no_cierre")
    p.salto("JNE", no_cierre)
    p.inc(JPOS).n("RET")
    p.etiqueta(no_cierre)
    _j_cmp_ch(p, 92)
    escape = p.nueva("j_str_escape")
    p.salto("JEQ", escape)
    # Control sin escapar o EOF: falla.
    p.ld(1, JCH).const(7, 32).n("CMP", 1, 7)
    ok = p.nueva("j_str_ok_ctrl")
    p.salto("JAE", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.ld(1, JCH).const(7, 128).n("CMP", 1, 7)
    utf8 = p.nueva("j_str_utf8")
    p.salto("JAE", utf8)
    _j_append(p, JCH)
    p.inc(JPOS).jmp(bucle)
    # Escape.
    p.etiqueta(escape)
    p.inc(JPOS)
    _j_peek(p)
    _j_cmp_ch(p, 117)  # 'u'
    unicode_ = p.nueva("j_str_unicode")
    p.salto("JEQ", unicode_)
    anexa_esc = p.nueva("j_str_anexa_esc")
    for c, valor in ((34, 34), (92, 92), (47, 47),
                     (98, 8), (102, 12), (110, 10),
                     (114, 13), (116, 9)):
        sig = p.nueva("j_str_esc_sig")
        _j_cmp_ch(p, c)
        p.salto("JNE", sig)
        p.pon(JT1, valor).jmp(anexa_esc)
        p.etiqueta(sig)
    _j_falla(p)
    p.etiqueta(anexa_esc)
    _j_append(p, JT1)
    p.inc(JPOS).jmp(bucle)
    # \uXXXX con pares surrogate obligatorios.
    p.etiqueta(unicode_)
    p.inc(JPOS)
    p.n("CALL", p.lab("json_hex4"))
    p.ld(1, JCP).const(7, 0xD800).n("CMP", 1, 7)
    no_alto = p.nueva("j_str_no_alto")
    p.salto("JB", no_alto)
    p.ld(1, JCP).const(7, 0xDC00).n("CMP", 1, 7)
    p.salto("JAE", no_alto)
    # Alto: exige \uDC00-\uDFFF a continuacion.
    p.copia_slot(JSAVE_CP, JCP)
    _j_expect(p, 92)
    _j_expect(p, 117)
    p.n("CALL", p.lab("json_hex4"))
    p.ld(1, JCP).const(7, 0xDC00).n("CMP", 1, 7)
    ok = p.nueva("j_str_ok_bajo")
    p.salto("JAE", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.ld(1, JCP).const(7, 0xE000).n("CMP", 1, 7)
    ok = p.nueva("j_str_ok_bajo2")
    p.salto("JB", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.ld(1, JSAVE_CP).const(7, 0xD800).n("SUB", 1, 7)
    p.const(7, 10).n("SHL", 1, 7).st(1, JT1)
    p.ld(1, JCP).const(7, 0xDC00).n("SUB", 1, 7)
    p.ld(2, JT1).n("ADD", 1, 2)
    p.const(7, 0x10000).n("ADD", 1, 7).st(1, JCP)
    _j_encode_cp(p)
    p.jmp(bucle)
    p.etiqueta(no_alto)
    # Bajo suelto: falla.
    p.ld(1, JCP).const(7, 0xDC00).n("CMP", 1, 7)
    ok = p.nueva("j_str_ok_nobajo")
    p.salto("JB", ok)
    p.ld(1, JCP).const(7, 0xE000).n("CMP", 1, 7)
    p.salto("JAE", ok)
    _j_falla(p)
    p.etiqueta(ok)
    _j_encode_cp(p)
    p.jmp(bucle)
    # UTF-8 crudo validado (sin sobrelargos ni
    # surrogates ni > U+10FFFF).
    p.etiqueta(utf8)
    utf_go = p.nueva("j_str_utf_go")
    for lo, hi, ncont, clo, chi in (
            (0xC2, 0xE0, 1, 0x80, 0xC0),
            (0xE0, 0xE1, 2, 0xA0, 0xC0),
            (0xE1, 0xED, 2, 0x80, 0xC0),
            (0xED, 0xEE, 2, 0x80, 0xA0),
            (0xEE, 0xF0, 2, 0x80, 0xC0),
            (0xF0, 0xF1, 3, 0x90, 0xC0),
            (0xF1, 0xF4, 3, 0x80, 0xC0),
            (0xF4, 0xF5, 3, 0x80, 0x90)):
        sig = p.nueva("j_str_utf_sig")
        p.ld(1, JCH).const(7, lo).n("CMP", 1, 7)
        p.salto("JB", sig)
        p.ld(1, JCH).const(7, hi).n("CMP", 1, 7)
        p.salto("JAE", sig)
        p.pon(JUTF_N, ncont).pon(JUTF_LO, clo)
        p.pon(JUTF_HI, chi).jmp(utf_go)
        p.etiqueta(sig)
    _j_falla(p)
    p.etiqueta(utf_go)
    _j_append(p, JCH)
    p.inc(JPOS)
    # Primera continuacion con rango propio.
    _j_peek(p)
    p.ld(1, JCH).ld(2, JUTF_LO).n("CMP", 1, 2)
    ok = p.nueva("j_str_ok_cont")
    p.salto("JAE", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.ld(1, JCH).ld(2, JUTF_HI).n("CMP", 1, 2)
    ok = p.nueva("j_str_ok_cont2")
    p.salto("JB", ok)
    _j_falla(p)
    p.etiqueta(ok)
    _j_append(p, JCH)
    p.inc(JPOS).pon(JT3, 1)
    cont_bucle = p.nueva("j_str_cont_bucle")
    p.etiqueta(cont_bucle)
    p.ld(1, JT3).ld(2, JUTF_N).n("CMP", 1, 2)
    p.salto("JAE", bucle)
    _j_peek(p)
    p.ld(1, JCH).const(7, 0x80).n("CMP", 1, 7)
    ok = p.nueva("j_str_ok_cont3")
    p.salto("JAE", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.ld(1, JCH).const(7, 0xC0).n("CMP", 1, 7)
    ok = p.nueva("j_str_ok_cont4")
    p.salto("JB", ok)
    _j_falla(p)
    p.etiqueta(ok)
    _j_append(p, JCH)
    p.inc(JPOS).inc(JT3).jmp(cont_bucle)

    # Numero JSON completo; JNUM_* describe la forma.
    p.etiqueta("json_number")
    p.pon(JNUM_VAL, 0).pon(JNUM_INT, 1)
    p.pon(JNUM_NEG, 0).pon(JNUM_OVER, 0)
    _j_peek(p)
    _j_cmp_ch(p, 45)
    sin_signo = p.nueva("j_num_sin_signo")
    p.salto("JNE", sin_signo)
    p.pon(JNUM_NEG, 1).inc(JPOS)
    _j_peek(p)
    p.etiqueta(sin_signo)

    def exige_digito():
        p.ld(1, JCH).const(7, 48).n("CMP", 1, 7)
        ok = p.nueva("j_num_ok_dig")
        p.salto("JAE", ok)
        p.ld(1, JERR_NUM).st(1, CODIGO).jmp("error")
        p.etiqueta(ok)
        p.ld(1, JCH).const(7, 58).n("CMP", 1, 7)
        ok = p.nueva("j_num_ok_dig2")
        p.salto("JB", ok)
        p.ld(1, JERR_NUM).st(1, CODIGO).jmp("error")
        p.etiqueta(ok)

    def acumula():
        # JNUM_VAL = min(cap+1, val*10+digito).
        hecho = p.nueva("j_num_acum_hecho")
        p.ld(1, JNUM_OVER).const(7, 0).n("CMP", 1, 7)
        p.salto("JNE", hecho)
        p.ld(1, JNUM_VAL).const(7, 10).n("MUL", 1, 7)
        p.ld(2, JCH).const(7, 48).n("SUB", 2, 7)
        p.n("ADD", 1, 2).st(1, JNUM_VAL)
        p.ld(1, JNUM_VAL).const(7, 99999999999)
        p.n("CMP", 1, 7)
        ok = p.nueva("j_num_ok_rango")
        p.salto("JB", ok).salto("JEQ", ok)
        p.pon(JNUM_OVER, 1)
        p.etiqueta(ok)
        p.etiqueta(hecho)

    exige_digito()
    _j_cmp_ch(p, 48)
    no_cero = p.nueva("j_num_no_cero")
    p.salto("JNE", no_cero)
    acumula()
    p.inc(JPOS)
    _j_peek(p)
    # Cero inicial seguido de digito: invalido.
    p.ld(1, JCH).const(7, 48).n("CMP", 1, 7)
    ok = p.nueva("j_num_ok_cero")
    p.salto("JB", ok)
    p.ld(1, JCH).const(7, 58).n("CMP", 1, 7)
    p.salto("JAE", ok)
    p.ld(1, JERR_NUM).st(1, CODIGO).jmp("error")
    p.etiqueta(ok)
    fraccion = p.nueva("j_num_fraccion")
    p.jmp(fraccion)
    p.etiqueta(no_cero)
    dig_bucle = p.nueva("j_num_dig_bucle")
    p.etiqueta(dig_bucle)
    acumula()
    p.inc(JPOS)
    _j_peek(p)
    p.ld(1, JCH).const(7, 48).n("CMP", 1, 7)
    p.salto("JB", fraccion)
    p.ld(1, JCH).const(7, 58).n("CMP", 1, 7)
    p.salto("JAE", fraccion)
    p.jmp(dig_bucle)
    p.etiqueta(fraccion)
    _j_cmp_ch(p, 46)
    exponente = p.nueva("j_num_exponente")
    p.salto("JNE", exponente)
    p.pon(JNUM_INT, 0).inc(JPOS)
    _j_peek(p)
    exige_digito()
    frac_bucle = p.nueva("j_num_frac_bucle")
    p.etiqueta(frac_bucle)
    p.inc(JPOS)
    _j_peek(p)
    p.ld(1, JCH).const(7, 48).n("CMP", 1, 7)
    p.salto("JB", exponente)
    p.ld(1, JCH).const(7, 58).n("CMP", 1, 7)
    p.salto("JAE", exponente)
    p.jmp(frac_bucle)
    p.etiqueta(exponente)
    _j_cmp_ch(p, 101)
    es_exp = p.nueva("j_num_es_exp")
    p.salto("JEQ", es_exp)
    _j_cmp_ch(p, 69)
    p.salto("JEQ", es_exp)
    p.n("RET")
    p.etiqueta(es_exp)
    p.pon(JNUM_INT, 0).inc(JPOS)
    _j_peek(p)
    for c in (43, 45):
        sig = p.nueva("j_num_exp_sig")
        _j_cmp_ch(p, c)
        p.salto("JNE", sig)
        p.inc(JPOS)
        _j_peek(p)
        p.jmp("j_num_exp_digitos")
        p.etiqueta(sig)
    p.etiqueta("j_num_exp_digitos")
    exige_digito()
    exp_bucle = p.nueva("j_num_exp_bucle")
    p.etiqueta(exp_bucle)
    p.inc(JPOS)
    _j_peek(p)
    p.ld(1, JCH).const(7, 48).n("CMP", 1, 7)
    p.salto("JB", "j_num_fin")
    p.ld(1, JCH).const(7, 58).n("CMP", 1, 7)
    p.salto("JAE", "j_num_fin")
    p.jmp(exp_bucle)
    p.etiqueta("j_num_fin").n("RET")

    # Valor generico (cola: salta a la subrutina).
    p.etiqueta("json_value")
    p.n("CALL", p.lab("json_skip_ws"))
    _j_peek(p)
    for c, destino in ((123, "json_object"),
                       (91, "json_array")):
        sig = p.nueva("j_val_sig")
        _j_cmp_ch(p, c)
        p.salto("JNE", sig)
        p.jmp(destino)
        p.etiqueta(sig)
    _j_cmp_ch(p, 34)
    sig = p.nueva("j_val_sig")
    p.salto("JNE", sig)
    p.pon(JCAP, 0).jmp("json_string")
    p.etiqueta(sig)
    for c, literal in ((116, b"true"), (102, b"false"),
                       (110, b"null")):
        sig = p.nueva("j_val_sig")
        _j_cmp_ch(p, c)
        p.salto("JNE", sig)
        for b in literal:
            _j_expect(p, b)
        p.n("RET")
        p.etiqueta(sig)
    # Numero o falla (exige_digito en json_number).
    p.copia_slot(JERR_NUM, JERR)
    p.jmp("json_number")

    # Array.
    p.etiqueta("json_array")
    _j_expect(p, 91)
    p.inc(JDEPTH)
    p.ld(1, JDEPTH).const(7, JDEPTH_MAX + 1)
    p.n("CMP", 1, 7)
    ok = p.nueva("j_arr_ok_prof")
    p.salto("JB", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.n("CALL", p.lab("json_skip_ws"))
    _j_peek(p)
    _j_cmp_ch(p, 93)
    bucle = p.nueva("j_arr_bucle")
    p.salto("JNE", bucle)
    p.inc(JPOS).dec(JDEPTH).n("RET")
    p.etiqueta(bucle)
    p.n("CALL", p.lab("json_value"))
    p.n("CALL", p.lab("json_skip_ws"))
    _j_peek(p)
    _j_cmp_ch(p, 44)
    no_coma = p.nueva("j_arr_no_coma")
    p.salto("JNE", no_coma)
    p.inc(JPOS).jmp(bucle)
    p.etiqueta(no_coma)
    _j_cmp_ch(p, 93)
    ok = p.nueva("j_arr_ok_cierre")
    p.salto("JEQ", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.inc(JPOS).dec(JDEPTH).n("RET")

    # Objeto con claims de nivel superior.
    p.etiqueta("json_object")
    _j_expect(p, 123)
    p.inc(JDEPTH)
    p.ld(1, JDEPTH).const(7, JDEPTH_MAX + 1)
    p.n("CMP", 1, 7)
    ok = p.nueva("j_obj_ok_prof")
    p.salto("JB", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.ld(1, JPOOL)
    p.st_arr(1, JFRAME_POOL * 8, JDEPTH)
    p.n("CALL", p.lab("json_skip_ws"))
    _j_peek(p)
    _j_cmp_ch(p, 125)
    miembro = p.nueva("j_obj_miembro")
    p.salto("JNE", miembro)
    p.inc(JPOS)
    fin_obj = p.nueva("j_obj_fin")
    p.jmp(fin_obj)
    p.etiqueta(miembro)
    p.n("CALL", p.lab("json_skip_ws"))
    _j_peek(p)
    _j_cmp_ch(p, 34)
    ok = p.nueva("j_obj_ok_clave")
    p.salto("JEQ", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.pon(JCAP, 1)
    p.n("CALL", p.lab("json_string"))
    p.copia_slot(JKEY_LEN, JDEC_LEN)
    p.pon(JKEY_ID, 0)
    p.ld(1, JDEPTH).const(7, 1).n("CMP", 1, 7)
    no_top = p.nueva("j_obj_no_top")
    p.salto("JNE", no_top)
    _j_key_id(p)
    p.etiqueta(no_top)
    _j_key_register(p)
    p.n("CALL", p.lab("json_skip_ws"))
    _j_expect(p, 58)
    p.n("CALL", p.lab("json_skip_ws"))
    tras_valor = p.nueva("j_obj_tras_valor")
    for ident, destino in ((1, "j_obj_v_alg"),
                           (2, "j_obj_v_typ"),
                           (6, "j_obj_v_crit"),
                           (3, "j_obj_v_iss"),
                           (4, "j_obj_v_exp"),
                           (5, "j_obj_v_nbf")):
        sig = p.nueva("j_obj_v_sig")
        p.ld(1, JKEY_ID).const(7, ident)
        p.n("CMP", 1, 7).salto("JNE", sig)
        p.jmp(destino)
        p.etiqueta(sig)
    p.n("CALL", p.lab("json_value"))
    p.jmp(tras_valor)
    # alg / typ: string exacto.
    for destino, esperado, visto in (
            ("j_obj_v_alg", b"ES256", JSEEN_ALG),
            ("j_obj_v_typ", b"JWT", JSEEN_TYP)):
        p.etiqueta(destino)
        _j_peek(p)
        _j_cmp_ch(p, 34)
        ok = p.nueva("j_obj_ok_str")
        p.salto("JEQ", ok)
        falla(p, ERR_ALG)
        p.etiqueta(ok)
        p.pon(JCAP, 1)
        p.n("CALL", p.lab("json_string"))
        _j_dec_eq(p, esperado)
        p.ld(1, JMATCH).const(7, 0).n("CMP", 1, 7)
        ok = p.nueva("j_obj_ok_valor")
        p.salto("JNE", ok)
        falla(p, ERR_ALG)
        p.etiqueta(ok)
        p.pon(visto, 1).jmp(tras_valor)
    p.etiqueta("j_obj_v_crit")
    falla(p, ERR_ALG)
    # iss: string igual al de config.
    p.etiqueta("j_obj_v_iss")
    _j_peek(p)
    _j_cmp_ch(p, 34)
    ok = p.nueva("j_obj_ok_iss_str")
    p.salto("JEQ", ok)
    falla(p, ERR_ISS)
    p.etiqueta(ok)
    p.pon(JCAP, 1)
    p.n("CALL", p.lab("json_string"))
    p.ld(1, JDEC_LEN).ld(2, ISS_LEN).n("CMP", 1, 2)
    ok = p.nueva("j_obj_ok_iss_len")
    p.salto("JEQ", ok)
    falla(p, ERR_ISS)
    p.etiqueta(ok)
    p.pon(JCMP_I, 0)
    iss_bucle = p.nueva("j_obj_iss_bucle")
    iss_fin = p.nueva("j_obj_iss_fin")
    p.etiqueta(iss_bucle)
    p.ld(1, JCMP_I).ld(2, ISS_LEN).n("CMP", 1, 2)
    p.salto("JAE", iss_fin)
    byte_en(p, JDEC_B, JCMP_I, JT1)
    byte_en(p, ISS_B, JCMP_I, JT2)
    p.ld(1, JT1).ld(2, JT2).n("CMP", 1, 2)
    ok = p.nueva("j_obj_ok_iss_byte")
    p.salto("JEQ", ok)
    falla(p, ERR_ISS)
    p.etiqueta(ok)
    p.inc(JCMP_I).jmp(iss_bucle)
    p.etiqueta(iss_fin)
    p.pon(JSEEN_ISS, 1).jmp(tras_valor)
    # exp / nbf: entero JSON en rango.
    for destino, valor_slot, visto in (
            ("j_obj_v_exp", EXP_V, JSEEN_EXP),
            ("j_obj_v_nbf", NBF_V, None)):
        p.etiqueta(destino)
        p.pon(JERR_NUM, ERR_VIGENCIA)
        p.n("CALL", p.lab("json_number"))
        for slot, esperado in ((JNUM_INT, 1),
                               (JNUM_NEG, 0),
                               (JNUM_OVER, 0)):
            p.ld(1, slot).const(7, esperado)
            p.n("CMP", 1, 7)
            ok = p.nueva("j_obj_ok_num")
            p.salto("JEQ", ok)
            falla(p, ERR_VIGENCIA)
            p.etiqueta(ok)
        p.copia_slot(valor_slot, JNUM_VAL)
        if visto is not None:
            p.pon(visto, 1)
        else:
            p.pon(HAY_NBF, 1)
        p.jmp(tras_valor)
    p.etiqueta(tras_valor)
    p.n("CALL", p.lab("json_skip_ws"))
    _j_peek(p)
    _j_cmp_ch(p, 44)
    no_coma = p.nueva("j_obj_no_coma")
    p.salto("JNE", no_coma)
    p.inc(JPOS).jmp(miembro)
    p.etiqueta(no_coma)
    _j_cmp_ch(p, 125)
    ok = p.nueva("j_obj_ok_cierre")
    p.salto("JEQ", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.inc(JPOS)
    p.etiqueta(fin_obj)
    p.ld_arr(1, JFRAME_POOL * 8, JDEPTH)
    p.st(1, JPOOL)
    p.dec(JDEPTH).n("RET")

    # Nivel superior: un solo objeto y nada tras el.
    p.etiqueta("json_top")
    p.pon(JPOS, 0).pon(JDEPTH, 0).pon(JPOOL, 0)
    for visto in (JSEEN_ALG, JSEEN_TYP, JSEEN_ISS,
                  JSEEN_EXP):
        p.pon(visto, 0)
    p.n("CALL", p.lab("json_skip_ws"))
    _j_peek(p)
    _j_cmp_ch(p, 123)
    ok = p.nueva("j_top_ok")
    p.salto("JEQ", ok)
    _j_falla(p)
    p.etiqueta(ok)
    p.n("CALL", p.lab("json_object"))
    p.n("CALL", p.lab("json_skip_ws"))
    _j_peek(p)
    p.ld(1, JCH).const(7, MASCARA).n("CMP", 1, 7)
    ok = p.nueva("j_top_ok_eof")
    p.salto("JEQ", ok)
    _j_falla(p)
    p.etiqueta(ok).n("RET")
    return p


def construye(llaves=None):
    decl = (llaves if llaves is not None else
            ["LLAVE_ARCHIVO_LEER", "LLAVE_TIEMPO"])
    p = hf.P(declaraciones=decl)
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    constantes(p)
    # Config exacta e iss esperado.
    lee_archivo(p, b"iam-es256-config.txt", CFG_B,
                CFG_MAX, CFG_LEN, ERR_CONFIG)
    prefijo = b"VOID-ES256-1\niss="
    p.ld(1, CFG_LEN).const(7, len(prefijo) + 2)
    p.n("CMP", 1, 7)
    ok = p.nueva("cfg_ok_len")
    p.salto("JAE", ok)
    falla(p, ERR_CONFIG)
    p.etiqueta(ok)
    for i, b in enumerate(prefijo):
        p.pon(TMPB, i)
        _exige_byte(p, CFG_B, TMPB, b, ERR_CONFIG)
    p.ld(1, CFG_LEN).const(7, 1).n("SUB", 1, 7)
    p.st(1, TMPB)
    _exige_byte(p, CFG_B, TMPB, 10, ERR_CONFIG)
    p.ld(1, CFG_LEN).const(7, len(prefijo) + 1)
    p.n("SUB", 1, 7).st(1, ISS_LEN)
    p.ld(1, ISS_LEN).const(7, ISS_MAX + 1)
    p.n("CMP", 1, 7)
    ok = p.nueva("cfg_ok_isslen")
    p.salto("JB", ok)
    falla(p, ERR_CONFIG)
    p.etiqueta(ok)
    p.pon(BUS_POS, 0)
    bucle = p.nueva("cfg_iss_bucle")
    fin = p.nueva("cfg_iss_fin")
    p.etiqueta(bucle)
    p.ld(1, BUS_POS).ld(2, ISS_LEN).n("CMP", 1, 2)
    p.salto("JAE", fin)
    p.ld(1, BUS_POS).const(7, len(prefijo))
    p.n("ADD", 1, 7).st(1, BUS_IDX)
    byte_en(p, CFG_B, BUS_IDX, BUS_A)
    # Charset iss: alnum o : . _ / -
    valido = p.nueva("cfg_iss_valido")
    for lo, hi in ((48, 58), (65, 91), (97, 123)):
        sig = p.nueva("cfg_iss_sig")
        p.ld(1, BUS_A).const(7, lo).n("CMP", 1, 7)
        p.salto("JB", sig)
        p.ld(1, BUS_A).const(7, hi).n("CMP", 1, 7)
        p.salto("JAE", sig)
        p.jmp(valido)
        p.etiqueta(sig)
    for c in b":._/-":
        p.ld(1, BUS_A).const(7, c).n("CMP", 1, 7)
        p.salto("JEQ", valido)
    falla(p, ERR_CONFIG)
    p.etiqueta(valido)
    p.ld(1, BUS_A)
    p.st_byte_arena(1, ISS_B, BUS_POS)
    p.inc(BUS_POS).jmp(bucle)
    p.etiqueta(fin)
    # Clave y token.
    lee_archivo(p, b"iam-es256-clave.bin", CLAVE_B,
                64, CLAVE_LEN, ERR_CLAVE, exacto=64)
    lee_archivo(p, b"iam-es256-token.txt", TOKEN_B,
                TOKEN_MAX, TOK_LEN, ERR_TOKEN)
    # Un \n final opcional.
    p.ld(1, TOK_LEN).const(7, 1).n("SUB", 1, 7)
    p.st(1, TMPB)
    byte_en(p, TOKEN_B, TMPB, BUS_A)
    p.ld(1, BUS_A).const(7, 10).n("CMP", 1, 7)
    sin_nl = p.nueva("tok_sin_nl")
    p.salto("JNE", sin_nl)
    p.dec(TOK_LEN)
    p.etiqueta(sin_nl)
    p.ld(1, TOK_LEN).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("tok_ok_len")
    p.salto("JNE", ok)
    falla(p, ERR_TOKEN)
    p.etiqueta(ok)
    # Puntos y charset base64url.
    p.pon(DOTN, 0).pon(DOT1, 0).pon(DOT2, 0)
    p.pon(BUS_POS, 0)
    bucle = p.nueva("tok_bucle")
    fin = p.nueva("tok_fin")
    p.etiqueta(bucle)
    p.ld(1, BUS_POS).ld(2, TOK_LEN).n("CMP", 1, 2)
    p.salto("JAE", fin)
    byte_en(p, TOKEN_B, BUS_POS, B64_C)
    p.ld(1, B64_C).const(7, 46).n("CMP", 1, 7)
    no_punto = p.nueva("tok_no_punto")
    p.salto("JNE", no_punto)
    p.ld(1, DOTN).const(7, 0).n("CMP", 1, 7)
    segundo = p.nueva("tok_segundo")
    p.salto("JNE", segundo)
    p.copia_slot(DOT1, BUS_POS)
    p.jmp("tok_punto_hecho")
    p.etiqueta(segundo)
    p.ld(1, DOTN).const(7, 1).n("CMP", 1, 7)
    ok = p.nueva("tok_ok_dotn")
    p.salto("JEQ", ok)
    falla(p, ERR_TOKEN)
    p.etiqueta(ok)
    p.copia_slot(DOT2, BUS_POS)
    p.etiqueta("tok_punto_hecho")
    p.inc(DOTN)
    sig = p.nueva("tok_sig")
    p.jmp(sig)
    p.etiqueta(no_punto)
    b64_valor(p, ERR_TOKEN)
    p.etiqueta(sig)
    p.inc(BUS_POS).jmp(bucle)
    p.etiqueta(fin)
    p.ld(1, DOTN).const(7, 2).n("CMP", 1, 7)
    ok = p.nueva("tok_ok_dots")
    p.salto("JEQ", ok)
    falla(p, ERR_TOKEN)
    p.etiqueta(ok)
    p.copia_slot(HLEN, DOT1)
    p.ld(1, DOT2).ld(2, DOT1).n("SUB", 1, 2)
    p.const(7, 1).n("SUB", 1, 7).st(1, PLEN)
    p.ld(1, TOK_LEN).ld(2, DOT2).n("SUB", 1, 2)
    p.const(7, 1).n("SUB", 1, 7).st(1, SLEN)
    for largo in (HLEN, PLEN, SLEN):
        p.ld(1, largo).const(7, 0).n("CMP", 1, 7)
        ok = p.nueva("tok_ok_seg")
        p.salto("JNE", ok)
        falla(p, ERR_TOKEN)
        p.etiqueta(ok)
    # Decodifica header/payload/firma.
    def seg_ptr(inicio_slot_o_valor, es_slot):
        p.n("MOV", 1, 0).const(7, TOKEN_B)
        p.n("ADD", 1, 7)
        if es_slot:
            p.ld(7, inicio_slot_o_valor).n("ADD", 1, 7)
        elif inicio_slot_o_valor:
            p.const(7, inicio_slot_o_valor)
            p.n("ADD", 1, 7)
        p.st(1, SEG_PTR)
    seg_ptr(0, False)
    b64_decodifica(p, SEG_PTR, HLEN, HDR_B, HDR_LEN,
                   HDR_MAX, ERR_TOKEN)
    p.ld(1, DOT1).const(7, 1).n("ADD", 1, 7)
    p.st(1, TMPB)
    seg_ptr(TMPB, True)
    b64_decodifica(p, SEG_PTR, PLEN, PAY_B, PAY_LEN,
                   PAY_MAX, ERR_TOKEN)
    p.ld(1, DOT2).const(7, 1).n("ADD", 1, 7)
    p.st(1, TMPB)
    seg_ptr(TMPB, True)
    b64_decodifica(p, SEG_PTR, SLEN, SIG_B, SIG_LEN,
                   64, ERR_TOKEN)
    p.ld(1, SIG_LEN).const(7, 64).n("CMP", 1, 7)
    ok = p.nueva("sig_ok_len")
    p.salto("JEQ", ok)
    falla(p, ERR_FIRMA)
    p.etiqueta(ok)
    # Header y payload: JSON estricto en signos.
    p.n("MOV", 1, 0).const(7, HDR_B).n("ADD", 1, 7)
    p.st(1, JPTR)
    p.copia_slot(JLEN, HDR_LEN)
    p.pon(JMODE, 0).pon(JERR, ERR_ALG)
    p.n("CALL", p.lab("json_top"))
    for visto in (JSEEN_ALG, JSEEN_TYP):
        p.ld(1, visto).const(7, 1).n("CMP", 1, 7)
        ok = p.nueva("hdr_ok_visto")
        p.salto("JEQ", ok)
        falla(p, ERR_ALG)
        p.etiqueta(ok)
    p.n("MOV", 1, 0).const(7, PAY_B).n("ADD", 1, 7)
    p.st(1, JPTR)
    p.copia_slot(JLEN, PAY_LEN)
    p.pon(JMODE, 1).pon(JERR, ERR_TOKEN)
    p.pon(HAY_NBF, 0)
    p.n("CALL", p.lab("json_top"))
    p.ld(1, JSEEN_ISS).const(7, 1).n("CMP", 1, 7)
    ok = p.nueva("pay_ok_iss_visto")
    p.salto("JEQ", ok)
    falla(p, ERR_ISS)
    p.etiqueta(ok)
    p.ld(1, JSEEN_EXP).const(7, 1).n("CMP", 1, 7)
    ok = p.nueva("pay_ok_exp_visto")
    p.salto("JEQ", ok)
    falla(p, ERR_VIGENCIA)
    p.etiqueta(ok)
    p.n("TIEMPO", 1, voidc.TIEMPO_SUB["PARED"])
    p.st(1, PARED)
    p.ld(1, PARED).const(7, 1 << 63).n("CMP", 1, 7)
    ok = p.nueva("pared_ok_signo")
    p.salto("JB", ok)
    falla(p, ERR_VIGENCIA)
    p.etiqueta(ok)
    # exp == pared ya vencio: exige pared<exp.
    p.ld(1, PARED).ld(2, EXP_V).n("CMP", 1, 2)
    ok = p.nueva("exp_ok")
    p.salto("JB", ok)
    falla(p, ERR_VIGENCIA)
    p.etiqueta(ok)
    p.ld(1, HAY_NBF).const(7, 1).n("CMP", 1, 7)
    sin_nbf2 = p.nueva("pay_sin_nbf2")
    p.salto("JNE", sin_nbf2)
    p.ld(1, NBF_V).ld(2, PARED).n("CMP", 1, 2)
    ok = p.nueva("nbf_ok")
    p.salto("JB", ok).salto("JEQ", ok)
    falla(p, ERR_VIGENCIA)
    p.etiqueta(ok)
    p.etiqueta(sin_nbf2)
    # SHA-256(header.payload) en signos.
    p.n("MOV", 1, 0).const(7, TOKEN_B).n("ADD", 1, 7)
    p.st(1, hf.MSG)
    p.copia_slot(hf.MLEN, DOT2)
    hf._sha256(p)
    # s bajo canonico (s <= n/2) solo en JWT: el
    # verifica() compartido con TLS no cambia.
    parsea_be(p, SIG_B + 32, S_ARR)
    pon_arr(p, F[0], N256 // 2)
    cmp_arr(p, S_ARR, F[0], CMP_RES)
    p.ld(1, CMP_RES).const(7, 1).n("CMP", 1, 7)
    ok = p.nueva("s_bajo_ok")
    p.salto("JNE", ok)
    falla(p, ERR_FIRMA)
    p.etiqueta(ok)
    verifica(p, CLAVE_B, SIG_B, SIG_B + 32,
             hf.DIGEST_B,
             lambda p: falla(p, ERR_FIRMA))
    p.const(1, 1).n("PRINT", 1)
    p.ld(1, EXP_V).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("error")
    p.const(1, 0).n("PRINT", 1)
    p.ld(1, CODIGO).n("PRINT", 1)
    p.const(7, 9).n("EXIT", 7)
    _subrutinas(p)
    _json_subrutinas(p)
    return p


# --- v165 secp384r1 ECDH en signos -----------
# Misma construccion Montgomery CIOS que P-256
# pero 12 miembros de 32 bits, curva a=-3,
# escalar/punto/compartido de 48 B. Slots
# nuevos tras los de v141/v142 (desde 792):
# los programas viejos no los llaman y quedan
# byte a byte. No tiempo constante: el escalar
# secreto salta bits en cero, mismo nivel
# declarado que ECDH P-256 v162 y firmar v142.
P384 = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
           "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
           "FFFFFFFF0000000000000000FFFFFFFF", 16)
N384 = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
           "FFFFFFFFFFFFFFFFC7634D81F4372DDF"
           "581A0DB248B0A77AECEC196ACCC52973", 16)
GX384 = int("AA87CA22BE8B05378EB1C71EF320AD74"
            "6E1D3B628BA79B9859F741E082542A38"
            "5502F25DBF55296C3A545E3872760AB7", 16)
GY384 = int("3617DE4A96262C6F5D9E98BF9292DC29"
            "F8F41DBD289A147CE9DA3113B5F0B8C0"
            "0A60B1CE1D7E819D7A431D7C90EA0E5F", 16)
B384 = int("B3312FA7E23EE7E4988E056BE3F82D19"
           "181D9C6EFE8141120314088F5013875A"
           "C656398D8A2ED19D2A85C8EDD3EC2AEF", 16)
R384 = 1 << 384
MPRIME_P384 = (-pow(P384, -1, 1 << 32)) & M32

(P384_LIMBS, N384_LIMBS, R2P384, ONE_MONT_P384,
 ONE_PLAIN384, B384_MONT, GX384_MONT,
 GY384_MONT, EXP_P384, QX384, QY384, D384_ARR,
 AX384, AY384, AZ384, BAX384, BAY384, RX384,
 ZINV384, PRES384, PBASE384) = [
    _arr(f"p384_{i}", 12) for i in range(21)]
F384 = [_arr(f"f384_{i}", 12) for i in range(12)]
MT384 = _arr("mt384", 14)
MT384_2 = _arr("mt384_2", 12)
PSEL384 = _arr("psel384", 12)
(HX384, HY384, HZ384) = [
    _arr(f"h384_{i}", 12) for i in range(3)]


def pon_arr384(p, base, valor):
    for i in range(12):
        p.pon(base + i, (valor >> (32 * i)) & M32)
    return p


def copia_arr384(p, src, dst):
    for i in range(12):
        p.ld(1, src + i).st(1, dst + i)
    return p


def cero_arr384(p, base):
    for i in range(12):
        p.pon(base + i, 0)
    return p


def es_cero384(p, base, dst):
    p.pon(dst, 0)
    for i in range(12):
        p.ld(1, dst).ld(2, base + i).n("OR", 1, 2)
        p.st(1, dst)
    return p


def cmp_arr384(p, a, b, dst):
    # v175: como cmp_arr, 12 miembros.
    p.pon(MBORROW, 0).pon(CERO_RES, 0)
    for i in range(12):
        p.ld(1, a + i).ld(2, b + i).n("SUB", 1, 2)
        p.ld(2, MBORROW).n("SUB", 1, 2).st(1, MTMP)
        p.ld(1, MTMP).const(7, 63).n("SHR", 1, 7)
        p.st(1, MBORROW)
        p.ld(1, MTMP).const(7, M32).n("AND", 1, 7)
        p.ld(2, CERO_RES).n("OR", 1, 2)
        p.st(1, CERO_RES)
    p.ld(1, CERO_RES).const(2, 0).n("SUB", 2, 1)
    p.ld(1, CERO_RES).n("OR", 1, 2)
    p.const(7, 63).n("SHR", 1, 7).st(1, MTMP)
    p.const(1, 1).ld(2, MBORROW).n("SUB", 1, 2)
    p.ld(2, MTMP).n("AND", 1, 2).st(1, MTMP)
    p.ld(1, MTMP).ld(2, MBORROW).n("SUB", 1, 2)
    p.st(1, dst)
    return p


def mul_p384(p, a, b, out):
    _pon_off(p, MA, a)
    _pon_off(p, MB, b)
    _pon_off(p, MMOD, P384_LIMBS)
    _pon_off(p, MOUT, out)
    p.pon(MPRIME, MPRIME_P384)
    return p.n("CALL", p.lab("mont_mul384"))


def add_p384(p, a, b, out):
    _pon_off(p, MA, a)
    _pon_off(p, MB, b)
    _pon_off(p, MMOD, P384_LIMBS)
    _pon_off(p, MOUT, out)
    return p.n("CALL", p.lab("addmod384"))


def sub_p384(p, a, b, out):
    _pon_off(p, MA, a)
    _pon_off(p, MB, b)
    _pon_off(p, MMOD, P384_LIMBS)
    _pon_off(p, MOUT, out)
    return p.n("CALL", p.lab("submod384"))


def constantes384(p):
    pon_arr384(p, P384_LIMBS, P384)
    pon_arr384(p, N384_LIMBS, N384)
    pon_arr384(p, R2P384, (R384 * R384) % P384)
    pon_arr384(p, ONE_MONT_P384, R384 % P384)
    pon_arr384(p, ONE_PLAIN384, 1)
    pon_arr384(p, B384_MONT, B384 * R384 % P384)
    pon_arr384(p, GX384_MONT, GX384 * R384 % P384)
    pon_arr384(p, GY384_MONT, GY384 * R384 % P384)
    pon_arr384(p, EXP_P384, P384 - 2)
    return p


def parsea_be384(p, buf_off, base):
    for i in range(12):
        p.pon(PARSE_V, 0)
        for k in range(4):
            p.pon(TMPB, (11 - i) * 4 + k)
            p.ld_byte_arena(1, buf_off, TMPB)
            p.st(1, BUS_A)
            p.ld(1, PARSE_V).const(7, 8).n("SHL", 1, 7)
            p.ld(2, BUS_A).n("OR", 1, 2).st(1, PARSE_V)
        p.ld(1, PARSE_V).st(1, base + i)
    return p


def arr_a_be384(p, arr, buf_off):
    for pos in range(48):
        miembro = (47 - pos) // 4
        corr = ((47 - pos) % 4) * 8
        p.pon(TMPB, pos)
        p.ld(1, arr + miembro)
        if corr:
            p.const(7, corr).n("SHR", 1, 7)
        p.const(7, 255).n("AND", 1, 7)
        p.st_byte_arena(1, buf_off, TMPB)
    return p


def dobla_punto384(p, x, y, z, inf):
    fin = p.nueva("dobla384_fin")
    p.ld(1, inf).const(7, 0).n("CMP", 1, 7)
    p.salto("JNE", fin)
    es_cero384(p, y, CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    sigue = p.nueva("dobla384_sigue")
    p.salto("JNE", sigue)
    p.pon(inf, 1).jmp(fin)
    p.etiqueta(sigue)
    mul_p384(p, z, z, F384[0])
    mul_p384(p, y, y, F384[1])
    mul_p384(p, x, F384[1], F384[2])
    sub_p384(p, x, F384[0], F384[3])
    add_p384(p, x, F384[0], F384[4])
    mul_p384(p, F384[3], F384[4], F384[5])
    add_p384(p, F384[5], F384[5], F384[6])
    add_p384(p, F384[5], F384[6], F384[5])
    mul_p384(p, F384[5], F384[5], F384[6])
    add_p384(p, F384[2], F384[2], F384[7])
    add_p384(p, F384[7], F384[7], F384[7])
    copia_arr384(p, F384[7], F384[9])
    add_p384(p, F384[7], F384[7], F384[7])
    sub_p384(p, F384[6], F384[7], F384[8])
    add_p384(p, y, z, F384[6])
    mul_p384(p, F384[6], F384[6], F384[6])
    sub_p384(p, F384[6], F384[1], F384[6])
    sub_p384(p, F384[6], F384[0], F384[6])
    sub_p384(p, F384[9], F384[8], F384[3])
    mul_p384(p, F384[5], F384[3], F384[3])
    mul_p384(p, F384[1], F384[1], F384[4])
    add_p384(p, F384[4], F384[4], F384[4])
    add_p384(p, F384[4], F384[4], F384[4])
    add_p384(p, F384[4], F384[4], F384[4])
    sub_p384(p, F384[3], F384[4], F384[4])
    copia_arr384(p, F384[8], x)
    copia_arr384(p, F384[4], y)
    copia_arr384(p, F384[6], z)
    p.etiqueta(fin)
    return p


def suma_mixta384(p, x, y, z, inf, ax, ay):
    fin = p.nueva("mixta384_fin")
    p.ld(1, inf).const(7, 0).n("CMP", 1, 7)
    sigue = p.nueva("mixta384_sigue")
    p.salto("JEQ", sigue)
    copia_arr384(p, ax, x)
    copia_arr384(p, ay, y)
    copia_arr384(p, ONE_MONT_P384, z)
    p.pon(inf, 0).jmp(fin)
    p.etiqueta(sigue)
    mul_p384(p, z, z, F384[0])
    mul_p384(p, ax, F384[0], F384[1])
    mul_p384(p, ay, z, F384[2])
    mul_p384(p, F384[2], F384[0], F384[2])
    sub_p384(p, F384[1], x, F384[3])
    es_cero384(p, F384[3], CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    normal = p.nueva("mixta384_normal")
    p.salto("JNE", normal)
    cmp_arr384(p, F384[2], y, CMP_RES)
    p.ld(1, CMP_RES).const(7, 0).n("CMP", 1, 7)
    opuesto = p.nueva("mixta384_opuesto")
    p.salto("JNE", opuesto)
    copia_arr384(p, ax, x)
    copia_arr384(p, ay, y)
    copia_arr384(p, ONE_MONT_P384, z)
    p.pon(inf, 0)
    dobla_punto384(p, x, y, z, inf)
    p.jmp(fin)
    p.etiqueta(opuesto)
    p.pon(inf, 1).jmp(fin)
    p.etiqueta(normal)
    mul_p384(p, F384[3], F384[3], F384[4])
    add_p384(p, F384[4], F384[4], F384[5])
    add_p384(p, F384[5], F384[5], F384[5])
    mul_p384(p, F384[3], F384[5], F384[6])
    sub_p384(p, F384[2], y, F384[7])
    add_p384(p, F384[7], F384[7], F384[7])
    mul_p384(p, x, F384[5], F384[8])
    mul_p384(p, F384[7], F384[7], F384[9])
    sub_p384(p, F384[9], F384[6], F384[9])
    add_p384(p, F384[8], F384[8], F384[10])
    sub_p384(p, F384[9], F384[10], F384[9])
    add_p384(p, z, F384[3], F384[11])
    mul_p384(p, F384[11], F384[11], F384[11])
    sub_p384(p, F384[11], F384[0], F384[11])
    sub_p384(p, F384[11], F384[4], F384[11])
    sub_p384(p, F384[8], F384[9], F384[10])
    mul_p384(p, F384[7], F384[10], F384[10])
    mul_p384(p, y, F384[6], F384[1])
    add_p384(p, F384[1], F384[1], F384[1])
    sub_p384(p, F384[10], F384[1], F384[10])
    copia_arr384(p, F384[9], x)
    copia_arr384(p, F384[10], y)
    copia_arr384(p, F384[11], z)
    p.etiqueta(fin)
    return p


def _dobla_hom384(p, x, y, z):
    # Doble homogeneo completo RCB a=-3 en
    # el sitio (x=X/Z, y=Y/Z, Montgomery).
    # Sin casos: identidad y y=0 salen bien.
    mul_p384(p, x, x, F384[0])          # xx
    mul_p384(p, y, y, F384[1])          # yy
    mul_p384(p, z, z, F384[2])          # zz
    mul_p384(p, x, y, F384[3])
    add_p384(p, F384[3], F384[3], F384[3])    # xy2
    mul_p384(p, x, z, F384[4])
    add_p384(p, F384[4], F384[4], F384[4])    # xz2
    mul_p384(p, B384_MONT, F384[2], F384[5])
    sub_p384(p, F384[5], F384[4], F384[5])    # bzz_part
    add_p384(p, F384[5], F384[5], F384[6])
    add_p384(p, F384[6], F384[5], F384[6])    # bzz3
    sub_p384(p, F384[1], F384[6], F384[7])    # ym
    add_p384(p, F384[1], F384[6], F384[8])    # yp
    mul_p384(p, F384[8], F384[7], F384[9])    # y_frag
    mul_p384(p, F384[7], F384[3], F384[10])   # x_frag
    add_p384(p, F384[2], F384[2], F384[11])
    add_p384(p, F384[11], F384[2], F384[11])  # zz3
    mul_p384(p, B384_MONT, F384[4], F384[5])
    add_p384(p, F384[11], F384[0], F384[3])
    sub_p384(p, F384[5], F384[3], F384[5])    # bxz2_part
    add_p384(p, F384[5], F384[5], F384[6])
    add_p384(p, F384[6], F384[5], F384[6])    # bxz6
    add_p384(p, F384[0], F384[0], F384[3])
    add_p384(p, F384[3], F384[0], F384[3])
    sub_p384(p, F384[3], F384[11], F384[3])   # xx3-zz3
    mul_p384(p, F384[3], F384[6], F384[7])
    add_p384(p, F384[9], F384[7], F384[9])    # Y'
    mul_p384(p, y, z, F384[4])
    add_p384(p, F384[4], F384[4], F384[4])    # yz2
    mul_p384(p, F384[6], F384[4], F384[8])
    sub_p384(p, F384[10], F384[8], F384[10])  # X'
    mul_p384(p, F384[4], F384[1], F384[7])
    add_p384(p, F384[7], F384[7], F384[7])
    add_p384(p, F384[7], F384[7], F384[7])    # Z'
    copia_arr384(p, F384[10], x)
    copia_arr384(p, F384[9], y)
    copia_arr384(p, F384[7], z)
    return p


def _suma_mixta_hom384(p, x, y, z, ax, ay):
    # (x,y,z) homogeneo + (ax,ay) afin ->
    # HX384,HY384,HZ384. Completa RCB a=-3; el afin
    # nunca es identidad en el escalar.
    mul_p384(p, x, ax, F384[0])         # xx
    mul_p384(p, y, ay, F384[1])         # yy
    add_p384(p, x, y, F384[2])
    add_p384(p, ax, ay, F384[3])
    mul_p384(p, F384[2], F384[3], F384[2])
    add_p384(p, F384[0], F384[1], F384[3])
    sub_p384(p, F384[2], F384[3], F384[2])    # xy_pairs
    mul_p384(p, ay, z, F384[3])
    add_p384(p, F384[3], y, F384[3])       # yz_pairs
    mul_p384(p, ax, z, F384[4])
    add_p384(p, F384[4], x, F384[4])       # xz_pairs
    mul_p384(p, B384_MONT, z, F384[5])
    sub_p384(p, F384[4], F384[5], F384[5])    # bz_part
    add_p384(p, F384[5], F384[5], F384[6])
    add_p384(p, F384[6], F384[5], F384[6])    # bz3
    sub_p384(p, F384[1], F384[6], F384[7])    # ym
    add_p384(p, F384[1], F384[6], F384[8])    # yp
    add_p384(p, z, z, F384[9])
    add_p384(p, F384[9], z, F384[9])       # z3=3z
    mul_p384(p, B384_MONT, F384[4], F384[10])
    add_p384(p, F384[9], F384[0], F384[11])
    sub_p384(p, F384[10], F384[11], F384[10])  # bxz_part
    add_p384(p, F384[10], F384[10], F384[11])
    add_p384(p, F384[11], F384[10], F384[11])  # bxz3
    add_p384(p, F384[0], F384[0], F384[5])
    add_p384(p, F384[5], F384[0], F384[5])
    sub_p384(p, F384[5], F384[9], F384[5])    # xx3-z3
    # Z' = ym*yz + xy*xx3 (F384[9] ya libre).
    mul_p384(p, F384[7], F384[3], F384[10])
    mul_p384(p, F384[2], F384[5], F384[9])
    add_p384(p, F384[10], F384[9], HZ384)
    # X' = yp*xy - yz*bxz3.
    mul_p384(p, F384[8], F384[2], F384[9])
    mul_p384(p, F384[3], F384[11], F384[10])
    sub_p384(p, F384[9], F384[10], HX384)
    # Y' = yp*ym + xx3*bxz3.
    mul_p384(p, F384[8], F384[7], F384[9])
    mul_p384(p, F384[5], F384[11], F384[10])
    add_p384(p, F384[9], F384[10], HY384)
    return p

def multiplica_escalar384(p, escalar, ax, ay,
                          x, y, z, inf):
    # v175: como P-256, 384 bits homogeneo
    # completo siempre dobla+suma+elige.
    cero_arr384(p, x)
    copia_arr384(p, ONE_MONT_P384, y)
    cero_arr384(p, z)
    _pon_off(p, S_OFF, escalar)
    p.pon(SBIT, 383)
    bucle = p.nueva("esc384_bucle")
    fin = p.nueva("esc384_fin")
    p.etiqueta(bucle)
    _dobla_hom384(p, x, y, z)
    p.ld(1, SBIT).const(7, 5).n("SHR", 1, 7)
    p.st(1, S_IDX)
    p.ld_arr_var(1, S_OFF, S_IDX).st(1, BUS_A)
    p.ld(1, SBIT).const(7, 31).n("AND", 1, 7)
    p.st(1, S_SHIFT)
    p.ld(1, BUS_A).ld(2, S_SHIFT).n("SHR", 1, 2)
    p.const(7, 1).n("AND", 1, 7).st(1, inf)
    _suma_mixta_hom384(p, x, y, z, ax, ay)
    p.const(1, 0).ld(2, inf).n("SUB", 1, 2)
    p.st(1, CMP_RES)
    _sel_arr(p, x, HX384, CMP_RES, 12)
    _sel_arr(p, y, HY384, CMP_RES, 12)
    _sel_arr(p, z, HZ384, CMP_RES, 12)
    p.ld(1, SBIT).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", fin)
    p.dec(SBIT).jmp(bucle)
    p.etiqueta(fin)
    mul_p384(p, x, z, F384[0])
    mul_p384(p, z, z, F384[1])
    mul_p384(p, y, F384[1], F384[2])
    copia_arr384(p, F384[0], x)
    copia_arr384(p, F384[2], y)
    es_cero384(p, z, CERO_RES)
    p.ld(1, CERO_RES).const(2, 0).n("SUB", 2, 1)
    p.ld(1, CERO_RES).n("OR", 1, 2)
    p.const(7, 63).n("SHR", 1, 7).st(1, MTMP)
    p.const(1, 1).ld(2, MTMP).n("SUB", 1, 2)
    p.st(1, inf)
    return p


def _pow384(p, base, out):
    copia_arr384(p, base, PBASE384)
    _pon_off(p, PEXP_OFF, EXP_P384)
    _pon_off(p, PMOD_OFF, P384_LIMBS)
    p.pon(PMPRIME, MPRIME_P384)
    _pon_off(p, PONE_OFF, ONE_MONT_P384)
    _pon_off(p, POUT_OFF, out)
    return p.n("CALL", p.lab("powmod384"))


def a_afin384(p, x, y, z, out_x, out_y):
    _pow384(p, z, ZINV384)
    mul_p384(p, ZINV384, ZINV384, F384[0])
    mul_p384(p, F384[0], ZINV384, F384[1])
    mul_p384(p, x, F384[0], out_x)
    mul_p384(p, y, F384[1], out_y)
    return p


def _exige_rango_n384(p, arr, error):
    cmp_arr384(p, arr, N384_LIMBS, CMP_RES)
    p.ld(1, CMP_RES).const(7, MASCARA)
    p.n("CMP", 1, 7)
    ok = p.nueva("rango_n384_ok")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    es_cero384(p, arr, CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("rango_n384_no0")
    p.salto("JNE", ok)
    error(p)
    p.etiqueta(ok)
    return p


def escalar_valido384(p, d_buf, dst_slot):
    parsea_be384(p, d_buf, D384_ARR)
    cmp_arr384(p, D384_ARR, N384_LIMBS, CMP_RES)
    p.ld(1, CMP_RES).const(7, MASCARA)
    p.n("CMP", 1, 7)
    p.pon(dst_slot, 0)
    # Banderas: repetir el CMP tras el pon, como
    # escalar_valido.
    p.const(7, MASCARA).n("CMP", 1, 7)
    ok = p.nueva("esc384_menor_n")
    p.salto("JEQ", ok)
    fin = p.nueva("esc384_valido_fin")
    p.jmp(fin)
    p.etiqueta(ok)
    es_cero384(p, D384_ARR, CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", fin)
    p.pon(dst_slot, 1)
    p.etiqueta(fin)
    return p


def clave_publica384(p, d_buf, q_buf, error):
    # Q = d*G, X||Y de 96 B BE a q_buf.
    parsea_be384(p, d_buf, D384_ARR)
    _exige_rango_n384(p, D384_ARR, error)
    multiplica_escalar384(
        p, D384_ARR, GX384_MONT, GY384_MONT,
        AX384, AY384, AZ384, AINF)
    p.ld(1, AINF).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("q384_ok_inf")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    a_afin384(p, AX384, AY384, AZ384,
              BAX384, BAY384)
    mul_p384(p, BAX384, ONE_PLAIN384, RX384)
    arr_a_be384(p, RX384, q_buf)
    mul_p384(p, BAY384, ONE_PLAIN384, RX384)
    arr_a_be384(p, RX384, q_buf + 48)
    return p


def ecdh_p384(p, d_buf, q_buf, out_buf, error):
    # ECDH secp384r1: d 48 B en [1,n), Q del
    # par X||Y de 96 B con x,y<p y en la curva
    # y^2 = x^3-3x+b; compartido X afin de
    # d*Q, 48 B BE. Infinito/cero/fuera: error.
    parsea_be384(p, d_buf, D384_ARR)
    _exige_rango_n384(p, D384_ARR, error)
    parsea_be384(p, q_buf, QX384)
    parsea_be384(p, q_buf + 48, QY384)
    for arr in (QX384, QY384):
        cmp_arr384(p, arr, P384_LIMBS, CMP_RES)
        p.ld(1, CMP_RES).const(7, MASCARA)
        p.n("CMP", 1, 7)
        ok = p.nueva("ecdh384_rango_ok")
        p.salto("JEQ", ok)
        error(p)
        p.etiqueta(ok)
    mul_p384(p, QX384, R2P384, QX384)
    mul_p384(p, QY384, R2P384, QY384)
    mul_p384(p, QY384, QY384, F384[0])
    mul_p384(p, QX384, QX384, F384[1])
    mul_p384(p, F384[1], QX384, F384[2])
    add_p384(p, QX384, QX384, F384[3])
    add_p384(p, F384[3], QX384, F384[3])
    sub_p384(p, F384[2], F384[3], F384[2])
    add_p384(p, F384[2], B384_MONT, F384[2])
    cmp_arr384(p, F384[0], F384[2], CMP_RES)
    p.ld(1, CMP_RES).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("ecdh384_curva_ok")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    multiplica_escalar384(
        p, D384_ARR, QX384, QY384,
        AX384, AY384, AZ384, AINF)
    p.ld(1, AINF).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("ecdh384_no_inf")
    p.salto("JEQ", ok)
    error(p)
    p.etiqueta(ok)
    a_afin384(p, AX384, AY384, AZ384,
              BAX384, BAY384)
    mul_p384(p, BAX384, ONE_PLAIN384, RX384)
    es_cero384(p, RX384, CERO_RES)
    p.ld(1, CERO_RES).const(7, 0).n("CMP", 1, 7)
    ok = p.nueva("ecdh384_no_cero")
    p.salto("JNE", ok)
    error(p)
    p.etiqueta(ok)
    arr_a_be384(p, RX384, out_buf)
    return p


def _cola_condicional384(p, prefijo):
    # v175: siempre resta modulo a MT384_2 y
    # elige por mascara si MT384[12] != 0 o
    # no hubo borrow; copia a MOUT y RET.
    _pon_off(p, MTMP, MT384_2)
    p.pon(MBORROW, 0).pon(MJ, 0)
    bucle = p.nueva(prefijo + "_rbucle")
    rfin = p.nueva(prefijo + "_rfin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 12).n("CMP", 1, 7)
    p.salto("JAE", rfin)
    p.ld_arr_var(1, MTOFF, MJ)
    p.ld_arr_var(2, MMOD, MJ)
    p.n("SUB", 1, 2).ld(2, MBORROW).n("SUB", 1, 2)
    p.st(1, MSUM)
    p.ld(1, MSUM).const(7, 63).n("SHR", 1, 7)
    p.st(1, MBORROW)
    p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
    p.st_arr_var(1, MTMP, MJ)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(rfin)
    # toma = (MT384[12] != 0) | (1 - borrow)
    p.ld(1, MT384 + 12).const(2, 0).n("SUB", 2, 1)
    p.ld(1, MT384 + 12).n("OR", 1, 2)
    p.const(7, 63).n("SHR", 1, 7).st(1, CMP_RES)
    p.const(1, 1).ld(2, MBORROW).n("SUB", 1, 2)
    p.ld(2, CMP_RES).n("OR", 1, 2)
    p.const(2, 0).n("SUB", 2, 1).st(2, CMP_RES)
    _sel_arr(p, MT384, MT384_2, CMP_RES, 12)
    p.pon(MJ, 0)
    bucle = p.nueva(prefijo + "_cbucle")
    cfin = p.nueva(prefijo + "_cfin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 12).n("CMP", 1, 7)
    p.salto("JAE", cfin)
    p.ld_arr_var(1, MTOFF, MJ)
    p.st_arr_var(1, MOUT, MJ)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(cfin)
    p.n("RET")
    return p


def _subrutinas384(p):
    p.etiqueta("mont_mul384")
    _pon_off(p, MTOFF, MT384)
    for i in range(14):
        p.pon(MT384 + i, 0)
    p.pon(MI, 0)
    bucle_i = p.nueva("mm384_i")
    fin_i = p.nueva("mm384_fin_i")
    p.etiqueta(bucle_i)
    p.ld(1, MI).const(7, 12).n("CMP", 1, 7)
    p.salto("JAE", fin_i)
    for fase in (0, 1):
        if fase == 1:
            p.ld(1, MT384).ld(2, MPRIME).n("MUL", 1, 2)
            p.const(7, M32).n("AND", 1, 7).st(1, MMC)
        p.pon(MCARRY, 0).pon(MJ, 0)
        bucle_j = p.nueva("mm384_j")
        fin_j = p.nueva("mm384_fin_j")
        p.etiqueta(bucle_j)
        p.ld(1, MJ).const(7, 12).n("CMP", 1, 7)
        p.salto("JAE", fin_j)
        if fase == 0:
            p.ld_arr_var(1, MA, MI)
            p.ld_arr_var(2, MB, MJ)
        else:
            p.ld(1, MMC)
            p.ld_arr_var(2, MMOD, MJ)
        p.n("MUL", 1, 2)
        p.ld_arr_var(3, MTOFF, MJ)
        p.n("ADD", 1, 3)
        p.ld(2, MCARRY).n("ADD", 1, 2).st(1, MSUM)
        p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
        p.st_arr_var(1, MTOFF, MJ)
        p.ld(1, MSUM).const(7, 32).n("SHR", 1, 7)
        p.st(1, MCARRY)
        p.inc(MJ).jmp(bucle_j)
        p.etiqueta(fin_j)
        p.ld(1, MT384 + 12).ld(2, MCARRY)
        p.n("ADD", 1, 2).st(1, MSUM)
        p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
        p.st(1, MT384 + 12)
        p.ld(1, MSUM).const(7, 32).n("SHR", 1, 7)
        p.st(1, MTMP)
        if fase == 0:
            p.copia_slot(MT384 + 13, MTMP)
        else:
            p.ld(1, MT384 + 13).ld(2, MTMP)
            p.n("ADD", 1, 2).st(1, MT384 + 13)
    for i in range(13):
        p.ld(1, MT384 + i + 1).st(1, MT384 + i)
    p.pon(MT384 + 13, 0)
    p.inc(MI).jmp(bucle_i)
    p.etiqueta(fin_i)
    _cola_condicional384(p, "mm384")
    p.etiqueta("addmod384")
    _pon_off(p, MTOFF, MT384)
    for i in range(14):
        p.pon(MT384 + i, 0)
    p.pon(MCARRY, 0).pon(MJ, 0)
    bucle = p.nueva("add384_bucle")
    fin = p.nueva("add384_fin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 12).n("CMP", 1, 7)
    p.salto("JAE", fin)
    p.ld_arr_var(1, MA, MJ)
    p.ld_arr_var(2, MB, MJ)
    p.n("ADD", 1, 2)
    p.ld(2, MCARRY).n("ADD", 1, 2).st(1, MSUM)
    p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
    p.st_arr_var(1, MTOFF, MJ)
    p.ld(1, MSUM).const(7, 32).n("SHR", 1, 7)
    p.st(1, MCARRY)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(fin)
    p.copia_slot(MT384 + 12, MCARRY)
    _cola_condicional384(p, "add384")
    p.etiqueta("submod384")
    _pon_off(p, MTOFF, MT384)
    for i in range(14):
        p.pon(MT384 + i, 0)
    p.pon(MBORROW, 0).pon(MJ, 0)
    bucle = p.nueva("sub384_bucle")
    fin = p.nueva("sub384_fin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 12).n("CMP", 1, 7)
    p.salto("JAE", fin)
    p.ld_arr_var(1, MA, MJ)
    p.ld_arr_var(2, MB, MJ)
    p.n("SUB", 1, 2)
    p.ld(2, MBORROW).n("SUB", 1, 2).st(1, MSUM)
    p.ld(1, MSUM).const(7, 63).n("SHR", 1, 7)
    p.st(1, MBORROW)
    p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
    p.st_arr_var(1, MTOFF, MJ)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(fin)
    # v175: siempre suma modulo a MT384_2 y
    # elige por mascara = -borrow.
    p.copia_slot(CMP_RES, MBORROW)
    _pon_off(p, MTMP, MT384_2)
    p.pon(MCARRY, 0).pon(MJ, 0)
    bucle = p.nueva("submod384_abucle")
    afin = p.nueva("submod384_afin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 12).n("CMP", 1, 7)
    p.salto("JAE", afin)
    p.ld_arr_var(1, MTOFF, MJ)
    p.ld_arr_var(2, MMOD, MJ)
    p.n("ADD", 1, 2)
    p.ld(2, MCARRY).n("ADD", 1, 2).st(1, MSUM)
    p.ld(1, MSUM).const(7, M32).n("AND", 1, 7)
    p.st_arr_var(1, MTMP, MJ)
    p.ld(1, MSUM).const(7, 32).n("SHR", 1, 7)
    p.st(1, MCARRY)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(afin)
    p.const(1, 0).ld(2, CMP_RES).n("SUB", 1, 2)
    p.st(1, CMP_RES)
    _sel_arr(p, MT384, MT384_2, CMP_RES, 12)
    p.pon(MJ, 0)
    bucle = p.nueva("submod384_cbucle")
    cfin = p.nueva("submod384_cfin")
    p.etiqueta(bucle)
    p.ld(1, MJ).const(7, 12).n("CMP", 1, 7)
    p.salto("JAE", cfin)
    p.ld_arr_var(1, MTOFF, MJ)
    p.st_arr_var(1, MOUT, MJ)
    p.inc(MJ).jmp(bucle)
    p.etiqueta(cfin)
    p.n("RET")
    p.etiqueta("powmod384")
    p.pon(P_I, 0)
    bucle = p.nueva("pow384_ini")
    fin = p.nueva("pow384_ini_fin")
    p.etiqueta(bucle)
    p.ld(1, P_I).const(7, 12).n("CMP", 1, 7)
    p.salto("JAE", fin)
    p.ld_arr_var(1, PONE_OFF, P_I)
    _pon_off(p, MTMP, PRES384)
    p.st_arr_var(1, MTMP, P_I)
    p.inc(P_I).jmp(bucle)
    p.etiqueta(fin)
    p.pon(PBIT, 383)
    bucle = p.nueva("pow384_bucle")
    fin = p.nueva("pow384_fin")
    p.etiqueta(bucle)
    _pon_off(p, MA, PRES384)
    _pon_off(p, MB, PRES384)
    _pon_off(p, MOUT, PRES384)
    p.copia_slot(MMOD, PMOD_OFF)
    p.copia_slot(MPRIME, PMPRIME)
    p.n("CALL", p.lab("mont_mul384"))
    p.ld(1, PBIT).const(7, 5).n("SHR", 1, 7)
    p.st(1, P_IDX)
    p.ld_arr_var(1, PEXP_OFF, P_IDX).st(1, P_LIMB)
    p.ld(1, PBIT).const(7, 31).n("AND", 1, 7)
    p.st(1, P_SHIFT)
    p.ld(1, P_LIMB).ld(2, P_SHIFT).n("SHR", 1, 2)
    p.const(7, 1).n("AND", 1, 7).st(1, CMP_RES)
    # v175: multiplica siempre por base o
    # uno Montgomery elegido con mascara.
    p.pon(P_I, 0)
    sel_bucle = p.nueva("powmod384_sel")
    sel_fin = p.nueva("powmod384_sel_fin")
    p.etiqueta(sel_bucle)
    p.ld(1, P_I).const(7, 12).n("CMP", 1, 7)
    p.salto("JAE", sel_fin)
    p.ld_arr_var(1, PONE_OFF, P_I).st(1, MSUM)
    _pon_off(p, MTMP, PBASE384)
    p.ld_arr_var(1, MTMP, P_I)
    p.ld(2, MSUM).n("XOR", 1, 2)
    p.const(2, 0).ld(3, CMP_RES).n("SUB", 2, 3)
    p.n("AND", 1, 2).ld(2, MSUM).n("XOR", 2, 1)
    _pon_off(p, MTMP, PSEL384)
    p.st_arr_var(2, MTMP, P_I)
    p.inc(P_I).jmp(sel_bucle)
    p.etiqueta(sel_fin)
    _pon_off(p, MA, PRES384)
    _pon_off(p, MB, PSEL384)
    _pon_off(p, MOUT, PRES384)
    p.copia_slot(MMOD, PMOD_OFF)
    p.copia_slot(MPRIME, PMPRIME)
    p.n("CALL", p.lab("mont_mul384"))
    p.ld(1, PBIT).const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", fin)
    p.dec(PBIT).jmp(bucle)
    p.etiqueta(fin)
    p.pon(P_I, 0)
    bucle = p.nueva("pow384_copia")
    cfin = p.nueva("pow384_copia_fin")
    p.etiqueta(bucle)
    p.ld(1, P_I).const(7, 12).n("CMP", 1, 7)
    p.salto("JAE", cfin)
    _pon_off(p, MTMP, PRES384)
    p.ld_arr_var(1, MTMP, P_I)
    p.st_arr_var(1, POUT_OFF, P_I)
    p.inc(P_I).jmp(bucle)
    p.etiqueta(cfin)
    p.n("RET")
    return p
