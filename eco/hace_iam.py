#!/usr/bin/env python3
# void v92 producto IAM en signos, sin op nuevo:
# eco/iam-centinela lee el archivo de usuarios de
# argv[1] solo con llave disco.leer (READFILE),
# propone revocaciones y solo ejecuta (simulado:
# escribe el recibo iam-recibo.bin en el cwd con
# llave archivo.escribir) si el humano aprueba la
# propuesta exacta: el token decimal de la huella
# FNV-1a64 de la propuesta tiene que vivir en
# iam-aprueba.txt en el cwd (llave archivo.leer,
# ruta confinada como tls-clave.pem). Sin token,
# con token de otra propuesta o con basura: veto
# exit 7, ejecutadas=0 y el recibo no se toca.
# Nodo humano.aprueba en el grafo, prohibiciones
# SIN_RED_ENVIAR y SIN_AZAR declaradas; sin red,
# sin azar, sin hilos, sin disco.escribir (eso
# pisaria argv[1]): minimo privilegio. Llaves con
# efecto sin las que no compila en x86 ni en ARM
# gen0/gen1: disco.leer, archivo.leer y
# archivo.escribir; SIN_DISCO tambien lo prohibe.
# El nodo humano.aprueba es declaracion (como en
# v4): la compuerta real es el token en corrida.
#
# Formato de entrada (binario, u64 little-endian):
# cabecera 4 u64: magia "VOID-IAM", version=1,
# n (<=100000), reservado=0. Despues n registros
# de 6 u64 (48 B): id, riesgo 0..100, activo 0/1,
# privilegio 0..4 (0 ninguno, 1 lector, 2
# operador, 3 admin, 4 superadmin), dias_inactivo
# 0..36500, sesiones 0..10000. Ids estrictamente
# crecientes (export ordenado, sin duplicados).
# Tamano exacto 32 + 48*n o no corre.
#
# Reglas, una propuesta por usuario, en orden:
# activo y dias>=90 y privilegio>=3
#   -> accion 3 desactivar, motivo 1
# activo y dias>=90 y riesgo>=80
#   -> accion 3 desactivar, motivo 2
# activo y dias>=180 -> accion 3, motivo 5
# activo y privilegio>=4 y riesgo>=80
#   -> accion 2 bajar privilegio a 1, motivo 3
# activo y sesiones>=5 y riesgo>=80
#   -> accion 1 revocar sesiones, motivo 4
# inactivo con sesiones>0
#   -> accion 1 revocar sesiones, motivo 6
# inactivo con privilegio>=3
#   -> accion 2 bajar privilegio a 1, motivo 7
#
# Token: FNV-1a64 sobre las palabras u64 LE
# [magia "IAM-PROP", 1, n, propuestas, accion1,
# accion2, accion3] y por propuesta [id, accion,
# motivo]. Si un registro cambia, el token viejo
# deja de calzar: la aprobacion va ligada a la
# propuesta exacta, no a "si, dale" en general.
# El token se imprime en el veto pa' que el
# humano lo copie a iam-aprueba.txt si aprueba:
# es compuerta humana contra ejecutar por error o
# por automatismo, no firma ni identidad.
#
# Salida PRINT, un numero por linea: modo, n,
# propuestas, conteos accion 1/2/3, triples
# (id, accion, motivo) por propuesta, token,
# ejecutadas, fnv_recibo. Modo 7 = veto exit 7
# con ejecutadas=0 y fnv_recibo=0. Modo 1 =
# ejecutado simulado exit 0. Error de formato o
# de recibo: "0 <codigo>" exit 9 (4001 cabecera,
# 4002 tamano/n, 4003 registro, 4004 recibo).
# Archivo de entrada ausente: la plantilla
# READFILE sale 3 sin salida, como en lector.
#
# Recibo iam-recibo.bin (u64 LE): cabecera
# [magia "VOID-IAR", 1, propuestas, token],
# registros [id, accion, motivo, 1] (1 =
# simulado, nada real se toco) y al final el
# FNV-1a64 de todos los bytes anteriores, pa'
# recalcularlo fuera. Sin emojis.
import os, struct, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc
from hace_todo import P

MAGIA = int.from_bytes(b"VOID-IAM", "little")
MAGIA_PROP = int.from_bytes(b"IAM-PROP", "little")
MAGIA_RECIBO = int.from_bytes(b"VOID-IAR", "little")
VERSION = 1
N_MAX = 100000
RUTA_APRUEBA = b"iam-aprueba.txt\x00"
RUTA_RECIBO = b"iam-recibo.bin\x00"

ERR_CABECERA = 4001
ERR_TAMANO = 4002
ERR_REGISTRO = 4003
ERR_RECIBO = 4004

FNV_BASE = 14695981039346656037
FNV_PRIMO = 1099511628211
U64 = (1 << 64) - 1

LLAVES = ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
          "LLAVE_ARCHIVO_ESCRIBIR", "HUMANO_APRUEBA",
          "SIN_RED_ENVIAR", "SIN_AZAR"]

# Arena: slots 0..511, rutas y token en 512..1023,
# propuestas en 4096 (3 u64 c/u), recibo despues.
PROP_B = 4096
RECIBO_B = PROP_B + N_MAX * 24
ARENA_TAM = 6291456
assert RECIBO_B + 32 + N_MAX * 32 + 8 <= ARENA_TAM
RUTA_APR_B = 512
RUTA_REC_B = 544
TOKEN_B = 576
DEC_B = 640
REV_B = 672

(BASE, TAM, N, I, PROPUESTAS, ACC1, ACC2, ACC3,
 F_ID, F_RIESGO, F_ACTIVO, F_PRIV, F_DIAS, F_SES,
 ID_ANT, ACCION, MOTIVO, IDXQ, H, FNV_IN, FNV_PTR,
 FNV_LEN, FNV_I, TOKEN, FD, LEIDO, DEC_LEN, TMPV,
 MODO, EJECUTADAS, FNV_REC, CODIGO, OFF, RESTAN,
 PTR) = range(35)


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


def carga_campo(p, desp, dst):
    # dst = u64 en BASE + 32 + I*48 + desp.
    p.ld(5, BASE).const(7, 32 + desp).n("ADD", 5, 7)
    p.ld(7, I).const(1, 48).n("MUL", 7, 1).n("ADD", 5, 7)
    return p.n("LOAD64", dst, 5)


def fnv_palabra(p, slot):
    p.copia_slot(FNV_IN, slot)
    return p.n("CALL", p.lab("fnv_palabra"))


def fnv_const(p, v):
    p.pon(FNV_IN, v)
    return p.n("CALL", p.lab("fnv_palabra"))


def propone(p, accion, motivo):
    p.pon(ACCION, accion).pon(MOTIVO, motivo)
    return p.jmp("propone")


def construye(llaves=None):
    if llaves is None:
        llaves = LLAVES
    p = Q()
    for d in llaves:
        p.n(d, 0, 0)
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, RUTA_APR_B, RUTA_APRUEBA)
    pon_bytes(p, RUTA_REC_B, RUTA_RECIBO)
    p.pon(PROPUESTAS, 0).pon(ACC1, 0).pon(ACC2, 0)
    p.pon(ACC3, 0).pon(ID_ANT, 0).pon(EJECUTADAS, 0)
    p.pon(FNV_REC, 0).pon(TOKEN, 0)

    # Entrada argv[1] con llave disco.leer.
    p.n("READFILE", 3, 4).st(3, BASE).st(4, TAM)

    # Cabecera: tamano minimo, magia, version,
    # reservado cero; despues n y tamano exacto.
    p.cmp_const(TAM, 32).salto("JB", "falla_cabecera")
    for desp, esperado, falla in (
            (0, MAGIA, "falla_cabecera"),
            (8, VERSION, "falla_cabecera"),
            (24, 0, "falla_cabecera")):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, TMPV)
        p.cmp_const(TMPV, esperado).salto("JNE", falla)
    p.ld(5, BASE).const(7, 16).n("ADD", 5, 7)
    p.n("LOAD64", 1, 5).st(1, N)
    p.cmp_const(N, N_MAX + 1).salto("JAE", "falla_tamano")
    p.ld(1, N).const(7, 48).n("MUL", 1, 7)
    p.const(7, 32).n("ADD", 1, 7).st(1, TMPV)
    p.cmp_slot(TAM, TMPV).salto("JNE", "falla_tamano")

    # Registros: rangos, ids crecientes y reglas.
    p.pon(I, 0)
    p.etiqueta("reg_bucle")
    p.cmp_slot(I, N).salto("JAE", "reg_listo")
    for desp, slot in ((0, F_ID), (8, F_RIESGO),
                       (16, F_ACTIVO), (24, F_PRIV),
                       (32, F_DIAS), (40, F_SES)):
        carga_campo(p, desp, 1).st(1, slot)
    p.cmp_const(F_ID, 0).salto("JEQ", "falla_registro")
    # id <= anterior: anterior >= id y no es el
    # primero (anterior arranca en 0 e id >= 1).
    p.cmp_slot(ID_ANT, F_ID).salto("JAE", "falla_registro")
    p.copia_slot(ID_ANT, F_ID)
    for slot, maximo in ((F_RIESGO, 100), (F_ACTIVO, 1),
                         (F_PRIV, 4), (F_DIAS, 36500),
                         (F_SES, 10000)):
        p.cmp_const(slot, maximo + 1)
        p.salto("JAE", "falla_registro")
    # Reglas en orden documentado.
    p.cmp_const(F_ACTIVO, 0).salto("JEQ", "inactivo")
    p.cmp_const(F_DIAS, 90).salto("JB", "exceso")
    p.cmp_const(F_PRIV, 3).salto("JAE", "prop_m1")
    p.cmp_const(F_RIESGO, 80).salto("JAE", "prop_m2")
    p.cmp_const(F_DIAS, 180).salto("JAE", "prop_m5")
    p.etiqueta("exceso")
    p.cmp_const(F_PRIV, 4).salto("JB", "sin_exceso")
    p.cmp_const(F_RIESGO, 80).salto("JAE", "prop_m3")
    p.etiqueta("sin_exceso")
    p.cmp_const(F_SES, 5).salto("JB", "reg_sig")
    p.cmp_const(F_RIESGO, 80).salto("JAE", "prop_m4")
    p.jmp("reg_sig")
    p.etiqueta("inactivo")
    p.cmp_const(F_SES, 0).salto("JNE", "prop_m6")
    p.cmp_const(F_PRIV, 3).salto("JAE", "prop_m7")
    p.jmp("reg_sig")
    p.etiqueta("prop_m1"); propone(p, 3, 1)
    p.etiqueta("prop_m2"); propone(p, 3, 2)
    p.etiqueta("prop_m5"); propone(p, 3, 5)
    p.etiqueta("prop_m3"); propone(p, 2, 3)
    p.etiqueta("prop_m4"); propone(p, 1, 4)
    p.etiqueta("prop_m6"); propone(p, 1, 6)
    p.etiqueta("prop_m7"); propone(p, 2, 7)
    p.etiqueta("propone")
    p.ld(1, PROPUESTAS).const(7, 3).n("MUL", 1, 7)
    p.st(1, IDXQ)
    for slot in (F_ID, ACCION, MOTIVO):
        p.ld(7, IDXQ).ld(1, slot)
        p.n("STORE64X", 1, voidc.pack_x(0, 7, 8, PROP_B))
        p.inc_slot(IDXQ)
    p.inc_slot(PROPUESTAS)
    p.cmp_const(ACCION, 1).salto("JEQ", "acc1")
    p.cmp_const(ACCION, 2).salto("JEQ", "acc2")
    p.inc_slot(ACC3).jmp("reg_sig")
    p.etiqueta("acc1"); p.inc_slot(ACC1).jmp("reg_sig")
    p.etiqueta("acc2"); p.inc_slot(ACC2)
    p.etiqueta("reg_sig")
    p.inc_slot(I).jmp("reg_bucle")
    p.etiqueta("reg_listo")

    # Token: FNV de la propuesta exacta.
    p.pon(H, FNV_BASE)
    fnv_const(p, MAGIA_PROP)
    fnv_const(p, VERSION)
    for slot in (N, PROPUESTAS, ACC1, ACC2, ACC3):
        fnv_palabra(p, slot)
    p.pon(I, 0)
    p.etiqueta("tok_bucle")
    p.cmp_slot(I, PROPUESTAS).salto("JAE", "tok_listo")
    p.ld(1, I).const(7, 3).n("MUL", 1, 7).st(1, IDXQ)
    for _ in range(3):
        p.ld(7, IDXQ)
        p.n("LOAD64X", 1, voidc.pack_x(0, 7, 8, PROP_B))
        p.st(1, TMPV)
        fnv_palabra(p, TMPV)
        p.inc_slot(IDXQ)
    p.inc_slot(I).jmp("tok_bucle")
    p.etiqueta("tok_listo")
    p.copia_slot(TOKEN, H)

    # Decimal del token pa' comparar texto exacto.
    p.copia_slot(TMPV, TOKEN).pon(DEC_LEN, 0)
    p.cmp_const(TMPV, 0).salto("JNE", "dec_bucle")
    p.const(1, 48)
    p.n("STORE8X", 1, voidc.pack_x(0, 6, 1, DEC_B))
    p.pon(DEC_LEN, 1).jmp("dec_listo")
    p.etiqueta("dec_bucle")
    p.cmp_const(TMPV, 0).salto("JEQ", "dec_rev")
    p.ld(1, TMPV).const(7, 10).n("MOD", 1, 7)
    p.const(7, 48).n("ADD", 1, 7).st(1, OFF)
    p.ld(7, DEC_LEN).ld(1, OFF)
    p.n("STORE8X", 1, voidc.pack_x(0, 7, 1, REV_B))
    p.inc_slot(DEC_LEN)
    p.ld(1, TMPV).const(7, 10).n("DIV", 1, 7).st(1, TMPV)
    p.jmp("dec_bucle")
    p.etiqueta("dec_rev")
    p.pon(I, 0)
    p.etiqueta("dec_rev_bucle")
    p.cmp_slot(I, DEC_LEN).salto("JAE", "dec_listo")
    p.ld(1, DEC_LEN).const(7, 1).n("SUB", 1, 7)
    p.ld(2, I).n("SUB", 1, 2).st(1, OFF)
    p.ld(7, OFF)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, REV_B))
    p.st(1, TMPV)
    p.ld(7, I).ld(1, TMPV)
    p.n("STORE8X", 1, voidc.pack_x(0, 7, 1, DEC_B))
    p.inc_slot(I).jmp("dec_rev_bucle")
    p.etiqueta("dec_listo")

    # Aprobacion: iam-aprueba.txt confinado al cwd.
    # Ausente, ilegible, largo o distinto = veto.
    p.n("MOV", 4, 0).const(7, RUTA_APR_B).n("ADD", 4, 7)
    p.archivo_abre_leer(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", "veto")
    p.pon(LEIDO, 0)
    p.etiqueta("apr_lee")
    p.cmp_const(LEIDO, 64).salto("JAE", "apr_extra")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, TOKEN_B).n("ADD", 5, 7)
    p.ld(7, LEIDO).n("ADD", 5, 7)
    p.const(7, 64).ld(2, LEIDO).n("SUB", 7, 2)
    p.archivo_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "apr_veto")
    p.salto("JEQ", "apr_cierra")
    p.ld(2, LEIDO).n("ADD", 2, 1).st(2, LEIDO)
    p.jmp("apr_lee")
    p.etiqueta("apr_extra")
    # 64 B llenos: un byte mas y ya no es el token.
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, TOKEN_B).n("ADD", 5, 7)
    p.const(7, 1).archivo_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JNE", "apr_veto")
    p.etiqueta("apr_cierra")
    p.ld(4, FD).archivo_cierra(1, 4)
    # Largo: decimal exacto, o +"\n", o +"\r\n".
    p.cmp_slot(LEIDO, DEC_LEN).salto("JEQ", "apr_compara")
    p.ld(1, DEC_LEN).const(7, 1).n("ADD", 1, 7).st(1, TMPV)
    p.cmp_slot(LEIDO, TMPV).salto("JEQ", "apr_nl")
    p.ld(1, DEC_LEN).const(7, 2).n("ADD", 1, 7).st(1, TMPV)
    p.cmp_slot(LEIDO, TMPV).salto("JNE", "veto")
    p.ld(7, DEC_LEN)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, TOKEN_B))
    p.st(1, TMPV)
    p.cmp_const(TMPV, 13).salto("JNE", "veto")
    p.ld(1, DEC_LEN).const(7, 1).n("ADD", 1, 7).st(1, OFF)
    p.ld(7, OFF)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, TOKEN_B))
    p.st(1, TMPV)
    p.cmp_const(TMPV, 10).salto("JNE", "veto")
    p.jmp("apr_compara")
    p.etiqueta("apr_nl")
    p.ld(7, DEC_LEN)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, TOKEN_B))
    p.st(1, TMPV)
    p.cmp_const(TMPV, 10).salto("JNE", "veto")
    p.etiqueta("apr_compara")
    p.pon(I, 0)
    p.etiqueta("apr_cmp_bucle")
    p.cmp_slot(I, DEC_LEN).salto("JAE", "ejecuta")
    p.ld(7, I)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, TOKEN_B))
    p.st(1, TMPV)
    p.ld(7, I)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, DEC_B))
    p.st(1, OFF)
    p.cmp_slot(TMPV, OFF).salto("JNE", "veto")
    p.inc_slot(I).jmp("apr_cmp_bucle")
    p.etiqueta("apr_veto")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.jmp("veto")

    # Ejecucion simulada: recibo en el cwd, solo
    # tras token exacto. Nada real se toca.
    p.etiqueta("ejecuta")
    p.pon(OFF, 0)
    for v in (MAGIA_RECIBO, VERSION):
        p.pon(TMPV, v)
        p.ld(7, OFF).ld(1, TMPV)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 7, 1, RECIBO_B))
        p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
    for slot in (PROPUESTAS, TOKEN):
        p.ld(7, OFF).ld(1, slot)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 7, 1, RECIBO_B))
        p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
    p.pon(I, 0)
    p.etiqueta("rec_bucle")
    p.cmp_slot(I, PROPUESTAS).salto("JAE", "rec_fnv")
    p.ld(1, I).const(7, 3).n("MUL", 1, 7).st(1, IDXQ)
    for _ in range(3):
        p.ld(7, IDXQ)
        p.n("LOAD64X", 1, voidc.pack_x(0, 7, 8, PROP_B))
        p.st(1, TMPV)
        p.ld(7, OFF).ld(1, TMPV)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 7, 1, RECIBO_B))
        p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
        p.inc_slot(IDXQ)
    p.pon(TMPV, 1)
    p.ld(7, OFF).ld(1, TMPV)
    p.n("STORE64X", 1, voidc.pack_x(0, 7, 1, RECIBO_B))
    p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
    p.inc_slot(I).jmp("rec_bucle")
    p.etiqueta("rec_fnv")
    p.pon(H, FNV_BASE).pon(FNV_PTR, RECIBO_B)
    p.copia_slot(FNV_LEN, OFF)
    p.n("CALL", p.lab("fnv_bytes"))
    p.copia_slot(FNV_REC, H)
    p.ld(7, OFF).ld(1, H)
    p.n("STORE64X", 1, voidc.pack_x(0, 7, 1, RECIBO_B))
    p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
    # Escribe el recibo entero, parciales en bucle.
    p.n("MOV", 4, 0).const(7, RUTA_REC_B).n("ADD", 4, 7)
    p.archivo_abre_escribir(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", "falla_recibo")
    p.pon(LEIDO, 0)
    p.etiqueta("rec_escribe")
    p.cmp_slot(LEIDO, OFF).salto("JAE", "rec_sync")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, RECIBO_B).n("ADD", 5, 7)
    p.ld(7, LEIDO).n("ADD", 5, 7)
    p.ld(7, OFF).ld(2, LEIDO).n("SUB", 7, 2)
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "rec_falla")
    p.salto("JEQ", "rec_falla")
    p.ld(2, LEIDO).n("ADD", 2, 1).st(2, LEIDO)
    p.jmp("rec_escribe")
    p.etiqueta("rec_sync")
    p.ld(4, FD).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "rec_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "falla_recibo")
    p.pon(MODO, 1)
    p.copia_slot(EJECUTADAS, PROPUESTAS)
    p.jmp("imprime")
    p.etiqueta("rec_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.jmp("falla_recibo")

    p.etiqueta("veto")
    p.pon(MODO, 7).pon(EJECUTADAS, 0).pon(FNV_REC, 0)
    p.etiqueta("imprime")
    for slot in (MODO, N, PROPUESTAS, ACC1, ACC2, ACC3):
        p.ld(1, slot).n("PRINT", 1)
    p.pon(I, 0)
    p.etiqueta("imp_bucle")
    p.cmp_slot(I, PROPUESTAS).salto("JAE", "imp_fin")
    p.ld(1, I).const(7, 3).n("MUL", 1, 7).st(1, IDXQ)
    for _ in range(3):
        p.ld(7, IDXQ)
        p.n("LOAD64X", 1, voidc.pack_x(0, 7, 8, PROP_B))
        p.n("PRINT", 1)
        p.inc_slot(IDXQ)
    p.inc_slot(I).jmp("imp_bucle")
    p.etiqueta("imp_fin")
    for slot in (TOKEN, EJECUTADAS, FNV_REC):
        p.ld(1, slot).n("PRINT", 1)
    p.cmp_const(MODO, 7).salto("JEQ", "sale7")
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("sale7")
    p.const(7, 7).n("EXIT", 7)

    # Errores: 0 <codigo>, exit 9.
    for etiqueta, codigo in (
            ("falla_cabecera", ERR_CABECERA),
            ("falla_tamano", ERR_TAMANO),
            ("falla_registro", ERR_REGISTRO),
            ("falla_recibo", ERR_RECIBO)):
        p.etiqueta(etiqueta).pon(CODIGO, codigo)
        p.const(1, 0).n("PRINT", 1)
        p.ld(1, CODIGO).n("PRINT", 1)
        p.const(7, 9).n("EXIT", 7)

    # fnv_palabra: H = FNV-1a64 de los 8 B LE de
    # FNV_IN, byte a byte como el oraculo.
    p.etiqueta("fnv_palabra")
    for k in range(8):
        p.ld(1, FNV_IN)
        if k:
            p.const(7, 8 * k).n("SHR", 1, 7)
        p.const(7, 255).n("AND", 1, 7)
        p.ld(2, H).n("XOR", 2, 1)
        p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, H)
    p.n("RET")

    # fnv_bytes: H sobre arena[FNV_PTR..+FNV_LEN).
    p.etiqueta("fnv_bytes").pon(FNV_I, 0)
    p.etiqueta("fnv_bytes_bucle")
    p.cmp_slot(FNV_I, FNV_LEN).salto("JAE", "fnv_bytes_fin")
    p.ld(7, FNV_PTR).ld(1, FNV_I).n("ADD", 7, 1)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, 0))
    p.ld(2, H).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, H)
    p.inc_slot(FNV_I).jmp("fnv_bytes_bucle")
    p.etiqueta("fnv_bytes_fin").n("RET")
    return p


# Oraculo Python: mismo formato y reglas, pa'
# verificar casos exactos sin confiar en signos.
def empaqueta(registros):
    out = struct.pack("<4Q", MAGIA, VERSION,
                      len(registros), 0)
    for r in registros:
        out += struct.pack("<6Q", *r)
    return out


def propuesta_de(r):
    _id, riesgo, activo, priv, dias, sesiones = r
    if activo:
        if dias >= 90 and priv >= 3:
            return (3, 1)
        if dias >= 90 and riesgo >= 80:
            return (3, 2)
        if dias >= 180:
            return (3, 5)
        if priv >= 4 and riesgo >= 80:
            return (2, 3)
        if sesiones >= 5 and riesgo >= 80:
            return (1, 4)
    else:
        if sesiones > 0:
            return (1, 6)
        if priv >= 3:
            return (2, 7)
    return None


def fnv1a64(datos):
    h = FNV_BASE
    for b in datos:
        h = ((h ^ b) * FNV_PRIMO) & U64
    return h


def analiza(registros):
    props = []
    for r in registros:
        pr = propuesta_de(r)
        if pr:
            props.append((r[0], pr[0], pr[1]))
    acc = [sum(1 for x in props if x[1] == a)
           for a in (1, 2, 3)]
    palabras = [MAGIA_PROP, VERSION, len(registros),
                len(props)] + acc
    for x in props:
        palabras += list(x)
    token = fnv1a64(struct.pack(
        f"<{len(palabras)}Q", *palabras))
    return {"n": len(registros), "propuestas": props,
            "acc": acc, "token": token}


def recibo_de(registros):
    a = analiza(registros)
    palabras = [MAGIA_RECIBO, VERSION,
                len(a["propuestas"]), a["token"]]
    for x in a["propuestas"]:
        palabras += [x[0], x[1], x[2], 1]
    cuerpo = struct.pack(f"<{len(palabras)}Q",
                         *palabras)
    return cuerpo + struct.pack("<Q", fnv1a64(cuerpo))


def salida_esperada(registros, aprobado):
    a = analiza(registros)
    modo = 1 if aprobado else 7
    out = [modo, a["n"], len(a["propuestas"])] + a["acc"]
    for x in a["propuestas"]:
        out += list(x)
    fnv_rec = 0
    if aprobado:
        fnv_rec = struct.unpack(
            "<Q", recibo_de(registros)[-8:])[0]
    out += [a["token"],
            len(a["propuestas"]) if aprobado else 0,
            fnv_rec]
    return out


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "iam-centinela.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"iam-centinela.signos: "
          f"{len(prog.nodes) + 1} nodos")
