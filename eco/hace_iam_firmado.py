#!/usr/bin/env python3
# void v96 aprobacion IAM firmada en signos, sin
# op nuevo: eco/iam-csv-firmado es el sucesor de
# iam-csv v93 (que queda intacto en el catalogo
# pa' regresion) con la misma entrada CSV estricta,
# mismas reglas, mismo token de consistencia y
# mismo recibo VOID-IAC, pero la aprobacion humana
# ya no es el token FNV decimal: es una firma
# RSA-2048/SHA-256 PKCS#1 v1.5 del aprobador sobre
# la propuesta canonica exacta VOID-AIP.
#
# Flujo: sin aprobacion valida sale veto exit 7,
# ejecutadas=0, recibo iam-csv-recibo.bin intacto
# y escribe la propuesta canonica en
# iam-csv-propuesta.bin (cwd, archivo.escribir).
# El aprobador la revisa y la firma con
# eco/aprueba-iam (privada fuera del grafo, leida
# de archivo confinado al cwd) produciendo
# iam-csv-aprueba.bin = propuesta + firma 256 B.
# Al correr de nuevo, iam-csv-firmado recalcula la
# propuesta desde el CSV, exige que la del archivo
# calce byte a byte y verifica la firma en signos
# contra la clave publica fijada en el grafo
# (SHA-256 + Montgomery de hace_firma, slots y
# buffers reubicados a zona libre de la arena).
# Sin firma, con firma de otra propuesta, con
# otra llave, con el token txt de v93 o con basura:
# veto y recibo intacto. Solo con firma valida
# ejecuta simulado y escribe el recibo v93, que
# firma-iam/verifica-iam v94 pueden firmar despues.
#
# Propuesta VOID-AIP (u64 LE): cabecera [magia,
# 1, n, propuestas, accion1, accion2, accion3,
# token] y registros [id, accion, motivo,
# fnv_nombre]; largo 64+32*propuestas, maximo
# 3200064 B. El token FNV va dentro como
# consistencia (aprueba-iam lo recalcula antes de
# firmar pa' no firmar propuesta torcida), pero
# conocerlo ya no aprueba nada: sin la privada
# del aprobador no hay firma que calce.
#
# Llaves minimo privilegio, las de v93:
# disco.leer (CSV argv[1]), archivo.leer
# (aprobacion confinada), archivo.escribir
# (propuesta en veto y recibo tras firma), nodo
# humano.aprueba y prohibiciones SIN_RED_ENVIAR
# y SIN_AZAR; sin red, azar, hilos ni
# disco.escribir. Sin llave con efecto no compila
# en x86 ni ARM gen0/gen1; SIN_DISCO tambien.
# Salida PRINT igual a v93: modo, n, propuestas,
# conteos, cuadruplas, token, ejecutadas,
# fnv_recibo. Error 0 <codigo> exit 9: 4001
# cabecera, 4002 tamano/n, 4003 registro, 4004
# recibo, 4005 propuesta. Sin emojis.
import os, struct, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_firma as hf
from hace_iam import (pon_bytes, LLAVES,
                      FNV_BASE, FNV_PRIMO)
from hace_iam_csv import (CABECERA, MAGIA_PROP,
                          MAGIA_RECIBO,
                          VERSION, N_MAX, NOMBRE_MAX, TAM_MAX,
                          RUTA_RECIBO, ERR_CABECERA,
                          ERR_TAMANO, ERR_REGISTRO,
                          ERR_RECIBO, analiza)

MAGIA_PROPUESTA = int.from_bytes(b"VOID-AIP",
                                 "little")
ERR_PROPUESTA = 4005
RUTA_APRUEBA = b"iam-csv-aprueba.bin\x00"
RUTA_PROPUESTA = b"iam-csv-propuesta.bin\x00"

# Arena 16 MiB: slots/rutas como v93 (0..1023),
# propuestas en 4096, recibo despues, propuesta
# canonica en 7 MiB, aprobacion leida en 11 MiB y
# workspace RSA en 15 MiB. Los slots de hace_firma
# se reubican +256 (bytes 2048..3839, libres: v93
# usa hasta la cabecera en 704..761 y PROP_B
# arranca en 4096) y sus buffers +RSA_B.
PROP_B = 4096
RECIBO_B = PROP_B + N_MAX * 32
PROPUESTA_B = 7340032
APRUEBA_B = 11534336
RSA_B = 15728640
ARENA_TAM = 16777216
assert RECIBO_B + 32 + N_MAX * 40 + 8 <= PROPUESTA_B
assert PROPUESTA_B + 64 + N_MAX * 32 <= APRUEBA_B
assert APRUEBA_B + 64 + N_MAX * 32 + 256 <= RSA_B
assert RSA_B + 16384 <= ARENA_TAM
RUTA_APR_B = 512
RUTA_REC_B = 544
RUTA_PROP_B = 576
HDR_B = 704

(BASE, TAM, N, I, PROPUESTAS, ACC1, ACC2, ACC3,
 F_ID, F_RIESGO, F_ACTIVO, F_PRIV, F_DIAS, F_SES,
 ID_ANT, ACCION, MOTIVO, IDXQ, H, FNV_IN, FNV_PTR,
 FNV_LEN, FNV_I, TOKEN, FD, LEIDO, DEC_LEN, TMPV,
 MODO, EJECUTADAS, FNV_REC, CODIGO, OFF, POS,
 CAMPO, VAL, DIGITOS, NOM_LEN, NOM_FNV, PREV,
 BYTE, LIM_DIG, AVANCE, PROP_LEN) = range(44)


class R(hf.P):
    # hace_firma.P (archivo_*, ld/st/pon/inc y
    # helpers RSA) + comparaciones de slot de v93.
    def inc_slot(self, slot):
        return self.inc(slot)

    def cmp_const(self, slot, v):
        return self.ld(1, slot).const(7, v).n("CMP", 1, 7)

    def cmp_slot(self, a, b):
        return self.ld(1, a).ld(2, b).n("CMP", 1, 2)


def carga_byte(p):
    p.ld(5, BASE).ld(7, POS).n("ADD", 5, 7)
    return p.n("LOAD8", 1, 5).st(1, BYTE)


def fnv_palabra(p, slot):
    p.copia_slot(FNV_IN, slot)
    return p.n("CALL", p.lab("fnv_palabra"))


def fnv_const(p, v):
    p.pon(FNV_IN, v)
    return p.n("CALL", p.lab("fnv_palabra"))


def propone(p, accion, motivo):
    p.pon(ACCION, accion).pon(MOTIVO, motivo)
    return p.jmp("propone")


# Reubicacion del workspace RSA de hace_firma al
# autorar (patron de construye_firmante_iam con
# TABLA_VENT): slots +256 y buffers +RSA_B solo
# mientras se emiten los nodos de verificacion.
_SLOTS_RSA = (
    "BASE", "TOTAL", "MLEN", "MSG", "SIGP", "NP",
    "VALIDO", "BLOQUE", "NBLOQUES", "I", "J", "BIT",
    "POS", "BYTEV", "OFF_A", "OFF_B", "CMP_RES",
    "ACARREO", "T1", "T2", "T3", "T4", "T5", "T6",
    "PASO", "ESPERA", "NINV", "CONT", "H0", "W0",
    "A_", "B_", "C_", "D_", "E_", "F_", "G_", "H_",
    "K0")
_BUFFERS_RSA = (
    "BLOQUE_B", "DIGEST_B", "ARR_N", "ARR_SIG",
    "ARR_RES", "ARR_ACC", "ARR_OPER", "ARR_MULA",
    "ARR_MULB", "ARR_T", "EM_B", "N_B")


def _verifica_rsa(p):
    viejos = {}
    for nombre in _SLOTS_RSA:
        viejos[nombre] = getattr(hf, nombre)
        setattr(hf, nombre, viejos[nombre] + 256)
    for nombre in _BUFFERS_RSA:
        viejos[nombre] = getattr(hf, nombre)
        setattr(hf, nombre, viejos[nombre] + RSA_B)
    try:
        # MSG/MLEN de hace_firma: propuesta en arena.
        p.n("MOV", 1, 0).const(7, PROPUESTA_B)
        p.n("ADD", 1, 7).st(1, hf.MSG)
        p.copia_slot(hf.MLEN, PROP_LEN)
        for i, b in enumerate(hf.PREFIJO_SHA256):
            p.pon(hf.I, i).const(1, b)
            p.st_byte_arena(1, hf.DIGEST_B + 64, hf.I)
        hf._sha256(p)
        # Publica fijada: modulo BE a N_B en 32 trozos.
        n, e = hf.lee_publica()
        assert e == hf.EXPONENTE
        datos = n.to_bytes(hf.BYTES_RSA, "big")
        for i in range(32):
            trozo = int.from_bytes(
                datos[i * 8:(i + 1) * 8], "little")
            p.const(1, trozo)
            p.n("STORE64X", 1, voidc.pack_x(
                0, 6, 1, hf.N_B + i * 8))
        p.n("MOV", 1, 0).const(7, hf.N_B).n("ADD", 1, 7)
        p.st(1, hf.NP)
        # Firma: tras la propuesta en el archivo leido.
        p.n("MOV", 1, 0).const(7, APRUEBA_B)
        p.n("ADD", 1, 7).ld(2, PROP_LEN).n("ADD", 1, 2)
        p.st(1, hf.SIGP)
        hf._parsea_be(p, hf.NP, hf.ARR_N, "n")
        hf._parsea_be(p, hf.SIGP, hf.ARR_SIG, "sig")
        p.pon(hf.ESPERA, 0)
        p.ld_arr(1, hf.ARR_N, hf.ESPERA)
        p.const(7, 1).n("AND", 1, 7)
        p.n("JZ", 1, p.lab("invalido"))
        p.pon(hf.I, hf.MIEMBROS - 1)
        p.ld_arr(1, hf.ARR_N, hf.I)
        p.const(7, 31).n("SHR", 1, 7)
        p.n("JZ", 1, p.lab("invalido"))
        hf._cmp_llamada(p, hf.ARR_SIG, hf.ARR_N)
        p.ld(1, hf.CMP_RES).const(7, -1).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
        hf._modoexp_e_y_compara(p)
    finally:
        for nombre, valor in viejos.items():
            setattr(hf, nombre, valor)
    return p


def _subrutinas_rsa(p):
    viejos = {}
    for nombre in _SLOTS_RSA:
        viejos[nombre] = getattr(hf, nombre)
        setattr(hf, nombre, viejos[nombre] + 256)
    for nombre in _BUFFERS_RSA:
        viejos[nombre] = getattr(hf, nombre)
        setattr(hf, nombre, viejos[nombre] + RSA_B)
    try:
        hf._subrutinas(p)
    finally:
        for nombre, valor in viejos.items():
            setattr(hf, nombre, valor)
    return p


def construye(llaves=None):
    # CSV/reglas/token como v93; compuerta RSA v96.
    if llaves is None:
        llaves = LLAVES
    p = R(declaraciones=list(llaves))
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, RUTA_APR_B, RUTA_APRUEBA)
    pon_bytes(p, RUTA_PROP_B, RUTA_PROPUESTA)
    pon_bytes(p, RUTA_REC_B, RUTA_RECIBO)
    pon_bytes(p, HDR_B, CABECERA)
    p.pon(N, 0).pon(PROPUESTAS, 0).pon(ACC1, 0)
    p.pon(ACC2, 0).pon(ACC3, 0).pon(ID_ANT, 0)
    p.pon(EJECUTADAS, 0).pon(FNV_REC, 0).pon(TOKEN, 0)
    p.pon(PROP_LEN, 0)

    # Entrada argv[1] con llave disco.leer.
    p.n("READFILE", 3, 4).st(3, BASE).st(4, TAM)

    # Cabecera exacta y tamano maximo.
    p.cmp_const(TAM, len(CABECERA))
    p.salto("JB", "falla_cabecera")
    p.pon(I, 0)
    p.etiqueta("hdr_bucle")
    p.cmp_const(I, len(CABECERA)).salto("JAE", "hdr_ok")
    p.ld(5, BASE).ld(7, I).n("ADD", 5, 7)
    p.n("LOAD8", 1, 5).st(1, BYTE)
    p.ld(7, I)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, HDR_B))
    p.st(1, TMPV)
    p.cmp_slot(BYTE, TMPV).salto("JNE", "falla_cabecera")
    p.inc_slot(I).jmp("hdr_bucle")
    p.etiqueta("hdr_ok")
    p.cmp_const(TAM, TAM_MAX + 1)
    p.salto("JAE", "falla_tamano")
    p.pon(POS, len(CABECERA))
    p.cmp_slot(POS, TAM).salto("JAE", "parse_listo")
    carga_byte(p)
    p.cmp_const(BYTE, 10).salto("JEQ", "hdr_lf")
    p.cmp_const(BYTE, 13).salto("JNE", "falla_cabecera")
    p.ld(1, POS).const(7, 1).n("ADD", 1, 7).st(1, OFF)
    p.cmp_slot(OFF, TAM).salto("JAE", "falla_cabecera")
    p.copia_slot(POS, OFF)
    carga_byte(p)
    p.cmp_const(BYTE, 10).salto("JNE", "falla_cabecera")
    p.etiqueta("hdr_lf")
    p.inc_slot(POS)
    p.cmp_slot(POS, TAM).salto("JAE", "parse_listo")

    # Filas: maquina de estados byte a byte.
    p.etiqueta("fila_nueva")
    p.pon(CAMPO, 0).pon(VAL, 0).pon(DIGITOS, 0)
    p.pon(NOM_LEN, 0).pon(NOM_FNV, FNV_BASE)
    p.pon(PREV, 0)
    p.etiqueta("byte_bucle")
    p.cmp_slot(POS, TAM).salto("JB", "byte_hay")
    # EOF: solo cierra si la fila va completa.
    p.pon(AVANCE, 0).jmp("fin_fila")
    p.etiqueta("byte_hay")
    carga_byte(p)
    p.cmp_const(BYTE, 44).salto("JEQ", "coma")
    p.cmp_const(BYTE, 10).salto("JEQ", "fin_lf")
    p.cmp_const(BYTE, 13).salto("JEQ", "fin_cr")
    p.cmp_const(CAMPO, 1).salto("JEQ", "nombre_byte")
    p.jmp("numero_byte")

    p.etiqueta("fin_lf")
    p.pon(AVANCE, 1).jmp("fin_fila")
    p.etiqueta("fin_cr")
    p.ld(1, POS).const(7, 1).n("ADD", 1, 7).st(1, OFF)
    p.cmp_slot(OFF, TAM).salto("JAE", "falla_registro")
    p.ld(5, BASE).ld(7, OFF).n("ADD", 5, 7)
    p.n("LOAD8", 1, 5).st(1, TMPV)
    p.cmp_const(TMPV, 10).salto("JNE", "falla_registro")
    p.pon(AVANCE, 2).jmp("fin_fila")

    # Nombre: [A-Za-z0-9._-], 1..32, empieza y
    # termina alfanumerico, sin "..".
    p.etiqueta("nombre_byte")
    p.cmp_const(NOM_LEN, NOMBRE_MAX)
    p.salto("JAE", "falla_registro")
    p.n("CALL", p.lab("es_alnum"))
    p.cmp_const(TMPV, 1).salto("JEQ", "nombre_ok")
    p.cmp_const(NOM_LEN, 0).salto("JEQ", "falla_registro")
    p.cmp_const(BYTE, 46).salto("JEQ", "nombre_ok")
    p.cmp_const(BYTE, 95).salto("JEQ", "nombre_ok")
    p.cmp_const(BYTE, 45).salto("JNE", "falla_registro")
    p.etiqueta("nombre_ok")
    p.cmp_const(BYTE, 46).salto("JNE", "nombre_fnv")
    p.cmp_const(PREV, 46).salto("JEQ", "falla_registro")
    p.etiqueta("nombre_fnv")
    p.ld(1, NOM_FNV).ld(2, BYTE).n("XOR", 1, 2)
    p.const(7, FNV_PRIMO).n("MUL", 1, 7).st(1, NOM_FNV)
    p.inc_slot(NOM_LEN)
    p.copia_slot(PREV, BYTE)
    p.inc_slot(POS).jmp("byte_bucle")

    # Numero canonico con limite de digitos por
    # campo y desborde u64 imposible.
    p.etiqueta("numero_byte")
    p.cmp_const(BYTE, 48).salto("JB", "falla_registro")
    p.cmp_const(BYTE, 58).salto("JAE", "falla_registro")
    for campo, limite in ((0, 20), (2, 3), (3, 1),
                          (4, 1), (5, 5), (6, 5)):
        p.cmp_const(CAMPO, campo)
        p.salto("JEQ", f"lim_{limite}_{campo}")
    p.jmp("falla_registro")
    for campo, limite in ((0, 20), (2, 3), (3, 1),
                          (4, 1), (5, 5), (6, 5)):
        p.etiqueta(f"lim_{limite}_{campo}")
        p.pon(LIM_DIG, limite).jmp("numero_lim")
    p.etiqueta("numero_lim")
    p.cmp_slot(DIGITOS, LIM_DIG)
    p.salto("JAE", "falla_registro")
    p.cmp_const(DIGITOS, 0).salto("JEQ", "numero_ok")
    p.cmp_const(VAL, 0).salto("JEQ", "falla_registro")
    p.etiqueta("numero_ok")
    p.cmp_const(VAL, 1844674407370955162)
    p.salto("JAE", "falla_registro")
    p.cmp_const(VAL, 1844674407370955161)
    p.salto("JNE", "numero_suma")
    p.cmp_const(BYTE, 54).salto("JAE", "falla_registro")
    p.etiqueta("numero_suma")
    p.ld(1, VAL).const(7, 10).n("MUL", 1, 7)
    p.ld(2, BYTE).const(7, 48).n("SUB", 2, 7)
    p.n("ADD", 1, 2).st(1, VAL)
    p.inc_slot(DIGITOS)
    p.inc_slot(POS).jmp("byte_bucle")

    # Coma: cierra campo 0..5 y valida rango.
    p.etiqueta("coma")
    p.cmp_const(CAMPO, 6).salto("JAE", "falla_registro")
    p.cmp_const(CAMPO, 1).salto("JEQ", "coma_nombre")
    p.cmp_const(DIGITOS, 0).salto("JEQ", "falla_registro")
    p.cmp_const(CAMPO, 0).salto("JEQ", "coma_id")
    p.cmp_const(CAMPO, 2).salto("JEQ", "coma_riesgo")
    p.cmp_const(CAMPO, 3).salto("JEQ", "coma_activo")
    p.cmp_const(CAMPO, 4).salto("JEQ", "coma_priv")
    p.cmp_const(VAL, 36501).salto("JAE", "falla_registro")
    p.copia_slot(F_DIAS, VAL).jmp("coma_sig")
    p.etiqueta("coma_id")
    p.cmp_const(VAL, 0).salto("JEQ", "falla_registro")
    p.cmp_slot(ID_ANT, VAL).salto("JAE", "falla_registro")
    p.copia_slot(F_ID, VAL).copia_slot(ID_ANT, VAL)
    p.jmp("coma_sig")
    p.etiqueta("coma_nombre")
    p.cmp_const(NOM_LEN, 0).salto("JEQ", "falla_registro")
    p.copia_slot(BYTE, PREV)
    p.n("CALL", p.lab("es_alnum"))
    p.cmp_const(TMPV, 1).salto("JNE", "falla_registro")
    p.jmp("coma_sig")
    p.etiqueta("coma_riesgo")
    p.cmp_const(VAL, 101).salto("JAE", "falla_registro")
    p.copia_slot(F_RIESGO, VAL).jmp("coma_sig")
    p.etiqueta("coma_activo")
    p.cmp_const(VAL, 2).salto("JAE", "falla_registro")
    p.copia_slot(F_ACTIVO, VAL).jmp("coma_sig")
    p.etiqueta("coma_priv")
    p.cmp_const(VAL, 5).salto("JAE", "falla_registro")
    p.copia_slot(F_PRIV, VAL)
    p.etiqueta("coma_sig")
    p.inc_slot(CAMPO).pon(VAL, 0).pon(DIGITOS, 0)
    p.inc_slot(POS).jmp("byte_bucle")

    # Fin de fila: sesiones, cuenta y reglas v92.
    p.etiqueta("fin_fila")
    p.cmp_const(CAMPO, 6).salto("JNE", "falla_registro")
    p.cmp_const(DIGITOS, 0).salto("JEQ", "falla_registro")
    p.cmp_const(VAL, 10001).salto("JAE", "falla_registro")
    p.copia_slot(F_SES, VAL)
    p.cmp_const(N, N_MAX).salto("JAE", "falla_tamano")
    p.inc_slot(N)
    p.cmp_const(F_ACTIVO, 0).salto("JEQ", "inactivo")
    p.cmp_const(F_DIAS, 90).salto("JB", "exceso")
    p.cmp_const(F_PRIV, 3).salto("JAE", "prop_m1")
    p.cmp_const(F_RIESGO, 80).salto("JAE", "prop_m2")
    p.cmp_const(F_DIAS, 180).salto("JAE", "prop_m5")
    p.etiqueta("exceso")
    p.cmp_const(F_PRIV, 4).salto("JB", "sin_exceso")
    p.cmp_const(F_RIESGO, 80).salto("JAE", "prop_m3")
    p.etiqueta("sin_exceso")
    p.cmp_const(F_SES, 5).salto("JB", "fila_lista")
    p.cmp_const(F_RIESGO, 80).salto("JAE", "prop_m4")
    p.jmp("fila_lista")
    p.etiqueta("inactivo")
    p.cmp_const(F_SES, 0).salto("JNE", "prop_m6")
    p.cmp_const(F_PRIV, 3).salto("JAE", "prop_m7")
    p.jmp("fila_lista")
    p.etiqueta("prop_m1"); propone(p, 3, 1)
    p.etiqueta("prop_m2"); propone(p, 3, 2)
    p.etiqueta("prop_m5"); propone(p, 3, 5)
    p.etiqueta("prop_m3"); propone(p, 2, 3)
    p.etiqueta("prop_m4"); propone(p, 1, 4)
    p.etiqueta("prop_m6"); propone(p, 1, 6)
    p.etiqueta("prop_m7"); propone(p, 2, 7)
    p.etiqueta("propone")
    p.ld(1, PROPUESTAS).const(7, 4).n("MUL", 1, 7)
    p.st(1, IDXQ)
    for slot in (F_ID, ACCION, MOTIVO, NOM_FNV):
        p.ld(7, IDXQ).ld(1, slot)
        p.n("STORE64X", 1, voidc.pack_x(0, 7, 8, PROP_B))
        p.inc_slot(IDXQ)
    p.inc_slot(PROPUESTAS)
    p.cmp_const(ACCION, 1).salto("JEQ", "acc1")
    p.cmp_const(ACCION, 2).salto("JEQ", "acc2")
    p.inc_slot(ACC3).jmp("fila_lista")
    p.etiqueta("acc1"); p.inc_slot(ACC1).jmp("fila_lista")
    p.etiqueta("acc2"); p.inc_slot(ACC2)
    p.etiqueta("fila_lista")
    p.ld(1, POS).ld(2, AVANCE).n("ADD", 1, 2).st(1, POS)
    p.cmp_slot(POS, TAM).salto("JAE", "parse_listo")
    p.jmp("fila_nueva")
    p.etiqueta("parse_listo")

    # Token: FNV de la propuesta exacta con nombre.
    p.pon(H, FNV_BASE)
    fnv_const(p, MAGIA_PROP)
    fnv_const(p, VERSION)
    for slot in (N, PROPUESTAS, ACC1, ACC2, ACC3):
        fnv_palabra(p, slot)
    p.pon(I, 0)
    p.etiqueta("tok_bucle")
    p.cmp_slot(I, PROPUESTAS).salto("JAE", "tok_listo")
    p.ld(1, I).const(7, 4).n("MUL", 1, 7).st(1, IDXQ)
    for _ in range(4):
        p.ld(7, IDXQ)
        p.n("LOAD64X", 1, voidc.pack_x(0, 7, 8, PROP_B))
        p.st(1, TMPV)
        fnv_palabra(p, TMPV)
        p.inc_slot(IDXQ)
    p.inc_slot(I).jmp("tok_bucle")
    p.etiqueta("tok_listo")
    p.copia_slot(TOKEN, H)

    # Propuesta canonica VOID-AIP: los bytes exactos
    # que firma el aprobador. Cabecera [magia, 1, n,
    # propuestas, accion1..3, token] y registros
    # [id, accion, motivo, fnv_nombre].
    p.pon(OFF, 0)
    for v in (MAGIA_PROPUESTA, VERSION):
        p.pon(TMPV, v)
        p.ld(7, OFF).ld(1, TMPV)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 7, 1, PROPUESTA_B))
        p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
    for slot in (N, PROPUESTAS, ACC1, ACC2, ACC3,
                 TOKEN):
        p.ld(7, OFF).ld(1, slot)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 7, 1, PROPUESTA_B))
        p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
    p.pon(I, 0)
    p.etiqueta("aip_bucle")
    p.cmp_slot(I, PROPUESTAS).salto("JAE", "aip_lista")
    p.ld(1, I).const(7, 4).n("MUL", 1, 7).st(1, IDXQ)
    for _ in range(4):
        p.ld(7, IDXQ)
        p.n("LOAD64X", 1, voidc.pack_x(0, 7, 8, PROP_B))
        p.st(1, TMPV)
        p.ld(7, OFF).ld(1, TMPV)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 7, 1, PROPUESTA_B))
        p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
        p.inc_slot(IDXQ)
    p.inc_slot(I).jmp("aip_bucle")
    p.etiqueta("aip_lista")
    p.copia_slot(PROP_LEN, OFF)

    # Aprobacion firmada: iam-csv-aprueba.bin en el
    # cwd = propuesta exacta + firma RSA-2048 256 B.
    # Ausente, largo distinto, propuesta distinta
    # (firma de otra propuesta) o firma que no calza
    # con la publica fijada (otra llave): veto. El
    # token decimal de v93 ya no aprueba nada.
    p.n("MOV", 4, 0).const(7, RUTA_APR_B).n("ADD", 4, 7)
    p.archivo_abre_leer(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", "veto")
    p.ld(4, FD).archivo_tamano(1, 4).st(1, LEIDO)
    p.ld(1, PROP_LEN).const(7, 256).n("ADD", 1, 7)
    p.st(1, TMPV)
    p.cmp_slot(LEIDO, TMPV).salto("JNE", "apr_veto")
    p.pon(LEIDO, 0)
    p.etiqueta("apr_lee")
    p.cmp_slot(LEIDO, TMPV).salto("JAE", "apr_leida")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, APRUEBA_B).n("ADD", 5, 7)
    p.ld(7, LEIDO).n("ADD", 5, 7)
    p.ld(7, TMPV).ld(2, LEIDO).n("SUB", 7, 2)
    p.archivo_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "apr_veto")
    p.salto("JEQ", "apr_veto")
    p.ld(2, LEIDO).n("ADD", 2, 1).st(2, LEIDO)
    p.jmp("apr_lee")
    p.etiqueta("apr_leida")
    p.ld(4, FD).archivo_cierra(1, 4)
    # Propuesta del archivo == propuesta recalculada,
    # palabra a palabra (largo multiplo de 8).
    p.pon(I, 0)
    p.etiqueta("apr_cmp")
    p.cmp_slot(I, PROP_LEN).salto("JAE", "apr_rsa")
    p.ld(7, I)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, APRUEBA_B))
    p.st(1, TMPV)
    p.ld(7, I)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, PROPUESTA_B))
    p.st(1, OFF)
    p.cmp_slot(TMPV, OFF).salto("JNE", "veto")
    p.ld(1, I).const(7, 8).n("ADD", 1, 7).st(1, I)
    p.jmp("apr_cmp")
    p.etiqueta("apr_veto")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.jmp("veto")
    # RSA-2048/SHA-256 en signos, publica fijada en
    # el grafo (32 trozos u64 de clave-publica.txt
    # al autorar, como verifica-iam v94): SHA-256 de
    # la propuesta, SIG^65537 mod n Montgomery y
    # comparacion PKCS completa. Salta a valido
    # (ejecuta) o invalido (veto) de hace_firma.
    p.etiqueta("apr_rsa")
    _verifica_rsa(p)
    # Ejecucion simulada: recibo en el cwd, solo
    # tras firma RSA valida (etiqueta valido del
    # verificador). Nada real se toca.
    p.etiqueta("valido")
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
    p.ld(1, I).const(7, 4).n("MUL", 1, 7).st(1, IDXQ)
    for _ in range(4):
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

    # Veto (incluye invalido del verificador RSA):
    # escribe la propuesta canonica pa' que el
    # aprobador la firme con aprueba-iam, recibo
    # intacto, ejecutadas=0, exit 7. Si la propuesta
    # no se puede escribir: 0 4005 exit 9.
    p.etiqueta("invalido")
    p.etiqueta("veto")
    p.n("MOV", 4, 0).const(7, RUTA_PROP_B).n("ADD", 4, 7)
    p.archivo_abre_escribir(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", "falla_propuesta")
    p.pon(LEIDO, 0)
    p.etiqueta("prop_escribe")
    p.cmp_slot(LEIDO, PROP_LEN).salto("JAE", "prop_sync")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, PROPUESTA_B).n("ADD", 5, 7)
    p.ld(7, LEIDO).n("ADD", 5, 7)
    p.ld(7, PROP_LEN).ld(2, LEIDO).n("SUB", 7, 2)
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "prop_falla")
    p.salto("JEQ", "prop_falla")
    p.ld(2, LEIDO).n("ADD", 2, 1).st(2, LEIDO)
    p.jmp("prop_escribe")
    p.etiqueta("prop_sync")
    p.ld(4, FD).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "prop_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "falla_propuesta")
    p.pon(MODO, 7).pon(EJECUTADAS, 0).pon(FNV_REC, 0)
    p.jmp("imprime")
    p.etiqueta("prop_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.jmp("falla_propuesta")
    p.etiqueta("imprime")
    for slot in (MODO, N, PROPUESTAS, ACC1, ACC2, ACC3):
        p.ld(1, slot).n("PRINT", 1)
    p.pon(I, 0)
    p.etiqueta("imp_bucle")
    p.cmp_slot(I, PROPUESTAS).salto("JAE", "imp_fin")
    p.ld(1, I).const(7, 4).n("MUL", 1, 7).st(1, IDXQ)
    for _ in range(4):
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
            ("falla_recibo", ERR_RECIBO),
            ("falla_propuesta", ERR_PROPUESTA)):
        p.etiqueta(etiqueta).pon(CODIGO, codigo)
        p.const(1, 0).n("PRINT", 1)
        p.ld(1, CODIGO).n("PRINT", 1)
        p.const(7, 9).n("EXIT", 7)

    # es_alnum: TMPV=1 si BYTE es [A-Za-z0-9].
    p.etiqueta("es_alnum").pon(TMPV, 0)
    p.cmp_const(BYTE, 48).salto("JB", "alnum_fin")
    p.cmp_const(BYTE, 58).salto("JB", "alnum_si")
    p.cmp_const(BYTE, 65).salto("JB", "alnum_fin")
    p.cmp_const(BYTE, 91).salto("JB", "alnum_si")
    p.cmp_const(BYTE, 97).salto("JB", "alnum_fin")
    p.cmp_const(BYTE, 123).salto("JAE", "alnum_fin")
    p.etiqueta("alnum_si").pon(TMPV, 1)
    p.etiqueta("alnum_fin").n("RET")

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
    # Subrutinas RSA v28/v41 (Montgomery) de
    # hace_firma, con slots/buffers reubicados por
    # _reubica_rsa: copia_arr/cmp_arr/sub_arr,
    # mont_prepara, mulmont y cuadmont en signos.
    _subrutinas_rsa(p)
    return p




# Oraculo Python v96: propuesta canonica desde los
# registros, pa' verificar sin confiar en signos.
def propuesta_de(registros):
    a = analiza(registros)
    palabras = [MAGIA_PROPUESTA, VERSION, a["n"],
                len(a["propuestas"])] + a["acc"] + \
        [a["token"]]
    for x in a["propuestas"]:
        palabras += list(x)
    return struct.pack(f"<{len(palabras)}Q", *palabras)


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO,
                           "iam-csv-firmado.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"iam-csv-firmado.signos: "
          f"{len(prog.nodes) + 1} nodos")
