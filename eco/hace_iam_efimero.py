#!/usr/bin/env python3
# void v97 aprobacion IAM efimera anti-replay en
# signos, sin op nuevo: eco/iam-efimero sucede a
# iam-csv-firmado v96 (intacto pa' regresion) con
# el mismo CSV estricto, reglas, token de
# consistencia y recibo VOID-IAC, pero la
# aprobacion firmada ya no se puede repetir:
#
# Propuesta VOID-AI2 (u64 LE): cabecera [magia, 2,
# n, propuestas, accion1..3, token, nonce_lo,
# nonce_hi, emitida_ms, expira_ms] y registros
# [id, accion, motivo, fnv_nombre]; largo
# 96+32*p, maximo 3200096 B. El nonce es 128 bits
# de AZAR (getrandom, llave azar) y la ventana es
# exacta 300000 ms de reloj monotonico (TIEMPO
# AHORA, llave tiempo): emitida al emitir la
# propuesta en veto, expira=emitida+300000.
# eco/aprueba-efimero no firma vencida ni futura
# y el ejecutor tampoco ejecuta fuera de ventana
# aunque la firma sea valida (oraculo incluido).
#
# Estado en el cwd (archivo.leer/escribir):
# iam-efimero-propuesta.bin es el reto pendiente,
# iam-efimero-aprueba.bin la propuesta + firma
# RSA-2048/SHA-256 del aprobador (publica fijada
# en el grafo, verificacion entera en signos),
# iam-efimero-revoca.bin el registro VOID-AIR
# firmado por eco/revoca-efimero ligado a
# nonce/ventana/token/huella de la propuesta, e
# iam-efimero-estado.bin el registro VOID-AIE de
# 64 B [magia, 2, nonce_lo, nonce_hi, expira,
# token, estado, fnv] con estado 0 pendiente,
# 1 consumida, 2 revocada.
#
# Maquina exacta por corrida: propuesta pendiente
# ausente/torcida/de otro contenido o vencida ->
# emite reto fresco (nonce y ventana nuevos),
# estado 0, veto exit 7, recibo intacto; la
# aprobacion vieja ya no calza. Estado 1/2 que
# calza con el pendiente -> veto y rota a reto
# fresco (replay de la misma aprobacion muere).
# Revocacion presente: si es VOID-AIR exacto del
# pendiente con firma valida, graba estado 2 y
# veta sin rotar (borrar el archivo de revocacion
# despues no resucita la aprobacion: la siguiente
# corrida ve estado 2 y rota); si es basura, de
# otra propuesta o de otra llave, veta sin
# ejecutar ni rotar (fail-closed). Aprobacion
# valida y vigente sin revocacion: graba estado
# 1 consumida y sincroniza ANTES de escribir el
# recibo iam-efimero-recibo.bin; si el recibo
# falla, la aprobacion ya se quemo (fail-closed,
# se emite reto nuevo en la siguiente corrida).
# Sin aprobacion valida: veto, propuesta pendiente
# intacta byte a byte (no rota el nonce en cada
# veto, pa' que el aprobador firme sin carrera).
#
# Llaves minimo privilegio: disco.leer (CSV
# argv[1]), archivo.leer (pendiente/aprobacion/
# revocacion/estado confinados), archivo.escribir
# (propuesta/estado/recibo), humano.aprueba,
# azar (nonce), tiempo (ventana) y prohibicion
# SIN_RED_ENVIAR; sin red ni hilos ni
# disco.escribir. Sin llave con efecto no compila
# en x86 ni ARM gen0/gen1; SIN_DISCO y SIN_AZAR
# tambien prohiben. Salida PRINT como v96 mas
# nonce_lo, nonce_hi, emitida, expira al final.
# Error 0 <codigo> exit 9: 4001 cabecera, 4002
# tamano/n, 4003 registro, 4004 recibo, 4005
# propuesta, 4006 azar/reloj, 4007 estado,
# 4008 candado (abrir/flock, v129).
# v129 candado multiproceso en signos: al
# inicio, antes de leer CSV/estado/propuesta/
# aprobacion, abre iam-efimero-candado.bin con
# ABRE_AGREGAR (crear sin truncar) y toma
# CANDADO (flock LOCK_EX bloqueante, llave
# archivo.escribir) retenido hasta salir; el
# kernel lo suelta al salir o kill -9. Abrir o
# candado fallido: 0 4008 exit 9 sin ejecutar
# ni tocar recibo/estado. Asi N procesos
# directos sobre el mismo cwd se serializan y
# la misma aprobacion ejecuta exactamente una
# vez. Honesto: flock es advisory (proceso que
# no toma el candado puede saltarlo) y el
# estado vive en archivos del cwd;
# restaurar una foto vieja del cwd entero
# (pendiente+estado+aprobacion) resucita el
# replay, y borrar la revocacion antes de que el
# ejecutor la vea la pierde. Sin contador
# confiable ni IdP no hay mas. Reloj monotonico:
# reiniciar la maquina cambia la base y la
# ventana vieja se trata como vencida/futura y
# rota, no se extiende. Sin emojis.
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

MAGIA_PROPUESTA = int.from_bytes(hf.MAGIA_PROP2_IAM,
                                 "little")
MAGIA_REVOCA = int.from_bytes(hf.MAGIA_REVOCA_IAM,
                              "little")
MAGIA_ESTADO = int.from_bytes(hf.MAGIA_ESTADO_IAM,
                              "little")
ERR_PROPUESTA = 4005
ERR_AZAR_RELOJ = 4006
ERR_ESTADO = 4007
ERR_CANDADO = 4008
RUTA_APRUEBA = b"iam-efimero-aprueba.bin\x00"
RUTA_PROPUESTA = b"iam-efimero-propuesta.bin\x00"
RUTA_REVOCA = b"iam-efimero-revoca.bin\x00"
RUTA_ESTADO = b"iam-efimero-estado.bin\x00"
RUTA_RECIBO_EFIMERO = b"iam-efimero-recibo.bin\x00"
RUTA_CANDADO = b"iam-efimero-candado.bin\x00"
LLAVES_EFIMERO = ["LLAVE_DISCO_LEER",
                  "LLAVE_ARCHIVO_LEER",
                  "LLAVE_ARCHIVO_ESCRIBIR",
                  "HUMANO_APRUEBA", "SIN_RED_ENVIAR",
                  "LLAVE_AZAR", "LLAVE_TIEMPO"]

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
REVOCA_B = 10600000
ESTADO_B = 10601024
NONCE_B = 10602048
RUTA_APR_B = 512
RUTA_REC_B = 544
RUTA_PROP_B = 576
RUTA_REV_B = 608
RUTA_EST_B = 640
RUTA_CAND_B = 672
HDR_B = 704
assert PROPUESTA_B + 96 + N_MAX * 32 <= REVOCA_B
assert APRUEBA_B + 96 + N_MAX * 32 + 256 <= RSA_B

(BASE, TAM, N, I, PROPUESTAS, ACC1, ACC2, ACC3,
 F_ID, F_RIESGO, F_ACTIVO, F_PRIV, F_DIAS, F_SES,
 ID_ANT, ACCION, MOTIVO, IDXQ, H, FNV_IN, FNV_PTR,
 FNV_LEN, FNV_I, TOKEN, FD, LEIDO, DEC_LEN, TMPV,
 MODO, EJECUTADAS, FNV_REC, CODIGO, OFF, POS,
 CAMPO, VAL, DIGITOS, NOM_LEN, NOM_FNV, PREV,
 BYTE, LIM_DIG, AVANCE, PROP_LEN) = range(44)
(NONCE_LO, NONCE_HI, EMITIDA, EXPIRA, AHORA,
 ESTADO_VAL, FNV_PROP, PEND_OK, AZAR_HECHO,
 TMP2, EST_OK, REV_OK) = range(44, 56)
FD_CANDADO = 56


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


def _verifica_rsa(p, sufijo, valido, invalido,
                  msg_off, mlen, sig_off,
                  sig_mas_prop=False):
    # Verifica firma RSA-2048/SHA-256 en signos
    # contra la publica fijada: mensaje en
    # arena[msg_off..+mlen), firma 256 B en
    # arena[sig_off (+PROP_LEN si sig_mas_prop)..).
    # Salta a valido/invalido. sufijo distingue la
    # emision de revocacion de la de aprobacion.
    viejos = {}
    for nombre in _SLOTS_RSA:
        viejos[nombre] = getattr(hf, nombre)
        setattr(hf, nombre, viejos[nombre] + 256)
    for nombre in _BUFFERS_RSA:
        viejos[nombre] = getattr(hf, nombre)
        setattr(hf, nombre, viejos[nombre] + RSA_B)
    try:
        p.n("MOV", 1, 0).const(7, msg_off)
        p.n("ADD", 1, 7).st(1, hf.MSG)
        if isinstance(mlen, tuple):
            p.copia_slot(hf.MLEN, mlen[1])
        else:
            p.pon(hf.MLEN, mlen)
        for i, b in enumerate(hf.PREFIJO_SHA256):
            p.pon(hf.I, i).const(1, b)
            p.st_byte_arena(1, hf.DIGEST_B + 64, hf.I)
        hf._sha256(p, sufijo)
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
        p.n("MOV", 1, 0).const(7, sig_off)
        p.n("ADD", 1, 7)
        if sig_mas_prop:
            p.ld(2, PROP_LEN).n("ADD", 1, 2)
        p.st(1, hf.SIGP)
        hf._parsea_be(p, hf.NP, hf.ARR_N, "n" + sufijo)
        hf._parsea_be(p, hf.SIGP, hf.ARR_SIG,
                      "sig" + sufijo)
        p.pon(hf.ESPERA, 0)
        p.ld_arr(1, hf.ARR_N, hf.ESPERA)
        p.const(7, 1).n("AND", 1, 7)
        p.n("JZ", 1, p.lab(invalido))
        p.pon(hf.I, hf.MIEMBROS - 1)
        p.ld_arr(1, hf.ARR_N, hf.I)
        p.const(7, 31).n("SHR", 1, 7)
        p.n("JZ", 1, p.lab(invalido))
        hf._cmp_llamada(p, hf.ARR_SIG, hf.ARR_N)
        p.ld(1, hf.CMP_RES).const(7, -1).n("CMP", 1, 7)
        p.salto("JNE", invalido)
        hf._modoexp_e_y_compara(p, sufijo, valido,
                                invalido)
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



def _lee_exacto(p, sufijo, ruta_b, buf_off, esperado,
                ok, malo, ausente):
    # Lee archivo confinado de largo exacto esperado
    # (int o ("slot", n)) a arena[buf_off..). Ausente (no
    # abre), malo (largo distinto, lectura corta o
    # cierre malo) y ok son etiquetas destino.
    if isinstance(esperado, tuple):
        p.copia_slot(TMP2, esperado[1])
    else:
        p.pon(TMP2, esperado)
    p.n("MOV", 4, 0).const(7, ruta_b).n("ADD", 4, 7)
    p.archivo_abre_leer(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", ausente)
    p.ld(4, FD).archivo_tamano(1, 4).st(1, LEIDO)
    p.cmp_slot(LEIDO, TMP2)
    p.salto("JNE", f"lee_{sufijo}_malo_cierra")
    p.pon(LEIDO, 0)
    p.etiqueta(f"lee_{sufijo}")
    p.cmp_slot(LEIDO, TMP2)
    p.salto("JAE", f"lee_{sufijo}_leido")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, buf_off).n("ADD", 5, 7)
    p.ld(7, LEIDO).n("ADD", 5, 7)
    p.ld(7, TMP2).ld(2, LEIDO).n("SUB", 7, 2)
    p.archivo_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", f"lee_{sufijo}_malo_cierra")
    p.salto("JEQ", f"lee_{sufijo}_malo_cierra")
    p.ld(2, LEIDO).n("ADD", 2, 1).st(2, LEIDO)
    p.jmp(f"lee_{sufijo}")
    p.etiqueta(f"lee_{sufijo}_leido")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", malo)
    p.jmp(ok)
    p.etiqueta(f"lee_{sufijo}_malo_cierra")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.jmp(malo)
    return p


def _escribe_exacto(p, sufijo, ruta_b, buf_off,
                    largo, ok, falla):
    # Escribe arena[buf_off..+largo) entero por
    # nombre confinado, sincroniza y cierra.
    if isinstance(largo, tuple):
        p.copia_slot(TMP2, largo[1])
    else:
        p.pon(TMP2, largo)
    p.n("MOV", 4, 0).const(7, ruta_b).n("ADD", 4, 7)
    p.archivo_abre_escribir(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", falla)
    p.pon(LEIDO, 0)
    p.etiqueta(f"esc_{sufijo}")
    p.cmp_slot(LEIDO, TMP2)
    p.salto("JAE", f"esc_{sufijo}_sync")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, buf_off).n("ADD", 5, 7)
    p.ld(7, LEIDO).n("ADD", 5, 7)
    p.ld(7, TMP2).ld(2, LEIDO).n("SUB", 7, 2)
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", f"esc_{sufijo}_falla_cierra")
    p.salto("JEQ", f"esc_{sufijo}_falla_cierra")
    p.ld(2, LEIDO).n("ADD", 2, 1).st(2, LEIDO)
    p.jmp(f"esc_{sufijo}")
    p.etiqueta(f"esc_{sufijo}_sync")
    p.ld(4, FD).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", f"esc_{sufijo}_falla_cierra")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", falla)
    p.jmp(ok)
    p.etiqueta(f"esc_{sufijo}_falla_cierra")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.jmp(falla)
    return p


def _arma_propuesta(p, sufijo):
    # Propuesta VOID-AI2 canonica en PROPUESTA_B
    # desde los slots; PROP_LEN ya calculado.
    p.pon(OFF, 0)
    for v in (MAGIA_PROPUESTA, 2):
        p.pon(TMPV, v)
        p.ld(7, OFF).ld(1, TMPV)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 7, 1, PROPUESTA_B))
        p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
    for slot in (N, PROPUESTAS, ACC1, ACC2, ACC3,
                 TOKEN, NONCE_LO, NONCE_HI,
                 EMITIDA, EXPIRA):
        p.ld(7, OFF).ld(1, slot)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 7, 1, PROPUESTA_B))
        p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
    p.pon(I, 0)
    p.etiqueta("ai2_arma_bucle" + sufijo)
    p.cmp_slot(I, PROPUESTAS)
    p.salto("JAE", "ai2_arma_lista" + sufijo)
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
    p.inc_slot(I).jmp("ai2_arma_bucle" + sufijo)
    p.etiqueta("ai2_arma_lista" + sufijo)
    return p


def _arma_estado(p, valor):
    # Registro VOID-AIE de 64 B en ESTADO_B con el
    # estado dado (0/1/2) y FNV de los 56 B previos.
    p.pon(OFF, 0)
    for v in (MAGIA_ESTADO, 2):
        p.pon(TMPV, v)
        p.ld(7, OFF).ld(1, TMPV)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 7, 1, ESTADO_B))
        p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
    for slot in (NONCE_LO, NONCE_HI, EXPIRA, TOKEN):
        p.ld(7, OFF).ld(1, slot)
        p.n("STORE64X", 1,
            voidc.pack_x(0, 7, 1, ESTADO_B))
        p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
    p.pon(TMPV, valor)
    p.ld(7, OFF).ld(1, TMPV)
    p.n("STORE64X", 1, voidc.pack_x(0, 7, 1, ESTADO_B))
    p.pon(H, FNV_BASE).pon(FNV_PTR, ESTADO_B)
    p.pon(FNV_LEN, 56)
    p.n("CALL", p.lab("fnv_bytes"))
    p.const(7, 56).ld(1, H)
    p.n("STORE64X", 1, voidc.pack_x(0, 7, 1, ESTADO_B))
    return p


def _emite_fresco(p):
    # Reto fresco: nonce 128 bits de AZAR, ventana
    # desde AHORA, propuesta y estado 0 escritos y
    # sincronizados, veto sin ejecutar. La
    # aprobacion/revocacion viejas ya no calzan.
    p.etiqueta("emite_fresco")
    p.pon(AZAR_HECHO, 0)
    p.etiqueta("fresco_azar")
    p.cmp_const(AZAR_HECHO, 16)
    p.salto("JAE", "fresco_azar_listo")
    p.n("MOV", 1, 0).const(7, NONCE_B).n("ADD", 1, 7)
    p.ld(2, AZAR_HECHO).n("ADD", 1, 2)
    p.const(2, 16).ld(7, AZAR_HECHO).n("SUB", 2, 7)
    p.azar(3, 1, 2)
    p.const(7, 0).n("CMP", 3, 7)
    p.salto("JL", "falla_azar")
    p.salto("JEQ", "falla_azar")
    p.ld(2, AZAR_HECHO).n("ADD", 2, 3).st(2, AZAR_HECHO)
    p.jmp("fresco_azar")
    p.etiqueta("fresco_azar_listo")
    p.const(7, 0)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, NONCE_B))
    p.st(1, NONCE_LO)
    p.const(7, 8)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, NONCE_B))
    p.st(1, NONCE_HI)
    p.ld(1, NONCE_LO).ld(2, NONCE_HI).n("OR", 1, 2)
    p.n("JZ", 1, p.lab("falla_azar"))
    p.copia_slot(EMITIDA, AHORA)
    p.ld(1, AHORA).const(7, hf.VENTANA_IAM_MS)
    p.n("ADD", 1, 7).st(1, EXPIRA)
    _arma_propuesta(p, "_fresco")
    _escribe_exacto(p, "fresco_prop", RUTA_PROP_B,
                    PROPUESTA_B, ("slot", PROP_LEN),
                    "fresco_prop_ok", "falla_propuesta")
    p.etiqueta("fresco_prop_ok")
    _arma_estado(p, 0)
    _escribe_exacto(p, "fresco_est", RUTA_EST_B,
                    ESTADO_B, 64,
                    "veto_listo", "falla_estado")
    return p


def _palabra_en(p, buf_off, desplazamiento, slot):
    p.const(7, desplazamiento)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, buf_off))
    return p.st(1, slot)


def _exige_palabra(p, buf_off, desplazamiento,
                   valor, destino):
    # Palabra u64 en arena[buf_off+desp) == valor
    # (constante o ("slot", n)) o salta a destino.
    _palabra_en(p, buf_off, desplazamiento, TMPV)
    if isinstance(valor, tuple):
        p.cmp_slot(TMPV, valor[1])
    else:
        p.cmp_const(TMPV, valor)
    return p.salto("JNE", destino)


def construye(llaves=None):
    # CSV/reglas/token como v93; compuerta efimera
    # v97: nonce, ventana, estado y revocacion.
    if llaves is None:
        llaves = LLAVES_EFIMERO
    p = R(declaraciones=list(llaves))
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, RUTA_APR_B, RUTA_APRUEBA)
    pon_bytes(p, RUTA_PROP_B, RUTA_PROPUESTA)
    pon_bytes(p, RUTA_REC_B, RUTA_RECIBO_EFIMERO)
    pon_bytes(p, RUTA_REV_B, RUTA_REVOCA)
    pon_bytes(p, RUTA_EST_B, RUTA_ESTADO)
    pon_bytes(p, RUTA_CAND_B, RUTA_CANDADO)
    pon_bytes(p, HDR_B, CABECERA)
    p.pon(N, 0).pon(PROPUESTAS, 0).pon(ACC1, 0)
    p.pon(ACC2, 0).pon(ACC3, 0).pon(ID_ANT, 0)
    p.pon(EJECUTADAS, 0).pon(FNV_REC, 0).pon(TOKEN, 0)
    p.pon(PROP_LEN, 0).pon(NONCE_LO, 0).pon(NONCE_HI, 0)
    p.pon(EMITIDA, 0).pon(EXPIRA, 0).pon(AHORA, 0)

    # v129: candado antes de leer nada. ABRE_AGREGAR
    # crea sin truncar; CANDADO bloquea hasta que
    # el retenedor salga (o muera, kill -9 incluido)
    # y el fd queda abierto todo el proceso: nunca
    # se cierra en el grafo, lo suelta el kernel al
    # salir. Falla = 0 4008 exit 9 fail-closed sin
    # tocar recibo/estado/propuesta.
    p.n("MOV", 4, 0).const(7, RUTA_CAND_B).n("ADD", 4, 7)
    p.archivo_abre_agregar(1, 4).st(1, FD_CANDADO)
    p.cmp_const(FD_CANDADO, 0).salto("JL", "falla_candado")
    p.ld(4, FD_CANDADO).archivo_candado(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", "falla_candado")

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

    # Reloj monotonico y largo de propuesta v2.
    p.tiempo_ahora(1).st(1, AHORA)
    p.cmp_const(AHORA, 1).salto("JB", "falla_azar")
    p.ld(1, PROPUESTAS).const(7, 32).n("MUL", 1, 7)
    p.const(7, 96).n("ADD", 1, 7).st(1, PROP_LEN)

    # Reto pendiente: tiene que ser la propuesta
    # exacta de este contenido, vigente. Ausente,
    # torcido, de otro contenido o vencido emite
    # reto fresco y veta (la aprobacion vieja, de
    # otro nonce, ya no calza nunca mas).
    _lee_exacto(p, "pend", RUTA_PROP_B, APRUEBA_B,
                ("slot", PROP_LEN), "pend_leida",
                "emite_fresco", "emite_fresco")
    p.etiqueta("pend_leida")
    for desp, valor in ((0, MAGIA_PROPUESTA), (8, 2),
                        (16, ("slot", N)), (24, ("slot", PROPUESTAS)),
                        (32, ("slot", ACC1)), (40, ("slot", ACC2)),
                        (48, ("slot", ACC3)), (56, ("slot", TOKEN))):
        _exige_palabra(p, APRUEBA_B, desp, valor,
                       "emite_fresco")
    _palabra_en(p, APRUEBA_B, 64, NONCE_LO)
    _palabra_en(p, APRUEBA_B, 72, NONCE_HI)
    _palabra_en(p, APRUEBA_B, 80, EMITIDA)
    _palabra_en(p, APRUEBA_B, 88, EXPIRA)
    p.ld(1, NONCE_LO).ld(2, NONCE_HI).n("OR", 1, 2)
    p.n("JZ", 1, p.lab("emite_fresco"))
    p.cmp_const(EMITIDA, 1).salto("JB", "emite_fresco")
    p.cmp_slot(EMITIDA, EXPIRA)
    p.salto("JAE", "emite_fresco")
    p.ld(1, EXPIRA).ld(2, EMITIDA).n("SUB", 1, 2)
    p.st(1, TMPV)
    p.cmp_const(TMPV, hf.VENTANA_IAM_MS)
    p.salto("JNE", "emite_fresco")
    # Registros del pendiente == registros del CSV.
    p.pon(OFF, 0)
    p.etiqueta("pend_reg")
    p.ld(1, PROP_LEN).const(7, 96).n("SUB", 1, 7)
    p.st(1, TMPV)
    p.cmp_slot(OFF, TMPV).salto("JAE", "pend_reg_ok")
    p.ld(7, OFF)
    p.n("LOAD64X", 1,
        voidc.pack_x(0, 7, 1, APRUEBA_B + 96))
    p.st(1, TMPV)
    p.ld(7, OFF)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, PROP_B))
    p.st(1, TMP2)
    p.cmp_slot(TMPV, TMP2).salto("JNE", "emite_fresco")
    p.ld(1, OFF).const(7, 8).n("ADD", 1, 7).st(1, OFF)
    p.jmp("pend_reg")
    p.etiqueta("pend_reg_ok")
    # Vigencia: fuera de [emitida, expira] rota.
    p.cmp_slot(AHORA, EMITIDA)
    p.salto("JB", "emite_fresco")
    p.cmp_slot(EXPIRA, AHORA)
    p.salto("JB", "emite_fresco")
    _arma_propuesta(p, "_pend")
    p.pon(H, FNV_BASE).pon(FNV_PTR, PROPUESTA_B)
    p.copia_slot(FNV_LEN, PROP_LEN)
    p.n("CALL", p.lab("fnv_bytes"))
    p.copia_slot(FNV_PROP, H)

    # Estado anti-replay: solo estado 0 exacto que
    # calza con el pendiente deja seguir. Ausente,
    # torcido, de otro nonce o 1/2 (consumida o
    # revocada) rota a reto fresco y veta: borrar
    # el estado no resucita la aprobacion, la mata.
    _lee_exacto(p, "est", RUTA_EST_B, ESTADO_B, 64,
                "est_leido", "emite_fresco",
                "emite_fresco")
    p.etiqueta("est_leido")
    for desp, valor in ((0, MAGIA_ESTADO), (8, 2),
                        (16, ("slot", NONCE_LO)), (24, ("slot", NONCE_HI)),
                        (32, ("slot", EXPIRA)), (40, ("slot", TOKEN)),
                        (48, 0)):
        _exige_palabra(p, ESTADO_B, desp, valor,
                       "emite_fresco")
    p.pon(H, FNV_BASE).pon(FNV_PTR, ESTADO_B)
    p.pon(FNV_LEN, 56)
    p.n("CALL", p.lab("fnv_bytes"))
    _palabra_en(p, ESTADO_B, 56, TMPV)
    p.cmp_slot(H, TMPV).salto("JNE", "emite_fresco")

    # Revocacion: presente pero no exacta del
    # pendiente con firma valida veta sin ejecutar
    # ni rotar (fail-closed; quitar la basura
    # restaura). Valida graba estado 2 y veta sin
    # rotar: la siguiente corrida rota por estado.
    _lee_exacto(p, "rev", RUTA_REV_B, REVOCA_B, 320,
                "rev_leida", "veto", "aprueba_ini")
    p.etiqueta("rev_leida")
    for desp, valor in ((0, MAGIA_REVOCA), (8, 2),
                        (16, ("slot", NONCE_LO)), (24, ("slot", NONCE_HI)),
                        (32, ("slot", EMITIDA)), (40, ("slot", EXPIRA)),
                        (48, ("slot", TOKEN)), (56, ("slot", FNV_PROP))):
        _exige_palabra(p, REVOCA_B, desp, valor,
                       "veto")
    _verifica_rsa(p, "_rev", "rev_valido", "veto",
                  REVOCA_B, 64, REVOCA_B + 64)
    p.etiqueta("rev_valido")
    _arma_estado(p, 2)
    _escribe_exacto(p, "rev_est", RUTA_EST_B,
                    ESTADO_B, 64,
                    "veto", "falla_estado")

    # Aprobacion: propuesta exacta pendiente +
    # firma RSA del aprobador. Ausente, largo
    # distinto, propuesta distinta (otro nonce,
    # otra ventana, otro contenido) o firma que
    # no calza con la publica fijada: veto con el
    # pendiente intacto, recibo intacto.
    p.etiqueta("aprueba_ini")
    p.ld(1, PROP_LEN).const(7, 256).n("ADD", 1, 7)
    p.st(1, TMPV)
    _lee_exacto(p, "apr", RUTA_APR_B, APRUEBA_B,
                ("slot", TMPV), "apr_leida", "veto", "veto")
    p.etiqueta("apr_leida")
    p.pon(I, 0)
    p.etiqueta("apr_cmp")
    p.cmp_slot(I, PROP_LEN).salto("JAE", "apr_rsa")
    p.ld(7, I)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, APRUEBA_B))
    p.st(1, TMPV)
    p.ld(7, I)
    p.n("LOAD64X", 1,
        voidc.pack_x(0, 7, 1, PROPUESTA_B))
    p.st(1, OFF)
    p.cmp_slot(TMPV, OFF).salto("JNE", "veto")
    p.ld(1, I).const(7, 8).n("ADD", 1, 7).st(1, I)
    p.jmp("apr_cmp")
    p.etiqueta("apr_rsa")
    _verifica_rsa(p, "_apr", "valido", "veto",
                  PROPUESTA_B, ("slot", PROP_LEN), APRUEBA_B,
                  sig_mas_prop=True)
    # Ejecucion simulada: consume (estado 1) y
    # recibo VOID-IAC en el cwd, solo tras firma
    # valida y vigente. Nada real se toca.
    p.etiqueta("valido")
    # Consumir antes de ejecutar: estado 1 escrito
    # y sincronizado primero. Si el recibo falla
    # despues, la aprobacion ya se quemo.
    _arma_estado(p, 1)
    _escribe_exacto(p, "consume_est", RUTA_EST_B,
                    ESTADO_B, 64,
                    "consume_ok", "falla_estado")
    p.etiqueta("consume_ok")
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

    # Veto: reescribe la propuesta pendiente
    # exacta (idempotente, mismo nonce), recibo
    # intacto, ejecutadas=0, exit 7. Si no se puede
    # escribir: 0 4005 exit 9. veto_listo es el
    # veto tras emitir reto fresco (ya escrito).
    p.etiqueta("veto")
    _escribe_exacto(p, "veto_prop", RUTA_PROP_B,
                    PROPUESTA_B, ("slot", PROP_LEN),
                    "veto_listo", "falla_propuesta")
    p.etiqueta("veto_listo")
    p.pon(MODO, 7).pon(EJECUTADAS, 0).pon(FNV_REC, 0)
    p.jmp("imprime")
    _emite_fresco(p)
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
    for slot in (TOKEN, EJECUTADAS, FNV_REC,
                 NONCE_LO, NONCE_HI, EMITIDA, EXPIRA):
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
            ("falla_propuesta", ERR_PROPUESTA),
            ("falla_azar", ERR_AZAR_RELOJ),
            ("falla_estado", ERR_ESTADO),
            ("falla_candado", ERR_CANDADO)):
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




# Oraculo Python v97: propuesta efimera, estado y
# salida esperada, pa' verificar sin confiar en
# signos. La firma/revocacion viven en hace_firma.
def propuesta2_de(registros, nonce_lo, nonce_hi,
                  emitida):
    a = analiza(registros)
    palabras = [MAGIA_PROPUESTA, 2, a["n"],
                len(a["propuestas"])] + a["acc"] + \
        [a["token"], nonce_lo, nonce_hi, emitida,
         emitida + hf.VENTANA_IAM_MS]
    for x in a["propuestas"]:
        palabras += list(x)
    propuesta = struct.pack(
        f"<{len(palabras)}Q", *palabras)
    assert hf.propuesta2_iam_valida(propuesta)
    return propuesta


def salida_esperada_efimero(registros, aprobado,
                            propuesta):
    from hace_iam_csv import salida_esperada
    palabras = [int.from_bytes(propuesta[i:i + 8],
                               "little")
                for i in range(64, 96, 8)]
    return salida_esperada(registros, aprobado) + \
        palabras


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "iam-efimero.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"iam-efimero.signos: "
          f"{len(prog.nodes) + 1} nodos")
