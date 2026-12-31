#!/usr/bin/env python3
# void v113 aprobacion GPU efimera anti-replay en
# signos, sin op nuevo: eco/gpu-lanza-efimero
# sucede a gpu-lanza-firmado v112 (intacto pa'
# regresion) con la misma especificacion VOID-GPU
# de argv[1], misma validacion 5001/5002, mismo
# grid, pero la aprobacion firmada ya no se puede
# repetir ni usar fuera de ventana, como IAM v97:
#
# Propuesta VOID-GL2 (104 B, u64 LE): [magia, 2,
# op, n, bloque, grid, a, huella_spec, nonce_lo,
# nonce_hi, emitida_ms, expira_ms, fnv(96 B
# previos)]. El nonce es 128 bits de AZAR
# (getrandom, llave azar) y la ventana es exacta
# 300000 ms de reloj monotonico (TIEMPO AHORA,
# llave tiempo): emitida al emitir el reto en
# veto, expira=emitida+300000. eco/aprueba-gpu-
# efimero no firma vencida ni futura y la
# compuerta tampoco aprueba fuera de ventana
# aunque la firma sea valida.
#
# Estado en el cwd (archivo.leer/escribir):
# gpu-efimero-propuesta.bin es el reto pendiente,
# gpu-efimero-aprueba.bin la propuesta + firma
# RSA-2048/SHA-256 del aprobador (publica fijada
# en el grafo, verificacion entera en signos),
# gpu-efimero-revoca.bin el registro VOID-GLR
# firmado por eco/revoca-gpu-efimero ligado a
# nonce/ventana/huella_spec/huella de la
# propuesta, y gpu-efimero-estado.bin el registro
# VOID-GLE de 64 B [magia, 2, nonce_lo, nonce_hi,
# expira, huella_spec, estado, fnv] con estado
# 0 pendiente, 1 consumida, 2 revocada.
#
# Maquina exacta por corrida: propuesta pendiente
# ausente/torcida/de otra spec o vencida emite
# reto fresco (nonce y ventana nuevos), estado 0,
# veto exit 7, kernel.lanza intacto; la aprobacion
# vieja ya no calza. Estado 1/2 que calza con el
# pendiente veta y rota a reto fresco (replay de
# la misma aprobacion muere). Revocacion presente:
# si es VOID-GLR exacto del pendiente con firma
# valida, graba estado 2 y veta sin rotar (borrar
# el archivo de revocacion despues no resucita la
# aprobacion: la siguiente corrida ve estado 2 y
# rota); si es basura, de otra propuesta o de
# otra llave, veta sin aprobar ni rotar
# (fail-closed). Aprobacion valida y vigente sin
# revocacion: graba estado 1 consumida y
# sincroniza ANTES de escribir kernel.lanza; si
# kernel.lanza falla, la aprobacion ya se quemo
# (fail-closed, reto nuevo en la siguiente
# corrida). Sin aprobacion valida: veto, propuesta
# pendiente intacta byte a byte (no rota el nonce
# en cada veto, pa' que el aprobador firme sin
# carrera).
#
# Llaves minimo privilegio: disco.leer (spec
# argv[1]), archivo.leer (pendiente/aprobacion/
# revocacion/estado confinados), archivo.escribir
# (propuesta/estado/kernel.lanza), humano.aprueba,
# azar (nonce), tiempo (ventana) y prohibicion
# SIN_RED_ENVIAR; sin red, hilos ni
# disco.escribir, y ya sin SIN_AZAR (el nonce lo
# exige). Sin llave con efecto no compila en x86
# ni ARM gen0/gen1; SIN_DISCO y SIN_AZAR tambien
# prohiben. Salida PRINT como v112 mas nonce_lo,
# nonce_hi, emitida, expira al final. Error
# 0 <codigo> exit 9: 5001 cabecera, 5002 spec,
# 5003 salida, 5004 propuesta, 5005 estado,
# 5006 azar/reloj, 5007 candado. Candado
# multiproceso (S-20, patron iam-efimero v129):
# antes de leer pendiente/estado/revocacion/
# aprobacion abre gpu-efimero-candado.bin con
# ABRE_AGREGAR y toma CANDADO (flock LOCK_EX
# bloqueante) retenido hasta salir; falla es
# 0 5007 exit 9 sin tocar nada. Asi N procesos en
# el mismo cwd se serializan y la misma
# aprobacion ejecuta exactamente una vez.
# Advisory: quien no toma el candado lo salta.
# La ventana se revalida tras verificar la firma
# y antes de consumir (S-28): si cruzo expira,
# rota a reto fresco y veta sin recibo. Recibo
# firmado VOID-GLF de 424 B (S-20): cabecera de
# spec + propuesta + firma RSA del aprobador;
# la compuerta no tiene privada y no firma de
# nuevo, incrusta la aprobacion verificada. Sin
# la privada no se fabrica; el consumidor debe
# verificarlo con recibo_firmado_valido().
# Honesto: sigue sin haber GPU
# ni driver, nada se lanza de verdad; el estado
# vive en archivos del cwd y restaurar una foto
# vieja del cwd entero (pendiente+estado+
# aprobacion) resucita el replay, y borrar la
# revocacion antes de que la compuerta la vea la
# pierde. Sin contador confiable no hay mas.
# Reloj monotonico: reiniciar la maquina cambia
# la base y la ventana vieja se trata como
# vencida/futura y rota, no se extiende.
# Sin emojis.
import os, struct, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_firma as hf
import hace_gpu as hg
import hace_gpu_lanza as gl
import hace_gpu_firmado as gf
from hace_gpu import pon_bytes

MAGIA = hg.MAGIA
VERSION = hg.VERSION
N_MAX = hg.N_MAX
MAGIA_RECIBO = gl.MAGIA_RECIBO
RECIBO_LEN = gl.RECIBO_LEN
MAGIA_PROPUESTA = int.from_bytes(
    hf.MAGIA_PROP2_GPU, "little")
PROPUESTA_LEN = hf.PROPUESTA2_GPU
APROBACION_LEN = PROPUESTA_LEN + 256
MAGIA_REVOCA = int.from_bytes(
    hf.MAGIA_REVOCA_GPU, "little")
REVOCA_LEN = hf.REVOCA_GPU + 256
MAGIA_ESTADO = int.from_bytes(
    hf.MAGIA_ESTADO_GPU, "little")
ESTADO_LEN = hf.ESTADO_GPU
RUTA_PROPUESTA = b"gpu-efimero-propuesta.bin\x00"
RUTA_APRUEBA = b"gpu-efimero-aprueba.bin\x00"
RUTA_REVOCA = b"gpu-efimero-revoca.bin\x00"
RUTA_ESTADO = b"gpu-efimero-estado.bin\x00"
RUTA_RECIBO = b"kernel.lanza\x00"
RUTA_CANDADO = b"gpu-efimero-candado.bin\x00"
# Recibo firmado (S-20): la compuerta no tiene
# privada, asi que no firma de nuevo; incrusta la
# aprobacion entera (propuesta VOID-GL2 ligada a
# nonce/ventana/spec + firma RSA del aprobador)
# tras la cabecera de spec. VOID-GLF de 424 B:
# [magia, 1, op, n, bloque, grid, a, huella]
# + propuesta 104 B + firma 256 B. Sin la privada
# del aprobador no se fabrica; el consumidor debe
# verificarlo con recibo_firmado_valido() (o
# equivalente) contra la publica fijada y la
# ventana, no confiar en la magia/FNV.
MAGIA_RECIBO_FIRMADO = int.from_bytes(
    b"VOID-GLF", "little")
RECIBO_CABECERA_LEN = 64
RECIBO_FIRMADO_LEN = RECIBO_CABECERA_LEN + APROBACION_LEN
ERR_CABECERA = hg.ERR_CABECERA
ERR_SPEC = hg.ERR_SPEC
ERR_SALIDA = hg.ERR_SALIDA
ERR_PROPUESTA = 5004
ERR_ESTADO = 5005
ERR_AZAR_RELOJ = 5006
ERR_CANDADO = 5007
FNV_BASE = hg.FNV_BASE
FNV_PRIMO = hg.FNV_PRIMO
U64 = hg.U64
LLAVES = ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
          "LLAVE_ARCHIVO_ESCRIBIR", "HUMANO_APRUEBA",
          "SIN_RED_ENVIAR", "LLAVE_AZAR",
          "LLAVE_TIEMPO"]

# Arena: slots 0..28 y rutas en 512..703 como
# v112, propuesta canonica en 4096, recibo GL1 en
# 8192, pendiente leida en 12288, aprobacion en
# 16384 (360 B), revocacion en 20480 (328 B),
# estado en 24576 (64 B), nonce en 25088 y
# workspace RSA en 32768 (slots de hace_firma
# reubicados +256, buffers +RSA_B, como v112).
ARENA_TAM = 65536
RUTA_PROP_B = 512
RUTA_APR_B = 544
RUTA_REV_B = 576
RUTA_EST_B = 608
RUTA_REC_B = 640
RUTA_CAND_B = 672
PROPUESTA_B = 4096
RECIBO_B = 8192
PEND_B = 12288
APRUEBA_B = 16384
REVOCA_B = 20480
ESTADO_B = 24576
NONCE_B = 25088
RSA_B = gf.RSA_B
assert RSA_B + 16384 <= ARENA_TAM

(BASE, TAM, OP, N, BLOQUE, A, GRID, HUELLA, FD,
 LEIDO, DEC_LEN, TMPV, I, H, OFF, ESCRITO, CODIGO,
 MODO, FNV_REC, REC_LEN, VAL, NONCE_LO, NONCE_HI,
 EMITIDA, EXPIRA, AHORA, FNV_PROP, TMP2,
 AZAR_HECHO) = range(29)
# Slot 32 (bytes 256..263): libre en v1/v2/v3
# (slots 0..31, rutas desde 512, RSA desde 2048).
FD_CANDADO = 32


class R(hf.P):
    def inc_slot(self, slot):
        return self.inc(slot)

    def cmp_const(self, slot, v):
        return self.ld(1, slot).const(7, v).n("CMP", 1, 7)

    def cmp_slot(self, a, b):
        return self.ld(1, a).ld(2, b).n("CMP", 1, 2)


def _verifica_rsa(p, sufijo, valido, invalido,
                  msg_off, mlen, sig_off):
    # Verifica firma RSA-2048/SHA-256 en signos
    # contra la publica fijada: mensaje en
    # arena[msg_off..+mlen), firma 256 B en
    # arena[sig_off..). Salta a valido/invalido.
    # sufijo distingue la emision de revocacion de
    # la de aprobacion (patron v97).
    def emite(p):
        p.n("MOV", 1, 0).const(7, msg_off)
        p.n("ADD", 1, 7).st(1, hf.MSG)
        p.pon(hf.MLEN, mlen)
        for i, b in enumerate(hf.PREFIJO_SHA256):
            p.pon(hf.I, i).const(1, b)
            p.st_byte_arena(1, hf.DIGEST_B + 64, hf.I)
        hf._sha256(p, sufijo)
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
        p.n("ADD", 1, 7).st(1, hf.SIGP)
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
        return p
    return gf._reubica(emite, p)


def _lee_exacto(p, sufijo, ruta_b, buf_off, esperado,
                ok, malo, ausente):
    # Lee archivo confinado de largo exacto a
    # arena[buf_off..). Ausente (no abre), malo
    # (largo distinto o lectura corta) y ok son
    # etiquetas destino (patron v97).
    p.n("MOV", 4, 0).const(7, ruta_b).n("ADD", 4, 7)
    p.archivo_abre_leer(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", ausente)
    p.ld(4, FD).archivo_tamano(1, 4).st(1, LEIDO)
    p.cmp_const(LEIDO, esperado)
    p.salto("JNE", f"lee_{sufijo}_malo_cierra")
    p.pon(LEIDO, 0)
    p.etiqueta(f"lee_{sufijo}")
    p.cmp_const(LEIDO, esperado)
    p.salto("JAE", f"lee_{sufijo}_leido")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, buf_off).n("ADD", 5, 7)
    p.ld(7, LEIDO).n("ADD", 5, 7)
    p.const(7, esperado).ld(2, LEIDO).n("SUB", 7, 2)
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
    # nombre confinado, parciales en bucle,
    # sincroniza y cierra. Salta a ok o falla.
    p.n("MOV", 4, 0).const(7, ruta_b).n("ADD", 4, 7)
    p.archivo_abre_escribir(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", falla)
    p.pon(ESCRITO, 0)
    p.etiqueta(f"esc_{sufijo}")
    p.cmp_const(ESCRITO, largo)
    p.salto("JAE", f"esc_{sufijo}_sync")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, buf_off).n("ADD", 5, 7)
    p.ld(7, ESCRITO).n("ADD", 5, 7)
    p.const(7, largo).ld(2, ESCRITO).n("SUB", 7, 2)
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", f"esc_{sufijo}_falla_cierra")
    p.salto("JEQ", f"esc_{sufijo}_falla_cierra")
    p.ld(2, ESCRITO).n("ADD", 2, 1).st(2, ESCRITO)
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


def _fnv_arena(p, sufijo, buf_off, largo, destino):
    # destino = FNV-1a64 de arena[buf_off..+largo).
    p.pon(H, FNV_BASE).pon(I, 0)
    p.etiqueta("fnv_" + sufijo)
    p.cmp_const(I, largo).salto("JAE", "fnv_fin_" + sufijo)
    p.ld(7, I)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, buf_off))
    p.ld(2, H).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, H)
    p.inc_slot(I).jmp("fnv_" + sufijo)
    p.etiqueta("fnv_fin_" + sufijo)
    p.copia_slot(destino, H)
    return p


def _arma_propuesta(p, sufijo):
    # Propuesta canonica VOID-GL2 en PROPUESTA_B
    # desde los slots, con su FNV final.
    for idx, v in enumerate((MAGIA_PROPUESTA, 2)):
        p.const(1, v)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, PROPUESTA_B + idx * 8))
    for idx, slot in enumerate(
            (OP, N, BLOQUE, GRID, A, HUELLA,
             NONCE_LO, NONCE_HI, EMITIDA, EXPIRA),
            start=2):
        p.ld(1, slot)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, PROPUESTA_B + idx * 8))
    _fnv_arena(p, "prop"+sufijo, PROPUESTA_B, 96, TMPV)
    p.ld(1, TMPV)
    p.n("STORE64X", 1,
        voidc.pack_x(0, 6, 1, PROPUESTA_B + 96))
    _fnv_arena(p, "prop_entera"+sufijo, PROPUESTA_B,
               PROPUESTA_LEN, FNV_PROP)
    return p


def _arma_estado(p, valor):
    # Registro VOID-GLE de 64 B en ESTADO_B con el
    # estado dado (0/1/2) y FNV de los 56 B previos.
    for idx, v in enumerate((MAGIA_ESTADO, 2)):
        p.const(1, v)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, ESTADO_B + idx * 8))
    for idx, slot in enumerate(
            (NONCE_LO, NONCE_HI, EXPIRA, HUELLA),
            start=2):
        p.ld(1, slot)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, ESTADO_B + idx * 8))
    p.const(1, valor)
    p.n("STORE64X", 1,
        voidc.pack_x(0, 6, 1, ESTADO_B + 48))
    _fnv_arena(p, f"estado{valor}", ESTADO_B, 56, TMPV)
    p.ld(1, TMPV)
    p.n("STORE64X", 1,
        voidc.pack_x(0, 6, 1, ESTADO_B + 56))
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


def _toma_candado(p, ruta_cand_b):
    # S-20: flock multiproceso como iam-efimero
    # v129. ABRE_AGREGAR crea sin truncar, CANDADO
    # (flock LOCK_EX bloqueante, llave
    # archivo.escribir) se retiene hasta salir; el
    # kernel lo suelta al salir o kill -9. Falla =
    # falla_candado (5007) fail-closed sin tocar
    # pendiente/estado/recibo. Advisory: un proceso
    # que no toma el candado puede saltarlo.
    p.n("MOV", 4, 0).const(7, ruta_cand_b).n("ADD", 4, 7)
    p.archivo_abre_agregar(1, 4).st(1, FD_CANDADO)
    p.cmp_const(FD_CANDADO, 0).salto("JL", "falla_candado")
    p.ld(4, FD_CANDADO).archivo_candado(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", "falla_candado")
    return p


def _revalida_ventana(p):
    # S-28: la verificacion RSA tarda; revalidar la
    # ventana justo antes de consumir. Si cruzo
    # expira (o el reloj va antes de emitida), rota
    # a reto fresco con AHORA nuevo y veta sin
    # consumir ni escribir recibo.
    p.tiempo_ahora(1).st(1, AHORA)
    p.cmp_const(AHORA, 1).salto("JB", "falla_azar")
    p.cmp_slot(AHORA, EMITIDA)
    p.salto("JB", "emite_fresco")
    p.cmp_slot(EXPIRA, AHORA)
    p.salto("JB", "emite_fresco")
    return p


def _arma_recibo_firmado(p, cabecera_len,
                         propuesta_len,
                         aprobacion_len):
    # Copia la aprobacion entera (propuesta+firma,
    # ya comparada con la canonica y verificada)
    # tras la cabecera del recibo en RECIBO_B y deja
    # en FNV_REC el FNV de cabecera+propuesta (lo
    # que se imprime; la firma va tras eso).
    p.pon(I, 0)
    p.etiqueta("rec_firmado_cmp")
    p.cmp_const(I, aprobacion_len)
    p.salto("JAE", "rec_firmado_fnv")
    p.ld(7, I)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, APRUEBA_B))
    p.st(1, TMPV)
    p.ld(1, TMPV)
    p.ld(7, I)
    p.n("STORE64X", 1, voidc.pack_x(
        0, 7, 1, RECIBO_B + cabecera_len))
    p.ld(1, I).const(7, 8).n("ADD", 1, 7).st(1, I)
    p.jmp("rec_firmado_cmp")
    p.etiqueta("rec_firmado_fnv")
    _fnv_arena(p, "rec_firmado", RECIBO_B,
               cabecera_len + propuesta_len, FNV_REC)
    return p


def _emite_fresco(p):
    # Reto fresco: nonce 128 bits de AZAR, ventana
    # desde AHORA, propuesta y estado 0 escritos y
    # sincronizados, veto sin aprobar. La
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
    _palabra_en(p, NONCE_B, 0, NONCE_LO)
    _palabra_en(p, NONCE_B, 8, NONCE_HI)
    p.ld(1, NONCE_LO).ld(2, NONCE_HI).n("OR", 1, 2)
    p.n("JZ", 1, p.lab("falla_azar"))
    p.copia_slot(EMITIDA, AHORA)
    p.ld(1, AHORA).const(7, hf.VENTANA_IAM_MS)
    p.n("ADD", 1, 7).st(1, EXPIRA)
    _arma_propuesta(p, "_fresco")
    _escribe_exacto(p, "fresco_prop", RUTA_PROP_B,
                    PROPUESTA_B, PROPUESTA_LEN,
                    "fresco_prop_ok", "falla_propuesta")
    p.etiqueta("fresco_prop_ok")
    _arma_estado(p, 0)
    _escribe_exacto(p, "fresco_est", RUTA_EST_B,
                    ESTADO_B, ESTADO_LEN,
                    "veto_listo", "falla_estado")
    return p


def construye(llaves=None):
    if llaves is None:
        llaves = LLAVES
    p = R(declaraciones=list(llaves))
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, RUTA_PROP_B, RUTA_PROPUESTA)
    pon_bytes(p, RUTA_APR_B, RUTA_APRUEBA)
    pon_bytes(p, RUTA_REV_B, RUTA_REVOCA)
    pon_bytes(p, RUTA_EST_B, RUTA_ESTADO)
    pon_bytes(p, RUTA_REC_B, RUTA_RECIBO)
    pon_bytes(p, RUTA_CAND_B, RUTA_CANDADO)
    p.pon(MODO, 0).pon(FNV_REC, 0).pon(REC_LEN, 0)

    # Spec argv[1] con disco.leer, validacion
    # identica a gpu-ptx v100 / gpu-lanza v111.
    p.n("READFILE", 3, 4).st(3, BASE).st(4, TAM)
    p.cmp_const(TAM, 56).salto("JNE", "falla_cabecera")
    for desp, esperado in ((0, MAGIA), (8, VERSION),
                           (48, 0)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, TMPV)
        p.cmp_const(TMPV, esperado)
        p.salto("JNE", "falla_cabecera")
    for desp, slot in ((16, OP), (24, N),
                       (32, BLOQUE), (40, A)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, slot)
    p.cmp_const(OP, 1).salto("JB", "falla_spec")
    p.cmp_const(OP, 5).salto("JAE", "falla_spec")
    p.cmp_const(N, 1).salto("JB", "falla_spec")
    p.cmp_const(N, N_MAX + 1).salto("JAE", "falla_spec")
    p.cmp_const(BLOQUE, 32).salto("JB", "falla_spec")
    p.cmp_const(BLOQUE, 1025).salto("JAE", "falla_spec")
    p.ld(1, BLOQUE).const(7, 1).n("SUB", 1, 7)
    p.ld(2, BLOQUE).n("AND", 1, 2).st(1, TMPV)
    p.cmp_const(TMPV, 0).salto("JNE", "falla_spec")
    p.cmp_const(A, 0x80000000).salto("JB", "a_ok")
    p.cmp_const(A, 0xFFFFFFFF80000000)
    p.salto("JB", "falla_spec")
    p.etiqueta("a_ok")
    p.cmp_const(OP, 2).salto("JEQ", "a_exige")
    p.cmp_const(OP, 4).salto("JEQ", "a_exige")
    p.cmp_const(A, 0).salto("JNE", "falla_spec")
    p.jmp("spec_ok")
    p.etiqueta("a_exige")
    p.cmp_const(A, 0).salto("JEQ", "falla_spec")
    p.etiqueta("spec_ok")

    # grid y huella de la spec exacta, como v111.
    p.ld(1, N).ld(2, BLOQUE).n("ADD", 1, 2)
    p.const(7, 1).n("SUB", 1, 7)
    p.ld(2, BLOQUE).n("DIV", 1, 2).st(1, GRID)
    p.pon(H, FNV_BASE).pon(I, 0)
    p.etiqueta("huella_bucle")
    p.cmp_const(I, 56).salto("JAE", "huella_fin")
    p.ld(5, BASE).ld(7, I).n("ADD", 5, 7)
    p.n("LOAD8", 1, 5)
    p.ld(2, H).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, H)
    p.inc_slot(I).jmp("huella_bucle")
    p.etiqueta("huella_fin")
    p.copia_slot(HUELLA, H)

    # Cabecera del recibo firmado VOID-GLF en
    # arena: es kernel.lanza, solo se escribe tras
    # consumir la aprobacion (propuesta+firma se
    # copian en valido, ver _arma_recibo_firmado).
    for idx, v in enumerate(
            (MAGIA_RECIBO_FIRMADO, VERSION)):
        p.const(1, v)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, RECIBO_B + idx * 8))
    for idx, slot in enumerate(
            (OP, N, BLOQUE, GRID, A, HUELLA), start=2):
        p.ld(1, slot)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, RECIBO_B + idx * 8))
    # Candado antes de leer pendiente/estado/
    # revocacion/aprobacion: toda la maquina de
    # estado corre serializada entre procesos del
    # mismo cwd (S-20).
    _toma_candado(p, RUTA_CAND_B)

    # Reloj monotonico pa' la ventana.
    p.tiempo_ahora(1).st(1, AHORA)
    p.cmp_const(AHORA, 1).salto("JB", "falla_azar")

    # Reto pendiente: tiene que ser la propuesta
    # exacta de esta spec, vigente. Ausente,
    # torcido, de otra spec o vencido emite reto
    # fresco y veta (la aprobacion vieja, de otro
    # nonce, ya no calza nunca mas).
    _lee_exacto(p, "pend", RUTA_PROP_B, PEND_B,
                PROPUESTA_LEN, "pend_leida",
                "emite_fresco", "emite_fresco")
    p.etiqueta("pend_leida")
    for desp, valor in (
            (0, MAGIA_PROPUESTA), (8, 2),
            (16, ("slot", OP)), (24, ("slot", N)),
            (32, ("slot", BLOQUE)),
            (40, ("slot", GRID)), (48, ("slot", A)),
            (56, ("slot", HUELLA))):
        _exige_palabra(p, PEND_B, desp, valor,
                       "emite_fresco")
    _palabra_en(p, PEND_B, 64, NONCE_LO)
    _palabra_en(p, PEND_B, 72, NONCE_HI)
    _palabra_en(p, PEND_B, 80, EMITIDA)
    _palabra_en(p, PEND_B, 88, EXPIRA)
    p.ld(1, NONCE_LO).ld(2, NONCE_HI).n("OR", 1, 2)
    p.n("JZ", 1, p.lab("emite_fresco"))
    p.cmp_const(EMITIDA, 1).salto("JB", "emite_fresco")
    p.cmp_slot(EMITIDA, EXPIRA)
    p.salto("JAE", "emite_fresco")
    p.ld(1, EXPIRA).ld(2, EMITIDA).n("SUB", 1, 2)
    p.st(1, TMPV)
    p.cmp_const(TMPV, hf.VENTANA_IAM_MS)
    p.salto("JNE", "emite_fresco")
    _fnv_arena(p, "pend", PEND_B, 96, TMPV)
    _palabra_en(p, PEND_B, 96, TMP2)
    p.cmp_slot(TMPV, TMP2).salto("JNE", "emite_fresco")
    # Vigencia: fuera de [emitida, expira] rota.
    p.cmp_slot(AHORA, EMITIDA)
    p.salto("JB", "emite_fresco")
    p.cmp_slot(EXPIRA, AHORA)
    p.salto("JB", "emite_fresco")
    _arma_propuesta(p, "_pend")

    # Estado anti-replay: solo estado 0 exacto que
    # calza con el pendiente deja seguir. Ausente,
    # torcido, de otro nonce o 1/2 (consumida o
    # revocada) rota a reto fresco y veta: borrar
    # el estado no resucita la aprobacion, la mata.
    _lee_exacto(p, "est", RUTA_EST_B, ESTADO_B,
                ESTADO_LEN, "est_leido",
                "emite_fresco", "emite_fresco")
    p.etiqueta("est_leido")
    for desp, valor in (
            (0, MAGIA_ESTADO), (8, 2),
            (16, ("slot", NONCE_LO)),
            (24, ("slot", NONCE_HI)),
            (32, ("slot", EXPIRA)),
            (40, ("slot", HUELLA)), (48, 0)):
        _exige_palabra(p, ESTADO_B, desp, valor,
                       "emite_fresco")
    _fnv_arena(p, "est", ESTADO_B, 56, TMPV)
    _palabra_en(p, ESTADO_B, 56, TMP2)
    p.cmp_slot(TMPV, TMP2).salto("JNE", "emite_fresco")

    # Revocacion: presente pero no exacta del
    # pendiente con firma valida veta sin aprobar
    # ni rotar (fail-closed; quitar la basura
    # restaura). Valida graba estado 2 y veta sin
    # rotar: la siguiente corrida rota por estado.
    _lee_exacto(p, "rev", RUTA_REV_B, REVOCA_B,
                REVOCA_LEN, "rev_leida", "veto",
                "aprueba_ini")
    p.etiqueta("rev_leida")
    for desp, valor in (
            (0, MAGIA_REVOCA), (8, 2),
            (16, ("slot", NONCE_LO)),
            (24, ("slot", NONCE_HI)),
            (32, ("slot", EMITIDA)),
            (40, ("slot", EXPIRA)),
            (48, ("slot", HUELLA)),
            (56, ("slot", FNV_PROP))):
        _exige_palabra(p, REVOCA_B, desp, valor,
                       "veto")
    _fnv_arena(p, "rev", REVOCA_B, 64, TMPV)
    _palabra_en(p, REVOCA_B, 64, TMP2)
    p.cmp_slot(TMPV, TMP2).salto("JNE", "veto")
    _verifica_rsa(p, "_rev", "rev_valido", "veto",
                  REVOCA_B, hf.REVOCA_GPU,
                  REVOCA_B + hf.REVOCA_GPU)
    p.etiqueta("rev_valido")
    _arma_estado(p, 2)
    _escribe_exacto(p, "rev_est", RUTA_EST_B,
                    ESTADO_B, ESTADO_LEN,
                    "veto", "falla_estado")

    # Aprobacion: propuesta exacta pendiente +
    # firma RSA del aprobador. Ausente, largo
    # distinto, propuesta distinta (otro nonce,
    # otra ventana, otra spec) o firma que no
    # calza con la publica fijada: veto con el
    # pendiente intacto, kernel.lanza intacto.
    p.etiqueta("aprueba_ini")
    _lee_exacto(p, "apr", RUTA_APR_B, APRUEBA_B,
                APROBACION_LEN, "apr_leida",
                "veto", "veto")
    p.etiqueta("apr_leida")
    p.pon(I, 0)
    p.etiqueta("apr_cmp")
    p.cmp_const(I, PROPUESTA_LEN)
    p.salto("JAE", "apr_rsa")
    p.ld(7, I)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, APRUEBA_B))
    p.st(1, TMPV)
    p.ld(7, I)
    p.n("LOAD64X", 1,
        voidc.pack_x(0, 7, 1, PROPUESTA_B))
    p.st(1, TMP2)
    p.cmp_slot(TMPV, TMP2).salto("JNE", "veto")
    p.ld(1, I).const(7, 8).n("ADD", 1, 7).st(1, I)
    p.jmp("apr_cmp")
    p.etiqueta("apr_rsa")
    _verifica_rsa(p, "_apr", "valido", "veto",
                  PROPUESTA_B, PROPUESTA_LEN,
                  APRUEBA_B + PROPUESTA_LEN)

    # Aprobado: consumir antes de escribir
    # kernel.lanza. Estado 1 escrito y sincronizado
    # primero; si kernel.lanza falla despues, la
    # aprobacion ya se quemo.
    p.etiqueta("valido")
    _revalida_ventana(p)
    _arma_recibo_firmado(p, RECIBO_CABECERA_LEN,
                         PROPUESTA_LEN, APROBACION_LEN)
    _arma_estado(p, 1)
    _escribe_exacto(p, "consume_est", RUTA_EST_B,
                    ESTADO_B, ESTADO_LEN,
                    "consume_ok", "falla_estado")
    p.etiqueta("consume_ok")
    _escribe_exacto(p, "rec", RUTA_REC_B, RECIBO_B,
                    RECIBO_FIRMADO_LEN, "rec_ok",
                    "falla_salida")
    p.etiqueta("rec_ok")
    p.pon(MODO, 1).pon(REC_LEN, RECIBO_FIRMADO_LEN)
    p.jmp("imprime")

    # Veto: reescribe la propuesta pendiente
    # exacta (idempotente, mismo nonce),
    # kernel.lanza intacto, exit 7. veto_listo es
    # el veto tras emitir reto fresco (ya escrito).
    p.etiqueta("veto")
    _escribe_exacto(p, "veto_prop", RUTA_PROP_B,
                    PROPUESTA_B, PROPUESTA_LEN,
                    "veto_listo", "falla_propuesta")
    p.etiqueta("veto_listo")
    p.pon(MODO, 7).pon(FNV_REC, 0).pon(REC_LEN, 0)
    p.jmp("imprime")
    _emite_fresco(p)
    p.etiqueta("imprime")
    for slot in (MODO, OP, N, BLOQUE, GRID, A,
                 HUELLA, REC_LEN, FNV_REC,
                 NONCE_LO, NONCE_HI, EMITIDA,
                 EXPIRA):
        p.ld(1, slot).n("PRINT", 1)
    p.cmp_const(MODO, 7).salto("JEQ", "sale7")
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("sale7")
    p.const(7, 7).n("EXIT", 7)

    for etiqueta, codigo in (
            ("falla_cabecera", ERR_CABECERA),
            ("falla_spec", ERR_SPEC),
            ("falla_salida", ERR_SALIDA),
            ("falla_propuesta", ERR_PROPUESTA),
            ("falla_estado", ERR_ESTADO),
            ("falla_azar", ERR_AZAR_RELOJ),
            ("falla_candado", ERR_CANDADO)):
        p.etiqueta(etiqueta).pon(CODIGO, codigo)
        p.const(1, 0).n("PRINT", 1)
        p.ld(1, CODIGO).n("PRINT", 1)
        p.const(7, 9).n("EXIT", 7)
    gf._subrutinas_rsa(p)
    return p


# Oraculo Python pa' verificar byte a byte.
def propuesta2_de(op, n, bloque, a, nonce_lo,
                  nonce_hi, emitida):
    huella = gl.huella_spec(
        hg.empaqueta(op, n, bloque, a))
    palabras = [MAGIA_PROPUESTA, 2, op, n, bloque,
                gl.grid_de(n, bloque), a & U64, huella,
                nonce_lo, nonce_hi, emitida,
                emitida + hf.VENTANA_IAM_MS]
    cuerpo = struct.pack("<12Q", *palabras)
    propuesta = cuerpo + struct.pack(
        "<Q", hg.fnv1a64(cuerpo))
    assert hf.propuesta2_gpu_valida(propuesta)
    return propuesta


def aprobacion_de(propuesta):
    n_pub, _e, d = hf.lee_llave()
    return hf.firma_propuesta2_gpu(propuesta, n_pub, d)


def _cabecera_recibo(op, n, bloque, a):
    huella = gl.huella_spec(
        hg.empaqueta(op, n, bloque, a))
    return struct.pack(
        "<8Q", MAGIA_RECIBO_FIRMADO, VERSION, op, n,
        bloque, gl.grid_de(n, bloque), a & U64, huella)


def recibo_esperado(op, n, bloque, a, propuesta,
                    aprobacion):
    # Recibo firmado VOID-GLF: cabecera de spec +
    # aprobacion entera (propuesta+firma).
    assert aprobacion[:PROPUESTA_LEN] == propuesta
    return _cabecera_recibo(op, n, bloque, a) + aprobacion


def recibo_firmado_valido(recibo, n_pub, ahora_ms=None):
    # Verificador pa' el consumidor/lanzador: largo
    # exacto, magia, propuesta valida con firma RSA
    # del aprobador (hf.verifica_aprobacion2_gpu),
    # cabecera calza con la propuesta (op..huella),
    # huella_spec recomputada de la spec (F5: antes
    # cabecera==propuesta bastaba, con huella falsa)
    # y ventana vigente: sin ahora_ms se usa el
    # monotonico del sistema (F5: antes omitirlo
    # aceptaba recibos expirados).
    if len(recibo) != RECIBO_FIRMADO_LEN:
        return False
    cab = struct.unpack_from("<8Q", recibo, 0)
    if cab[0] != MAGIA_RECIBO_FIRMADO or cab[1] != VERSION:
        return False
    aprobacion = recibo[RECIBO_CABECERA_LEN:]
    if not hf.verifica_aprobacion2_gpu(aprobacion, n_pub):
        return False
    prop = struct.unpack_from("<13Q", aprobacion, 0)
    if cab[2:8] != prop[2:8]:
        return False
    if cab[7] != gl.huella_spec(
            hg.empaqueta(cab[2], cab[3], cab[4], cab[6])):
        return False
    if ahora_ms is None:
        import time as _time
        ahora_ms = int(_time.monotonic() * 1000)
    if not (prop[10] <= ahora_ms <= prop[11]):
        return False
    return True


def salida_esperada(op, n, bloque, a, propuesta,
                    aprobado=True):
    palabras = struct.unpack_from("<4Q", propuesta, 64)
    huella = gl.huella_spec(
        hg.empaqueta(op, n, bloque, a))
    fnv_rec = hg.fnv1a64(
        _cabecera_recibo(op, n, bloque, a) + propuesta) \
        if aprobado else 0
    base = [1 if aprobado else 7, op, n, bloque,
            gl.grid_de(n, bloque), a & U64, huella,
            RECIBO_FIRMADO_LEN if aprobado else 0,
            fnv_rec]
    return base + list(palabras)


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(
            ECO, "gpu-lanza-efimero.signos"),
            "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"gpu-lanza-efimero.signos: "
          f"{len(prog.nodes) + 1} nodos")
