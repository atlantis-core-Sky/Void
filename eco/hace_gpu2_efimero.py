#!/usr/bin/env python3
# void v115 compuerta de aprobacion pa' la spec
# GPU v2 f32 en signos, sin op nuevo:
# eco/gpu2-lanza-efimero es la compuerta efimera
# anti-replay de la especificacion VOID-GPU
# version 2 (op 5..11 de v114), siguiendo el
# patron v113 de la spec v1, que queda intacta
# pa' regresion junto a gpu2-ptx/gpu2-spirv.
# Lee la spec v2 de argv[1] solo con llave
# disco.leer: 9 u64 little-endian, 72 B exactos
# [magia, version=2, op, d0, bloque, a, d1, d2,
# reservado=0], misma validacion entera que
# gpu2-ptx/gpu2-spirv (op 5..11, bloque potencia
# de dos 32..1024, elementwise/reduccion d0=n
# 1..16777216 con d1=d2=0, matmul M/N/K 1..4096
# con trabajo M*N*K <= 2147483647, a bits f32
# finito no cero en saxpy/escala y cero exacto
# en el resto; error 5001 cabecera o 5002 spec,
# exit 9 sin tocar kernel2.lanza ni emitir reto).
# Grid de lanzamiento en signos: elementwise
# ceil(n/bloque) grid-stride, matmul
# ceil(M*N/bloque) un hilo por elemento de C,
# reduccion 1 (solo el bloque 0 trabaja).
#
# Propuesta VOID-G2P (120 B, u64 LE): [magia, 2,
# op, d0, bloque, grid, a, d1, d2, huella de los
# 72 B exactos de la spec, nonce_lo, nonce_hi,
# emitida_ms, expira_ms, fnv(112 B previos)]. La
# version 2 es la de la spec que amarra; magias
# G2P/G2R/G2E/G2L separan el formato del v1
# VOID-GL2/GLR/GLE/GL1: una aprobacion v1 nunca
# calza aqui ni una v2 en la compuerta v113.
# Nonce 128 bits de AZAR (getrandom, llave azar)
# y ventana exacta 300000 ms de reloj monotonico
# (TIEMPO AHORA, llave tiempo), como v97/v113.
# Sin aprobacion valida sale veto modo 7 exit 7
# imprimiendo op, d0, bloque, grid, a en bits,
# d1, d2, huella, nonce_lo, nonce_hi, emitida y
# expira, kernel2.lanza intacto y el reto
# pendiente en gpu2-efimero-propuesta.bin con
# estado VOID-G2E de 64 B [magia, 2, nonce_lo,
# nonce_hi, expira, huella, estado, fnv] en
# gpu2-efimero-estado.bin, estado 0 pendiente,
# 1 consumida, 2 revocada, todo con
# archivo.leer/escribir confinado al cwd. El
# aprobador firma con eco/aprueba-gpu2-efimero
# (config VOID-APRUEBA-GPU2-EFIMERO1), que valida
# la propuesta exacta y vigente en signos y no
# firma vencida ni futura, produciendo
# gpu2-efimero-aprueba.bin = propuesta 120 B +
# firma RSA-2048/SHA-256 256 B = 376 B. La
# revocacion es eco/revoca-gpu2-efimero (config
# VOID-REVOCA-GPU2-EFIMERO1): firma el registro
# VOID-G2R de 72 B ligado a nonce/ventana/huella
# de la spec y fnv de la propuesta entera,
# salida 328 B.
#
# Maquina exacta por corrida, como v113:
# pendiente ausente, torcido, de otra spec o
# vencido emite reto fresco con nonce y ventana
# nuevos, estado 0, veto y kernel2.lanza
# intacto, y la aprobacion vieja ya no calza;
# estado 1/2 que calza con el pendiente veta y
# rota a reto fresco, asi el replay de la misma
# aprobacion muere y borrar el estado tambien la
# mata; revocacion presente exacta con firma
# valida graba estado 2 y veta sin rotar, y
# borrarla despues no resucita la aprobacion
# porque la siguiente corrida ve estado 2 y
# rota, mientras revocacion basura, de otra
# propuesta o de otra llave veta sin aprobar ni
# rotar fail-closed y quitarla restaura;
# aprobacion valida y vigente sin revocacion
# graba estado 1 consumida y sincroniza ANTES de
# escribir kernel2.lanza, y si kernel2.lanza
# falla la aprobacion ya se quemo. Sin
# aprobacion valida el reto pendiente queda
# intacto byte a byte, sin rotar el nonce en
# cada veto, pa' que el aprobador firme sin
# carrera. Solo con aprobacion valida escribe
# kernel2.lanza, recibo VOID-G2F de 456 B firmado
# (cabecera de spec + propuesta + firma RSA
# del aprobador, ver abajo), e imprime el recibo
# con modo 1 exit 0. La verificacion de ambas
# firmas corre entera en signos contra la clave
# publica fijada en el grafo (SHA-256 +
# Montgomery de hace_firma reubicado, dos
# emisiones como v97/v113); la privada del
# aprobador vive en archivo confinado al cwd,
# nunca en grafo, signos ni catalogo.
#
# Llaves minimo privilegio disco.leer +
# archivo.leer + archivo.escribir +
# humano.aprueba + azar + tiempo con
# SIN_RED_ENVIAR, sin red, hilos ni
# disco.escribir y sin SIN_AZAR porque el nonce
# lo exige; sin las llaves de efecto no compila
# en x86 ni en ARM gen0/gen1 y SIN_DISCO y
# SIN_AZAR tambien lo prohiben. Errores
# 0 <codigo> exit 9: 5001 cabecera, 5002 spec,
# 5003 salida, 5004 propuesta, 5005 estado,
# 5006 azar/reloj, 5007 candado. Candado
# multiproceso (S-20, patron iam-efimero v129):
# antes de leer pendiente/estado/revocacion/
# aprobacion abre gpu2-efimero-candado.bin con
# ABRE_AGREGAR y toma CANDADO (flock LOCK_EX
# bloqueante) retenido hasta salir; falla es
# 0 5007 exit 9 sin tocar nada. N procesos en el
# mismo cwd se serializan y la misma aprobacion
# ejecuta exactamente una vez. Advisory: quien
# no toma el candado lo salta. La ventana se
# revalida tras verificar la firma y antes de
# consumir (S-28). Recibo firmado VOID-G2F:
# la compuerta no tiene privada y no firma de
# nuevo, incrusta la aprobacion verificada
# (propuesta ligada a nonce/ventana/spec + firma
# RSA); sin la privada no se fabrica y el
# consumidor debe verificarlo con
# recibo_firmado_valido(). Honesto: sigue sin haber GPU
# ni driver en esta maquina ni en el telefono de
# prueba, nada se lanza de verdad y ningun
# kernel f32 se ejecuto; la aprobacion efimera
# prueba quien aprobo esa spec v2 exacta en esa
# ventana y una sola vez, no que el kernel
# corrio. El estado vive en archivos del cwd:
# restaurar una foto vieja del cwd entero
# (pendiente+estado+aprobacion) resucita el
# replay y borrar la revocacion antes de que la
# compuerta la vea la pierde, sin contador
# confiable no hay mas, como v97/v113. Reloj
# monotonico: reiniciar la maquina cambia la
# base y la ventana vieja rota, no se extiende.
# La privada es archivo local sin HSM y quien la
# tenga aprueba; el lanzamiento real sigue
# pendiente de una maquina con GPU y driver
# CUDA/Vulkan que consuma kernel.ptx o
# kernel.spv junto a kernel2.lanza verificando
# la huella antes de lanzar. Sin emojis.
import os, struct, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_firma as hf
import hace_gpu as hg
import hace_gpu2 as g2
import hace_gpu_firmado as gf
import hace_gpu_efimero as ge
from hace_gpu import pon_bytes

MAGIA = hg.MAGIA
VERSION = 2
N_MAX = hg.N_MAX
DIM_MAX = g2.DIM_MAX
TRABAJO_MAX = g2.TRABAJO_MAX
MAGIA_RECIBO = int.from_bytes(
    hf.MAGIA_RECIBO_GPU2, "little")
RECIBO_LEN = hf.RECIBO_GPU2
MAGIA_PROPUESTA = int.from_bytes(
    hf.MAGIA_PROP_GPU2, "little")
PROPUESTA_LEN = hf.PROPUESTA_GPU2
APROBACION_LEN = PROPUESTA_LEN + 256
MAGIA_REVOCA = int.from_bytes(
    hf.MAGIA_REVOCA_GPU2, "little")
REVOCA_LEN = hf.REVOCA_GPU2 + 256
MAGIA_ESTADO = int.from_bytes(
    hf.MAGIA_ESTADO_GPU2, "little")
ESTADO_LEN = hf.ESTADO_GPU2
RUTA_PROPUESTA = b"gpu2-efimero-propuesta.bin\x00"
RUTA_APRUEBA = b"gpu2-efimero-aprueba.bin\x00"
RUTA_REVOCA = b"gpu2-efimero-revoca.bin\x00"
RUTA_ESTADO = b"gpu2-efimero-estado.bin\x00"
RUTA_RECIBO = b"kernel2.lanza\x00"
RUTA_CANDADO = b"gpu2-efimero-candado.bin\x00"
# Recibo firmado (S-20): la compuerta no tiene
# privada, asi que incrusta la aprobacion entera
# (propuesta ligada a nonce/ventana/spec + firma
# RSA del aprobador) tras la cabecera de spec.
# VOID-G2F de 456 B: [magia, 2, op, d0, bloque,
# grid, a, d1, d2, huella] + propuesta 120 B +
# firma 256 B. Sin la privada del aprobador no se
# fabrica; el consumidor debe verificarlo con
# recibo_firmado_valido() contra la publica fijada
# y la ventana, no confiar en la magia/FNV.
MAGIA_RECIBO_FIRMADO = int.from_bytes(
    b"VOID-G2F", "little")
RECIBO_CABECERA_LEN = 80
RECIBO_FIRMADO_LEN = RECIBO_CABECERA_LEN + APROBACION_LEN
ERR_CABECERA = hg.ERR_CABECERA
ERR_SPEC = hg.ERR_SPEC
ERR_SALIDA = hg.ERR_SALIDA
ERR_PROPUESTA = 5004
ERR_ESTADO = 5005
ERR_AZAR_RELOJ = 5006
ERR_CANDADO = ge.ERR_CANDADO
FNV_BASE = hg.FNV_BASE
FNV_PRIMO = hg.FNV_PRIMO
U64 = hg.U64
LLAVES = list(ge.LLAVES)

# Arena como v113: slots 0..28 con el mismo orden
# (D0 ocupa el slot N de v113, pa' reusar los
# ayudantes de hace_gpu_efimero) y D1/D2/TOTAL en
# 29..31; rutas en 512..703, propuesta canonica
# en 4096, recibo G2L en 8192, pendiente en
# 12288, aprobacion en 16384 (376 B), revocacion
# en 20480 (328 B), estado en 24576, nonce en
# 25088 y workspace RSA en 32768.
ARENA_TAM = ge.ARENA_TAM
RUTA_PROP_B = ge.RUTA_PROP_B
RUTA_APR_B = ge.RUTA_APR_B
RUTA_REV_B = ge.RUTA_REV_B
RUTA_EST_B = ge.RUTA_EST_B
RUTA_REC_B = ge.RUTA_REC_B
RUTA_CAND_B = ge.RUTA_CAND_B
FD_CANDADO = ge.FD_CANDADO
PROPUESTA_B = ge.PROPUESTA_B
RECIBO_B = ge.RECIBO_B
PEND_B = ge.PEND_B
APRUEBA_B = ge.APRUEBA_B
REVOCA_B = ge.REVOCA_B
ESTADO_B = ge.ESTADO_B
NONCE_B = ge.NONCE_B
RSA_B = gf.RSA_B
assert RSA_B + 16384 <= ARENA_TAM

(BASE, TAM, OP, D0, BLOQUE, A, GRID, HUELLA, FD,
 LEIDO, DEC_LEN, TMPV, I, H, OFF, ESCRITO, CODIGO,
 MODO, FNV_REC, REC_LEN, VAL, NONCE_LO, NONCE_HI,
 EMITIDA, EXPIRA, AHORA, FNV_PROP, TMP2,
 AZAR_HECHO, D1, D2, TOTAL) = range(32)
assert (FD, LEIDO, ESCRITO, TMPV, I, H) == \
    (ge.FD, ge.LEIDO, ge.ESCRITO, ge.TMPV, ge.I, ge.H)

R = ge.R
_verifica_rsa = ge._verifica_rsa
_lee_exacto = ge._lee_exacto
_escribe_exacto = ge._escribe_exacto
_fnv_arena = ge._fnv_arena
_palabra_en = ge._palabra_en
_exige_palabra = ge._exige_palabra
_toma_candado = ge._toma_candado
_revalida_ventana = ge._revalida_ventana
_arma_recibo_firmado = ge._arma_recibo_firmado


def _arma_propuesta(p, sufijo):
    # Propuesta canonica VOID-G2P en PROPUESTA_B
    # desde los slots, con su FNV final.
    for idx, v in enumerate((MAGIA_PROPUESTA, 2)):
        p.const(1, v)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, PROPUESTA_B + idx * 8))
    for idx, slot in enumerate(
            (OP, D0, BLOQUE, GRID, A, D1, D2, HUELLA,
             NONCE_LO, NONCE_HI, EMITIDA, EXPIRA),
            start=2):
        p.ld(1, slot)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, PROPUESTA_B + idx * 8))
    _fnv_arena(p, "prop"+sufijo, PROPUESTA_B, 112, TMPV)
    p.ld(1, TMPV)
    p.n("STORE64X", 1,
        voidc.pack_x(0, 6, 1, PROPUESTA_B + 112))
    _fnv_arena(p, "prop_entera"+sufijo, PROPUESTA_B,
               PROPUESTA_LEN, FNV_PROP)
    return p


def _arma_estado(p, valor):
    # Registro VOID-G2E de 64 B en ESTADO_B con el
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


def _emite_fresco(p):
    # Reto fresco: nonce 128 bits de AZAR, ventana
    # desde AHORA, propuesta y estado 0 escritos y
    # sincronizados, veto sin aprobar.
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

    # Spec v2 argv[1] con disco.leer, validacion
    # identica a gpu2-ptx/gpu2-spirv v114.
    p.n("READFILE", 3, 4).st(3, BASE).st(4, TAM)
    p.cmp_const(TAM, 72).salto("JNE", "falla_cabecera")
    for desp, esperado in ((0, MAGIA), (8, VERSION),
                           (64, 0)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, TMPV)
        p.cmp_const(TMPV, esperado)
        p.salto("JNE", "falla_cabecera")
    for desp, slot in ((16, OP), (24, D0),
                       (32, BLOQUE), (40, A),
                       (48, D1), (56, D2)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, slot)
    p.cmp_const(OP, 5).salto("JB", "falla_spec")
    p.cmp_const(OP, 12).salto("JAE", "falla_spec")
    p.cmp_const(BLOQUE, 32).salto("JB", "falla_spec")
    p.cmp_const(BLOQUE, 1025).salto("JAE", "falla_spec")
    p.ld(1, BLOQUE).const(7, 1).n("SUB", 1, 7)
    p.ld(2, BLOQUE).n("AND", 1, 2).st(1, TMPV)
    p.cmp_const(TMPV, 0).salto("JNE", "falla_spec")
    p.cmp_const(OP, 9).salto("JEQ", "es_matmul")
    # Elementwise/reduccion: d0=n, d1=d2=0.
    p.cmp_const(D0, 1).salto("JB", "falla_spec")
    p.cmp_const(D0, N_MAX + 1).salto("JAE", "falla_spec")
    p.cmp_const(D1, 0).salto("JNE", "falla_spec")
    p.cmp_const(D2, 0).salto("JNE", "falla_spec")
    p.copia_slot(TOTAL, D0)
    p.cmp_const(OP, 6).salto("JEQ", "a_exige")
    p.cmp_const(OP, 8).salto("JEQ", "a_exige")
    p.cmp_const(A, 0).salto("JNE", "falla_spec")
    p.jmp("spec_ok")
    p.etiqueta("a_exige")
    # a bits f32: altos cero, magnitud no cero,
    # exponente != 255 (finito, sin inf ni NaN).
    p.cmp_const(A, 1 << 32).salto("JAE", "falla_spec")
    p.ld(1, A).const(7, 0x7FFFFFFF).n("AND", 1, 7)
    p.st(1, TMPV)
    p.cmp_const(TMPV, 0).salto("JEQ", "falla_spec")
    p.ld(1, A).const(7, 23).n("SHR", 1, 7)
    p.const(7, 255).n("AND", 1, 7).st(1, TMPV)
    p.cmp_const(TMPV, 255).salto("JEQ", "falla_spec")
    p.jmp("spec_ok")
    p.etiqueta("es_matmul")
    for slot in (D0, D1, D2):
        p.cmp_const(slot, 1).salto("JB", "falla_spec")
        p.cmp_const(slot, DIM_MAX + 1)
        p.salto("JAE", "falla_spec")
    p.cmp_const(A, 0).salto("JNE", "falla_spec")
    p.ld(1, D0).ld(2, D1).n("MUL", 1, 2).st(1, TOTAL)
    p.ld(1, TOTAL).ld(2, D2).n("MUL", 1, 2).st(1, TMPV)
    p.cmp_const(TMPV, TRABAJO_MAX + 1)
    p.salto("JAE", "falla_spec")
    p.etiqueta("spec_ok")

    # Grid: reduccion 1, resto ceil(TOTAL/bloque)
    # con TOTAL=n o M*N segun op.
    p.cmp_const(OP, 10).salto("JAE", "grid_uno")
    p.ld(1, TOTAL).ld(2, BLOQUE).n("ADD", 1, 2)
    p.const(7, 1).n("SUB", 1, 7)
    p.ld(2, BLOQUE).n("DIV", 1, 2).st(1, GRID)
    p.jmp("grid_ok")
    p.etiqueta("grid_uno")
    p.pon(GRID, 1)
    p.etiqueta("grid_ok")

    # Huella FNV-1a64 de los 72 B exactos.
    p.pon(H, FNV_BASE).pon(I, 0)
    p.etiqueta("huella_bucle")
    p.cmp_const(I, 72).salto("JAE", "huella_fin")
    p.ld(5, BASE).ld(7, I).n("ADD", 5, 7)
    p.n("LOAD8", 1, 5)
    p.ld(2, H).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, H)
    p.inc_slot(I).jmp("huella_bucle")
    p.etiqueta("huella_fin")
    p.copia_slot(HUELLA, H)

    # Cabecera del recibo firmado VOID-G2F en arena:
    # es kernel2.lanza, solo se escribe tras
    # consumir la aprobacion (propuesta+firma se
    # copian en valido, ver _arma_recibo_firmado).
    for idx, v in enumerate(
            (MAGIA_RECIBO_FIRMADO, VERSION)):
        p.const(1, v)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, RECIBO_B + idx * 8))
    for idx, slot in enumerate(
            (OP, D0, BLOQUE, GRID, A, D1, D2, HUELLA),
            start=2):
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

    # Reto pendiente: propuesta exacta de esta
    # spec v2, vigente. Ausente, torcido, de otra
    # spec o vencido emite reto fresco y veta.
    _lee_exacto(p, "pend", RUTA_PROP_B, PEND_B,
                PROPUESTA_LEN, "pend_leida",
                "emite_fresco", "emite_fresco")
    p.etiqueta("pend_leida")
    for desp, valor in (
            (0, MAGIA_PROPUESTA), (8, 2),
            (16, ("slot", OP)), (24, ("slot", D0)),
            (32, ("slot", BLOQUE)),
            (40, ("slot", GRID)), (48, ("slot", A)),
            (56, ("slot", D1)), (64, ("slot", D2)),
            (72, ("slot", HUELLA))):
        _exige_palabra(p, PEND_B, desp, valor,
                       "emite_fresco")
    _palabra_en(p, PEND_B, 80, NONCE_LO)
    _palabra_en(p, PEND_B, 88, NONCE_HI)
    _palabra_en(p, PEND_B, 96, EMITIDA)
    _palabra_en(p, PEND_B, 104, EXPIRA)
    p.ld(1, NONCE_LO).ld(2, NONCE_HI).n("OR", 1, 2)
    p.n("JZ", 1, p.lab("emite_fresco"))
    p.cmp_const(EMITIDA, 1).salto("JB", "emite_fresco")
    p.cmp_slot(EMITIDA, EXPIRA)
    p.salto("JAE", "emite_fresco")
    p.ld(1, EXPIRA).ld(2, EMITIDA).n("SUB", 1, 2)
    p.st(1, TMPV)
    p.cmp_const(TMPV, hf.VENTANA_IAM_MS)
    p.salto("JNE", "emite_fresco")
    _fnv_arena(p, "pend", PEND_B, 112, TMPV)
    _palabra_en(p, PEND_B, 112, TMP2)
    p.cmp_slot(TMPV, TMP2).salto("JNE", "emite_fresco")
    p.cmp_slot(AHORA, EMITIDA)
    p.salto("JB", "emite_fresco")
    p.cmp_slot(EXPIRA, AHORA)
    p.salto("JB", "emite_fresco")
    _arma_propuesta(p, "_pend")

    # Estado anti-replay: solo estado 0 exacto que
    # calza con el pendiente deja seguir; ausente,
    # torcido, de otro nonce o 1/2 rota y veta.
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
    # ni rotar (fail-closed). Valida graba estado
    # 2 y veta sin rotar.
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
                  REVOCA_B, hf.REVOCA_GPU2,
                  REVOCA_B + hf.REVOCA_GPU2)
    p.etiqueta("rev_valido")
    _arma_estado(p, 2)
    _escribe_exacto(p, "rev_est", RUTA_EST_B,
                    ESTADO_B, ESTADO_LEN,
                    "veto", "falla_estado")

    # Aprobacion: propuesta exacta pendiente +
    # firma RSA del aprobador. Ausente, largo
    # distinto, propuesta distinta o firma que no
    # calza: veto con el pendiente intacto y
    # kernel2.lanza intacto.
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
    # kernel2.lanza; si falla despues, la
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
    # kernel2.lanza intacto, exit 7.
    p.etiqueta("veto")
    _escribe_exacto(p, "veto_prop", RUTA_PROP_B,
                    PROPUESTA_B, PROPUESTA_LEN,
                    "veto_listo", "falla_propuesta")
    p.etiqueta("veto_listo")
    p.pon(MODO, 7).pon(FNV_REC, 0).pon(REC_LEN, 0)
    p.jmp("imprime")
    _emite_fresco(p)
    p.etiqueta("imprime")
    for slot in (MODO, OP, D0, BLOQUE, GRID, A,
                 D1, D2, HUELLA, REC_LEN, FNV_REC,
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
def huella_spec(datos):
    assert len(datos) == 72
    return hg.fnv1a64(datos)


def grid_de(op, d0, bloque, d1=0):
    return hf.grid_gpu2_de(op, d0, bloque, d1)


def propuesta_de(op, d0, bloque, a, d1, d2,
                 nonce_lo, nonce_hi, emitida):
    huella = huella_spec(
        g2.empaqueta(op, d0, bloque, a, d1, d2))
    palabras = [MAGIA_PROPUESTA, 2, op, d0, bloque,
                grid_de(op, d0, bloque, d1), a & U64,
                d1, d2, huella, nonce_lo, nonce_hi,
                emitida,
                emitida + hf.VENTANA_IAM_MS]
    cuerpo = struct.pack("<14Q", *palabras)
    propuesta = cuerpo + struct.pack(
        "<Q", hg.fnv1a64(cuerpo))
    assert hf.propuesta_gpu2_valida(propuesta)
    return propuesta


def _cabecera_recibo(op, d0, bloque, a, d1, d2):
    huella = huella_spec(
        g2.empaqueta(op, d0, bloque, a, d1, d2))
    palabras = [MAGIA_RECIBO_FIRMADO, 2, op, d0, bloque,
                grid_de(op, d0, bloque, d1), a & U64,
                d1, d2, huella]
    return struct.pack("<10Q", *palabras)


def recibo_esperado(op, d0, bloque, a, d1, d2,
                    propuesta, aprobacion):
    # Recibo firmado VOID-G2F: cabecera de spec +
    # aprobacion entera (propuesta+firma).
    assert aprobacion[:PROPUESTA_LEN] == propuesta
    return _cabecera_recibo(op, d0, bloque, a,
                            d1, d2) + aprobacion


def recibo_firmado_valido(recibo, n_pub, ahora_ms=None):
    # Verificador pa' el consumidor/lanzador: largo
    # exacto, magia, propuesta valida con firma RSA
    # del aprobador, cabecera calza con la propuesta
    # (op..huella) y ventana vigente si se pasa
    # ahora_ms monotonico.
    if len(recibo) != RECIBO_FIRMADO_LEN:
        return False
    cab = struct.unpack_from("<10Q", recibo, 0)
    if cab[0] != MAGIA_RECIBO_FIRMADO or cab[1] != 2:
        return False
    aprobacion = recibo[RECIBO_CABECERA_LEN:]
    if not hf.verifica_aprobacion_gpu2(aprobacion, n_pub):
        return False
    prop = struct.unpack_from("<15Q", aprobacion, 0)
    if cab[2:10] != prop[2:10]:
        return False
    # F5: huella recomputada + ventana por defecto
    # monotonica (omitir ahora_ms ya no acepta vencidos).
    if cab[9] != huella_spec(g2.empaqueta(
            cab[2], cab[3], cab[4], cab[6], cab[7], cab[8])):
        return False
    if ahora_ms is None:
        import time as _time
        ahora_ms = int(_time.monotonic() * 1000)
    if not (prop[12] <= ahora_ms <= prop[13]):
        return False
    return True


def aprobacion_de(propuesta):
    n_pub, _e, d = hf.lee_llave()
    return hf.firma_propuesta_gpu2(propuesta, n_pub, d)


def salida_esperada(op, d0, bloque, a, d1, d2,
                    propuesta, aprobado=True):
    palabras = struct.unpack("<15Q", propuesta)
    huella = huella_spec(
        g2.empaqueta(op, d0, bloque, a, d1, d2))
    fnv_rec = hg.fnv1a64(
        _cabecera_recibo(op, d0, bloque, a, d1, d2)
        + propuesta) if aprobado else 0
    return [1 if aprobado else 7, op, d0, bloque,
            grid_de(op, d0, bloque, d1), a & U64,
            d1, d2, huella,
            RECIBO_FIRMADO_LEN if aprobado else 0,
            fnv_rec,
            palabras[10], palabras[11], palabras[12],
            palabras[13]]


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(
            ECO, "gpu2-lanza-efimero.signos"),
            "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"gpu2-lanza-efimero.signos: "
          f"{len(prog.nodes) + 1} nodos")
