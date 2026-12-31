#!/usr/bin/env python3
# void v112 aprobacion GPU firmada RSA en signos,
# sin op nuevo: eco/gpu-lanza-firmado es el sucesor
# de gpu-lanza v111 (que queda intacto pa' regresion)
# con la misma especificacion VOID-GPU de argv[1],
# misma validacion 5001/5002, mismo grid y mismo
# recibo VOID-GL1 de 72 B, pero la aprobacion ya
# no es el token FNV decimal: es una firma
# RSA-2048/SHA-256 PKCS#1 v1.5 del aprobador sobre
# la propuesta canonica exacta VOID-GL1.
#
# Flujo: sin aprobacion valida sale veto exit 7,
# kernel.lanza intacto y escribe la propuesta en
# gpu-propuesta.bin (cwd, archivo.escribir). El
# aprobador la revisa y la firma con
# eco/aprueba-gpu (privada fuera del grafo, leida
# de archivo confinado al cwd) produciendo
# gpu-aprueba.bin = propuesta 72 B + firma 256 B.
# Al correr de nuevo, gpu-lanza-firmado recalcula
# la propuesta desde la spec, exige que la del
# archivo calce byte a byte y verifica la firma
# en signos contra la clave publica fijada en el
# grafo (SHA-256 + Montgomery de hace_firma, slots
# y buffers reubicados a zona libre de la arena).
# Sin firma, con firma de otra spec, con otra
# llave, con el token txt de v111 o con basura:
# veto y kernel.lanza intacto. Solo con firma
# valida escribe kernel.lanza con fsync.
#
# Llaves minimo privilegio, las de v111:
# disco.leer (spec argv[1]), archivo.leer
# (aprobacion confinada), archivo.escribir
# (propuesta en veto y kernel.lanza tras firma),
# nodo humano.aprueba y prohibiciones
# SIN_RED_ENVIAR y SIN_AZAR; sin red, azar, hilos,
# tiempo ni disco.escribir. Sin llave con efecto
# no compila en x86 ni ARM gen0/gen1; SIN_DISCO
# tambien lo prohibe. Salida PRINT igual a v111:
# modo, op, n, bloque, grid, a, huella, bytes,
# fnv. Error 0 <codigo> exit 9: 5001 cabecera,
# 5002 spec, 5003 salida, 5004 propuesta.
# Honesto: sigue sin haber GPU ni driver, nada se
# lanza de verdad; la firma prueba quien aprobo
# esa spec exacta, no que el kernel corrio, y no
# hay nonce ni expiracion: la misma aprobacion
# sirve pa' relanzar la misma spec (como v96).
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
from hace_gpu import pon_bytes

MAGIA = hg.MAGIA
VERSION = hg.VERSION
N_MAX = hg.N_MAX
MAGIA_RECIBO = gl.MAGIA_RECIBO
RECIBO_LEN = gl.RECIBO_LEN
APROBACION_LEN = RECIBO_LEN + 256
RUTA_APRUEBA = b"gpu-aprueba.bin\x00"
RUTA_PROPUESTA = b"gpu-propuesta.bin\x00"
RUTA_RECIBO = b"kernel.lanza\x00"
ERR_CABECERA = hg.ERR_CABECERA
ERR_SPEC = hg.ERR_SPEC
ERR_SALIDA = hg.ERR_SALIDA
ERR_PROPUESTA = 5004
FNV_BASE = hg.FNV_BASE
FNV_PRIMO = hg.FNV_PRIMO
U64 = hg.U64
LLAVES = gl.LLAVES

# Arena: slots 0..20 y rutas en 512..703 como
# v111, propuesta/recibo en 4096, aprobacion
# leida en 8192 (328 B) y workspace RSA en
# 32768. Los slots de hace_firma se reubican
# +256 (bytes 2048..3839, antes de la propuesta)
# y sus buffers +RSA_B.
ARENA_TAM = 65536
RUTA_APR_B = 512
RUTA_REC_B = 544
RUTA_PROP_B = 576
PROPUESTA_B = 4096
APRUEBA_B = 8192
RSA_B = 32768
assert RSA_B + 16384 <= ARENA_TAM

(BASE, TAM, OP, N, BLOQUE, A, GRID, HUELLA, FD,
 LEIDO, DEC_LEN, TMPV, I, H, OFF, ESCRITO, CODIGO,
 MODO, FNV_REC, REC_LEN, VAL) = range(21)


class R(hf.P):
    def inc_slot(self, slot):
        return self.inc(slot)

    def cmp_const(self, slot, v):
        return self.ld(1, slot).const(7, v).n("CMP", 1, 7)

    def cmp_slot(self, a, b):
        return self.ld(1, a).ld(2, b).n("CMP", 1, 2)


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


def _reubica(fn, p):
    viejos = {}
    for nombre in _SLOTS_RSA:
        viejos[nombre] = getattr(hf, nombre)
        setattr(hf, nombre, viejos[nombre] + 256)
    for nombre in _BUFFERS_RSA:
        viejos[nombre] = getattr(hf, nombre)
        setattr(hf, nombre, viejos[nombre] + RSA_B)
    try:
        return fn(p)
    finally:
        for nombre, valor in viejos.items():
            setattr(hf, nombre, valor)


def _verifica_rsa(p):
    def emite(p):
        p.n("MOV", 1, 0).const(7, PROPUESTA_B)
        p.n("ADD", 1, 7).st(1, hf.MSG)
        p.pon(hf.MLEN, RECIBO_LEN)
        for i, b in enumerate(hf.PREFIJO_SHA256):
            p.pon(hf.I, i).const(1, b)
            p.st_byte_arena(1, hf.DIGEST_B + 64, hf.I)
        hf._sha256(p)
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
        p.n("MOV", 1, 0).const(7, APRUEBA_B + RECIBO_LEN)
        p.n("ADD", 1, 7).st(1, hf.SIGP)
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
        return p
    return _reubica(emite, p)


def _subrutinas_rsa(p):
    return _reubica(lambda p: hf._subrutinas(p), p)


def _escribe(p, ruta_b, buf_b, largo, prefijo,
             falla):
    # Escribe largo B de buf_b en ruta_b confinado,
    # parciales en bucle, fsync y cierre. Salta a
    # falla (sin cerrar si no abrio) o sigue.
    p.n("MOV", 4, 0).const(7, ruta_b).n("ADD", 4, 7)
    p.archivo_abre_escribir(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", falla)
    p.pon(ESCRITO, 0)
    p.etiqueta(prefijo + "_escribe")
    p.cmp_const(ESCRITO, largo)
    p.salto("JAE", prefijo + "_sync")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, buf_b).n("ADD", 5, 7)
    p.ld(7, ESCRITO).n("ADD", 5, 7)
    p.const(7, largo).ld(2, ESCRITO).n("SUB", 7, 2)
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", prefijo + "_falla")
    p.salto("JEQ", prefijo + "_falla")
    p.ld(2, ESCRITO).n("ADD", 2, 1).st(2, ESCRITO)
    p.jmp(prefijo + "_escribe")
    p.etiqueta(prefijo + "_sync")
    p.ld(4, FD).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", prefijo + "_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", falla)
    p.jmp(prefijo + "_listo")
    p.etiqueta(prefijo + "_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.jmp(falla)
    p.etiqueta(prefijo + "_listo")
    return p


def construye(llaves=None):
    if llaves is None:
        llaves = LLAVES
    p = R(declaraciones=list(llaves))
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, RUTA_APR_B, RUTA_APRUEBA)
    pon_bytes(p, RUTA_REC_B, RUTA_RECIBO)
    pon_bytes(p, RUTA_PROP_B, RUTA_PROPUESTA)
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

    # Propuesta canonica VOID-GL1 en arena: es el
    # recibo v111 y lo que el aprobador firma.
    for idx, v in enumerate((MAGIA_RECIBO, VERSION)):
        p.const(1, v)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, PROPUESTA_B + idx * 8))
    for idx, slot in enumerate(
            (OP, N, BLOQUE, GRID, A, HUELLA), start=2):
        p.ld(1, slot)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, PROPUESTA_B + idx * 8))
    p.pon(H, FNV_BASE).pon(I, 0)
    p.etiqueta("rec_fnv_bucle")
    p.cmp_const(I, 64).salto("JAE", "rec_fnv_fin")
    p.ld(7, I)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, PROPUESTA_B))
    p.ld(2, H).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, H)
    p.inc_slot(I).jmp("rec_fnv_bucle")
    p.etiqueta("rec_fnv_fin")
    p.copia_slot(FNV_REC, H)
    p.ld(1, H)
    p.n("STORE64X", 1,
        voidc.pack_x(0, 6, 1, PROPUESTA_B + 64))

    # Aprobacion firmada: gpu-aprueba.bin confinado
    # = propuesta exacta + firma RSA 256 B. Ausente,
    # largo distinto, otra propuesta u otra llave:
    # veto. El token txt de v111 ya no aprueba nada.
    p.n("MOV", 4, 0).const(7, RUTA_APR_B).n("ADD", 4, 7)
    p.archivo_abre_leer(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", "veto")
    p.ld(4, FD).archivo_tamano(1, 4).st(1, LEIDO)
    p.cmp_const(LEIDO, APROBACION_LEN)
    p.salto("JNE", "apr_veto")
    p.pon(LEIDO, 0)
    p.etiqueta("apr_lee")
    p.cmp_const(LEIDO, APROBACION_LEN)
    p.salto("JAE", "apr_leida")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, APRUEBA_B).n("ADD", 5, 7)
    p.ld(7, LEIDO).n("ADD", 5, 7)
    p.const(7, APROBACION_LEN).ld(2, LEIDO)
    p.n("SUB", 7, 2)
    p.archivo_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "apr_veto")
    p.salto("JEQ", "apr_veto")
    p.ld(2, LEIDO).n("ADD", 2, 1).st(2, LEIDO)
    p.jmp("apr_lee")
    p.etiqueta("apr_leida")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.pon(I, 0)
    p.etiqueta("apr_cmp")
    p.cmp_const(I, RECIBO_LEN).salto("JAE", "apr_rsa")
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
    p.etiqueta("apr_veto")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.jmp("veto")
    p.etiqueta("apr_rsa")
    _verifica_rsa(p)

    # Firma valida: kernel.lanza = propuesta exacta.
    p.etiqueta("valido")
    _escribe(p, RUTA_REC_B, PROPUESTA_B, RECIBO_LEN,
             "rec", "falla_salida")
    p.pon(MODO, 1).pon(REC_LEN, RECIBO_LEN)
    p.jmp("imprime")

    # Veto (incluye invalido RSA): escribe la
    # propuesta pa' firmarla, kernel.lanza intacto.
    p.etiqueta("invalido")
    p.etiqueta("veto")
    _escribe(p, RUTA_PROP_B, PROPUESTA_B, RECIBO_LEN,
             "prop", "falla_propuesta")
    p.pon(MODO, 7).pon(FNV_REC, 0).pon(REC_LEN, 0)
    p.etiqueta("imprime")
    for slot in (MODO, OP, N, BLOQUE, GRID, A,
                 HUELLA, REC_LEN, FNV_REC):
        p.ld(1, slot).n("PRINT", 1)
    p.cmp_const(MODO, 7).salto("JEQ", "sale7")
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("sale7")
    p.const(7, 7).n("EXIT", 7)

    for etiqueta, codigo in (
            ("falla_cabecera", ERR_CABECERA),
            ("falla_spec", ERR_SPEC),
            ("falla_salida", ERR_SALIDA),
            ("falla_propuesta", ERR_PROPUESTA)):
        p.etiqueta(etiqueta).pon(CODIGO, codigo)
        p.const(1, 0).n("PRINT", 1)
        p.ld(1, CODIGO).n("PRINT", 1)
        p.const(7, 9).n("EXIT", 7)
    _subrutinas_rsa(p)
    return p


# Oraculo Python pa' verificar byte a byte.
def propuesta_de(op, n, bloque, a=0):
    return gl.recibo_esperado(op, n, bloque, a)


def aprobacion_de(op, n, bloque, a=0):
    n_pub, _e, d = hf.lee_llave()
    return hf.firma_propuesta_gpu(
        propuesta_de(op, n, bloque, a), n_pub, d)


def salida_esperada(op, n, bloque, a=0, aprobado=True):
    return gl.salida_esperada(op, n, bloque, a, aprobado)


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "gpu-lanza-firmado.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"gpu-lanza-firmado.signos: "
          f"{len(prog.nodes) + 1} nodos")
