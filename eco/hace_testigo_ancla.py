#!/usr/bin/env python3
# void v135: ancla monotona en signos con
# clientes autenticados y reserva atomica.
# Cierra dos hallazgos de la auditoria GPT
# sobre v131, reproducidos contra v134:
# (1) eco/testigo-ancla escuchaba en 127.0.0.1
# sin autenticar: cualquier proceso local
# anclaba foto_seq 2^64-2 y el legitimo
# siguiente vetaba rollback codigo 7.
# (2) la intencion tipo 1 no reservaba el
# reto: dos intenciones identicas se
# aceptaban y solo la ejecucion consumia.
#
# Protocolo v2, todo verificado en signos.
# Peticion VOID-TAQ version 2 de 424 B:
# cabecera de 168 B (magia, version, tipo,
# foto_seq, sha256 foto, sha256 reto,
# cliente 1/2, nonce, reserva_seq, ttl_ms,
# foto_reserva_seq, sha256 foto_reserva) +
# firma RSA-2048/SHA-256 PKCS#1 v1.5 de la
# cabecera con la privada del cliente. Las
# publicas de cliente 1 y 2 van fijadas en
# el grafo (eco/clave-cliente-testigo-
# publica.txt y eco/clave-cliente2-testigo-
# publica.txt); las privadas viven solo en
# el cwd de la compuerta con 0600, fuera de
# signos/catalogo/manifiesto/paquete publico.
# Sin firma valida o con nonce repetido o
# menor que el ultimo anclado de ese cliente
# (anti-replay de peticion): codigo 11,
# respuesta en cero, NO se ancla ni se firma
# entrada nueva. Formato malo: codigo 10 en
# cero, tampoco se ancla. El servidor es
# secuencial (una conexion a la vez), asi la
# reserva es atomica: dos compuertas con
# clientes distintos reservando el mismo
# reto, exactamente una gana.
#
# Tipos de peticion: 0 cabeza (autenticada,
# no ancla ni consume nonce), 1 consulta si
# el reto va en cero o RESERVA atomica del
# reto si viene huella (ttl_ms 1..600000),
# 2 ejecucion, 3 libera reserva. Cadena
# VOID-TAE version 2: entrada de 176 B
# (magia, version, seq, tipo, foto_seq,
# sha256 foto, sha256 reto, cliente, nonce,
# reserva_seq, expira_ms, ahora_ms
# monotonico, prev) + firma RSA-2048 del
# testigo de 256 B, fsync antes de responder
# y validacion entera en signos al arrancar
# (firma, prev, seq, nonce creciente por
# cliente y maquina de estados de reserva)
# o no arranca. Una cadena v1 no arranca en
# v135: migracion es cwd/cadena nuevos.
# Tipos de entrada: 0 genesis, 1 consulta,
# 2 ejecucion, 3 veto rollback, 4 veto
# replay (reto ya ejecutado), 5 reserva,
# 6 veto reserva, 7 libera. Codigos: 0 ok,
# 7 veto rollback/replay, 10 formato,
# 11 no autenticado, 13 nonce replay,
# 12 veto reserva (segunda reserva del
# mismo reto, ejecucion sin reserva previa
# valida del mismo cliente/reto/foto
# reserva, reserva expirada o libera
# invalida), anotado tipo 6 en la cadena.
#
# Ejecucion solo con reserva previa activa,
# no expirada, del mismo cliente, mismo
# reto y misma foto reserva (seq+huella),
# con foto aplicada de secuencia mayor que
# la de la reserva. Recuperacion si la
# compuerta muere tras reservar: expiracion
# por ttl (reloj monotonico en signos; tras
# reinicio del proceso sigue valiendo, tras
# reboot el monotonico baja y la reserva
# queda bloqueando hasta liberar, fail-
# closed) o libera autenticada tipo 3 del
# mismo cliente. Liberar/expirar NO resucita
# un reto ejecutado: la entrada tipo 2 es
# veto replay permanente. Honesto: liberar
# o dejar expirar solo es seguro si el
# operador verifico que la ejecucion no
# ocurrio; si ocurrio y no se anclo, el
# ancla no lo sabe (el IdP si caza su reto).
#
# La compuerta es confianza/testigo.py con
# --ancla-remota PUERTO --cliente-testigo
# 1|2: firma cada peticion con la privada
# del cliente, reserva antes de mandar la
# aprobacion y ejecuta anclando contra esa
# reserva. Honesto: misma maquina, no es
# TPM/HSM ni otra maquina fisica; quien lea
# la privada de un cliente (0600 local) se
# hace pasar por ese cliente, y restaurar
# tambien la cadena del testigo lo derrota.
# Sin op nuevo. Sin emojis.
import os, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_firma as hf
import hace_iam_idp as hi
from hace_iam_idp import (
    R, pon_palabra, carga_palabra, copia_palabras,
    compara_palabras, _lee_archivo, _escribe_archivo,
    _red_lee, _red_escribe, _pin_modulo, _cfg_magia,
    _cfg_fin, _sub_comunes, _sub_verifica_rsa,
    _sub_firma_rsa, _subrutinas_rsa, _firma_en,
    _verifica_en, _reubicado, _rsa_slot)

MAGIA_ENT = int.from_bytes(b"VOID-TAE", "little")
MAGIA_REQ = int.from_bytes(b"VOID-TAQ", "little")
ENT_B = 176
REG_B = ENT_B + 256          # 432 B por entrada
CAB_REQ_B = 168
REQ_B = CAB_REQ_B + 256      # 424 B
RESP_B = 8 + REG_B           # 440 B
MAX_ENT = 4096
MAX_CADENA = MAX_ENT * REG_B
SIN_FOTO = (1 << 64) - 1
TTL_MAX_MS = 600000

REQ_CABEZA = 0
REQ_CONSULTA_RESERVA = 1
REQ_EJECUCION = 2
REQ_LIBERA = 3

TIPO_GENESIS = 0
TIPO_CONSULTA = 1
TIPO_EJECUCION = 2
TIPO_VETO_ROLLBACK = 3
TIPO_VETO_REPLAY = 4
TIPO_RESERVA = 5
TIPO_VETO_RESERVA = 6
TIPO_LIBERA = 7

COD_OK = 0
COD_VETO = 7
COD_FORMATO = 10
COD_NO_AUTENTICADO = 11
COD_VETO_RESERVA = 12
COD_NONCE_REPLAY = 13
ERR_ESTADO = 4007
ERR_RED = 4008

LLAVES = ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
          "LLAVE_ARCHIVO_ESCRIBIR", "LLAVE_RED",
          "LLAVE_TIEMPO"]

RUTA_PRIVADA = os.path.join(
    ECO, "clave-testigo-privada.txt")
RUTA_PUBLICA = os.path.join(
    ECO, "clave-testigo-publica.txt")
RUTAS_CLIENTE = {
    1: (os.path.join(
        ECO, "clave-cliente-testigo-privada.txt"),
        os.path.join(
            ECO, "clave-cliente-testigo-publica.txt")),
    2: (os.path.join(
        ECO, "clave-cliente2-testigo-privada.txt"),
        os.path.join(
            ECO, "clave-cliente2-testigo-publica.txt")),
}


def _genera_rsa(ruta_privada, ruta_publica, nota, forzar=False):
    while True:
        p, q = hf._primo(1024), hf._primo(1024)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != 2048:
            continue
        try:
            d = pow(hf.EXPONENTE, -1, (p - 1) * (q - 1))
        except ValueError:
            continue
        break
    if os.path.lexists(ruta_privada) \
            or os.path.lexists(ruta_publica):
        if not forzar:
            raise FileExistsError(
                "ya existe llave testigo/cliente: no se rota en silencio")
        for ruta in (ruta_privada, ruta_publica):
            if os.path.islink(ruta):
                raise ValueError(
                    "llave symlink no se pisa: " + ruta)
            if os.path.exists(ruta):
                os.remove(ruta)
    fd = os.open(ruta_privada,
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(f"# void llave privada {nota} "
                "RSA-2048: no compartir\n"
                f"n={n:0512x}\ne={hf.EXPONENTE}\n"
                f"d={d:0512x}\n")
    os.chmod(ruta_privada, 0o600)
    with open(ruta_publica, "w", encoding="utf-8") as f:
        f.write(f"# void llave publica {nota} "
                f"RSA-2048\nn={n:0512x}\n"
                f"e={hf.EXPONENTE}\n")
    return n, hf.EXPONENTE, d


def _lee_campos(ruta):
    datos = {}
    for linea in open(ruta, encoding="utf-8"):
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.strip().split("=", 1)
            datos[k] = v
    return datos


def genera_llave(forzar=False):
    # Llave del testigo separada de la del IdP y
    # de la del aprobador: el servidor la lee de
    # su cwd al correr y la publica queda fijada
    # en el grafo. Demo local sin HSM, 0600.
    return _genera_rsa(RUTA_PRIVADA, RUTA_PUBLICA,
                       "testigo ancla v131", forzar=forzar)


def lee_llave():
    if not os.path.exists(RUTA_PRIVADA):
        raise SystemExit(
            "falta la privada del testigo: no "
            "se genera ni se rota en silencio")
    datos = _lee_campos(RUTA_PRIVADA)
    return (int(datos["n"], 16), int(datos["e"]),
            int(datos["d"], 16))


def lee_publica():
    if not os.path.exists(RUTA_PUBLICA):
        raise SystemExit(
            "falta la publica del testigo: no "
            "se genera clave en silencio")
    datos = _lee_campos(RUTA_PUBLICA)
    return int(datos["n"], 16), int(datos["e"])


def genera_llave_cliente(cliente, forzar=False):
    # Llave de cliente de la compuerta: la
    # publica se fija en el grafo del testigo y
    # la privada queda 0600 en el cwd de la
    # compuerta, fuera del paquete publico.
    privada, publica = RUTAS_CLIENTE[cliente]
    return _genera_rsa(
        privada, publica,
        f"cliente{cliente} testigo ancla v135", forzar=forzar)


def lee_publica_cliente(cliente):
    privada, publica = RUTAS_CLIENTE[cliente]
    if not os.path.exists(publica):
        if os.path.exists(privada):
            datos = _lee_campos(privada)
            return int(datos["n"], 16), int(datos["e"])
        raise SystemExit(
            "faltan claves de cliente testigo: "
            "no se generan en silencio")
    datos = _lee_campos(publica)
    return int(datos["n"], 16), int(datos["e"])


# Buffers de arena (bytes). RSA reubicado de
# hace_iam_idp vive en S_RSA_B/S_TABLA_B y la
# config copiada en 32768..40960: nada propio
# cae ahi. Slots propios 1200.. (hi usa hasta
# 1163, config hace_firma 2500.., RSA +256).
CAD_B = 65536
PET_B = 2097152
ENTRADA_B = 2162688
RESPUESTA_B = 2228224
RETOS_B = 2359296
RESERVAS_B = 2490368
RES_REG_B = 112
FOTO_MAX_B = RESERVAS_B + MAX_ENT * RES_REG_B
PREV_B = FOTO_MAX_B + 32
CABEZA_B = PREV_B + 32
CERO_B = CABEZA_B + REG_B + 64
# Modulos de cliente en buffers bajos libres:
# MOD_APR_B (sin uso aqui) y el hueco antes
# de D_SAVE_B.
MOD_CLI1_B = hi.MOD_APR_B
MOD_CLI2_B = hi.MOD_IDP_B + 256
assert MOD_CLI2_B + 256 <= hi.D_SAVE_B
assert CAD_B + MAX_CADENA <= PET_B
assert RETOS_B + MAX_ENT * 32 <= RESERVAS_B
assert MOD_CLI2_B + 256 <= hi.S_RSA_B

(N_ENT, MAX_FOTO, HAY_MAX, N_RETOS, TIPO_REQ,
 FOTO_REQ, CODIGO, VETOS, ANCLADAS, I_ENT,
 OFF_ENT, TIPO_ENT, FOTO_ENT, LEN_TMP, HASH_OFF,
 RETO_OFF, TIPO_OK, CLIENTE_REQ, NONCE_REQ,
 RESERVA_REQ, TTL_REQ, FOTO_RES_SEQ, AHORA_MS,
 EXPIRA_ENT, CLIENTE_ENT, NONCE_ENT, RESERVA_ENT,
 AHORA_ENT, NONCE_CLI1, NONCE_CLI2, N_RESERVAS,
 I_RES, OFF_RES, RES_ESTADO, RES_CLIENTE,
 RES_FOTO_SEQ, RES_SEQ, RES_EXPIRA, HAY_RES,
 HASH_CERO, OFF_TMP, DEST_TMP, I_TMP) = range(1200, 1243)


def _copia32(p, src_off, dest_off):
    # src/dest constantes o ("slot", n); 32 B.
    if isinstance(src_off, tuple):
        p.copia_slot(hi.SRC_OFF, src_off[1])
    else:
        p.pon(hi.SRC_OFF, src_off)
    if isinstance(dest_off, tuple):
        p.copia_slot(hi.DEST_OFF, dest_off[1])
    else:
        p.pon(hi.DEST_OFF, dest_off)
    p.pon(hi.CMP_LEN, 32)
    return p.n("CALL", p.lab("copia_palabras"))


def _compara32(p, src_off, dest_off):
    # IGUALES=1 si los 32 B calzan.
    if isinstance(src_off, tuple):
        p.copia_slot(hi.SRC_OFF, src_off[1])
    else:
        p.pon(hi.SRC_OFF, src_off)
    if isinstance(dest_off, tuple):
        p.copia_slot(hi.DEST_OFF, dest_off[1])
    else:
        p.pon(hi.DEST_OFF, dest_off)
    p.pon(hi.CMP_LEN, 32)
    return p.n("CALL", p.lab("compara_palabras"))


def _campo(p, buf, base_slot, desp, dst):
    # dst = palabra en buf + valor(base_slot) + desp;
    # base_slot None = solo desp.
    if base_slot is None:
        carga_palabra(p, buf, desp, dst)
    else:
        p.ld(1, base_slot).const(7, desp).n("ADD", 1, 7)
        p.st(1, hi.OFF_C)
        carga_palabra(p, buf, ("slot", hi.OFF_C), dst)
    return p


def _hash_cero(p, buf, desp, sufijo):
    # HASH_CERO=1 si los 32 B en buf+desp son cero.
    p.pon(HASH_CERO, 1).pon(I_TMP, 0)
    p.etiqueta(f"ta_hc_{sufijo}")
    p.cmp_const(I_TMP, 4).salto("JAE", f"ta_hc_fin_{sufijo}")
    p.ld(1, I_TMP).const(7, 8).n("ADD", 1, 7)
    p.const(7, desp).n("ADD", 1, 7).st(1, hi.OFF_C)
    carga_palabra(p, buf, ("slot", hi.OFF_C), hi.TMPV)
    p.cmp_const(hi.TMPV, 0)
    p.salto("JEQ", f"ta_hc_sig_{sufijo}")
    p.pon(HASH_CERO, 0)
    p.etiqueta(f"ta_hc_sig_{sufijo}")
    p.inc_slot(I_TMP).jmp(f"ta_hc_{sufijo}")
    p.etiqueta(f"ta_hc_fin_{sufijo}")
    return p


def _busca_ejecutado(p, sufijo, reto_off, hallado):
    # Salta a hallado si el reto ya se ejecuto;
    # si no, cae de largo.
    p.pon(I_TMP, 0)
    p.etiqueta(f"ta_be_{sufijo}")
    p.cmp_slot(I_TMP, N_RETOS)
    p.salto("JAE", f"ta_be_fin_{sufijo}")
    p.ld(1, I_TMP).const(7, 32).n("MUL", 1, 7)
    p.const(7, RETOS_B).n("ADD", 1, 7).st(1, hi.SRC_OFF)
    if isinstance(reto_off, tuple):
        p.copia_slot(hi.DEST_OFF, reto_off[1])
    else:
        p.pon(hi.DEST_OFF, reto_off)
    p.pon(hi.CMP_LEN, 32)
    p.n("CALL", p.lab("compara_palabras"))
    p.cmp_const(hi.IGUALES, 1)
    p.salto("JEQ", hallado)
    p.inc_slot(I_TMP).jmp(f"ta_be_{sufijo}")
    p.etiqueta(f"ta_be_fin_{sufijo}")
    return p


def _carga_reserva(p):
    # Campos del registro en OFF_RES a slots RES_*.
    for desp, slot in ((64, RES_FOTO_SEQ),
                       (72, RES_CLIENTE),
                       (80, RES_SEQ),
                       (88, RES_EXPIRA),
                       (96, RES_ESTADO)):
        _campo(p, RESERVAS_B, OFF_RES, desp, slot)
    return p


def _busca_reserva_reto(p, sufijo, reto_off):
    # HAY_RES=1 y OFF_RES/RES_* si hay reserva
    # ACTIVA y no expirada (AHORA_MS) de ese reto.
    # Las expiradas se ignoran: el ttl libera.
    p.pon(HAY_RES, 0).pon(I_RES, 0)
    p.etiqueta(f"ta_brr_{sufijo}")
    p.cmp_slot(I_RES, N_RESERVAS)
    p.salto("JAE", f"ta_brr_fin_{sufijo}")
    p.ld(1, I_RES).const(7, RES_REG_B).n("MUL", 1, 7)
    p.st(1, OFF_RES)
    _campo(p, RESERVAS_B, OFF_RES, 96, RES_ESTADO)
    p.cmp_const(RES_ESTADO, 1)
    p.salto("JNE", f"ta_brr_sig_{sufijo}")
    _campo(p, RESERVAS_B, OFF_RES, 88, RES_EXPIRA)
    p.cmp_slot(RES_EXPIRA, AHORA_MS)
    p.salto("JB", f"ta_brr_sig_{sufijo}")
    p.ld(1, OFF_RES).const(7, RESERVAS_B).n("ADD", 1, 7)
    p.st(1, hi.SRC_OFF)
    if isinstance(reto_off, tuple):
        p.copia_slot(hi.DEST_OFF, reto_off[1])
    else:
        p.pon(hi.DEST_OFF, reto_off)
    p.pon(hi.CMP_LEN, 32)
    p.n("CALL", p.lab("compara_palabras"))
    p.cmp_const(hi.IGUALES, 1)
    p.salto("JNE", f"ta_brr_sig_{sufijo}")
    _carga_reserva(p)
    p.pon(HAY_RES, 1).jmp(f"ta_brr_fin_{sufijo}")
    p.etiqueta(f"ta_brr_sig_{sufijo}")
    p.inc_slot(I_RES).jmp(f"ta_brr_{sufijo}")
    p.etiqueta(f"ta_brr_fin_{sufijo}")
    return p


def _busca_reserva_seq(p, sufijo, seq_slot):
    # HAY_RES=1 y OFF_RES/RES_* si existe reserva
    # con ese seq, en cualquier estado.
    p.pon(HAY_RES, 0).pon(I_RES, 0)
    p.etiqueta(f"ta_brs_{sufijo}")
    p.cmp_slot(I_RES, N_RESERVAS)
    p.salto("JAE", f"ta_brs_fin_{sufijo}")
    p.ld(1, I_RES).const(7, RES_REG_B).n("MUL", 1, 7)
    p.st(1, OFF_RES)
    _campo(p, RESERVAS_B, OFF_RES, 80, RES_SEQ)
    p.cmp_slot(RES_SEQ, seq_slot)
    p.salto("JNE", f"ta_brs_sig_{sufijo}")
    _carga_reserva(p)
    p.pon(HAY_RES, 1).jmp(f"ta_brs_fin_{sufijo}")
    p.etiqueta(f"ta_brs_sig_{sufijo}")
    p.inc_slot(I_RES).jmp(f"ta_brs_{sufijo}")
    p.etiqueta(f"ta_brs_fin_{sufijo}")
    return p


def _compara_reserva_campo(p, desp, dest_off):
    # IGUALES si el campo 32 B del registro en
    # OFF_RES calza con dest_off (constante).
    p.ld(1, OFF_RES).const(7, RESERVAS_B + desp)
    p.n("ADD", 1, 7).st(1, hi.SRC_OFF)
    if isinstance(dest_off, tuple):
        p.copia_slot(hi.DEST_OFF, dest_off[1])
    else:
        p.pon(hi.DEST_OFF, dest_off)
    p.pon(hi.CMP_LEN, 32)
    return p.n("CALL", p.lab("compara_palabras"))


def _aplica_estado(p, sufijo):
    # Estado derivado de una entrada ya validada
    # o recien persistida: nonce por cliente,
    # foto maxima, reto ejecutado y reserva.
    # Asume TIPO_ENT/FOTO_ENT/HASH_OFF/RETO_OFF/
    # CLIENTE_ENT/NONCE_ENT/RESERVA_ENT/
    # EXPIRA_ENT puestos.
    p.cmp_const(CLIENTE_ENT, 1)
    p.salto("JEQ", f"ta_ap_nonce1_{sufijo}")
    p.cmp_const(CLIENTE_ENT, 2)
    p.salto("JNE", f"ta_ap_max_{sufijo}")
    p.copia_slot(NONCE_CLI2, NONCE_ENT)
    p.jmp(f"ta_ap_max_{sufijo}")
    p.etiqueta(f"ta_ap_nonce1_{sufijo}")
    p.copia_slot(NONCE_CLI1, NONCE_ENT)
    p.etiqueta(f"ta_ap_max_{sufijo}")
    p.cmp_const(TIPO_ENT, TIPO_CONSULTA)
    p.salto("JEQ", f"ta_ap_max_si_{sufijo}")
    p.cmp_const(TIPO_ENT, TIPO_RESERVA)
    p.salto("JEQ", f"ta_ap_max_si_{sufijo}")
    p.cmp_const(TIPO_ENT, TIPO_EJECUCION)
    p.salto("JNE", f"ta_ap_reto_{sufijo}")
    p.etiqueta(f"ta_ap_max_si_{sufijo}")
    p.cmp_const(HAY_MAX, 0)
    p.salto("JEQ", f"ta_ap_max_pon_{sufijo}")
    p.cmp_slot(FOTO_ENT, MAX_FOTO)
    p.salto("JB", f"ta_ap_reto_{sufijo}")
    p.etiqueta(f"ta_ap_max_pon_{sufijo}")
    p.copia_slot(MAX_FOTO, FOTO_ENT).pon(HAY_MAX, 1)
    _copia32(p, ("slot", HASH_OFF), FOTO_MAX_B)
    p.etiqueta(f"ta_ap_reto_{sufijo}")
    p.cmp_const(TIPO_ENT, TIPO_EJECUCION)
    p.salto("JNE", f"ta_ap_reserva_{sufijo}")
    p.ld(1, N_RETOS).const(7, 32).n("MUL", 1, 7)
    p.const(7, RETOS_B).n("ADD", 1, 7).st(1, hi.DEST_OFF)
    _copia32(p, ("slot", RETO_OFF), ("slot", hi.DEST_OFF))
    p.inc_slot(N_RETOS)
    p.etiqueta(f"ta_ap_reserva_{sufijo}")
    p.cmp_const(TIPO_ENT, TIPO_RESERVA)
    p.salto("JEQ", f"ta_ap_res_nueva_{sufijo}")
    p.cmp_const(TIPO_ENT, TIPO_EJECUCION)
    p.salto("JEQ", f"ta_ap_res_marca3_{sufijo}")
    p.cmp_const(TIPO_ENT, TIPO_LIBERA)
    p.salto("JEQ", f"ta_ap_res_marca2_{sufijo}")
    p.jmp(f"ta_ap_fin_{sufijo}")
    p.etiqueta(f"ta_ap_res_nueva_{sufijo}")
    p.ld(1, N_RESERVAS).const(7, RES_REG_B)
    p.n("MUL", 1, 7).st(1, OFF_RES)
    p.ld(1, OFF_RES).const(7, RESERVAS_B).n("ADD", 1, 7)
    p.st(1, DEST_TMP)
    _copia32(p, ("slot", RETO_OFF), ("slot", DEST_TMP))
    p.ld(1, OFF_RES).const(7, RESERVAS_B + 32)
    p.n("ADD", 1, 7).st(1, DEST_TMP)
    _copia32(p, ("slot", HASH_OFF), ("slot", DEST_TMP))
    for desp, slot in ((64, FOTO_ENT),
                       (72, CLIENTE_ENT),
                       (80, RESERVA_ENT),
                       (88, EXPIRA_ENT)):
        p.ld(1, OFF_RES).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_TMP)
        pon_palabra(p, RESERVAS_B, ("slot", OFF_TMP),
                    ("slot", slot))
    p.ld(1, OFF_RES).const(7, 96).n("ADD", 1, 7)
    p.st(1, OFF_TMP)
    pon_palabra(p, RESERVAS_B, ("slot", OFF_TMP), 1)
    p.inc_slot(N_RESERVAS)
    p.jmp(f"ta_ap_fin_{sufijo}")
    for estado in (3, 2):
        p.etiqueta(f"ta_ap_res_marca{estado}_{sufijo}")
        _busca_reserva_seq(p, f"ap{estado}_{sufijo}",
                           RESERVA_ENT)
        p.cmp_const(HAY_RES, 1)
        p.salto("JNE", f"ta_ap_fin_{sufijo}")
        p.ld(1, OFF_RES).const(7, 96).n("ADD", 1, 7)
        p.st(1, OFF_TMP)
        pon_palabra(p, RESERVAS_B, ("slot", OFF_TMP),
                    estado)
        p.jmp(f"ta_ap_fin_{sufijo}")
    p.etiqueta(f"ta_ap_fin_{sufijo}")
    return p


def _registra(p, sufijo, nueva):
    # Arma la entrada v2 desde los slots *_ENT y
    # los hashes en HASH_OFF/RETO_OFF, la firma
    # en signos, la persiste (nueva=True crea el
    # archivo de la genesis; si no, append) con
    # fsync y recien despues aplica el estado
    # derivado. Salta a ta_registrada_<sufijo>.
    # Falla de disco/firma: fatal 4007, no se
    # responde una mutacion sin persistir.
    pon_palabra(p, ENTRADA_B, 0, MAGIA_ENT)
    pon_palabra(p, ENTRADA_B, 8, 2)
    pon_palabra(p, ENTRADA_B, 16, ("slot", N_ENT))
    pon_palabra(p, ENTRADA_B, 24, ("slot", TIPO_ENT))
    pon_palabra(p, ENTRADA_B, 32, ("slot", FOTO_ENT))
    _copia32(p, ("slot", HASH_OFF), ENTRADA_B + 40)
    _copia32(p, ("slot", RETO_OFF), ENTRADA_B + 72)
    pon_palabra(p, ENTRADA_B, 104, ("slot", CLIENTE_ENT))
    pon_palabra(p, ENTRADA_B, 112, ("slot", NONCE_ENT))
    pon_palabra(p, ENTRADA_B, 120, ("slot", RESERVA_ENT))
    pon_palabra(p, ENTRADA_B, 128, ("slot", EXPIRA_ENT))
    pon_palabra(p, ENTRADA_B, 136, ("slot", AHORA_ENT))
    _copia32(p, PREV_B, ENTRADA_B + 144)
    p.pon(LEN_TMP, ENT_B)
    _firma_en(p, ENTRADA_B, LEN_TMP, ENTRADA_B + ENT_B)
    p.pon(LEN_TMP, REG_B)
    if nueva:
        _escribe_archivo(
            p, f"cadena_{sufijo}", hi.RUTA2, ENTRADA_B,
            LEN_TMP, "falla_estado",
            f"ta_persistida_{sufijo}")
    else:
        # Append: abre agregar, escribe entero,
        # fsync, cierra. Cualquier fallo, fatal.
        p.ld(4, hi.RUTA2).archivo_abre_agregar(1, 4)
        p.st(1, hi.FD_C).cmp_const(hi.FD_C, 0)
        p.salto("JL", "falla_estado")
        p.pon(hi.ESCRITO_C, 0)
        p.etiqueta(f"ta_append_{sufijo}")
        p.cmp_slot(hi.ESCRITO_C, LEN_TMP)
        p.salto("JAE", f"ta_append_sync_{sufijo}")
        p.ld(4, hi.FD_C)
        p.n("MOV", 5, 0).const(7, ENTRADA_B).n("ADD", 5, 7)
        p.ld(7, hi.ESCRITO_C).n("ADD", 5, 7)
        p.ld(7, LEN_TMP).ld(2, hi.ESCRITO_C)
        p.n("SUB", 7, 2)
        p.archivo_escribe(1, 4, 5, 7)
        p.const(7, 0).n("CMP", 1, 7)
        p.salto("JL", f"ta_append_mal_{sufijo}")
        p.salto("JEQ", f"ta_append_mal_{sufijo}")
        p.ld(2, hi.ESCRITO_C).n("ADD", 2, 1)
        p.st(2, hi.ESCRITO_C)
        p.jmp(f"ta_append_{sufijo}")
        p.etiqueta(f"ta_append_mal_{sufijo}")
        p.ld(4, hi.FD_C).archivo_cierra(1, 4)
        p.jmp("falla_estado")
        p.etiqueta(f"ta_append_sync_{sufijo}")
        p.ld(4, hi.FD_C).archivo_sincroniza(1, 4)
        p.const(7, 0).n("CMP", 1, 7)
        p.salto("JL", f"ta_append_mal_{sufijo}")
        p.ld(4, hi.FD_C).archivo_cierra(1, 4)
        p.const(7, 0).n("CMP", 1, 7)
        p.salto("JL", "falla_estado")
        p.jmp(f"ta_persistida_{sufijo}")
    p.etiqueta(f"ta_persistida_{sufijo}")
    p.pon(hi.SRC_OFF, ENTRADA_B).pon(hi.DEST_OFF, CABEZA_B)
    p.pon(hi.CMP_LEN, REG_B)
    p.n("CALL", p.lab("copia_palabras"))
    _copia32(p, ENTRADA_B + ENT_B, PREV_B)
    p.inc_slot(N_ENT)
    _aplica_estado(p, f"reg_{sufijo}")
    p.etiqueta(f"ta_registrada_{sufijo}")
    return p


def _rollback_malo(p, sufijo, malo):
    # Salta a malo si FOTO_ENT/HASH_OFF es
    # rollback contra la maxima anclada.
    p.cmp_const(HAY_MAX, 0)
    p.salto("JEQ", f"ta_rb_ok_{sufijo}")
    p.cmp_slot(FOTO_ENT, MAX_FOTO)
    p.salto("JB", malo)
    p.salto("JNE", f"ta_rb_ok_{sufijo}")
    p.copia_slot(hi.SRC_OFF, HASH_OFF)
    p.pon(hi.DEST_OFF, FOTO_MAX_B).pon(hi.CMP_LEN, 32)
    p.n("CALL", p.lab("compara_palabras"))
    p.cmp_const(hi.IGUALES, 1)
    p.salto("JNE", malo)
    p.etiqueta(f"ta_rb_ok_{sufijo}")
    return p


def _valida_transicion(p, sufijo):
    # Maquina de estados al arrancar: la entrada
    # en slots *_ENT (HASH_OFF/RETO_OFF en CAD_B,
    # AHORA_MS=AHORA_ENT, seq en I_ENT) tiene que
    # ser una transicion que el servidor habria
    # emitido desde el estado derivado actual.
    # Si no, falla_estado y no arranca. La
    # genesis la valida el llamador aparte.
    malo = "falla_estado"
    p.cmp_const(CLIENTE_ENT, 1)
    p.salto("JEQ", f"ta_vt_nonce1_{sufijo}")
    p.cmp_const(CLIENTE_ENT, 2)
    p.salto("JNE", malo)
    p.cmp_slot(NONCE_CLI2, NONCE_ENT)
    p.salto("JAE", malo)
    p.jmp(f"ta_vt_comun_{sufijo}")
    p.etiqueta(f"ta_vt_nonce1_{sufijo}")
    p.cmp_slot(NONCE_CLI1, NONCE_ENT)
    p.salto("JAE", malo)
    p.etiqueta(f"ta_vt_comun_{sufijo}")
    p.cmp_const(NONCE_ENT, 0).salto("JEQ", malo)
    p.cmp_const(AHORA_ENT, 0).salto("JEQ", malo)
    p.cmp_const(FOTO_ENT, SIN_FOTO).salto("JEQ", malo)
    # Hash de foto no cero siempre (genesis no
    # pasa por aqui): va en OFF_ENT+40 en CAD_B.
    p.pon(HASH_CERO, 1).pon(I_RES, 0)
    p.etiqueta(f"ta_vt_hf_{sufijo}")
    p.cmp_const(I_RES, 4).salto("JAE", f"ta_vt_hf_fin_{sufijo}")
    p.ld(1, I_RES).const(7, 8).n("ADD", 1, 7)
    p.const(7, 40).n("ADD", 1, 7)
    p.ld(2, OFF_ENT).n("ADD", 1, 2).st(1, hi.OFF_C)
    carga_palabra(p, CAD_B, ("slot", hi.OFF_C), hi.TMPV)
    p.cmp_const(hi.TMPV, 0)
    p.salto("JEQ", f"ta_vt_hf_sig_{sufijo}")
    p.pon(HASH_CERO, 0)
    p.etiqueta(f"ta_vt_hf_sig_{sufijo}")
    p.inc_slot(I_RES).jmp(f"ta_vt_hf_{sufijo}")
    p.etiqueta(f"ta_vt_hf_fin_{sufijo}")
    p.cmp_const(HASH_CERO, 1).salto("JEQ", malo)
    # Reto cero o no, segun tipo.
    p.pon(HASH_CERO, 1).pon(I_RES, 0)
    p.etiqueta(f"ta_vt_hr_{sufijo}")
    p.cmp_const(I_RES, 4).salto("JAE", f"ta_vt_hr_fin_{sufijo}")
    p.ld(1, I_RES).const(7, 8).n("ADD", 1, 7)
    p.const(7, 72).n("ADD", 1, 7)
    p.ld(2, OFF_ENT).n("ADD", 1, 2).st(1, hi.OFF_C)
    carga_palabra(p, CAD_B, ("slot", hi.OFF_C), hi.TMPV)
    p.cmp_const(hi.TMPV, 0)
    p.salto("JEQ", f"ta_vt_hr_sig_{sufijo}")
    p.pon(HASH_CERO, 0)
    p.etiqueta(f"ta_vt_hr_sig_{sufijo}")
    p.inc_slot(I_RES).jmp(f"ta_vt_hr_{sufijo}")
    p.etiqueta(f"ta_vt_hr_fin_{sufijo}")
    # Despacho por tipo.
    for tipo, nombre in ((TIPO_CONSULTA, "consulta"),
                         (TIPO_RESERVA, "reserva"),
                         (TIPO_EJECUCION, "ejecucion"),
                         (TIPO_LIBERA, "libera"),
                         (TIPO_VETO_ROLLBACK, "vrollback"),
                         (TIPO_VETO_REPLAY, "vreplay"),
                         (TIPO_VETO_RESERVA, "vreserva")):
        p.cmp_const(TIPO_ENT, tipo)
        p.salto("JEQ", f"ta_vt_{nombre}_{sufijo}")
    p.jmp(malo)
    # Consulta: reto cero, sin reserva/expira,
    # sin rollback.
    p.etiqueta(f"ta_vt_consulta_{sufijo}")
    p.cmp_const(HASH_CERO, 1).salto("JNE", malo)
    p.cmp_const(RESERVA_ENT, 0).salto("JNE", malo)
    p.cmp_const(EXPIRA_ENT, 0).salto("JNE", malo)
    _rollback_malo(p, f"vtc_{sufijo}", malo)
    p.jmp(f"ta_vt_fin_{sufijo}")
    # Reserva: reto no cero, reserva_seq = seq,
    # expira en (ahora, ahora+TTL_MAX], sin
    # rollback, reto no ejecutado y sin otra
    # reserva activa no expirada del reto.
    p.etiqueta(f"ta_vt_reserva_{sufijo}")
    p.cmp_const(HASH_CERO, 1).salto("JEQ", malo)
    p.cmp_slot(RESERVA_ENT, I_ENT).salto("JNE", malo)
    p.cmp_slot(AHORA_ENT, EXPIRA_ENT)
    p.salto("JAE", malo)
    p.ld(1, EXPIRA_ENT).ld(2, AHORA_ENT).n("SUB", 1, 2)
    p.st(1, OFF_TMP)
    p.cmp_const(OFF_TMP, TTL_MAX_MS + 1)
    p.salto("JAE", malo)
    _rollback_malo(p, f"vtr_{sufijo}", malo)
    p.ld(1, RETO_OFF).st(1, OFF_TMP)
    _busca_ejecutado(p, f"vtr_{sufijo}",
                     ("slot", OFF_TMP), malo)
    _busca_reserva_reto(p, f"vtr_{sufijo}",
                        ("slot", RETO_OFF))
    p.cmp_const(HAY_RES, 1).salto("JEQ", malo)
    p.jmp(f"ta_vt_fin_{sufijo}")
    # Ejecucion/libera comparten reserva valida.
    for nombre, tipo in (("ejecucion", TIPO_EJECUCION),
                         ("libera", TIPO_LIBERA)):
        p.etiqueta(f"ta_vt_{nombre}_{sufijo}")
        p.cmp_const(HASH_CERO, 1).salto("JEQ", malo)
        p.cmp_const(EXPIRA_ENT, 0).salto("JNE", malo)
        _busca_ejecutado(p, f"vt{nombre}_{sufijo}",
                         ("slot", RETO_OFF), malo)
        _busca_reserva_seq(p, f"vt{nombre}_{sufijo}",
                           RESERVA_ENT)
        p.cmp_const(HAY_RES, 1).salto("JNE", malo)
        p.cmp_const(RES_ESTADO, 1).salto("JNE", malo)
        p.cmp_slot(RES_CLIENTE, CLIENTE_ENT)
        p.salto("JNE", malo)
        _compara_reserva_campo(p, 0, ("slot", RETO_OFF))
        p.cmp_const(hi.IGUALES, 1).salto("JNE", malo)
        if tipo == TIPO_EJECUCION:
            p.cmp_slot(RES_EXPIRA, AHORA_ENT)
            p.salto("JB", malo)
            p.cmp_slot(RES_FOTO_SEQ, FOTO_ENT)
            p.salto("JAE", malo)
            _rollback_malo(p, f"vte_{sufijo}", malo)
        else:
            p.cmp_slot(RES_FOTO_SEQ, FOTO_ENT)
            p.salto("JNE", malo)
            _compara_reserva_campo(
                p, 32, ("slot", HASH_OFF))
            p.cmp_const(hi.IGUALES, 1).salto("JNE", malo)
        p.jmp(f"ta_vt_fin_{sufijo}")
    # Vetos: sin expira; replay exige reto
    # ejecutado de verdad.
    p.etiqueta(f"ta_vt_vrollback_{sufijo}")
    p.cmp_const(EXPIRA_ENT, 0).salto("JNE", malo)
    p.jmp(f"ta_vt_fin_{sufijo}")
    p.etiqueta(f"ta_vt_vreplay_{sufijo}")
    p.cmp_const(EXPIRA_ENT, 0).salto("JNE", malo)
    p.cmp_const(HASH_CERO, 1).salto("JEQ", malo)
    _busca_ejecutado(p, f"vtvr_{sufijo}",
                     ("slot", RETO_OFF),
                     f"ta_vt_fin_{sufijo}")
    p.jmp(malo)
    p.etiqueta(f"ta_vt_vreserva_{sufijo}")
    p.cmp_const(EXPIRA_ENT, 0).salto("JNE", malo)
    p.jmp(f"ta_vt_fin_{sufijo}")
    p.etiqueta(f"ta_vt_fin_{sufijo}")
    return p


def construye(llaves=None):
    decl = list(llaves or LLAVES)
    p = R(declaraciones=decl)
    p.const(7, hi.S_ARENA).n("ALLOC", 0, 7)
    p.const(6, 0)
    n_tes, e_tes = lee_publica()
    assert e_tes == hf.EXPONENTE
    _pin_modulo(p, hi.MOD_IDP_B, n_tes)
    for cliente, mod_b in ((1, MOD_CLI1_B),
                           (2, MOD_CLI2_B)):
        n_cli, e_cli = lee_publica_cliente(cliente)
        assert e_cli == hf.EXPONENTE
        assert n_cli != n_tes
        _pin_modulo(p, mod_b, n_cli)
    for slot in (N_ENT, MAX_FOTO, HAY_MAX, N_RETOS,
                 VETOS, ANCLADAS, hi.SERVIDAS, hi.CTX,
                 NONCE_CLI1, NONCE_CLI2, N_RESERVAS):
        p.pon(slot, 0)
    p.pon(hi.CODIGO_ERROR, ERR_ESTADO)
    # Cero y prev de genesis en cero explicito.
    p.pon(I_ENT, 0).etiqueta("ta_cero")
    p.cmp_const(I_ENT, 64).salto("JAE", "ta_cero_fin")
    p.ld(7, I_ENT).const(1, 0)
    p.n("STORE8X", 1, voidc.pack_x(0, 7, 1, CERO_B))
    p.ld(7, I_ENT).const(1, 0)
    p.n("STORE8X", 1, voidc.pack_x(0, 7, 1, PREV_B))
    p.inc_slot(I_ENT).jmp("ta_cero")
    p.etiqueta("ta_cero_fin")
    # Config argv[1] con disco.leer.
    p.n("READFILE", 1, 2).st(1, hf.CFG)
    p.st(2, hf.CFGLEN)
    hf._cfg_copia(p)
    _cfg_magia(p, b"VOID-TESTIGO-ANCLA1")
    hf._cfg_decimal(p, hi.CLIENTES, 100000)
    hf._cfg_ruta(p, hi.RUTA1)
    hf._cfg_ruta(p, hi.RUTA2)
    _cfg_fin(p)
    # Llave privada del testigo: tiene que ser la
    # de la publica fijada o no arranca.
    _lee_archivo(p, "llave", hi.RUTA1, hi.LLAVE_TXT_B,
                 8192, hi.ESTADO_LEN, "falla_estado",
                 "falla_estado", "ta_llave_leida")
    p.etiqueta("ta_llave_leida")
    p.copia_slot(hf.LLAVE_LEN, hi.ESTADO_LEN)
    with _reubicado(hi.S_RSA_B, hi.S_TABLA_B):
        hf._parsea_hex(p, ord("n"), hf.ARR_N, "n_ta")
        hf._parsea_hex(p, ord("d"), hf.ARR_D, "d_ta")
        p.pon(hf.ESPERA, 0)
        p.ld_arr(1, hf.ARR_N, hf.ESPERA)
        p.const(7, 1).n("AND", 1, 7)
        p.n("JZ", 1, p.lab("invalido"))
        p.pon(hf.ESPERA, 0)
        p.ld_arr(1, hf.ARR_D, hf.ESPERA)
        p.const(7, 1).n("AND", 1, 7)
        p.n("JZ", 1, p.lab("invalido"))
        hf._cmp_llamada(p, hf.ARR_D, hf.ARR_N)
        p.ld(1, hf.CMP_RES).const(7, -1).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
        hf._copia_llamada(p, hf.ARR_D, hi.D_SAVE_B)
    slot_i = _rsa_slot("I")
    for i in range(64):
        miembro = (n_tes >> (32 * i)) & 0xFFFFFFFF
        p.pon(slot_i, i)
        p.ld_arr(1, hf.ARR_N + hi.S_RSA_B, slot_i)
        p.const(7, miembro).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    # Cadena existente: validar entera o no
    # arrancar. Ausente: genesis firmada.
    _lee_archivo(p, "cadena", hi.RUTA2, CAD_B,
                 MAX_CADENA, hi.ESTADO_LEN, "ta_genesis",
                 "falla_estado", "ta_cadena_leida")
    p.etiqueta("ta_genesis")
    p.pon(TIPO_ENT, TIPO_GENESIS).pon(FOTO_ENT, SIN_FOTO)
    p.pon(HASH_OFF, CERO_B).pon(RETO_OFF, CERO_B)
    for slot in (CLIENTE_ENT, NONCE_ENT, RESERVA_ENT,
                 EXPIRA_ENT, AHORA_ENT):
        p.pon(slot, 0)
    _registra(p, "genesis", nueva=True)
    p.jmp("ta_escucha")
    p.etiqueta("ta_cadena_leida")
    p.cmp_const(hi.ESTADO_LEN, REG_B)
    p.salto("JB", "falla_estado")
    p.pon(OFF_ENT, 0).pon(I_ENT, 0)
    p.etiqueta("ta_valida")
    p.cmp_slot(OFF_ENT, hi.ESTADO_LEN)
    p.salto("JAE", "ta_validada")
    p.ld(1, hi.ESTADO_LEN).ld(2, OFF_ENT)
    p.n("SUB", 1, 2).st(1, LEN_TMP)
    p.cmp_const(LEN_TMP, REG_B)
    p.salto("JB", "falla_estado")
    for desp, esperado in ((0, MAGIA_ENT), (8, 2)):
        _campo(p, CAD_B, OFF_ENT, desp, hi.TMPV)
        p.cmp_const(hi.TMPV, esperado)
        p.salto("JNE", "falla_estado")
    for desp, slot in ((16, hi.TMPV), (24, TIPO_ENT),
                       (32, FOTO_ENT),
                       (104, CLIENTE_ENT),
                       (112, NONCE_ENT),
                       (120, RESERVA_ENT),
                       (128, EXPIRA_ENT),
                       (136, AHORA_ENT)):
        _campo(p, CAD_B, OFF_ENT, desp, slot)
    p.cmp_slot(hi.TMPV, I_ENT)
    p.salto("JNE", "falla_estado")
    p.cmp_const(TIPO_ENT, TIPO_LIBERA + 1)
    p.salto("JAE", "falla_estado")
    p.ld(1, OFF_ENT).const(7, CAD_B + 40).n("ADD", 1, 7)
    p.st(1, HASH_OFF)
    p.ld(1, OFF_ENT).const(7, CAD_B + 72).n("ADD", 1, 7)
    p.st(1, RETO_OFF)
    p.copia_slot(AHORA_MS, AHORA_ENT)
    p.cmp_const(I_ENT, 0)
    p.salto("JNE", "ta_valida_tipo")
    # Genesis exacta.
    p.cmp_const(TIPO_ENT, TIPO_GENESIS)
    p.salto("JNE", "falla_estado")
    p.cmp_const(FOTO_ENT, SIN_FOTO)
    p.salto("JNE", "falla_estado")
    for slot in (CLIENTE_ENT, NONCE_ENT, RESERVA_ENT,
                 EXPIRA_ENT, AHORA_ENT):
        p.cmp_const(slot, 0).salto("JNE", "falla_estado")
    _compara32(p, ("slot", HASH_OFF), CERO_B)
    p.cmp_const(hi.IGUALES, 1).salto("JNE", "falla_estado")
    _compara32(p, ("slot", RETO_OFF), CERO_B)
    p.cmp_const(hi.IGUALES, 1).salto("JNE", "falla_estado")
    p.jmp("ta_valida_prev")
    p.etiqueta("ta_valida_tipo")
    p.cmp_const(TIPO_ENT, TIPO_GENESIS)
    p.salto("JEQ", "falla_estado")
    _valida_transicion(p, "arranque")
    p.etiqueta("ta_valida_prev")
    # prev == primeros 32 B de la firma anterior
    # (ceros en la genesis, PREV_B arranca en 0).
    p.ld(1, OFF_ENT).const(7, CAD_B + 144).n("ADD", 1, 7)
    p.st(1, hi.SRC_OFF)
    p.pon(hi.DEST_OFF, PREV_B).pon(hi.CMP_LEN, 32)
    p.n("CALL", p.lab("compara_palabras"))
    p.cmp_const(hi.IGUALES, 1)
    p.salto("JNE", "falla_estado")
    # Firma de la entrada contra publica fijada.
    p.ld(1, OFF_ENT).const(7, CAD_B).n("ADD", 1, 7)
    p.st(1, hi.SRC_OFF)
    p.pon(LEN_TMP, ENT_B)
    p.ld(1, hi.SRC_OFF).const(7, ENT_B).n("ADD", 1, 7)
    p.st(1, hi.DEST_OFF)
    _verifica_en(p, ("slot", hi.SRC_OFF), LEN_TMP,
                 ("slot", hi.DEST_OFF), hi.MOD_IDP_B)
    p.cmp_const(hi.VALIDO_RSA, 1)
    p.salto("JNE", "falla_estado")
    # Estado derivado y cabeza/prev.
    _aplica_estado(p, "valida")
    p.ld(1, OFF_ENT).const(7, CAD_B).n("ADD", 1, 7)
    p.st(1, hi.SRC_OFF)
    p.pon(hi.DEST_OFF, CABEZA_B).pon(hi.CMP_LEN, REG_B)
    p.n("CALL", p.lab("copia_palabras"))
    p.ld(1, OFF_ENT).const(7, CAD_B + ENT_B).n("ADD", 1, 7)
    p.st(1, HASH_OFF)
    _copia32(p, ("slot", HASH_OFF), PREV_B)
    p.inc_slot(I_ENT)
    p.ld(1, OFF_ENT).const(7, REG_B).n("ADD", 1, 7)
    p.st(1, OFF_ENT).jmp("ta_valida")
    p.etiqueta("ta_validada")
    p.cmp_slot(OFF_ENT, hi.ESTADO_LEN)
    p.salto("JNE", "falla_estado")
    p.copia_slot(N_ENT, I_ENT)
    p.cmp_const(N_ENT, MAX_ENT)
    p.salto("JAE", "falla_estado")
    # Escucha efimero solo 127.0.0.1, imprime puerto.
    p.etiqueta("ta_escucha")
    p.pon(hi.CODIGO_ERROR, ERR_RED)
    p.const(4, 0).red_escucha(1, 4).st(1, hi.ESCUCHA_FD)
    p.cmp_const(hi.ESCUCHA_FD, 0)
    p.salto("JL", "falla_red")
    p.ld(4, hi.ESCUCHA_FD).red_puerto(1, 4).n("PRINT", 1)
    # Bucle secuencial: un proceso, una conexion a
    # la vez; la concurrencia se serializa aqui y
    # la reserva de un reto es atomica.
    p.etiqueta("ta_cliente")
    p.cmp_slot(hi.SERVIDAS, hi.CLIENTES)
    p.salto("JAE", "ta_fin")
    p.ld(4, hi.ESCUCHA_FD).red_acepta(1, 4)
    p.st(1, hi.CONN_FD)
    p.cmp_const(hi.CONN_FD, 0)
    p.salto("JL", "ta_cliente_mal")
    p.pon(LEN_TMP, REQ_B)
    _red_lee(p, "peticion", hi.CONN_FD, PET_B, LEN_TMP,
             "ta_corte", "ta_peticion_leida")
    p.etiqueta("ta_corte")
    p.ld(4, hi.CONN_FD).red_cierra(1, 4)
    p.inc_slot(hi.SERVIDAS).inc_slot(VETOS)
    p.jmp("ta_cliente")
    p.etiqueta("ta_cliente_mal")
    p.inc_slot(hi.SERVIDAS).inc_slot(VETOS)
    p.jmp("ta_cliente")
    p.etiqueta("ta_peticion_leida")
    # Forma exacta de la cabecera. Todo rechazo
    # de forma/autenticacion responde en cero:
    # ni ancla, ni firma, ni filtra la cabeza.
    p.pon(CODIGO, COD_FORMATO)
    carga_palabra(p, PET_B, 0, hi.TMPV)
    p.cmp_const(hi.TMPV, MAGIA_REQ)
    p.salto("JNE", "ta_responde_cero")
    carga_palabra(p, PET_B, 8, hi.TMPV)
    p.cmp_const(hi.TMPV, 2)
    p.salto("JNE", "ta_responde_cero")
    for desp, slot in ((16, TIPO_REQ), (24, FOTO_REQ),
                       (96, CLIENTE_REQ),
                       (104, NONCE_REQ),
                       (112, RESERVA_REQ),
                       (120, TTL_REQ),
                       (128, FOTO_RES_SEQ)):
        carga_palabra(p, PET_B, desp, slot)
    p.cmp_const(TIPO_REQ, REQ_LIBERA + 1)
    p.salto("JAE", "ta_responde_cero")
    p.cmp_const(CLIENTE_REQ, 1).salto("JB", "ta_responde_cero")
    p.cmp_const(CLIENTE_REQ, 3).salto("JAE", "ta_responde_cero")
    p.cmp_const(NONCE_REQ, 0).salto("JEQ", "ta_responde_cero")
    _hash_cero(p, PET_B, 32, "foto")
    p.copia_slot(TIPO_OK, HASH_CERO)
    _hash_cero(p, PET_B, 64, "reto")
    # TIPO_OK = foto hash cero; HASH_CERO = reto.
    p.cmp_const(TIPO_REQ, REQ_CABEZA)
    p.salto("JEQ", "ta_forma_cabeza")
    p.cmp_const(FOTO_REQ, SIN_FOTO)
    p.salto("JEQ", "ta_responde_cero")
    p.cmp_const(TIPO_OK, 1).salto("JEQ", "ta_responde_cero")
    p.cmp_const(TIPO_REQ, REQ_CONSULTA_RESERVA)
    p.salto("JEQ", "ta_forma_consulta")
    p.cmp_const(TIPO_REQ, REQ_EJECUCION)
    p.salto("JEQ", "ta_forma_ejecucion")
    # Libera: reto no cero, ttl 0, sin foto_res.
    p.cmp_const(HASH_CERO, 1).salto("JEQ", "ta_responde_cero")
    p.cmp_const(TTL_REQ, 0).salto("JNE", "ta_responde_cero")
    p.cmp_const(FOTO_RES_SEQ, 0).salto("JNE", "ta_responde_cero")
    _hash_cero(p, PET_B, 136, "fres")
    p.cmp_const(HASH_CERO, 1).salto("JNE", "ta_responde_cero")
    p.jmp("ta_autentica")
    p.etiqueta("ta_forma_cabeza")
    for slot in (FOTO_REQ, RESERVA_REQ, TTL_REQ,
                 FOTO_RES_SEQ):
        p.cmp_const(slot, 0).salto("JNE", "ta_responde_cero")
    p.cmp_const(TIPO_OK, 1).salto("JNE", "ta_responde_cero")
    p.cmp_const(HASH_CERO, 1).salto("JNE", "ta_responde_cero")
    _hash_cero(p, PET_B, 136, "fres_cab")
    p.cmp_const(HASH_CERO, 1).salto("JNE", "ta_responde_cero")
    p.jmp("ta_autentica")
    p.etiqueta("ta_forma_consulta")
    p.cmp_const(RESERVA_REQ, 0).salto("JNE", "ta_responde_cero")
    p.cmp_const(FOTO_RES_SEQ, 0).salto("JNE", "ta_responde_cero")
    p.cmp_const(HASH_CERO, 1)
    p.salto("JEQ", "ta_forma_consulta_sin_reto")
    p.cmp_const(TTL_REQ, 1).salto("JB", "ta_responde_cero")
    p.cmp_const(TTL_REQ, TTL_MAX_MS + 1)
    p.salto("JAE", "ta_responde_cero")
    p.jmp("ta_forma_fres_cero")
    p.etiqueta("ta_forma_consulta_sin_reto")
    p.cmp_const(TTL_REQ, 0).salto("JNE", "ta_responde_cero")
    p.etiqueta("ta_forma_fres_cero")
    _hash_cero(p, PET_B, 136, "fres_con")
    p.cmp_const(HASH_CERO, 1).salto("JNE", "ta_responde_cero")
    p.jmp("ta_autentica")
    p.etiqueta("ta_forma_ejecucion")
    p.cmp_const(HASH_CERO, 1).salto("JEQ", "ta_responde_cero")
    p.cmp_const(TTL_REQ, 0).salto("JNE", "ta_responde_cero")
    p.cmp_const(FOTO_RES_SEQ, SIN_FOTO)
    p.salto("JEQ", "ta_responde_cero")
    _hash_cero(p, PET_B, 136, "fres_eje")
    p.cmp_const(HASH_CERO, 1).salto("JEQ", "ta_responde_cero")
    # Autenticacion en signos: firma de la
    # cabecera contra la publica fijada del
    # cliente, y nonce mayor que el ultimo
    # anclado de ese cliente.
    p.etiqueta("ta_autentica")
    p.pon(CODIGO, COD_NO_AUTENTICADO)
    p.pon(LEN_TMP, CAB_REQ_B)
    p.cmp_const(CLIENTE_REQ, 1)
    p.salto("JEQ", "ta_auth_cli1")
    _verifica_en(p, PET_B, LEN_TMP, PET_B + CAB_REQ_B,
                 MOD_CLI2_B)
    p.jmp("ta_auth_fin")
    p.etiqueta("ta_auth_cli1")
    _verifica_en(p, PET_B, LEN_TMP, PET_B + CAB_REQ_B,
                 MOD_CLI1_B)
    p.etiqueta("ta_auth_fin")
    p.cmp_const(hi.VALIDO_RSA, 1)
    p.salto("JNE", "ta_responde_cero")
    p.pon(CODIGO, COD_NONCE_REPLAY)
    p.cmp_const(CLIENTE_REQ, 1)
    p.salto("JEQ", "ta_nonce_cli1")
    p.cmp_slot(NONCE_CLI2, NONCE_REQ)
    p.salto("JAE", "ta_responde_cero")
    p.jmp("ta_decide")
    p.etiqueta("ta_nonce_cli1")
    p.cmp_slot(NONCE_CLI1, NONCE_REQ)
    p.salto("JAE", "ta_responde_cero")
    p.etiqueta("ta_decide")
    p.tiempo_ahora(1).st(1, AHORA_MS)
    p.cmp_const(AHORA_MS, 0).salto("JEQ", "falla_estado")
    p.cmp_const(TIPO_REQ, REQ_CABEZA)
    p.salto("JEQ", "ta_cabeza")
    p.cmp_const(N_ENT, MAX_ENT)
    p.salto("JAE", "falla_estado")
    # Slots de la entrada a anclar.
    p.copia_slot(FOTO_ENT, FOTO_REQ)
    p.copia_slot(CLIENTE_ENT, CLIENTE_REQ)
    p.copia_slot(NONCE_ENT, NONCE_REQ)
    p.copia_slot(RESERVA_ENT, RESERVA_REQ)
    p.copia_slot(AHORA_ENT, AHORA_MS)
    p.pon(EXPIRA_ENT, 0)
    p.pon(HASH_OFF, PET_B + 32).pon(RETO_OFF, PET_B + 64)
    p.cmp_const(TIPO_REQ, REQ_LIBERA)
    p.salto("JEQ", "ta_libera")
    # Rollback contra la maxima anclada primero.
    p.copia_slot(TIPO_ENT, TIPO_REQ)
    _rollback_malo(p, "req", "ta_veto_rollback")
    # Replay: reto ya ejecutado (reserva o
    # ejecucion con reto no cero).
    _hash_cero(p, PET_B, 64, "reto_decide")
    p.cmp_const(HASH_CERO, 1).salto("JEQ", "ta_consulta")
    _busca_ejecutado(p, "req", PET_B + 64,
                     "ta_veto_replay")
    p.cmp_const(TIPO_REQ, REQ_EJECUCION)
    p.salto("JEQ", "ta_ejecucion")
    # Reserva atomica: otra activa no expirada
    # del mismo reto veta codigo 12 anotado.
    _busca_reserva_reto(p, "req", PET_B + 64)
    p.cmp_const(HAY_RES, 1).salto("JEQ", "ta_veto_reserva_existe")
    p.pon(TIPO_ENT, TIPO_RESERVA)
    p.copia_slot(RESERVA_ENT, N_ENT)
    p.ld(1, AHORA_MS).ld(2, TTL_REQ).n("ADD", 1, 2)
    p.st(1, EXPIRA_ENT)
    p.jmp("ta_acepta")
    p.etiqueta("ta_consulta")
    p.pon(TIPO_ENT, TIPO_CONSULTA)
    p.jmp("ta_acepta")
    p.etiqueta("ta_ejecucion")
    _busca_reserva_seq(p, "eje", RESERVA_REQ)
    p.cmp_const(HAY_RES, 1).salto("JNE", "ta_veto_reserva")
    p.cmp_const(RES_ESTADO, 1).salto("JNE", "ta_veto_reserva")
    p.cmp_slot(RES_CLIENTE, CLIENTE_REQ)
    p.salto("JNE", "ta_veto_reserva")
    _compara_reserva_campo(p, 0, PET_B + 64)
    p.cmp_const(hi.IGUALES, 1).salto("JNE", "ta_veto_reserva")
    p.cmp_slot(RES_FOTO_SEQ, FOTO_RES_SEQ)
    p.salto("JNE", "ta_veto_reserva")
    _compara_reserva_campo(p, 32, PET_B + 136)
    p.cmp_const(hi.IGUALES, 1).salto("JNE", "ta_veto_reserva")
    p.cmp_slot(RES_EXPIRA, AHORA_MS)
    p.salto("JB", "ta_veto_reserva")
    p.cmp_slot(RES_FOTO_SEQ, FOTO_REQ)
    p.salto("JAE", "ta_veto_reserva")
    p.pon(TIPO_ENT, TIPO_EJECUCION)
    p.jmp("ta_acepta")
    p.etiqueta("ta_libera")
    _busca_ejecutado(p, "lib", PET_B + 64,
                     "ta_veto_replay")
    _busca_reserva_seq(p, "lib", RESERVA_REQ)
    p.cmp_const(HAY_RES, 1).salto("JNE", "ta_veto_reserva")
    p.cmp_const(RES_ESTADO, 1).salto("JNE", "ta_veto_reserva")
    p.cmp_slot(RES_CLIENTE, CLIENTE_REQ)
    p.salto("JNE", "ta_veto_reserva")
    _compara_reserva_campo(p, 0, PET_B + 64)
    p.cmp_const(hi.IGUALES, 1).salto("JNE", "ta_veto_reserva")
    p.cmp_slot(RES_FOTO_SEQ, FOTO_REQ)
    p.salto("JNE", "ta_veto_reserva")
    _compara_reserva_campo(p, 32, PET_B + 32)
    p.cmp_const(hi.IGUALES, 1).salto("JNE", "ta_veto_reserva")
    p.pon(TIPO_ENT, TIPO_LIBERA)
    p.jmp("ta_acepta")
    p.etiqueta("ta_acepta")
    _registra(p, "acepta", nueva=False)
    p.pon(CODIGO, COD_OK).inc_slot(ANCLADAS)
    p.jmp("ta_responde_entrada")
    p.etiqueta("ta_veto_rollback")
    p.pon(TIPO_ENT, TIPO_VETO_ROLLBACK)
    p.pon(CODIGO, COD_VETO)
    p.jmp("ta_veto")
    p.etiqueta("ta_veto_replay")
    p.pon(TIPO_ENT, TIPO_VETO_REPLAY)
    p.pon(CODIGO, COD_VETO)
    p.jmp("ta_veto")
    p.etiqueta("ta_veto_reserva_existe")
    p.copia_slot(RESERVA_ENT, RES_SEQ)
    p.jmp("ta_veto_reserva_pon")
    p.etiqueta("ta_veto_reserva")
    p.copia_slot(RESERVA_ENT, RESERVA_REQ)
    p.etiqueta("ta_veto_reserva_pon")
    p.pon(TIPO_ENT, TIPO_VETO_RESERVA)
    p.pon(CODIGO, COD_VETO_RESERVA)
    p.pon(EXPIRA_ENT, 0)
    p.etiqueta("ta_veto")
    _registra(p, "veto", nueva=False)
    p.inc_slot(VETOS)
    p.jmp("ta_responde_entrada")
    p.etiqueta("ta_cabeza")
    p.pon(CODIGO, COD_OK)
    p.jmp("ta_responde_cabeza")
    # Respuesta: codigo + entrada recien anclada,
    # cabeza vigente, o todo cero si formato o
    # autenticacion fallaron.
    p.etiqueta("ta_responde_entrada")
    pon_palabra(p, RESPUESTA_B, 0, ("slot", CODIGO))
    p.pon(hi.SRC_OFF, ENTRADA_B)
    p.pon(hi.DEST_OFF, RESPUESTA_B + 8)
    p.pon(hi.CMP_LEN, REG_B)
    p.n("CALL", p.lab("copia_palabras"))
    p.jmp("ta_envia")
    p.etiqueta("ta_responde_cabeza")
    pon_palabra(p, RESPUESTA_B, 0, ("slot", CODIGO))
    p.pon(hi.SRC_OFF, CABEZA_B)
    p.pon(hi.DEST_OFF, RESPUESTA_B + 8)
    p.pon(hi.CMP_LEN, REG_B)
    p.n("CALL", p.lab("copia_palabras"))
    p.jmp("ta_envia")
    p.etiqueta("ta_responde_cero")
    p.pon(I_ENT, 0)
    p.etiqueta("ta_cero_resp")
    p.cmp_const(I_ENT, RESP_B)
    p.salto("JAE", "ta_cero_resp_fin")
    p.ld(7, I_ENT).const(1, 0)
    p.n("STORE8X", 1, voidc.pack_x(0, 7, 1, RESPUESTA_B))
    p.inc_slot(I_ENT).jmp("ta_cero_resp")
    p.etiqueta("ta_cero_resp_fin")
    pon_palabra(p, RESPUESTA_B, 0, ("slot", CODIGO))
    p.inc_slot(VETOS)
    p.etiqueta("ta_envia")
    p.pon(LEN_TMP, RESP_B)
    _red_escribe(p, "respuesta", hi.CONN_FD,
                 RESPUESTA_B, LEN_TMP,
                 "ta_envia_fin", "ta_envia_fin")
    p.etiqueta("ta_envia_fin")
    p.ld(4, hi.CONN_FD).red_cierra(1, 4)
    p.inc_slot(hi.SERVIDAS)
    p.jmp("ta_cliente")
    p.etiqueta("ta_fin")
    p.ld(4, hi.ESCUCHA_FD).red_cierra(1, 4)
    for slot in (hi.SERVIDAS, ANCLADAS, VETOS, N_ENT):
        p.ld(1, slot).n("PRINT", 1)
    p.ld(1, N_ENT).const(7, 1).n("SUB", 1, 7)
    p.n("PRINT", 1)
    p.ld(1, MAX_FOTO).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    # Fatales: 0 <codigo> exit 9.
    p.etiqueta("falla_estado")
    p.pon(hi.CODIGO_ERROR, ERR_ESTADO).jmp("fatal")
    p.etiqueta("falla_red")
    p.pon(hi.CODIGO_ERROR, ERR_RED).jmp("fatal")
    p.etiqueta("invalido").jmp("fatal")
    p.etiqueta("fatal")
    p.const(1, 0).n("PRINT", 1)
    p.ld(1, hi.CODIGO_ERROR).n("PRINT", 1)
    p.const(7, 9).n("EXIT", 7)
    _sub_comunes(p)
    _sub_verifica_rsa(p, hi.S_RSA_B)
    _sub_firma_rsa(p, hi.S_RSA_B, hi.S_TABLA_B)
    _subrutinas_rsa(p, hi.S_RSA_B)
    return p


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "testigo-ancla.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"testigo-ancla.signos: "
          f"{len(prog.nodes) + 1} nodos, "
          f"{len(prog.signos().encode())} B")
