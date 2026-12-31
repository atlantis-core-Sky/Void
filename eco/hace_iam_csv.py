#!/usr/bin/env python3
# void v93 producto IAM con entrada humana en
# signos, sin op nuevo: eco/iam-csv lee el CSV de
# usuarios de argv[1] solo con llave disco.leer
# (READFILE), aplica las mismas reglas de
# iam-centinela v92 y solo ejecuta (simulado:
# escribe iam-csv-recibo.bin en el cwd con llave
# archivo.escribir) si el humano aprueba la
# propuesta exacta: el token decimal de la huella
# FNV-1a64 de la propuesta tiene que vivir en
# iam-csv-aprueba.txt en el cwd (llave
# archivo.leer, ruta confinada). Sin token, con
# token de otra propuesta o con basura: veto
# exit 7, ejecutadas=0 y el recibo no se toca.
# Nodo humano.aprueba en el grafo, prohibiciones
# SIN_RED_ENVIAR y SIN_AZAR declaradas; sin red,
# sin azar, sin hilos, sin disco.escribir (eso
# pisaria argv[1]): minimo privilegio. Llaves con
# efecto sin las que no compila en x86 ni en ARM
# gen0/gen1: disco.leer, archivo.leer y
# archivo.escribir; SIN_DISCO tambien lo prohibe.
# El nodo humano.aprueba es declaracion (como en
# v92): la compuerta real es el token en corrida.
#
# Formato de entrada (CSV estricto, sin comillas):
# cabecera exacta
# id,nombre,riesgo,activo,privilegio,dias_inactivo,sesiones
# y una fila por usuario con los mismos campos.
# Lineas LF o CRLF, la ultima puede no traer
# salto; sin lineas en blanco, sin espacios, sin
# BOM, sin campos extra ni faltantes. Numeros
# decimales canonicos (sin signo, sin ceros a la
# izquierda salvo el 0 solo): id 1..2^64-1
# estrictamente creciente, riesgo 0..100, activo
# 0/1, privilegio 0..4, dias_inactivo 0..36500,
# sesiones 0..10000, n<=100000. Nombre seguro:
# 1..32 caracteres [A-Za-z0-9._-], empieza y
# termina en alfanumerico y sin ".." (nada de
# comas, comillas, espacios, control ni formula
# de hoja de calculo: el primer caracter jamas
# es = + - @). PRINT solo imprime numeros, asi
# que cada propuesta sale como cuadrupla
# (id, accion, motivo, fnv_nombre) donde
# fnv_nombre es el FNV-1a64 de los bytes del
# nombre: el humano cruza id contra su CSV y el
# token/recibo ligan tambien el nombre exacto,
# cambiar un nombre invalida la aprobacion.
#
# Reglas identicas a v92, una propuesta por
# usuario, en orden: activo dias>=90 priv>=3
# -> 3/1; activo dias>=90 riesgo>=80 -> 3/2;
# activo dias>=180 -> 3/5; activo priv>=4
# riesgo>=80 -> 2/3; activo sesiones>=5
# riesgo>=80 -> 1/4; inactivo sesiones>0 ->
# 1/6; inactivo priv>=3 -> 2/7. Accion 1 revocar
# sesiones, 2 bajar privilegio a 1, 3 desactivar.
#
# Token: FNV-1a64 sobre las palabras u64 LE
# [magia "IAM-PCSV", 1, n, propuestas, accion1,
# accion2, accion3] y por propuesta [id, accion,
# motivo, fnv_nombre]. Magia distinta de v92: un
# token del binario nunca aprueba el CSV ni al
# reves. El token se imprime en el veto pa' que
# el humano lo copie si aprueba: compuerta
# humana contra ejecutar por error, no firma ni
# identidad de quien aprueba.
#
# Salida PRINT, un numero por linea: modo, n,
# propuestas, conteos accion 1/2/3, cuadruplas
# (id, accion, motivo, fnv_nombre), token,
# ejecutadas, fnv_recibo. Modo 7 = veto exit 7,
# modo 1 = ejecutado simulado exit 0. Error de
# formato o de recibo: "0 <codigo>" exit 9 (4001
# cabecera, 4002 tamano/n, 4003 registro, 4004
# recibo). Entrada ausente: READFILE sale 3.
#
# Recibo iam-csv-recibo.bin (u64 LE): cabecera
# [magia "VOID-IAC", 1, propuestas, token],
# registros [id, accion, motivo, fnv_nombre, 1]
# (1 = simulado, nada real se toco) y al final el
# FNV-1a64 de todos los bytes anteriores, pa'
# recalcularlo fuera. Sin emojis.
import os, struct, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
from hace_iam import (Q, pon_bytes, LLAVES,
                      propuesta_de, fnv1a64,
                      FNV_BASE, FNV_PRIMO)

CABECERA = (b"id,nombre,riesgo,activo,privilegio,"
            b"dias_inactivo,sesiones")
MAGIA_PROP = int.from_bytes(b"IAM-PCSV", "little")
MAGIA_RECIBO = int.from_bytes(b"VOID-IAC", "little")
VERSION = 1
N_MAX = 100000
NOMBRE_MAX = 32
# Fila mas larga posible con CRLF: id 20 + nombre
# 32 + riesgo 3 + activo 1 + privilegio 1 + dias
# 5 + sesiones 5 + 6 comas + CRLF = 76 B.
TAM_MAX = len(CABECERA) + 2 + N_MAX * 76
RUTA_APRUEBA = b"iam-csv-aprueba.txt\x00"
RUTA_RECIBO = b"iam-csv-recibo.bin\x00"

ERR_CABECERA = 4001
ERR_TAMANO = 4002
ERR_REGISTRO = 4003
ERR_RECIBO = 4004

# Arena: slots 0..511, rutas/token/cabecera en
# 512..1023, propuestas en 4096 (4 u64 c/u),
# recibo despues (5 u64 por propuesta).
PROP_B = 4096
RECIBO_B = PROP_B + N_MAX * 32
ARENA_TAM = 8388608
assert RECIBO_B + 32 + N_MAX * 40 + 8 <= ARENA_TAM
RUTA_APR_B = 512
RUTA_REC_B = 544
TOKEN_B = 576
DEC_B = 640
REV_B = 672
HDR_B = 704

(BASE, TAM, N, I, PROPUESTAS, ACC1, ACC2, ACC3,
 F_ID, F_RIESGO, F_ACTIVO, F_PRIV, F_DIAS, F_SES,
 ID_ANT, ACCION, MOTIVO, IDXQ, H, FNV_IN, FNV_PTR,
 FNV_LEN, FNV_I, TOKEN, FD, LEIDO, DEC_LEN, TMPV,
 MODO, EJECUTADAS, FNV_REC, CODIGO, OFF, POS,
 CAMPO, VAL, DIGITOS, NOM_LEN, NOM_FNV, PREV,
 BYTE, LIM_DIG, AVANCE) = range(43)


def carga_byte(p):
    # BYTE = entrada[POS].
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
    pon_bytes(p, HDR_B, CABECERA)
    p.pon(N, 0).pon(PROPUESTAS, 0).pon(ACC1, 0)
    p.pon(ACC2, 0).pon(ACC3, 0).pon(ID_ANT, 0)
    p.pon(EJECUTADAS, 0).pon(FNV_REC, 0).pon(TOKEN, 0)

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

    # Aprobacion: iam-csv-aprueba.txt en el cwd.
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
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, TOKEN_B).n("ADD", 5, 7)
    p.const(7, 1).archivo_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JNE", "apr_veto")
    p.etiqueta("apr_cierra")
    p.ld(4, FD).archivo_cierra(1, 4)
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

    p.etiqueta("veto")
    p.pon(MODO, 7).pon(EJECUTADAS, 0).pon(FNV_REC, 0)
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
            ("falla_recibo", ERR_RECIBO)):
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
    return p


# Oraculo Python: mismo formato y reglas v92, pa'
# verificar casos exactos sin confiar en signos.
# Registro: (id, nombre, riesgo, activo,
# privilegio, dias_inactivo, sesiones).
def nombre_valido(nombre):
    if not 1 <= len(nombre) <= NOMBRE_MAX:
        return False
    if not nombre[0].isalnum() or \
            not nombre[-1].isalnum():
        return False
    if ".." in nombre:
        return False
    return all(c.isalnum() or c in "._-"
               for c in nombre)


def empaqueta_csv(registros, salto="\n",
                  final=True):
    lineas = [CABECERA.decode()]
    for r in registros:
        assert nombre_valido(r[1]), r
        lineas.append(",".join(
            [str(r[0]), r[1]] +
            [str(x) for x in r[2:]]))
    texto = salto.join(lineas)
    if final:
        texto += salto
    return texto.encode()


def analiza(registros):
    props = []
    for r in registros:
        pr = propuesta_de((r[0], r[2], r[3], r[4],
                           r[5], r[6]))
        if pr:
            props.append((r[0], pr[0], pr[1],
                          fnv1a64(r[1].encode())))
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
        palabras += [x[0], x[1], x[2], x[3], 1]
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
    with open(os.path.join(ECO, "iam-csv.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"iam-csv.signos: "
          f"{len(prog.nodes) + 1} nodos")
