#!/usr/bin/env python3
# void v199: avisos def-use en diagnostica/
# autor/recibo (uso cero seguro/posible, POP
# sin PUSH, escritura muerta inmediata,
# inalcanzable agrupado). Avisos, no errores:
# registros nacen en cero por spec, valido y
# exit no cambian. Cap 50 con total/truncado.
# Base v192: autor nombre exacto canonico;
# v191 diagnostico ancla externa6 y
# falta-huella a su nodo, sugerencia propia
# pa' FORMA con b / forma no entera /
# externa6 imposible, y autor fallido
# reporta capacidades/prohibiciones
# declaradas (minimo privilegio visible en
# el bucle de reparacion). Sin ops nuevas.
# Base v188: autor compacto JSON y
# diagnostico con sugerencia de
# reparacion (v186; v188 ancla conflictos
# SIN_*/sin EXIT, nombra la op en paquete
# imposible, arregla READFILE distintos y
# autor reporta prohibiciones declaradas). Base v177: fuzz adversarial;
# espejo exacto del compilador, sin crash
# con entrada hostil. Base v118:
# herramientas pa' una IA externa.
# Lee programas .signos en UTF-8, recalcula la
# huella, valida forma/llaves/etiquetas/registros
# sin ejecutar, compila con la cadena real
# signos -> voidc-auto y corre dejando recibo.
# Solo biblioteca estandar. Sin emojis.
# Uso: python3 ia/void_ia.py --help
import argparse, hashlib, json, os, re, shlex, shutil
import subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
VERSION = "experimental"

def _hash_archivo(ruta):
    try:
        with open(ruta, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None

def _rel(ruta):
    try:
        rel = os.path.relpath(os.path.abspath(ruta), RAIZ)
    except Exception:
        return os.path.basename(str(ruta))
    # Fuera del arbol: solo basename, sin filtrar
    # la ruta local ni cadenas ../ en el JSON.
    if rel == ".." or rel.startswith(".." + os.sep):
        return os.path.basename(str(ruta))
    return rel

SIGNOS = {1: "◈", 2: "⟁", 3: "⚷", 4: "∅", 5: "▦",
          6: "◷", 7: "✓", 8: "№", 9: "↻", 10: "⌫",
          11: "⇪", 12: "⊘", 13: "⍟", 14: "⚿",
          15: "▤", 16: "⦸", 17: "⚸", 18: "⍰",
          19: "◐", 20: "⧗", 21: "◆", 22: "⇄",
          23: "⊕", 24: "⊖", 25: "⊗", 26: "∕",
          27: "%", 28: "∧", 29: "∨", 30: "⊻",
          31: "≪", 32: "≫", 33: "≟", 34: "↪",
          35: "◌", 36: "●", 37: "=", 38: "≠",
          39: "<", 40: "≥", 41: "≺", 42: "≽",
          43: "⚑", 44: "↓", 45: "↑", 46: "⇓",
          47: "⇑", 48: "▣", 49: "⎙", 50: "⏻",
          51: "⤴", 52: "⤵", 53: "⇩", 54: "⇧",
          55: "⇥", 56: "⇤", 57: "⚶", 58: "{",
          59: "}", 60: "[", 61: "]", 62: "+",
          63: "~", 64: "@", 65: "§", 66: "≋",
          67: "⌁", 68: "⚴", 69: "⏱", 70: "⌛",
          71: "▥", 72: "⚹", 73: "⚺", 74: "⌖",
          75: "⚳", 76: "⚄", 77: "⚅", 78: "⊝",
          79: "⬡", 80: "⬢", 81: "⬣", 82: "⬤",
          83: "⬥"}
SIGNO_OP = {v: k for k, v in SIGNOS.items()}
NOMBRES = {
    1: "FORMA", 2: "FLUJO_CAZA", 3: "LLAVE_RED_LEER",
    4: "SIN_DISCO", 5: "ARENA", 6: "PRESUPUESTO_MS",
    7: "PRUEBA_RIESGO", 8: "N", 9: "REPS",
    10: "EFECTO_DISCO", 11: "EFECTO_RED_ENVIAR",
    12: "SIN_RED_ENVIAR", 13: "HUELLA",
    14: "LLAVE_DISCO_LEER", 15: "FUENTE_ARCHIVO",
    16: "ACCION_REVOCA_SIM",
    17: "LLAVE_SESION_REVOCAR", 18: "HUMANO_APRUEBA",
    19: "SOMBRA", 20: "REGISTRO", 21: "CONST",
    22: "MOV", 23: "ADD", 24: "SUB", 25: "MUL",
    26: "DIV", 27: "MOD", 28: "AND", 29: "OR",
    30: "XOR", 31: "SHL", 32: "SHR", 33: "CMP",
    34: "JMP", 35: "JZ", 36: "JNZ", 37: "JEQ",
    38: "JNE", 39: "JB", 40: "JAE", 41: "JL",
    42: "JGE", 43: "LABEL", 44: "LOAD8",
    45: "STORE8", 46: "LOAD64", 47: "STORE64",
    48: "ALLOC", 49: "PRINT", 50: "EXIT",
    51: "CALL", 52: "RET", 53: "PUSH", 54: "POP",
    55: "READFILE", 56: "WRITEFILE",
    57: "LLAVE_DISCO_ESCRIBIR", 58: "LOAD8X",
    59: "STORE8X", 60: "LOAD64X", 61: "STORE64X",
    62: "ADD64X", 63: "VEC", 64: "HILO",
    65: "LLAVE_HILO", 66: "ANCHO", 67: "RED",
    68: "LLAVE_RED", 69: "TIEMPO", 70: "LLAVE_TIEMPO",
    71: "ARCHIVO", 72: "LLAVE_ARCHIVO_LEER",
    73: "LLAVE_ARCHIVO_ESCRIBIR", 74: "EXTERNA",
    75: "LLAVE_EXTERNA", 76: "AZAR",
    77: "LLAVE_AZAR", 78: "SIN_AZAR", 79: "EXTERNA6",
    80: "LLAVE_EXTERNA6", 81: "LLAVE_EXTERNA6B",
    82: "RED6", 83: "LLAVE_RED6"}
# Efecto -> llaves que lo habilitan (una basta si
# hay tupla). ARCHIVO se revisa por sub-op abajo.
EFECTO_LLAVE = {
    48: (5,), 49: (20,), 55: (14,), 56: (57,),
    64: (65,), 67: (68,), 69: (70,), 74: (75,),
    76: (77,), 79: (80, 81), 82: (83,)}
ARCHIVO_LEER = {0, 2, 9}
ARCHIVO_ESCRIBIR = {1, 3, 7, 8, 10, 11, 12}
# a y b son registros 0..7.
REG_AB = set(range(22, 34)) | {44, 45, 46, 47, 48,
                               55, 56}
# Solo a es registro; b es constante/paquete.
REG_A = {21, 49, 50, 53, 54, 58, 59, 60, 61, 62,
         63, 64, 66, 67, 69, 71, 74, 76, 79, 82}
SALTO_ETIQUETA = {34, 37, 38, 39, 40, 41, 42, 51}
PATRON = re.compile(r"^(.+?)(\d*)(?::(\d+))?$")


def varint(x):
    out = bytearray()
    while True:
        b = x & 0x7F
        x >>= 7
        out.append(b | (0x80 if x else 0))
        if not x:
            return bytes(out)


def codifica(nodos):
    out = b"\xa7\x02" + varint(len(nodos))
    for op, a, b in nodos:
        out += varint(op) + varint(a) + varint(b)
    return out


def huella_de(nodos):
    h = 2166136261
    for byte in codifica(
            [n for n in nodos if n[0] != 13]):
        h = ((h ^ byte) * 16777619) & 0xFFFFFFFF
    return h


def a_signos(nodos):
    partes = []
    for op, a, b in nodos:
        s = SIGNOS[op]
        if a or b:
            s += str(a)
        if b:
            s += ":" + str(b)
        partes.append(s)
    return "·".join(partes)


def parsea(texto):
    """Devuelve (nodos, errores). No ejecuta nada."""
    errores = []
    if not isinstance(texto, str):
        return [], ["programa no es texto"]
    if texto.count("·") > 200001:
        return [], ["programa pasa de 200002 nodos"]
    # Texto canonico total v121: una linea, un LF
    # final opcional, sin espacios.
    if texto.endswith("\n"):
        texto = texto[:-1]
    if not texto:
        return [], ["programa vacio"]
    if any(c in texto for c in " \t\r\n"):
        errores.append(
            "texto no canonico: espacio o salto")
    nodos = []
    for i, parte in enumerate(texto.split("·")):
        if not parte:
            errores.append(f"nodo {i}: vacio")
            continue
        signo = parte[0]
        if signo not in SIGNO_OP:
            errores.append(
                f"nodo {i}: signo desconocido {signo!r} "
                "(si vino de PDF, glifo corrupto)")
            continue
        resto = parte[1:]
        def digitos(x):
            return bool(x) and all(
                c in "0123456789" for c in x)
        if ":" in resto:
            a_s, _, b_s = resto.partition(":")
            if not digitos(a_s) or not digitos(b_s):
                errores.append(
                    f"nodo {i}: operandos mal {parte!r}")
                continue
            if (len(a_s) > 1 and a_s[0] == "0") or \
                    (len(b_s) > 1 and b_s[0] == "0"):
                errores.append(
                    f"nodo {i}: cero a la izquierda")
                continue
            if len(a_s) > 20 or len(b_s) > 20:
                errores.append(
                    f"nodo {i}: numero pasa de u64")
                continue
            a, b = int(a_s), int(b_s)
            if b == 0:
                errores.append(
                    f"nodo {i}: b=0 explicito no "
                    "canonico")
                continue
        elif resto == "" or digitos(resto):
            if len(resto) > 1 and resto[0] == "0":
                errores.append(
                    f"nodo {i}: cero a la izquierda")
                continue
            if len(resto) > 20:
                errores.append(
                    f"nodo {i}: numero pasa de u64")
                continue
            a, b = int(resto or 0), 0
            if resto and a == 0:
                errores.append(
                    f"nodo {i}: cero explicito no "
                    "canonico")
                continue
        else:
            errores.append(
                f"nodo {i}: operandos mal {parte!r}")
            continue
        if a > 0xFFFFFFFFFFFFFFFF \
                or b > 0xFFFFFFFFFFFFFFFF:
            errores.append(
                f"nodo {i}: numero pasa de u64")
            continue
        nodos.append((SIGNO_OP[signo], a, b))
    return nodos, errores


def _vec_valido(a, b):
    sub = b & 15
    if sub in (1, 2, 13):
        return not (b >> 44) and ((b >> 7) & 7) != 4
    if sub in (3, 4, 5, 6, 7, 12, 14, 8, 9, 10, 11):
        return not (b >> 7)
    return b == sub and (sub == 0 or a == 0)


def _hilo_valido(a, b):
    sub = b & 15
    if sub > 7:
        return False
    if sub == 0:
        return True
    if sub in (2, 7):
        return b == sub and (sub == 2 or a == 0)
    if sub in (3, 4):
        return b < 1024
    return b < 128


def _ancho_valido(a, b):
    sub = b & 31
    if sub > 16:
        return False
    if sub in (1, 2, 13):
        return not (b >> 45) and ((b >> 8) & 7) != 4
    if sub in (3, 4, 5, 6, 7, 12, 14, 8, 9, 10, 11):
        return b < 256
    return b == sub and (sub != 15 or a == 0)


def _red_valido(b, red6=False):
    sub = b & 15
    if red6 and sub not in (0, 1, 3, 4, 5, 6, 8, 9):
        return False
    if not red6 and sub == 10:
        return b == sub
    if sub in (3, 4, 7, 11, 12, 13, 14, 15):
        return b < 8192
    if sub == 8:
        return b < 1024
    return b < 128


def _tiempo_valido(b):
    sub = b & 15
    if sub > 6:
        return False
    if sub in (0, 2, 6):
        return b == sub
    if sub == 4:
        return b < 1024
    return b < 128


def _archivo_valido(b):
    sub = b & 15
    if sub > 12:
        return False
    if sub in (9, 10):
        return b < 65536
    if sub in (2, 3, 6):
        return b < 8192
    if sub == 11:
        return b < 1024
    return b < 128


def _externa_valido(b):
    sub = b & 15
    if sub > 3:
        return False
    if sub in (1, 2):
        return b < 8192
    return b < 128


def _llave_externa_valida(a, b):
    if a >> 48 or not (a >> 32) & 0xFFFF:
        return False
    if not 1 <= (a & 0xFF) <= 223:
        return False
    return bool(b & 0xFFFFFFFF) and bool(b >> 32)


def _llave_externa6_valida(hi, lo, meta_a, meta_b):
    if meta_a >> 48 or not meta_a & 0xFFFF:
        return False
    if not meta_a >> 16 or meta_b >> 32 or not meta_b:
        return False
    if hi == 0 and lo == 0:
        return False
    if hi >> 56 == 0xFF:
        return False
    if hi >> 54 in (0x3FA, 0x3FB):
        return False
    if hi == 0 and lo >> 32 == 0xFFFF:
        return False
    if hi == 0 and lo >> 32 == 0 and lo != 1:
        return False
    return True


SALTO_COND_IA = {37, 38, 39, 40, 41, 42}
FAMILIAS_IO_IA = {
    "RED": {67, 68}, "RED6": {82, 83},
    "EXTERNA": {74, 75},
    "EXTERNA6": {79, 80, 81}}


def valida(nodos):
    """Errores de forma/llave/etiqueta/registro.

    v177: espejo exacto de voidc.check /
    check_general. Entrada hostil (op fuera de
    rango, nodo corto, tipos no enteros, bool,
    a/b fuera de u64) devuelve errores, nunca
    truena con KeyError/IndexError.
    """
    if not isinstance(nodos, (list, tuple)) or not nodos:
        return ["sin nodos"]
    errores = []
    limpios = []
    for i, nodo in enumerate(nodos):
        if not isinstance(nodo, (list, tuple)) \
                or len(nodo) != 3:
            errores.append(f"nodo {i}: no es (op,a,b)")
            continue
        op, a, b = nodo
        if any(type(x) is not int for x in nodo):
            errores.append(f"nodo {i}: op/a/b no enteros")
            continue
        if not 1 <= op <= 83:
            errores.append(f"nodo {i}: op {op} imposible")
            continue
        if not 0 <= a <= 0xFFFFFFFFFFFFFFFF \
                or not 0 <= b <= 0xFFFFFFFFFFFFFFFF:
            errores.append(f"nodo {i}: a/b fuera de u64")
            continue
        limpios.append((op, a, b))
    if errores:
        return errores
    nodos = limpios
    ops = [n[0] for n in nodos]
    if ops[0] != 1:
        return ["el primer nodo no es FORMA"]
    forma = nodos[0][1]
    if forma not in (1, 2, 3):
        errores.append(f"FORMA imposible: {forma}")
    if nodos[0][2]:
        errores.append("FORMA con b no cero")
    if forma == 3:
        if ops[-1] != 13:
            errores.append("falta huella final")
        elif nodos[-1][2]:
            errores.append("HUELLA con b no cero")
        elif huella_de(nodos) != nodos[-1][1]:
            errores.append(
                f"huella no calza: declarada "
                f"{nodos[-1][1]}, real {huella_de(nodos)} "
                "(usa arregla-huella)")
    elif 13 in ops:
        if ops[-1] != 13:
            errores.append("huella no va al final")
        elif huella_de(nodos) != nodos[-1][1]:
            errores.append("huella no calza")
    presentes = set(ops)
    if forma == 3:
        cuerpo = nodos[1:-1] if ops[-1] == 13 else nodos[1:]
        if not cuerpo or len(cuerpo) > 99997:
            errores.append(
                "programa general vacio o pasa de "
                "99997 nodos de cuerpo")
        permitidos = set(range(21, 84)) | {
            4, 5, 12, 14, 18, 20, 57, 65, 68, 70,
            72, 73, 77, 78, 80, 81, 83}
        malos = {op for op, a, b in cuerpo} - permitidos
        if malos:
            errores.append(
                "nodos ajenos en FORMA=3: " +
                ",".join(NOMBRES[o] for o in sorted(malos)))
        if 50 not in presentes:
            errores.append("FORMA=3 sin EXIT")
        etiquetas = {}
        for i, (op, a, b) in enumerate(cuerpo, 1):
            if op == 43:
                if a in etiquetas:
                    errores.append(f"etiqueta {a} duplicada")
                etiquetas[a] = i
        decl_presencia = {4, 5, 12, 14, 18, 20, 57,
                          65, 68, 70, 72, 73, 77,
                          78, 83}
        b_ignorado = {34, 37, 38, 39, 40, 41, 42,
                      43, 49, 50, 51, 52, 53, 54}
        detecta_visto = False
        cadena_cmp = False
        for i, (op, a, b) in enumerate(cuerpo, 1):
            # v195 auditor: regla B espejada. v196
            # levanta una-sola-familia: procedencia
            # fd por rangos en plantilla.
            if op in SALTO_COND_IA and not cadena_cmp:
                errores.append(
                    f"nodo {i} {NOMBRES[op]}: salto "
                    "condicional sin CMP en cadena "
                    "(regla B)")
            cadena_cmp = op == 33 or (
                cadena_cmp and op in SALTO_COND_IA)
            nombre = NOMBRES[op]
            if op in decl_presencia and (a or b):
                errores.append(
                    f"nodo {i} {nombre}: declaracion "
                    "de presencia con a/b no cero")
            if op in b_ignorado and b:
                errores.append(
                    f"nodo {i} {nombre}: campo b "
                    "ignorado no cero")
            if op == 52 and a:
                errores.append(
                    f"nodo {i} RET: campo a ignorado "
                    "no cero")
            if op == 43 and a >= (1 << 63):
                errores.append(
                    f"nodo {i} LABEL: etiqueta pasa "
                    "de 2^63-1")
            if op in REG_AB and (a > 7 or b > 7):
                errores.append(
                    f"nodo {i} {nombre}: registro "
                    f"fuera de 0..7 ({a}:{b})")
            if op in REG_A and a > 7:
                errores.append(
                    f"nodo {i} {nombre}: registro "
                    f"fuera de 0..7 ({a})")
            if op in (35, 36):
                if a > 7:
                    errores.append(
                        f"nodo {i} {nombre}: registro "
                        f"fuera de 0..7 ({a})")
                if b not in etiquetas:
                    errores.append(
                        f"nodo {i} {nombre}: etiqueta "
                        f"{b} no definida")
            if op in SALTO_ETIQUETA \
                    and a not in etiquetas:
                errores.append(
                    f"nodo {i} {nombre}: etiqueta "
                    f"{a} no definida")
            if op == 55 and a == b:
                errores.append(
                    f"nodo {i} READFILE: a y b deben "
                    "ser registros distintos")
            if op in (58, 59, 60, 61, 62) and (
                    b >> 40 or ((b >> 3) & 7) == 4):
                errores.append(
                    f"nodo {i} {nombre}: paquete "
                    "indexado imposible")
            if op == 63 and not _vec_valido(a, b):
                errores.append(
                    f"nodo {i} VEC: paquete imposible")
            if op == 64:
                if not _hilo_valido(a, b):
                    errores.append(
                        f"nodo {i} HILO: paquete imposible")
                if (b & 15) == 0 \
                        and (b >> 4) not in etiquetas:
                    errores.append(
                        f"nodo {i} HILO: etiqueta "
                        f"{b >> 4} no definida")
            if op == 66:
                if not _ancho_valido(a, b):
                    errores.append(
                        f"nodo {i} ANCHO: paquete imposible")
                if (b & 31) == 16:
                    detecta_visto = True
                elif not detecta_visto:
                    errores.append(
                        f"nodo {i} ANCHO: zmm sin "
                        "DETECTA antes")
            if op == 67 and not _red_valido(b):
                errores.append(
                    f"nodo {i} RED: paquete imposible")
            if op == 82 and not _red_valido(b, True):
                errores.append(
                    f"nodo {i} RED6: paquete imposible")
            if op == 69 and not _tiempo_valido(b):
                errores.append(
                    f"nodo {i} TIEMPO: paquete imposible")
            if op == 71 and not _archivo_valido(b):
                errores.append(
                    f"nodo {i} ARCHIVO: paquete imposible")
            if op in (74, 79) and not _externa_valido(b):
                errores.append(
                    f"nodo {i} {nombre}: paquete imposible")
            if op == 75 and not _llave_externa_valida(a, b):
                errores.append(
                    f"nodo {i} LLAVE_EXTERNA: destino "
                    "imposible")
            if op == 76 and not (b < 1024 and not b & 15):
                errores.append(
                    f"nodo {i} AZAR: paquete imposible")
            if op in EFECTO_LLAVE:
                faltan = [k for k in EFECTO_LLAVE[op]
                          if k not in presentes]
                if faltan:
                    errores.append(
                        f"nodo {i} {nombre} sin llave: "
                        + ",".join(NOMBRES[k]
                                   for k in faltan))
            if op == 71:
                sub = b & 15
                if sub in ARCHIVO_LEER \
                        and 72 not in presentes:
                    errores.append(
                        f"nodo {i} ARCHIVO leer sin "
                        "LLAVE_ARCHIVO_LEER")
                elif sub in ARCHIVO_ESCRIBIR \
                        and 73 not in presentes:
                    errores.append(
                        f"nodo {i} ARCHIVO escribir "
                        "sin LLAVE_ARCHIVO_ESCRIBIR")
                elif sub not in ARCHIVO_LEER \
                        and sub not in ARCHIVO_ESCRIBIR \
                        and not presentes & {72, 73}:
                    errores.append(
                        f"nodo {i} ARCHIVO sin llave "
                        "de archivo")
        if ops.count(75) > 1:
            errores.append("mas de una LLAVE_EXTERNA")
        llaves6 = [(a, b) for op, a, b in cuerpo if op == 80]
        metas6 = [(a, b) for op, a, b in cuerpo if op == 81]
        if len(llaves6) > 1 or len(metas6) > 1:
            errores.append("mas de una llave externa6")
        if bool(llaves6) != bool(metas6):
            errores.append("llave externa6 incompleta")
        if llaves6 and metas6 and not \
                _llave_externa6_valida(
                    llaves6[0][0], llaves6[0][1],
                    metas6[0][0], metas6[0][1]):
            errores.append("llave externa6 imposible")
        if 4 in presentes and presentes & {
                55, 56, 71, 74, 79}:
            errores.append(
                "SIN_DISCO con efecto disco/externa")
        if 12 in presentes and presentes & {
                67, 74, 79, 82}:
            errores.append("SIN_RED_ENVIAR con red/externa")
        if 78 in presentes and 76 in presentes:
            errores.append("SIN_AZAR con AZAR")
    elif forma in (1, 2):
        presencia12 = {2, 3, 4, 5, 10, 11, 12, 14,
                       15, 16, 17, 18, 19, 20}
        for i, (op, a, b) in enumerate(nodos):
            if b:
                errores.append(
                    f"nodo {i} {NOMBRES[op]}: campo "
                    "b ignorado no cero")
            if op in presencia12 and a:
                errores.append(
                    f"nodo {i} {NOMBRES[op]}: "
                    "declaracion de presencia con "
                    "a no cero")
        if len(ops) != len(presentes):
            errores.append("nodo de plantilla duplicado")
        if 4 in presentes and 10 in presentes:
            errores.append("SIN_DISCO con EFECTO_DISCO")
        if 12 in presentes and 11 in presentes:
            errores.append(
                "SIN_RED_ENVIAR con EFECTO_RED_ENVIAR")
        par = {op: a for op, a, b in nodos}
        iam = {16, 17, 18, 19, 20}
        if 16 in presentes:
            permitidos = {1, 5, 6, 7, 9, 12, 13,
                          14, 15, 16, 17, 18, 19, 20}
            sobran = presentes - permitidos
            if sobran:
                errores.append(
                    "nodos ajenos en revoca: " +
                    ",".join(NOMBRES[o] for o in
                             sorted(sobran)))
            for req in (18, 17, 13, 19, 20, 14,
                        12, 5, 6, 7, 15, 9):
                if req not in presentes:
                    errores.append(
                        f"accion sin {NOMBRES[req]}")
            if forma != 2:
                errores.append("accion exige FORMA=2")
            if par.get(9) != 1:
                errores.append("accion exige REPS=1")
            if par.get(7, 101) > 100 \
                    or not 0 < par.get(6, 0) < 1 << 31:
                errores.append(
                    "umbral/presupuesto imposibles")
        else:
            if presentes & iam:
                errores.append(
                    "llave/humano/sombra/registro "
                    "sin accion")
            if presentes - set(range(1, 16)):
                errores.append(
                    "nodos ajenos en caza: " +
                    ",".join(NOMBRES[o] for o in
                             sorted(presentes -
                                    set(range(1, 16)))))
            for req in (2, 5, 6, 7, 9):
                if req not in presentes:
                    errores.append(
                        f"falta {NOMBRES[req]}")
            archivo = 15 in presentes
            if archivo:
                if 14 not in presentes:
                    errores.append(
                        "fuente archivo sin llave "
                        "disco.leer")
                if 4 in presentes:
                    errores.append(
                        "SIN_DISCO con fuente archivo")
                if 8 in presentes:
                    errores.append(
                        "N lo manda el archivo, no el grafo")
            else:
                if 8 not in presentes:
                    errores.append("falta N")
                if 14 in presentes:
                    errores.append(
                        "llave disco.leer sin fuente "
                        "archivo")
                if not 0 < par.get(8, 0) < 1 << 31:
                    errores.append("N imposible")
            if not 0 < par.get(9, 0) < 1 << 31 \
                    or par.get(7, 101) > 100 \
                    or not 0 < par.get(6, 0) < 1 << 31:
                errores.append(
                    "reps/umbral/presupuesto imposibles")
    return errores

def _sugerencia(causa, nombre=None):
    """Reparacion concreta por causa conocida.

    v186: cada causa del verificador y del
    autor compacto tiene arreglo accionable;
    causa nueva cae en el consejo general.
    """
    c = causa
    m = re.search(r"etiqueta (\d+) no definida", c)
    if m:
        return (f"define LABEL {m.group(1)} una vez "
                "o corrige el salto a una etiqueta "
                "existente")
    m = re.search(r"etiqueta (\d+) duplicada", c)
    if m:
        return (f"renombra una de las LABEL "
                f"{m.group(1)} y sus saltos; cada "
                "etiqueta se define una vez")
    m = re.search(r"sin llave: (.+)$", c)
    if m:
        return (f"declara {m.group(1)} en el cuerpo "
                "o quita el efecto; minimo "
                "privilegio, solo llaves que uses")
    if "leer sin LLAVE_ARCHIVO_LEER" in c:
        return ("declara LLAVE_ARCHIVO_LEER o quita "
                "la sub-op de lectura")
    if "escribir sin LLAVE_ARCHIVO_ESCRIBIR" in c:
        return ("declara LLAVE_ARCHIVO_ESCRIBIR o "
                "quita la sub-op de escritura")
    if "sin llave de archivo" in c:
        return ("declara LLAVE_ARCHIVO_LEER o "
                "LLAVE_ARCHIVO_ESCRIBIR segun la "
                "sub-op, o quita ARCHIVO")
    if "huella" in c or "HUELLA" in c:
        return ("no la edites a mano: usa autor "
                "(huella automatica) o "
                "arregla-huella; va al final, b=0")
    if "primer nodo no es FORMA" in c:
        return ("antepone FORMA=3 pa' programa "
                "general, o deja que autor la ponga")
    if "FORMA imposible" in c:
        return "usa FORMA 1, 2 o 3; general es 3"
    if "FORMA con b" in c:
        return ("FORMA lleva solo a (1, 2 o 3); "
                "pon b en 0 u omite el campo")
    if c == "forma no es entero":
        return ("forma del dict es entero 1, 2 "
                "o 3, sin comillas; o quitala y "
                "autor pone FORMA=3")
    if "externa6 imposible" in c:
        return ("revisa destino y caducidad de "
                "LLAVE_EXTERNA6/6B: direccion "
                "global valida, puerto y "
                "caducidad no cero en los "
                "campos de la especificacion")
    if "sin EXIT" in c:
        return ("anade EXIT antes de la huella, "
                "con un registro en 0 pa' exit 0")
    if "registro fuera de 0..7" in c:
        return ("usa registros 0..7; constantes "
                "grandes van con CONST a un "
                "registro, no como registro")
    if "declaracion de presencia" in c:
        return ("esa declaracion va sin operandos: "
                "a=0 y b=0, solo estar presente")
    if "campo b ignorado" in c or \
            "campo a ignorado" in c:
        return "pon ese campo en 0; no se usa ahi"
    if "zmm sin DETECTA" in c:
        return ("anade ANCHO con sub-op DETECTA "
                "antes de cualquier zmm")
    if "paquete" in c or "destino imposible" in c \
            or "externa6 imposible" in c:
        quien = f" de {nombre}" if nombre else ""
        return (f"revisa la sub-op{quien} y los "
                "campos reservados en "
                "ESPECIFICACION.md; reservado va "
                "en 0")
    if "SIN_DISCO con" in c:
        return ("quita SIN_DISCO o el efecto de "
                "disco/externa; no conviven")
    if "SIN_RED_ENVIAR con" in c:
        return ("quita SIN_RED_ENVIAR o el efecto "
                "de red/externa; no conviven")
    if "SIN_AZAR con AZAR" in c:
        return "quita SIN_AZAR o AZAR; no conviven"
    if "SIN_DISCO con fuente" in c:
        return "quita SIN_DISCO o FUENTE_ARCHIVO"
    if "nodos ajenos" in c:
        return ("quita los nodos de otra forma; "
                "cada FORMA admite su conjunto")
    if "signo desconocido" in c:
        return ("usa un signo de la tabla "
                "(comando tabla); si vino de PDF, "
                "el glifo llego corrupto")
    if "nombre desconocido" in c or \
            "nombre no canonico" in c:
        return ("usa el nombre exacto de la tabla "
                "(comando tabla), p.ej. CONST, "
                "PRINT, EXIT")
    if "texto no canonico" in c:
        return ("una sola linea sin espacios, "
                "nodos separados por el separador "
                "de signos y un LF final opcional")
    if "cero a la izquierda" in c or \
            "cero explicito" in c or \
            "b=0 explicito" in c:
        return ("forma canonica: omite el cero, "
                "escribe solo el signo o signo+a")
    if "operandos mal" in c or c == "vacio":
        return ("nodo canonico: signo, signo+a o "
                "signo+a:b con a y b decimales")
    if "pasa de u64" in c or "fuera de u64" in c:
        return ("a y b van de 0 a 2^64-1; la "
                "aritmetica ya es modulo 2^64")
    if "pasa de 2^63-1" in c:
        return "usa una etiqueta menor que 2^63"
    if re.search(r"op -?\d+ imposible", c):
        return "op valido va de 1 a 83; ver tabla"
    if "no es (op,a,b)" in c or \
            "no es [nombre,a,b]" in c:
        return ("cada entrada es [nombre] o "
                "[nombre,a] o [nombre,a,b]")
    if "no enteros" in c or "no es entero" in c:
        return ("a y b son enteros JSON sin "
                "decimal ni texto; bool no vale")
    # La causa llega sin el prefijo "nodo i
    # READFILE:": buscar solo el texto que queda.
    if "registros distintos" in c:
        return ("READFILE necesita dos registros "
                "distintos pa' a y b")
    if "mas de una" in c:
        return "deja una sola llave de ese tipo"
    if "externa6 incompleta" in c:
        return ("declara LLAVE_EXTERNA6 y "
                "LLAVE_EXTERNA6B juntas, o ninguna")
    if "plantilla duplicado" in c:
        return ("en FORMA=1/2 cada nodo de "
                "plantilla va una sola vez")
    if "falta ops" in c:
        return ("el dict lleva \"ops\": lista de "
                "[nombre,a,b]")
    m = re.search(r"(?:falta|accion sin) ([A-Z0-9_]+)",
                  c)
    if m:
        return f"anade el nodo {m.group(1)} que falta"
    if "accion exige FORMA=2" in c:
        return "la accion de revoca exige FORMA=2"
    if "accion exige REPS=1" in c:
        return "pon REPS=1 en la accion de revoca"
    if "umbral" in c or "presupuesto" in c or \
            "reps" in c or "N imposible" in c:
        return ("revisa rangos: umbral 0..100, "
                "presupuesto/reps/N entre 1 y "
                "2^31-1")
    if "fuente archivo sin llave" in c:
        return "anade LLAVE_DISCO_LEER"
    if "llave disco.leer sin fuente" in c:
        return ("anade FUENTE_ARCHIVO o quita "
                "LLAVE_DISCO_LEER")
    if "N lo manda el archivo" in c:
        return "quita N; con fuente archivo sobra"
    if "sin accion" in c:
        return ("quita llave/humano/sombra/"
                "registro o declara la accion")
    if "vacio" in c or "vacia" in c or \
            "sin nodos" in c:
        return ("anade ops al programa; minimo "
                "util FORMA=3 con EXIT y huella, "
                "o autor con [[\"EXIT\"]]")
    if "pasa de 2000" in c:
        return "parte el programa; pasa el tope"
    if "JSON invalido" in c:
        return ("entrada JSON compacta: lista de "
                "[nombre,a,b] o dict "
                "{\"forma\":3,\"ops\":[...]}")
    if "clave desconocida" in c:
        return ("el dict solo admite forma y ops; "
                "revisa la clave escrita")
    if "no calza con FORMA" in c:
        return ("deja una sola forma: la del dict "
                "o el nodo FORMA, iguales")
    if "no es lista" in c:
        return ("ops es lista de [nombre,a,b]; "
                "ver ejemplo en README")
    return ("revisa ese nodo contra "
            "ESPECIFICACION.md y la tabla; "
            "corrige y revalida")


def _diagnosticos_de_errores(errores, nodos,
                             origenes=None,
                             anclar=True):
    """Errores -> nodo/op/nombre/signo/causa.

    v186 suma sugerencia de reparacion y, si
    hay origenes (autor), nodo_entrada: indice
    en la entrada compacta o None si el nodo
    lo inserto autor. Errores globales con
    sitio claro (huella, FORMA, etiqueta
    duplicada, nodos ajenos) se anclan a su
    nodo; el resto queda global (nodo None).
    """
    salida = []
    for error in errores:
        # "nodo i: causa", "nodo i NOMBRE: causa"
        # y "nodo i NOMBRE sin llave: ..." /
        # "nodo i ARCHIVO leer sin ..." (sin
        # dos puntos tras el nombre).
        m = re.match(
            r"nodo (\d+)(?: ([A-Z0-9_]+))?(?:: | )(.*)",
            error, re.S)
        if m:
            i, causa = int(m.group(1)), m.group(3)
            nombre_error = m.group(2)
        else:
            i, causa = None, error
            nombre_error = None
        if i is None and nodos and anclar:
            i = _ancla_global(causa, nodos)
        # Sin anclar (errores de parseo): el nodo
        # malo no entro a nodos y el indice no
        # apunta al mismo sitio; nombre None en
        # vez de uno corrido e inventado.
        op = nodos[i][0] if anclar \
            and i is not None \
            and i < len(nodos) else None
        d = {
            "nodo": i,
            "op": op,
            "nombre": NOMBRES.get(op) if op else None,
            "signo": SIGNOS.get(op) if op else None,
            "causa": causa,
            "sugerencia": _sugerencia(
                causa, nombre_error or
                (NOMBRES.get(op) if op else None)),
        }
        if origenes is not None:
            d["nodo_entrada"] = origenes[i] \
                if i is not None \
                and i < len(origenes) else None
        salida.append(d)
    return salida


def _ancla_global(causa, nodos):
    """Nodo de un error global, o None."""
    ops = [n[0] for n in nodos]
    if causa.startswith("FORMA imposible") or \
            causa.startswith("FORMA con b") or \
            "primer nodo no es FORMA" in causa:
        return 0
    if "huella no calza" in causa or \
            causa.startswith("HUELLA"):
        return len(nodos) - 1 if ops[-1] == 13 \
            else None
    if "huella no va al final" in causa:
        return ops.index(13) if 13 in ops else None
    if "falta huella final" in causa:
        # Sitio de insercion: tras el ultimo
        # nodo presente (v191; antes global).
        return len(nodos) - 1
    if "mas de una llave externa6" in causa:
        for op_llave in (80, 81):
            sitios = [i for i, op in enumerate(ops)
                      if op == op_llave]
            if len(sitios) > 1:
                return sitios[1]
        return None
    if "llave externa6 incompleta" in causa:
        # La llave sola que quedo sin pareja.
        for op_llave in (80, 81):
            if op_llave in ops:
                return ops.index(op_llave)
        return None
    if "llave externa6 imposible" in causa:
        return ops.index(80) if 80 in ops else None
    m = re.search(r"etiqueta (\d+) duplicada", causa)
    if m:
        sitios = [i for i, (op, a, b)
                  in enumerate(nodos)
                  if op == 43 and a == int(m.group(1))]
        return sitios[1] if len(sitios) > 1 else None
    if "mas de una LLAVE_EXTERNA" in causa:
        sitios = [i for i, op in enumerate(ops)
                  if op == 75]
        return sitios[1] if len(sitios) > 1 else None
    # v188: conflicto prohibicion/efecto se ancla
    # a la declaracion SIN_* (el nodo que sobra o
    # que hay que reconciliar), no queda global.
    for texto, op_sin in (
            ("SIN_DISCO con", 4),
            ("SIN_RED_ENVIAR con", 12),
            ("SIN_AZAR con", 78)):
        if texto in causa and op_sin in ops:
            return ops.index(op_sin)
    if "sin EXIT" in causa:
        # Sitio de insercion: antes de la huella
        # final si la hay; si no, el ultimo nodo.
        return len(nodos) - 1
    if "nodos ajenos" in causa and ":" in causa:
        nombres = [x.strip() for x in
                   causa.split(":", 1)[1].split(",")]
        for i, op in enumerate(ops):
            if NOMBRES[op] in nombres:
                return i
    return None



def _uso_def_escalar(op, a, b):
    """(uso, def) mascaras r0..r7, espejo de
    src/voidc.py _live_out. Solo FORMA=3."""
    if op in (21, 54):          # CONST, POP
        return 0, 1 << a
    if op in (22, 44, 46, 48):  # MOV LOAD8/64 ALLOC
        return 1 << b, 1 << a
    if op in (58, 60):          # LOAD8X/64X
        return (1 << (b & 7)) | (1 << ((b >> 3) & 7)), 1 << a
    if op in (59, 61, 62):      # STORE8X/64X ADD64X
        return (1 << a) | (1 << (b & 7)) | (1 << ((b >> 3) & 7)), 0
    if op == 63:                # VEC
        sub = b & 15
        if sub in (1, 2, 13):
            return (1 << ((b >> 4) & 7)) | (1 << ((b >> 7) & 7)), 0
        if sub in (8, 9):
            return 1 << ((b >> 4) & 7), 0
        if sub in (10, 11):
            return 0, 1 << a
        return 0, 0
    if op == 66:                # ANCHO
        sub = b & 31
        if sub in (1, 2, 13):
            return (1 << ((b >> 5) & 7)) | (1 << ((b >> 8) & 7)), 0
        if sub in (8, 9):
            return 1 << ((b >> 5) & 7), 0
        if sub in (10, 11, 16):
            return 0, 1 << a
        return 0, 0
    if op == 64:                # HILO
        sub = b & 15
        if sub == 0:            # LANZA hereda todo
            return 0xFF, 1 << a
        if sub == 1:            # ESPERA
            return 1 << ((b >> 4) & 7), 1 << a
        if sub == 2:            # SALIDA
            return 1 << a, 0
        if sub in (3, 4):       # ATOM
            uso = (1 << ((b >> 4) & 7)) | (1 << ((b >> 7) & 7))
            if sub == 4:
                uso |= 1 << a
            return uso, 1 << a
        if sub == 7:
            return 0, 0
        return (1 << a) | (1 << ((b >> 4) & 7)), 0
    if op in (67, 82):          # RED, RED6
        sub = b & 15
        uso = 0 if sub == 10 else 1 << ((b >> 4) & 7)
        if sub in (3, 4, 7, 8, 11, 12, 13, 14, 15):
            uso |= (1 << ((b >> 7) & 7)) | (1 << ((b >> 10) & 7))
        return uso, 1 << a
    if op == 69:                # TIEMPO
        sub = b & 15
        uso = 0 if sub in (0, 2, 6) else 1 << ((b >> 4) & 7)
        if sub == 3:
            uso |= 1 << ((b >> 7) & 7)
        return uso, 1 << a
    if op == 71:                # ARCHIVO
        sub = b & 15
        uso = 1 << ((b >> 4) & 7)
        if sub in (2, 3, 6, 9, 10, 11):
            uso |= 1 << ((b >> 7) & 7)
        if sub in (2, 3, 6, 9, 10):
            uso |= 1 << ((b >> 10) & 7)
        if sub in (9, 10):
            uso |= 1 << ((b >> 13) & 7)
        return uso, 1 << a
    if op in (74, 79):          # EXTERNA, EXTERNA6
        sub = b & 15
        uso = 1 << ((b >> 4) & 7)
        if sub in (1, 2):
            uso |= (1 << ((b >> 7) & 7)) | (1 << ((b >> 10) & 7))
        return uso, 1 << a
    if op == 76:                # AZAR
        return (1 << ((b >> 4) & 7)) | (1 << ((b >> 7) & 7)), 1 << a
    if 23 <= op <= 32:          # ALU a op= b
        return (1 << a) | (1 << b), 1 << a
    if op in (33, 45, 47, 56):  # CMP STORE WRITEFILE
        return (1 << a) | (1 << b), 0
    if op in (35, 36, 49, 50, 53):
        return 1 << a, 0
    if op == 55:                # READFILE define a y b
        return 0, (1 << a) | (1 << b)
    return 0, 0


def avisos_def_use(nodos, origenes=None, cap=50):
    """Avisos def-use FORMA=3, nunca errores.

    Registros nacen en cero: usar antes de
    escribir es legal pero sospechoso. Clases:
    uso_cero_seguro (ningun camino escribe),
    uso_cero_posible (algun camino no escribe),
    pop_sin_push_seguro/posible (profundidad
    relativa de pila), escritura_muerta_
    inmediata e inalcanzable agrupado. PUSH y
    HILO LANZA no avisan uso cero (copia y
    herencia son el idioma). CFG insensible a
    contexto como _live_out: CALL entra a la
    etiqueta y cae, RET vuelve solo a
    continuaciones de CALL alcanzables
    (cap 64 llamadas; un CALL inalcanzable
    no resucita su continuacion), HILO
    LANZA entra al hijo y cae. Devuelve
    (avisos_cap, total, truncado)."""
    if not nodos or nodos[0][0] != 1 or nodos[0][1] != 3:
        return [], 0, False
    n = len(nodos)
    etiquetas = {}
    for i, (op, a, b) in enumerate(nodos):
        if op == 43 and a not in etiquetas:
            etiquetas[a] = i
    llamadas = [i for i, (op, a, b) in enumerate(nodos)
                if op == 51]
    uso = [0] * n
    defn = [0] * n
    succ = [[] for _ in range(n)]
    # delta de pila al salir por cada sucesor:
    # (sucesor, delta) con delta None = hijo
    # HILO (pila nueva, profundidad 0).
    succ_pila = [[] for _ in range(n)]
    for i, (op, a, b) in enumerate(nodos):
        if a <= 7 and b <= 0xFFFFFFFFFFFFFFFF:
            try:
                uso[i], defn[i] = _uso_def_escalar(op, a, b)
            except Exception:
                uso[i] = defn[i] = 0
        nxt = [i + 1] if i + 1 < n else []
        delta = 1 if op == 53 else -1 if op == 54 else 0
        if op == 64 and (b & 15) == 0:      # LANZA
            destino = etiquetas.get(b >> 4)
            if destino is not None:
                succ[i].append(destino)
                succ_pila[i].append((destino, None))
            succ[i] += nxt
            succ_pila[i] += [(s, 0) for s in nxt]
        elif op == 64 and (b & 15) == 2:    # SALIDA
            pass
        elif op == 34:                      # JMP
            if a in etiquetas:
                succ[i] = [etiquetas[a]]
        elif op in (37, 38, 39, 40, 41, 42, 51):
            if a in etiquetas:
                succ[i] = [etiquetas[a]] + nxt
            else:
                succ[i] = nxt
        elif op in (35, 36):                # JZ/JNZ b=etiqueta
            if b in etiquetas:
                succ[i] = [etiquetas[b]] + nxt
            else:
                succ[i] = nxt
        elif op == 52:                      # RET
            if len(llamadas) <= 64:
                succ[i] = [c + 1 for c in llamadas
                           if c + 1 < n]
        elif op == 50:                      # EXIT
            pass
        else:
            succ[i] = nxt
        if not succ_pila[i]:
            d = delta
            if op == 51:
                # Entrar a la etiqueta empuja el
                # retorno; caer no. Se separa:
                succ_pila[i] = []
                for s in succ[i]:
                    es_destino = (a in etiquetas
                                  and s == etiquetas[a]
                                  and s != i + 1)
                    succ_pila[i].append(
                        (s, 1 if es_destino else 0))
            elif op == 52:
                succ_pila[i] = [(s, -1) for s in succ[i]]
            else:
                succ_pila[i] = [(s, d) for s in succ[i]]
    # Hub RET: solo continuaciones de CALL
    # alcanzables. Punto fijo: al restringir
    # RET pueden caer bloques, y al caer un
    # bloque puede caer otro CALL.
    rets = [i for i, (op, a, b) in enumerate(nodos)
            if op == 52]
    while True:
        alcanzable = [False] * n
        pila = [0]
        alcanzable[0] = True
        while pila:
            i = pila.pop()
            for s in succ[i]:
                if not alcanzable[s]:
                    alcanzable[s] = True
                    pila.append(s)
        if len(llamadas) > 64:
            break
        destino_ret = [c + 1 for c in llamadas
                       if alcanzable[c] and c + 1 < n]
        if all(succ[i] == destino_ret for i in rets):
            break
        for i in rets:
            succ[i] = list(destino_ret)
            succ_pila[i] = [(s, -1) for s in destino_ret]
    pred = [[] for _ in range(n)]
    for i, ss in enumerate(succ):
        for s in ss:
            pred[s].append(i)
    # must/may escritos a la entrada.
    must = [0xFF] * n
    may = [0] * n
    must[0] = 0
    cambio = True
    vueltas = 0
    while cambio and vueltas <= n + 2:
        cambio = False
        vueltas += 1
        for i in range(n):
            if not alcanzable[i] or i == 0:
                continue
            preds = [p for p in pred[i] if alcanzable[p]]
            if not preds:
                continue
            nuevo_must = 0xFF
            nuevo_may = 0
            for p in preds:
                nuevo_must &= must[p] | defn[p]
                nuevo_may |= may[p] | defn[p]
            if nuevo_must != must[i] or nuevo_may != may[i]:
                must[i], may[i] = nuevo_must, nuevo_may
                cambio = True
    # Profundidad de pila min/max a la entrada.
    INF = 10 ** 9
    dmin = [INF] * n
    dmax = [-1] * n
    dmin[0] = dmax[0] = 0
    cambio = True
    vueltas = 0
    while cambio and vueltas <= n + 2:
        cambio = False
        vueltas += 1
        for i in range(n):
            if not alcanzable[i] or dmax[i] < 0:
                continue
            for s, delta in succ_pila[i]:
                if delta is None:
                    lo = hi = 0
                else:
                    lo = max(0, dmin[i] + delta)
                    hi = dmax[i] + delta
                    if hi > 4096:
                        hi = INF
                    hi = max(0, hi)
                if lo < dmin[s] or hi > dmax[s]:
                    dmin[s] = min(dmin[s], lo)
                    dmax[s] = max(dmax[s], hi)
                    cambio = True
    avisos = []
    def agrega(i, clase, causa, sugerencia, extra=None):
        op = nodos[i][0] if i is not None else None
        d = {"nodo": i, "op": op,
             "nombre": NOMBRES.get(op) if op else None,
             "signo": SIGNOS.get(op) if op else None,
            "causa": causa,
             "sugerencia": sugerencia}
        if extra:
            d.update(extra)
        if origenes is not None:
            d["nodo_entrada"] = origenes[i] \
                if i is not None and i < len(origenes) else None
        avisos.append(d)
    for i, (op, a, b) in enumerate(nodos):
        if not alcanzable[i] or op == 13:
            continue
        es_push = op == 53
        es_lanza = op == 64 and (b & 15) == 0
        if not es_push and not es_lanza:
            for r in range(8):
                if not (uso[i] >> r) & 1:
                    continue
                if not (may[i] >> r) & 1:
                    agrega(i, "uso_cero_seguro",
                           f"r{r} se usa sin escritura "
                           "previa en ningun camino: "
                           "vale el cero inicial",
                           f"escribe r{r} antes, o si el "
                           "cero es intencional dejalo "
                           "explicito con CONST",
                           {"registro": r})
                elif not (must[i] >> r) & 1:
                    agrega(i, "uso_cero_posible",
                           f"r{r} puede llegar sin "
                           "escritura por algun camino: "
                           "en ese camino vale cero",
                           f"escribe r{r} en todas las "
                           "ramas o antes de la rama",
                           {"registro": r})
        if op == 54 and dmax[i] == 0:
            agrega(i, "pop_sin_push_seguro",
                   "POP sin PUSH previo en ningun "
                   "camino: lee fuera de la pila "
                   "del programa",
                   "empareja cada POP con un PUSH "
                   "o guarda el valor en un registro")
        elif op == 54 and dmin[i] == 0 and dmax[i] > 0:
            agrega(i, "pop_sin_push_posible",
                   "POP puede llegar sin PUSH por "
                   "algun camino",
                   "empareja PUSH/POP en todas las "
                   "ramas que llegan aqui")
        if defn[i] and i + 1 < n and alcanzable[i + 1]:
            op2 = nodos[i + 1][0]
            if op2 != 43:
                for r in range(8):
                    if (defn[i] >> r) & 1 \
                            and (defn[i + 1] >> r) & 1 \
                            and not (uso[i + 1] >> r) & 1:
                        agrega(i, "escritura_muerta_inmediata",
                               f"r{r} se escribe y el nodo "
                               "siguiente lo reescribe sin "
                               "leerlo",
                               "quita la primera escritura "
                               "o usa el valor antes",
                               {"registro": r})
    # Inalcanzable agrupado (sin la HUELLA final).
    i = 0
    while i < n:
        if alcanzable[i] or nodos[i][0] == 13:
            i += 1
            continue
        j = i
        while j + 1 < n and not alcanzable[j + 1] \
                and nodos[j + 1][0] != 13:
            j += 1
        agrega(i, "inalcanzable",
               f"nodos {i}..{j} inalcanzables "
               f"({j - i + 1} nodos): ningun camino "
               "desde la entrada llega aqui",
               "quita el bloque o conecta un salto "
               "si debia ejecutarse",
               {"rango": [i, j], "nodos": j - i + 1})
        i = j + 1
    total = len(avisos)
    return avisos[:cap], total, total > cap


def diagnostica(texto):
    """v185: errores con nodo, op y causa.

    Cada diagnostico: nodo (indice o None si
    es global), op/nombre/signo del nodo si
    existe, causa exacta del verificador y
    (v186) sugerencia de reparacion. Pa' que
    una IA repare sin adivinar donde.
    """
    nodos, errores = parsea(texto)
    salida = _diagnosticos_de_errores(
        errores, nodos, anclar=False)
    if nodos:
        salida += _diagnosticos_de_errores(
            valida(nodos), nodos)
    avisos, total, truncados = ([], 0, False) \
        if errores else avisos_def_use(nodos)
    return {"valido": not salida,
            "nodos": len(nodos),
            "diagnosticos": salida,
            "avisos": avisos,
            "avisos_total": total,
            "avisos_truncados": truncados}


NOMBRE_OP = {v: k for k, v in NOMBRES.items()}


def autor(ops):
    """Autor compacto v186: JSON -> signos.

    Entrada: lista de [nombre], [nombre,a] o
    [nombre,a,b] (nombre exacto de la tabla,
    a/b enteros, cero final omitible), o dict
    {"forma": 3, "ops": [...]} con forma
    opcional. Si falta FORMA pone FORMA=3 (o
    la del dict); en FORMA=3 anade solo la
    capacidad minima que el cuerpo exige
    (REGISTRO si hay PRINT, ARENA si hay
    ALLOC), nunca ambas por defecto; la
    HUELLA de entrada
    se descarta y se recalcula automatica al
    final. Valida el programa armado con el
    mismo verificador: si falla, signos es
    None y diagnosticos trae nodo (en el
    programa armado), nodo_entrada (indice en
    ops, None si lo inserto autor), causa y
    sugerencia. En errores de entrada, nodo
    y nodo_entrada son el indice en ops.
    Devuelve dict: valido, signos (sin LF
    final), capacidades, prohibiciones
    (SIN_DISCO/SIN_RED_ENVIAR/SIN_AZAR
    declaradas, v188), nodos, forma, huella,
    bytes_signos (archivo con LF), ajustes
    y diagnosticos. No escribe nada.
    """
    def fallo(diags, forma=None, ajustes=(),
              nodos=0, capacidades=(),
              prohibiciones=()):
        # v191: mismas claves que el exito, pa'
        # que el bucle de reparacion vea el
        # minimo privilegio ya declarado sin
        # adivinar si la clave falta o va vacia.
        return {"valido": False, "signos": None,
                "capacidades": list(capacidades),
                "prohibiciones":
                    list(prohibiciones),
                "nodos": nodos, "forma": forma,
                "huella": None, "bytes_signos": None,
                "ajustes": list(ajustes),
                "diagnosticos": diags,
                "avisos": [], "avisos_total": 0,
                "avisos_truncados": False}

    def diag(i, causa, nombre=None):
        op = NOMBRE_OP.get(nombre) if nombre else None
        return {"nodo": i, "op": op,
                "nombre": nombre,
                "signo": SIGNOS.get(op) if op else None,
            "causa": causa,
                "sugerencia": _sugerencia(
                    causa, nombre),
                "nodo_entrada": i}

    forma_dict = None
    lista = None
    diags = []
    if isinstance(ops, dict):
        sobran = sorted(set(ops) - {"forma", "ops"})
        if sobran:
            diags.append(diag(
                None, "clave desconocida en dict: "
                + ",".join(str(s)[:40]
                           for s in sobran)))
        if "ops" not in ops:
            diags.append(diag(
                None, "falta ops en el dict"))
        lista = ops.get("ops")
        if "forma" in ops:
            forma_dict = ops["forma"]
            if type(forma_dict) is not int:
                diags.append(diag(
                    None, "forma no es entero"))
                forma_dict = None
            elif forma_dict not in (1, 2, 3):
                diags.append(diag(
                    None,
                    f"FORMA imposible: {forma_dict}"))
                forma_dict = None
    elif isinstance(ops, (list, tuple)):
        lista = ops
    else:
        diags.append(diag(
            None, "entrada no es lista ni dict "
            "con ops"))
    if lista is not None and not isinstance(
            lista, (list, tuple)):
        diags.append(diag(None, "ops no es lista"))
        lista = None
    if diags:
        return fallo(diags, forma=forma_dict)
    if not lista:
        return fallo([diag(None, "ops vacia")],
                     forma=forma_dict)
    nodos, origenes = [], []
    for i, entrada in enumerate(lista):
        if not isinstance(entrada, (list, tuple)) \
                or not 1 <= len(entrada) <= 3:
            diags.append(diag(
                i, "entrada no es [nombre,a,b] "
                "de 1 a 3 campos"))
            continue
        bruto = entrada[0]
        nombre = bruto if isinstance(bruto, str) \
            else None
        if nombre not in NOMBRE_OP:
            # v192: sin normalizar (minusculas o
            # espacios no son el nombre canonico;
            # autor no reescribe en silencio).
            causa = ("nombre no canonico "
                     if isinstance(bruto, str)
                     and bruto.strip().upper()
                     in NOMBRE_OP
                     else "nombre desconocido ")
            diags.append(diag(
                i, causa + f"{str(bruto)[:40]!r}"))
            continue
        a = entrada[1] if len(entrada) > 1 else 0
        b = entrada[2] if len(entrada) > 2 else 0
        if type(a) is not int or type(b) is not int:
            diags.append(diag(
                i, f"{nombre}: a/b no enteros",
                nombre))
            continue
        if not 0 <= a <= 0xFFFFFFFFFFFFFFFF \
                or not 0 <= b <= 0xFFFFFFFFFFFFFFFF:
            diags.append(diag(
                i, f"{nombre}: a/b fuera de u64",
                nombre))
            continue
        nodos.append((NOMBRE_OP[nombre], a, b))
        origenes.append(i)
    if diags:
        return fallo(diags, forma=forma_dict)
    ajustes = []
    hay_forma = any(op == 1 for op, a, b in nodos)
    forma_nodo = nodos[0][1] if nodos[0][0] == 1 \
        else None
    if forma_dict is not None \
            and forma_nodo is not None \
            and forma_dict != forma_nodo:
        return fallo([diag(
            None, f"forma {forma_dict} del dict "
            f"no calza con FORMA={forma_nodo} "
            "en ops")], forma=forma_dict)
    forma = forma_nodo if forma_nodo is not None \
        else (forma_dict or 3)
    if not hay_forma:
        nodos.insert(0, (1, forma, 0))
        origenes.insert(0, None)
        ajustes.append(f"FORMA={forma} insertada")
    if any(op == 13 for op, a, b in nodos):
        pares = [(n, o) for n, o
                 in zip(nodos, origenes)
                 if n[0] != 13]
        nodos = [n for n, o in pares]
        origenes = [o for n, o in pares]
        ajustes.append("HUELLA de entrada "
                       "descartada")
    if forma == 3 and nodos and nodos[0][0] == 1:
        presentes = {op for op, a, b in nodos}
        insertos = []
        # Capacidades minimas (GPT v186): no
        # conceder ARENA/REGISTRO si el cuerpo
        # no los usa. PRINT=49 exige REGISTRO
        # (20); ALLOC=48 exige ARENA (5).
        if 49 in presentes and 20 not in presentes:
            insertos.append((20, 0, 0))
            ajustes.append("REGISTRO insertado")
        if 48 in presentes and 5 not in presentes:
            insertos.append((5, 0, 0))
            ajustes.append("ARENA insertada")
        nodos[1:1] = insertos
        origenes[1:1] = [None] * len(insertos)
    huella = huella_de(nodos)
    nodos.append((13, huella, 0))
    origenes.append(None)
    ajustes.append("huella automatica")
    caps = sorted({NOMBRES[op]
                   for op, _, _ in nodos
                   if op in (3, 5, 14, 18, 20, 57,
                             65, 68, 70, 72, 73,
                             75, 77, 80, 81, 83)})
    prohibiciones = sorted(
        {NOMBRES[op] for op, _, _ in nodos
         if op in (4, 12, 78)})
    errores = valida(nodos)
    avisos, avisos_total, avisos_truncados = \
        avisos_def_use(nodos, origenes)
    if errores:
        r = fallo(
            _diagnosticos_de_errores(
                errores, nodos, origenes),
            forma=forma, ajustes=ajustes,
            nodos=len(nodos), capacidades=caps,
            prohibiciones=prohibiciones)
        r["avisos"] = avisos
        r["avisos_total"] = avisos_total
        r["avisos_truncados"] = avisos_truncados
        return r
    signos = a_signos(nodos)
    return {"valido": True, "signos": signos,
            "capacidades": caps,
            "prohibiciones": prohibiciones,
            "nodos": len(nodos), "forma": forma,
            "huella": huella,
            "bytes_signos": len(
                (signos + "\n").encode("utf-8")),
            "ajustes": ajustes, "diagnosticos": [],
            "avisos": avisos,
            "avisos_total": avisos_total,
            "avisos_truncados": avisos_truncados}


def lee(ruta):
    datos = open(ruta, "rb").read()
    return datos, datos.decode("utf-8")


def recibo(ruta):
    datos, texto = lee(ruta)
    nodos, errores = parsea(texto)
    errores += valida(nodos) if nodos else []
    caps = sorted({NOMBRES[op] for op, _, _ in nodos
                   if op in (3, 5, 14, 18, 20, 57, 65,
                             68, 70, 72, 73, 75, 77,
                             80, 81, 83)})
    diag = diagnostica(texto)
    return {
        "archivo": os.path.basename(ruta),
        "bytes": len(datos),
        "nodos": len(nodos),
        "forma": nodos[0][1] if nodos else None,
        "huella_declarada": nodos[-1][1]
        if nodos and nodos[-1][0] == 13 else None,
        "huella_real": huella_de(nodos)
        if nodos else None,
        "sha256": hashlib.sha256(datos).hexdigest(),
        "capacidades": caps,
        "errores": errores,
        "diagnosticos": diag["diagnosticos"],
        "avisos": diag["avisos"],
        "avisos_total": diag["avisos_total"],
        "avisos_truncados": diag["avisos_truncados"],
        "valido": not errores,
    }


def compila(ruta, destino):
    """Cadena real signos -> voidc-auto, en copia."""
    signos = os.path.join(RAIZ, "ejemplos", "signos")
    voidc = os.path.join(RAIZ, "ejemplos",
                         "voidc-auto")
    for herramienta in (signos, voidc):
        if not os.access(herramienta, os.X_OK):
            return 3, f"falta {herramienta}"
    with tempfile.TemporaryDirectory() as tmp:
        trabajo = os.path.join(tmp, "programa")
        shutil.copyfile(ruta, trabajo)
        for herramienta in (signos, voidc):
            r = subprocess.run([herramienta, trabajo],
                               capture_output=True,
                               text=True, timeout=300)
            if r.returncode != 0:
                return r.returncode, (
                    f"{os.path.basename(herramienta)} "
                    f"rechazo exit {r.returncode}: "
                    f"{r.stdout.strip()}")
        shutil.copyfile(trabajo, destino)
        os.chmod(destino, 0o755)
    return 0, destino


def main():
    ap = argparse.ArgumentParser(
        description="herramientas void pa' IA externa")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for nombre in ("huella", "valida", "recibo",
                   "diagnostica"):
        p = sub.add_parser(nombre)
        p.add_argument("archivo")
        p.add_argument("--json", action="store_true")
    p = sub.add_parser("arregla-huella")
    p.add_argument("archivo")
    p.add_argument("salida")
    p = sub.add_parser("autor")
    p.add_argument("entrada")
    p.add_argument("salida")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("compila")
    p.add_argument("archivo")
    p.add_argument("salida")
    p = sub.add_parser("corre")
    p.add_argument("archivo")
    p.add_argument("--json", action="store_true")
    p.add_argument("args", nargs="*")
    p = sub.add_parser("tabla")
    args = ap.parse_args()

    if args.cmd == "tabla":
        for op in sorted(SIGNOS):
            print(f"{op} {SIGNOS[op]} {NOMBRES[op]}")
        return 0
    if args.cmd == "arregla-huella":
        _, texto = lee(args.archivo)
        nodos, errores = parsea(texto)
        if errores or not nodos:
            print("error:", "; ".join(errores),
                  file=sys.stderr)
            return 9
        nodos = [n for n in nodos if n[0] != 13]
        nodos.append((13, huella_de(nodos), 0))
        with open(args.salida, "w",
                  encoding="utf-8") as f:
            f.write(a_signos(nodos) + "\n")
        print(f"huella {nodos[-1][1]} -> {args.salida}")
        return 0
    if args.cmd == "autor":
        # v186: valida antes de escribir; si
        # falla, la salida no se crea ni se
        # toca (exit 9). Escritura atomica.
        try:
            with open(args.entrada, "rb") as f:
                datos = f.read()
        except OSError as e:
            print(f"error: no leo {args.entrada}: "
                  f"{e.strerror or e}",
                  file=sys.stderr)
            return 2
        try:
            entrada = json.loads(
                datos.decode("utf-8"))
        except (UnicodeDecodeError,
                json.JSONDecodeError) as e:
            causa = f"JSON invalido: {e}"
            r = {"valido": False, "signos": None,
                 "capacidades": [],
                 "prohibiciones": [],
                 "avisos": [], "avisos_total": 0,
                 "avisos_truncados": False,
                 "diagnosticos": [{
                     "nodo": None, "op": None,
                     "nombre": None, "signo": None,
            "causa": causa,
                     "sugerencia": _sugerencia(causa),
                     "nodo_entrada": None}]}
        else:
            r = autor(entrada)
        if not r["valido"]:
            if args.json:
                print(json.dumps(
                    r, ensure_ascii=False, indent=2))
            else:
                for x in r["diagnosticos"]:
                    donde = (
                        f"nodo {x['nodo']} "
                        f"{x['nombre'] or '?'}"
                        if x["nodo"] is not None
                        else "global")
                    if x.get("nodo_entrada") \
                            is not None:
                        donde += (f" (entrada "
                                  f"{x['nodo_entrada']})")
                    print(f"{donde}: {x['causa']}",
                          file=sys.stderr)
                    print(f"  sugerencia: "
                          f"{x['sugerencia']}",
                          file=sys.stderr)
                print("salida no escrita",
                      file=sys.stderr)
            return 9
        destino_dir = os.path.dirname(
            os.path.abspath(args.salida))
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(
                    "w", encoding="utf-8",
                    dir=destino_dir, delete=False,
                    prefix=".autor-") as f:
                tmp = f.name
                f.write(r["signos"] + "\n")
            os.replace(tmp, args.salida)
        except OSError as e:
            if tmp and os.path.exists(tmp):
                os.unlink(tmp)
            print(f"error: no escribo "
                  f"{args.salida}: "
                  f"{e.strerror or e}",
                  file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps({
                "valido": True,
                "entrada": args.entrada,
                "salida": args.salida,
                "bytes_entrada": len(datos),
                "bytes_signos": r["bytes_signos"],
                "nodos": r["nodos"],
                "forma": r["forma"],
                "huella": r["huella"],
                "capacidades": r["capacidades"],
                "prohibiciones": r["prohibiciones"],
                "ajustes": r["ajustes"],
                "diagnosticos": [],
                "avisos": r["avisos"],
                "avisos_total": r["avisos_total"],
                "avisos_truncados":
                    r["avisos_truncados"],
            }, ensure_ascii=False, indent=2))
        else:
            print(f"autor ok: {len(datos)} B JSON "
                  f"-> {r['bytes_signos']} B "
                  f"signos, {r['nodos']} nodos, "
                  f"forma {r['forma']}, huella "
                  f"{r['huella']} -> {args.salida}")
            if r["ajustes"]:
                print("ajustes: "
                      + "; ".join(r["ajustes"]))
        return 0
    if args.cmd == "diagnostica":
        _, texto = lee(args.archivo)
        d = diagnostica(texto)
        primero = d["diagnosticos"][0] if d["diagnosticos"] else None
        d = {"ok": d["valido"], "version": VERSION,
             "archivo": _rel(args.archivo),
             "hash_signos": _hash_archivo(args.archivo),
             "codigo": None if d["valido"] else ((primero.get("clase") or ("signo_desconocido" if str(primero.get("causa", "")).startswith("signo desconocido") else "invalido")) if primero else "invalido"),
             "arreglo_minimo": None if d["valido"] else (primero.get("sugerencia") if primero else None),
             "siguiente_comando": ("python3 void.py corre --json " + shlex.quote(_rel(args.archivo))) if d["valido"] else ("python3 void.py diagnostica --json " + shlex.quote(_rel(args.archivo))),
             **d}
        if args.json:
            print(json.dumps(d, ensure_ascii=False,
                             indent=2))
        elif d["valido"]:
            print(f"valido: {d['nodos']} nodos, "
                  "sin diagnosticos")
            for x in d["avisos"]:
                print(f"aviso nodo {x['nodo']} "
                      f"{x['nombre'] or '?'} "
                      f"[{x['clase']}]: {x['causa']}")
            if d["avisos_truncados"]:
                print(f"avisos truncados: "
                      f"{d['avisos_total']} en total")
        else:
            for x in d["diagnosticos"]:
                donde = (f"nodo {x['nodo']} "
                         f"{x['nombre'] or '?'}"
                         if x["nodo"] is not None
                         else "global")
                print(f"{donde}: {x['causa']}")
                print(f"  sugerencia: "
                      f"{x['sugerencia']}")
        return 0 if d["valido"] else 9
    if args.cmd in ("huella", "valida", "recibo"):
        r = recibo(args.archivo)
        if args.json or args.cmd == "recibo":
            print(json.dumps(r, ensure_ascii=False,
                             indent=2))
        elif args.cmd == "huella":
            print(f"declarada {r['huella_declarada']} "
                  f"real {r['huella_real']} "
                  f"{'ok' if r['huella_declarada'] == r['huella_real'] else 'NO CALZA'}")
        else:
            if r["valido"]:
                print(f"valido: forma {r['forma']}, "
                      f"{r['nodos']} nodos, "
                      f"{r['bytes']} B, huella "
                      f"{r['huella_real']}")
            else:
                for e in r["errores"]:
                    print("error:", e)
        return 0 if r["valido"] else 9
    if args.cmd == "compila":
        codigo, mensaje = compila(args.archivo,
                                  args.salida)
        print(mensaje)
        return codigo
    if args.cmd == "corre":
        r = recibo(args.archivo)
        if not r["valido"]:
            print(json.dumps(r, ensure_ascii=False,
                             indent=2))
            return 9
        with tempfile.TemporaryDirectory() as tmp:
            destino = os.path.join(tmp, "programa")
            codigo, mensaje = compila(args.archivo,
                                      destino)
            if codigo != 0:
                print(mensaje, file=sys.stderr)
                return codigo
            t0 = time.time()
            corrida = subprocess.run(
                [destino] + args.args,
                capture_output=True, text=True,
                timeout=300)
            ms = round((time.time() - t0) * 1000, 2)
        salida = {
            "ok": corrida.returncode == 0,
            "version": VERSION,
            "archivo": _rel(args.archivo),
            "hash_signos": _hash_archivo(args.archivo),
            "nodos": r["nodos"],
            "huella": r["huella_real"],
            "salida": corrida.stdout.rstrip("\n"),
            "salida_cruda": corrida.stdout,
            "stderr": corrida.stderr,
            "codigo": None if corrida.returncode == 0 else ("salida_sin_causa" if not corrida.stderr.strip() else "exit_no_cero"),
            "arreglo_minimo": None if corrida.returncode == 0 else "revisa si el programa requiere argumentos o un archivo de entrada",
            "causa": None if corrida.returncode == 0 else ("exit " + str(corrida.returncode) + " sin salida: revisa argumentos requeridos y llaves declaradas" if not corrida.stdout and not corrida.stderr else "exit " + str(corrida.returncode)),
            "siguiente_comando": None if corrida.returncode == 0 else "python3 void.py diagnostica --json " + _rel(args.archivo),
            "exit": corrida.returncode,
            "ms": ms,
        }
        if args.json:
            print(json.dumps(salida,
                             ensure_ascii=False,
                             indent=2))
        else:
            sys.stdout.write(corrida.stdout)
            if corrida.stderr:
                sys.stderr.write(corrida.stderr)
            print(f"[exit {corrida.returncode}, "
                  f"{ms} ms]", file=sys.stderr)
        return corrida.returncode
    return 2


if __name__ == "__main__":
    sys.exit(main())
