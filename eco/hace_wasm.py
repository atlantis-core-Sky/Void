#!/usr/bin/env python3
# void v124 backend WASM estructurado en signos,
# sin op nuevo (v122: dispatch por nodo):
# eco/voidc-wasm lee un grafo VOID2 FORMA=3 de
# argv[1] solo con llave disco.leer, valida
# huella canonica, llaves y subconjunto escalar,
# y emite programa.wasm en el cwd con llave
# archivo.escribir confinada. Sin red ni azar.
#
# Subconjunto: declaraciones REGISTRO/ARENA/
# SIN_DISCO/SIN_RED_ENVIAR/SIN_AZAR y ops
# escalares 21..54 e indexadas 58..62. Efectos
# disco/red/hilos/SIMD/tiempo/archivo/externa/
# azar no existen en este backend y rechazan
# 6002 sin tocar la salida: WASM no finge llaves
# que el anfitrion no otorgo. PRINT exige
# REGISTRO y ALLOC exige ARENA, como nativo.
#
# Modulo emitido: sin importaciones, memoria
# exportada de 1024 paginas (64 MiB) y main
# exportado () -> i32 con el codigo EXIT.
# Registros void r0..r7 son locales i64. Flujo
# estructurado por bloques basicos: lideres son
# el nodo 0, cada LABEL y el nodo tras un salto,
# CALL, RET o EXIT; dentro del bloque los nodos
# van en linea como instrucciones WASM y solo al
# cerrar el bloque hay un br a un loop exterior
# solo si el destino no es el bloque siguiente
# (caer al siguiente es flujo natural, gratis);
# con br_table por bloque (no por nodo). CALL
# empuja el bloque de retorno y RET lo saca de
# la pila en memoria, igual que PUSH/POP. PRINT amortigua valores i64
# en memoria: cuenta en la direccion 0 y
# valores desde 4096, maximo 8192; el
# anfitrion los lee tras main. Pila en
# 69632..262144, arena ALLOC desde 262144 con
# bump y chequeo de capacidad. Carga/guarda
# chequea direccion contra 64 MiB y atrapa
# fuera de rango en vez de envolver a i32.
# DIV/MOD por cero atrapa, como error nativo.
#
# Salida PRINT del compilador: 1, nodos, bytes
# del modulo y FNV-1a64 del modulo, exit 0.
# Grafo malo 0 6001, no soportado/invalido
# 0 6002, salida 0 6003, todo exit 9 y
# programa.wasm intacto. Entrada ausente: la
# plantilla READFILE sale 3 sin salida.
#
# Honesto: bloques basicos no es optimizador ni
# relooper completo: el br_table por bloque sigue
# ahi y no hay asignacion de registros ni fusion
# de CMP; C -O2 a WASM sigue ganando donde gane.
# Es el mismo programa void en un tercer destino
# verificable, mas rapido que el dispatch v122.
# Sin emojis.
import os, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc
from hace_todo import P

O = voidc.OPS
U64 = (1 << 64) - 1
# Limite comun de nodos totales en todas las
# cadenas (semilla, x86-auto, ARM gen0/signos y
# WASM oraculo/signos): 99999, el techo que ya
# imponia x86-auto (n < 100000). Pasarse es
# rechazo limpio 6001/exit 9 sin tocar salida.
N_MAX = 99999
ENTRADA_MAX = 2 * 1024 * 1024
MEM_BYTES = 64 * 1024 * 1024
PRINTS_MAX = 8192
PRINTS_B = 4096
PILA_B = PRINTS_B + PRINTS_MAX * 8
PILA_TOPE = 262144
ARENA_B = PILA_TOPE
# v188 arena acumulada comun: el bump desde ARENA_B
# con heap alineado a 8 ya suma huella align8 por
# ALLOC; capacidad total MEM_BYTES-ARENA_B.
ARENA_TOTAL = MEM_BYTES - ARENA_B
assert ARENA_TOTAL == 66846720
ERR_GRAFO = 6001
ERR_SPEC = 6002
ERR_SALIDA = 6003
RUTA_WASM = b"programa.wasm\x00"
LLAVES = ["LLAVE_DISCO_LEER",
          "LLAVE_ARCHIVO_ESCRIBIR",
          "SIN_RED_ENVIAR", "SIN_AZAR"]

DECL = {O[k] for k in ("SIN_DISCO", "ARENA",
                       "SIN_RED_ENVIAR", "REGISTRO",
                       "SIN_AZAR")}
ESCALARES = set(range(21, 55)) | set(range(58, 63))
REG_A = {O[k] for k in (
    "CONST", "MOV", "ADD", "SUB", "MUL", "DIV",
    "MOD", "AND", "OR", "XOR", "SHL", "SHR",
    "CMP", "JZ", "JNZ", "LOAD8", "STORE8",
    "LOAD64", "STORE64", "ALLOC", "PRINT",
    "EXIT", "PUSH", "POP", "LOAD8X", "STORE8X",
    "LOAD64X", "STORE64X", "ADD64X")}
REG_B = {O[k] for k in (
    "MOV", "ADD", "SUB", "MUL", "DIV", "MOD",
    "AND", "OR", "XOR", "SHL", "SHR", "CMP",
    "LOAD8", "STORE8", "LOAD64", "STORE64",
    "ALLOC")}
SALTO = {O[k] for k in ("JMP", "JEQ", "JNE", "JB",
                        "JAE", "JL", "JGE", "CALL")}
B_IGNORADO = SALTO | {O[k] for k in (
    "LABEL", "PRINT", "EXIT", "RET", "PUSH",
    "POP")}


class Falla(Exception):
    def __init__(self, codigo):
        self.codigo = codigo


def lee_varint(datos, pos):
    x = s = cuenta = 0
    while True:
        if pos >= len(datos):
            raise Falla(ERR_GRAFO)
        b = datos[pos]
        pos += 1
        cuenta += 1
        if cuenta == 10 and b > 1:
            raise Falla(ERR_GRAFO)
        x |= (b & 0x7F) << s
        s += 7
        if not b & 0x80:
            if cuenta > 1 and b == 0:
                raise Falla(ERR_GRAFO)
            return x, pos


def parsea(datos):
    if len(datos) > ENTRADA_MAX or len(datos) < 3:
        raise Falla(ERR_GRAFO)
    if datos[0] != 0xA7 or datos[1] != 0x02:
        raise Falla(ERR_GRAFO)
    n, pos = lee_varint(datos, 2)
    if n < 3 or n > N_MAX:
        raise Falla(ERR_GRAFO)
    nodos = []
    for _ in range(n):
        op, pos = lee_varint(datos, pos)
        a, pos = lee_varint(datos, pos)
        b, pos = lee_varint(datos, pos)
        nodos.append((op, a, b))
    if pos != len(datos):
        raise Falla(ERR_GRAFO)
    return nodos


def valida(nodos):
    if nodos[0] != (O["FORMA"], 3, 0):
        raise Falla(ERR_SPEC)
    if nodos[-1][0] != O["HUELLA"] or nodos[-1][2] != 0:
        raise Falla(ERR_GRAFO)
    if nodos[-1][1] != voidc.huella_de(nodos):
        raise Falla(ERR_GRAFO)
    cuerpo = nodos[1:-1]
    etiquetas = {}
    for i, (op, a, b) in enumerate(nodos):
        if 0 < i < len(nodos) - 1 and op in (
                O["FORMA"], O["HUELLA"]):
            raise Falla(ERR_SPEC)
        if op == O["LABEL"]:
            if a in etiquetas:
                raise Falla(ERR_SPEC)
            etiquetas[a] = i
    registro = arena = salida = False
    cadena_cmp = False
    for op, a, b in cuerpo:
        # Banderas: condicional solo tras CMP o en
        # cadena ininterrumpida desde un CMP.
        if 37 <= op <= 42 and not cadena_cmp:
            raise Falla(ERR_SPEC)
        cadena_cmp = op == O["CMP"] or (
            cadena_cmp and 37 <= op <= 42)
        if op in DECL:
            if a or b:
                raise Falla(ERR_SPEC)
            registro |= op == O["REGISTRO"]
            arena |= op == O["ARENA"]
            continue
        if op not in ESCALARES:
            raise Falla(ERR_SPEC)
        if op in B_IGNORADO and b:
            raise Falla(ERR_SPEC)
        if op == O["RET"] and a:
            raise Falla(ERR_SPEC)
        if op in REG_A and a >= 8:
            raise Falla(ERR_SPEC)
        if op in REG_B and b >= 8:
            raise Falla(ERR_SPEC)
        if op in SALTO or op == O["LABEL"]:
            if a >= (1 << 63):
                raise Falla(ERR_SPEC)
        if op in (O["JZ"], O["JNZ"]) and b >= (1 << 63):
            raise Falla(ERR_SPEC)
        if op in SALTO and a not in etiquetas:
            raise Falla(ERR_SPEC)
        if op in (O["JZ"], O["JNZ"]) and b not in etiquetas:
            raise Falla(ERR_SPEC)
        if op in range(58, 63):
            if b >> 40 or ((b >> 3) & 7) == 4:
                raise Falla(ERR_SPEC)
        salida |= op == O["EXIT"]
    ops = {op for op, a, b in cuerpo}
    if O["PRINT"] in ops and not registro:
        raise Falla(ERR_SPEC)
    if O["ALLOC"] in ops and not arena:
        raise Falla(ERR_SPEC)
    if not salida:
        raise Falla(ERR_SPEC)
    return etiquetas


def uleb(x):
    out = bytearray()
    while True:
        b = x & 0x7F
        x >>= 7
        out.append(b | (0x80 if x else 0))
        if not x:
            return bytes(out)


def sleb(x, bits=64):
    x &= (1 << bits) - 1
    if x >= (1 << (bits - 1)):
        x -= 1 << bits
    out = bytearray()
    while True:
        b = x & 0x7F
        x >>= 7
        if (x == 0 and not b & 0x40) or \
                (x == -1 and b & 0x40):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


# Locales: 0..7 registros, 8 pc i32, 9 cmp_a,
# 10 cmp_b, 11 sp, 12 heap, 13 tmp, 14 tmp2,
# 15 addr i32.
PC, CMP_A, CMP_B, SP, HEAP, TMP, TMP2, ADDR = \
    range(8, 16)


def lget(i):
    return b"\x20" + uleb(i)


def lset(i):
    return b"\x21" + uleb(i)


def i64c(v):
    return b"\x42" + sleb(v, 64)


def i32c(v):
    return b"\x41" + sleb(v, 32)


def seccion(id_, cuerpo):
    return bytes([id_]) + uleb(len(cuerpo)) + cuerpo


def chequea_dir(tam):
    # TMP = direccion u64; atrapa si pasa de
    # MEM_BYTES-tam. Deja ADDR = i32 de TMP.
    return (lget(TMP) + i64c(MEM_BYTES - tam)
            + b"\x58\x45\x04\x40\x00\x0b"
            + lget(TMP) + b"\xa7" + lset(ADDR))


def empuja(valor):
    # valor: bytes que dejan un i64 en la pila.
    return (lget(SP) + i64c(PILA_B + 8)
            + b"\x54\x04\x40\x00\x0b"
            + lget(SP) + i64c(8) + b"\x7d"
            + lset(SP)
            + lget(SP) + b"\xa7" + valor
            + b"\x37\x03\x00")


def saca(destino):
    # destino: local i64 que recibe el valor.
    return (lget(SP) + i64c(PILA_TOPE)
            + b"\x5a\x04\x40\x00\x0b"
            + lget(SP) + b"\xa7\x29\x03\x00"
            + lset(destino)
            + lget(SP) + i64c(8) + b"\x7c"
            + lset(SP))


ARIT = {O["ADD"]: 0x7C, O["SUB"]: 0x7D,
        O["MUL"]: 0x7E, O["DIV"]: 0x80,
        O["MOD"]: 0x82, O["AND"]: 0x83,
        O["OR"]: 0x84, O["XOR"]: 0x85,
        O["SHL"]: 0x86, O["SHR"]: 0x88}
COND = {O["JEQ"]: 0x51, O["JNE"]: 0x52,
        O["JB"]: 0x54, O["JAE"]: 0x5A,
        O["JL"]: 0x53, O["JGE"]: 0x59}


def direccion_indexada(b):
    base, indice, escala, disp = voidc.unpack_x(b)
    return (lget(base) + lget(indice)
            + i64c(escala) + b"\x7e\x7c"
            + i64c(disp & U64) + b"\x7c"
            + lset(TMP))


TERMINA = SALTO | {O[k] for k in
                    ("JZ", "JNZ", "RET", "EXIT")}


def bloques_de(nodos):
    lider = [False] * len(nodos)
    for i, (op, a, b) in enumerate(nodos):
        if i == 0 or op == O["LABEL"] or \
                nodos[i - 1][0] in TERMINA:
            lider[i] = True
    bloque = []
    cuenta = -1
    for es in lider:
        if es:
            cuenta += 1
        bloque.append(cuenta)
    return lider, bloque, cuenta + 1


def caso(i, nodo, etiquetas, bloque, bloques):
    op, a, b = nodo
    out = bytearray()
    if op in DECL or op in (O["FORMA"], O["HUELLA"],
                            O["LABEL"]):
        pass
    elif op == O["CONST"]:
        out += i64c(b) + lset(a)
    elif op == O["MOV"]:
        out += lget(b) + lset(a)
    elif op in ARIT:
        out += lget(a) + lget(b) + bytes([ARIT[op]])
        out += lset(a)
    elif op == O["CMP"]:
        out += lget(a) + lset(CMP_A)
        out += lget(b) + lset(CMP_B)
    elif op == O["JMP"]:
        out += i32c(bloque[etiquetas[a]]) + lset(PC)
    elif op in COND:
        out += lget(CMP_A) + lget(CMP_B)
        out += bytes([COND[op]]) + b"\x04\x40"
        out += i32c(bloque[etiquetas[a]]) + lset(PC)
        if bloque[etiquetas[a]] != bloque[i + 1]:
            out += b"\x0c" + uleb(
                bloques - bloque[i])
        out += b"\x0b"
    elif op == O["JZ"]:
        out += lget(a) + b"\x50\x04\x40"
        out += i32c(bloque[etiquetas[b]]) + lset(PC)
        if bloque[etiquetas[b]] != bloque[i + 1]:
            out += b"\x0c" + uleb(
                bloques - bloque[i])
        out += b"\x0b"
    elif op == O["JNZ"]:
        out += lget(a) + b"\x50\x45\x04\x40"
        out += i32c(bloque[etiquetas[b]]) + lset(PC)
        if bloque[etiquetas[b]] != bloque[i + 1]:
            out += b"\x0c" + uleb(
                bloques - bloque[i])
        out += b"\x0b"
    elif op in (O["LOAD8"], O["LOAD64"]):
        tam = 1 if op == O["LOAD8"] else 8
        out += lget(b) + lset(TMP) + chequea_dir(tam)
        out += lget(ADDR)
        out += b"\x31\x00\x00" if tam == 1 \
            else b"\x29\x03\x00"
        out += lset(a)
    elif op in (O["STORE8"], O["STORE64"]):
        tam = 1 if op == O["STORE8"] else 8
        out += lget(a) + lset(TMP) + chequea_dir(tam)
        out += lget(ADDR) + lget(b)
        out += b"\x3c\x00\x00" if tam == 1 \
            else b"\x37\x03\x00"
    elif op == O["ALLOC"]:
        # TMP = tamano, TMP2 = heap alineado.
        # v187/v188: 0, >ARENA_TOTAL o acumulado
        # align8 sin espacio = return 255 sin
        # escribir destino (PRINT previo queda).
        out += lget(b) + lset(TMP)
        out += lget(TMP) + b"\x50\x04\x40\x41\xff\x01\x0f\x0b"
        out += lget(HEAP) + i64c(7) + b"\x7c"
        out += i64c(U64 ^ 7) + b"\x83" + lset(TMP2)
        out += lget(TMP2) + i64c(MEM_BYTES)
        out += b"\x56\x04\x40\x41\xff\x01\x0f\x0b"
        out += lget(TMP) + i64c(MEM_BYTES) \
            + lget(TMP2) + b"\x7d\x56\x04\x40\x41\xff\x01\x0f\x0b"
        out += lget(TMP2) + lset(a)
        out += lget(TMP2) + lget(TMP) + b"\x7c"
        out += lset(HEAP)
    elif op == O["PRINT"]:
        out += i32c(0) + b"\x29\x03\x00" + lset(TMP)
        out += lget(TMP) + i64c(PRINTS_MAX)
        out += b"\x5a\x04\x40\x00\x0b"
        out += lget(TMP) + i64c(8) + b"\x7e"
        out += i64c(PRINTS_B) + b"\x7c\xa7"
        out += lget(a) + b"\x37\x03\x00"
        out += i32c(0) + lget(TMP) + i64c(1)
        out += b"\x7c\x37\x03\x00"
    elif op == O["EXIT"]:
        out += lget(a) + b"\xa7" + i32c(255)
        out += b"\x71\x0f"
    elif op == O["CALL"]:
        out += empuja(i32c(bloque[i + 1]) + b"\xad")
        out += i32c(bloque[etiquetas[a]]) + lset(PC)
    elif op == O["RET"]:
        out += saca(TMP)
        out += lget(TMP) + b"\xa7" + lset(PC)
    elif op == O["PUSH"]:
        out += empuja(lget(a))
    elif op == O["POP"]:
        out += saca(a)
    elif op in range(58, 63):
        tam = 1 if op in (O["LOAD8X"], O["STORE8X"]) \
            else 8
        out += direccion_indexada(b)
        out += chequea_dir(tam)
        if op == O["LOAD8X"]:
            out += lget(ADDR) + b"\x31\x00\x00" + lset(a)
        elif op == O["LOAD64X"]:
            out += lget(ADDR) + b"\x29\x03\x00" + lset(a)
        elif op == O["STORE8X"]:
            out += lget(ADDR) + lget(a) + b"\x3c\x00\x00"
        elif op == O["STORE64X"]:
            out += lget(ADDR) + lget(a) + b"\x37\x03\x00"
        else:  # ADD64X
            out += lget(ADDR) + b"\x29\x03\x00"
            out += lget(a) + b"\x7c" + lset(TMP2)
            out += lget(ADDR) + lget(TMP2)
            out += b"\x37\x03\x00"
    else:
        raise Falla(ERR_SPEC)
    return bytes(out)


def emite(nodos):
    etiquetas = valida(nodos)
    n = len(nodos)
    lider, bloque, bloques = bloques_de(nodos)
    cuerpo = bytearray()
    # Locales: 8 i64, 1 i32, 6 i64, 1 i32.
    cuerpo += b"\x04\x08\x7e\x01\x7f\x06\x7e\x01\x7f"
    cuerpo += i64c(PILA_TOPE) + lset(SP)
    cuerpo += i64c(ARENA_B) + lset(HEAP)
    cuerpo += i32c(0) + i64c(0) + b"\x37\x03\x00"
    cuerpo += b"\x02\x40"          # block salida
    cuerpo += b"\x03\x40"          # loop dispatch
    cuerpo += b"\x02\x40"          # block despues
    cuerpo += b"\x02\x40" * bloques
    cuerpo += lget(PC) + b"\x0e" + uleb(bloques)
    for i in range(bloques):
        cuerpo += uleb(i)
    cuerpo += uleb(bloques + 2)    # default: salida
    for i, nodo in enumerate(nodos):
        if lider[i]:
            cuerpo += b"\x0b"
        cuerpo += caso(i, nodo, etiquetas, bloque,
                       bloques)
        if i + 1 < n and not lider[i + 1]:
            continue
        # Cierre de bloque: caer al bloque siguiente
        # es gratis (flujo natural tras el end); solo
        # br si el destino no es el siguiente.
        if nodo[0] == O["EXIT"]:
            pass
        elif nodo[0] in TERMINA:
            destino = None
            if nodo[0] in (O["JMP"], O["CALL"]):
                destino = bloque[etiquetas[nodo[1]]]
            elif nodo[0] in COND or nodo[0] in (
                    O["JZ"], O["JNZ"]):
                destino = bloque[i + 1]  # br en el if
            if destino is None or i + 1 >= n or \
                    destino != bloque[i + 1]:
                cuerpo += b"\x0c" + uleb(
                    bloques - 1 - bloque[i])
        elif i + 1 >= n:  # HUELLA: salida, 255.
            cuerpo += b"\x0c" + uleb(
                bloques + 1 - bloque[i])
    cuerpo += b"\x0b"              # fin despues
    cuerpo += b"\x0c\x00"          # br loop
    cuerpo += b"\x0b"              # fin loop
    cuerpo += b"\x0b"              # fin salida
    cuerpo += i32c(255)
    cuerpo += b"\x0b"              # fin funcion
    modulo = bytearray(b"\x00asm\x01\x00\x00\x00")
    modulo += seccion(1, b"\x01\x60\x00\x01\x7f")
    modulo += seccion(3, b"\x01\x00")
    modulo += seccion(5, b"\x01\x00" + uleb(1024))
    modulo += seccion(
        7, b"\x02\x06memory\x02\x00\x04main\x00\x00")
    modulo += seccion(
        10, b"\x01" + uleb(len(cuerpo)) + bytes(cuerpo))
    return bytes(modulo)


def compila(datos):
    return emite(parsea(datos))


def fnv1a64(datos):
    h = 14695981039346656037
    for b in datos:
        h = ((h ^ b) * 1099511628211) & U64
    return h


# --- emisor en signos (espejo del oraculo) ---
# Arena del compilador: slots, ruta, arreglos de
# nodos/etiquetas, cuerpo WASM y modulo final.
# Con N_MAX=99999 los 7 arreglos ocupan hasta
# 65536 + 7*99999*8 = 5665480; cuerpo y final se
# corren y la arena crece a 32 MiB para que los
# topes de emision (guardados en emit_byte con
# falla_salida 6003) queden holgados: la peor
# emision medida es ~43 B/nodo (PRINT), ~4.3 MB
# a 99999 nodos, contra 14/12 MiB de capacidad.
ARENA_TAM = 32 * 1024 * 1024
RUTA_B = 512
NODOS_OP_B = 65536
NODOS_A_B = NODOS_OP_B + N_MAX * 8
NODOS_B_B = NODOS_A_B + N_MAX * 8
ETIQ_VAL_B = NODOS_B_B + N_MAX * 8
ETIQ_PC_B = ETIQ_VAL_B + N_MAX * 8
BLOQUE_B = ETIQ_PC_B + N_MAX * 8
LIDER_B = BLOQUE_B + N_MAX * 8
CUERPO_B = 6 * 1024 * 1024
FINAL_B = 20 * 1024 * 1024
CUERPO_CAP = FINAL_B - CUERPO_B
FINAL_CAP = ARENA_TAM - FINAL_B
assert LIDER_B + N_MAX * 8 <= CUERPO_B
assert CUERPO_B + CUERPO_CAP <= FINAL_B
assert FINAL_B + FINAL_CAP <= ARENA_TAM

(S_BASE, S_TAM, S_POS, S_N, S_I, S_J, S_OP,
 S_A, S_B, S_TMP, S_TMP2, S_VAL, S_SHIFT,
 S_CUENTA, S_BYTE, S_H, S_OUT_LEN, S_OUT_BASE,
 S_FD, S_ESCRITO, S_CODIGO, S_REGISTRO,
 S_ARENA_F, S_SALIDA_F, S_TARGET_PC, S_EB_VAL,
 S_EU_VAL, S_ES_VAL, S_FNV64, S_ETIQ_N, S_K,
 S_DISP, S_ESCALA, S_BASE_REG, S_IND_REG,
 S_WASM_LEN, S_CUERPO_LEN, S_PRINT_F,
 S_ALLOC_F, S_BUSCA_VAL, S_BUSCA_J, S_EB_TMP,
 S_EU_TMP, S_ES_TMP, S_PV_TMP, S_FNV_TMP,
 S_CASO_TMP, S_BLOQUES, S_BLOQUE_I,
 S_SIG_BLOQUE, S_LIDER, S_BANDERA) = range(52)


class Q(P):
    # r0 base arena, r6 cero siempre.
    def ld(self, r, slot):
        return self.n("LOAD64X", r,
                      voidc.pack_x(0, 6, 1, slot * 8))

    def st(self, r, slot):
        return self.n("STORE64X", r,
                      voidc.pack_x(0, 6, 1, slot * 8))

    def pon(self, slot, v):
        return self.const(7, v).st(7, slot)

    def copia(self, dst, src):
        return self.ld(1, src).st(1, dst)

    def inc(self, slot):
        self.ld(1, slot).const(7, 1).n("ADD", 1, 7)
        return self.st(1, slot)

    def cmp_const(self, slot, v):
        return self.ld(1, slot).const(7, v).n("CMP", 1, 7)

    def cmp_slot(self, a, b):
        return self.ld(1, a).ld(2, b).n("CMP", 1, 2)

    def arr_ld(self, dst, base_b, indice_slot):
        self.ld(7, indice_slot)
        return self.n("LOAD64X", dst,
                      voidc.pack_x(0, 7, 8, base_b))

    def arr_st(self, src, base_b, indice_slot):
        self.ld(7, indice_slot)
        return self.n("STORE64X", src,
                      voidc.pack_x(0, 7, 8, base_b))


def pon_bytes(p, off, datos):
    for i, b in enumerate(datos):
        p.const(1, b)
        p.n("STORE8X", 1, voidc.pack_x(0, 6, 1, off + i))
    return p


def llama(p, etiqueta):
    return p.salto("CALL", etiqueta)


def eb(p, v):
    p.pon(S_EB_VAL, v)
    return llama(p, "emit_byte")


def ebs(p, datos):
    for b in datos:
        eb(p, b)
    return p


def eb_slot(p, slot):
    p.copia(S_EB_VAL, slot)
    return llama(p, "emit_byte")


def euleb(p, v):
    p.pon(S_EU_VAL, v)
    return llama(p, "emit_uleb")


def euleb_slot(p, slot):
    p.copia(S_EU_VAL, slot)
    return llama(p, "emit_uleb")


def esleb(p, v):
    p.pon(S_ES_VAL, v & U64)
    return llama(p, "emit_sleb")


def esleb_slot(p, slot):
    p.copia(S_ES_VAL, slot)
    return llama(p, "emit_sleb")


def elget(p, i):
    eb(p, 0x20)
    return euleb(p, i)


def elget_slot(p, slot):
    eb(p, 0x20)
    return euleb_slot(p, slot)


def elset(p, i):
    eb(p, 0x21)
    return euleb(p, i)


def elset_slot(p, slot):
    eb(p, 0x21)
    return euleb_slot(p, slot)


def ei64c(p, v):
    eb(p, 0x42)
    return esleb(p, v)


def ei64c_slot(p, slot):
    eb(p, 0x42)
    return esleb_slot(p, slot)


def ei32c(p, v):
    eb(p, 0x41)
    return esleb(p, v)


def ei32c_slot(p, slot):
    eb(p, 0x41)
    return esleb_slot(p, slot)


def chequea_dir_signos(p, tam):
    elget(p, TMP)
    ei64c(p, MEM_BYTES - tam)
    ebs(p, b"\x58\x45\x04\x40\x00\x0b")
    elget(p, TMP)
    eb(p, 0xA7)
    return elset(p, ADDR)


def empuja_signos(p, valor):
    # valor(p) deja un i64 en la pila WASM.
    elget(p, SP)
    ei64c(p, PILA_B + 8)
    ebs(p, b"\x54\x04\x40\x00\x0b")
    elget(p, SP)
    ei64c(p, 8)
    eb(p, 0x7D)
    elset(p, SP)
    elget(p, SP)
    eb(p, 0xA7)
    valor(p)
    return ebs(p, b"\x37\x03\x00")


def saca_signos(p, destino_slot=None, destino=None):
    elget(p, SP)
    ei64c(p, PILA_TOPE)
    ebs(p, b"\x5a\x04\x40\x00\x0b")
    elget(p, SP)
    ebs(p, b"\xa7\x29\x03\x00")
    if destino_slot is not None:
        elset_slot(p, destino_slot)
    else:
        elset(p, destino)
    elget(p, SP)
    ei64c(p, 8)
    eb(p, 0x7C)
    return elset(p, SP)


def construye(llaves=None):
    if llaves is None:
        llaves = LLAVES
    p = Q()
    for d in llaves:
        p.n(d, 0, 0)
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, RUTA_B, RUTA_WASM)

    # Entrada argv[1] con llave disco.leer.
    p.n("READFILE", 3, 4).st(3, S_BASE).st(4, S_TAM)
    p.cmp_const(S_TAM, 3).salto("JB", "falla_grafo")
    p.cmp_const(S_TAM, ENTRADA_MAX + 1)
    p.salto("JAE", "falla_grafo")
    for desp, esperado in ((0, 0xA7), (1, 0x02)):
        p.ld(5, S_BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD8", 1, 5).st(1, S_TMP)
        p.cmp_const(S_TMP, esperado)
        p.salto("JNE", "falla_grafo")
    p.pon(S_POS, 2)
    llama(p, "lee_varint")
    p.copia(S_N, S_VAL)
    p.cmp_const(S_N, 3).salto("JB", "falla_grafo")
    p.cmp_const(S_N, N_MAX + 1)
    p.salto("JAE", "falla_grafo")
    p.pon(S_I, 0)
    p.etiqueta("parsea_bucle")
    p.cmp_slot(S_I, S_N).salto("JAE", "parsea_fin")
    for base_b in (NODOS_OP_B, NODOS_A_B, NODOS_B_B):
        llama(p, "lee_varint")
        p.ld(1, S_VAL).arr_st(1, base_b, S_I)
    p.inc(S_I).jmp("parsea_bucle")
    p.etiqueta("parsea_fin")
    p.cmp_slot(S_POS, S_TAM)
    p.salto("JNE", "falla_grafo")

    # Primera y ultima forma/huella.
    p.pon(S_I, 0)
    p.arr_ld(1, NODOS_OP_B, S_I).st(1, S_OP)
    p.arr_ld(1, NODOS_A_B, S_I).st(1, S_A)
    p.arr_ld(1, NODOS_B_B, S_I).st(1, S_B)
    p.cmp_const(S_OP, 1).salto("JNE", "falla_spec")
    p.cmp_const(S_A, 3).salto("JNE", "falla_spec")
    p.cmp_const(S_B, 0).salto("JNE", "falla_spec")
    p.ld(1, S_N).const(7, 1).n("SUB", 1, 7).st(1, S_I)
    p.arr_ld(1, NODOS_OP_B, S_I).st(1, S_OP)
    p.arr_ld(1, NODOS_B_B, S_I).st(1, S_B)
    p.cmp_const(S_OP, 13).salto("JNE", "falla_grafo")
    p.cmp_const(S_B, 0).salto("JNE", "falla_grafo")

    # Huella FNV-1a32 sobre la recodificacion sin
    # el nodo huella: magia, varint(n-1), nodos.
    p.pon(S_H, 2166136261)
    for byte in (0xA7, 0x02):
        p.pon(S_BYTE, byte)
        llama(p, "fnv32_byte")
    p.ld(1, S_N).const(7, 1).n("SUB", 1, 7)
    p.st(1, S_VAL)
    llama(p, "fnv32_varint")
    p.pon(S_I, 0)
    p.etiqueta("huella_bucle")
    p.ld(1, S_N).const(7, 1).n("SUB", 1, 7)
    p.st(1, S_TMP)
    p.cmp_slot(S_I, S_TMP).salto("JAE", "huella_fin")
    for base_b in (NODOS_OP_B, NODOS_A_B, NODOS_B_B):
        p.arr_ld(1, base_b, S_I).st(1, S_VAL)
        llama(p, "fnv32_varint")
    p.inc(S_I).jmp("huella_bucle")
    p.etiqueta("huella_fin")
    p.ld(1, S_N).const(7, 1).n("SUB", 1, 7).st(1, S_I)
    p.arr_ld(1, NODOS_A_B, S_I).st(1, S_A)
    p.cmp_slot(S_H, S_A).salto("JNE", "falla_grafo")

    # Etiquetas: unicas, con su pc.
    p.pon(S_ETIQ_N, 0).pon(S_I, 1)
    p.etiqueta("etiq_bucle")
    p.ld(1, S_N).const(7, 1).n("SUB", 1, 7)
    p.st(1, S_TMP)
    p.cmp_slot(S_I, S_TMP).salto("JAE", "etiq_fin")
    p.arr_ld(1, NODOS_OP_B, S_I).st(1, S_OP)
    p.cmp_const(S_OP, 1).salto("JEQ", "falla_spec")
    p.cmp_const(S_OP, 13).salto("JEQ", "falla_spec")
    p.cmp_const(S_OP, 43).salto("JNE", "etiq_sigue")
    p.arr_ld(1, NODOS_A_B, S_I).st(1, S_A)
    p.pon(S_J, 0)
    p.etiqueta("etiq_busca")
    p.cmp_slot(S_J, S_ETIQ_N)
    p.salto("JAE", "etiq_agrega")
    p.arr_ld(1, ETIQ_VAL_B, S_J).st(1, S_TMP)
    p.cmp_slot(S_TMP, S_A).salto("JEQ", "falla_spec")
    p.inc(S_J).jmp("etiq_busca")
    p.etiqueta("etiq_agrega")
    p.ld(1, S_A).arr_st(1, ETIQ_VAL_B, S_ETIQ_N)
    p.ld(1, S_I).arr_st(1, ETIQ_PC_B, S_ETIQ_N)
    p.inc(S_ETIQ_N)
    p.etiqueta("etiq_sigue")
    p.inc(S_I).jmp("etiq_bucle")
    p.etiqueta("etiq_fin")

    # Validacion del subconjunto escalar.
    for slot in (S_REGISTRO, S_ARENA_F, S_SALIDA_F,
                 S_PRINT_F, S_ALLOC_F, S_BANDERA):
        p.pon(slot, 0)
    p.pon(S_I, 1)
    p.etiqueta("valida_bucle")
    p.ld(1, S_N).const(7, 1).n("SUB", 1, 7)
    p.st(1, S_TMP)
    p.cmp_slot(S_I, S_TMP).salto("JAE", "valida_fin")
    p.arr_ld(1, NODOS_OP_B, S_I).st(1, S_OP)
    p.arr_ld(1, NODOS_A_B, S_I).st(1, S_A)
    p.arr_ld(1, NODOS_B_B, S_I).st(1, S_B)
    # Banderas: condicional (37..42) solo tras CMP
    # o en cadena ininterrumpida desde un CMP,
    # como el oraculo valida().
    p.cmp_const(S_OP, 33).salto("JNE", "valida_band_no_cmp")
    p.pon(S_BANDERA, 1).jmp("valida_band_ok")
    p.etiqueta("valida_band_no_cmp")
    p.cmp_const(S_OP, 37).salto("JB", "valida_band_rompe")
    p.cmp_const(S_OP, 43).salto("JAE", "valida_band_rompe")
    p.cmp_const(S_BANDERA, 0).salto("JEQ", "falla_spec")
    p.jmp("valida_band_ok")
    p.etiqueta("valida_band_rompe")
    p.pon(S_BANDERA, 0)
    p.etiqueta("valida_band_ok")
    for decl in (4, 5, 12, 20, 78):
        p.cmp_const(S_OP, decl)
        p.salto("JEQ", f"valida_decl{decl}")
    # Escalar 21..54 o indexada 58..62.
    p.cmp_const(S_OP, 21).salto("JB", "falla_spec")
    p.cmp_const(S_OP, 55).salto("JB", "valida_op_ok")
    p.cmp_const(S_OP, 58).salto("JB", "falla_spec")
    p.cmp_const(S_OP, 63).salto("JAE", "falla_spec")
    p.etiqueta("valida_op_ok")
    # b ignorado canonico.
    for op in (34, 37, 38, 39, 40, 41, 42, 43,
               49, 50, 51, 52, 53, 54):
        p.cmp_const(S_OP, op)
        p.salto("JEQ", "valida_b_cero")
    p.jmp("valida_b_ok")
    p.etiqueta("valida_b_cero")
    p.cmp_const(S_B, 0).salto("JNE", "falla_spec")
    p.etiqueta("valida_b_ok")
    p.cmp_const(S_OP, 52).salto("JNE", "valida_ret_ok")
    p.cmp_const(S_A, 0).salto("JNE", "falla_spec")
    p.etiqueta("valida_ret_ok")
    # Registro en a.
    for op in sorted(REG_A):
        p.cmp_const(S_OP, op)
        p.salto("JEQ", "valida_reg_a")
    p.jmp("valida_reg_a_ok")
    p.etiqueta("valida_reg_a")
    p.cmp_const(S_A, 8).salto("JAE", "falla_spec")
    p.etiqueta("valida_reg_a_ok")
    for op in sorted(REG_B):
        p.cmp_const(S_OP, op)
        p.salto("JEQ", "valida_reg_b")
    p.jmp("valida_reg_b_ok")
    p.etiqueta("valida_reg_b")
    p.cmp_const(S_B, 8).salto("JAE", "falla_spec")
    p.etiqueta("valida_reg_b_ok")
    # Etiqueta/destino < 2^63 y destino vivo.
    for op in (34, 37, 38, 39, 40, 41, 42, 43, 51):
        p.cmp_const(S_OP, op)
        p.salto("JEQ", "valida_destino_a")
    p.jmp("valida_destino_a_ok")
    p.etiqueta("valida_destino_a")
    p.cmp_const(S_A, 1 << 63)
    p.salto("JAE", "falla_spec")
    p.cmp_const(S_OP, 43)
    p.salto("JEQ", "valida_destino_a_ok")
    p.copia(S_BUSCA_VAL, S_A)
    llama(p, "busca_etiqueta")
    p.etiqueta("valida_destino_a_ok")
    for op in (35, 36):
        p.cmp_const(S_OP, op)
        p.salto("JEQ", "valida_destino_b")
    p.jmp("valida_destino_b_ok")
    p.etiqueta("valida_destino_b")
    p.cmp_const(S_B, 1 << 63)
    p.salto("JAE", "falla_spec")
    p.copia(S_BUSCA_VAL, S_B)
    llama(p, "busca_etiqueta")
    p.etiqueta("valida_destino_b_ok")
    # Indexada: sin bits sobrantes, indice != 4.
    p.cmp_const(S_OP, 58).salto("JB", "valida_idx_ok")
    p.ld(1, S_B).const(7, 40).n("SHR", 1, 7)
    p.st(1, S_TMP)
    p.cmp_const(S_TMP, 0).salto("JNE", "falla_spec")
    p.ld(1, S_B).const(7, 3).n("SHR", 1, 7)
    p.const(7, 7).n("AND", 1, 7).st(1, S_TMP)
    p.cmp_const(S_TMP, 4).salto("JEQ", "falla_spec")
    p.etiqueta("valida_idx_ok")
    p.cmp_const(S_OP, 49)
    p.salto("JNE", "valida_print_ok")
    p.pon(S_PRINT_F, 1)
    p.etiqueta("valida_print_ok")
    p.cmp_const(S_OP, 48)
    p.salto("JNE", "valida_alloc_ok")
    p.pon(S_ALLOC_F, 1)
    p.etiqueta("valida_alloc_ok")
    p.cmp_const(S_OP, 50)
    p.salto("JNE", "valida_salida_ok")
    p.pon(S_SALIDA_F, 1)
    p.etiqueta("valida_salida_ok")
    p.jmp("valida_sigue")
    for decl in (4, 5, 12, 20, 78):
        p.etiqueta(f"valida_decl{decl}")
        p.cmp_const(S_A, 0).salto("JNE", "falla_spec")
        p.cmp_const(S_B, 0).salto("JNE", "falla_spec")
        if decl == 20:
            p.pon(S_REGISTRO, 1)
        elif decl == 5:
            p.pon(S_ARENA_F, 1)
        p.jmp("valida_sigue")
    p.etiqueta("valida_sigue")
    p.inc(S_I).jmp("valida_bucle")
    p.etiqueta("valida_fin")
    p.cmp_const(S_PRINT_F, 0)
    p.salto("JEQ", "valida_llave_print_ok")
    p.cmp_const(S_REGISTRO, 0)
    p.salto("JEQ", "falla_spec")
    p.etiqueta("valida_llave_print_ok")
    p.cmp_const(S_ALLOC_F, 0)
    p.salto("JEQ", "valida_llave_alloc_ok")
    p.cmp_const(S_ARENA_F, 0)
    p.salto("JEQ", "falla_spec")
    p.etiqueta("valida_llave_alloc_ok")
    p.cmp_const(S_SALIDA_F, 0)
    p.salto("JEQ", "falla_spec")

    # Lideres y bloque de cada nodo: lider si es
    # el 0, un LABEL o sigue a salto/CALL/RET/EXIT
    # (ops 34..42, 50, 51, 52).
    p.pon(S_I, 0)
    p.etiqueta("lider_bucle")
    p.cmp_slot(S_I, S_N).salto("JAE", "lider_fin")
    p.pon(S_LIDER, 0)
    p.cmp_const(S_I, 0).salto("JEQ", "lider_si")
    p.arr_ld(1, NODOS_OP_B, S_I).st(1, S_OP)
    p.cmp_const(S_OP, 43).salto("JEQ", "lider_si")
    p.ld(1, S_I).const(7, 1).n("SUB", 1, 7)
    p.st(1, S_K)
    p.arr_ld(1, NODOS_OP_B, S_K).st(1, S_OP)
    p.cmp_const(S_OP, 34).salto("JB", "lider_no")
    p.cmp_const(S_OP, 43).salto("JB", "lider_si")
    p.cmp_const(S_OP, 50).salto("JB", "lider_no")
    p.cmp_const(S_OP, 53).salto("JAE", "lider_no")
    p.etiqueta("lider_si")
    p.pon(S_LIDER, 1)
    p.etiqueta("lider_no")
    p.ld(1, S_LIDER).arr_st(1, LIDER_B, S_I)
    p.inc(S_I).jmp("lider_bucle")
    p.etiqueta("lider_fin")
    p.pon(S_BLOQUES, 0).pon(S_I, 0)
    p.etiqueta("bloque_bucle")
    p.cmp_slot(S_I, S_N).salto("JAE", "bloque_fin")
    p.arr_ld(1, LIDER_B, S_I).st(1, S_LIDER)
    p.cmp_const(S_LIDER, 0)
    p.salto("JEQ", "bloque_no_lider")
    p.ld(1, S_BLOQUES).arr_st(1, BLOQUE_B, S_I)
    p.inc(S_BLOQUES).jmp("bloque_sigue")
    p.etiqueta("bloque_no_lider")
    p.ld(1, S_BLOQUES).const(7, 1).n("SUB", 1, 7)
    p.arr_st(1, BLOQUE_B, S_I)
    p.etiqueta("bloque_sigue")
    p.inc(S_I).jmp("bloque_bucle")
    p.etiqueta("bloque_fin")

    # Cuerpo WASM en CUERPO_B.
    p.pon(S_OUT_BASE, CUERPO_B).pon(S_OUT_LEN, 0)
    ebs(p, b"\x04\x08\x7e\x01\x7f\x06\x7e\x01\x7f")
    ei64c(p, PILA_TOPE)
    elset(p, SP)
    ei64c(p, ARENA_B)
    elset(p, HEAP)
    ei32c(p, 0)
    ei64c(p, 0)
    ebs(p, b"\x37\x03\x00")
    ebs(p, b"\x02\x40\x03\x40\x02\x40")
    p.pon(S_I, 0)
    p.etiqueta("bloques_bucle")
    p.cmp_slot(S_I, S_BLOQUES)
    p.salto("JAE", "bloques_fin")
    ebs(p, b"\x02\x40")
    p.inc(S_I).jmp("bloques_bucle")
    p.etiqueta("bloques_fin")
    elget(p, PC)
    eb(p, 0x0E)
    euleb_slot(p, S_BLOQUES)
    p.pon(S_I, 0)
    p.etiqueta("tabla_bucle")
    p.cmp_slot(S_I, S_BLOQUES)
    p.salto("JAE", "tabla_fin")
    euleb_slot(p, S_I)
    p.inc(S_I).jmp("tabla_bucle")
    p.etiqueta("tabla_fin")
    p.ld(1, S_BLOQUES).const(7, 2).n("ADD", 1, 7)
    p.st(1, S_TMP)
    euleb_slot(p, S_TMP)

    p.pon(S_I, 0)
    p.etiqueta("casos_bucle")
    p.cmp_slot(S_I, S_N).salto("JAE", "casos_fin")
    p.arr_ld(1, NODOS_OP_B, S_I).st(1, S_OP)
    p.arr_ld(1, NODOS_A_B, S_I).st(1, S_A)
    p.arr_ld(1, NODOS_B_B, S_I).st(1, S_B)
    p.arr_ld(1, BLOQUE_B, S_I).st(1, S_BLOQUE_I)
    p.arr_ld(1, LIDER_B, S_I).st(1, S_LIDER)
    p.pon(S_SIG_BLOQUE, 0)
    p.ld(1, S_I).const(7, 1).n("ADD", 1, 7)
    p.st(1, S_K)
    p.cmp_slot(S_K, S_N).salto("JAE", "sig_listo")
    p.arr_ld(1, BLOQUE_B, S_K).st(1, S_SIG_BLOQUE)
    p.etiqueta("sig_listo")
    p.cmp_const(S_LIDER, 0)
    p.salto("JEQ", "caso_sin_end")
    eb(p, 0x0B)
    p.etiqueta("caso_sin_end")
    for op in sorted(ESCALARES):
        p.cmp_const(S_OP, op)
        p.salto("JEQ", f"caso_{op}")
    p.jmp("caso_listo")
    p.etiqueta("caso_listo")
    # Sin cierre si el siguiente nodo no es lider.
    p.ld(1, S_I).const(7, 1).n("ADD", 1, 7)
    p.st(1, S_K)
    p.cmp_slot(S_K, S_N).salto("JAE", "cierre_bloque")
    p.arr_ld(1, LIDER_B, S_K).st(1, S_TMP)
    p.cmp_const(S_TMP, 0).salto("JEQ", "caso_sigue")
    p.etiqueta("cierre_bloque")
    p.cmp_const(S_OP, 50).salto("JEQ", "caso_sigue")
    # Salto/CALL ya dejaron PC en S_TARGET_PC: si
    # el destino es el bloque siguiente, caer es
    # gratis y no hay br ni dispatch.
    p.cmp_const(S_OP, 34).salto("JB", "cierre_cae")
    p.cmp_const(S_OP, 35).salto("JB", "cierre_salto")
    p.cmp_const(S_OP, 43).salto("JB", "caso_sigue")
    p.cmp_const(S_OP, 51).salto("JB", "cierre_cae")
    p.cmp_const(S_OP, 52).salto("JB", "cierre_salto")
    p.cmp_const(S_OP, 53).salto("JB", "cierre_br")
    p.etiqueta("cierre_cae")
    p.cmp_slot(S_K, S_N).salto("JAE", "cierre_salida")
    p.jmp("caso_sigue")
    p.etiqueta("cierre_salto")
    p.cmp_slot(S_K, S_N).salto("JAE", "cierre_br")
    p.cmp_slot(S_TARGET_PC, S_SIG_BLOQUE)
    p.salto("JEQ", "caso_sigue")
    p.jmp("cierre_br")
    p.etiqueta("cierre_salida")
    eb(p, 0x0C)
    p.ld(1, S_BLOQUES).const(7, 1).n("ADD", 1, 7)
    p.ld(2, S_BLOQUE_I).n("SUB", 1, 2)
    p.st(1, S_CASO_TMP)
    euleb_slot(p, S_CASO_TMP)
    p.jmp("caso_sigue")
    p.etiqueta("cierre_br")
    eb(p, 0x0C)
    p.ld(1, S_BLOQUES).const(7, 1).n("SUB", 1, 7)
    p.ld(2, S_BLOQUE_I).n("SUB", 1, 2)
    p.st(1, S_CASO_TMP)
    euleb_slot(p, S_CASO_TMP)
    p.etiqueta("caso_sigue")
    p.inc(S_I).jmp("casos_bucle")
    p.etiqueta("casos_fin")
    ebs(p, b"\x0b\x0c\x00\x0b\x0b")
    ei32c(p, 255)
    eb(p, 0x0B)
    p.copia(S_CUERPO_LEN, S_OUT_LEN)
    p.jmp("despues_casos")

    # Manejadores de caso; vuelven a caso_listo.
    for op in sorted(ESCALARES):
        p.etiqueta(f"caso_{op}")
        if op == O["CONST"]:
            ei64c_slot(p, S_B)
            elset_slot(p, S_A)
        elif op == O["MOV"]:
            elget_slot(p, S_B)
            elset_slot(p, S_A)
        elif op in ARIT:
            elget_slot(p, S_A)
            elget_slot(p, S_B)
            eb(p, ARIT[op])
            elset_slot(p, S_A)
        elif op == O["CMP"]:
            elget_slot(p, S_A)
            elset(p, CMP_A)
            elget_slot(p, S_B)
            elset(p, CMP_B)
        elif op == O["JMP"]:
            p.copia(S_BUSCA_VAL, S_A)
            llama(p, "busca_etiqueta")
            p.arr_ld(1, BLOQUE_B, S_TARGET_PC)
            p.st(1, S_TARGET_PC)
            ei32c_slot(p, S_TARGET_PC)
            elset(p, PC)
        elif op in COND:
            elget(p, CMP_A)
            elget(p, CMP_B)
            eb(p, COND[op])
            ebs(p, b"\x04\x40")
            p.copia(S_BUSCA_VAL, S_A)
            llama(p, "busca_etiqueta")
            p.arr_ld(1, BLOQUE_B, S_TARGET_PC)
            p.st(1, S_TARGET_PC)
            ei32c_slot(p, S_TARGET_PC)
            elset(p, PC)
            p.cmp_slot(S_TARGET_PC, S_SIG_BLOQUE)
            p.salto("JEQ", f"cond_sin_br_{op}")
            eb(p, 0x0C)
            p.ld(1, S_BLOQUES).ld(2, S_BLOQUE_I)
            p.n("SUB", 1, 2).st(1, S_CASO_TMP)
            euleb_slot(p, S_CASO_TMP)
            p.etiqueta(f"cond_sin_br_{op}")
            eb(p, 0x0B)
        elif op in (O["JZ"], O["JNZ"]):
            elget_slot(p, S_A)
            eb(p, 0x50)
            if op == O["JNZ"]:
                eb(p, 0x45)
            ebs(p, b"\x04\x40")
            p.copia(S_BUSCA_VAL, S_B)
            llama(p, "busca_etiqueta")
            p.arr_ld(1, BLOQUE_B, S_TARGET_PC)
            p.st(1, S_TARGET_PC)
            ei32c_slot(p, S_TARGET_PC)
            elset(p, PC)
            p.cmp_slot(S_TARGET_PC, S_SIG_BLOQUE)
            p.salto("JEQ", f"cond_sin_br_{op}")
            eb(p, 0x0C)
            p.ld(1, S_BLOQUES).ld(2, S_BLOQUE_I)
            p.n("SUB", 1, 2).st(1, S_CASO_TMP)
            euleb_slot(p, S_CASO_TMP)
            p.etiqueta(f"cond_sin_br_{op}")
            eb(p, 0x0B)
        elif op in (O["LOAD8"], O["LOAD64"]):
            tam = 1 if op == O["LOAD8"] else 8
            elget_slot(p, S_B)
            elset(p, TMP)
            chequea_dir_signos(p, tam)
            elget(p, ADDR)
            ebs(p, b"\x31\x00\x00" if tam == 1
                else b"\x29\x03\x00")
            elset_slot(p, S_A)
        elif op in (O["STORE8"], O["STORE64"]):
            tam = 1 if op == O["STORE8"] else 8
            elget_slot(p, S_A)
            elset(p, TMP)
            chequea_dir_signos(p, tam)
            elget(p, ADDR)
            elget_slot(p, S_B)
            ebs(p, b"\x3c\x00\x00" if tam == 1
                else b"\x37\x03\x00")
        elif op == O["ALLOC"]:
            elget_slot(p, S_B)
            elset(p, TMP)
            elget(p, TMP)
            ebs(p, b"\x50\x04\x40\x41\xff\x01\x0f\x0b")
            elget(p, HEAP)
            ei64c(p, 7)
            eb(p, 0x7C)
            ei64c(p, U64 ^ 7)
            eb(p, 0x83)
            elset(p, TMP2)
            elget(p, TMP2)
            ei64c(p, MEM_BYTES)
            ebs(p, b"\x56\x04\x40\x41\xff\x01\x0f\x0b")
            elget(p, TMP)
            ei64c(p, MEM_BYTES)
            elget(p, TMP2)
            ebs(p, b"\x7d\x56\x04\x40\x41\xff\x01\x0f\x0b")
            elget(p, TMP2)
            elset_slot(p, S_A)
            elget(p, TMP2)
            elget(p, TMP)
            eb(p, 0x7C)
            elset(p, HEAP)
        elif op == O["PRINT"]:
            ei32c(p, 0)
            ebs(p, b"\x29\x03\x00")
            elset(p, TMP)
            elget(p, TMP)
            ei64c(p, PRINTS_MAX)
            ebs(p, b"\x5a\x04\x40\x00\x0b")
            elget(p, TMP)
            ei64c(p, 8)
            eb(p, 0x7E)
            ei64c(p, PRINTS_B)
            ebs(p, b"\x7c\xa7")
            elget_slot(p, S_A)
            ebs(p, b"\x37\x03\x00")
            ei32c(p, 0)
            elget(p, TMP)
            ei64c(p, 1)
            ebs(p, b"\x7c\x37\x03\x00")
        elif op == O["EXIT"]:
            elget_slot(p, S_A)
            eb(p, 0xA7)
            ei32c(p, 255)
            ebs(p, b"\x71\x0f")
        elif op == O["CALL"]:
            def valor_pc(q):
                ei32c_slot(q, S_SIG_BLOQUE)
                return eb(q, 0xAD)
            empuja_signos(p, valor_pc)
            p.copia(S_BUSCA_VAL, S_A)
            llama(p, "busca_etiqueta")
            p.arr_ld(1, BLOQUE_B, S_TARGET_PC)
            p.st(1, S_TARGET_PC)
            ei32c_slot(p, S_TARGET_PC)
            elset(p, PC)
        elif op == O["RET"]:
            saca_signos(p, destino=TMP)
            elget(p, TMP)
            eb(p, 0xA7)
            elset(p, PC)
        elif op == O["PUSH"]:
            def valor_reg(q):
                return elget_slot(q, S_A)
            empuja_signos(p, valor_reg)
        elif op == O["POP"]:
            saca_signos(p, destino_slot=S_A)
        elif op in range(58, 63):
            # Decodifica paquete indexado en slots.
            p.ld(1, S_B).const(7, 7).n("AND", 1, 7)
            p.st(1, S_BASE_REG)
            p.ld(1, S_B).const(7, 3).n("SHR", 1, 7)
            p.const(7, 7).n("AND", 1, 7)
            p.st(1, S_IND_REG)
            p.ld(1, S_B).const(7, 6).n("SHR", 1, 7)
            p.const(7, 3).n("AND", 1, 7).st(1, S_TMP)
            p.pon(S_ESCALA, 1)
            p.etiqueta(f"escala_{op}")
            p.cmp_const(S_TMP, 0)
            p.salto("JEQ", f"escala_fin_{op}")
            p.ld(1, S_ESCALA).const(7, 1)
            p.n("SHL", 1, 7).st(1, S_ESCALA)
            p.ld(1, S_TMP).const(7, 1).n("SUB", 1, 7)
            p.st(1, S_TMP).jmp(f"escala_{op}")
            p.etiqueta(f"escala_fin_{op}")
            p.ld(1, S_B).const(7, 8).n("SHR", 1, 7)
            p.st(1, S_TMP)  # zig
            p.ld(1, S_TMP).const(7, 1).n("SHR", 1, 7)
            p.st(1, S_DISP)
            p.ld(1, S_TMP).const(7, 1).n("AND", 1, 7)
            p.st(1, S_TMP2)
            p.cmp_const(S_TMP2, 0)
            p.salto("JEQ", f"disp_fin_{op}")
            p.const(1, U64).ld(2, S_DISP)
            p.n("XOR", 1, 2).st(1, S_DISP)
            p.etiqueta(f"disp_fin_{op}")
            elget_slot(p, S_BASE_REG)
            elget_slot(p, S_IND_REG)
            ei64c_slot(p, S_ESCALA)
            ebs(p, b"\x7e\x7c")
            ei64c_slot(p, S_DISP)
            eb(p, 0x7C)
            elset(p, TMP)
            tam = 1 if op in (O["LOAD8X"],
                              O["STORE8X"]) else 8
            chequea_dir_signos(p, tam)
            if op == O["LOAD8X"]:
                elget(p, ADDR)
                ebs(p, b"\x31\x00\x00")
                elset_slot(p, S_A)
            elif op == O["LOAD64X"]:
                elget(p, ADDR)
                ebs(p, b"\x29\x03\x00")
                elset_slot(p, S_A)
            elif op == O["STORE8X"]:
                elget(p, ADDR)
                elget_slot(p, S_A)
                ebs(p, b"\x3c\x00\x00")
            elif op == O["STORE64X"]:
                elget(p, ADDR)
                elget_slot(p, S_A)
                ebs(p, b"\x37\x03\x00")
            else:
                elget(p, ADDR)
                ebs(p, b"\x29\x03\x00")
                elget_slot(p, S_A)
                eb(p, 0x7C)
                elset(p, TMP2)
                elget(p, ADDR)
                elget(p, TMP2)
                ebs(p, b"\x37\x03\x00")
        else:  # LABEL
            pass
        p.jmp("caso_listo")
    p.etiqueta("despues_casos")

    # Modulo final: secciones fijas + codigo.
    p.pon(S_OUT_BASE, FINAL_B).pon(S_OUT_LEN, 0)
    ebs(p, b"\x00asm\x01\x00\x00\x00")
    ebs(p, b"\x01\x05\x01\x60\x00\x01\x7f")
    ebs(p, b"\x03\x02\x01\x00")
    ebs(p, b"\x05\x04\x01\x00\x80\x08")
    ebs(p, b"\x07\x11\x02\x06memory\x02\x00"
           b"\x04main\x00\x00")
    # Largo seccion codigo: 1 + uleb(cuerpo) +
    # cuerpo. uleb_len en S_TMP.
    p.copia(S_TMP2, S_CUERPO_LEN).pon(S_TMP, 0)
    p.etiqueta("uleb_len_bucle")
    p.inc(S_TMP)
    p.ld(1, S_TMP2).const(7, 7).n("SHR", 1, 7)
    p.st(1, S_TMP2)
    p.cmp_const(S_TMP2, 0)
    p.salto("JNE", "uleb_len_bucle")
    eb(p, 10)
    p.ld(1, S_CUERPO_LEN).ld(2, S_TMP)
    p.n("ADD", 1, 2).const(7, 1).n("ADD", 1, 7)
    p.st(1, S_TMP2)
    euleb_slot(p, S_TMP2)
    eb(p, 1)
    euleb_slot(p, S_CUERPO_LEN)
    p.pon(S_J, 0)
    p.etiqueta("copia_bucle")
    p.cmp_slot(S_J, S_CUERPO_LEN)
    p.salto("JAE", "copia_fin")
    p.ld(7, S_J)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, CUERPO_B))
    p.st(1, S_EB_VAL)
    llama(p, "emit_byte")
    p.inc(S_J).jmp("copia_bucle")
    p.etiqueta("copia_fin")
    p.copia(S_WASM_LEN, S_OUT_LEN)

    # FNV-1a64 del modulo exacto.
    p.pon(S_FNV64, 14695981039346656037)
    p.pon(S_J, 0)
    p.etiqueta("fnv64_bucle")
    p.cmp_slot(S_J, S_WASM_LEN)
    p.salto("JAE", "fnv64_fin")
    p.ld(7, S_J)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, FINAL_B))
    p.ld(2, S_FNV64).n("XOR", 2, 1)
    p.const(7, 1099511628211).n("MUL", 2, 7)
    p.st(2, S_FNV64)
    p.inc(S_J).jmp("fnv64_bucle")
    p.etiqueta("fnv64_fin")

    # Escribe programa.wasm entero con fsync.
    p.n("MOV", 4, 0).const(7, RUTA_B).n("ADD", 4, 7)
    p.archivo_abre_escribir(1, 4).st(1, S_FD)
    p.cmp_const(S_FD, 0).salto("JL", "falla_salida")
    p.pon(S_ESCRITO, 0)
    p.etiqueta("escribe_bucle")
    p.cmp_slot(S_ESCRITO, S_WASM_LEN)
    p.salto("JAE", "escribe_sync")
    p.ld(4, S_FD)
    p.n("MOV", 5, 0).const(7, FINAL_B).n("ADD", 5, 7)
    p.ld(7, S_ESCRITO).n("ADD", 5, 7)
    p.ld(7, S_WASM_LEN).ld(2, S_ESCRITO)
    p.n("SUB", 7, 2)
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", "escribe_falla")
    p.salto("JEQ", "escribe_falla")
    p.ld(2, S_ESCRITO).n("ADD", 2, 1).st(2, S_ESCRITO)
    p.jmp("escribe_bucle")
    p.etiqueta("escribe_sync")
    p.ld(4, S_FD).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", "escribe_falla")
    p.ld(4, S_FD).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", "falla_salida")
    p.const(1, 1).n("PRINT", 1)
    for slot in (S_N, S_WASM_LEN, S_FNV64):
        p.ld(1, slot).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("escribe_falla")
    p.ld(4, S_FD).archivo_cierra(1, 4)
    p.jmp("falla_salida")
    for etiqueta, codigo in (
            ("falla_grafo", ERR_GRAFO),
            ("falla_spec", ERR_SPEC),
            ("falla_salida", ERR_SALIDA)):
        p.etiqueta(etiqueta).pon(S_CODIGO, codigo)
        p.const(1, 0).n("PRINT", 1)
        p.ld(1, S_CODIGO).n("PRINT", 1)
        p.const(7, 9).n("EXIT", 7)

    # Subrutinas. Preservan r0/r6 y slots ajenos.
    p.etiqueta("lee_varint")
    p.pon(S_VAL, 0).pon(S_SHIFT, 0).pon(S_CUENTA, 0)
    p.etiqueta("lee_varint_bucle")
    p.cmp_slot(S_POS, S_TAM)
    p.salto("JAE", "falla_grafo")
    p.ld(5, S_BASE).ld(7, S_POS).n("ADD", 5, 7)
    p.n("LOAD8", 1, 5).st(1, S_BYTE)
    p.inc(S_POS).inc(S_CUENTA)
    p.cmp_const(S_CUENTA, 10)
    p.salto("JNE", "lee_varint_ok")
    p.cmp_const(S_BYTE, 2)
    p.salto("JAE", "falla_grafo")
    p.etiqueta("lee_varint_ok")
    p.ld(1, S_BYTE).const(7, 127).n("AND", 1, 7)
    p.ld(7, S_SHIFT).n("SHL", 1, 7)
    p.ld(2, S_VAL).n("OR", 2, 1).st(2, S_VAL)
    p.ld(1, S_SHIFT).const(7, 7).n("ADD", 1, 7)
    p.st(1, S_SHIFT)
    p.ld(1, S_BYTE).const(7, 128).n("AND", 1, 7)
    p.st(1, S_PV_TMP)
    p.cmp_const(S_PV_TMP, 0)
    p.salto("JNE", "lee_varint_bucle")
    p.cmp_const(S_CUENTA, 1)
    p.salto("JEQ", "lee_varint_fin")
    p.cmp_const(S_BYTE, 0)
    p.salto("JEQ", "falla_grafo")
    p.etiqueta("lee_varint_fin")
    p.n("RET", 0, 0)

    p.etiqueta("fnv32_byte")
    p.ld(1, S_H).ld(2, S_BYTE).n("XOR", 1, 2)
    p.const(7, 16777619).n("MUL", 1, 7)
    p.const(7, 0xFFFFFFFF).n("AND", 1, 7).st(1, S_H)
    p.n("RET", 0, 0)

    p.etiqueta("fnv32_varint")
    p.copia(S_FNV_TMP, S_VAL)
    p.etiqueta("fnv32_varint_bucle")
    p.ld(1, S_FNV_TMP).const(7, 127).n("AND", 1, 7)
    p.st(1, S_BYTE)
    p.ld(1, S_FNV_TMP).const(7, 7).n("SHR", 1, 7)
    p.st(1, S_FNV_TMP)
    p.cmp_const(S_FNV_TMP, 0)
    p.salto("JEQ", "fnv32_varint_ultimo")
    p.ld(1, S_BYTE).const(7, 128).n("OR", 1, 7)
    p.st(1, S_BYTE)
    llama(p, "fnv32_byte")
    p.jmp("fnv32_varint_bucle")
    p.etiqueta("fnv32_varint_ultimo")
    llama(p, "fnv32_byte")
    p.n("RET", 0, 0)

    p.etiqueta("busca_etiqueta")
    p.pon(S_BUSCA_J, 0)
    p.etiqueta("busca_bucle")
    p.cmp_slot(S_BUSCA_J, S_ETIQ_N)
    p.salto("JAE", "falla_spec")
    p.arr_ld(1, ETIQ_VAL_B, S_BUSCA_J).st(1, S_TMP)
    p.cmp_slot(S_TMP, S_BUSCA_VAL)
    p.salto("JEQ", "busca_ok")
    p.inc(S_BUSCA_J).jmp("busca_bucle")
    p.etiqueta("busca_ok")
    p.arr_ld(1, ETIQ_PC_B, S_BUSCA_J)
    p.st(1, S_TARGET_PC)
    p.n("RET", 0, 0)

    p.etiqueta("emit_byte")
    p.cmp_const(S_OUT_BASE, CUERPO_B)
    p.salto("JEQ", "emit_byte_cuerpo")
    p.cmp_const(S_OUT_LEN, FINAL_CAP)
    p.salto("JAE", "falla_salida")
    p.jmp("emit_byte_ok")
    p.etiqueta("emit_byte_cuerpo")
    p.cmp_const(S_OUT_LEN, CUERPO_CAP)
    p.salto("JAE", "falla_salida")
    p.etiqueta("emit_byte_ok")
    p.ld(7, S_OUT_LEN).ld(1, S_OUT_BASE)
    p.n("ADD", 7, 1).st(7, S_EB_TMP)
    # STORE8X con desplazamiento variable no
    # cabe en pack_x: direccion en r5 via suma.
    p.n("MOV", 5, 0).ld(7, S_EB_TMP).n("ADD", 5, 7)
    p.ld(1, S_EB_VAL)
    p.n("STORE8", 5, 1)
    p.inc(S_OUT_LEN)
    p.n("RET", 0, 0)

    p.etiqueta("emit_uleb")
    p.copia(S_EU_TMP, S_EU_VAL)
    p.etiqueta("emit_uleb_bucle")
    p.ld(1, S_EU_TMP).const(7, 127).n("AND", 1, 7)
    p.st(1, S_EB_VAL)
    p.ld(1, S_EU_TMP).const(7, 7).n("SHR", 1, 7)
    p.st(1, S_EU_TMP)
    p.cmp_const(S_EU_TMP, 0)
    p.salto("JEQ", "emit_uleb_ultimo")
    p.ld(1, S_EB_VAL).const(7, 128).n("OR", 1, 7)
    p.st(1, S_EB_VAL)
    llama(p, "emit_byte")
    p.jmp("emit_uleb_bucle")
    p.etiqueta("emit_uleb_ultimo")
    llama(p, "emit_byte")
    p.n("RET", 0, 0)

    p.etiqueta("emit_sleb")
    p.copia(S_ES_TMP, S_ES_VAL)
    p.etiqueta("emit_sleb_bucle")
    p.ld(1, S_ES_TMP).const(7, 127).n("AND", 1, 7)
    p.st(1, S_EB_VAL)
    # Corrimiento aritmetico de 7.
    p.ld(1, S_ES_TMP).const(7, 63).n("SHR", 1, 7)
    p.st(1, S_TMP)
    p.ld(1, S_ES_TMP).const(7, 7).n("SHR", 1, 7)
    p.st(1, S_ES_TMP)
    p.cmp_const(S_TMP, 0)
    p.salto("JEQ", "emit_sleb_corrido")
    p.ld(1, S_ES_TMP)
    p.const(7, U64 << 57 & U64).n("OR", 1, 7)
    p.st(1, S_ES_TMP)
    p.etiqueta("emit_sleb_corrido")
    p.ld(1, S_EB_VAL).const(7, 64).n("AND", 1, 7)
    p.st(1, S_TMP)
    p.cmp_const(S_ES_TMP, 0)
    p.salto("JNE", "emit_sleb_no_cero")
    p.cmp_const(S_TMP, 0)
    p.salto("JEQ", "emit_sleb_ultimo")
    p.jmp("emit_sleb_sigue")
    p.etiqueta("emit_sleb_no_cero")
    p.cmp_const(S_ES_TMP, U64)
    p.salto("JNE", "emit_sleb_sigue")
    p.cmp_const(S_TMP, 0)
    p.salto("JNE", "emit_sleb_ultimo")
    p.etiqueta("emit_sleb_sigue")
    p.ld(1, S_EB_VAL).const(7, 128).n("OR", 1, 7)
    p.st(1, S_EB_VAL)
    llama(p, "emit_byte")
    p.jmp("emit_sleb_bucle")
    p.etiqueta("emit_sleb_ultimo")
    llama(p, "emit_byte")
    p.n("RET", 0, 0)
    return p


def signos():
    return construye().signos() + "\n"


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "voidc-wasm.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"voidc-wasm.signos: "
          f"{len(prog.nodes) + 1} nodos")
