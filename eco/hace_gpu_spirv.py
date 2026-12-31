#!/usr/bin/env python3
# void v101 GPU SPIR-V en signos, sin op nuevo:
# eco/gpu-spirv es el segundo backend GPU de
# void. Lee la misma especificacion VOID-GPU de
# argv[1] que eco/gpu-ptx v100 solo con llave
# disco.leer (READFILE), la valida entera y
# emite un modulo SPIR-V 1.3 binario
# determinista en kernel.spv en el cwd con
# llave archivo.escribir confinada. Sin red ni
# azar (SIN_RED_ENVIAR y SIN_AZAR declaradas);
# sin las dos llaves no compila en x86 ni en
# ARM gen0/gen1, y SIN_DISCO tambien lo
# prohibe: minimo privilegio, como gpu-ptx.
#
# Eleccion de sabor: Shader + GLCompute +
# Logical/GLSL450, el de Vulkan, no Kernel/
# OpenCL. Buffers x/y/c como StorageBuffer
# (struct Block con runtime array de i32,
# DescriptorSet 0, Binding 0/1/2, x/y
# NonWritable), GlobalInvocationId y
# NumWorkgroups como Input BuiltIn en la
# interfaz del entry point "main" (SPIR-V 1.3:
# la interfaz lista solo Input/Output),
# LocalSize = bloque x 1 x 1 en ExecutionMode
# y bloque/n/a tambien como OpConstant. El
# kernel es grid-stride: i = gid.x, paso =
# NumWorkgroups.x * bloque, guarda i < n.
# Ops i32 con envoltura modulo 2^32 (OpIAdd/
# OpIMul de SPIR-V envuelven, sin NoSignedWrap):
#   op 1 suma:  c[i] = x[i] + y[i]      (a = 0)
#   op 2 saxpy: c[i] = a*x[i] + y[i]    (a != 0)
#   op 3 relu:  c[i] = max(x[i], 0)     (a = 0)
#     via OpSGreaterThan + OpSelect
#   op 4 escala: c[i] = a*x[i]          (a != 0)
# Especificacion (binario, 7 u64 little-endian,
# 56 B exactos): magia "VOID-GPU", version=1,
# op, n, bloque, a, reservado=0. n 1..16777216,
# bloque potencia de dos 32..1024, a i32 con
# signo extendido a u64. Otro n u otra op =
# otra especificacion y recompilar el .spv.
#
# Salida PRINT: 1, op, n, bloque, bytes del
# SPIR-V y FNV-1a64 del modulo exacto, exit 0.
# Error de especificacion: "0 <codigo>" exit 9
# y kernel.spv no se toca (5001 cabecera, 5002
# op/n/bloque/a, 5003 salida). Entrada ausente:
# la plantilla READFILE sale 3 sin salida.
#
# Honesto: no hay GPU ni Vulkan en esta maquina
# ni en el telefono de prueba, y no hay
# spirv-val instalado, asi que el modulo no se
# ejecuta ni paso el validador oficial aqui; lo
# verificado es la emision byte a byte contra
# el oraculo, la estructura SPIR-V revisada
# fuera (cabecera, secciones en orden legal,
# ids definidos, decoraciones, entry point,
# constantes bloque/n/a, bucle grid-stride y
# la instruccion de la op) y la semantica del
# kernel simulada contra la especificacion.
# Ejecutarlo pide Vulkan con buffers ligados
# en set 0 bindings 0/1/2 y dispatch en x.
# Sin emojis.
import os, struct, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_gpu as hg
from hace_gpu import Q, pon_bytes, agrega_trozo

MAGIA = hg.MAGIA
VERSION = hg.VERSION
N_MAX = hg.N_MAX
RUTA_SPV = b"kernel.spv\x00"
ERR_CABECERA = hg.ERR_CABECERA
ERR_SPEC = hg.ERR_SPEC
ERR_SALIDA = hg.ERR_SALIDA
FNV_BASE = hg.FNV_BASE
FNV_PRIMO = hg.FNV_PRIMO
LLAVES = hg.LLAVES
OUT_B = hg.OUT_B
ARENA_TAM = hg.ARENA_TAM
RUTA_B = hg.RUTA_B
(BASE, TAM, OP, N, BLOQUE, A, TMPV, FD, ESCRITO,
 OUT_LEN, I, H, FNV_I, CODIGO, DEC_LEN, VAL) = \
    range(16)

# --- SPIR-V 1.3, enumerantes (Khronos) ---
SPV_MAGIC = 0x07230203
SPV_VERSION = 0x00010300
# Opcodes usados.
(O_CAPABILITY, O_MEMORY_MODEL, O_ENTRY_POINT,
 O_EXECUTION_MODE, O_TYPE_VOID, O_TYPE_BOOL,
 O_TYPE_INT, O_TYPE_VECTOR, O_TYPE_RUNTIME_ARRAY,
 O_TYPE_STRUCT, O_TYPE_POINTER, O_TYPE_FUNCTION,
 O_CONSTANT, O_FUNCTION, O_FUNCTION_END,
 O_VARIABLE, O_LOAD, O_STORE, O_ACCESS_CHAIN,
 O_DECORATE, O_MEMBER_DECORATE,
 O_COMPOSITE_EXTRACT, O_BITCAST, O_IADD, O_IMUL,
 O_SELECT, O_SGREATER_THAN, O_SLESS_THAN,
 O_LOOP_MERGE, O_LABEL, O_BRANCH,
 O_BRANCH_CONDITIONAL, O_RETURN) = (
    17, 14, 15, 16, 19, 20, 21, 23, 29, 30, 32,
    33, 43, 54, 56, 59, 61, 62, 65, 71, 72, 81,
    124, 128, 132, 169, 173, 177, 246, 248, 249,
    250, 253)
CAP_SHADER = 1
ADDR_LOGICAL = 0
MEM_GLSL450 = 1
EXEC_GLCOMPUTE = 5
MODE_LOCAL_SIZE = 17
SC_INPUT = 1
SC_FUNCTION = 7
SC_STORAGE_BUFFER = 12
DEC_BLOCK = 2
DEC_ARRAY_STRIDE = 6
DEC_BUILTIN = 11
DEC_NON_WRITABLE = 24
DEC_BINDING = 33
DEC_DESCRIPTOR_SET = 34
DEC_OFFSET = 35
BUILTIN_NUM_WORKGROUPS = 24
BUILTIN_GLOBAL_INVOCATION_ID = 28

# Ids fijos del modulo, iguales pa' las 4 ops;
# tmp solo lo usan saxpy (producto) y relu
# (comparacion). Bound = mayor id + 1.
(T_VOID, T_BOOL, T_INT, T_UINT, T_VEC3U, T_RTARR,
 T_STRUCT, T_PTR_SB_STRUCT, T_PTR_SB_INT,
 T_PTR_IN_VEC3, T_PTR_FN_INT, T_FUNC, C_BLOQUE,
 C_CERO, C_N, C_A, V_X, V_Y, V_C, V_GID, V_NUMWG,
 F_MAIN, V_I, R_GID_VEC, R_GID_X, R_I0, R_NUMWG_VEC,
 R_NUMWG_X, R_PASO_U, R_PASO, L_HEADER, L_COND,
 R_I_CUR, R_COND, L_BODY, R_PTR_X, R_X, R_PTR_Y,
 R_Y, R_TMP, R_RES, R_PTR_C, L_CONTINUE, R_I_CUR2,
 R_I_NEXT, L_MERGE, L_ENTRADA) = range(1, 48)
BOUND = 48


def ins(opcode, *operandos):
    return [((len(operandos) + 1) << 16) | opcode,
            *operandos]


def _nombre_main():
    datos = b"main\x00"
    datos = datos.ljust(8, b"\x00")
    return list(struct.unpack("<2I", datos))


# Palabras antes del computo de la op, con
# huecos "bloque"/"n"/"a" que el programa en
# signos rellena en corrida desde la spec y el
# oraculo desde sus argumentos. Secciones en
# orden legal: capacidad, modelo de memoria,
# entry point, modo de ejecucion, anotaciones,
# tipos/constantes/globales y la funcion hasta
# cargar x[i]/y[i].
ANTES = (
    [SPV_MAGIC, SPV_VERSION, 0, BOUND, 0]
    + ins(O_CAPABILITY, CAP_SHADER)
    + ins(O_MEMORY_MODEL, ADDR_LOGICAL, MEM_GLSL450)
    + ins(O_ENTRY_POINT, EXEC_GLCOMPUTE, F_MAIN,
          *_nombre_main(), V_GID, V_NUMWG)
    + ins(O_EXECUTION_MODE, F_MAIN, MODE_LOCAL_SIZE,
          "bloque", 1, 1)
    # Anotaciones.
    + ins(O_DECORATE, T_STRUCT, DEC_BLOCK)
    + ins(O_DECORATE, T_RTARR, DEC_ARRAY_STRIDE, 4)
    + ins(O_MEMBER_DECORATE, T_STRUCT, 0,
          DEC_OFFSET, 0)
    + ins(O_DECORATE, V_X, DEC_DESCRIPTOR_SET, 0)
    + ins(O_DECORATE, V_X, DEC_BINDING, 0)
    + ins(O_DECORATE, V_X, DEC_NON_WRITABLE)
    + ins(O_DECORATE, V_Y, DEC_DESCRIPTOR_SET, 0)
    + ins(O_DECORATE, V_Y, DEC_BINDING, 1)
    + ins(O_DECORATE, V_Y, DEC_NON_WRITABLE)
    + ins(O_DECORATE, V_C, DEC_DESCRIPTOR_SET, 0)
    + ins(O_DECORATE, V_C, DEC_BINDING, 2)
    + ins(O_DECORATE, V_GID, DEC_BUILTIN,
          BUILTIN_GLOBAL_INVOCATION_ID)
    + ins(O_DECORATE, V_NUMWG, DEC_BUILTIN,
          BUILTIN_NUM_WORKGROUPS)
    # Tipos.
    + ins(O_TYPE_VOID, T_VOID)
    + ins(O_TYPE_BOOL, T_BOOL)
    + ins(O_TYPE_INT, T_INT, 32, 1)
    + ins(O_TYPE_INT, T_UINT, 32, 0)
    + ins(O_TYPE_VECTOR, T_VEC3U, T_UINT, 3)
    + ins(O_TYPE_RUNTIME_ARRAY, T_RTARR, T_INT)
    + ins(O_TYPE_STRUCT, T_STRUCT, T_RTARR)
    + ins(O_TYPE_POINTER, T_PTR_SB_STRUCT,
          SC_STORAGE_BUFFER, T_STRUCT)
    + ins(O_TYPE_POINTER, T_PTR_SB_INT,
          SC_STORAGE_BUFFER, T_INT)
    + ins(O_TYPE_POINTER, T_PTR_IN_VEC3,
          SC_INPUT, T_VEC3U)
    + ins(O_TYPE_POINTER, T_PTR_FN_INT,
          SC_FUNCTION, T_INT)
    + ins(O_TYPE_FUNCTION, T_FUNC, T_VOID)
    # Constantes de la spec.
    + ins(O_CONSTANT, T_UINT, C_BLOQUE, "bloque")
    + ins(O_CONSTANT, T_INT, C_CERO, 0)
    + ins(O_CONSTANT, T_INT, C_N, "n")
    + ins(O_CONSTANT, T_INT, C_A, "a")
    # Globales: buffers x/y/c y builtins.
    + ins(O_VARIABLE, T_PTR_SB_STRUCT, V_X,
          SC_STORAGE_BUFFER)
    + ins(O_VARIABLE, T_PTR_SB_STRUCT, V_Y,
          SC_STORAGE_BUFFER)
    + ins(O_VARIABLE, T_PTR_SB_STRUCT, V_C,
          SC_STORAGE_BUFFER)
    + ins(O_VARIABLE, T_PTR_IN_VEC3, V_GID,
          SC_INPUT)
    + ins(O_VARIABLE, T_PTR_IN_VEC3, V_NUMWG,
          SC_INPUT)
    # Funcion main: i = gid.x, paso grid-stride.
    + ins(O_FUNCTION, T_VOID, F_MAIN, 0, T_FUNC)
    + ins(O_LABEL, L_ENTRADA)
    + ins(O_VARIABLE, T_PTR_FN_INT, V_I,
          SC_FUNCTION)
    + ins(O_LOAD, T_VEC3U, R_GID_VEC, V_GID)
    + ins(O_COMPOSITE_EXTRACT, T_UINT, R_GID_X,
          R_GID_VEC, 0)
    + ins(O_BITCAST, T_INT, R_I0, R_GID_X)
    + ins(O_STORE, V_I, R_I0)
    + ins(O_LOAD, T_VEC3U, R_NUMWG_VEC, V_NUMWG)
    + ins(O_COMPOSITE_EXTRACT, T_UINT, R_NUMWG_X,
          R_NUMWG_VEC, 0)
    + ins(O_IMUL, T_UINT, R_PASO_U, R_NUMWG_X,
          C_BLOQUE)
    + ins(O_BITCAST, T_INT, R_PASO, R_PASO_U)
    + ins(O_BRANCH, L_HEADER)
    + ins(O_LABEL, L_HEADER)
    + ins(O_LOOP_MERGE, L_MERGE, L_CONTINUE, 0)
    + ins(O_BRANCH, L_COND)
    + ins(O_LABEL, L_COND)
    + ins(O_LOAD, T_INT, R_I_CUR, V_I)
    + ins(O_SLESS_THAN, T_BOOL, R_COND, R_I_CUR,
          C_N)
    + ins(O_BRANCH_CONDITIONAL, R_COND, L_BODY,
          L_MERGE)
    + ins(O_LABEL, L_BODY)
    + ins(O_ACCESS_CHAIN, T_PTR_SB_INT, R_PTR_X,
          V_X, C_CERO, R_I_CUR)
    + ins(O_LOAD, T_INT, R_X, R_PTR_X)
    + ins(O_ACCESS_CHAIN, T_PTR_SB_INT, R_PTR_Y,
          V_Y, C_CERO, R_I_CUR)
    + ins(O_LOAD, T_INT, R_Y, R_PTR_Y))

# Computo de cada op: deja el resultado en R_RES.
COMPUTO = {
    1: ins(O_IADD, T_INT, R_RES, R_X, R_Y),
    2: (ins(O_IMUL, T_INT, R_TMP, C_A, R_X)
        + ins(O_IADD, T_INT, R_RES, R_TMP, R_Y)),
    3: (ins(O_SGREATER_THAN, T_BOOL, R_TMP, R_X,
            C_CERO)
        + ins(O_SELECT, T_INT, R_RES, R_TMP, R_X,
              C_CERO)),
    4: ins(O_IMUL, T_INT, R_RES, C_A, R_X),
}

FIN = (
    ins(O_ACCESS_CHAIN, T_PTR_SB_INT, R_PTR_C, V_C,
        C_CERO, R_I_CUR)
    + ins(O_STORE, R_PTR_C, R_RES)
    + ins(O_BRANCH, L_CONTINUE)
    + ins(O_LABEL, L_CONTINUE)
    + ins(O_LOAD, T_INT, R_I_CUR2, V_I)
    + ins(O_IADD, T_INT, R_I_NEXT, R_I_CUR2, R_PASO)
    + ins(O_STORE, V_I, R_I_NEXT)
    + ins(O_BRANCH, L_HEADER)
    + ins(O_LABEL, L_MERGE)
    + ins(O_RETURN)
    + ins(O_FUNCTION_END))



def palabras(op, n, bloque, a=0):
    huecos = {"bloque": bloque & 0xFFFFFFFF,
              "n": n & 0xFFFFFFFF,
              "a": a & 0xFFFFFFFF}
    return [huecos[w] if isinstance(w, str) else w
            for w in ANTES] + COMPUTO[op] + FIN


def agrega_palabra_slot(p, slot):
    # Pega la palabra baja del slot en OUT_B +
    # OUT_LEN: guarda 8 B y avanza 4; el trozo
    # siguiente pisa la mitad alta, como el
    # relleno de agrega_trozo.
    p.ld(7, OUT_LEN).ld(1, slot)
    p.n("STORE64X", 1, voidc.pack_x(0, 7, 1, OUT_B))
    p.ld(1, OUT_LEN).const(7, 4).n("ADD", 1, 7)
    p.st(1, OUT_LEN)
    return p


def _bytes(palabras_lista):
    return struct.pack(f"<{len(palabras_lista)}I",
                       *palabras_lista)


def agrega_antes(p):
    # Trozo fijo, hueco, trozo fijo... en orden.
    trozo = []
    slots = {"bloque": BLOQUE, "n": N, "a": A}
    for w in ANTES:
        if isinstance(w, str):
            if trozo:
                agrega_trozo(p, _bytes(trozo))
                trozo = []
            agrega_palabra_slot(p, slots[w])
        else:
            trozo.append(w)
    if trozo:
        agrega_trozo(p, _bytes(trozo))
    return p


def construye(llaves=None):
    if llaves is None:
        llaves = LLAVES
    p = Q()
    for d in llaves:
        p.n(d, 0, 0)
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, RUTA_B, RUTA_SPV)

    # Entrada argv[1] con llave disco.leer.
    p.n("READFILE", 3, 4).st(3, BASE).st(4, TAM)

    # Cabecera: tamano exacto, magia, version,
    # reservado cero. Nada se escribe aun.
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

    # op 1..4, n 1..N_MAX, bloque potencia de dos
    # 32..1024, a i32 con signo extendido y la
    # regla de a por op.
    p.cmp_const(OP, 1).salto("JB", "falla_spec")
    p.cmp_const(OP, 5).salto("JAE", "falla_spec")
    p.cmp_const(N, 1).salto("JB", "falla_spec")
    p.cmp_const(N, N_MAX + 1).salto("JAE", "falla_spec")
    p.cmp_const(BLOQUE, 32).salto("JB", "falla_spec")
    p.cmp_const(BLOQUE, 1025).salto("JAE", "falla_spec")
    p.ld(1, BLOQUE).const(7, 1).n("SUB", 1, 7)
    p.ld(2, BLOQUE).n("AND", 1, 2).st(1, TMPV)
    p.cmp_const(TMPV, 0).salto("JNE", "falla_spec")
    # a <= 0x7fffffff o a >= 0xffffffff80000000.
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

    # Arma el SPIR-V en arena: trozos fijos de
    # palabras y los huecos bloque/n/a en
    # corrida, computo segun la op y el fin.
    p.pon(OUT_LEN, 0)
    agrega_antes(p)
    for op in (1, 2, 3, 4):
        p.cmp_const(OP, op).salto("JEQ", f"op{op}")
    p.jmp("falla_spec")
    for op in (1, 2, 3, 4):
        p.etiqueta(f"op{op}")
        agrega_trozo(p, _bytes(COMPUTO[op]))
        p.jmp("spv_fin")
    p.etiqueta("spv_fin")
    agrega_trozo(p, _bytes(FIN))

    # FNV-1a64 del modulo exacto.
    p.pon(H, FNV_BASE).pon(FNV_I, 0)
    p.etiqueta("fnv_bucle")
    p.cmp_slot(FNV_I, OUT_LEN).salto("JAE", "fnv_fin")
    p.ld(7, FNV_I)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, OUT_B))
    p.ld(2, H).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, H)
    p.inc_slot(FNV_I).jmp("fnv_bucle")
    p.etiqueta("fnv_fin")

    # Escribe kernel.spv entero, parciales en
    # bucle, sincroniza y cierra.
    p.n("MOV", 4, 0).const(7, RUTA_B).n("ADD", 4, 7)
    p.archivo_abre_escribir(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", "falla_salida")
    p.pon(ESCRITO, 0)
    p.etiqueta("escribe")
    p.cmp_slot(ESCRITO, OUT_LEN).salto("JAE", "sync")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, OUT_B).n("ADD", 5, 7)
    p.ld(7, ESCRITO).n("ADD", 5, 7)
    p.ld(7, OUT_LEN).ld(2, ESCRITO).n("SUB", 7, 2)
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "escribe_falla")
    p.salto("JEQ", "escribe_falla")
    p.ld(2, ESCRITO).n("ADD", 2, 1).st(2, ESCRITO)
    p.jmp("escribe")
    p.etiqueta("sync")
    p.ld(4, FD).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "escribe_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "falla_salida")

    p.const(1, 1).n("PRINT", 1)
    for slot in (OP, N, BLOQUE, OUT_LEN, H):
        p.ld(1, slot).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)

    p.etiqueta("escribe_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.jmp("falla_salida")
    for etiqueta, codigo in (
            ("falla_cabecera", ERR_CABECERA),
            ("falla_spec", ERR_SPEC),
            ("falla_salida", ERR_SALIDA)):
        p.etiqueta(etiqueta).pon(CODIGO, codigo)
        p.const(1, 0).n("PRINT", 1)
        p.ld(1, CODIGO).n("PRINT", 1)
        p.const(7, 9).n("EXIT", 7)
    return p


# Oraculo Python: misma especificacion y modulo,
# pa' verificar byte a byte sin confiar en signos.
empaqueta = hg.empaqueta
simula = hg.simula
fnv1a64 = hg.fnv1a64


def spirv_esperado(op, n, bloque, a=0):
    return _bytes(palabras(op, n, bloque, a))


def salida_esperada(op, n, bloque, a=0):
    spv = spirv_esperado(op, n, bloque, a)
    return [1, op, n, bloque, len(spv), fnv1a64(spv)]


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "gpu-spirv.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"gpu-spirv.signos: {len(prog.nodes) + 1} nodos")
