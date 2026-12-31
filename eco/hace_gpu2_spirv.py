#!/usr/bin/env python3
# void v114 GPU f32/matmul/reducciones SPIR-V en
# signos, sin op nuevo: eco/gpu2-spirv es el
# segundo backend de la especificacion VOID-GPU
# version 2 (ver hace_gpu2.py: op 5..11 f32,
# matmul MxK por KxN y reducciones suma/max,
# 72 B exactos). Lee argv[1] solo con llave
# disco.leer, valida entera igual que gpu2-ptx
# y emite SPIR-V 1.3 Shader/GLCompute
# determinista en kernel.spv con llave
# archivo.escribir confinada. Sin red ni azar;
# sin las dos llaves no compila en x86 ni en ARM
# gen0/gen1, SIN_DISCO tambien lo prohibe.
#
# Sabor Vulkan como v101: buffers x/y/c
# StorageBuffer (struct Block, runtime array de
# f32, set 0 bindings 0/1/2, x/y NonWritable),
# builtins GlobalInvocationId, NumWorkgroups,
# LocalInvocationId y WorkgroupId en la interfaz
# del entry "main", LocalSize = bloque. Fma y
# FMax de GLSL.std.450 (importado) pa' que
# saxpy/matmul redondeen una sola vez como el
# fma.rn de PTX y relu/max casen con max.f32 en
# entradas finitas. Elementwise y matmul
# grid-stride (matmul: un hilo por elemento de
# C, k ascendente, sin tiling). Reduccion: solo
# el workgroup 0 trabaja, parcial por hilo,
# arreglo Workgroup de 1024 f32, barreras
# OpControlBarrier de alcance Workgroup y arbol
# stride bloque/2..1: mismo orden de suma que
# PTX pa' el mismo bloque.
#
# Salida PRINT: 1, op, d0, bloque, d1, d2, a
# (bits), bytes del SPIR-V y FNV-1a64 exacto.
# Error "0 <codigo>" exit 9 sin tocar kernel.spv
# (5001 cabecera, 5002 spec, 5003 salida);
# entrada ausente sale 3 por READFILE.
#
# Honesto: no hay GPU, Vulkan ni spirv-val en
# esta maquina ni en el telefono de prueba; el
# modulo no se ejecuta ni paso el validador
# oficial aqui. Lo verificado es la emision byte
# a byte contra el oraculo, la estructura SPIR-V
# revisada fuera (secciones, ids, decoraciones,
# entry, constantes, bucles estructurados,
# barreras e instruccion de la op) y la
# semantica f32 simulada exacta de hace_gpu2.
# Sin emojis.
import os, struct, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_gpu2 as g2
from hace_gpu2 import (OP, D0, BLOQUE, A, D1, D2,
                       TOTAL, OUT_LEN, OUT_B)

RUTA_SPV = b"kernel.spv\x00"
LLAVES = g2.LLAVES

# --- SPIR-V 1.3, enumerantes (Khronos) ---
SPV_MAGIC = 0x07230203
SPV_VERSION = 0x00010300
(O_EXT_INST_IMPORT, O_EXT_INST, O_CAPABILITY,
 O_MEMORY_MODEL, O_ENTRY_POINT, O_EXECUTION_MODE,
 O_TYPE_VOID, O_TYPE_BOOL, O_TYPE_INT,
 O_TYPE_FLOAT, O_TYPE_VECTOR, O_TYPE_ARRAY,
 O_TYPE_RUNTIME_ARRAY, O_TYPE_STRUCT,
 O_TYPE_POINTER, O_TYPE_FUNCTION, O_CONSTANT,
 O_FUNCTION, O_FUNCTION_END, O_VARIABLE, O_LOAD,
 O_STORE, O_ACCESS_CHAIN, O_DECORATE,
 O_MEMBER_DECORATE, O_COMPOSITE_EXTRACT,
 O_BITCAST, O_IADD, O_FADD, O_IMUL, O_FMUL,
 O_UDIV, O_SDIV, O_UMOD, O_SELECT, O_IEQUAL,
 O_UGREATER_THAN, O_SGREATER_THAN, O_SLESS_THAN,
 O_CONTROL_BARRIER, O_LOOP_MERGE,
 O_SELECTION_MERGE, O_LABEL, O_BRANCH,
 O_BRANCH_CONDITIONAL, O_RETURN) = (
    11, 12, 17, 14, 15, 16, 19, 20, 21, 22, 23,
    28, 29, 30, 32, 33, 43, 54, 56, 59, 61, 62,
    65, 71, 72, 81, 124, 128, 129, 132, 133, 134,
    135, 137, 169, 170, 172, 173, 177, 224, 246, 247,
    248, 249, 250, 253)
CAP_SHADER = 1
ADDR_LOGICAL = 0
MEM_GLSL450 = 1
EXEC_GLCOMPUTE = 5
MODE_LOCAL_SIZE = 17
SC_INPUT = 1
SC_WORKGROUP = 4
SC_FUNCTION = 7
SC_STORAGE_BUFFER = 12
DEC_BLOCK = 2
DEC_ARRAY_STRIDE = 6
DEC_BUILTIN = 11
DEC_NON_WRITABLE = 24
DEC_BINDING = 33
DEC_DESCRIPTOR_SET = 34
DEC_OFFSET = 35
BUILTIN_WORKGROUP_ID = 26
BUILTIN_LOCAL_INVOCATION_ID = 27
BUILTIN_GLOBAL_INVOCATION_ID = 28
BUILTIN_NUM_WORKGROUPS = 24
# GLSL.std.450: FMax y Fma.
EXT_FMAX = 40
EXT_FMA = 50
# Alcance Workgroup y semantica de barrera
# AcquireRelease (8) | WorkgroupMemory (256).
SCOPE_WORKGROUP = 2
SEM_BARRERA = 264

# Ids fijos de tipos/constantes/globales, iguales
# pa' las 7 ops; los resultados del cuerpo se
# asignan desde 60 en orden de emision y el bound
# de cada modulo sale de su mayor id.
(T_VOID, T_BOOL, T_INT, T_UINT, T_FLOAT,
 T_VEC3U, T_RTARR, T_STRUCT, T_PTR_SB_STRUCT,
 T_PTR_SB_FLOAT, T_PTR_IN_VEC3, T_PTR_FN_INT,
 T_PTR_FN_UINT, T_PTR_FN_FLOAT, T_FUNC,
 T_ARR1024, T_PTR_WG_ARR, T_PTR_WG_FLOAT,
 EXT_GLSL) = range(1, 20)
(C_BLOQUE_U, C_CERO_I, C_D0_I, C_A_F, C_D1_I,
 C_D2_I, C_CERO_F, C_UNO_I, C_1024_U, C_SCOPE,
 C_SEM, C_MENOS_INF_F, C_D0_U, C_D1_U, C_D2_U,
 C_BLOQUE_I, C_TOTAL_I, C_DOS_I, C_UNO_U,
 C_CERO_U) = range(20, 40)
(V_X, V_Y, V_C, V_GID, V_NUMWG, V_LID, V_WGID,
 V_SHARED) = range(40, 48)
F_MAIN = 50
(V_I, V_ACC, V_K, V_STRIDE) = range(51, 55)


def ins(opcode, *operandos):
    return [((len(operandos) + 1) << 16) | opcode,
            *operandos]


def _cadena(texto):
    datos = texto.encode() + b"\x00"
    datos = datos.ljust(
        (len(datos) + 3) // 4 * 4, b"\x00")
    return list(struct.unpack(
        f"<{len(datos) // 4}I", datos))


# Palabras con huecos de la spec: "bloque", "d0",
# "d1", "d2", "total" y "a" (bits f32). El
# programa en signos los rellena desde los slots
# y el oraculo desde sus argumentos.
def _antes():
    return (
        [SPV_MAGIC, SPV_VERSION, 0, "bound", 0]
        + ins(O_CAPABILITY, CAP_SHADER)
        + ins(O_EXT_INST_IMPORT, EXT_GLSL,
              *_cadena("GLSL.std.450"))
        + ins(O_MEMORY_MODEL, ADDR_LOGICAL,
              MEM_GLSL450)
        + ins(O_ENTRY_POINT, EXEC_GLCOMPUTE, F_MAIN,
              *_cadena("main"),
              V_GID, V_NUMWG, V_LID, V_WGID)
        + ins(O_EXECUTION_MODE, F_MAIN,
              MODE_LOCAL_SIZE, "bloque", 1, 1)
        # Anotaciones.
        + ins(O_DECORATE, T_STRUCT, DEC_BLOCK)
        + ins(O_DECORATE, T_RTARR,
              DEC_ARRAY_STRIDE, 4)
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
        + ins(O_DECORATE, V_LID, DEC_BUILTIN,
              BUILTIN_LOCAL_INVOCATION_ID)
        + ins(O_DECORATE, V_WGID, DEC_BUILTIN,
              BUILTIN_WORKGROUP_ID)
        # Tipos.
        + ins(O_TYPE_VOID, T_VOID)
        + ins(O_TYPE_BOOL, T_BOOL)
        + ins(O_TYPE_INT, T_INT, 32, 1)
        + ins(O_TYPE_INT, T_UINT, 32, 0)
        + ins(O_TYPE_FLOAT, T_FLOAT, 32)
        + ins(O_TYPE_VECTOR, T_VEC3U, T_UINT, 3)
        + ins(O_TYPE_RUNTIME_ARRAY, T_RTARR,
              T_FLOAT)
        + ins(O_TYPE_STRUCT, T_STRUCT, T_RTARR)
        + ins(O_TYPE_POINTER, T_PTR_SB_STRUCT,
              SC_STORAGE_BUFFER, T_STRUCT)
        + ins(O_TYPE_POINTER, T_PTR_SB_FLOAT,
              SC_STORAGE_BUFFER, T_FLOAT)
        + ins(O_TYPE_POINTER, T_PTR_IN_VEC3,
              SC_INPUT, T_VEC3U)
        + ins(O_TYPE_POINTER, T_PTR_FN_INT,
              SC_FUNCTION, T_INT)
        + ins(O_TYPE_POINTER, T_PTR_FN_UINT,
              SC_FUNCTION, T_UINT)
        + ins(O_TYPE_POINTER, T_PTR_FN_FLOAT,
              SC_FUNCTION, T_FLOAT)
        + ins(O_TYPE_FUNCTION, T_FUNC, T_VOID)
        # Constantes de la spec y fijas.
        + ins(O_CONSTANT, T_UINT, C_BLOQUE_U,
              "bloque")
        + ins(O_CONSTANT, T_INT, C_CERO_I, 0)
        + ins(O_CONSTANT, T_INT, C_D0_I, "d0")
        + ins(O_CONSTANT, T_FLOAT, C_A_F, "a")
        + ins(O_CONSTANT, T_INT, C_D1_I, "d1")
        + ins(O_CONSTANT, T_INT, C_D2_I, "d2")
        + ins(O_CONSTANT, T_FLOAT, C_CERO_F, 0)
        + ins(O_CONSTANT, T_INT, C_UNO_I, 1)
        + ins(O_CONSTANT, T_UINT, C_1024_U, 1024)
        + ins(O_CONSTANT, T_UINT, C_SCOPE,
              SCOPE_WORKGROUP)
        + ins(O_CONSTANT, T_UINT, C_SEM, SEM_BARRERA)
        + ins(O_CONSTANT, T_FLOAT, C_MENOS_INF_F,
              0xFF800000)
        + ins(O_CONSTANT, T_UINT, C_D0_U, "d0")
        + ins(O_CONSTANT, T_UINT, C_D1_U, "d1")
        + ins(O_CONSTANT, T_UINT, C_D2_U, "d2")
        + ins(O_CONSTANT, T_INT, C_BLOQUE_I,
              "bloque")
        + ins(O_CONSTANT, T_INT, C_TOTAL_I, "total")
        + ins(O_CONSTANT, T_INT, C_DOS_I, 2)
        + ins(O_CONSTANT, T_UINT, C_UNO_U, 1)
        + ins(O_CONSTANT, T_UINT, C_CERO_U, 0)
        # Arreglo compartido: su largo constante
        # ya esta definido arriba.
        + ins(O_TYPE_ARRAY, T_ARR1024, T_FLOAT,
              C_1024_U)
        + ins(O_TYPE_POINTER, T_PTR_WG_ARR,
              SC_WORKGROUP, T_ARR1024)
        + ins(O_TYPE_POINTER, T_PTR_WG_FLOAT,
              SC_WORKGROUP, T_FLOAT)
        # Globales: buffers, builtins y compartida.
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
        + ins(O_VARIABLE, T_PTR_IN_VEC3, V_LID,
              SC_INPUT)
        + ins(O_VARIABLE, T_PTR_IN_VEC3, V_WGID,
              SC_INPUT)
        + ins(O_VARIABLE, T_PTR_WG_ARR, V_SHARED,
              SC_WORKGROUP))


class Cuerpo:
    # Asigna ids de resultado/etiqueta desde 60 y
    # acumula palabras del cuerpo de main.
    def __init__(self):
        self.palabras = []
        self.siguiente = 60

    def nuevo(self):
        rid = self.siguiente
        self.siguiente += 1
        return rid

    def emite(self, opcode, *operandos):
        self.palabras += ins(opcode, *operandos)
        return self

    def carga_builtin_x(self, var):
        vec = self.nuevo()
        self.emite(O_LOAD, T_VEC3U, vec, var)
        x = self.nuevo()
        self.emite(O_COMPOSITE_EXTRACT, T_UINT, x,
                   vec, 0)
        return x

    def puntero_buffer(self, var, indice):
        ptr = self.nuevo()
        self.emite(O_ACCESS_CHAIN, T_PTR_SB_FLOAT,
                   ptr, var, C_CERO_I, indice)
        return ptr

    def carga_buffer(self, var, indice):
        ptr = self.puntero_buffer(var, indice)
        valor = self.nuevo()
        self.emite(O_LOAD, T_FLOAT, valor, ptr)
        return valor

    def guarda_buffer(self, var, indice, valor):
        ptr = self.puntero_buffer(var, indice)
        self.emite(O_STORE, ptr, valor)
        return self

    def puntero_compartida(self, indice):
        ptr = self.nuevo()
        self.emite(O_ACCESS_CHAIN, T_PTR_WG_FLOAT,
                   ptr, V_SHARED, indice)
        return ptr

    def barrera(self):
        return self.emite(O_CONTROL_BARRIER,
                          C_SCOPE, C_SCOPE, C_SEM)


def _inicio_grid_stride(c):
    # V_I = gid.x, paso en un registro: devuelve
    # el id del paso (i32) y deja V_I listo.
    gid_x = c.carga_builtin_x(V_GID)
    i0 = c.nuevo()
    c.emite(O_BITCAST, T_INT, i0, gid_x)
    c.emite(O_STORE, V_I, i0)
    numwg_x = c.carga_builtin_x(V_NUMWG)
    paso_u = c.nuevo()
    c.emite(O_IMUL, T_UINT, paso_u, numwg_x,
            C_BLOQUE_U)
    paso = c.nuevo()
    c.emite(O_BITCAST, T_INT, paso, paso_u)
    return paso


def _bucle_grid_stride(c, paso, limite, cuerpo):
    # for (i = gid; i < limite; i += paso) cuerpo(i)
    # con merge/continue estructurados.
    header, cond_l, body_l = c.nuevo(), c.nuevo(), \
        c.nuevo()
    cont_l, merge_l = c.nuevo(), c.nuevo()
    c.emite(O_BRANCH, header)
    c.emite(O_LABEL, header)
    c.emite(O_LOOP_MERGE, merge_l, cont_l, 0)
    c.emite(O_BRANCH, cond_l)
    c.emite(O_LABEL, cond_l)
    i_cur = c.nuevo()
    c.emite(O_LOAD, T_INT, i_cur, V_I)
    cond = c.nuevo()
    c.emite(O_SLESS_THAN, T_BOOL, cond, i_cur,
            limite)
    c.emite(O_BRANCH_CONDITIONAL, cond, body_l,
            merge_l)
    c.emite(O_LABEL, body_l)
    cuerpo(i_cur)
    c.emite(O_BRANCH, cont_l)
    c.emite(O_LABEL, cont_l)
    i_cur2 = c.nuevo()
    c.emite(O_LOAD, T_INT, i_cur2, V_I)
    i_next = c.nuevo()
    c.emite(O_IADD, T_INT, i_next, i_cur2, paso)
    c.emite(O_STORE, V_I, i_next)
    c.emite(O_BRANCH, header)
    c.emite(O_LABEL, merge_l)
    return c


def _cuerpo_elementwise(c, op):
    paso = _inicio_grid_stride(c)

    def cuerpo(i_cur):
        x = c.carga_buffer(V_X, i_cur)
        res = c.nuevo()
        if op == 5:
            y = c.carga_buffer(V_Y, i_cur)
            c.emite(O_FADD, T_FLOAT, res, x, y)
        elif op == 6:
            y = c.carga_buffer(V_Y, i_cur)
            c.emite(O_EXT_INST, T_FLOAT, res,
                    EXT_GLSL, EXT_FMA, C_A_F, x, y)
        elif op == 7:
            c.emite(O_EXT_INST, T_FLOAT, res,
                    EXT_GLSL, EXT_FMAX, x, C_CERO_F)
        else:
            c.emite(O_FMUL, T_FLOAT, res, C_A_F, x)
        c.guarda_buffer(V_C, i_cur, res)
    _bucle_grid_stride(c, paso, C_D0_I, cuerpo)
    return c


def _cuerpo_matmul(c):
    paso = _inicio_grid_stride(c)

    def cuerpo(i_cur):
        idx_u = c.nuevo()
        c.emite(O_BITCAST, T_UINT, idx_u, i_cur)
        fila = c.nuevo()
        c.emite(O_UDIV, T_UINT, fila, idx_u, C_D1_U)
        col = c.nuevo()
        c.emite(O_UMOD, T_UINT, col, idx_u, C_D1_U)
        c.emite(O_STORE, V_ACC, C_CERO_F)
        c.emite(O_STORE, V_K, C_CERO_U)
        header, cond_l, body_l = c.nuevo(), \
            c.nuevo(), c.nuevo()
        cont_l, merge_l = c.nuevo(), c.nuevo()
        c.emite(O_BRANCH, header)
        c.emite(O_LABEL, header)
        c.emite(O_LOOP_MERGE, merge_l, cont_l, 0)
        c.emite(O_BRANCH, cond_l)
        c.emite(O_LABEL, cond_l)
        k_cur = c.nuevo()
        c.emite(O_LOAD, T_UINT, k_cur, V_K)
        cond = c.nuevo()
        c.emite(O_UGREATER_THAN, T_BOOL, cond,
                C_D2_U, k_cur)
        c.emite(O_BRANCH_CONDITIONAL, cond, body_l,
                merge_l)
        c.emite(O_LABEL, body_l)
        # A[fila*K + k], B[k*N + col].
        a_base = c.nuevo()
        c.emite(O_IMUL, T_UINT, a_base, fila, C_D2_U)
        a_idx_u = c.nuevo()
        c.emite(O_IADD, T_UINT, a_idx_u, a_base,
                k_cur)
        a_idx = c.nuevo()
        c.emite(O_BITCAST, T_INT, a_idx, a_idx_u)
        av = c.carga_buffer(V_X, a_idx)
        b_base = c.nuevo()
        c.emite(O_IMUL, T_UINT, b_base, k_cur,
                C_D1_U)
        b_idx_u = c.nuevo()
        c.emite(O_IADD, T_UINT, b_idx_u, b_base, col)
        b_idx = c.nuevo()
        c.emite(O_BITCAST, T_INT, b_idx, b_idx_u)
        bv = c.carga_buffer(V_Y, b_idx)
        acc = c.nuevo()
        c.emite(O_LOAD, T_FLOAT, acc, V_ACC)
        nuevo_acc = c.nuevo()
        c.emite(O_EXT_INST, T_FLOAT, nuevo_acc,
                EXT_GLSL, EXT_FMA, av, bv, acc)
        c.emite(O_STORE, V_ACC, nuevo_acc)
        c.emite(O_BRANCH, cont_l)
        c.emite(O_LABEL, cont_l)
        k_cur2 = c.nuevo()
        c.emite(O_LOAD, T_UINT, k_cur2, V_K)
        k_next = c.nuevo()
        c.emite(O_IADD, T_UINT, k_next, k_cur2,
                C_UNO_U)
        c.emite(O_STORE, V_K, k_next)
        c.emite(O_BRANCH, header)
        c.emite(O_LABEL, merge_l)
        acc_fin = c.nuevo()
        c.emite(O_LOAD, T_FLOAT, acc_fin, V_ACC)
        c.guarda_buffer(V_C, i_cur, acc_fin)
    _bucle_grid_stride(c, paso, C_TOTAL_I, cuerpo)
    return c


def _combina(c, op, a_, b_):
    res = c.nuevo()
    if op == 10:
        c.emite(O_FADD, T_FLOAT, res, a_, b_)
    else:
        c.emite(O_EXT_INST, T_FLOAT, res, EXT_GLSL,
                EXT_FMAX, a_, b_)
    return res


def _cuerpo_reduccion(c, op):
    # Solo workgroup 0: seleccion que envuelve
    # todo el trabajo; los demas van al merge.
    wg_x = c.carga_builtin_x(V_WGID)
    es_cero = c.nuevo()
    c.emite(O_IEQUAL, T_BOOL, es_cero, wg_x, C_CERO_U)
    body_l, merge_l = c.nuevo(), c.nuevo()
    c.emite(O_SELECTION_MERGE, merge_l, 0)
    c.emite(O_BRANCH_CONDITIONAL, es_cero, body_l,
            merge_l)
    c.emite(O_LABEL, body_l)
    lid_x = c.carga_builtin_x(V_LID)
    tid = c.nuevo()
    c.emite(O_BITCAST, T_INT, tid, lid_x)
    c.emite(O_STORE, V_I, tid)
    identidad = C_CERO_F if op == 10 \
        else C_MENOS_INF_F
    c.emite(O_STORE, V_ACC, identidad)

    def parcial(i_cur):
        xv = c.carga_buffer(V_X, i_cur)
        acc = c.nuevo()
        c.emite(O_LOAD, T_FLOAT, acc, V_ACC)
        c.emite(O_STORE, V_ACC,
                _combina(c, op, acc, xv))
    _bucle_grid_stride(c, C_BLOQUE_I, C_D0_I,
                       parcial)
    acc = c.nuevo()
    c.emite(O_LOAD, T_FLOAT, acc, V_ACC)
    ptr = c.puntero_compartida(tid)
    c.emite(O_STORE, ptr, acc)
    c.barrera()
    # stride = bloque / 2, baja a la mitad.
    stride0 = _divide_dos(c, C_BLOQUE_I)
    c.emite(O_STORE, V_STRIDE, stride0)
    header, cond_l, body2_l = c.nuevo(), c.nuevo(), \
        c.nuevo()
    cont_l, merge2_l = c.nuevo(), c.nuevo()
    c.emite(O_BRANCH, header)
    c.emite(O_LABEL, header)
    c.emite(O_LOOP_MERGE, merge2_l, cont_l, 0)
    c.emite(O_BRANCH, cond_l)
    c.emite(O_LABEL, cond_l)
    stride = c.nuevo()
    c.emite(O_LOAD, T_INT, stride, V_STRIDE)
    cond = c.nuevo()
    c.emite(O_SGREATER_THAN, T_BOOL, cond, stride,
            C_CERO_I)
    c.emite(O_BRANCH_CONDITIONAL, cond, body2_l,
            merge2_l)
    c.emite(O_LABEL, body2_l)
    # if (tid < stride) s[tid] = combina(...)
    sel_cond = c.nuevo()
    c.emite(O_SLESS_THAN, T_BOOL, sel_cond, tid,
            stride)
    sel_body, sel_merge = c.nuevo(), c.nuevo()
    c.emite(O_SELECTION_MERGE, sel_merge, 0)
    c.emite(O_BRANCH_CONDITIONAL, sel_cond,
            sel_body, sel_merge)
    c.emite(O_LABEL, sel_body)
    ptr_a = c.puntero_compartida(tid)
    va = c.nuevo()
    c.emite(O_LOAD, T_FLOAT, va, ptr_a)
    otro = c.nuevo()
    c.emite(O_IADD, T_INT, otro, tid, stride)
    ptr_b = c.puntero_compartida(otro)
    vb = c.nuevo()
    c.emite(O_LOAD, T_FLOAT, vb, ptr_b)
    c.emite(O_STORE, ptr_a, _combina(c, op, va, vb))
    c.emite(O_BRANCH, sel_merge)
    c.emite(O_LABEL, sel_merge)
    c.barrera()
    c.emite(O_BRANCH, cont_l)
    c.emite(O_LABEL, cont_l)
    stride2 = c.nuevo()
    c.emite(O_LOAD, T_INT, stride2, V_STRIDE)
    c.emite(O_STORE, V_STRIDE,
            _divide_dos(c, stride2))
    c.emite(O_BRANCH, header)
    c.emite(O_LABEL, merge2_l)
    # if (tid == 0) c[0] = s[0]
    es_tid0 = c.nuevo()
    c.emite(O_IEQUAL, T_BOOL, es_tid0, tid, C_CERO_I)
    fin_body, fin_merge = c.nuevo(), c.nuevo()
    c.emite(O_SELECTION_MERGE, fin_merge, 0)
    c.emite(O_BRANCH_CONDITIONAL, es_tid0,
            fin_body, fin_merge)
    c.emite(O_LABEL, fin_body)
    ptr0 = c.puntero_compartida(C_CERO_I)
    total = c.nuevo()
    c.emite(O_LOAD, T_FLOAT, total, ptr0)
    c.guarda_buffer(V_C, C_CERO_I, total)
    c.emite(O_BRANCH, fin_merge)
    c.emite(O_LABEL, fin_merge)
    c.emite(O_BRANCH, merge_l)
    c.emite(O_LABEL, merge_l)
    return c


def _divide_dos(c, valor):
    # SDiv (135) entre C_DOS_I: stride positivo o
    # cero, division exacta en potencias de dos.
    res = c.nuevo()
    c.emite(O_SDIV, T_INT, res, valor, C_DOS_I)
    return res


def palabras(op):
    # Modulo entero con huecos de spec y bound
    # ya calculado pa' esta op.
    c = Cuerpo()
    entrada = c.nuevo()
    c.emite(O_FUNCTION, T_VOID, F_MAIN, 0, T_FUNC)
    c.emite(O_LABEL, entrada)
    for tipo, var in ((T_PTR_FN_INT, V_I),
                      (T_PTR_FN_FLOAT, V_ACC),
                      (T_PTR_FN_UINT, V_K),
                      (T_PTR_FN_INT, V_STRIDE)):
        c.emite(O_VARIABLE, tipo, var, SC_FUNCTION)
    # Los 4 builtins de la interfaz se leen en
    # todo op (uso estatico en SPIR-V 1.3), aunque
    # la forma no los necesite todos.
    for var in (V_GID, V_NUMWG, V_LID, V_WGID):
        c.carga_builtin_x(var)
    if op in (5, 6, 7, 8):
        _cuerpo_elementwise(c, op)
    elif op == 9:
        _cuerpo_matmul(c)
    else:
        _cuerpo_reduccion(c, op)
    c.emite(O_RETURN)
    c.emite(O_FUNCTION_END)
    bound = c.siguiente
    antes = [bound if w == "bound" else w
             for w in _antes()]
    return antes + c.palabras


def _bytes(palabras_lista):
    return struct.pack(
        f"<{len(palabras_lista)}I", *palabras_lista)


def emite_spirv(p):
    # Prefijo comun una vez en signos; el cuerpo
    # difiere por forma y el bound por op, asi
    # que cada op emite su modulo desde el hueco
    # bound en adelante compartiendo solo la
    # cabecera de 5 palabras... en la practica el
    # prefijo de tipos/constantes es identico y
    # se emite una vez con el bound como hueco
    # calculado en corrida segun la op.
    p.const(3, 0)
    # Bound por op: tabla en corrida.
    p.pon(g2.TMPV, 0)
    for op in g2.OPS:
        bound = palabras(op)[3]
        p.cmp_const(g2.OP, op)
        p.salto("JNE", f"bound_no{op}")
        p.pon(g2.TMPV, bound)
        p.etiqueta(f"bound_no{op}")
    # Cabecera + prefijo comun con huecos.
    _emite_palabras(p, _antes())
    for op in g2.OPS:
        p.cmp_const(g2.OP, op)
        p.salto("JEQ", f"op{op}")
    p.jmp("falla_spec")
    for op in g2.OPS:
        p.etiqueta(f"op{op}")
        cuerpo = palabras(op)[len(_antes()):]
        _emite_palabras(p, cuerpo)
        p.jmp("cierra_emision")
    p.etiqueta("cierra_emision")
    p.st(3, OUT_LEN)
    p.jmp("emision_fin")
    return p


_HUECO_SLOT = {"bloque": BLOQUE, "d0": D0,
               "d1": D1, "d2": D2, "total": TOTAL,
               "a": A, "bound": g2.TMPV}


def _emite_palabras(p, lista):
    trozo = []
    for w in lista:
        if isinstance(w, str):
            if trozo:
                g2.agrega_trozo2(p, _bytes(trozo))
                trozo = []
            # Palabra baja del slot en el cursor.
            p.ld(1, _HUECO_SLOT[w])
            p.n("STORE64X", 1,
                voidc.pack_x(0, 3, 1, OUT_B))
            p.const(7, 4).n("ADD", 3, 7)
        else:
            trozo.append(w)
    if trozo:
        g2.agrega_trozo2(p, _bytes(trozo))
    return p


def construye(llaves=None):
    return g2.construye_base(llaves, RUTA_SPV,
                             emite_spirv)


# Oraculo.
empaqueta = g2.empaqueta
simula = g2.simula
fnv1a64 = g2.fnv1a64


def spirv_esperado(op, d0, bloque, a_bits=0, d1=0,
                   d2=0):
    huecos = {"bloque": bloque, "d0": d0, "d1": d1,
              "d2": d2, "a": a_bits & 0xFFFFFFFF,
              "total": d0 * d1 if op == 9 else d0}
    return _bytes([
        huecos[w] if isinstance(w, str) else w
        for w in palabras(op)])


def salida_esperada(op, d0, bloque, a_bits=0, d1=0,
                    d2=0):
    return g2.salida_esperada(
        op, d0, bloque, a_bits, d1, d2,
        datos=spirv_esperado(op, d0, bloque,
                             a_bits, d1, d2))


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "gpu2-spirv.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"gpu2-spirv.signos: "
          f"{len(prog.nodes) + 1} nodos")
