#!/usr/bin/env python3
# void GPU SPIR-V v3 en signos, sin op nuevo:
# eco/gpu3-spirv es el segundo backend de la
# especificacion VOID-GPU version 3 (ver
# hace_gpu3.py: op 12 matmul f16 y op 13 matmul
# bf16, C=A*B MxK por KxN fila-mayor, entradas
# de 16 bits, salida f32, bloque 256 exacto,
# 72 B exactos) y el sucesor SPIR-V de
# gpu3-ptx. Lee argv[1] solo con llave
# disco.leer (READFILE), la valida entera igual
# que gpu3-ptx (magia, version 3, reservado 0,
# op 12/13, bloque 256, a 0, M/N/K 1..4096,
# trabajo M*N*K <= 2147483647) y emite SPIR-V
# 1.3 Shader/GLCompute determinista en
# kernel.spv en el cwd con llave
# archivo.escribir confinada. Sin red ni azar
# (SIN_RED_ENVIAR y SIN_AZAR); sin las dos
# llaves no compila en x86 ni en ARM
# gen0/gen1, y SIN_DISCO tambien lo prohibe:
# minimo privilegio, como gpu3-ptx y
# gpu2-spirv. No toca la compuerta de
# lanzamiento: lanzar v3 aprobado sigue
# pendiente, como en gpu3-ptx.
#
# ABI de buffers (set 0, bindings 0/1/2), y ojo
# que difiere de la de PTX: x=A e y=B son
# StorageBuffer struct Block con runtime array
# de u32 EMPAQUETADO, dos elementos de 16 bits
# por palabra (bits bajos = indice par, bits
# altos = indice impar, indice fila-mayor del
# elemento), NonWritable, ArrayStride 4; el
# anfitrion empaqueta y reserva ceil(M*K/2)
# palabras pa' A y ceil(K*N/2) pa' B (la media
# palabra final si el total es impar nunca se
# lee). c=C es runtime array de f32, M*N
# elementos. No hay buffers u16/f16 densos a
# proposito: eso pediria capacidades
# StorageBuffer16BitAccess e Int16/Float16 y
# sus features de Vulkan, que no todo equipo
# trae; empaquetado en u32 el modulo pide solo
# la capacidad Shader de SPIR-V 1.3 core, sin
# extensiones, y la conversion a f32 se hace
# con aritmetica entera exacta (abajo). El
# precio honesto es que el anfitrion empaqueta
# y que los buffers de entrada NO son los
# mismos bytes que consume gpu3-ptx.
#
# Lanzamiento contrato, igual que PTX:
# LocalSize 16x16x1 (bloque 256), grid.x =
# ceil(N/16), grid.y = ceil(M/16); cada
# workgroup calcula el tile
# C[by*16..by*16+15][bx*16..bx*16+15] y cada
# invocacion un elemento C[fila][col]. Por
# tile de k (k0=0,16,... mientras k0<K, bucle
# uniforme pa' todo el workgroup) las 256
# invocaciones cargan cooperativamente
# sA[16][16] y sB[16][16] en memoria Workgroup
# ya convertidos a f32 (un elemento por
# invocacion: sA[ty][tx]=conv(A[fila][k0+tx]),
# sB[ty][tx]=conv(B[k0+ty][col])), con bits
# 0x0000 de relleno fuera de rango (fila>=M,
# col>=N o k>=K; la carga empaquetada fuera
# de rango se redirige al indice 0 seguro y se
# descarta con OpSelect, nunca se lee fuera
# del buffer), OpControlBarrier de alcance
# Workgroup, cada invocacion acumula kk=0..15
# en orden ascendente con Fma de GLSL.std.450
# sobre el acumulador f32, y barrera antes del
# siguiente tile. Las barreras quedan fuera de
# toda seleccion y en bucles uniformes. El
# orden por elemento de C es k ascendente
# exacto, igual que gpu3-ptx: el tiling y
# convertir al cargar (en vez de al acumular)
# no cambian el redondeo. Salida C f32 solo si
# fila<M y col<N. Builtins de la interfaz:
# WorkgroupId y LocalInvocationId, los unicos
# que el kernel usa.
#
# Conversion exacta de entrada a f32, sin
# tipos de 16 bits: op 13 bf16 es bits<<16 y
# OpBitcast a f32 (bf16 son los 16 bits altos
# de f32: exacto bit a bit pa' todo patron).
# Op 12 f16 es aritmetica entera sin ramas:
# signo corrido 16, exponente y mantisa
# separados; normal (exp 1..30) con
# ((exp+112)<<23)|(mantisa<<13); subnormal
# (exp 0) con OpConvertUToF(mantisa) por 2^-24
# exacto (mantisa < 1024 convierte exacto y
# escalar por potencia de dos no redondea, el
# resultado es normal en f32); exp 31 con
# 0x7F800000|(mantisa<<13) y bit quieto si la
# mantisa no es cero; OpSelect por caso y
# OpBitcast final. Calza bit a bit con el
# oraculo f16_a_f32_bits de hace_gpu3 pa' los
# 65536 patrones (finito, subnormal, cero con
# signo, inf y NaN). Entradas finitas por
# contrato (la spec no trae datos que
# validar); con NaN/inf el resultado es el de
# esta conversion y el Fma, no prometido, igual
# que en PTX. Las dos conversiones reservan el
# mismo bloque de ids (la de bf16 deja huecos
# de id sin usar, legal en SPIR-V) pa' que el
# resto del modulo y el bound sean identicos
# en ambas ops y el programa en signos emita
# el modulo comun una sola vez ramificando
# solo en la conversion, como hace_gpu3.
#
# Salida PRINT: 1, op, M, bloque, N, K, a,
# bytes del SPIR-V y FNV-1a64 del SPIR-V
# exacto, exit 0. Error: "0 <codigo>" exit 9 y
# kernel.spv no se toca (5001 cabecera, 5002
# spec, 5003 salida). Entrada ausente:
# READFILE sale 3.
#
# Honesto: no hay GPU, Vulkan ni spirv-val en
# esta maquina ni en el telefono de prueba, asi
# que el modulo no se ejecuta ni paso el
# validador oficial aqui. Lo verificado es la
# emision byte a byte contra el oraculo, la
# estructura SPIR-V revisada fuera (secciones,
# ids, decoraciones, entry, constantes, bucles
# estructurados, barreras, conversion e
# instruccion de la op) y la semantica
# f16/bf16->f32 simulada exacta de hace_gpu3
# mas la conversion entera de este backend
# contra ese oraculo en los 65536 patrones.
# Sin emojis.
import os, struct, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_gpu as hg
import hace_gpu2 as g2
import hace_gpu3 as g3
from hace_gpu import Q, pon_bytes
from hace_gpu3 import (BASE, TAM, OP, D0,
                       BLOQUE_SLOT, A, TMPV, FD,
                       ESCRITO, OUT_LEN, H, FNV_I,
                       CODIGO, D1, D2, TOTAL)

MAGIA = g3.MAGIA
VERSION = g3.VERSION
DIM_MAX = g3.DIM_MAX
TRABAJO_MAX = g3.TRABAJO_MAX
BLOQUE = g3.BLOQUE
TILE = g3.TILE
OPS = g3.OPS
RUTA_SPV = b"kernel.spv\x00"
ERR_CABECERA = g3.ERR_CABECERA
ERR_SPEC = g3.ERR_SPEC
ERR_SALIDA = g3.ERR_SALIDA
FNV_BASE = g3.FNV_BASE
FNV_PRIMO = g3.FNV_PRIMO
LLAVES = g3.LLAVES
OUT_B = g3.OUT_B
ARENA_TAM = g3.ARENA_TAM
RUTA_B = g3.RUTA_B

# --- SPIR-V 1.3, enumerantes (Khronos) ---
SPV_MAGIC = 0x07230203
SPV_VERSION = 0x00010300
(O_EXT_INST_IMPORT, O_EXT_INST, O_CAPABILITY,
 O_MEMORY_MODEL, O_ENTRY_POINT, O_EXECUTION_MODE,
 O_TYPE_VOID, O_TYPE_BOOL, O_TYPE_INT,
 O_TYPE_FLOAT, O_TYPE_VECTOR, O_TYPE_ARRAY,
 O_TYPE_RUNTIME_ARRAY, O_TYPE_STRUCT,
 O_TYPE_POINTER, O_TYPE_FUNCTION, O_CONSTANT,
 O_CONVERT_U_TO_F, O_FUNCTION, O_FUNCTION_END,
 O_VARIABLE, O_LOAD, O_STORE, O_ACCESS_CHAIN,
 O_DECORATE, O_MEMBER_DECORATE,
 O_COMPOSITE_EXTRACT, O_BITCAST, O_IADD, O_IMUL,
 O_FMUL, O_LOGICAL_AND, O_SELECT, O_IEQUAL,
 O_INOT_EQUAL, O_ULESS_THAN,
 O_SHIFT_RIGHT_LOGICAL, O_SHIFT_LEFT_LOGICAL,
 O_BITWISE_OR, O_BITWISE_AND, O_CONTROL_BARRIER,
 O_LOOP_MERGE, O_SELECTION_MERGE, O_LABEL,
 O_BRANCH, O_BRANCH_CONDITIONAL, O_RETURN) = (
    11, 12, 17, 14, 15, 16, 19, 20, 21, 22, 23,
    28, 29, 30, 32, 33, 43, 112, 54, 56, 59, 61,
    62, 65, 71, 72, 81, 124, 128, 132, 133, 167,
    169, 170, 171, 176, 194, 196, 197, 199, 224,
    246, 247, 248, 249, 250, 253)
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
# GLSL.std.450: Fma.
EXT_FMA = 50
# Alcance Workgroup y semantica de barrera
# AcquireRelease (8) | WorkgroupMemory (256).
SCOPE_WORKGROUP = 2
SEM_BARRERA = 264

# Ids fijos de tipos/constantes/globales,
# iguales pa' las 2 ops; los resultados del
# cuerpo se asignan desde 60 en orden de
# emision y cada conversion reserva el mismo
# bloque de ids, asi el bound sale igual en
# ambas ops.
(T_VOID, T_BOOL, T_INT, T_UINT, T_FLOAT,
 T_VEC3U, T_RTARR_U, T_STRUCT_U,
 T_PTR_SB_STRUCT_U, T_PTR_SB_UINT, T_RTARR_F,
 T_STRUCT_F, T_PTR_SB_STRUCT_F, T_PTR_SB_FLOAT,
 T_PTR_IN_VEC3, T_PTR_FN_UINT, T_PTR_FN_FLOAT,
 T_FUNC, T_ARR256, T_PTR_WG_ARR, T_PTR_WG_FLOAT,
 EXT_GLSL) = range(1, 23)
(C_M, C_N, C_K, C_CERO_I, C_CERO_U, C_UNO_U,
 C_16_U, C_256_U, C_SCOPE, C_SEM, C_CERO_F,
 C_8000_U, C_10_U, C_1F_U, C_3FF_U, C_112_U,
 C_23_U, C_13_U, C_31_U, C_7F800000_U,
 C_400000_U, C_2M24_F, C_FFFF_U) = range(23, 46)
(V_X, V_Y, V_C, V_WGID, V_LID, V_SA, V_SB) = \
    range(46, 53)
F_MAIN = 53
(V_ACC, V_K0, V_KK) = range(54, 57)
# Ids que reserva cada sitio de conversion.
BLOQUE_CONVERSION = 32


def ins(opcode, *operandos):
    return [((len(operandos) + 1) << 16) | opcode,
            *operandos]


def _cadena(texto):
    datos = texto.encode() + b"\x00"
    datos = datos.ljust(
        (len(datos) + 3) // 4 * 4, b"\x00")
    return list(struct.unpack(
        f"<{len(datos) // 4}I", datos))


# Palabras con huecos de la spec: "d0"=M,
# "d1"=N, "d2"=K (constantes u32). El programa
# en signos los rellena desde los slots y el
# oraculo desde sus argumentos. El bound va ya
# calculado: es el mismo en ambas ops.
def _antes(bound):
    return (
        [SPV_MAGIC, SPV_VERSION, 0, bound, 0]
        + ins(O_CAPABILITY, CAP_SHADER)
        + ins(O_EXT_INST_IMPORT, EXT_GLSL,
              *_cadena("GLSL.std.450"))
        + ins(O_MEMORY_MODEL, ADDR_LOGICAL,
              MEM_GLSL450)
        + ins(O_ENTRY_POINT, EXEC_GLCOMPUTE, F_MAIN,
              *_cadena("main"), V_WGID, V_LID)
        + ins(O_EXECUTION_MODE, F_MAIN,
              MODE_LOCAL_SIZE, TILE, TILE, 1)
        # Anotaciones: x/y u32 empaquetado y c
        # f32, todos Block con stride 4.
        + ins(O_DECORATE, T_STRUCT_U, DEC_BLOCK)
        + ins(O_DECORATE, T_RTARR_U,
              DEC_ARRAY_STRIDE, 4)
        + ins(O_MEMBER_DECORATE, T_STRUCT_U, 0,
              DEC_OFFSET, 0)
        + ins(O_DECORATE, T_STRUCT_F, DEC_BLOCK)
        + ins(O_DECORATE, T_RTARR_F,
              DEC_ARRAY_STRIDE, 4)
        + ins(O_MEMBER_DECORATE, T_STRUCT_F, 0,
              DEC_OFFSET, 0)
        + ins(O_DECORATE, V_X, DEC_DESCRIPTOR_SET, 0)
        + ins(O_DECORATE, V_X, DEC_BINDING, 0)
        + ins(O_DECORATE, V_X, DEC_NON_WRITABLE)
        + ins(O_DECORATE, V_Y, DEC_DESCRIPTOR_SET, 0)
        + ins(O_DECORATE, V_Y, DEC_BINDING, 1)
        + ins(O_DECORATE, V_Y, DEC_NON_WRITABLE)
        + ins(O_DECORATE, V_C, DEC_DESCRIPTOR_SET, 0)
        + ins(O_DECORATE, V_C, DEC_BINDING, 2)
        + ins(O_DECORATE, V_WGID, DEC_BUILTIN,
              BUILTIN_WORKGROUP_ID)
        + ins(O_DECORATE, V_LID, DEC_BUILTIN,
              BUILTIN_LOCAL_INVOCATION_ID)
        # Tipos.
        + ins(O_TYPE_VOID, T_VOID)
        + ins(O_TYPE_BOOL, T_BOOL)
        + ins(O_TYPE_INT, T_INT, 32, 1)
        + ins(O_TYPE_INT, T_UINT, 32, 0)
        + ins(O_TYPE_FLOAT, T_FLOAT, 32)
        + ins(O_TYPE_VECTOR, T_VEC3U, T_UINT, 3)
        + ins(O_TYPE_RUNTIME_ARRAY, T_RTARR_U,
              T_UINT)
        + ins(O_TYPE_STRUCT, T_STRUCT_U, T_RTARR_U)
        + ins(O_TYPE_POINTER, T_PTR_SB_STRUCT_U,
              SC_STORAGE_BUFFER, T_STRUCT_U)
        + ins(O_TYPE_POINTER, T_PTR_SB_UINT,
              SC_STORAGE_BUFFER, T_UINT)
        + ins(O_TYPE_RUNTIME_ARRAY, T_RTARR_F,
              T_FLOAT)
        + ins(O_TYPE_STRUCT, T_STRUCT_F, T_RTARR_F)
        + ins(O_TYPE_POINTER, T_PTR_SB_STRUCT_F,
              SC_STORAGE_BUFFER, T_STRUCT_F)
        + ins(O_TYPE_POINTER, T_PTR_SB_FLOAT,
              SC_STORAGE_BUFFER, T_FLOAT)
        + ins(O_TYPE_POINTER, T_PTR_IN_VEC3,
              SC_INPUT, T_VEC3U)
        + ins(O_TYPE_POINTER, T_PTR_FN_UINT,
              SC_FUNCTION, T_UINT)
        + ins(O_TYPE_POINTER, T_PTR_FN_FLOAT,
              SC_FUNCTION, T_FLOAT)
        + ins(O_TYPE_FUNCTION, T_FUNC, T_VOID)
        # Constantes de la spec y fijas.
        + ins(O_CONSTANT, T_UINT, C_M, "d0")
        + ins(O_CONSTANT, T_UINT, C_N, "d1")
        + ins(O_CONSTANT, T_UINT, C_K, "d2")
        + ins(O_CONSTANT, T_INT, C_CERO_I, 0)
        + ins(O_CONSTANT, T_UINT, C_CERO_U, 0)
        + ins(O_CONSTANT, T_UINT, C_UNO_U, 1)
        + ins(O_CONSTANT, T_UINT, C_16_U, 16)
        + ins(O_CONSTANT, T_UINT, C_256_U, 256)
        + ins(O_CONSTANT, T_UINT, C_SCOPE,
              SCOPE_WORKGROUP)
        + ins(O_CONSTANT, T_UINT, C_SEM, SEM_BARRERA)
        + ins(O_CONSTANT, T_FLOAT, C_CERO_F, 0)
        # Constantes de la conversion f16/bf16.
        + ins(O_CONSTANT, T_UINT, C_8000_U, 0x8000)
        + ins(O_CONSTANT, T_UINT, C_10_U, 10)
        + ins(O_CONSTANT, T_UINT, C_1F_U, 0x1F)
        + ins(O_CONSTANT, T_UINT, C_3FF_U, 0x3FF)
        + ins(O_CONSTANT, T_UINT, C_112_U, 112)
        + ins(O_CONSTANT, T_UINT, C_23_U, 23)
        + ins(O_CONSTANT, T_UINT, C_13_U, 13)
        + ins(O_CONSTANT, T_UINT, C_31_U, 31)
        + ins(O_CONSTANT, T_UINT, C_7F800000_U,
              0x7F800000)
        + ins(O_CONSTANT, T_UINT, C_400000_U,
              0x400000)
        # 2^-24 en bits f32, pa' el subnormal f16.
        + ins(O_CONSTANT, T_FLOAT, C_2M24_F,
              0x33800000)
        + ins(O_CONSTANT, T_UINT, C_FFFF_U, 0xFFFF)
        # Tiles compartidos: su largo constante ya
        # esta definido arriba.
        + ins(O_TYPE_ARRAY, T_ARR256, T_FLOAT,
              C_256_U)
        + ins(O_TYPE_POINTER, T_PTR_WG_ARR,
              SC_WORKGROUP, T_ARR256)
        + ins(O_TYPE_POINTER, T_PTR_WG_FLOAT,
              SC_WORKGROUP, T_FLOAT)
        # Globales: buffers, builtins y tiles.
        + ins(O_VARIABLE, T_PTR_SB_STRUCT_U, V_X,
              SC_STORAGE_BUFFER)
        + ins(O_VARIABLE, T_PTR_SB_STRUCT_U, V_Y,
              SC_STORAGE_BUFFER)
        + ins(O_VARIABLE, T_PTR_SB_STRUCT_F, V_C,
              SC_STORAGE_BUFFER)
        + ins(O_VARIABLE, T_PTR_IN_VEC3, V_WGID,
              SC_INPUT)
        + ins(O_VARIABLE, T_PTR_IN_VEC3, V_LID,
              SC_INPUT)
        + ins(O_VARIABLE, T_PTR_WG_ARR, V_SA,
              SC_WORKGROUP)
        + ins(O_VARIABLE, T_PTR_WG_ARR, V_SB,
              SC_WORKGROUP))


class Cuerpo:
    # Asigna ids de resultado/etiqueta desde 60,
    # acumula palabras del cuerpo de main y marca
    # los sitios de conversion pa' partir el
    # modulo en segmentos comunes y por op.
    def __init__(self):
        self.palabras = []
        self.siguiente = 60
        self.marcas = []

    def nuevo(self):
        rid = self.siguiente
        self.siguiente += 1
        return rid

    def emite(self, opcode, *operandos):
        self.palabras += ins(opcode, *operandos)
        return self

    def marca(self):
        self.marcas.append(len(self.palabras))
        return self

    def binaria(self, opcode, tipo, a, b):
        res = self.nuevo()
        self.emite(opcode, tipo, res, a, b)
        return res

    def carga_builtin(self, var, componente):
        vec = self.nuevo()
        self.emite(O_LOAD, T_VEC3U, vec, var)
        comp = self.nuevo()
        self.emite(O_COMPOSITE_EXTRACT, T_UINT,
                   comp, vec, componente)
        return comp

    def puntero_empaquetado(self, var, indice):
        ptr = self.nuevo()
        self.emite(O_ACCESS_CHAIN, T_PTR_SB_UINT,
                   ptr, var, C_CERO_I, indice)
        return ptr

    def puntero_salida(self, indice):
        ptr = self.nuevo()
        self.emite(O_ACCESS_CHAIN, T_PTR_SB_FLOAT,
                   ptr, V_C, C_CERO_I, indice)
        return ptr

    def puntero_tile(self, var, indice):
        ptr = self.nuevo()
        self.emite(O_ACCESS_CHAIN, T_PTR_WG_FLOAT,
                   ptr, var, indice)
        return ptr

    def barrera(self):
        return self.emite(O_CONTROL_BARRIER,
                          C_SCOPE, C_SCOPE, C_SEM)

    def carga_empaquetada(self, var, indice,
                          dentro):
        # Bits de 16 del elemento indice, o 0 si
        # no dentro: la palabra se lee en el
        # indice seguro (0 si fuera) y el relleno
        # entra por OpSelect, sin leer fuera del
        # buffer ni ramificar.
        seguro = self.nuevo()
        self.emite(O_SELECT, T_UINT, seguro, dentro,
                   indice, C_CERO_U)
        palabra_idx = self.binaria(
            O_SHIFT_RIGHT_LOGICAL, T_UINT, seguro,
            C_UNO_U)
        ptr = self.puntero_empaquetado(var,
                                       palabra_idx)
        palabra = self.nuevo()
        self.emite(O_LOAD, T_UINT, palabra, ptr)
        impar = self.binaria(O_BITWISE_AND, T_UINT,
                             seguro, C_UNO_U)
        corrimiento = self.binaria(O_IMUL, T_UINT,
                                   impar, C_16_U)
        corrido = self.binaria(
            O_SHIFT_RIGHT_LOGICAL, T_UINT, palabra,
            corrimiento)
        crudos = self.binaria(O_BITWISE_AND, T_UINT,
                              corrido, C_FFFF_U)
        bits = self.nuevo()
        self.emite(O_SELECT, T_UINT, bits, dentro,
                   crudos, C_CERO_U)
        return bits

    def convierte(self, op, bits):
        # Bits de 16 (u32 0..65535) a f32 exacto.
        # Reserva BLOQUE_CONVERSION ids en ambas
        # ops y devuelve el id del resultado, que
        # es el primero del bloque.
        inicio = self.siguiente
        resultado = self.nuevo()
        if op == 13:
            # bf16: los 16 bits altos de f32.
            corrido = self.binaria(
                O_SHIFT_LEFT_LOGICAL, T_UINT, bits,
                C_16_U)
            self.emite(O_BITCAST, T_FLOAT, resultado,
                       corrido)
        else:
            # f16 entero sin ramas, ver cabecera.
            signo_crudo = self.binaria(
                O_BITWISE_AND, T_UINT, bits, C_8000_U)
            signo = self.binaria(
                O_SHIFT_LEFT_LOGICAL, T_UINT,
                signo_crudo, C_16_U)
            exp_crudo = self.binaria(
                O_SHIFT_RIGHT_LOGICAL, T_UINT, bits,
                C_10_U)
            exp = self.binaria(O_BITWISE_AND, T_UINT,
                               exp_crudo, C_1F_U)
            mantisa = self.binaria(
                O_BITWISE_AND, T_UINT, bits, C_3FF_U)
            exp112 = self.binaria(O_IADD, T_UINT,
                                  exp, C_112_U)
            exp_corrido = self.binaria(
                O_SHIFT_LEFT_LOGICAL, T_UINT, exp112,
                C_23_U)
            mantisa13 = self.binaria(
                O_SHIFT_LEFT_LOGICAL, T_UINT, mantisa,
                C_13_U)
            base = self.binaria(O_BITWISE_OR, T_UINT,
                                exp_corrido,
                                mantisa13)
            mantisa_f = self.nuevo()
            self.emite(O_CONVERT_U_TO_F, T_FLOAT,
                       mantisa_f, mantisa)
            sub_f = self.binaria(O_FMUL, T_FLOAT,
                                 mantisa_f, C_2M24_F)
            sub_bits = self.nuevo()
            self.emite(O_BITCAST, T_UINT, sub_bits,
                       sub_f)
            es_exp_cero = self.binaria(
                O_IEQUAL, T_BOOL, exp, C_CERO_U)
            es_exp_31 = self.binaria(
                O_IEQUAL, T_BOOL, exp, C_31_U)
            mantisa_no_cero = self.binaria(
                O_INOT_EQUAL, T_BOOL, mantisa,
                C_CERO_U)
            quieto = self.nuevo()
            self.emite(O_SELECT, T_UINT, quieto,
                       mantisa_no_cero, C_400000_U,
                       C_CERO_U)
            infnan_crudo = self.binaria(
                O_BITWISE_OR, T_UINT, C_7F800000_U,
                mantisa13)
            infnan = self.binaria(O_BITWISE_OR,
                                  T_UINT,
                                  infnan_crudo,
                                  quieto)
            sin_signo1 = self.nuevo()
            self.emite(O_SELECT, T_UINT, sin_signo1,
                       es_exp_31, infnan, base)
            sin_signo = self.nuevo()
            self.emite(O_SELECT, T_UINT, sin_signo,
                       es_exp_cero, sub_bits,
                       sin_signo1)
            con_signo = self.binaria(O_BITWISE_OR,
                                     T_UINT, signo,
                                     sin_signo)
            self.emite(O_BITCAST, T_FLOAT, resultado,
                       con_signo)
        assert self.siguiente - inicio \
            <= BLOQUE_CONVERSION
        self.siguiente = inicio + BLOQUE_CONVERSION
        return resultado


def _bucle_paso(c, var, limite, paso, cuerpo):
    # for (var = 0; var < limite; var += paso)
    # con merge/continue estructurados; var ya
    # viene en 0 y el limite es uniforme pa' el
    # workgroup, asi las barreras del cuerpo son
    # uniformes.
    header, cond_l, body_l = c.nuevo(), c.nuevo(), \
        c.nuevo()
    cont_l, merge_l = c.nuevo(), c.nuevo()
    c.emite(O_BRANCH, header)
    c.emite(O_LABEL, header)
    c.emite(O_LOOP_MERGE, merge_l, cont_l, 0)
    c.emite(O_BRANCH, cond_l)
    c.emite(O_LABEL, cond_l)
    actual = c.nuevo()
    c.emite(O_LOAD, T_UINT, actual, var)
    cond = c.binaria(O_ULESS_THAN, T_BOOL, actual,
                     limite)
    c.emite(O_BRANCH_CONDITIONAL, cond, body_l,
            merge_l)
    c.emite(O_LABEL, body_l)
    cuerpo(actual)
    c.emite(O_BRANCH, cont_l)
    c.emite(O_LABEL, cont_l)
    actual2 = c.nuevo()
    c.emite(O_LOAD, T_UINT, actual2, var)
    siguiente = c.binaria(O_IADD, T_UINT, actual2,
                          paso)
    c.emite(O_STORE, var, siguiente)
    c.emite(O_BRANCH, header)
    c.emite(O_LABEL, merge_l)
    return c


def _cuerpo_matmul(c, op):
    wg_x = c.carga_builtin(V_WGID, 0)
    wg_y = c.carga_builtin(V_WGID, 1)
    tx = c.carga_builtin(V_LID, 0)
    ty = c.carga_builtin(V_LID, 1)
    fila_base = c.binaria(O_IMUL, T_UINT, wg_y,
                          C_16_U)
    fila = c.binaria(O_IADD, T_UINT, fila_base, ty)
    col_base = c.binaria(O_IMUL, T_UINT, wg_x,
                         C_16_U)
    col = c.binaria(O_IADD, T_UINT, col_base, tx)
    ty16 = c.binaria(O_IMUL, T_UINT, ty, C_16_U)
    tid = c.binaria(O_IADD, T_UINT, ty16, tx)
    fila_dentro = c.binaria(O_ULESS_THAN, T_BOOL,
                            fila, C_M)
    col_dentro = c.binaria(O_ULESS_THAN, T_BOOL,
                           col, C_N)
    c.emite(O_STORE, V_ACC, C_CERO_F)
    c.emite(O_STORE, V_K0, C_CERO_U)

    def tile(k0):
        # Carga cooperativa sA/sB convertida a
        # f32, con relleno cero fuera de rango.
        a_k = c.binaria(O_IADD, T_UINT, k0, tx)
        a_k_dentro = c.binaria(O_ULESS_THAN, T_BOOL,
                               a_k, C_K)
        a_dentro = c.binaria(O_LOGICAL_AND, T_BOOL,
                             fila_dentro, a_k_dentro)
        a_fila_base = c.binaria(O_IMUL, T_UINT,
                                fila, C_K)
        a_idx = c.binaria(O_IADD, T_UINT,
                          a_fila_base, a_k)
        a_bits = c.carga_empaquetada(V_X, a_idx,
                                     a_dentro)
        c.marca()
        a_valor = c.convierte(op, a_bits)
        c.marca()
        c.emite(O_STORE, c.puntero_tile(V_SA, tid),
                a_valor)
        b_k = c.binaria(O_IADD, T_UINT, k0, ty)
        b_k_dentro = c.binaria(O_ULESS_THAN, T_BOOL,
                               b_k, C_K)
        b_dentro = c.binaria(O_LOGICAL_AND, T_BOOL,
                             b_k_dentro, col_dentro)
        b_fila_base = c.binaria(O_IMUL, T_UINT,
                                b_k, C_N)
        b_idx = c.binaria(O_IADD, T_UINT,
                          b_fila_base, col)
        b_bits = c.carga_empaquetada(V_Y, b_idx,
                                     b_dentro)
        c.marca()
        b_valor = c.convierte(op, b_bits)
        c.marca()
        c.emite(O_STORE, c.puntero_tile(V_SB, tid),
                b_valor)
        c.barrera()
        c.emite(O_STORE, V_KK, C_CERO_U)

        def kk(actual):
            sa_idx = c.binaria(O_IADD, T_UINT, ty16,
                               actual)
            a_elem = c.nuevo()
            c.emite(O_LOAD, T_FLOAT, a_elem,
                    c.puntero_tile(V_SA, sa_idx))
            sb_base = c.binaria(O_IMUL, T_UINT,
                                actual, C_16_U)
            sb_idx = c.binaria(O_IADD, T_UINT,
                               sb_base, tx)
            b_elem = c.nuevo()
            c.emite(O_LOAD, T_FLOAT, b_elem,
                    c.puntero_tile(V_SB, sb_idx))
            acc = c.nuevo()
            c.emite(O_LOAD, T_FLOAT, acc, V_ACC)
            nuevo_acc = c.nuevo()
            c.emite(O_EXT_INST, T_FLOAT, nuevo_acc,
                    EXT_GLSL, EXT_FMA, a_elem,
                    b_elem, acc)
            c.emite(O_STORE, V_ACC, nuevo_acc)
        _bucle_paso(c, V_KK, C_16_U, C_UNO_U, kk)
        c.barrera()
    _bucle_paso(c, V_K0, C_K, C_16_U, tile)
    # Salida solo dentro de MxN.
    dentro = c.binaria(O_LOGICAL_AND, T_BOOL,
                       fila_dentro, col_dentro)
    body_l, merge_l = c.nuevo(), c.nuevo()
    c.emite(O_SELECTION_MERGE, merge_l, 0)
    c.emite(O_BRANCH_CONDITIONAL, dentro, body_l,
            merge_l)
    c.emite(O_LABEL, body_l)
    c_fila_base = c.binaria(O_IMUL, T_UINT, fila,
                            C_N)
    c_idx = c.binaria(O_IADD, T_UINT, c_fila_base,
                      col)
    acc_fin = c.nuevo()
    c.emite(O_LOAD, T_FLOAT, acc_fin, V_ACC)
    c.emite(O_STORE, c.puntero_salida(c_idx),
            acc_fin)
    c.emite(O_BRANCH, merge_l)
    c.emite(O_LABEL, merge_l)
    return c


def segmentos(op):
    # Modulo partido en [comun, conversion A,
    # comun, conversion B, comun] con huecos
    # d0/d1/d2; los comunes y el bound son
    # identicos en ambas ops.
    c = Cuerpo()
    entrada = c.nuevo()
    c.emite(O_FUNCTION, T_VOID, F_MAIN, 0, T_FUNC)
    c.emite(O_LABEL, entrada)
    for tipo, var in ((T_PTR_FN_FLOAT, V_ACC),
                      (T_PTR_FN_UINT, V_K0),
                      (T_PTR_FN_UINT, V_KK)):
        c.emite(O_VARIABLE, tipo, var, SC_FUNCTION)
    _cuerpo_matmul(c, op)
    c.emite(O_RETURN)
    c.emite(O_FUNCTION_END)
    bound = c.siguiente
    antes = _antes(bound)
    m = c.marcas
    assert len(m) == 4
    return [antes + c.palabras[:m[0]],
            c.palabras[m[0]:m[1]],
            c.palabras[m[1]:m[2]],
            c.palabras[m[2]:m[3]],
            c.palabras[m[3]:]]


def palabras(op):
    # Modulo entero con huecos de spec.
    salida = []
    for segmento in segmentos(op):
        salida += segmento
    return salida


def _bytes(palabras_lista):
    return struct.pack(
        f"<{len(palabras_lista)}I", *palabras_lista)


def emite_spirv(p):
    # Modulo comun una vez en signos; solo la
    # conversion de cada carga ramifica por op,
    # como emite_ptx de hace_gpu3.
    seg12 = segmentos(12)
    seg13 = segmentos(13)
    for indice in (0, 2, 4):
        assert seg12[indice] == seg13[indice]
    p.const(3, 0)
    _emite_palabras(p, seg12[0])
    for indice, nombre in ((1, "a"), (3, "b")):
        p.cmp_const(OP, 12)
        p.salto("JEQ", f"conv_{nombre}_f16")
        _emite_palabras(p, seg13[indice])
        p.jmp(f"conv_{nombre}_fin")
        p.etiqueta(f"conv_{nombre}_f16")
        _emite_palabras(p, seg12[indice])
        p.etiqueta(f"conv_{nombre}_fin")
        _emite_palabras(p, seg12[indice + 1])
    p.st(3, OUT_LEN)
    p.jmp("emision_fin")
    return p


_HUECO_SLOT = {"d0": D0, "d1": D1, "d2": D2}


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
    # Validacion spec v3 + escritura confinada +
    # recibo, mismo esqueleto que gpu3-ptx; solo
    # cambian la ruta kernel.spv y la emision.
    if llaves is None:
        llaves = LLAVES
    p = Q()
    p._contador = [0]

    def etiqueta_contador():
        p._contador[0] += 1
        return p._contador[0]
    p.etiqueta_contador = etiqueta_contador
    for d in llaves:
        p.n(d, 0, 0)
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, RUTA_B, RUTA_SPV)

    p.n("READFILE", 3, 4).st(3, BASE).st(4, TAM)

    # Cabecera: tamano exacto, magia, version 3,
    # reservado cero. Nada se escribe aun.
    p.cmp_const(TAM, 72).salto("JNE", "falla_cabecera")
    for desp, esperado in ((0, MAGIA), (8, VERSION),
                           (64, 0)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, TMPV)
        p.cmp_const(TMPV, esperado)
        p.salto("JNE", "falla_cabecera")
    for desp, slot in ((16, OP), (24, D0),
                       (32, BLOQUE_SLOT), (40, A),
                       (48, D1), (56, D2)):
        p.ld(5, BASE).const(7, desp).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5).st(1, slot)

    # op 12/13, bloque 256 exacto, a cero exacto,
    # M/N/K 1..4096 y trabajo acotado en 64 bits
    # sin envoltura (4096^3 cabe en u64).
    p.cmp_const(OP, 12).salto("JB", "falla_spec")
    p.cmp_const(OP, 14).salto("JAE", "falla_spec")
    p.cmp_const(BLOQUE_SLOT, BLOQUE)
    p.salto("JNE", "falla_spec")
    p.cmp_const(A, 0).salto("JNE", "falla_spec")
    for slot in (D0, D1, D2):
        p.cmp_const(slot, 1).salto("JB", "falla_spec")
        p.cmp_const(slot, DIM_MAX + 1)
        p.salto("JAE", "falla_spec")
    p.ld(1, D0).ld(2, D1).n("MUL", 1, 2).st(1, TOTAL)
    p.ld(1, TOTAL).ld(2, D2).n("MUL", 1, 2).st(1, TMPV)
    p.cmp_const(TMPV, TRABAJO_MAX + 1)
    p.salto("JAE", "falla_spec")

    p.pon(OUT_LEN, 0)
    emite_spirv(p)
    p.etiqueta("emision_fin")

    # FNV-1a64 de la salida exacta.
    p.pon(H, FNV_BASE).pon(FNV_I, 0)
    p.etiqueta("fnv_bucle")
    p.cmp_slot(FNV_I, OUT_LEN).salto("JAE", "fnv_fin")
    p.ld(7, FNV_I)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, OUT_B))
    p.ld(2, H).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, H)
    p.inc_slot(FNV_I).jmp("fnv_bucle")
    p.etiqueta("fnv_fin")

    # Escribe la salida entera, parciales en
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
    for slot in (OP, D0, BLOQUE_SLOT, D1, D2, A,
                 OUT_LEN, H):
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


# --- Oraculo Python: misma spec y SPIR-V, ABI
# empaquetada y semantica de hace_gpu3, pa'
# verificar sin confiar en signos.
empaqueta = g3.empaqueta
grid = g3.grid
simula = g3.simula
fnv1a64 = g3.fnv1a64
exacto_f16 = g3.exacto_f16
exacto_bf16 = g3.exacto_bf16
f16_a_f32_bits = g3.f16_a_f32_bits
bf16_a_f32_bits = g3.bf16_a_f32_bits
bits_f16 = g3.bits_f16
bits_bf16_de_f32 = g3.bits_bf16_de_f32


def spirv_esperado(op, m, n, k):
    huecos = {"d0": m, "d1": n, "d2": k}
    return _bytes([
        huecos[w] if isinstance(w, str) else w
        for w in palabras(op)])


def salida_esperada(op, m, n, k, datos=None):
    if datos is None:
        datos = spirv_esperado(op, m, n, k)
    return [1, op, m, BLOQUE, n, k, 0,
            len(datos), fnv1a64(datos)]


def convierte_spirv(op, bits):
    # La conversion entera del kernel, espejada
    # en Python: devuelve bits f32. Debe calzar
    # con f16_a_f32_bits/bf16_a_f32_bits de
    # hace_gpu3 en los 65536 patrones.
    bits &= 0xFFFF
    if op == 13:
        return bits << 16
    signo = (bits & 0x8000) << 16
    exp = (bits >> 10) & 0x1F
    mantisa = bits & 0x3FF
    base = ((exp + 112) << 23) | (mantisa << 13)
    sub = struct.unpack(
        "<I", struct.pack(
            "<f", float(mantisa) * 2.0 ** -24))[0]
    infnan = 0x7F800000 | (mantisa << 13) | (
        0x400000 if mantisa else 0)
    sin_signo = sub if exp == 0 else (
        infnan if exp == 31 else base)
    return signo | sin_signo


def empaqueta_entradas(bits):
    # Lista de bits de 16 a palabras u32 de la
    # ABI: bajos = indice par, altos = impar, la
    # media palabra final queda en cero.
    salida = []
    for i in range(0, len(bits), 2):
        bajo = bits[i] & 0xFFFF
        alto = bits[i + 1] & 0xFFFF \
            if i + 1 < len(bits) else 0
        salida.append(bajo | (alto << 16))
    return salida


def desempaqueta_entradas(palabras_u32, cantidad):
    salida = []
    for i in range(cantidad):
        palabra = palabras_u32[i // 2]
        salida.append(
            (palabra >> (16 * (i % 2))) & 0xFFFF)
    return salida


def tamanos_buffer(m, n, k):
    # Palabras u32 de A y B y elementos f32 de C
    # que el anfitrion reserva pa' la ABI.
    return ((m * k + 1) // 2, (k * n + 1) // 2,
            m * n)


def simula_paquete(op, m, n, k, x_paquete,
                   y_paquete):
    # Semantica del kernel desde los buffers
    # empaquetados de la ABI: desempaqueta y
    # aplica la simulacion exacta de hace_gpu3
    # (conversion exacta y Fma en k ascendente).
    x = desempaqueta_entradas(x_paquete, m * k)
    y = desempaqueta_entradas(y_paquete, k * n)
    return simula(op, m, n, k, x, y)


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "gpu3-spirv.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"gpu3-spirv.signos: "
          f"{len(prog.nodes) + 1} nodos")
