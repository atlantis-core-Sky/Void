#!/usr/bin/env python3
# Ecosistema void v20/v37: modulos componibles en signos con
# manifiesto de version, dependencias por huella y contratos
# tipados entre modulos verificados al enlazar. Desde v34 el
# enlazador tambien verifica el cuerpo del fragmento contra
# su firma: pisa/preserva escalar y vectorial, salida
# definida y pila balanceada. v35 agranda la biblioteca SIMD
# tipada: matriz-vec (C=A*B u32) y hash-vec (cubetas SIMD +
# tabla abierta), ambos por descriptor denso en r0. v36 suma
# ordena-radix (radix u32 estable por descriptor) y
# suma-ancha (despacho AVX-512/AVX2 en el modulo). v37 suma
# filtro-columna (busqueda/filtro IAM columnar SIMD con ids
# ordenados) y pool-lote (pool por lote con llave hilos).
# v38 suma filtro-u8 (riesgo/activo u8, mascara SIMD por
# bloques de 32) y pool-lote-ancho (despacho AVX-512/AVX2
# dentro del modulo pool, bandera en estado). v40 suma
# filtro-u8 2.0.0: bloques completos de 128, mascara SIMD
# de 4 ymm y compactacion por qword de mascara (bits altos
# reunidos con multiplicacion magica, qword cero salta 8).
# v45: guardas en corrida generadas por el enlazador
# desde el descriptor especificado (ver guarda_descriptor).
# v46: la guarda escanea el contenido declarado de los
# arreglos de entrada R/X (W es salida, no se escanea).
# v47: columnas u8 0..hi (hi<=127) con vpisa=01234567 se
# escanean AVX2 por bloques de 32 en la guarda; el resto
# sigue escalar exacto. v48: columnas u32/u64 con rango
# completo y vpisa completo se escanean AVX2 por bloques
# de 32 B con formula de acarreo por carril, si el
# descriptor tiene al menos 4 campos (32 B de scratch
# restaurado pa' extraer el acumulador); si no, escalar.
# v52: hash-vec 2.2.0 sondea bloques de 8 con AVX-512 si
# DETECTA lo permite y cae a los bloques AVX2 de 4 de
# 2.1.0 si no, mismo contrato. v54: hash-vec 2.3.0
# extrae la primera posicion candidata del bloque
# terminal con marcador ponderado, sin desenrollarlo.
# v55: hash-vec 2.4.0 calcula cubetas de 16 en 16 u32
# con zmm si DETECTA confirma AVX-512; si no, el mismo
# fragmento cae a bloques AVX2 de 8 y resto escalar.
# v42 suma tipos de memoria del descriptor a la firma:
# parte #campo+acceso contigua desde 0 (R lee, W escribe,
# X lee/escribe, U u64), calce exacto al enlazar. v44:
# largos/rangos del descriptor en la firma (ver abajo). v43:
# resolucion con backtracking determinista (primer nombre
# sin asignar en orden de descubrimiento, versiones de
# mayor a menor); si una eleccion arrastra conflicto,
# falta o ciclo, retrocede en vez de rechazar de una.
# v53: propagacion unitaria (un nombre con cero o una
# candidata viable se atiende antes de ramificar en otro)
# y backjumping dirigido por conflicto sobre los nogoods
# v50: cada marco acumula los asignados responsables de
# sus fallos y al agotarse salta al marco culpable mas
# reciente, saltando elecciones irrelevantes. v58:
# derivacion de incompatibilidades con rangos tipo
# PubGrub: un par en conflicto directo aprende el termino
# fuente (nombre, rango de versiones que imponen el mismo
# requisito) junto al termino destino (rango que viola el
# requisito), y una dependencia ausente aprende el rango
# de versiones fuente que la piden; una candidata que
# complete una incompatibilidad de rangos ni se prueba.
# v59: fuentes multiples que dejan un nombre sin
# candidata aprenden un termino de rango por requisito
# fuente (con los requisitos de la app fijos); mas de 8
# terminos distintos no se aprende, nunca un subconjunto.
# v60: ciclo real aprende un termino por arista. v61:
# marco agotado deriva su nogood exacto a rangos por
# equivalencia (mismas dependencias y mismo perfil ante
# todo requisito de la app/registro sobre ese nombre).
# v62: explicacion de conflicto con las 8 incompatibilidades
# mas chicas. v63: arbol de derivacion completo (DAG en
# orden de aprendizaje, causa y antecedentes por nodo).
#
# Un modulo es un fragmento de signos (subrutinas con etiquetas
# locales 1..899, sin FORMA ni huella de programa) mas una
# entrada en eco/mod/manifiesto.eco:
#   nombre|version|archivo|nodos|bytes|fnv1a64|capacidades|
#   dependencias|exporta|externos|contrato
# dependencias: nombre>=a.b.c,<d.e.f separadas por ;
# exporta: nombre=etiqueta_local separadas por ,
# externos: modulo.exporta@firma separadas por , ; en el
#   fragmento CALL 900+i llama al externo i y el enlazador lo
#   reescribe a la etiqueta global del modulo resuelto.
# firma v32 (contrato tipado denso pa' LLM):
#   entrada>salida!pisa, entradas registro+tipo en orden
#   creciente, pisa solo registros; ej. 0p1u>3h6s!2457 =
#   r0 ptr8, r1 u64 -> r3 huella, r6 suma, pisa r2 r4 r5 r7.
#   Tipos: p ptr8, u u64, b u8, h huella, s suma, m mezcla,
#   c cuenta. v34 anade parte vectorial opcional
#   ~ventrada>vsalida!vpisa, tipos y ymm / z zmm; ej.
#   0p1u>3s!2457~>!01234567 pisa todo vector (vzeroupper).
#   v42 anade parte opcional de descriptor
#   #0R1W2U...: campo+acceso, campos contiguos desde 0
#   hasta 7; R puntero lee, W puntero escribe, X puntero
#   lee/escribe, U u64. Exige r0p en la entrada y campo 0
#   puntero. v44: o todos los campos van pelados (legado
#   v42) o todos llevan especificacion separados por /:
#   puntero elem:largo[=min-max] con elem 1/2/4/8 y largo
#   factores cN (campo U) o constante >=1 unidos por *
#   (ej. 0R4:c3*c4, 2X8:65536, 1R1:c5=0-100); U lleva
#   rango min-max o min-* con restriccion opcional %k
#   (min multiplo de k) o ^2 (min potencia de dos) y
#   relacion opcional contra otro campo U (=c4-1, <c4,
#   >=c3). Numeros de 1..18 digitos sin cero a la
#   izquierda. El enlazador prueba gramatica, referencias
#   a campos U existentes, rangos sanos y contenido que
#   cabe en el elemento; calce exacto importador/exporta.
#   Exporta lleva nombre=etiqueta@firma y el
#   importador declara la firma que espera: si no calza
#   exacto (o una parte es tipada y la otra no) no enlaza.
#   Sin @ queda legado sin tipo, pa' paquetes viejos.
# capacidades: llaves que el modulo necesita (red, hilos,
#   disco.leer, disco.escribir, archivo.leer/escribir) o -. La app declara
#   sus llaves y el enlazador rechaza cualquier modulo que
#   pida una llave no otorgada: minimo privilegio al componer.
#
# Este archivo es autoria + oraculo de referencia (como
# hace_todo.py): escribe los fragmentos y el manifiesto y
# resuelve en Python pa' comparar. Desde v24 el enlazador de
# verdad corre en void (eco/enlaza.signos, autoria en
# eco/hace_enlazador.py) y debe dar byte a byte lo mismo que
# compone() aqui. Compilar sigue en void: signos -> grafo ->
# voidc-auto -> ELF. El compilador no cambia: punto fijo
# doble intacto.
# Sin emojis en codigo.
import os, re, sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
MOD = os.path.join(ECO, "mod")
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc
O = voidc.OPS

FNV_BASE = 14695981039346656037
FNV_PRIMO = 1099511628211
MASCARA = (1 << 64) - 1
EXTERNO_BASE = 900
# Pin del manifiesto: n de eco/clave-publica.txt, la clave
# con la que esta firmado manifiesto.firmado real, fijado
# aqui como en el grafo del enlazador en signos (paridad).
# clave-manifiesto-publica.txt (epoca 2) es rotacion
# aparte: no calza con ese firmado y no se mezcla aqui.
# Rotar = pin nuevo aqui y grafo nuevo en signos.
PIN_MANIFIESTO_N = int(
    "989b8511afb9106819c8b4abc5f103e24c2e2ca93b738099d9275a617381e762"
    "0a9b9c7d0dab54f8b242dfb6201bb384842bc667eeca610c826eeee52fdc9664"
    "a7631cef507a7922037544a8cc2564edd4b9bd10796aeb64f8ea3be8209d7347"
    "e3b7d65e63ad4c8bfc6f9b8ded73b46d7bbcbe49f9d4449ab474e5757d09dabe"
    "6c3190bc0e298b76adb58d2f5aac2cc7cb978d7cb607fe03a35881e118ba2bd7"
    "bbf56438b0f67460d5801507c47335002b49f8ad06cb2411acdef575c1f84d3b"
    "8f07c37067803a4feb19eaad9f2b4125247bd85f620c593e3f3f7814b5d6bed1"
    "f03a619425a2dfcdb8348cc942f3898a2628ccc24113f0fbba7b62f8aa0c5cf3", 16)
PIN_MANIFIESTO_E = 65537
LLAVES = {
    "disco.leer": "LLAVE_DISCO_LEER",
    "disco.escribir": "LLAVE_DISCO_ESCRIBIR",
    "hilos": "LLAVE_HILO",
    "red": "LLAVE_RED",
    "tiempo": "LLAVE_TIEMPO",
    "archivo.leer": "LLAVE_ARCHIVO_LEER",
    "archivo.escribir": "LLAVE_ARCHIVO_ESCRIBIR",
}


class ErrorModulo(Exception):
    pass


def fnv1a64(datos):
    h = FNV_BASE
    for b in datos:
        h = ((h ^ b) * FNV_PRIMO) & MASCARA
    return h


class F:
    """Fragmento de signos: nodos sueltos, etiquetas locales."""

    def __init__(self):
        self.nodes = []
        self.labels = {}

    def lab(self, nombre):
        return self.labels.setdefault(nombre, len(self.labels) + 1)

    def n(self, op, a=0, b=0):
        self.nodes.append((O[op], a, b))
        return self

    def const(self, r, v):
        return self.n("CONST", r, v & MASCARA)

    def etiqueta(self, nombre):
        return self.n("LABEL", self.lab(nombre))

    def salto(self, op, nombre):
        return self.n(op, self.lab(nombre))

    def llama_externo(self, indice):
        return self.n("CALL", EXTERNO_BASE + indice)

    def signos(self):
        return voidc.a_signos(self.nodes)


def mod_huella64(con_suma):
    # entra r0=base r1=len; sale r3=huella FNV-1a 64 y, desde
    # 1.2.0, r6=suma de bytes (1.1.0 deja r6=0). Pisa r2,r4,r5,r7.
    # Preserva r0 y r1 pa' que el llamador siga componiendo.
    p = F()
    p.etiqueta("huella")
    p.const(2, 0).const(3, FNV_BASE).const(6, 0)
    p.etiqueta("lee").n("CMP", 2, 1).salto("JAE", "fin")
    p.n("MOV", 4, 0).n("ADD", 4, 2).n("LOAD8", 5, 4)
    p.n("XOR", 3, 5)
    p.const(7, FNV_PRIMO).n("MUL", 3, 7)
    if con_suma:
        p.n("ADD", 6, 5)
    p.const(7, 1).n("ADD", 2, 7).salto("JMP", "lee")
    p.etiqueta("fin").n("RET")
    return p


def mod_conteo():
    # entra r0=base r1=len r2=umbral; sale r3=cuenta de bytes
    # > umbral. Pisa r4,r5,r7. Preserva r0,r1,r2,r6.
    p = F()
    p.etiqueta("cuenta_mayores")
    p.const(3, 0).const(4, 0)
    p.etiqueta("lee").n("CMP", 4, 1).salto("JAE", "fin")
    p.n("MOV", 5, 0).n("ADD", 5, 4).n("LOAD8", 7, 5)
    p.n("CMP", 2, 7).salto("JAE", "salta")  # umbral >= byte: no cuenta
    p.const(7, 1).n("ADD", 3, 7)
    p.etiqueta("salta")
    p.const(7, 1).n("ADD", 4, 7).salto("JMP", "lee")
    p.etiqueta("fin").n("RET")
    return p


def mod_mezcla():
    # Depende de huella64>=1.2.0: entra r0=base r1=len; sale
    # r3=huella xor (suma * constante dorada), r6=suma.
    # Pisa r2,r4,r5,r7. Preserva r0 y r1.
    p = F()
    p.etiqueta("mezcla")
    p.llama_externo(0)  # huella64.huella
    p.const(7, 0x9E3779B97F4A7C15)
    p.n("MOV", 5, 6).n("MUL", 5, 7).n("XOR", 3, 5)
    p.n("RET")
    return p


def mod_suma_vec():
    # v34: entra r0=base r1=cuenta u64; sale r3=suma. Pisa
    # escalar r2,r4,r5,r7 y todo el archivo vectorial: 4
    # acumuladores ymm v0..v3 con ADDQM por bloques de 16,
    # bloque de 4 y resto escalar exactos, reduccion y
    # vzeroupper al salir, que pisa los 8 ymm/zmm.
    # Preserva r0,r1,r6.
    p = F()
    p.etiqueta("suma")
    p.const(3, 0).const(2, 0)
    for k in range(4):
        p.n("VEC", k, voidc.pack_vec_reg("ZERO", 0))
    p.etiqueta("bloque16")
    p.n("MOV", 4, 1).n("SUB", 4, 2)
    p.const(7, 16).n("CMP", 4, 7).salto("JB", "bloque4")
    for k in range(4):
        p.n("VEC", k, voidc.pack_vec_mem("ADDQM", 0, 2, 8, k * 32))
    p.const(7, 16).n("ADD", 2, 7).salto("JMP", "bloque16")
    p.etiqueta("bloque4")
    p.n("MOV", 4, 1).n("SUB", 4, 2)
    p.const(7, 4).n("CMP", 4, 7).salto("JB", "resto")
    p.n("VEC", 0, voidc.pack_vec_mem("ADDQM", 0, 2, 8, 0))
    p.const(7, 4).n("ADD", 2, 7).salto("JMP", "bloque4")
    p.etiqueta("resto").n("CMP", 2, 1).salto("JAE", "fin")
    p.n("LOAD64X", 5, voidc.pack_x(0, 2, 8, 0))
    p.n("ADD", 3, 5)
    p.const(7, 1).n("ADD", 2, 7).salto("JMP", "resto")
    p.etiqueta("fin")
    for k in (1, 2, 3):
        p.n("VEC", 0, voidc.pack_vec_reg("ADDQ", k))
    p.n("VEC", 4, voidc.pack_vec_reg("REDQ", 0))
    p.n("ADD", 3, 4)
    p.n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
    p.n("RET")
    return p


def _carga_desc(p, destino, desplazamiento):
    # r0 apunta al descriptor; r7 es scratch de direccion.
    p.const(7, desplazamiento).n("ADD", 7, 0)
    p.n("LOAD64", destino, 7)
    return p


def mod_matriz_vec():
    # v35: descriptor r0 = [A, B, C, m, stride] u64. A/B/C
    # son u32 con fila de stride celdas (stride multiplo de
    # 16, padding en cero); C se pone a cero y queda A*B.
    # Sale r3=suma de C. Pisa r1,r2,r4,r5,r6,r7 y todo el
    # archivo vectorial; preserva r0 pa' seguir componiendo.
    p = F()
    p.etiqueta("multiplica")
    # C = 0 por bloques de 16 u32.
    p.const(1, 0)
    _carga_desc(p, 4, 24)
    _carga_desc(p, 5, 32)
    p.n("MOV", 6, 4).n("MUL", 6, 5)
    _carga_desc(p, 2, 16)
    p.n("VEC", 0, voidc.pack_vec_reg("ZERO", 0))
    p.etiqueta("cero").n("CMP", 1, 6).salto("JAE", "i_ini")
    p.n("VEC", 0, voidc.pack_vec_mem("STORE", 2, 1, 4, 0))
    p.n("VEC", 0, voidc.pack_vec_mem("STORE", 2, 1, 4, 32))
    p.const(7, 16).n("ADD", 1, 7).salto("JMP", "cero")
    # i-k-j: fila C += broadcast(A[i,k]) * fila B[k], 16 u32
    # por vuelta (2 ymm). Los campos se releen del descriptor
    # pa' no gastar registros en punteros permanentes.
    p.etiqueta("i_ini").const(1, 0)
    p.etiqueta("i")
    _carga_desc(p, 7, 24).n("CMP", 1, 7).salto("JAE", "suma_ini")
    p.const(2, 0)
    p.etiqueta("k")
    _carga_desc(p, 7, 24).n("CMP", 2, 7).salto("JAE", "i_sig")
    _carga_desc(p, 7, 32)
    p.n("MOV", 6, 1).n("MUL", 6, 7).n("ADD", 6, 2)
    _carga_desc(p, 7, 0)
    p.n("LOAD64X", 6, voidc.pack_x(7, 6, 4, 0))
    p.const(7, 0xFFFFFFFF).n("AND", 6, 7)
    p.n("VEC", 1, voidc.pack_vec_reg("BCASTD", 6))
    _carga_desc(p, 7, 32)
    p.n("MOV", 4, 2).n("MUL", 4, 7)
    p.const(7, 4).n("MUL", 4, 7)
    _carga_desc(p, 7, 8).n("ADD", 4, 7)      # fila B[k]
    _carga_desc(p, 7, 32)
    p.n("MOV", 5, 1).n("MUL", 5, 7)
    p.const(7, 4).n("MUL", 5, 7)
    _carga_desc(p, 7, 16).n("ADD", 5, 7)     # fila C[i]
    p.const(3, 0)
    p.etiqueta("j")
    _carga_desc(p, 7, 32).n("CMP", 3, 7).salto("JAE", "k_sig")
    p.n("VEC", 2, voidc.pack_vec_mem("LOAD", 5, 3, 4, 0))
    p.n("VEC", 3, voidc.pack_vec_mem("LOAD", 4, 3, 4, 0))
    p.n("VEC", 3, voidc.pack_vec_reg("MULLD", 1))
    p.n("VEC", 2, voidc.pack_vec_reg("ADDD", 3))
    p.n("VEC", 2, voidc.pack_vec_mem("STORE", 5, 3, 4, 0))
    p.n("VEC", 4, voidc.pack_vec_mem("LOAD", 5, 3, 4, 32))
    p.n("VEC", 5, voidc.pack_vec_mem("LOAD", 4, 3, 4, 32))
    p.n("VEC", 5, voidc.pack_vec_reg("MULLD", 1))
    p.n("VEC", 4, voidc.pack_vec_reg("ADDD", 5))
    p.n("VEC", 4, voidc.pack_vec_mem("STORE", 5, 3, 4, 32))
    p.const(7, 16).n("ADD", 3, 7).salto("JMP", "j")
    p.etiqueta("k_sig")
    p.const(7, 1).n("ADD", 2, 7).salto("JMP", "k")
    p.etiqueta("i_sig")
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "i")
    # Suma de control de C completa, padding incluido.
    p.etiqueta("suma_ini").const(3, 0).const(1, 0)
    _carga_desc(p, 4, 24)
    _carga_desc(p, 5, 32)
    p.n("MOV", 6, 4).n("MUL", 6, 5)
    _carga_desc(p, 2, 16)
    p.etiqueta("suma").n("CMP", 1, 6).salto("JAE", "fin")
    p.n("LOAD64X", 7, voidc.pack_x(2, 1, 4, 0))
    p.const(4, 0xFFFFFFFF).n("AND", 7, 4).n("ADD", 3, 7)
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "suma")
    p.etiqueta("fin")
    p.n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
    p.n("RET")
    return p


HASH_MUL1 = 2654435761
HASH_XOR = 0x9E3779B9
HASH_MUL2 = 2246822519


def mod_hash_vec(simd=False, ancho=False, extraccion=False,
                 cubetas_ancho=False):
    # v35: descriptor r0 = [claves u32, cubetas u32, tabla
    # u64, n, cap, mascara] u64. cap potencia de dos y
    # mascara=cap-1; claves != 0; tabla en cero al insertar.
    # Entrada de tabla: clave | indice<<32 en un u64, asi
    # guardar no pisa la celda vecina. Tres exportas:
    # cubetas SIMD (mezcla u32x8 + resto escalar exacto),
    # inserta y busca por sondeo lineal sobre las cubetas.
    # v51 (simd=True, hash-vec 2.1.0): sondeo por bloques
    # de 4 entradas AVX2. Terminal = clave baja cero
    # (vacio) o igual a la buscada: (entrada^clave)&bajo
    # da diferencia d por dword y ((d-1)&~d&signo) marca
    # d==0 sin opcode de comparacion; vacio se marca igual
    # sobre la baja guardada. Bloque sin terminal
    # salta 4 y suma 4 colisiones/sondeos; con terminal
    # cae al escalar dentro del bloque, asi orden,
    # duplicados y cuenta quedan exactos. Solo bloque
    # sin envolver (cap-pos>=4); el resto escalar envuelve.
    # v52 (ancho=True, hash-vec 2.2.0): DETECTA al entrar
    # a inserta/busca y bandera en pila; racha larga usa
    # bloques de 8 entradas zmm si AVX-512 de verdad, o el
    # bloque AVX2 de 4 de v51 si no. Mismo terminal y
    # mismo desenrollado escalar exacto, ahora de 8 en la
    # ruta ancha; bloque que envuelve no se carga.
    # v54 (extraccion=True, hash-vec 2.3.0): el bloque
    # terminal ya no se desenrolla celda a celda. El
    # marcador de cada entrada es 0x80000000 en su dword
    # baja; ADDQ consigo mismo lo sube al bit 32 del
    # qword y MULLD (PMULLD por dword) contra pesos
    # 1/2/4/8 en la dword alta deja peso<<32 si la
    # entrada k es candidata; REDQ entrega mascara<<32
    # sin acarreo entre carriles.
    # Se salta directo a la primera candidata y solo esa
    # se verifica escalar (falso positivo posible: x=0
    # sin vacio ni match); si era falso, se avanza una y
    # se re-sondea. En bloque zmm de 8 se extrae la mitad
    # baja con ymm; si no trae candidata, la mitad alta
    # se procesa como bloque AVX2 de 4. Los pesos viven
    # en ymm7, armados al entrar usando los primeros
    # 32 B del descriptor como scratch restaurado byte a
    # byte (la guarda v48 ya exige descriptor escribible
    # pa' este contrato); el temporal del marcador pasa
    # de ymm7/zmm7 a ymm5/zmm5, libre tras calcular x.
    # La mascara de signo va por qword (0x80000000 con
    # dword alta cero), no por dword: asi el marcador no
    # trae signo en la dword alta y REDQ terminal suma
    # solo candidatas, sin depender de cancelacion par.
    # Si aun asi la mascara extraida sale cero en bloque
    # AVX2, se avanza el bloque entero y se re-sondea:
    # mascara cero es bloque sin candidata, nunca loop.
    # v55 (cubetas_ancho=True, hash-vec 2.4.0): cubetas
    # hace DETECTA al entrar; con AVX-512 real mezcla
    # 16 claves u32 por bloque zmm (MULLD/XOR/MULLD/AND
    # por dword) y el resto <16 cae al bloque AVX2 de 8
    # con las constantes bajas del broadcast zmm, luego
    # resto escalar. Sin AVX-512 no se ejecuta zmm: cae
    # directo a la ruta AVX2 de siempre. Mismo contrato.
    if ancho:
        simd = True

    def pesos():
        # ymm7 = pesos 1/2/4/8 en dword alta por entrada.
        # Guarda los
        # campos 0..3 del descriptor en pila, escribe los
        # pesos sobre ellos, carga y restaura exacto.
        for desp in (0, 8, 16, 24):
            _carga_desc(p, 2, desp)
            p.n("PUSH", 2)
        for k, peso in enumerate((1 << 32, 2 << 32, 4 << 32,
                                  8 << 32)):
            p.const(7, k * 8).n("ADD", 7, 0)
            p.const(2, peso).n("STORE64", 7, 2)
        p.const(2, 0)
        p.n("VEC", 7, voidc.pack_vec_mem("LOAD", 0, 2, 1, 0))
        for desp in (24, 16, 8, 0):
            p.n("POP", 2)
            p.const(7, desp).n("ADD", 7, 0)
            p.n("STORE64", 7, 2)

    def extrae(pref, cuenta, resume, ninguno):
        # Marcador en ymm6. Extrae mascara de candidatas,
        # salta a la primera y verifica solo esa escalar.
        # cuenta: registro de colisiones/sondeos (r3
        # inserta, r6 busca); posicion siempre r5, clave
        # r4. resume: etiqueta de re-sondeo tras falso
        # positivo. ninguno: mascara cero (mitad baja zmm
        # sin candidata, o bloque AVX2 sin candidata).
        p.etiqueta(f"{pref}_extrae")
        p.n("VEC", 6, voidc.pack_vec_reg("ADDQ", 6))
        p.n("VEC", 6, voidc.pack_vec_reg("MULLD", 7))
        p.n("VEC", 2, voidc.pack_vec_reg("REDQ", 6))
        p.const(7, 32).n("SHR", 2, 7)
        if cuenta == 6:
            # r6 es sondeos en busca y el test de mascara
            # lo usa de scratch: se guarda en pila.
            p.n("PUSH", 6)
        for k in range(4):
            p.n("MOV", 7, 2)
            p.const(6, 1 << k).n("AND", 7, 6)
            p.n("JNZ", 7, p.lab(f"{pref}_cand{k}"))
        if cuenta == 6:
            p.n("POP", 6)
        p.salto("JMP", ninguno)
        for k in range(4):
            p.etiqueta(f"{pref}_cand{k}")
            if cuenta == 6:
                p.n("POP", 6)
            if k:
                p.const(7, k).n("ADD", cuenta, 7).n("ADD", 5, 7)
            if cuenta == 3:      # inserta
                _carga_desc(p, 2, 16)
                p.n("LOAD64X", 6, voidc.pack_x(2, 5, 8, 0))
                p.n("JZ", 6, p.lab("ins_guarda"))
                p.n("MOV", 7, 6)
                p.const(6, 0xFFFFFFFF).n("AND", 7, 6)
                p.n("CMP", 7, 4)
                p.salto("JEQ", "ins_guarda")
            else:                # busca
                _carga_desc(p, 7, 16)
                p.n("LOAD64X", 2, voidc.pack_x(7, 5, 8, 0))
                p.n("JZ", 2, p.lab("bus_sig"))
                p.n("MOV", 7, 2)
                p.const(2, 0xFFFFFFFF).n("AND", 7, 2)
                p.n("CMP", 7, 4)
                p.salto("JEQ", "bus_valor")
            # Falso positivo: avanza una y re-sondea.
            p.const(7, 1).n("ADD", cuenta, 7).n("ADD", 5, 7)
            _carga_desc(p, 7, 40).n("AND", 5, 7)
            p.salto("JMP", resume)
    p = F()
    p.lab("cubetas")
    p.lab("inserta")
    p.lab("busca")
    p.etiqueta("cubetas")
    p.const(1, 0)
    if cubetas_ancho:
        p.n("ANCHO", 7, voidc.ANCHO_SUB["DETECTA"])
        p.n("JZ", 7, p.lab("cub_ymm"))
        p.const(6, HASH_MUL1)
        p.n("ANCHO", 1, voidc.pack_ancho_reg("BCASTD", 6))
        p.const(6, HASH_XOR)
        p.n("ANCHO", 2, voidc.pack_ancho_reg("BCASTD", 6))
        _carga_desc(p, 6, 40)
        p.n("ANCHO", 3, voidc.pack_ancho_reg("BCASTD", 6))
        p.const(6, HASH_MUL2)
        p.n("ANCHO", 4, voidc.pack_ancho_reg("BCASTD", 6))
        p.etiqueta("cub_bloque16")
        _carga_desc(p, 5, 24)
        p.n("MOV", 6, 5).n("SUB", 6, 1)
        p.const(7, 16).n("CMP", 6, 7).salto("JB", "cub_bloque")
        _carga_desc(p, 2, 0)
        p.n("ANCHO", 0, voidc.pack_ancho_mem("LOAD", 2, 1, 4, 0))
        p.n("ANCHO", 0, voidc.pack_ancho_reg("MULLD", 1))
        p.n("ANCHO", 0, voidc.pack_ancho_reg("XOR", 2))
        p.n("ANCHO", 0, voidc.pack_ancho_reg("MULLD", 4))
        p.n("ANCHO", 0, voidc.pack_ancho_reg("AND", 3))
        _carga_desc(p, 4, 8)
        p.n("ANCHO", 0, voidc.pack_ancho_mem("STORE", 4, 1, 4, 0))
        p.const(7, 16).n("ADD", 1, 7).salto("JMP", "cub_bloque16")
        p.etiqueta("cub_ymm")
    _carga_desc(p, 5, 24)
    p.const(7, 8).n("CMP", 5, 7).salto("JB", "cub_resto")
    p.const(6, HASH_MUL1)
    p.n("VEC", 1, voidc.pack_vec_reg("BCASTD", 6))
    p.const(6, HASH_XOR)
    p.n("VEC", 2, voidc.pack_vec_reg("BCASTD", 6))
    _carga_desc(p, 6, 40)
    p.n("VEC", 3, voidc.pack_vec_reg("BCASTD", 6))
    p.const(6, HASH_MUL2)
    p.n("VEC", 4, voidc.pack_vec_reg("BCASTD", 6))
    p.etiqueta("cub_bloque")
    _carga_desc(p, 5, 24)
    p.n("MOV", 6, 5).n("SUB", 6, 1)
    p.const(7, 8).n("CMP", 6, 7).salto("JB", "cub_resto")
    _carga_desc(p, 2, 0)
    p.n("VEC", 0, voidc.pack_vec_mem("LOAD", 2, 1, 4, 0))
    p.n("VEC", 0, voidc.pack_vec_reg("MULLD", 1))
    p.n("VEC", 0, voidc.pack_vec_reg("XOR", 2))
    p.n("VEC", 0, voidc.pack_vec_reg("MULLD", 4))
    p.n("VEC", 0, voidc.pack_vec_reg("AND", 3))
    _carga_desc(p, 4, 8)
    p.n("VEC", 0, voidc.pack_vec_mem("STORE", 4, 1, 4, 0))
    p.const(7, 8).n("ADD", 1, 7).salto("JMP", "cub_bloque")
    p.etiqueta("cub_resto")
    _carga_desc(p, 5, 24).n("CMP", 1, 5).salto("JAE", "cub_fin")
    _carga_desc(p, 2, 0)
    p.n("LOAD64X", 6, voidc.pack_x(2, 1, 4, 0))
    p.const(7, 0xFFFFFFFF).n("AND", 6, 7)
    p.const(7, HASH_MUL1).n("MUL", 6, 7)
    p.const(7, 0xFFFFFFFF).n("AND", 6, 7)
    p.const(7, HASH_XOR).n("XOR", 6, 7)
    p.const(7, HASH_MUL2).n("MUL", 6, 7)
    _carga_desc(p, 7, 40).n("AND", 6, 7)
    _carga_desc(p, 4, 8)
    p.n("STORE64X", 6, voidc.pack_x(4, 1, 4, 0))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "cub_resto")
    p.etiqueta("cub_fin").n("MOV", 3, 1)
    p.n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
    p.n("RET")

    p.etiqueta("inserta")
    if ancho:
        p.n("ANCHO", 7, voidc.ANCHO_SUB["DETECTA"])
        p.n("PUSH", 7)
        p.n("JZ", 7, p.lab("ins_const_ymm"))
        p.const(7, 0xFFFFFFFF)
        p.n("ANCHO", 2, voidc.pack_ancho_reg("BCASTD", 7))
        p.const(7, -1)
        p.n("ANCHO", 3, voidc.pack_ancho_reg("BCASTQ", 7))
        p.const(7, 0x80000000)
        p.n("ANCHO", 4, voidc.pack_ancho_reg(
            "BCASTQ" if extraccion else "BCASTD", 7))
        p.salto("JMP", "ins_const_fin")
        p.etiqueta("ins_const_ymm")
    if simd:
        p.const(7, 0xFFFFFFFF)
        p.n("VEC", 2, voidc.pack_vec_reg("BCASTD", 7))
        p.const(7, -1)
        p.n("VEC", 3, voidc.pack_vec_reg("BCASTQ", 7))
        p.const(7, 0x80000000)
        p.n("VEC", 4, voidc.pack_vec_reg(
            "BCASTQ" if extraccion else "BCASTD", 7))
    if ancho:
        p.etiqueta("ins_const_fin")
    if extraccion:
        pesos()
    p.const(1, 0).const(3, 0)
    p.etiqueta("ins")
    _carga_desc(p, 7, 24).n("CMP", 1, 7).salto("JAE", "ins_fin")
    _carga_desc(p, 2, 0)
    p.n("LOAD64X", 4, voidc.pack_x(2, 1, 4, 0))
    p.const(7, 0xFFFFFFFF).n("AND", 4, 7)
    _carga_desc(p, 2, 8)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 4, 0))
    p.const(7, 0xFFFFFFFF).n("AND", 5, 7)
    if simd:
        p.n("VEC", 1, voidc.pack_vec_reg("BCASTD", 4))
    p.etiqueta("ins_sondeo")
    if simd:
        # Adaptativo: primeros 4 sondeos escalares (la
        # mayoria termina ahi); bloques solo en rachas largas.
        p.salto("JMP", "ins_iesc0")
        if ancho:
            p.etiqueta("ins_despacha")
            p.n("POP", 2).n("PUSH", 2)
            p.n("JZ", 2, p.lab("ins_bloque"))
            p.n("ANCHO", 1, voidc.pack_ancho_reg("BCASTD", 4))
            p.salto("JMP", "ins_bloque8")
        p.etiqueta("ins_bloque")
        _carga_desc(p, 7, 32).n("MOV", 2, 7).n("SUB", 2, 5)
        p.const(7, 4).n("CMP", 2, 7).salto("JB", "ins_esc")
        _carga_desc(p, 2, 16)
        p.n("VEC", 0, voidc.pack_vec_mem("LOAD", 2, 5, 8, 0))
        p.n("VEC", 5, voidc.pack_vec_reg("MOV", 0))
        p.n("VEC", 5, voidc.pack_vec_reg("AND", 2))
        p.n("VEC", 0, voidc.pack_vec_reg("XOR", 1))
        p.n("VEC", 0, voidc.pack_vec_reg("AND", 2))
        # terminal: baja guardada cero (vacio) o diferencia
        # cero (match) => guardada&diferencia cero. Puede
        # dar falso positivo si los bits no se tocan; el
        # escalar dentro del bloque verifica exacto.
        p.n("VEC", 0, voidc.pack_vec_reg("AND", 5))
        p.n("VEC", 6, voidc.pack_vec_reg("MOV", 0))
        p.n("VEC", 6, voidc.pack_vec_reg("ADDD", 2))
        temp = 5 if extraccion else 7
        p.n("VEC", temp, voidc.pack_vec_reg("MOV", 0))
        p.n("VEC", temp, voidc.pack_vec_reg("XOR", 3))
        p.n("VEC", 6, voidc.pack_vec_reg("AND", temp))
        p.n("VEC", 6, voidc.pack_vec_reg("AND", 4))
        p.n("VEC", 2, voidc.pack_vec_reg("REDQ", 6))
        p.n("JNZ", 2, p.lab("ins_extrae" if extraccion
                            else "ins_besc0"))
        p.const(7, 4).n("ADD", 3, 7).n("ADD", 5, 7)
        _carga_desc(p, 7, 40).n("AND", 5, 7)
        p.salto("JMP", "ins_bloque")
        p.etiqueta("ins_esc")
    _carga_desc(p, 2, 16)
    p.n("LOAD64X", 6, voidc.pack_x(2, 5, 8, 0))
    p.n("JZ", 6, p.lab("ins_guarda"))
    p.n("MOV", 7, 6)
    p.const(6, 0xFFFFFFFF).n("AND", 7, 6).n("CMP", 7, 4)
    p.salto("JEQ", "ins_guarda")
    p.const(7, 1).n("ADD", 3, 7).n("ADD", 5, 7)
    _carga_desc(p, 7, 40).n("AND", 5, 7)
    p.salto("JMP", "ins_bloque" if simd else "ins_sondeo")
    if simd and extraccion:
        p.etiqueta("ins_sin_cand")
        p.const(7, 4).n("ADD", 3, 7).n("ADD", 5, 7)
        _carga_desc(p, 7, 40).n("AND", 5, 7)
        p.salto("JMP", "ins_bloque")
        extrae("ins", 3,
               "ins_despacha" if ancho else "ins_bloque",
               "ins_sin_cand")
    elif simd:
        # Bloque terminal: desenrolla sus 4 celdas sin
        # re-entrar a SIMD por cada paso escalar.
        for k in range(4):
            p.etiqueta(f"ins_besc{k}")
            _carga_desc(p, 2, 16)
            p.n("LOAD64X", 6, voidc.pack_x(2, 5, 8, 0))
            p.n("JZ", 6, p.lab("ins_guarda"))
            p.n("MOV", 7, 6)
            p.const(6, 0xFFFFFFFF).n("AND", 7, 6).n("CMP", 7, 4)
            p.salto("JEQ", "ins_guarda")
            p.const(7, 1).n("ADD", 3, 7).n("ADD", 5, 7)
            if k == 3:
                _carga_desc(p, 7, 40).n("AND", 5, 7)
                p.salto("JMP", "ins_bloque")
    if ancho:
        # Bloque AVX-512 de 8 entradas: mismo terminal
        # guardada&diferencia cero por dword; REDQ suma
        # marcadores, no cancela. Sin terminal salta 8.
        p.etiqueta("ins_bloque8")
        _carga_desc(p, 7, 32).n("MOV", 2, 7).n("SUB", 2, 5)
        p.const(7, 8).n("CMP", 2, 7).salto("JB", "ins_esc8")
        _carga_desc(p, 2, 16)
        p.n("ANCHO", 0, voidc.pack_ancho_mem("LOAD", 2, 5, 8, 0))
        p.n("ANCHO", 5, voidc.pack_ancho_reg("MOV", 0))
        p.n("ANCHO", 5, voidc.pack_ancho_reg("AND", 2))
        p.n("ANCHO", 0, voidc.pack_ancho_reg("XOR", 1))
        p.n("ANCHO", 0, voidc.pack_ancho_reg("AND", 2))
        p.n("ANCHO", 0, voidc.pack_ancho_reg("AND", 5))
        p.n("ANCHO", 6, voidc.pack_ancho_reg("MOV", 0))
        p.n("ANCHO", 6, voidc.pack_ancho_reg("ADDD", 2))
        temp = 5 if extraccion else 7
        p.n("ANCHO", temp, voidc.pack_ancho_reg("MOV", 0))
        p.n("ANCHO", temp, voidc.pack_ancho_reg("XOR", 3))
        p.n("ANCHO", 6, voidc.pack_ancho_reg("AND", temp))
        p.n("ANCHO", 6, voidc.pack_ancho_reg("AND", 4))
        p.n("ANCHO", 2, voidc.pack_ancho_reg("REDQ", 6))
        p.n("JNZ", 2, p.lab("ins8_extrae" if extraccion
                            else "ins_besc8_0"))
        p.const(7, 8).n("ADD", 3, 7).n("ADD", 5, 7)
        _carga_desc(p, 7, 40).n("AND", 5, 7)
        p.salto("JMP", "ins_bloque8")
        p.etiqueta("ins_esc8")
        _carga_desc(p, 2, 16)
        p.n("LOAD64X", 6, voidc.pack_x(2, 5, 8, 0))
        p.n("JZ", 6, p.lab("ins_guarda"))
        p.n("MOV", 7, 6)
        p.const(6, 0xFFFFFFFF).n("AND", 7, 6).n("CMP", 7, 4)
        p.salto("JEQ", "ins_guarda")
        p.const(7, 1).n("ADD", 3, 7).n("ADD", 5, 7)
        _carga_desc(p, 7, 40).n("AND", 5, 7)
        p.salto("JMP", "ins_bloque8")
        if extraccion:
            # Mitad baja zmm en ymm6; si no trae candidata,
            # avanza 4 y la mitad alta se procesa como
            # bloque AVX2 (clave/constantes bajas calzan).
            p.etiqueta("ins8_sin_baja")
            p.const(7, 4).n("ADD", 3, 7).n("ADD", 5, 7)
            p.salto("JMP", "ins_bloque")
            extrae("ins8", 3, "ins_despacha", "ins8_sin_baja")
        else:
            for k in range(8):
                p.etiqueta(f"ins_besc8_{k}")
                _carga_desc(p, 2, 16)
                p.n("LOAD64X", 6, voidc.pack_x(2, 5, 8, 0))
                p.n("JZ", 6, p.lab("ins_guarda"))
                p.n("MOV", 7, 6)
                p.const(6, 0xFFFFFFFF).n("AND", 7, 6)
                p.n("CMP", 7, 4)
                p.salto("JEQ", "ins_guarda")
                p.const(7, 1).n("ADD", 3, 7).n("ADD", 5, 7)
                if k == 7:
                    _carga_desc(p, 7, 40).n("AND", 5, 7)
                    p.salto("JMP", "ins_bloque8")
    if simd:
        # Primeros 4 sondeos escalares desenrollados, con
        # envoltura; solo una racha larga paga SIMD.
        for k in range(4):
            p.etiqueta(f"ins_iesc{k}")
            _carga_desc(p, 2, 16)
            p.n("LOAD64X", 6, voidc.pack_x(2, 5, 8, 0))
            p.n("JZ", 6, p.lab("ins_guarda"))
            p.n("MOV", 7, 6)
            p.const(6, 0xFFFFFFFF).n("AND", 7, 6).n("CMP", 7, 4)
            p.salto("JEQ", "ins_guarda")
            p.const(7, 1).n("ADD", 3, 7).n("ADD", 5, 7)
            _carga_desc(p, 7, 40).n("AND", 5, 7)
            if k == 3:
                p.salto("JMP", "ins_despacha" if ancho
                        else "ins_bloque")
    p.etiqueta("ins_guarda")
    p.n("MOV", 6, 1)
    p.const(7, 32).n("SHL", 6, 7).n("OR", 6, 4)
    _carga_desc(p, 2, 16)
    p.n("STORE64X", 6, voidc.pack_x(2, 5, 8, 0))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "ins")
    p.etiqueta("ins_fin")
    if ancho:
        p.n("POP", 7)
    if simd:
        p.n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
    p.n("RET")

    p.etiqueta("busca")
    if ancho:
        p.n("ANCHO", 7, voidc.ANCHO_SUB["DETECTA"])
        p.n("PUSH", 7)
        p.n("JZ", 7, p.lab("bus_const_ymm"))
        p.const(7, 0xFFFFFFFF)
        p.n("ANCHO", 2, voidc.pack_ancho_reg("BCASTD", 7))
        p.const(7, -1)
        p.n("ANCHO", 3, voidc.pack_ancho_reg("BCASTQ", 7))
        p.const(7, 0x80000000)
        p.n("ANCHO", 4, voidc.pack_ancho_reg(
            "BCASTQ" if extraccion else "BCASTD", 7))
        p.salto("JMP", "bus_const_fin")
        p.etiqueta("bus_const_ymm")
    if simd:
        p.const(7, 0xFFFFFFFF)
        p.n("VEC", 2, voidc.pack_vec_reg("BCASTD", 7))
        p.const(7, -1)
        p.n("VEC", 3, voidc.pack_vec_reg("BCASTQ", 7))
        p.const(7, 0x80000000)
        p.n("VEC", 4, voidc.pack_vec_reg(
            "BCASTQ" if extraccion else "BCASTD", 7))
    if ancho:
        p.etiqueta("bus_const_fin")
    if extraccion:
        pesos()
    p.const(1, 0).const(3, 0).const(6, 0)
    p.etiqueta("bus")
    _carga_desc(p, 7, 24).n("CMP", 1, 7).salto("JAE", "bus_fin")
    _carga_desc(p, 2, 0)
    p.n("LOAD64X", 4, voidc.pack_x(2, 1, 4, 0))
    p.const(7, 0xFFFFFFFF).n("AND", 4, 7)
    _carga_desc(p, 2, 8)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 4, 0))
    p.const(7, 0xFFFFFFFF).n("AND", 5, 7)
    if simd:
        p.n("VEC", 1, voidc.pack_vec_reg("BCASTD", 4))
    p.etiqueta("bus_sondeo")
    if simd:
        # Adaptativo: primeros 4 sondeos escalares (la
        # mayoria termina ahi); bloques solo en rachas largas.
        p.salto("JMP", "bus_iesc0")
        if ancho:
            p.etiqueta("bus_despacha")
            p.n("POP", 2).n("PUSH", 2)
            p.n("JZ", 2, p.lab("bus_bloque"))
            p.n("ANCHO", 1, voidc.pack_ancho_reg("BCASTD", 4))
            p.salto("JMP", "bus_bloque8")
        p.etiqueta("bus_bloque")
        _carga_desc(p, 7, 32).n("MOV", 2, 7).n("SUB", 2, 5)
        p.const(7, 4).n("CMP", 2, 7).salto("JB", "bus_esc")
        _carga_desc(p, 2, 16)
        p.n("VEC", 0, voidc.pack_vec_mem("LOAD", 2, 5, 8, 0))
        p.n("VEC", 5, voidc.pack_vec_reg("MOV", 0))
        p.n("VEC", 5, voidc.pack_vec_reg("AND", 2))
        p.n("VEC", 0, voidc.pack_vec_reg("XOR", 1))
        p.n("VEC", 0, voidc.pack_vec_reg("AND", 2))
        # terminal: baja guardada cero (vacio) o diferencia
        # cero (match) => guardada&diferencia cero. Puede
        # dar falso positivo si los bits no se tocan; el
        # escalar dentro del bloque verifica exacto.
        p.n("VEC", 0, voidc.pack_vec_reg("AND", 5))
        p.n("VEC", 6, voidc.pack_vec_reg("MOV", 0))
        p.n("VEC", 6, voidc.pack_vec_reg("ADDD", 2))
        temp = 5 if extraccion else 7
        p.n("VEC", temp, voidc.pack_vec_reg("MOV", 0))
        p.n("VEC", temp, voidc.pack_vec_reg("XOR", 3))
        p.n("VEC", 6, voidc.pack_vec_reg("AND", temp))
        p.n("VEC", 6, voidc.pack_vec_reg("AND", 4))
        p.n("VEC", 2, voidc.pack_vec_reg("REDQ", 6))
        p.n("JNZ", 2, p.lab("bus_extrae" if extraccion
                            else "bus_besc0"))
        p.const(7, 4).n("ADD", 6, 7).n("ADD", 5, 7)
        _carga_desc(p, 7, 40).n("AND", 5, 7)
        p.salto("JMP", "bus_bloque")
        p.etiqueta("bus_esc")
    _carga_desc(p, 7, 16)
    p.n("LOAD64X", 2, voidc.pack_x(7, 5, 8, 0))
    p.n("JZ", 2, p.lab("bus_sig"))
    p.n("MOV", 7, 2)
    p.const(2, 0xFFFFFFFF)
    # Ojo: r2 guarda la entrada; la mascara va en r2 tras
    # copiarla a r7 y el valor se relee de la tabla abajo.
    p.n("AND", 7, 2).n("CMP", 7, 4)
    p.salto("JEQ", "bus_valor")
    p.const(7, 1).n("ADD", 6, 7).n("ADD", 5, 7)
    _carga_desc(p, 7, 40).n("AND", 5, 7)
    p.salto("JMP", "bus_bloque" if simd else "bus_sondeo")
    if simd and extraccion:
        p.etiqueta("bus_sin_cand")
        p.const(7, 4).n("ADD", 6, 7).n("ADD", 5, 7)
        _carga_desc(p, 7, 40).n("AND", 5, 7)
        p.salto("JMP", "bus_bloque")
        extrae("bus", 6,
               "bus_despacha" if ancho else "bus_bloque",
               "bus_sin_cand")
    elif simd:
        for k in range(4):
            p.etiqueta(f"bus_besc{k}")
            _carga_desc(p, 7, 16)
            p.n("LOAD64X", 2, voidc.pack_x(7, 5, 8, 0))
            p.n("JZ", 2, p.lab("bus_sig"))
            p.n("MOV", 7, 2)
            p.const(2, 0xFFFFFFFF).n("AND", 7, 2).n("CMP", 7, 4)
            p.salto("JEQ", "bus_valor")
            p.const(7, 1).n("ADD", 6, 7).n("ADD", 5, 7)
            if k == 3:
                _carga_desc(p, 7, 40).n("AND", 5, 7)
                p.salto("JMP", "bus_bloque")
    if ancho:
        # Bloque AVX-512 de 8 entradas: mismo terminal
        # guardada&diferencia cero por dword; REDQ suma
        # marcadores, no cancela. Sin terminal salta 8.
        p.etiqueta("bus_bloque8")
        _carga_desc(p, 7, 32).n("MOV", 2, 7).n("SUB", 2, 5)
        p.const(7, 8).n("CMP", 2, 7).salto("JB", "bus_esc8")
        _carga_desc(p, 2, 16)
        p.n("ANCHO", 0, voidc.pack_ancho_mem("LOAD", 2, 5, 8, 0))
        p.n("ANCHO", 5, voidc.pack_ancho_reg("MOV", 0))
        p.n("ANCHO", 5, voidc.pack_ancho_reg("AND", 2))
        p.n("ANCHO", 0, voidc.pack_ancho_reg("XOR", 1))
        p.n("ANCHO", 0, voidc.pack_ancho_reg("AND", 2))
        p.n("ANCHO", 0, voidc.pack_ancho_reg("AND", 5))
        p.n("ANCHO", 6, voidc.pack_ancho_reg("MOV", 0))
        p.n("ANCHO", 6, voidc.pack_ancho_reg("ADDD", 2))
        temp = 5 if extraccion else 7
        p.n("ANCHO", temp, voidc.pack_ancho_reg("MOV", 0))
        p.n("ANCHO", temp, voidc.pack_ancho_reg("XOR", 3))
        p.n("ANCHO", 6, voidc.pack_ancho_reg("AND", temp))
        p.n("ANCHO", 6, voidc.pack_ancho_reg("AND", 4))
        p.n("ANCHO", 2, voidc.pack_ancho_reg("REDQ", 6))
        p.n("JNZ", 2, p.lab("bus8_extrae" if extraccion
                            else "bus_besc8_0"))
        p.const(7, 8).n("ADD", 6, 7).n("ADD", 5, 7)
        _carga_desc(p, 7, 40).n("AND", 5, 7)
        p.salto("JMP", "bus_bloque8")
        p.etiqueta("bus_esc8")
        _carga_desc(p, 7, 16)
        p.n("LOAD64X", 2, voidc.pack_x(7, 5, 8, 0))
        p.n("JZ", 2, p.lab("bus_sig"))
        p.n("MOV", 7, 2)
        p.const(2, 0xFFFFFFFF).n("AND", 7, 2).n("CMP", 7, 4)
        p.salto("JEQ", "bus_valor")
        p.const(7, 1).n("ADD", 6, 7).n("ADD", 5, 7)
        _carga_desc(p, 7, 40).n("AND", 5, 7)
        p.salto("JMP", "bus_bloque8")
        if extraccion:
            p.etiqueta("bus8_sin_baja")
            p.const(7, 4).n("ADD", 6, 7).n("ADD", 5, 7)
            p.salto("JMP", "bus_bloque")
            extrae("bus8", 6, "bus_despacha", "bus8_sin_baja")
        else:
            for k in range(8):
                p.etiqueta(f"bus_besc8_{k}")
                _carga_desc(p, 7, 16)
                p.n("LOAD64X", 2, voidc.pack_x(7, 5, 8, 0))
                p.n("JZ", 2, p.lab("bus_sig"))
                p.n("MOV", 7, 2)
                p.const(2, 0xFFFFFFFF).n("AND", 7, 2)
                p.n("CMP", 7, 4)
                p.salto("JEQ", "bus_valor")
                p.const(7, 1).n("ADD", 6, 7).n("ADD", 5, 7)
                if k == 7:
                    _carga_desc(p, 7, 40).n("AND", 5, 7)
                    p.salto("JMP", "bus_bloque8")
    if simd:
        for k in range(4):
            p.etiqueta(f"bus_iesc{k}")
            _carga_desc(p, 7, 16)
            p.n("LOAD64X", 2, voidc.pack_x(7, 5, 8, 0))
            p.n("JZ", 2, p.lab("bus_sig"))
            p.n("MOV", 7, 2)
            p.const(2, 0xFFFFFFFF).n("AND", 7, 2).n("CMP", 7, 4)
            p.salto("JEQ", "bus_valor")
            p.const(7, 1).n("ADD", 6, 7).n("ADD", 5, 7)
            _carga_desc(p, 7, 40).n("AND", 5, 7)
            if k == 3:
                p.salto("JMP", "bus_despacha" if ancho
                        else "bus_bloque")
    p.etiqueta("bus_valor")
    _carga_desc(p, 7, 16)
    p.n("LOAD64X", 2, voidc.pack_x(7, 5, 8, 0))
    p.const(7, 32).n("SHR", 2, 7).n("CMP", 2, 1)
    p.salto("JNE", "bus_sig")
    p.const(7, 1).n("ADD", 3, 7)
    p.etiqueta("bus_sig")
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "bus")
    p.etiqueta("bus_fin")
    if ancho:
        p.n("POP", 7)
    if simd:
        p.n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
    p.n("RET")
    return p


def mod_ordena_radix():
    # v36: descriptor r0 = [A, B, conteos, n] u64. A/B son
    # celdas u64 con valores u32; conteos tiene 65536 celdas
    # u64. Radix estable de 2 pasadas de 16 bits: A queda
    # ordenado ascendente. Sale r3=suma ponderada (i+1)*A[i]
    # y r6=xor de A, huella de orden pa' verificar sin
    # imprimir el arreglo. Pisa r1,r2,r4,r5,r7; preserva r0.
    p = F()
    p.etiqueta("ordena")

    def pasada(src_off, dst_off, shift, pre):
        p.const(1, 0)
        p.etiqueta(pre + "zero")
        p.const(7, 65536).n("CMP", 1, 7)
        p.salto("JAE", pre + "cuenta_ini")
        _carga_desc(p, 2, 16)
        p.const(7, 0)
        p.n("STORE64X", 7, voidc.pack_x(2, 1, 8, 0))
        p.const(7, 1).n("ADD", 1, 7).salto("JMP", pre + "zero")
        p.etiqueta(pre + "cuenta_ini").const(1, 0)
        p.etiqueta(pre + "cuenta")
        _carga_desc(p, 7, 24).n("CMP", 1, 7)
        p.salto("JAE", pre + "pref_ini")
        _carga_desc(p, 4, src_off)
        p.n("LOAD64X", 2, voidc.pack_x(4, 1, 8, 0))
        p.n("MOV", 3, 2)
        if shift:
            p.const(7, shift).n("SHR", 3, 7)
        p.const(7, 65535).n("AND", 3, 7)
        _carga_desc(p, 5, 16)
        p.n("LOAD64X", 6, voidc.pack_x(5, 3, 8, 0))
        p.const(7, 1).n("ADD", 6, 7)
        p.n("STORE64X", 6, voidc.pack_x(5, 3, 8, 0))
        p.const(7, 1).n("ADD", 1, 7).salto("JMP", pre + "cuenta")
        p.etiqueta(pre + "pref_ini").const(1, 0).const(2, 0)
        p.etiqueta(pre + "pref")
        p.const(7, 65536).n("CMP", 1, 7)
        p.salto("JAE", pre + "scatter_ini")
        _carga_desc(p, 5, 16)
        p.n("LOAD64X", 6, voidc.pack_x(5, 1, 8, 0))
        p.n("STORE64X", 2, voidc.pack_x(5, 1, 8, 0))
        p.n("ADD", 2, 6)
        p.const(7, 1).n("ADD", 1, 7).salto("JMP", pre + "pref")
        p.etiqueta(pre + "scatter_ini").const(1, 0)
        p.etiqueta(pre + "scatter")
        _carga_desc(p, 7, 24).n("CMP", 1, 7)
        p.salto("JAE", pre + "fin")
        _carga_desc(p, 4, src_off)
        p.n("LOAD64X", 4, voidc.pack_x(4, 1, 8, 0))
        p.n("MOV", 3, 4)
        if shift:
            p.const(7, shift).n("SHR", 3, 7)
        p.const(7, 65535).n("AND", 3, 7)
        _carga_desc(p, 6, 16)
        p.n("LOAD64X", 2, voidc.pack_x(6, 3, 8, 0))
        _carga_desc(p, 5, dst_off)
        p.n("STORE64X", 4, voidc.pack_x(5, 2, 8, 0))
        p.const(7, 1).n("ADD", 2, 7)
        p.n("STORE64X", 2, voidc.pack_x(6, 3, 8, 0))
        p.const(7, 1).n("ADD", 1, 7).salto("JMP", pre + "scatter")
        p.etiqueta(pre + "fin")

    pasada(0, 8, 0, "p0_")
    pasada(8, 0, 16, "p1_")
    p.const(3, 0).const(6, 0).const(1, 0)
    p.etiqueta("huella")
    _carga_desc(p, 7, 24).n("CMP", 1, 7).salto("JAE", "fin")
    _carga_desc(p, 4, 0)
    p.n("LOAD64X", 2, voidc.pack_x(4, 1, 8, 0))
    p.const(7, 0xFFFFFFFF).n("AND", 2, 7)
    p.n("MOV", 5, 1)
    p.const(7, 1).n("ADD", 5, 7).n("MUL", 5, 2)
    p.n("ADD", 3, 5).n("XOR", 6, 2)
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "huella")
    p.etiqueta("fin").n("RET")
    return p


def mod_suma_ancha():
    # v36: descriptor r0 = [base, n, reps] u64. Suma n u64
    # reps veces con despacho dentro del modulo: DETECTA
    # elige 8 acumuladores zmm por bloques de 64 o fallback
    # 8 ymm por bloques de 32, resto escalar exacto en ambas
    # rutas. Sale r3=suma y r6=bandera AVX-512 (1/0), asi la
    # ruta tomada se prueba. Pisa r1,r2,r4,r5,r7 y todo el
    # archivo vectorial; preserva r0.
    p = F()
    p.etiqueta("suma")
    p.const(3, 0).const(4, 0)
    p.n("ANCHO", 6, voidc.ANCHO_SUB["DETECTA"])
    p.n("JZ", 6, p.lab("vec_rep"))
    p.etiqueta("ancho_rep")
    _carga_desc(p, 7, 16).n("CMP", 4, 7).salto("JAE", "fin")
    for k in range(8):
        p.n("ANCHO", k, voidc.pack_ancho_reg("ZERO", 0))
    p.const(5, 0)
    p.etiqueta("ancho_bloque")
    _carga_desc(p, 2, 8)
    p.n("MOV", 7, 2).n("SUB", 7, 5)
    p.const(2, 64).n("CMP", 7, 2).salto("JB", "ancho_resto")
    _carga_desc(p, 1, 0)
    for k in range(8):
        p.n("ANCHO", k,
            voidc.pack_ancho_mem("ADDQM", 1, 5, 8, k * 64))
    p.const(7, 64).n("ADD", 5, 7).salto("JMP", "ancho_bloque")
    p.etiqueta("ancho_resto")
    for k in range(1, 8):
        p.n("ANCHO", 0, voidc.pack_ancho_reg("ADDQ", k))
    p.n("ANCHO", 7, voidc.pack_ancho_reg("REDQ", 0))
    p.n("ADD", 3, 7)
    p.etiqueta("ancho_resto_l")
    _carga_desc(p, 2, 8).n("CMP", 5, 2)
    p.salto("JAE", "ancho_sig")
    _carga_desc(p, 1, 0)
    p.n("LOAD64X", 7, voidc.pack_x(1, 5, 8, 0))
    p.n("ADD", 3, 7)
    p.const(7, 1).n("ADD", 5, 7).salto("JMP", "ancho_resto_l")
    p.etiqueta("ancho_sig")
    p.const(7, 1).n("ADD", 4, 7).salto("JMP", "ancho_rep")
    p.etiqueta("vec_rep")
    _carga_desc(p, 7, 16).n("CMP", 4, 7).salto("JAE", "fin")
    for k in range(8):
        p.n("VEC", k, voidc.pack_vec_reg("ZERO", 0))
    p.const(5, 0)
    p.etiqueta("vec_bloque")
    _carga_desc(p, 2, 8)
    p.n("MOV", 7, 2).n("SUB", 7, 5)
    p.const(2, 32).n("CMP", 7, 2).salto("JB", "vec_resto")
    _carga_desc(p, 1, 0)
    for k in range(8):
        p.n("VEC", k,
            voidc.pack_vec_mem("ADDQM", 1, 5, 8, k * 32))
    p.const(7, 32).n("ADD", 5, 7).salto("JMP", "vec_bloque")
    p.etiqueta("vec_resto")
    for k in range(1, 8):
        p.n("VEC", 0, voidc.pack_vec_reg("ADDQ", k))
    p.n("VEC", 7, voidc.pack_vec_reg("REDQ", 0))
    p.n("ADD", 3, 7)
    p.etiqueta("vec_resto_l")
    _carga_desc(p, 2, 8).n("CMP", 5, 2)
    p.salto("JAE", "vec_sig")
    _carga_desc(p, 1, 0)
    p.n("LOAD64X", 7, voidc.pack_x(1, 5, 8, 0))
    p.n("ADD", 3, 7)
    p.const(7, 1).n("ADD", 5, 7).salto("JMP", "vec_resto_l")
    p.etiqueta("vec_sig")
    p.const(7, 1).n("ADD", 4, 7).salto("JMP", "vec_rep")
    p.etiqueta("fin")
    p.n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
    p.n("RET")
    return p


def mod_filtro_columna():
    # v37: descriptor r0 = [ids, riesgo, activo, salida,
    # mascara, n, umbral] u64. Columnas ids/riesgo/activo/
    # salida/mascara son u64; riesgo 0..100, activo 0/1 y
    # umbral 0..100. Filtra activo==0 y riesgo>umbral y
    # compacta ids en orden de entrada. SIMD AVX2 por
    # bloques de 16: mascara qword = ~(riesgo-(umbral+1)) &
    # (activo-1), con signo 1 solo si pasa; luego compacta
    # ese bloque antes del siguiente. Resto escalar exacto.
    # Sale r3=cuenta y r6=suma de ids. Pisa r1,r2,r4,r5,r7
    # y todo el archivo vectorial; preserva r0.
    p = F()
    p.etiqueta("filtra")
    p.const(1, 0).const(3, 0).const(6, 0)
    p.const(7, MASCARA)
    p.n("VEC", 4, voidc.pack_vec_reg("BCASTQ", 7))
    _carga_desc(p, 7, 48)
    p.const(5, 1).n("ADD", 7, 5)
    p.n("VEC", 5, voidc.pack_vec_reg("BCASTQ", 7))
    p.const(7, 1)
    p.n("VEC", 6, voidc.pack_vec_reg("BCASTQ", 7))
    p.etiqueta("bloque")
    _carga_desc(p, 7, 40)
    p.n("MOV", 2, 7).n("SUB", 2, 1)
    p.const(7, 16).n("CMP", 2, 7).salto("JB", "resto")
    _carga_desc(p, 2, 8)
    for k in range(4):
        p.n("VEC", k,
            voidc.pack_vec_mem("LOAD", 2, 1, 8, k * 32))
        p.n("VEC", k, voidc.pack_vec_reg("SUBQ", 5))
        p.n("VEC", k, voidc.pack_vec_reg("XOR", 4))
    _carga_desc(p, 2, 16)
    for k in range(4):
        p.n("VEC", 7,
            voidc.pack_vec_mem("LOAD", 2, 1, 8, k * 32))
        p.n("VEC", 7, voidc.pack_vec_reg("SUBQ", 6))
        p.n("VEC", k, voidc.pack_vec_reg("AND", 7))
    _carga_desc(p, 2, 32)
    for k in range(4):
        p.n("VEC", k,
            voidc.pack_vec_mem("STORE", 2, 1, 8, k * 32))
    p.n("MOV", 2, 1)
    p.etiqueta("compacta")
    p.n("MOV", 4, 1)
    p.const(7, 16).n("ADD", 4, 7).n("CMP", 2, 4)
    p.salto("JAE", "bloque_sig")
    _carga_desc(p, 4, 32)
    p.n("LOAD64X", 5, voidc.pack_x(4, 2, 8, 0))
    p.const(7, 63).n("SHR", 5, 7)
    p.n("JZ", 5, p.lab("compacta_sig"))
    _carga_desc(p, 4, 0)
    p.n("LOAD64X", 5, voidc.pack_x(4, 2, 8, 0))
    _carga_desc(p, 4, 24)
    p.n("STORE64X", 5, voidc.pack_x(4, 3, 8, 0))
    p.n("ADD", 6, 5)
    p.const(7, 1).n("ADD", 3, 7)
    p.etiqueta("compacta_sig")
    p.const(7, 1).n("ADD", 2, 7).salto("JMP", "compacta")
    p.etiqueta("bloque_sig")
    p.n("MOV", 1, 2).salto("JMP", "bloque")
    p.etiqueta("resto")
    _carga_desc(p, 7, 40).n("CMP", 1, 7)
    p.salto("JAE", "fin")
    _carga_desc(p, 2, 16)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0))
    p.n("JNZ", 5, p.lab("resto_sig"))
    _carga_desc(p, 2, 8)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0))
    _carga_desc(p, 7, 48).n("CMP", 7, 5)
    p.salto("JAE", "resto_sig")
    _carga_desc(p, 2, 0)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0))
    _carga_desc(p, 2, 24)
    p.n("STORE64X", 5, voidc.pack_x(2, 3, 8, 0))
    p.n("ADD", 6, 5)
    p.const(7, 1).n("ADD", 3, 7)
    p.etiqueta("resto_sig")
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "resto")
    p.etiqueta("fin")
    p.n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
    p.n("RET")
    return p


def mod_filtro_u8():
    # v38: descriptor r0 = [ids, riesgo, activo, salida,
    # mascara, n, umbral] u64. ids/salida son u64; riesgo y
    # activo son columnas u8 (riesgo 0..100, activo 0/1,
    # umbral 0..100) y mascara es scratch de al menos 64 B.
    # Filtra activo==0 y riesgo>umbral compactando ids en
    # orden. SIMD AVX2 por bloques de 32: en cada byte,
    # (riesgo+128)-(umbral+1) deja el bit alto solo si
    # riesgo>umbral, sin acarreo ni prestamo entre bytes;
    # (activo+127)^128 deja 255 si inactivo y 0 si activo.
    # La mascara se guarda y se compacta byte a byte desde
    # el bit alto de cada qword desplazado. Resto escalar
    # exacto con LOAD8X. Sale r3=cuenta y r6=suma de ids.
    # Pisa r1,r2,r4,r5,r7 y todo el archivo vectorial;
    # preserva r0.
    p = F()
    p.etiqueta("filtra")
    p.const(1, 0).const(3, 0).const(6, 0)
    p.const(7, 0x8080808080808080)
    p.n("VEC", 4, voidc.pack_vec_reg("BCASTQ", 7))
    _carga_desc(p, 7, 48)
    p.const(5, 1).n("ADD", 7, 5)
    p.const(5, 0x0101010101010101).n("MUL", 7, 5)
    p.n("VEC", 5, voidc.pack_vec_reg("BCASTQ", 7))
    p.const(7, 0x7F7F7F7F7F7F7F7F)
    p.n("VEC", 6, voidc.pack_vec_reg("BCASTQ", 7))
    p.etiqueta("bloque")
    _carga_desc(p, 7, 40)
    p.n("MOV", 2, 7).n("SUB", 2, 1)
    p.const(7, 32).n("CMP", 2, 7).salto("JB", "resto")
    _carga_desc(p, 2, 8)
    for k in range(4):
        p.n("VEC", k,
            voidc.pack_vec_mem("LOAD", 2, 1, 1, k * 32))
        p.n("VEC", k, voidc.pack_vec_reg("ADDQ", 4))
        p.n("VEC", k, voidc.pack_vec_reg("SUBQ", 5))
    _carga_desc(p, 2, 16)
    for k in range(4):
        p.n("VEC", 7,
            voidc.pack_vec_mem("LOAD", 2, 1, 1, k * 32))
        p.n("VEC", 7, voidc.pack_vec_reg("ADDQ", 6))
        p.n("VEC", 7, voidc.pack_vec_reg("XOR", 4))
        p.n("VEC", k, voidc.pack_vec_reg("AND", 7))
    _carga_desc(p, 2, 32).n("SUB", 2, 1)
    for k in range(4):
        p.n("VEC", k,
            voidc.pack_vec_mem("STORE", 2, 1, 1, k * 32))
    p.n("MOV", 2, 1)
    p.etiqueta("compacta")
    p.n("MOV", 4, 2).n("SUB", 4, 1)
    p.const(7, 32).n("CMP", 4, 7)
    p.salto("JAE", "bloque_sig")
    _carga_desc(p, 4, 32)
    p.n("MOV", 5, 2).n("SUB", 5, 1)
    p.n("LOAD64X", 4, voidc.pack_x(4, 5, 1, 0))
    p.const(7, 7).n("SHR", 4, 7)
    p.const(7, 1).n("AND", 4, 7)
    p.n("JZ", 4, p.lab("compacta_sig"))
    _carga_desc(p, 4, 0)
    p.n("LOAD64X", 5, voidc.pack_x(4, 2, 8, 0))
    _carga_desc(p, 4, 24)
    p.n("STORE64X", 5, voidc.pack_x(4, 3, 8, 0))
    p.n("ADD", 6, 5)
    p.const(7, 1).n("ADD", 3, 7)
    p.etiqueta("compacta_sig")
    p.const(7, 1).n("ADD", 2, 7).salto("JMP", "compacta")
    p.etiqueta("bloque_sig")
    p.n("MOV", 1, 2).salto("JMP", "bloque")
    p.etiqueta("resto")
    _carga_desc(p, 7, 40).n("CMP", 1, 7)
    p.salto("JAE", "fin")
    _carga_desc(p, 2, 16)
    p.n("LOAD8X", 5, voidc.pack_x(2, 1, 1, 0))
    p.n("JNZ", 5, p.lab("resto_sig"))
    _carga_desc(p, 2, 8)
    p.n("LOAD8X", 5, voidc.pack_x(2, 1, 1, 0))
    _carga_desc(p, 7, 48).n("CMP", 7, 5)
    p.salto("JAE", "resto_sig")
    _carga_desc(p, 2, 0)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0))
    _carga_desc(p, 2, 24)
    p.n("STORE64X", 5, voidc.pack_x(2, 3, 8, 0))
    p.n("ADD", 6, 5)
    p.const(7, 1).n("ADD", 3, 7)
    p.etiqueta("resto_sig")
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "resto")
    p.etiqueta("fin")
    p.n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
    p.n("RET")
    return p


def mod_filtro_u8_v2():
    # v40: mismo descriptor y firma que filtro-u8 1.0.0,
    # mascara scratch de al menos 128 B. Bloques completos
    # de 128: 4 ymm de riesgo/activo dejan 128 B de mascara
    # (bit alto = pasa) y la compactacion va por qword: el
    # bit alto de cada byte se reune en un byte con
    # ((x>>7)&0x0101..)*0x0102040810204080>>56; qword sin
    # bits salta 8 ids de golpe y qword con bits copia solo
    # los ids marcados, en orden. Resto <128 escalar exacto,
    # sin leer fuera de n. Sale r3=cuenta y r6=suma; pisa
    # r1,r2,r4,r5,r7 y todo el archivo vectorial; preserva r0.
    p = F()
    p.etiqueta("filtra")
    p.const(1, 0).const(3, 0).const(6, 0)
    p.const(7, 0x8080808080808080)
    p.n("VEC", 4, voidc.pack_vec_reg("BCASTQ", 7))
    _carga_desc(p, 7, 48)
    p.const(5, 1).n("ADD", 7, 5)
    p.const(5, 0x0101010101010101).n("MUL", 7, 5)
    p.n("VEC", 5, voidc.pack_vec_reg("BCASTQ", 7))
    p.const(7, 0x7F7F7F7F7F7F7F7F)
    p.n("VEC", 6, voidc.pack_vec_reg("BCASTQ", 7))
    p.etiqueta("bloque")
    _carga_desc(p, 7, 40)
    p.n("MOV", 2, 7).n("SUB", 2, 1)
    p.const(7, 128).n("CMP", 2, 7).salto("JB", "resto")
    _carga_desc(p, 2, 8)
    for k in range(4):
        p.n("VEC", k,
            voidc.pack_vec_mem("LOAD", 2, 1, 1, k * 32))
        p.n("VEC", k, voidc.pack_vec_reg("ADDQ", 4))
        p.n("VEC", k, voidc.pack_vec_reg("SUBQ", 5))
    _carga_desc(p, 2, 16)
    for k in range(4):
        p.n("VEC", 7,
            voidc.pack_vec_mem("LOAD", 2, 1, 1, k * 32))
        p.n("VEC", 7, voidc.pack_vec_reg("ADDQ", 6))
        p.n("VEC", 7, voidc.pack_vec_reg("XOR", 4))
        p.n("VEC", k, voidc.pack_vec_reg("AND", 7))
    _carga_desc(p, 2, 32).n("SUB", 2, 1)
    for k in range(4):
        p.n("VEC", k,
            voidc.pack_vec_mem("STORE", 2, 1, 1, k * 32))
    p.n("MOV", 2, 1)
    p.etiqueta("compacta_q")
    p.n("MOV", 4, 2).n("SUB", 4, 1)
    p.const(7, 128).n("CMP", 4, 7)
    p.salto("JAE", "bloque_sig")
    _carga_desc(p, 4, 32)
    p.n("MOV", 5, 2).n("SUB", 5, 1)
    p.n("LOAD64X", 4, voidc.pack_x(4, 5, 1, 0))
    p.const(7, 7).n("SHR", 4, 7)
    p.const(7, 0x0101010101010101).n("AND", 4, 7)
    p.const(7, 0x0102040810204080).n("MUL", 4, 7)
    p.const(7, 56).n("SHR", 4, 7)
    p.n("JZ", 4, p.lab("compacta_q_sig"))
    for b in range(8):
        p.n("MOV", 5, 4)
        p.const(7, 1).n("AND", 5, 7)
        p.n("JZ", 5, p.lab(f"compacta_bit{b}_sig"))
        p.n("MOV", 5, 2)
        if b:
            p.const(7, b).n("ADD", 5, 7)
        _carga_desc(p, 7, 0)
        p.n("LOAD64X", 5, voidc.pack_x(7, 5, 8, 0))
        _carga_desc(p, 7, 24)
        p.n("STORE64X", 5, voidc.pack_x(7, 3, 8, 0))
        p.n("ADD", 6, 5)
        p.const(7, 1).n("ADD", 3, 7)
        p.etiqueta(f"compacta_bit{b}_sig")
        if b < 7:
            p.const(7, 1).n("SHR", 4, 7)
    p.etiqueta("compacta_q_sig")
    p.const(7, 8).n("ADD", 2, 7).salto("JMP", "compacta_q")
    p.etiqueta("bloque_sig")
    p.n("MOV", 1, 2).salto("JMP", "bloque")
    p.etiqueta("resto")
    _carga_desc(p, 7, 40).n("CMP", 1, 7)
    p.salto("JAE", "fin")
    _carga_desc(p, 2, 16)
    p.n("LOAD8X", 5, voidc.pack_x(2, 1, 1, 0))
    p.n("JNZ", 5, p.lab("resto_sig"))
    _carga_desc(p, 2, 8)
    p.n("LOAD8X", 5, voidc.pack_x(2, 1, 1, 0))
    _carga_desc(p, 7, 48).n("CMP", 7, 5)
    p.salto("JAE", "resto_sig")
    _carga_desc(p, 2, 0)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0))
    _carga_desc(p, 2, 24)
    p.n("STORE64X", 5, voidc.pack_x(2, 3, 8, 0))
    p.n("ADD", 6, 5)
    p.const(7, 1).n("ADD", 3, 7)
    p.etiqueta("resto_sig")
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "resto")
    p.etiqueta("fin")
    p.n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
    p.n("RET")
    return p


def _pool_campo(p, destino, desplazamiento):
    return _carga_desc(p, destino, desplazamiento)


def _pool_guarda_estado(p, desplazamiento, fuente):
    # estado = descriptor[56]; guarda fuente en estado+desp.
    # Pisa r7; preserva r0 y fuente si fuente != 7.
    _carga_desc(p, 7, 56)
    if desplazamiento:
        p.const(2, desplazamiento).n("ADD", 7, 2)
    p.n("STORE64", 7, fuente)
    return p


def mod_pool_lote(ancho=False):
    # v37: descriptor r0 = [base, n, reps, tareas, hilos,
    # lote, asas, estado] u64. base es u64[n], asas tiene
    # capacidad para hilos asas y estado son 4 u64 de
    # trabajo [siguiente, hechas, dormido, trozo]. Cada
    # obrero reclama un rango de tareas con un fetch-add,
    # suma el rango contiguo reps veces con 8 acumuladores
    # ymm y sube hechas por lote con otro fetch-add. Main
    # espera con giro+futex y une: sale r3=total y
    # r6=hechas. Capacidad hilos obligatoria en la app.
    # Pisa r1,r2,r4,r5,r7 y todo el archivo vectorial en
    # los obreros; preserva r0. API: lote>=1 y, si
    # tareas>0, hilos>=1.
    # v38 ancho=True es pool-lote-ancho: main DETECTA una
    # vez y deja la bandera AVX-512 en estado[4] (estado
    # de al menos 5 u64); cada obrero suma su rango con
    # 8 zmm por bloques de 64 si bandera=1 o con el mismo
    # camino ymm de v37 si bandera=0, resto escalar exacto
    # en ambas rutas. Con ancho=False los nodos son los de
    # v37 byte a byte.
    p = F()
    p.lab("suma_lote")
    p.lab("obrero")
    p.etiqueta("suma_lote")
    if ancho:
        p.n("ANCHO", 4, voidc.ANCHO_SUB["DETECTA"])
        _pool_guarda_estado(p, 32, 4)
    # trozo = ceil(n/tareas), o 0 si tareas==0.
    _pool_campo(p, 2, 24)
    p.n("JZ", 2, p.lab("trozo_cero"))
    _pool_campo(p, 1, 8)
    p.n("MOV", 4, 1)
    p.const(7, 1).n("SUB", 4, 7).n("ADD", 4, 2)
    p.n("DIV", 4, 2)
    p.salto("JMP", "trozo_guarda")
    p.etiqueta("trozo_cero").const(4, 0)
    p.etiqueta("trozo_guarda")
    _pool_guarda_estado(p, 24, 4)
    p.const(4, 0)
    _pool_guarda_estado(p, 0, 4)
    _pool_guarda_estado(p, 8, 4)
    _pool_guarda_estado(p, 16, 4)
    p.const(3, 0).const(1, 0)
    p.etiqueta("lanza")
    _pool_campo(p, 7, 32).n("CMP", 1, 7)
    p.salto("JAE", "espera_ini")
    p.etiqueta("lanza_reintenta")
    p.n("HILO", 4, voidc.pack_hilo_lanza(p.lab("obrero")))
    p.n("JNZ", 4, p.lab("lanza_ok"))
    p.const(5, 100000)
    p.etiqueta("lanza_pausa")
    p.const(7, 1).n("SUB", 5, 7)
    p.n("JNZ", 5, p.lab("lanza_pausa"))
    p.salto("JMP", "lanza_reintenta")
    p.etiqueta("lanza_ok")
    _pool_campo(p, 2, 48)
    p.n("STORE64X", 4, voidc.pack_x(2, 1, 8, 0))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "lanza")
    # Espera hechas == tareas: giro, luego futex con el
    # protocolo dormido+barrera de v16 pa' no perder wake.
    p.etiqueta("espera_ini")
    _pool_campo(p, 5, 56)
    p.const(7, 8).n("ADD", 5, 7)          # &hechas
    p.const(6, 512)
    p.etiqueta("espera_giro")
    p.n("LOAD64", 2, 5)
    _pool_campo(p, 7, 24).n("CMP", 2, 7)
    p.salto("JAE", "une_ini")
    p.const(7, 1).n("SUB", 6, 7)
    p.n("JNZ", 6, p.lab("espera_giro"))
    p.const(4, 1)
    _pool_guarda_estado(p, 16, 4)
    p.n("HILO", 0, voidc.HILO_SUB["BARRERA"])
    p.n("LOAD64", 2, 5)
    _pool_campo(p, 7, 24).n("CMP", 2, 7)
    p.salto("JAE", "espera_limpia")
    p.n("HILO", 5, voidc.pack_hilo_reg("FUTEX_ESPERA", 2))
    p.etiqueta("espera_limpia")
    p.const(4, 0)
    _pool_guarda_estado(p, 16, 4)
    p.n("LOAD64", 2, 5)
    _pool_campo(p, 7, 24).n("CMP", 2, 7)
    p.salto("JAE", "une_ini")
    p.salto("JMP", "espera_ini")
    p.etiqueta("une_ini").const(1, 0)
    p.etiqueta("une")
    _pool_campo(p, 7, 32).n("CMP", 1, 7)
    p.salto("JAE", "fin")
    _pool_campo(p, 2, 48)
    p.n("LOAD64X", 2, voidc.pack_x(2, 1, 8, 0))
    p.n("HILO", 4, voidc.pack_hilo_reg("ESPERA", 2))
    p.n("ADD", 3, 4)
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "une")
    p.etiqueta("fin")
    _pool_campo(p, 6, 56)
    p.const(7, 8).n("ADD", 7, 6).n("LOAD64", 6, 7)
    p.n("RET")

    # Obrero: hereda r0=descriptor y r1=id. Pila [id, acum].
    # El cuerpo del hijo no pisa registros del llamador.
    p.etiqueta("obrero")
    p.n("PUSH", 1)
    p.const(2, 0).n("PUSH", 2)
    p.etiqueta("reclama")
    _pool_campo(p, 5, 56)                 # &siguiente
    _pool_campo(p, 3, 40)                 # lote
    p.n("HILO", 1, voidc.pack_hilo_atom("ATOM_SUMA", 5, 3))
    _pool_campo(p, 7, 24).n("CMP", 1, 7)
    p.salto("JAE", "obrero_fin")
    p.n("MOV", 2, 1)
    _pool_campo(p, 7, 40).n("ADD", 2, 7)
    _pool_campo(p, 7, 24).n("CMP", 2, 7)
    p.salto("JB", "fin_ok")
    _pool_campo(p, 2, 24)
    p.etiqueta("fin_ok")
    p.n("MOV", 3, 2).n("SUB", 3, 1)       # cuenta tareas
    p.n("PUSH", 3)
    # Rango de elementos [r5, r4), reps en r3 tras cargar.
    _pool_campo(p, 7, 56)
    p.const(5, 24).n("ADD", 7, 5).n("LOAD64", 7, 7)
    p.n("MOV", 5, 1).n("MUL", 5, 7)       # ini elemento
    p.n("MOV", 4, 2).n("MUL", 4, 7)       # fin candidato
    _pool_campo(p, 7, 8)
    p.n("CMP", 4, 7).salto("JB", "elem_fin_ok")
    p.n("MOV", 4, 7)
    p.etiqueta("elem_fin_ok")
    p.n("CMP", 5, 7).salto("JB", "elem_ini_ok")
    p.n("MOV", 5, 7)
    p.etiqueta("elem_ini_ok")
    _pool_campo(p, 3, 16)                 # reps
    p.n("MOV", 2, 4).n("SUB", 2, 5)
    p.const(7, 5).n("SHR", 2, 7)
    p.const(7, 5).n("SHL", 2, 7)
    p.n("ADD", 2, 5)                      # limite vectorial
    if ancho:
        _pool_campo(p, 7, 56)
        p.const(1, 32).n("ADD", 7, 1).n("LOAD64", 7, 7)
        p.n("JNZ", 7, p.lab("ancho_setup"))
    for k in range(8):
        p.n("VEC", k, voidc.pack_vec_reg("ZERO", 0))
    p.const(6, 0)                         # resto escalar
    p.etiqueta("rango_rep")
    p.n("JZ", 3, p.lab("rango_fin"))
    p.n("MOV", 1, 5)
    p.etiqueta("rango_bloque")
    p.n("CMP", 1, 2).salto("JAE", "rango_resto")
    _pool_campo(p, 7, 0)
    for k in range(8):
        p.n("VEC", k,
            voidc.pack_vec_mem("ADDQM", 7, 1, 8, k * 32))
    p.const(7, 32).n("ADD", 1, 7)
    p.salto("JMP", "rango_bloque")
    p.etiqueta("rango_resto")
    p.n("CMP", 1, 4).salto("JAE", "rango_sig")
    _pool_campo(p, 7, 0)
    p.n("LOAD64X", 7, voidc.pack_x(7, 1, 8, 0))
    p.n("ADD", 6, 7)
    p.const(7, 1).n("ADD", 1, 7)
    p.salto("JMP", "rango_resto")
    p.etiqueta("rango_sig")
    p.const(7, 1).n("SUB", 3, 7)
    p.salto("JMP", "rango_rep")
    p.etiqueta("rango_fin")
    for k in range(1, 8):
        p.n("VEC", 0, voidc.pack_vec_reg("ADDQ", k))
    p.n("VEC", 7, voidc.pack_vec_reg("REDQ", 0))
    p.n("ADD", 6, 7)
    p.n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
    if ancho:
        p.etiqueta("rango_hecho")
    p.n("POP", 3)                         # cuenta tareas
    p.n("POP", 4).n("ADD", 4, 6).n("PUSH", 4)
    _pool_campo(p, 5, 56)
    p.const(7, 8).n("ADD", 5, 7)          # &hechas
    p.n("HILO", 7, voidc.pack_hilo_atom("ATOM_SUMA", 5, 3))
    _pool_campo(p, 7, 56)
    p.const(4, 16).n("ADD", 7, 4).n("LOAD64", 7, 7)
    p.n("JZ", 7, p.lab("reclama"))
    p.const(7, 1)
    p.n("HILO", 5,
        voidc.pack_hilo_reg("FUTEX_DESPIERTA", 7))
    p.salto("JMP", "reclama")
    p.etiqueta("obrero_fin")
    p.n("POP", 2).n("POP", 3)
    p.n("HILO", 2, voidc.HILO_SUB["SALIDA"])
    if ancho:
        # Ruta zmm: r5=ini, r4=fin, r3=reps, pila
        # [id, acum, cuenta]. Limite por bloques de 64.
        p.etiqueta("ancho_setup")
        p.n("MOV", 2, 4).n("SUB", 2, 5)
        p.const(7, 6).n("SHR", 2, 7)
        p.const(7, 6).n("SHL", 2, 7)
        p.n("ADD", 2, 5)
        for k in range(8):
            p.n("ANCHO", k, voidc.pack_ancho_reg("ZERO", 0))
        p.const(6, 0)                     # resto escalar
        p.etiqueta("ancho_rep")
        p.n("JZ", 3, p.lab("ancho_fin"))
        p.n("MOV", 1, 5)
        p.etiqueta("ancho_bloque")
        p.n("CMP", 1, 2).salto("JAE", "ancho_resto")
        _pool_campo(p, 7, 0)
        for k in range(8):
            p.n("ANCHO", k,
                voidc.pack_ancho_mem("ADDQM", 7, 1, 8, k * 64))
        p.const(7, 64).n("ADD", 1, 7)
        p.salto("JMP", "ancho_bloque")
        p.etiqueta("ancho_resto")
        p.n("CMP", 1, 4).salto("JAE", "ancho_sig")
        _pool_campo(p, 7, 0)
        p.n("LOAD64X", 7, voidc.pack_x(7, 1, 8, 0))
        p.n("ADD", 6, 7)
        p.const(7, 1).n("ADD", 1, 7)
        p.salto("JMP", "ancho_resto")
        p.etiqueta("ancho_sig")
        p.const(7, 1).n("SUB", 3, 7)
        p.salto("JMP", "ancho_rep")
        p.etiqueta("ancho_fin")
        for k in range(1, 8):
            p.n("ANCHO", 0, voidc.pack_ancho_reg("ADDQ", k))
        p.n("ANCHO", 7, voidc.pack_ancho_reg("REDQ", 0))
        p.n("ADD", 6, 7)
        p.n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
        p.salto("JMP", "rango_hecho")
    return p


# Registro de autoria: la fuente de los fragmentos. El
# manifiesto en disco es lo que el enlazador verifica; si un
# byte del fragmento cambia sin rehacer manifiesto, no enlaza.
MODULOS = [
    dict(nombre="huella64", version="1.1.0", frag=mod_huella64(False),
         capacidades="-", dependencias="-",
         exporta="huella=1@0p1u>3h6u!2457", externos="-",
         contrato="huella@0p1u>3h6u!2457"),
    dict(nombre="huella64", version="1.2.0", frag=mod_huella64(True),
         capacidades="-", dependencias="-",
         exporta="huella=1@0p1u>3h6s!2457", externos="-",
         contrato="huella@0p1u>3h6s!2457"),
    dict(nombre="conteo", version="1.0.0", frag=mod_conteo(),
         capacidades="-", dependencias="-",
         exporta="cuenta_mayores=1@0p1u2u>3c!457", externos="-",
         contrato="cuenta_mayores@0p1u2u>3c!457"),
    dict(nombre="mezcla", version="2.0.0", frag=mod_mezcla(),
         capacidades="-",
         dependencias="huella64>=1.2.0,<2.0.0",
         exporta="mezcla=1@0p1u>3m6s!2457",
         externos="huella64.huella@0p1u>3h6s!2457",
         contrato="mezcla@0p1u>3m6s!2457"),
    dict(nombre="suma-vec", version="1.0.0", frag=mod_suma_vec(),
         capacidades="-", dependencias="-",
         exporta="suma=1@0p1u>3s!2457~>!01234567",
         externos="-",
         contrato="suma@0p1u>3s!2457~>!01234567"),
    dict(nombre="matriz-vec", version="1.0.0",
         frag=mod_matriz_vec(),
         capacidades="-", dependencias="-",
         exporta="multiplica=1@0p>3s!124567~>!01234567#0R4:c3*c4/1R4:c3*c4/2W4:c3*c4/3U0-*/4U16-*%16>=c3",
         externos="-",
         contrato="multiplica@0p>3s!124567~>!01234567#0R4:c3*c4/1R4:c3*c4/2W4:c3*c4/3U0-*/4U16-*%16>=c3"),
    dict(nombre="hash-vec", version="1.0.0", frag=mod_hash_vec(),
         capacidades="-", dependencias="-",
         exporta=("cubetas=1@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "inserta=2@0p>3c!124567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "busca=3@0p>3c6c!12457#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1"),
         externos="-",
         contrato=("cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "inserta@0p>3c!124567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "busca@0p>3c6c!12457#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1")),
    # v49: mismo cuerpo, contrato mayor. inserta/busca
    # declaran vpisa completo pa' que la guarda escanee
    # claves u32 AVX2; eso rompe a quien preservaba ymm,
    # por eso 2.0.0 y 1.0.0 queda pa' ese contrato.
    dict(nombre="hash-vec", version="2.0.0", frag=mod_hash_vec(),
         capacidades="-", dependencias="-",
         exporta=("cubetas=1@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "inserta=2@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "busca=3@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1"),
         externos="-",
         contrato=("cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "inserta@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "busca@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1")),
    # v51: mismo contrato que 2.0.0, cuerpo inserta/busca
    # con sondeo por bloques de 4 entradas AVX2.
    dict(nombre="hash-vec", version="2.1.0", frag=mod_hash_vec(simd=True),
         capacidades="-", dependencias="-",
         exporta=("cubetas=1@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "inserta=2@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "busca=3@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1"),
         externos="-",
         contrato=("cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "inserta@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "busca@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1")),
    # v52: mismo contrato que 2.0.0/2.1.0, sondeo de
    # racha larga por bloques de 8 zmm con DETECTA y
    # fallback AVX2 de 4 en el mismo fragmento.
    dict(nombre="hash-vec", version="2.2.0",
         frag=mod_hash_vec(ancho=True),
         capacidades="-", dependencias="-",
         exporta=("cubetas=1@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "inserta=2@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "busca=3@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1"),
         externos="-",
         contrato=("cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "inserta@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "busca@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1")),
    # v54: mismo contrato, extraccion de posicion del
    # bloque terminal con marcador ponderado MULLD+REDQ,
    # sin desenrollar las 4/8 celdas.
    dict(nombre="hash-vec", version="2.3.0",
         frag=mod_hash_vec(ancho=True, extraccion=True),
         capacidades="-", dependencias="-",
         exporta=("cubetas=1@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "inserta=2@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "busca=3@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1"),
         externos="-",
         contrato=("cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "inserta@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "busca@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1")),
    # v55: mismo contrato, cubetas de 16 u32 por bloque
    # zmm con DETECTA y fallback AVX2 de 8 + resto.
    dict(nombre="hash-vec", version="2.4.0",
         frag=mod_hash_vec(ancho=True, extraccion=True,
                      cubetas_ancho=True),
         capacidades="-", dependencias="-",
         exporta=("cubetas=1@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "inserta=2@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                  "busca=3@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1"),
         externos="-",
         contrato=("cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "inserta@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1;"
                   "busca@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1")),
    dict(nombre="ordena-radix", version="1.0.0",
         frag=mod_ordena_radix(),
         capacidades="-", dependencias="-",
         exporta="ordena=1@0p>3s6h!12457#0X8:c3=0-4294967295/1X8:c3/2X8:65536/3U0-*",
         externos="-",
         contrato="ordena@0p>3s6h!12457#0X8:c3=0-4294967295/1X8:c3/2X8:65536/3U0-*"),
    dict(nombre="suma-ancha", version="1.0.0",
         frag=mod_suma_ancha(),
         capacidades="-", dependencias="-",
         exporta="suma=1@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*",
         externos="-",
         contrato="suma@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*"),
    dict(nombre="filtro-columna", version="1.0.0",
         frag=mod_filtro_columna(),
         capacidades="-", dependencias="-",
         exporta="filtra=1@0p>3c6s!12457~>!01234567#0R8:c5/1R8:c5=0-100/2R8:c5=0-1/3W8:c5/4X8:c5/5U0-*/6U0-100",
         externos="-",
         contrato="filtra@0p>3c6s!12457~>!01234567#0R8:c5/1R8:c5=0-100/2R8:c5=0-1/3W8:c5/4X8:c5/5U0-*/6U0-100"),
    dict(nombre="pool-lote", version="1.0.0",
         frag=mod_pool_lote(),
         capacidades="hilos", dependencias="-",
         exporta="suma_lote=1@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*/3U0-*/4U1-*/5U1-*/6W8:c4/7X8:4",
         externos="-",
         contrato="suma_lote@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*/3U0-*/4U1-*/5U1-*/6W8:c4/7X8:4"),
    dict(nombre="filtro-u8", version="1.0.0",
         frag=mod_filtro_u8(),
         capacidades="-", dependencias="-",
         exporta="filtra=1@0p>3c6s!12457~>!01234567#0R8:c5/1R1:c5=0-100/2R1:c5=0-1/3W8:c5/4X1:64/5U0-*/6U0-100",
         externos="-",
         contrato="filtra@0p>3c6s!12457~>!01234567#0R8:c5/1R1:c5=0-100/2R1:c5=0-1/3W8:c5/4X1:64/5U0-*/6U0-100"),
    dict(nombre="filtro-u8", version="2.0.0",
         frag=mod_filtro_u8_v2(),
         capacidades="-", dependencias="-",
         exporta="filtra=1@0p>3c6s!12457~>!01234567#0R8:c5/1R1:c5=0-100/2R1:c5=0-1/3W8:c5/4X1:64/5U0-*/6U0-100",
         externos="-",
         contrato="filtra@0p>3c6s!12457~>!01234567#0R8:c5/1R1:c5=0-100/2R1:c5=0-1/3W8:c5/4X1:64/5U0-*/6U0-100"),
    dict(nombre="pool-lote-ancho", version="1.0.0",
         frag=mod_pool_lote(ancho=True),
         capacidades="hilos", dependencias="-",
         exporta="suma_lote=1@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*/3U0-*/4U1-*/5U1-*/6W8:c4/7X8:5",
         externos="-",
         contrato="suma_lote@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*/3U0-*/4U1-*/5U1-*/6W8:c4/7X8:5"),
]


def app_audita(umbral=200):
    # App compuesta: lee archivo con llave, mezcla (que arrastra
    # huella64) y cuenta bytes > umbral. Imprime bytes, mezcla,
    # suma y cuenta.
    p = F()
    p.n("READFILE", 0, 1)
    p.llama_externo(0)          # mezcla.mezcla
    p.n("PUSH", 3)
    p.const(2, umbral)
    p.llama_externo(1)          # conteo.cuenta_mayores
    p.n("POP", 2)
    p.n("PRINT", 1).n("PRINT", 2).n("PRINT", 6).n("PRINT", 3)
    p.const(7, 0).n("EXIT", 7)
    return p


def app_resumen():
    # App que fija huella64 viejo (>=1.1.0,<1.2.0): imprime
    # bytes, huella y suma, que en 1.1.0 sale 0. Prueba que el
    # resolvedor elige la version pedida, no siempre la nueva.
    p = F()
    p.n("READFILE", 0, 1)
    p.llama_externo(0)          # huella64.huella
    p.n("PRINT", 1).n("PRINT", 3).n("PRINT", 6)
    p.const(7, 0).n("EXIT", 7)
    return p


def app_suma_vec():
    # Lee un archivo de u64 con llave, suma floor(bytes/8)
    # valores con el modulo SIMD tipado e imprime cuenta y
    # suma. El modulo preserva r0/r1; r1 se convierte antes.
    p = F()
    p.n("READFILE", 0, 1)
    p.const(7, 3).n("SHR", 1, 7)
    p.llama_externo(0)          # suma-vec.suma
    p.n("PRINT", 1).n("PRINT", 3)
    p.const(7, 0).n("EXIT", 7)
    return p


def _campo_ptr(p, desplazamiento, delta):
    p.const(6, desplazamiento).n("ADD", 6, 0)
    p.const(5, delta).n("ADD", 5, 0)
    p.n("STORE64", 6, 5)
    return p


def _campo_val(p, desplazamiento, valor):
    p.const(6, desplazamiento).n("ADD", 6, 0)
    p.const(5, valor)
    p.n("STORE64", 6, 5)
    return p


def app_matriz_vec(m=256):
    # Arena: descriptor 64 B + A/B/C u32 m*m. Llena A/B con
    # el patron historico (i%97)+1 / (i%89)+1, llama al
    # modulo SIMD tipado e imprime suma y tres celdas de C.
    celdas = m * m
    a_off, b_off, c_off = 64, 64 + celdas * 4, 64 + 2 * celdas * 4
    p = F()
    p.n("ARENA", 0, 0)
    p.const(7, c_off + celdas * 4 + 64).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, celdas)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.n("MOV", 5, 1)
    p.const(7, 97).n("MOD", 5, 7)
    p.const(7, 1).n("ADD", 5, 7)
    p.n("STORE8X", 5, voidc.pack_x(0, 1, 4, a_off))
    p.n("MOV", 5, 1)
    p.const(7, 89).n("MOD", 5, 7)
    p.const(7, 1).n("ADD", 5, 7)
    p.n("STORE8X", 5, voidc.pack_x(0, 1, 4, b_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    _campo_ptr(p, 0, a_off)
    _campo_ptr(p, 8, b_off)
    _campo_ptr(p, 16, c_off)
    _campo_val(p, 24, m)
    _campo_val(p, 32, m)
    p.llama_externo(0)          # matriz-vec.multiplica
    p.n("PRINT", 3)
    p.const(7, 16).n("ADD", 7, 0).n("LOAD64", 2, 7)
    for indice in (0, (m // 2) * m + m // 2, celdas - 1):
        p.const(1, indice)
        p.n("LOAD64X", 5, voidc.pack_x(2, 1, 4, 0))
        p.const(7, 0xFFFFFFFF).n("AND", 5, 7).n("PRINT", 5)
    p.const(7, 0).n("EXIT", 7)
    return p


def app_hash_vec(n=1000000, cap=2097152):
    # Arena: descriptor 64 B + claves u32 + cubetas u32 +
    # tabla u64 cap. Claves LCG64 >> 32 (cero se vuelve 1),
    # con duplicados y colisiones reales. Imprime cubetas,
    # colisiones, hallados y sondeos.
    claves_off = 64
    cubetas_off = claves_off + n * 4
    tabla_off = cubetas_off + n * 4
    p = F()
    p.n("ARENA", 0, 0)
    p.const(7, tabla_off + cap * 8 + 64).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, n)
    p.const(3, 1442695040888963407)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.const(7, 6364136223846793005).n("MUL", 3, 7)
    p.const(7, 1442695040888963407).n("ADD", 3, 7)
    p.n("MOV", 5, 3)
    p.const(7, 32).n("SHR", 5, 7)
    p.n("JZ", 5, p.lab("clave_uno"))
    p.salto("JMP", "guarda_clave")
    p.etiqueta("clave_uno").const(5, 1)
    p.etiqueta("guarda_clave")
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 4, claves_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    _campo_ptr(p, 0, claves_off)
    _campo_ptr(p, 8, cubetas_off)
    _campo_ptr(p, 16, tabla_off)
    _campo_val(p, 24, n)
    _campo_val(p, 32, cap)
    _campo_val(p, 40, cap - 1)
    p.llama_externo(0)          # hash-vec.cubetas
    p.n("PRINT", 3)
    p.llama_externo(1)          # hash-vec.inserta
    p.n("PRINT", 3)
    p.llama_externo(2)          # hash-vec.busca
    p.n("PRINT", 3).n("PRINT", 6)
    p.const(7, 0).n("EXIT", 7)
    return p


def app_ordena_radix(n=1000000):
    # Arena: descriptor 64 B + A/B u64 n + conteos 65536 u64.
    # Claves LCG64 >> 32 como el ordena historico. Imprime n,
    # suma ponderada, xor, minimo y maximo tras ordenar.
    a_off = 64
    b_off = a_off + n * 8
    c_off = b_off + n * 8
    p = F()
    p.n("ARENA", 0, 0)
    p.const(7, c_off + 65536 * 8 + 64).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, n)
    p.const(3, 88172645463325252)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.const(7, 6364136223846793005).n("MUL", 3, 7)
    p.const(7, 1442695040888963407).n("ADD", 3, 7)
    p.n("MOV", 5, 3)
    p.const(7, 32).n("SHR", 5, 7)
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 8, a_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    _campo_ptr(p, 0, a_off)
    _campo_ptr(p, 8, b_off)
    _campo_ptr(p, 16, c_off)
    _campo_val(p, 24, n)
    p.llama_externo(0)          # ordena-radix.ordena
    p.const(7, 24).n("ADD", 7, 0).n("LOAD64", 1, 7)
    p.n("PRINT", 1).n("PRINT", 3).n("PRINT", 6)
    p.const(7, 0).n("ADD", 7, 0).n("LOAD64", 2, 7)
    p.const(1, 0)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0)).n("PRINT", 5)
    p.const(1, n - 1)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0)).n("PRINT", 5)
    p.const(7, 0).n("EXIT", 7)
    return p


def app_suma_ancha(n=2000000, reps=50):
    # Arena: descriptor 64 B + n u64 (i+1). El modulo decide
    # zmm o ymm con DETECTA; imprime suma y bandera AVX-512.
    datos_off = 64
    p = F()
    p.n("ARENA", 0, 0)
    p.const(7, datos_off + n * 8 + 64).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, n)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.n("MOV", 5, 1)
    p.const(7, 1).n("ADD", 5, 7)
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 8, datos_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    _campo_ptr(p, 0, datos_off)
    _campo_val(p, 8, n)
    _campo_val(p, 16, reps)
    p.llama_externo(0)          # suma-ancha.suma
    p.n("PRINT", 3).n("PRINT", 6)
    p.const(7, 0).n("EXIT", 7)
    return p


def app_filtro_columna(n=1000000, umbral=80):
    # Arena: descriptor 64 B + ids/riesgo/activo/salida/
    # mascara u64 n cada una. id=5000000+3i,
    # riesgo=(37i)%101, activo=0 si i%3==0 y 1 si no.
    # Imprime n, cuenta, suma, primer id y ultimo id.
    ids_off = 64
    riesgo_off = ids_off + n * 8
    activo_off = riesgo_off + n * 8
    salida_off = activo_off + n * 8
    mascara_off = salida_off + n * 8
    p = F()
    p.n("ARENA", 0, 0)
    p.const(7, mascara_off + n * 8 + 64).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, n)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.n("MOV", 5, 1)
    p.const(7, 3).n("MUL", 5, 7)
    p.const(7, 5000000).n("ADD", 5, 7)
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 8, ids_off))
    p.n("MOV", 5, 1)
    p.const(7, 37).n("MUL", 5, 7)
    p.const(7, 101).n("MOD", 5, 7)
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 8, riesgo_off))
    p.n("MOV", 5, 1)
    p.const(7, 3).n("MOD", 5, 7)
    p.n("JZ", 5, p.lab("inactivo"))
    p.const(5, 1)
    p.salto("JMP", "guarda_activo")
    p.etiqueta("inactivo").const(5, 0)
    p.etiqueta("guarda_activo")
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 8, activo_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    _campo_ptr(p, 0, ids_off)
    _campo_ptr(p, 8, riesgo_off)
    _campo_ptr(p, 16, activo_off)
    _campo_ptr(p, 24, salida_off)
    _campo_ptr(p, 32, mascara_off)
    _campo_val(p, 40, n)
    _campo_val(p, 48, umbral)
    p.llama_externo(0)          # filtro-columna.filtra
    p.const(7, 40).n("ADD", 7, 0).n("LOAD64", 1, 7)
    p.n("PRINT", 1).n("PRINT", 3).n("PRINT", 6)
    p.const(7, 24).n("ADD", 7, 0).n("LOAD64", 2, 7)
    p.const(1, 0)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0)).n("PRINT", 5)
    p.n("MOV", 1, 3)
    p.const(7, 1).n("SUB", 1, 7)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0)).n("PRINT", 5)
    p.const(7, 0).n("EXIT", 7)
    return p


def app_filtro_u8(n=1000000, umbral=80):
    # Arena: descriptor 64 B + ids u64 n + riesgo u8 n +
    # activo u8 n + salida u64 n + mascara scratch 64 B.
    # Mismos datos que app_filtro_columna: id=5000000+3i,
    # riesgo=(37i)%101, activo=0 si i%3==0 y 1 si no.
    # Imprime n, cuenta, suma, primer id y ultimo id.
    ids_off = 64
    riesgo_off = ids_off + n * 8
    activo_off = riesgo_off + n
    salida_off = (activo_off + n + 63) & ~63
    mascara_off = salida_off + n * 8
    p = F()
    p.n("ARENA", 0, 0)
    p.const(7, mascara_off + 128).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, n)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.n("MOV", 5, 1)
    p.const(7, 3).n("MUL", 5, 7)
    p.const(7, 5000000).n("ADD", 5, 7)
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 8, ids_off))
    p.n("MOV", 5, 1)
    p.const(7, 37).n("MUL", 5, 7)
    p.const(7, 101).n("MOD", 5, 7)
    p.n("STORE8X", 5, voidc.pack_x(0, 1, 1, riesgo_off))
    p.n("MOV", 5, 1)
    p.const(7, 3).n("MOD", 5, 7)
    p.n("JZ", 5, p.lab("inactivo"))
    p.const(5, 1)
    p.salto("JMP", "guarda_activo")
    p.etiqueta("inactivo").const(5, 0)
    p.etiqueta("guarda_activo")
    p.n("STORE8X", 5, voidc.pack_x(0, 1, 1, activo_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    _campo_ptr(p, 0, ids_off)
    _campo_ptr(p, 8, riesgo_off)
    _campo_ptr(p, 16, activo_off)
    _campo_ptr(p, 24, salida_off)
    _campo_ptr(p, 32, mascara_off)
    _campo_val(p, 40, n)
    _campo_val(p, 48, umbral)
    p.llama_externo(0)          # filtro-u8.filtra
    p.const(7, 40).n("ADD", 7, 0).n("LOAD64", 1, 7)
    p.n("PRINT", 1).n("PRINT", 3).n("PRINT", 6)
    p.const(7, 24).n("ADD", 7, 0).n("LOAD64", 2, 7)
    p.const(1, 0)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0)).n("PRINT", 5)
    p.n("MOV", 1, 3)
    p.const(7, 1).n("SUB", 1, 7)
    p.n("LOAD64X", 5, voidc.pack_x(2, 1, 8, 0)).n("PRINT", 5)
    p.const(7, 0).n("EXIT", 7)
    return p


def app_pool_lote(n=2000000, reps=50, tareas=512, hilos=4,
                  lote=4, ancho=False):
    # Arena: descriptor 64 B + asas 64 u64 + estado 64 B +
    # datos u64 i+1. Imprime total, hechas e hilos lanzados
    # por el modulo (la app declara la llave hilos); con
    # ancho=True imprime tambien la bandera AVX-512 que el
    # modulo dejo en estado[4].
    asas_off = 64
    estado_off = asas_off + 64 * 8
    datos_off = estado_off + 64
    p = F()
    p.n("ARENA", 0, 0)
    p.const(7, datos_off + n * 8 + 64).n("ALLOC", 0, 7)
    p.const(1, 0).const(2, n)
    p.etiqueta("llena").n("CMP", 1, 2).salto("JAE", "desc")
    p.n("MOV", 5, 1)
    p.const(7, 1).n("ADD", 5, 7)
    p.n("STORE64X", 5, voidc.pack_x(0, 1, 8, datos_off))
    p.const(7, 1).n("ADD", 1, 7).salto("JMP", "llena")
    p.etiqueta("desc")
    _campo_ptr(p, 0, datos_off)
    _campo_val(p, 8, n)
    _campo_val(p, 16, reps)
    _campo_val(p, 24, tareas)
    _campo_val(p, 32, hilos)
    _campo_val(p, 40, lote)
    _campo_ptr(p, 48, asas_off)
    _campo_ptr(p, 56, estado_off)
    p.llama_externo(0)          # pool-lote.suma_lote
    p.n("PRINT", 3).n("PRINT", 6)
    p.const(7, 32).n("ADD", 7, 0).n("LOAD64", 1, 7)
    p.n("PRINT", 1)
    if ancho:
        p.const(7, 56).n("ADD", 7, 0).n("LOAD64", 2, 7)
        p.const(7, 32).n("ADD", 7, 2).n("LOAD64", 1, 7)
        p.n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    return p


APPS = [
    dict(nombre="audita", version="1.0.0", frag=app_audita(),
         llaves="disco.leer",
         dependencias="mezcla>=2.0.0,<3.0.0;conteo>=1.0.0,<2.0.0",
         externos="mezcla.mezcla@0p1u>3m6s!2457,conteo.cuenta_mayores@0p1u2u>3c!457"),
    dict(nombre="resumen", version="1.0.0", frag=app_resumen(),
         llaves="disco.leer",
         dependencias="huella64>=1.1.0,<1.2.0",
         externos="huella64.huella@0p1u>3h6u!2457"),
    dict(nombre="suma-vec", version="1.0.0", frag=app_suma_vec(),
         llaves="disco.leer",
         dependencias="suma-vec>=1.0.0,<2.0.0",
         externos="suma-vec.suma@0p1u>3s!2457~>!01234567"),
    dict(nombre="matriz-vec", version="1.0.0",
         frag=app_matriz_vec(), llaves="-",
         dependencias="matriz-vec>=1.0.0,<2.0.0",
         externos="matriz-vec.multiplica@0p>3s!124567~>!01234567#0R4:c3*c4/1R4:c3*c4/2W4:c3*c4/3U0-*/4U16-*%16>=c3"),
    dict(nombre="hash-vec", version="2.0.0", frag=app_hash_vec(),
         llaves="-",
         dependencias="hash-vec>=2.0.0,<3.0.0",
         externos=("hash-vec.cubetas@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1W4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                   "hash-vec.inserta@0p>3c!124567~>!01234567#0R4:c3=1-4294967295/1R4:c3/2X8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1,"
                   "hash-vec.busca@0p>3c6c!12457~>!01234567#0R4:c3=1-4294967295/1R4:c3/2R8:c4/3U0-*<c4/4U16-*^2/5U0-*=c4-1")),
    dict(nombre="ordena-radix", version="1.0.0",
         frag=app_ordena_radix(), llaves="-",
         dependencias="ordena-radix>=1.0.0,<2.0.0",
         externos="ordena-radix.ordena@0p>3s6h!12457#0X8:c3=0-4294967295/1X8:c3/2X8:65536/3U0-*"),
    dict(nombre="suma-ancha", version="1.0.0",
         frag=app_suma_ancha(), llaves="-",
         dependencias="suma-ancha>=1.0.0,<2.0.0",
         externos="suma-ancha.suma@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*"),
    dict(nombre="filtro-columna", version="1.0.0",
         frag=app_filtro_columna(), llaves="-",
         dependencias="filtro-columna>=1.0.0,<2.0.0",
         externos="filtro-columna.filtra@0p>3c6s!12457~>!01234567#0R8:c5/1R8:c5=0-100/2R8:c5=0-1/3W8:c5/4X8:c5/5U0-*/6U0-100"),
    dict(nombre="pool-lote", version="1.0.0",
         frag=app_pool_lote(), llaves="hilos",
         dependencias="pool-lote>=1.0.0,<2.0.0",
         externos="pool-lote.suma_lote@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*/3U0-*/4U1-*/5U1-*/6W8:c4/7X8:4"),
    dict(nombre="filtro-u8", version="2.0.0",
         frag=app_filtro_u8(), llaves="-",
         dependencias="filtro-u8>=2.0.0,<3.0.0",
         externos="filtro-u8.filtra@0p>3c6s!12457~>!01234567#0R8:c5/1R1:c5=0-100/2R1:c5=0-1/3W8:c5/4X1:64/5U0-*/6U0-100"),
    dict(nombre="pool-lote-ancho", version="1.0.0",
         frag=app_pool_lote(ancho=True), llaves="hilos",
         dependencias="pool-lote-ancho>=1.0.0,<2.0.0",
         externos="pool-lote-ancho.suma_lote@0p>3s6c!12457~>!01234567#0R8:c1/1U0-*/2U0-*/3U0-*/4U1-*/5U1-*/6W8:c4/7X8:5"),
]


def escribe_registro(directorio=MOD):
    os.makedirs(directorio, exist_ok=True)
    lineas = ["# void manifiesto epoca=2 secuencia=194",
              "# void manifiesto de modulos v44: nombre|version|"
              "archivo|nodos|bytes|fnv1a64|capacidades|"
              "dependencias|exporta|externos|contrato"]
    for m in MODULOS:
        archivo = f"{m['nombre']}-{m['version']}.mod.signos"
        datos = (m["frag"].signos() + "\n").encode("utf-8")
        with open(os.path.join(directorio, archivo), "wb") as f:
            f.write(datos)
        lineas.append("|".join([
            m["nombre"], m["version"], archivo,
            str(len(m["frag"].nodes)), str(len(datos)),
            f"{fnv1a64(datos):016x}", m["capacidades"],
            m["dependencias"], m["exporta"], m["externos"],
            m["contrato"]]))
    with open(os.path.join(directorio, "manifiesto.eco"), "w",
              encoding="utf-8") as f:
        f.write("\n".join(lineas) + "\n")
    for a in APPS:
        with open(os.path.join(directorio, a["nombre"] + ".main.signos"),
                  "w", encoding="utf-8") as f:
            f.write(a["frag"].signos() + "\n")
        with open(os.path.join(directorio, a["nombre"] + ".app"), "w",
                  encoding="utf-8") as f:
            f.write("# void app v44: nombre|version|llaves|"
                    "dependencias|externos\n")
            f.write("|".join([a["nombre"], a["version"], a["llaves"],
                              a["dependencias"], a["externos"]]) + "\n")
    return lineas


TIPOS_FIRMA = set("pubhsmc")
TIPOS_VECTOR = set("yz")
TIPOS_DESCRIPTOR = set("RWXU")


def _valida_secciones(secciones, dueno, firma):
    # secciones: [(texto, tipos o None, obligatoria)] con
    # registros crecientes y sin repetir entre secciones.
    usados = set()
    for seccion, tipos, obligatoria in secciones:
        if obligatoria and not seccion:
            raise ErrorModulo(
                f"contrato sin entrada/salida en {dueno}: {firma}")
        if tipos is not None and len(seccion) % 2:
            raise ErrorModulo(f"contrato impar en {dueno}: {firma}")
        previo = -1
        paso = 2 if tipos is not None else 1
        for i in range(0, len(seccion), paso):
            reg = seccion[i]
            if reg not in "01234567":
                raise ErrorModulo(
                    f"registro imposible en {dueno}: {firma}")
            r = int(reg)
            if r <= previo or r in usados:
                raise ErrorModulo(
                    f"registro repetido/desordenado en {dueno}: "
                    f"{firma}")
            if tipos is not None and seccion[i + 1] not in tipos:
                raise ErrorModulo(
                    f"tipo imposible en {dueno}: {firma}")
            previo = r
            usados.add(r)
    return usados


def _parte_firma(firma, dueno):
    """-> (entrada, salida, pisa, ventrada, vsalida, vpisa)
    como textos; parte vectorial vacia si no hay ~ y parte
    de descriptor #... se valida aparte en valida_firma."""
    if firma.count("~") > 1 or firma.count("#") > 1:
        raise ErrorModulo(f"contrato imposible en {dueno}: {firma}")
    firma = firma.partition("#")[0]
    escalar, sep, vector = firma.partition("~")
    if escalar.count(">") != 1 or escalar.count("!") != 1:
        raise ErrorModulo(f"contrato imposible en {dueno}: {firma}")
    entrada, resto = escalar.split(">")
    salida, pisa = resto.split("!")
    if not sep:
        return entrada, salida, pisa, "", "", ""
    if vector.count(">") != 1 or vector.count("!") != 1:
        raise ErrorModulo(f"contrato imposible en {dueno}: {firma}")
    ventrada, resto = vector.split(">")
    vsalida, vpisa = resto.split("!")
    return entrada, salida, pisa, ventrada, vsalida, vpisa


def _valida_descriptor(desc, dueno, firma):
    """v44: descriptor pelado v42 (#0R1U) o especificado
    completo (#0R4:c3*c4/3U0-*/4U16-*%16>=c3). Mezclar
    pelado con especificado no vale: el contrato de
    largos/rangos es entero o legado, sin medias tintas."""
    def mal():
        raise ErrorModulo(
            f"descriptor imposible en {dueno}: {firma}")
    if "/" not in desc and ":" not in desc and \
            not any(c in desc for c in "-%^=<>'"):
        # Legado v42: campos contiguos campo+acceso.
        if len(desc) < 4 or len(desc) % 2:
            mal()
        for i in range(0, len(desc), 2):
            if desc[i] != str(i // 2) or \
                    desc[i + 1] not in TIPOS_DESCRIPTOR:
                mal()
        if desc[1] == "U":
            mal()
        return
    campos = desc.split("/")
    if not 2 <= len(campos) <= 8:
        mal()
    accesos = []
    refs = set()
    pos_refs = []
    def numero(texto):
        if not texto or len(texto) > 18 or \
                not texto.isdigit() or \
                (len(texto) > 1 and texto[0] == "0"):
            mal()
        return int(texto)
    for idx, campo in enumerate(campos):
        if len(campo) < 3 or campo[0] != str(idx) or \
                campo[1] not in TIPOS_DESCRIPTOR:
            mal()
        acceso, spec = campo[1], campo[2:]
        accesos.append(acceso)
        if idx == 0 and acceso == "U":
            mal()
        if acceso in "RWX":
            m = re.fullmatch(
                r"([1248]):([0-9c*]+)(?:=([0-9]+)-([0-9]+))?",
                spec)
            if not m:
                mal()
            elem = int(m.group(1))
            factores = m.group(2).split("*")
            if not 1 <= len(factores) <= 4:
                mal()
            for factor in factores:
                if factor.startswith("c"):
                    if len(factor) != 2 or \
                            factor[1] not in "01234567":
                        mal()
                    refs.add(int(factor[1]))
                    pos_refs.append((idx, int(factor[1])))
                elif numero(factor) < 1:
                    mal()
            if m.group(3) is not None:
                lo, hi = numero(m.group(3)), numero(m.group(4))
                if lo > hi or hi > (1 << (8 * elem)) - 1:
                    mal()
        else:
            m = re.fullmatch(
                r"([0-9]+)-(\*|[0-9]+)"
                r"(?:%([0-9]+)|\^2)?"
                r"(?:(=|<|>|<=|>=)c([0-7])"
                r"(?:([+-])([0-9]+))?)?",
                spec)
            if not m:
                mal()
            lo = numero(m.group(1))
            if m.group(2) != "*" and lo > numero(m.group(2)):
                mal()
            if m.group(3) is not None:
                k = numero(m.group(3))
                if k < 2 or lo % k:
                    mal()
            if "^2" in spec and (lo < 1 or lo & (lo - 1)):
                mal()
            if m.group(4) is not None:
                ref = int(m.group(5))
                if ref == idx:
                    mal()
                refs.add(ref)
                pos_refs.append((idx, ref))
                if m.group(7) is not None:
                    numero(m.group(7))
    for ref in refs:
        if ref >= len(campos) or accesos[ref] != "U":
            mal()


def valida_firma(firma, dueno="firma"):
    """Contrato tipado v32/v34/v42/v44:
    entrada>salida!pisa[~ventrada>vsalida!vpisa][#desc].
    Registros 0..7 crecientes por seccion, sin repetir entre
    secciones del mismo archivo (escalar o vectorial). Tipos
    escalares p/u/b/h/s/m/c; vectoriales y ymm, z zmm. La
    parte vectorial, si va, declara al menos un registro."""
    if firma is None:
        return None
    if not firma:
        raise ErrorModulo(f"contrato imposible en {dueno}: {firma}")
    entrada, salida, pisa, ventrada, vsalida, vpisa = \
        _parte_firma(firma, dueno)
    _valida_secciones(
        [(entrada, TIPOS_FIRMA, True),
         (salida, TIPOS_FIRMA, True),
         (pisa, None, False)], dueno, firma)
    if "~" in firma:
        usados = _valida_secciones(
            [(ventrada, TIPOS_VECTOR, False),
             (vsalida, TIPOS_VECTOR, False),
             (vpisa, None, False)], dueno, firma)
        if not usados:
            raise ErrorModulo(
                f"contrato vectorial vacio en {dueno}: {firma}")
    if "#" in firma:
        # v42/v44: descriptor en r0p; campos contiguos
        # 0..7 con acceso R/W/X/U y, en v44, largos y
        # rangos por campo. Sin huecos: el importador y
        # el exporta declaran el mismo contrato exacto.
        if not entrada.startswith("0p"):
            raise ErrorModulo(
                f"descriptor sin r0p en {dueno}: {firma}")
        _valida_descriptor(firma.partition("#")[2],
                           dueno, firma)
    return firma


def parte_firma(texto, dueno="firma"):
    """'nombre@firma' -> (nombre, firma validada o None)."""
    if "@" not in texto:
        return texto, None
    nombre, firma = texto.split("@", 1)
    if not nombre or not firma:
        raise ErrorModulo(f"contrato imposible en {dueno}: {texto}")
    return nombre, valida_firma(firma, dueno)


def mascaras_firma(firma):
    """firma validada -> (entrada, salida, pisa, ventrada_y,
    ventrada_z, vsalida_y, vsalida_z, vpisa) como mascaras
    de 8 registros. Entrada/salida z tambien define y."""
    entrada, salida, pisa, ventrada, vsalida, vpisa = \
        _parte_firma(firma, "firma")
    def mascara(seccion, con_tipo):
        m = 0
        paso = 2 if con_tipo else 1
        for i in range(0, len(seccion), paso):
            m |= 1 << int(seccion[i])
        return m
    def mascara_tipo(seccion, tipo):
        m = 0
        for i in range(0, len(seccion), 2):
            if seccion[i + 1] == tipo:
                m |= 1 << int(seccion[i])
        return m
    vey = mascara_tipo(ventrada, "y")
    vez = mascara_tipo(ventrada, "z")
    vsy = mascara_tipo(vsalida, "y")
    vsz = mascara_tipo(vsalida, "z")
    return (mascara(entrada, True), mascara(salida, True),
            mascara(pisa, False), vey | vez, vez,
            vsy | vsz, vsz, mascara(vpisa, False))


def _campos_descriptor(firma):
    """Firma con descriptor especificado v44 -> lista de
    campos parseados; None si no hay # o es legado pelado
    v42 (sin largos/rangos no hay guarda que generar)."""
    if not firma or "#" not in firma:
        return None
    desc = firma.partition("#")[2]
    if "/" not in desc:
        return None
    campos = []
    for idx, campo in enumerate(desc.split("/")):
        acceso, spec = campo[1], campo[2:]
        if acceso in "RWX":
            m = re.fullmatch(
                r"([1248]):([0-9c*]+)(?:=([0-9]+)-([0-9]+))?",
                spec)
            factores = []
            for factor in m.group(2).split("*"):
                if factor.startswith("c"):
                    factores.append(("c", int(factor[1])))
                else:
                    factores.append(("n", int(factor)))
            campos.append(dict(
                idx=idx, acceso=acceso,
                elem=int(m.group(1)), factores=factores,
                cmin=int(m.group(3)) if m.group(3) else None,
                cmax=int(m.group(4)) if m.group(4) else None))
        else:
            m = re.fullmatch(
                r"([0-9]+)-(\*|[0-9]+)"
                r"(?:%([0-9]+)|\^2)?"
                r"(?:(=|<|>|<=|>=)c([0-7])"
                r"(?:([+-])([0-9]+))?)?",
                spec)
            campos.append(dict(
                idx=idx, acceso=acceso, lo=int(m.group(1)),
                hi=None if m.group(2) == "*" else int(m.group(2)),
                mod=int(m.group(3)) if m.group(3) else None,
                pot2="^2" in spec,
                rel=(m.group(4), int(m.group(5)),
                     (1 if m.group(6) == "+" else -1) *
                     int(m.group(7) or 0))
                if m.group(4) else None))
    return campos


def guarda_descriptor(firma, base, real):
    """v45: envoltura generada desde el descriptor
    especificado. Entra con r0=descriptor, guarda r1..r7
    en pila, prueba en corrida: r0 no nulo; cada U en su
    rango con restriccion %k/^2 y relacion contra otro
    campo (desbordamiento del desplazamiento incluido);
    cada puntero con largo calculado sin desbordar u64
    ni bytes, no nulo y alineado al elemento si el largo
    es > 0. v46: si el campo R/X declara contenido
    =min-max no vacuo, escanea cada elemento (1/2/4/8 B,
    2/4 compuesto byte a byte sin leer fuera) y exige
    min <= valor <= max; W es salida y no se escanea
    antes de producirse. v47: si elem=1, min=0, max<=127
    y la firma declara vpisa=01234567 (la guarda puede
    pisar todo el archivo vectorial sin romper ventrada
    ni preservados), el escaneo va AVX2 por bloques de
    32: bit alto de x o de (x&0x7f)+(127-max) marca
    violacion, acumulado con OR por identidad
    a^b^(a&b) porque VEC no tiene OR; la extraccion
    final prueba bits 7..55 con REDQ disperso (suma sin
    cancelacion) y los bytes 7,15,23,31 de cada bloque
    (bit 63 de cada qword, donde REDQ cancelaria) se
    prueban escalar cada 8; resto <32 escalar. v48: si
    elem es 4/8, vpisa=01234567 y el descriptor tiene al
    menos 4 campos, el escaneo va AVX2 por bloques de
    32 B pa' cualquier rango [min,max]: y=x-min y
    b=min-max-1 por carril; hay acarreo de y+b (o sea
    x fuera de rango) si el bit alto de
    (y&b)|((y^b)&~(y+b)) esta puesto. El marcador por
    carril se acumula con OR; pa' extraerlo sin
    cancelacion de REDQ/REDD, el acumulador se guarda
    sobre los primeros 32 B del descriptor, se prueba
    escalar qword a qword y los 4 campos se restauran
    byte a byte (descriptor de arena, como en las apps;
    con menos de 4 campos no hay scratch y va escalar).
    Resto <32 B escalar. Sin vpisa completo, escalar
    como v46.
    Viola -> EXIT 29 sin entrar al
    cuerpo. Bien -> restaura r1..r7 y salta al exporta
    real, asi la guarda preserva todo registro y la pila
    queda como al entrar. No prueba que el puntero
    alcance memoria viva: eso sigue obligacion de quien
    arma el descriptor.
    -> (nodos, etiquetas_usadas) o ([], 0) sin guarda."""
    campos = _campos_descriptor(firma)
    if campos is None:
        return [], 0
    nodos = []
    siguiente = base + 2
    fallo = base + 1

    def n(op, a=0, b=0):
        nodos.append((O[op], a, b))

    def carga(dst, idx):
        tmp = 3 if dst == 2 else 2
        n("MOV", 7, 0)
        if idx:
            n("CONST", tmp, 8 * idx)
            n("ADD", 7, tmp)
        n("LOAD64", dst, 7)

    n("LABEL", base)
    for r in range(1, 8):
        n("PUSH", r)
    n("JZ", 0, fallo)
    for campo in campos:
        idx = campo["idx"]
        if campo["acceso"] == "U":
            carga(1, idx)
            if campo["lo"]:
                n("CONST", 2, campo["lo"])
                n("CMP", 1, 2)
                n("JB", fallo)
            if campo["hi"] is not None:
                n("CONST", 2, campo["hi"])
                n("CMP", 2, 1)
                n("JB", fallo)
            if campo["mod"]:
                n("MOV", 2, 1)
                n("CONST", 7, campo["mod"])
                n("MOD", 2, 7)
                n("JNZ", 2, fallo)
            if campo["pot2"]:
                n("JZ", 1, fallo)
                n("MOV", 2, 1)
                n("CONST", 7, 1)
                n("SUB", 2, 7)
                n("AND", 2, 1)
                n("JNZ", 2, fallo)
            if campo["rel"]:
                op, ref, off = campo["rel"]
                carga(2, ref)
                if off > 0:
                    n("CONST", 7, off)
                    n("ADD", 2, 7)
                    n("CMP", 2, 7)
                    n("JB", fallo)
                elif off < 0:
                    n("CONST", 7, -off)
                    n("CMP", 2, 7)
                    n("JB", fallo)
                    n("SUB", 2, 7)
                if op == "=":
                    n("CMP", 1, 2); n("JNE", fallo)
                elif op == "<":
                    n("CMP", 1, 2); n("JAE", fallo)
                elif op == ">":
                    n("CMP", 2, 1); n("JAE", fallo)
                elif op == "<=":
                    n("CMP", 2, 1); n("JB", fallo)
                else:                    # >=
                    n("CMP", 1, 2); n("JB", fallo)
        else:
            sig = siguiente; siguiente += 1
            n("CONST", 1, 1)
            for tipo, valor in campo["factores"]:
                if tipo == "c":
                    cero = siguiente; fin = siguiente + 1
                    siguiente += 2
                    carga(2, valor)
                    n("JZ", 2, cero)
                    n("CONST", 7, MASCARA)
                    n("DIV", 7, 2)
                    n("CMP", 7, 1)
                    n("JB", fallo)
                    n("MUL", 1, 2)
                    n("JMP", fin)
                    n("LABEL", cero)
                    n("CONST", 1, 0)
                    n("LABEL", fin)
                else:
                    n("CONST", 2, valor)
                    n("CONST", 7, MASCARA)
                    n("DIV", 7, 2)
                    n("CMP", 7, 1)
                    n("JB", fallo)
                    n("MUL", 1, 2)
            if campo["elem"] > 1:
                n("CONST", 2, MASCARA // campo["elem"])
                n("CMP", 2, 1)
                n("JB", fallo)
            n("JZ", 1, sig)
            carga(2, idx)
            n("JZ", 2, fallo)
            if campo["elem"] > 1:
                n("MOV", 3, 2)
                n("CONST", 7, campo["elem"] - 1)
                n("AND", 3, 7)
                n("JNZ", 3, fallo)
            # v46 escaneo de contenido de entrada R/X.
            # r1=restantes, r2=cursor, r3=valor, r4=byte.
            cmin, cmax = campo["cmin"], campo["cmax"]
            tope = (1 << (8 * campo["elem"])) - 1
            if (campo["acceso"] in "RX" and cmin is not None
                    and (cmin > 0 or cmax < tope)):
                # v47 ruta vectorial u8 0..hi<=127 solo si
                # vpisa declara todo el archivo vectorial.
                if (campo["elem"] == 1 and cmin == 0
                        and cmax <= 127
                        and _parte_firma(firma, "firma")[5]
                        == "01234567"):
                    vgiro = siguiente
                    vfin = siguiente + 1
                    tgiro = siguiente + 2
                    tfin = siguiente + 3
                    siguiente += 4
                    sesgo = (127 - cmax) * 0x0101010101010101
                    n("CONST", 7, 0x8080808080808080)
                    n("VEC", 4, voidc.pack_vec_reg("BCASTQ", 7))
                    n("CONST", 7, 0x7F7F7F7F7F7F7F7F)
                    n("VEC", 5, voidc.pack_vec_reg("BCASTQ", 7))
                    n("CONST", 7, sesgo)
                    n("VEC", 6, voidc.pack_vec_reg("BCASTQ", 7))
                    n("VEC", 0, voidc.pack_vec_reg("ZERO", 0))
                    n("CONST", 3, 0)
                    n("MOV", 5, 2)
                    n("MOV", 6, 1)
                    n("LABEL", vgiro)
                    n("CONST", 7, 32)
                    n("CMP", 1, 7)
                    n("JB", vfin)
                    n("VEC", 1, voidc.pack_vec_mem(
                        "LOAD", 2, 3, 1, 0))
                    n("VEC", 2, voidc.pack_vec_reg("MOV", 1))
                    n("VEC", 2, voidc.pack_vec_reg("AND", 4))
                    n("VEC", 1, voidc.pack_vec_reg("AND", 5))
                    n("VEC", 1, voidc.pack_vec_reg("ADDQ", 6))
                    n("VEC", 1, voidc.pack_vec_reg("AND", 4))
                    # viol = alto OR sesgado, OR por identidad.
                    n("VEC", 7, voidc.pack_vec_reg("MOV", 2))
                    n("VEC", 7, voidc.pack_vec_reg("AND", 1))
                    n("VEC", 1, voidc.pack_vec_reg("XOR", 2))
                    n("VEC", 1, voidc.pack_vec_reg("XOR", 7))
                    # acc |= viol, misma identidad.
                    n("VEC", 7, voidc.pack_vec_reg("MOV", 0))
                    n("VEC", 7, voidc.pack_vec_reg("AND", 1))
                    n("VEC", 0, voidc.pack_vec_reg("XOR", 1))
                    n("VEC", 0, voidc.pack_vec_reg("XOR", 7))
                    n("CONST", 7, 32)
                    n("ADD", 2, 7)
                    n("SUB", 1, 7)
                    n("JMP", vgiro)
                    n("LABEL", vfin)
                    for pos in (7, 15, 23, 31, 39, 47, 55):
                        n("CONST", 7, 1 << pos)
                        n("VEC", 2, voidc.pack_vec_reg(
                            "BCASTQ", 7))
                        n("VEC", 1, voidc.pack_vec_reg("MOV", 0))
                        n("VEC", 1, voidc.pack_vec_reg("AND", 2))
                        n("VEC", 3, voidc.pack_vec_reg("REDQ", 1))
                        n("JNZ", 3, fallo)
                    # Bytes 7,15,23,31 de cada bloque: bit 63
                    # de cada qword, REDQ cancelaria pares.
                    n("SUB", 6, 1)      # cubiertos por vector
                    n("CONST", 3, 7)
                    n("LABEL", tgiro)
                    n("CMP", 3, 6)
                    n("JAE", tfin)
                    n("LOAD8X", 4, voidc.pack_x(5, 3, 1, 0))
                    n("CONST", 7, cmax)
                    n("CMP", 7, 4)
                    n("JB", fallo)
                    n("CONST", 7, 8)
                    n("ADD", 3, 7)
                    n("JMP", tgiro)
                    n("LABEL", tfin)
                    n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
                elif (campo["elem"] in (4, 8)
                        and len(campos) >= 4
                        and _parte_firma(firma, "firma")[5]
                        == "01234567"):
                    # v48 ruta vectorial u32/u64, rango
                    # completo: y=x-cmin, b=cmin-cmax-1;
                    # acarreo de y+b = x fuera de rango.
                    vgiro = siguiente
                    vfin = siguiente + 1
                    siguiente += 2
                    elem = campo["elem"]
                    carriles = 32 // elem
                    mascara = (1 << (8 * elem)) - 1
                    suma = "ADDD" if elem == 4 else "ADDQ"
                    bcast = "BCASTD" if elem == 4 else "BCASTQ"
                    for destino, valor in (
                            (3, (-cmin) & mascara),
                            (4, (cmin - cmax - 1) & mascara),
                            (5, mascara),
                            (6, 1 << (8 * elem - 1))):
                        n("CONST", 7, valor)
                        n("VEC", destino,
                          voidc.pack_vec_reg(bcast, 7))
                    n("VEC", 0, voidc.pack_vec_reg("ZERO", 0))
                    n("CONST", 3, 0)
                    n("LABEL", vgiro)
                    n("CONST", 7, carriles)
                    n("CMP", 1, 7)
                    n("JB", vfin)
                    n("VEC", 1, voidc.pack_vec_mem(
                        "LOAD", 2, 3, 1, 0))
                    n("VEC", 1, voidc.pack_vec_reg(suma, 3))
                    # v2 = y & b; v7 = y ^ b; v1 = ~(y + b)
                    n("VEC", 2, voidc.pack_vec_reg("MOV", 1))
                    n("VEC", 2, voidc.pack_vec_reg("AND", 4))
                    n("VEC", 7, voidc.pack_vec_reg("MOV", 1))
                    n("VEC", 7, voidc.pack_vec_reg("XOR", 4))
                    n("VEC", 1, voidc.pack_vec_reg(suma, 4))
                    n("VEC", 1, voidc.pack_vec_reg("XOR", 5))
                    n("VEC", 7, voidc.pack_vec_reg("AND", 1))
                    # viol = v2 OR v7, OR por identidad;
                    # solo el bit alto por carril cuenta.
                    n("VEC", 1, voidc.pack_vec_reg("MOV", 2))
                    n("VEC", 1, voidc.pack_vec_reg("AND", 7))
                    n("VEC", 7, voidc.pack_vec_reg("XOR", 2))
                    n("VEC", 7, voidc.pack_vec_reg("XOR", 1))
                    n("VEC", 7, voidc.pack_vec_reg("AND", 6))
                    # acc |= viol, misma identidad.
                    n("VEC", 1, voidc.pack_vec_reg("MOV", 0))
                    n("VEC", 1, voidc.pack_vec_reg("AND", 7))
                    n("VEC", 0, voidc.pack_vec_reg("XOR", 7))
                    n("VEC", 0, voidc.pack_vec_reg("XOR", 1))
                    n("CONST", 7, 32)
                    n("ADD", 2, 7)
                    n("CONST", 7, carriles)
                    n("SUB", 1, 7)
                    n("JMP", vgiro)
                    n("LABEL", vfin)
                    # Extraccion exacta: REDQ/REDD cancelaria
                    # marcadores pares. El acumulador va a
                    # los primeros 32 B del descriptor
                    # (campos 0..3 guardados en r4..r7 y
                    # restaurados byte a byte) y se prueba
                    # qword a qword. r1/r2 (resto/cursor)
                    # se preservan en pila.
                    n("PUSH", 1)
                    n("PUSH", 2)
                    for destino, off in ((4, 0), (5, 8),
                                         (6, 16), (7, 24)):
                        if off:
                            n("CONST", 7, off)
                            n("ADD", 7, 0)
                        else:
                            n("MOV", 7, 0)
                        n("LOAD64", destino, 7)
                    n("CONST", 3, 0)
                    n("VEC", 0, voidc.pack_vec_mem(
                        "STORE", 0, 3, 1, 0))
                    for off in (0, 8, 16, 24):
                        if off:
                            n("CONST", 1, off)
                            n("ADD", 1, 0)
                        else:
                            n("MOV", 1, 0)
                        n("LOAD64", 1, 1)
                        n("JNZ", 1, fallo)
                    for origen, off in ((4, 0), (5, 8),
                                        (6, 16), (7, 24)):
                        if off:
                            n("CONST", 1, off)
                            n("ADD", 1, 0)
                        else:
                            n("MOV", 1, 0)
                        n("STORE64", 1, origen)
                    n("POP", 2)
                    n("POP", 1)
                    n("VEC", 0, voidc.pack_vec_reg("UPPER", 0))
                giro = siguiente; siguiente += 1
                n("LABEL", giro)
                n("JZ", 1, sig)
                if campo["elem"] == 1:
                    n("LOAD8", 3, 2)
                elif campo["elem"] == 8:
                    n("LOAD64", 3, 2)
                else:
                    n("LOAD8", 3, 2)
                    for k in range(1, campo["elem"]):
                        n("MOV", 4, 2)
                        n("CONST", 7, k)
                        n("ADD", 4, 7)
                        n("LOAD8", 4, 4)
                        n("CONST", 7, 8 * k)
                        n("SHL", 4, 7)
                        n("OR", 3, 4)
                if cmin > 0:
                    n("CONST", 7, cmin)
                    n("CMP", 3, 7)
                    n("JB", fallo)
                if cmax < tope:
                    n("CONST", 7, cmax)
                    n("CMP", 7, 3)
                    n("JB", fallo)
                n("CONST", 7, campo["elem"])
                n("ADD", 2, 7)
                n("CONST", 7, 1)
                n("SUB", 1, 7)
                n("JMP", giro)
            n("LABEL", sig)
    for r in range(7, 0, -1):
        n("POP", r)
    n("JMP", real)
    n("LABEL", fallo)
    n("CONST", 7, 29)
    n("EXIT", 7)
    return nodos, siguiente - base


# Declaraciones y nodos de programa: en un fragmento tipado
# no viven. Una llave escondida en el fragmento otorgaria el
# efecto sin pasar por capacidades de la app; FORMA/HUELLA
# romperian el compuesto. Se rechaza en todo el fragmento,
# alcanzable o no, porque el compilador ve el grafo entero.
DECLARACIONES = {O[k] for k in (
    "FORMA", "LLAVE_RED_LEER", "SIN_DISCO", "ARENA",
    "PRESUPUESTO_MS", "PRUEBA_RIESGO", "N", "REPS",
    "EFECTO_DISCO", "EFECTO_RED_ENVIAR", "SIN_RED_ENVIAR",
    "HUELLA", "LLAVE_DISCO_LEER", "FUENTE_ARCHIVO",
    "ACCION_REVOCA_SIM", "LLAVE_SESION_REVOCAR",
    "HUMANO_APRUEBA", "SOMBRA", "REGISTRO",
    "LLAVE_DISCO_ESCRIBIR", "LLAVE_HILO", "LLAVE_RED",
    "LLAVE_TIEMPO", "LLAVE_ARCHIVO_LEER",
    "LLAVE_ARCHIVO_ESCRIBIR")}
ALU = {O[k] for k in ("ADD", "SUB", "MUL", "DIV", "MOD",
                      "AND", "OR", "XOR", "SHL", "SHR")}
ESCRIBE_A = ALU | {O[k] for k in (
    "CONST", "MOV", "LOAD8", "LOAD64", "ALLOC", "POP",
    "LOAD8X", "LOAD64X")}


def _tiene_descriptor(firma):
    """True si la firma declara descriptor de memoria.
    Sin descriptor, escribir memoria no esta declarado:
    STORE se rechaza. Con descriptor se acepta aunque los
    campos sean R: hay cuerpos legitimos que usan el
    propio descriptor como scratch restaurado (pesos() de
    hash-vec busca, firma todo R), y el cuerpo no acota el
    puntero calculado al campo en ningun caso; la guarda
    valida el descriptor, no la aritmetica. La distincion
    R/W queda como declaracion, no como prueba."""
    return bool(firma) and "#" in firma


def _lee_paquete(b, campos):
    """Mascara de registros leidos en campos de 3 bits
    del paquete b en los desplazamientos dados."""
    m = 0
    for desp in campos:
        m |= 1 << ((b >> desp) & 7)
    return m


def _mascaras_nodo(op, a, b, dueno):
    """(escribe, define, vescribe, vdefine_y, vdefine_z,
    vrequiere_y, vrequiere_z, delta_pila, upper, lee,
    escribe_memoria) de un nodo que no es CALL.
    Plantillas syscall preservan los 8 registros
    escalares salvo destino (ver voidc.py).
    VEC/ANCHO escriben el archivo vectorial compartido
    ymm/zmm 0..7: definir ymm define tambien zmm (parte
    alta a cero), op= no define de la nada y exige destino
    y fuente definidos, STORE/RED exigen fuente definida,
    UPPER pisa los 8 y convierte y definido en z definido.
    DETECTA define solo el escalar destino.
    lee: registros escalares que el nodo lee; el cuerpo
    exige que esten definidos en todo camino (entrada o
    definidos antes), asi leer un registro no declarado
    en la firma ya no verifica. escribe_memoria: STORE/
    ADD64X/STORE vectorial/atomicos; solo verifica si el
    descriptor esta declarado."""
    if op in (O["VEC"], O["ANCHO"]):
        ancho = op == O["ANCHO"]
        valido = (voidc.ancho_valido(a, b) if ancho
                  else voidc.vec_valido(a, b))
        if not 0 <= a < 8 or not valido:
            raise ErrorModulo(
                f"contrato cuerpo SIMD imposible en {dueno}")
        sub = b & (31 if ancho else 15)
        src = (b >> (5 if ancho else 4)) & 7
        bit = 1 << a
        # req como (y,z) de un registro: z exige y tambien
        # porque el estado mantiene z subset y.
        def requiere(*regs):
            m = 0
            for r in regs:
                m |= 1 << r
            return (m, m) if ancho else (m, 0)
        # Memoria (LOAD/STORE/ADDQM): base+indice escalares
        # en el paquete tras la sub-op. Broadcast: fuente
        # escalar. El resto no lee escalar.
        if sub in (1, 2, 13):
            pack = b >> (5 if ancho else 4)
            lee = (1 << (pack & 7)) | (1 << ((pack >> 3) & 7))
        elif sub in (8, 9):              # BCAST lee escalar
            lee = 1 << src
        else:
            lee = 0
        escribe_mem = sub == 2           # STORE (ADDQM lee)
        if ancho and sub == voidc.ANCHO_SUB["DETECTA"]:
            return bit, bit, 0, 0, 0, 0, 0, 0, False, 0, False
        if sub == 15:                    # UPPER
            return 0, 0, 255, 0, 0, 0, 0, 0, True, 0, False
        if sub in (0, 1, 8, 9, 12):      # ZERO LOAD BCAST MOV
            ry, rz = requiere(src) if sub == 12 else (0, 0)
            return (0, 0, bit, bit, bit, ry, rz, 0, False,
                    lee, False)
        if sub == 2:                     # STORE lee vec a
            ry, rz = requiere(a)
            return 0, 0, 0, 0, 0, ry, rz, 0, False, lee, True
        if sub in (10, 11):              # RED define escalar a
            ry, rz = requiere(src)
            return bit, bit, 0, 0, 0, ry, rz, 0, False, 0, False
        # ADDQ/ADDD/XOR/AND/MULLD/ADDQM/SUBQ: dst op= fuente
        ry, rz = requiere(a, src) if sub != 13 else requiere(a)
        return (0, 0, bit, 0, 0, ry, rz, 0, False,
                lee, escribe_mem)
    cero = (0, 0, 0, 0, 0, 0, False, 0, False)
    if op in voidc.REG_A and not 0 <= a < 8:
        raise ErrorModulo(f"contrato cuerpo registro en {dueno}")
    if op in voidc.REG_B and not 0 <= b < 8:
        raise ErrorModulo(f"contrato cuerpo registro en {dueno}")
    if op in voidc.INDEXADAS and (b >> 40 or ((b >> 3) & 7) == 4):
        raise ErrorModulo(f"contrato cuerpo indexado en {dueno}")
    if op == O["HILO"]:
        if not voidc.hilo_valido(a, b):
            raise ErrorModulo(f"contrato cuerpo hilo en {dueno}")
        sub = b & 15
        if sub == voidc.HILO_SUB["SALIDA"]:
            # Terminal del hijo; verifica_cuerpo lo acepta
            # solo en contexto hijo y rechaza en el padre.
            return (0, 0, 0, 0, 0, 0, 0, 0, False,
                    1 << a, False)
        if sub == voidc.HILO_SUB["LANZA"]:
            return (1 << a, 1 << a) + cero
        if sub in (voidc.HILO_SUB["ESPERA"],
                   voidc.HILO_SUB["ATOM_SUMA"],
                   voidc.HILO_SUB["ATOM_CAS"]):
            lee = _lee_paquete(
                b, (4, 7) if sub != voidc.HILO_SUB["ESPERA"]
                else (4,))
            return (1 << a, 1 << a, 0, 0, 0, 0, 0, 0, False,
                    lee, sub != voidc.HILO_SUB["ESPERA"])
        if sub in (voidc.HILO_SUB["FUTEX_ESPERA"],
                   voidc.HILO_SUB["FUTEX_DESPIERTA"]):
            return (0, 0, 0, 0, 0, 0, 0, 0, False,
                    (1 << a) | _lee_paquete(b, (4,)), False)
        return (0, 0) + cero    # BARRERA preserva a
    if op in (O["RED"], O["TIEMPO"], O["ARCHIVO"]):
        valido = {O["RED"]: voidc.red_valido,
                  O["TIEMPO"]: voidc.tiempo_valido,
                  O["ARCHIVO"]: voidc.archivo_valido}[op]
        if not valido(a, b):
            raise ErrorModulo(f"contrato cuerpo efecto en {dueno}")
        sub = b & 15
        if op == O["RED"]:
            if sub == voidc.RED_SUB["EPOLL_CREA"]:
                lee = 0
            elif sub == voidc.RED_SUB["APAGA"]:
                lee = _lee_paquete(b, (4,))
            elif sub in (voidc.RED_SUB["LEE"],
                         voidc.RED_SUB["ESCRIBE"],
                         voidc.RED_SUB["ESPERA"],
                         voidc.RED_SUB["EPOLL_AGREGA"],
                         voidc.RED_SUB["EPOLL_CAMBIA"],
                         voidc.RED_SUB["EPOLL_QUITA"],
                         voidc.RED_SUB["EPOLL_ESPERA"],
                         voidc.RED_SUB["EPOLL_ESPERA0"]):
                lee = _lee_paquete(b, (4, 7, 10))
            else:
                lee = _lee_paquete(b, (4,))
        elif op == O["TIEMPO"]:
            if sub in (voidc.TIEMPO_SUB["AHORA"],
                       voidc.TIEMPO_SUB["CREA"],
                       voidc.TIEMPO_SUB["PARED"]):
                lee = 0
            elif sub == voidc.TIEMPO_SUB["ARMA"]:
                lee = _lee_paquete(b, (4, 7))
            else:
                lee = _lee_paquete(b, (4,))
        else:
            if sub in (voidc.ARCHIVO_SUB["LEE_EN"],
                       voidc.ARCHIVO_SUB["ESCRIBE_EN"]):
                lee = _lee_paquete(b, (4, 7, 10, 13))
            elif sub in (voidc.ARCHIVO_SUB["LEE"],
                         voidc.ARCHIVO_SUB["ESCRIBE"],
                         voidc.ARCHIVO_SUB["BUSCA"]):
                lee = _lee_paquete(b, (4, 7, 10))
            elif sub == voidc.ARCHIVO_SUB["TRUNCA"]:
                lee = _lee_paquete(b, (4, 7))
            else:
                lee = _lee_paquete(b, (4,))
        return (1 << a, 1 << a, 0, 0, 0, 0, 0, 0, False,
                lee, False)
    if op == O["READFILE"]:
        if a == b:
            raise ErrorModulo(f"contrato cuerpo leer en {dueno}")
        m = (1 << a) | (1 << b)
        return (m, m) + cero
    if op == O["WRITEFILE"]:
        return (0, 0, 0, 0, 0, 0, 0, 0, False,
                (1 << a) | (1 << b), False)
    if op == O["POP"]:
        return (1 << a, 1 << a, 0, 0, 0, 0, 0, -1, False, 0, False)
    if op == O["PUSH"]:
        return (0, 0, 0, 0, 0, 0, 0, 1, False, 1 << a, False)
    if op == O["EXIT"]:
        raise ErrorModulo(f"contrato cuerpo no vuelve en {dueno}")
    if op in voidc.INDEXADAS:
        lee = (1 << (b & 7)) | (1 << ((b >> 3) & 7))
        if op in (O["STORE8X"], O["STORE64X"]):
            return (0, 0, 0, 0, 0, 0, 0, 0, False,
                    lee | (1 << a), True)
        if op == O["ADD64X"]:
            return (0, 0, 0, 0, 0, 0, 0, 0, False,
                    lee | (1 << a), True)
        return (1 << a, 1 << a, 0, 0, 0, 0, 0, 0, False,
                lee, False)
    if op in (O["STORE8"], O["STORE64"]):
        return (0, 0, 0, 0, 0, 0, 0, 0, False,
                (1 << a) | (1 << b), True)
    if op in ALU or op == O["CMP"]:
        return ((1 << a, 1 << a) if op in ALU else (0, 0)) + \
            (0, 0, 0, 0, 0, 0, False, (1 << a) | (1 << b), False)
    if op == O["MOV"]:
        return (1 << a, 1 << a, 0, 0, 0, 0, 0, 0, False,
                1 << b, False)
    if op in (O["LOAD8"], O["LOAD64"], O["ALLOC"]):
        return (1 << a, 1 << a, 0, 0, 0, 0, 0, 0, False,
                1 << b, False)
    if op in (O["JZ"], O["JNZ"], O["PRINT"]):
        return (0, 0, 0, 0, 0, 0, 0, 0, False, 1 << a, False)
    if op in ESCRIBE_A:
        return (1 << a, 1 << a) + cero
    return (0, 0) + cero


def verifica_cuerpo(nodos, etiqueta, firma, externos, dueno,
                    raices=()):
    """v34: el fragmento cumple su firma por dentro.

    CFG alcanzable desde la etiqueta exportada, conservador
    sin contexto de llamada: un RET vuelve a la continuacion
    de cualquier CALL interno alcanzable. En todo nodo
    alcanzable del padre, escribe subset salida|pisa
    (preserva el resto, entrada incluida); en todo RET
    alcanzable la salida ya esta definida en cualquier
    camino y la pila de usuario esta como al entrar a esa
    llamada. CALL externo usa la firma esperada (sin firma
    no se puede probar: rechaza) y su entrada debe estar
    definida; CALL interno se sigue en el CFG.
    Endurecimiento: todo registro leido debe estar definido
    en todo camino (entrada o definido antes), asi leer un
    registro no declarado en la firma rechaza; escribir
    memoria (STORE/ADD64X/STORE vectorial/atomicos) exige
    descriptor declarado; HILO LANZA se sigue
    en contexto hijo con los registros heredados en el
    punto de lanzamiento (el hijo no pisa los del llamador,
    pero EXIT, STORE sin descriptor y lectura sin definir
    en el hijo rechazan, y SALIDA solo vale en el hijo);
    codigo inalcanzable desde la exporta y las demas raices
    (otras exporta del modulo) rechaza.
    No prueba terminacion ni rangos de memoria: un loop
    infinito sin RET se rechaza por no volver, pero ciclos
    con RET en alguna rama no garantizan que esa rama se
    tome, y con descriptor el puntero calculado no se
    acota al campo declarado (la guarda valida el
    descriptor, no la aritmetica del cuerpo)."""
    (entrada, salida, pisa, vent_y, vent_z,
     vsal_y, vsal_z, vpisa) = mascaras_firma(firma)
    permitido = salida | pisa
    vpermitido = vsal_y | vpisa
    desc_escribe = _tiene_descriptor(firma)
    etiquetas = {}
    for i, (op, a, b) in enumerate(nodos):
        if op in DECLARACIONES or not 21 <= op <= 73:
            raise ErrorModulo(
                f"contrato cuerpo declaracion en {dueno}")
        if op == O["LABEL"]:
            if not 1 <= a < EXTERNO_BASE or a in etiquetas:
                raise ErrorModulo(
                    f"contrato cuerpo etiqueta en {dueno}")
            etiquetas[a] = i
    if etiqueta not in etiquetas:
        raise ErrorModulo(f"contrato cuerpo sin exporta en {dueno}")
    inicio = etiquetas[etiqueta]
    # Estado por (nodo, contexto): 0 padre, 1 hijo LANZA.
    definido = {(inicio, 0): entrada}
    vdef_y = {(inicio, 0): vent_y}
    vdef_z = {(inicio, 0): vent_z}
    profundidad = {(inicio, 0): 0}
    cola = [(inicio, 0)]
    llamadas_internas = set()      # (nodo, contexto)
    rets = set()                   # RET en contexto padre

    def destino(etq):
        if etq not in etiquetas:
            raise ErrorModulo(
                f"contrato cuerpo salto fantasma en {dueno}")
        return etiquetas[etq]

    def propaga(clave, def_salida, vdefy_salida, vdefz_salida,
                prof_salida):
        if clave not in definido:
            definido[clave] = def_salida
            vdef_y[clave] = vdefy_salida
            vdef_z[clave] = vdefz_salida
            profundidad[clave] = prof_salida
            cola.append(clave)
            return
        if profundidad[clave] != prof_salida:
            raise ErrorModulo(
                f"contrato cuerpo pila en {dueno}")
        nuevo = definido[clave] & def_salida
        nuevo_y = vdef_y[clave] & vdefy_salida
        nuevo_z = vdef_z[clave] & vdefz_salida
        if (nuevo, nuevo_y, nuevo_z) != \
                (definido[clave], vdef_y[clave], vdef_z[clave]):
            definido[clave], vdef_y[clave], vdef_z[clave] = \
                nuevo, nuevo_y, nuevo_z
            cola.append(clave)

    while cola:
        i, ctx = cola.pop()
        op, a, b = nodos[i]
        siguiente = i + 1 if i + 1 < len(nodos) else None

        def cae():
            if siguiente is None:
                raise ErrorModulo(
                    f"contrato cuerpo cae fuera en {dueno}")
            return siguiente

        if op == O["RET"]:
            if ctx == 0:
                rets.add(i)
                for c, cctx in list(llamadas_internas):
                    if cctx != 0:
                        continue
                    if c + 1 >= len(nodos):
                        raise ErrorModulo(
                            f"contrato cuerpo cae fuera en {dueno}")
                    propaga((c + 1, 0), definido[(i, ctx)],
                            vdef_y[(i, ctx)], vdef_z[(i, ctx)],
                            profundidad[(i, ctx)])
            else:
                # RET del hijo: vuelve a continuaciones de
                # CALL internos hechos en contexto hijo.
                for c, cctx in list(llamadas_internas):
                    if cctx != 1:
                        continue
                    if c + 1 >= len(nodos):
                        raise ErrorModulo(
                            f"contrato cuerpo cae fuera en {dueno}")
                    propaga((c + 1, 1), definido[(i, ctx)],
                            vdef_y[(i, ctx)], vdef_z[(i, ctx)],
                            profundidad[(i, ctx)])
            continue
        if op == O["HILO"] and (b & 15) == \
                voidc.HILO_SUB["SALIDA"]:
            if ctx == 0:
                raise ErrorModulo(
                    f"contrato cuerpo salida en padre en {dueno}")
            if not 0 <= a < 8 or not voidc.hilo_valido(a, b):
                raise ErrorModulo(
                    f"contrato cuerpo hilo en {dueno}")
            if (1 << a) & ~definido[(i, ctx)]:
                raise ErrorModulo(
                    f"contrato cuerpo lee sin definir en {dueno}: "
                    f"lee {1 << a:08b} definido "
                    f"{definido[(i, ctx)]:08b}")
            continue
        lee = 0
        escribe_memoria = False
        if op == O["CALL"] and a >= EXTERNO_BASE:
            idx = a - EXTERNO_BASE
            if idx >= len(externos) or externos[idx] is None:
                raise ErrorModulo(
                    f"contrato cuerpo externo sin firma en {dueno}")
            (e2, s2, p2, ve2y, ve2z,
             vs2y, vs2z, vp2) = mascaras_firma(externos[idx])
            escribe, define = s2 | p2, s2
            vescribe = vs2y | vp2
            vdefine_y = vdefine_z = vs2y
            vrequiere_y, vrequiere_z = ve2y, ve2z
            delta, upper = 0, False
            lee = e2
            sucesores = [(cae(), ctx)]
        elif op == O["CALL"]:
            escribe = define = vescribe = 0
            vdefine_y = vdefine_z = 0
            vrequiere_y = vrequiere_z = delta = 0
            upper = False
            if (i, ctx) not in llamadas_internas:
                llamadas_internas.add((i, ctx))
                # Un RET ya visto ahora tambien vuelve aqui.
                cola.extend((r, ctx) for r in rets) \
                    if ctx == 0 else None
                if ctx == 1:
                    cola.extend(
                        (j, 1) for (j, c2) in list(definido)
                        if c2 == 1 and nodos[j][0] == O["RET"])
            sucesores = [(destino(a), ctx)]
        else:
            (escribe, define, vescribe, vdefine_y, vdefine_z,
             vrequiere_y, vrequiere_z, delta, upper, lee,
             escribe_memoria) = _mascaras_nodo(op, a, b, dueno)
            if op == O["JMP"]:
                sucesores = [(destino(a), ctx)]
            elif op in (O["JEQ"], O["JNE"], O["JB"], O["JAE"],
                        O["JL"], O["JGE"]):
                sucesores = [(destino(a), ctx), (cae(), ctx)]
            elif op in (O["JZ"], O["JNZ"]):
                sucesores = [(destino(b), ctx), (cae(), ctx)]
            elif op == O["HILO"] and (b & 15) == 0:
                # Padre sigue; hijo se sigue en contexto 1
                # con los registros definidos al lanzar
                # (a del hijo es 0 por la plantilla, pero
                # definido no se amplia: conservador) y
                # pila propia desde cero.
                sucesores = [(cae(), ctx)]
                hijo = destino(b >> 4)
                propaga((hijo, 1), definido[(i, ctx)],
                        vdef_y[(i, ctx)], vdef_z[(i, ctx)], 0)
            else:
                sucesores = [(cae(), ctx)]
        if ctx == 0 and escribe & ~permitido:
            raise ErrorModulo(
                f"contrato cuerpo pisa no declarado en {dueno}: "
                f"escribe {escribe:08b} permitido {permitido:08b}")
        if ctx == 0 and vescribe & ~vpermitido:
            raise ErrorModulo(
                f"contrato cuerpo pisa vectorial no declarado "
                f"en {dueno}: escribe {vescribe:08b} "
                f"permitido {vpermitido:08b}")
        if lee & ~definido[(i, ctx)]:
            raise ErrorModulo(
                f"contrato cuerpo lee sin definir en {dueno}: "
                f"lee {lee:08b} definido "
                f"{definido[(i, ctx)]:08b}")
        if escribe_memoria and not desc_escribe:
            raise ErrorModulo(
                f"contrato cuerpo escribe memoria sin "
                f"descriptor declarado en {dueno}")
        if (vrequiere_y & ~vdef_y[(i, ctx)]) or \
                (vrequiere_z & ~vdef_z[(i, ctx)]):
            raise ErrorModulo(
                f"contrato cuerpo vector sin definir en {dueno}")
        if delta < 0 and profundidad[(i, ctx)] <= 0:
            raise ErrorModulo(f"contrato cuerpo pila en {dueno}")
        def_salida = definido[(i, ctx)] | define
        vdefy_salida = vdef_y[(i, ctx)] | vdefine_y
        vdefz_salida = vdef_z[(i, ctx)] | vdefine_z
        if upper:
            vdefz_salida |= vdef_y[(i, ctx)]
        prof_salida = profundidad[(i, ctx)] + delta
        for s, sctx in sucesores:
            propaga((s, sctx), def_salida, vdefy_salida,
                    vdefz_salida, prof_salida)
    if not rets:
        raise ErrorModulo(f"contrato cuerpo no vuelve en {dueno}")
    profundidades_llamada = {
        profundidad[(c, 0)] for c, cctx in llamadas_internas
        if cctx == 0}
    for i in rets:
        if definido[(i, 0)] & salida != salida or \
                vdef_y[(i, 0)] & vsal_y != vsal_y or \
                vdef_z[(i, 0)] & vsal_z != vsal_z:
            raise ErrorModulo(
                f"contrato cuerpo salida sin definir en {dueno}")
        if profundidades_llamada:
            if profundidad[(i, 0)] not in profundidades_llamada:
                raise ErrorModulo(
                    f"contrato cuerpo pila en {dueno}")
        elif profundidad[(i, 0)] != 0:
            raise ErrorModulo(f"contrato cuerpo pila en {dueno}")
    # Inalcanzable: union de raices (esta exporta y las
    # demas del modulo) siguiendo saltos, CALL interno y
    # LANZA; RET/EXIT/SALIDA no caen al siguiente.
    vistos = set()
    pila = [etiquetas[etiqueta]] + [
        etiquetas[r] for r in raices if r in etiquetas]
    while pila:
        i = pila.pop()
        if i in vistos or not 0 <= i < len(nodos):
            continue
        vistos.add(i)
        op, a, b = nodos[i]
        if op in (O["RET"], O["EXIT"]) or (
                op == O["HILO"]
                and (b & 15) == voidc.HILO_SUB["SALIDA"]):
            continue
        if op == O["JMP"]:
            if a in etiquetas:
                pila.append(etiquetas[a])
            continue
        if op == O["CALL"] and a < EXTERNO_BASE:
            if a in etiquetas:
                pila.append(etiquetas[a])
            pila.append(i + 1)   # continuacion al volver
            continue
        if op in (O["JEQ"], O["JNE"], O["JB"], O["JAE"],
                  O["JL"], O["JGE"]):
            if a in etiquetas:
                pila.append(etiquetas[a])
        elif op in (O["JZ"], O["JNZ"]):
            if b in etiquetas:
                pila.append(etiquetas[b])
        elif op == O["HILO"] and (b & 15) == 0:
            if (b >> 4) in etiquetas:
                pila.append(etiquetas[b >> 4])
        pila.append(i + 1)
    if len(vistos) != len(nodos):
        raise ErrorModulo(
            f"contrato cuerpo inalcanzable en {dueno}: "
            f"{len(nodos) - len(vistos)} nodos fuera de "
            f"toda exporta")
    return True


def version_tupla(v):
    partes = v.split(".")
    if len(partes) != 3 or not all(p.isdigit() for p in partes):
        raise ErrorModulo(f"version imposible: {v}")
    return tuple(int(p) for p in partes)


def parsea_dependencias(texto):
    # "mezcla>=2.0.0,<3.0.0;conteo>=1.0.0" -> {nombre: [(op,ver)]}
    deps = {}
    if texto in ("-", ""):
        return deps
    for trozo in texto.split(";"):
        m = re.match(r"^([a-z0-9_-]+)((?:>=|<=|>|<|==)[0-9.]+"
                     r"(?:,(?:>=|<=|>|<|==)[0-9.]+)*)$", trozo)
        if not m:
            raise ErrorModulo(f"dependencia imposible: {trozo}")
        nombre, resto = m.groups()
        reqs = []
        for r in resto.split(","):
            mm = re.match(r"^(>=|<=|>|<|==)([0-9.]+)$", r)
            reqs.append((mm.group(1), version_tupla(mm.group(2))))
        deps.setdefault(nombre, []).extend(reqs)
    return deps


def cumple(version, reqs):
    v = version_tupla(version)
    for op, r in reqs:
        if op == ">=" and not v >= r: return False
        if op == "<=" and not v <= r: return False
        if op == ">" and not v > r: return False
        if op == "<" and not v < r: return False
        if op == "==" and not v == r: return False
    return True


def lee_manifiesto(directorio=MOD, datos=None):
    # F5: datos = bytes ya verificados contra el
    # firmado; no se relee manifiesto.eco de disco
    # (TOCTOU entre verificar firma y usarlo).
    if datos is None:
        ruta = os.path.join(directorio, "manifiesto.eco")
        datos = open(ruta, "rb").read()
    entradas = []
    vistos_mod = set()
    for linea in datos.decode("utf-8").splitlines():
        if not linea or linea.startswith("#"):
            continue
        campos = linea.split("|")
        if len(campos) != 11:
            raise ErrorModulo(f"manifiesto roto: {linea}")
        (nombre, version, archivo, nodos, nbytes, fnv, caps,
         deps, exporta, externos, contrato) = campos
        version_tupla(version)
        # F5: el modulo vive en el registro, sin
        # traversal ni absoluto, y (nombre,version)
        # no se repite (la segunda entrada ganaba
        # segun orden de resolucion).
        if archivo != os.path.basename(archivo) \
                or archivo in ("", ".", ".."):
            raise ErrorModulo(
                f"archivo de modulo inseguro: {archivo}")
        if (nombre, version) in vistos_mod:
            raise ErrorModulo(
                f"modulo duplicado: {nombre} {version}")
        vistos_mod.add((nombre, version))
        exporta_d = {}
        for e in exporta.split(","):
            enombre, resto = e.split("=", 1)
            etiqueta, firma = parte_firma(
                resto, f"{nombre}.{enombre}")
            if not etiqueta.isdigit():
                raise ErrorModulo(
                    f"etiqueta imposible: {nombre}.{enombre}")
            if enombre in exporta_d:
                raise ErrorModulo(f"exporta duplicado: {nombre}.{enombre}")
            exporta_d[enombre] = (int(etiqueta), firma)
        # Si hay firmas, el campo contrato debe decirlas exactas:
        # resumen que miente no enlaza.
        if any(f for _, f in exporta_d.values()):
            esperado = ";".join(
                f"{n}@{f}" for n, (_, f) in exporta_d.items())
            if contrato != esperado:
                raise ErrorModulo(
                    f"contrato no calza exporta: {nombre} "
                    f"{version}")
        entradas.append(dict(
            nombre=nombre, version=version, archivo=archivo,
            nodos=int(nodos), bytes=int(nbytes), fnv=int(fnv, 16),
            capacidades=[] if caps == "-" else caps.split(","),
            dependencias=parsea_dependencias(deps),
            dependencias_texto=deps, exporta=exporta_d,
            externos=[] if externos == "-" else externos.split(","),
            contrato=contrato))
    return entradas


def verifica_huella(entrada, directorio=MOD):
    ruta = os.path.join(directorio, entrada["archivo"])
    if not os.path.exists(ruta):
        raise ErrorModulo(f"falta modulo: {entrada['archivo']}")
    datos = open(ruta, "rb").read()
    if len(datos) != entrada["bytes"] or fnv1a64(datos) != entrada["fnv"]:
        raise ErrorModulo(
            f"huella no calza: {entrada['nombre']} "
            f"{entrada['version']} (manifiesto "
            f"{entrada['fnv']:016x}, disco {fnv1a64(datos):016x})")
    nodos = voidc.de_signos(datos.decode("utf-8"))
    if len(nodos) != entrada["nodos"]:
        raise ErrorModulo(f"nodos no calzan: {entrada['nombre']}")
    return nodos


def resuelve(dependencias_texto, directorio=MOD,
             manifiesto_datos=None):
    """Resuelve con backtracking determinista, aprendizaje
    de conflictos tipo PubGrub v50, propagacion unitaria
    y backjumping dirigido por conflicto v53, y derivacion
    de incompatibilidades con rangos v58, fuentes
    multiples v59, ciclo v60 y marco agotado v61, espejo
    del enlazador en signos.

    Orden de busqueda: propagacion unitaria primero (el
    primer nombre sin asignar, en orden de descubrimiento,
    con cero o una candidata viable que cumple requisitos
    y no completa un nogood); si ninguno es unitario, el
    primer nombre sin asignar. Candidatas de mayor a menor
    version (empate: orden del manifiesto). Asignar
    arrastra sus requisitos; si un requisito nuevo
    contradice un modulo ya asignado, si el nombre no
    existe o si se cierra un ciclo, esa rama muere. Cada
    marco acumula el conjunto de conflicto: asignados
    responsables de que sus candidatas fallen (fuentes de
    requisitos, bloqueadores de nogoods, par en conflicto,
    conjunto del ciclo y conflictos heredados del hijo
    menos la candidata propia). Al agotarse, el marco
    devuelve ese conjunto y el padre solo sigue probando
    si su candidata esta en el; si no, el conflicto salta
    sobre el (backjumping) sin probar sus demas versiones,
    porque ninguna puede deshacer un nogood que no la
    incluye. Sin solucion: ciclo si alguna rama explorada
    cerro ciclo, si no falta si alguna pidio un nombre
    inexistente, si no conflicto. Presupuesto duro de
    100000 candidatas probadas: pasarlo es no-converge, no
    un cuelgue. Devuelve {nombre: entrada} en orden
    topologico (dependencias primero)."""
    registro = lee_manifiesto(directorio, manifiesto_datos)
    indice_registro = {id(e): i for i, e in enumerate(registro)}
    por_nombre = {}
    for e in registro:
        por_nombre.setdefault(e["nombre"], []).append(e)
    for entradas in por_nombre.values():
        # Mayor a menor, estable en empate de version.
        entradas.sort(key=lambda e: version_tupla(e["version"]),
                      reverse=True)
    reqs = []          # [(nombre, op, version, fuente)]
    nombres = []       # orden de descubrimiento
    for nombre, r in parsea_dependencias(
            dependencias_texto).items():
        if nombre not in nombres:
            nombres.append(nombre)
        for op, ver in r:
            reqs.append((nombre, op, ver, None))
    app_reqs = list(reqs)
    elegidos = {}
    razones = set()
    pruebas = [0]
    nogoods = []       # [frozenset(id(entrada))], v50
    nogoods_vistos = set()
    # Incompatibilidades con rangos v58: cada una es una
    # tupla de terminos y bloquea si candidata + asignados
    # satisfacen todos. Termino fuente-requisito:
    # ("req", nombre, lo, hi, destino, op, version) casa
    # una entrada de ese nombre con version en [lo,hi] que
    # impone ese requisito; lo/hi son min/max de las
    # versiones que lo imponen y el predicado de imponerlo
    # hace sano el rango aunque haya huecos. Termino
    # destino: ("verx", nombre, lo, hi, lo_excl, hi_excl,
    # rep, aux) casa version en el rango que viola el
    # requisito. Termino fuente-ausente: ("falta", nombre,
    # lo, hi, destino, rep) casa una entrada en [lo,hi]
    # que depende del nombre ausente. Termino marco v61:
    # ("equiv", nombre, lo, hi, rep) casa una entrada en
    # [lo,hi] equivalente al representante. rep/aux son
    # indices del registro pa' la explicacion v62 y pa'
    # deduplicar como el enlazador en signos.
    rangos = []
    rangos_vistos = set()
    # v63: DAG de derivacion en orden de aprendizaje.
    # Nodo: (tipo 0 exacta/1 rango, indice, causa,
    # antecedentes [seq], ant_over). Causa: 0 raiz/app,
    # 1 falta, 2 fuentes sin candidata, 3 par en
    # conflicto, 4 ciclo, 5 marco agotado. El rango
    # deriva de la exacta del mismo evento; el marco
    # agotado deriva de los bloqueadores que cerraron
    # sus candidatas (hasta 8, resto en ant_over).
    derivacion = []
    seq_exacta = {}
    seq_rango = {}

    def aprende(miembros, causa=0, antecedentes=(),
                ant_over=0):
        conjunto = frozenset(id(e) for e in miembros)
        if len(conjunto) > 8 or len(nogoods) >= 4096:
            if conjunto in nogoods_vistos:
                return seq_exacta[nogoods.index(conjunto)]
            return -1
        if conjunto in nogoods_vistos:
            return seq_exacta[nogoods.index(conjunto)]
        nogoods_vistos.add(conjunto)
        indice = len(nogoods)
        nogoods.append(conjunto)
        seq = len(derivacion)
        seq_exacta[indice] = seq
        derivacion.append((0, indice, causa,
                           list(antecedentes), ant_over))
        return seq

    def aprende_rango(terminos, causa=0, antecedente=-1):
        clave = tuple(terminos)
        if len(clave) > 8 or len(rangos) >= 4096:
            if clave in rangos_vistos:
                return seq_rango[rangos.index(clave)]
            return -1
        if clave in rangos_vistos:
            return seq_rango[rangos.index(clave)]
        rangos_vistos.add(clave)
        indice = len(rangos)
        rangos.append(clave)
        seq = len(derivacion)
        seq_rango[indice] = seq
        derivacion.append(
            (1, indice, causa,
             [antecedente] if antecedente >= 0 else [], 0))
        return seq

    def rango_fuente(entrada, predicado):
        versiones = [version_tupla(e["version"])
                     for e in registro
                     if e["nombre"] == entrada["nombre"]
                     and predicado(e)]
        return min(versiones), max(versiones)

    def aprende_rango_par(fuente, destino_entrada, op, ver,
                          antecedente=-1):
        destino = destino_entrada["nombre"]
        # {fuente en [lo,hi] imponiendo destino op ver,
        #  destino en el rango que viola op ver}. Con ==
        # la violacion no es un rango contiguo: queda el
        # nogood exacto v50.
        if op == "==":
            return
        lo, hi = rango_fuente(
            fuente,
            lambda e: (op, ver) in
            e["dependencias"].get(destino, []))
        infinito = (1 << 21, 1 << 21, 1 << 21)
        if op == ">=":
            vlo, vhi = (0, 0, 0), ver
            vhi_exclusivo = True
        elif op == ">":
            vlo, vhi = (0, 0, 0), ver
            vhi_exclusivo = False
        elif op == "<":
            vlo, vhi = ver, infinito
            vhi_exclusivo = True
        else:  # <=
            vlo, vhi = ver, infinito
            vhi_exclusivo = True
            vlo_exclusivo = True
            aprende_rango([
                ("req", fuente["nombre"], lo, hi, destino,
                 op, ver, indice_registro[id(fuente)],
                 indice_registro[id(destino_entrada)]),
                ("verx", destino, vlo, vhi, True, True,
                 indice_registro[id(destino_entrada)], 0)],
                causa=3, antecedente=antecedente)
            return
        aprende_rango([
            ("req", fuente["nombre"], lo, hi, destino, op,
             ver, indice_registro[id(fuente)],
             indice_registro[id(destino_entrada)]),
            ("verx", destino, vlo, vhi, False, vhi_exclusivo,
             indice_registro[id(destino_entrada)], 0)],
            causa=3, antecedente=antecedente)

    def aprende_rango_falta(fuente, destino,
                            antecedente=-1):
        lo, hi = rango_fuente(
            fuente, lambda e: destino in e["dependencias"])
        aprende_rango([("falta", fuente["nombre"], lo, hi,
                        destino,
                        indice_registro[id(fuente)])],
                       causa=1, antecedente=antecedente)

    def aprende_rango_fuentes(nombre, antecedente=-1):
        # v59: ninguna candidata de nombre cumple los
        # requisitos de la app mas los de las fuentes
        # asignadas. Cada requisito fuente distinto es un
        # termino {fuente en rango que lo impone}; con los
        # requisitos de la app fijos, cualquier asignacion
        # que case todos los terminos deja nombre sin
        # candidata. Mas de 8 terminos: no se aprende,
        # nunca un subconjunto que podria ser sano.
        vistos = set()
        terminos = []
        asignados = {id(e) for e in elegidos.values()}
        for f in registro:
            if id(f) not in asignados:
                continue
            for op, ver in f["dependencias"].get(nombre, []):
                clave = (f["nombre"], op, ver)
                if clave in vistos:
                    continue
                vistos.add(clave)
                lo, hi = rango_fuente(
                    f, lambda e, op=op, ver=ver:
                    (op, ver) in e["dependencias"].get(nombre, []))
                destino_rep = next(
                    e for e in registro if e["nombre"] == nombre)
                terminos.append(("req", f["nombre"], lo, hi,
                                 nombre, op, ver,
                                 indice_registro[id(f)],
                                 indice_registro[id(destino_rep)]))
        if terminos:
            aprende_rango(terminos, causa=2,
                          antecedente=antecedente)

    def aprende_rango_ciclo(camino, antecedente=-1):
        # v60: cada arista del ciclo real es un termino
        # {fuente en rango de versiones que dependen del
        # siguiente nombre}. Si todas casan, el ciclo
        # existe aunque cambien las versiones dentro del
        # rango; un hueco sano que no depende del
        # siguiente no casa. Mas de 8 aristas no se
        # aprende, nunca un subconjunto.
        if len(camino) > 8:
            return
        terminos = []
        for entrada, destino in camino:
            lo, hi = rango_fuente(
                entrada,
                lambda e, destino=destino:
                destino in e["dependencias"])
            terminos.append(("falta", entrada["nombre"],
                             lo, hi, destino,
                             indice_registro[id(entrada)]))
        aprende_rango(terminos, causa=4,
                      antecedente=antecedente)

    def deps_clave(entrada):
        return (frozenset(entrada["dependencias"]),
                frozenset(
                    (dn, op, ver)
                    for dn, dr in
                    entrada["dependencias"].items()
                    for op, ver in dr))

    def equivalente(entrada, rep):
        # v61: misma firma de dependencias y mismo perfil
        # de cumplimiento ante todo requisito que la app o
        # cualquier entrada del registro impone sobre ese
        # nombre. Cambiar rep por una equivalente en una
        # asignacion completa conserva dependencias y
        # cumplimiento de cada requisito, asi que el
        # nogood exacto del marco agotado se deriva al
        # rango de equivalentes sin perder soluciones.
        if entrada["nombre"] != rep["nombre"]:
            return False
        if deps_clave(entrada) != deps_clave(rep):
            return False
        nombre = rep["nombre"]
        requisitos = [(op, ver) for n, op, ver, f in app_reqs
                      if n == nombre]
        for e in registro:
            requisitos.extend(
                e["dependencias"].get(nombre, []))
        return all(
            cumple(entrada["version"], [(op, ver)])
            == cumple(rep["version"], [(op, ver)])
            for op, ver in requisitos)

    def aprende_rango_marco(miembros, antecedente=-1):
        # v61: un termino por miembro del conjunto de
        # conflicto del marco agotado, en orden del
        # registro como el enlazador en signos. Vacio o
        # mas de 8 miembros no aprende, nunca subconjunto.
        if not miembros or len(miembros) > 8:
            return
        indice = {id(e): i for i, e in enumerate(registro)}
        terminos = []
        for rep in sorted(miembros,
                          key=lambda e: indice[id(e)]):
            versiones = [version_tupla(e["version"])
                         for e in registro
                         if equivalente(e, rep)]
            terminos.append(("equiv", rep["nombre"],
                             min(versiones), max(versiones),
                             id(rep)))
        aprende_rango(terminos, causa=5,
                      antecedente=antecedente)

    def casa_termino(termino, entrada):
        v = version_tupla(entrada["version"])
        if termino[0] == "req":
            _, nombre, lo, hi, destino, op, ver, rep, aux = termino
            return (entrada["nombre"] == nombre
                    and lo <= v <= hi
                    and (op, ver) in
                    entrada["dependencias"].get(destino, []))
        if termino[0] == "falta":
            _, nombre, lo, hi, destino, rep = termino
            return (entrada["nombre"] == nombre
                    and lo <= v <= hi
                    and destino in entrada["dependencias"])
        if termino[0] == "equiv":
            _, nombre, lo, hi, rep_id = termino
            return (entrada["nombre"] == nombre
                    and lo <= v <= hi
                    and equivalente(entrada, por_id[rep_id]))
        _, nombre, lo, hi, lo_excl, hi_excl, rep, aux = termino
        if entrada["nombre"] != nombre:
            return False
        if v < lo or (lo_excl and v == lo):
            return False
        if v > hi or (hi_excl and v == hi):
            return False
        return True

    def rango_bloqueador_indice(entrada):
        for i, incompatibilidad in enumerate(rangos):
            completa = True
            for termino in incompatibilidad:
                if casa_termino(termino, entrada):
                    continue
                if not any(casa_termino(termino, e)
                           for e in elegidos.values()):
                    completa = False
                    break
            if completa:
                return i
        return None

    def bloqueador_indice(entrada):
        # (tipo, indice) del primer bloqueador, exactas
        # primero, como ng_blocked en signos.
        asignados = {id(e) for e in elegidos.values()}
        asignados.add(id(entrada))
        for i, ng in enumerate(nogoods):
            if ng <= asignados:
                return (0, i)
        i = rango_bloqueador_indice(entrada)
        return (1, i) if i is not None else None

    def rango_bloqueadores(entrada):
        # Asignados que casan algun termino de la primera
        # incompatibilidad de rangos completada por la
        # candidata; None si ninguna bloquea.
        for incompatibilidad in rangos:
            responsables = set()
            completa = True
            for termino in incompatibilidad:
                if casa_termino(termino, entrada):
                    continue
                casa = [e for e in elegidos.values()
                        if casa_termino(termino, e)]
                if not casa:
                    completa = False
                    break
                responsables |= {id(e) for e in casa}
            if completa:
                return responsables - {id(entrada)}
        return None

    por_id = {id(e): e for e in registro}

    def bloqueada(entrada):
        asignados = {id(e) for e in elegidos.values()}
        asignados.add(id(entrada))
        return (any(ng <= asignados for ng in nogoods)
                or rango_bloqueadores(entrada) is not None)

    def bloqueadores(entrada):
        # Asignados del primer nogood que bloquea la
        # candidata, sin la candidata; si no, los de la
        # primera incompatibilidad de rangos v58; None si
        # no bloquea.
        asignados = {id(e) for e in elegidos.values()}
        asignados.add(id(entrada))
        for ng in nogoods:
            if ng <= asignados:
                return set(ng) - {id(entrada)}
        return rango_bloqueadores(entrada)

    def fuentes_de(nombre):
        return {id(f) for n, op, ver, f in reqs
                if n == nombre and f is not None}

    def cumple_req(version, op, r):
        return cumple(version, [(op, r)])

    def camino_ciclo(nombre):
        # DFS desde nombre siguiendo dependencias de los
        # asignados; si se vuelve a nombre, devuelve las
        # aristas del ciclo real [(entrada, destino)].
        padre = {nombre: None}
        pila = [nombre]
        while pila:
            actual = pila.pop()
            entrada = elegidos.get(actual)
            if entrada is None:
                continue
            for dn in entrada["dependencias"]:
                if dn == nombre:
                    camino = []
                    cur, destino = actual, nombre
                    while True:
                        camino.append((elegidos[cur], destino))
                        if cur == nombre:
                            break
                        destino, cur = cur, padre[cur]
                    return camino
                if dn not in padre:
                    padre[dn] = actual
                    pila.append(dn)
        return None

    def busca():
        # Devuelve True si resuelve; si no, el conjunto de
        # conflicto (ids de asignados responsables). El
        # padre solo sigue si su candidata esta en el;
        # si no, devuelve el conjunto tal cual y el
        # conflicto salta sobre el (backjumping v53).
        sin_asignar = [n for n in nombres
                       if n not in elegidos]
        if not sin_asignar:
            return True
        # Propagacion unitaria: primer nombre con cero o
        # una candidata viable; si ninguno, el primero.
        nombre = sin_asignar[0]
        for n in sin_asignar:
            propias_n = [(op, ver) for rn, op, ver, f in reqs
                         if rn == n]
            viables = 0
            for e in por_nombre.get(n, []):
                if cumple(e["version"], propias_n) and \
                        not bloqueada(e):
                    viables += 1
                    if viables > 1:
                        break
            if viables <= 1:
                nombre = n
                break
        if nombre not in por_nombre:
            razones.add("falta")
            # Orden de signos: dependencias de asignados
            # en orden del registro.
            asignados = {id(e) for e in elegidos.values()}
            fuentes = [e for e in registro
                       if id(e) in asignados
                       and nombre in e["dependencias"]]
            if not fuentes:
                aprende([], causa=0)
                return set()
            for f in fuentes:
                seq = aprende([f], causa=1)
                aprende_rango_falta(f, nombre, seq)
            return {id(f) for f in fuentes}
        propias = [(op, ver) for n, op, ver, f in reqs
                   if n == nombre]
        candidatas = [e for e in por_nombre[nombre]
                      if cumple(e["version"], propias)]
        if not candidatas:
            razones.add("conflicto")
            asignados = {id(e) for e in elegidos.values()}
            miembros = [e for e in registro
                        if id(e) in asignados
                        and nombre in e["dependencias"]]
            seq = aprende(miembros,
                          causa=2 if miembros else 0)
            if miembros:
                aprende_rango_fuentes(nombre, seq)
            return {id(e) for e in miembros}
        conflicto = set()
        for entrada in candidatas:
            bloquea = bloqueadores(entrada)
            if bloquea is not None:
                conflicto |= bloquea
                continue
            pruebas[0] += 1
            if pruebas[0] > 100000:
                raise ErrorModulo("resolucion no converge")
            snap_nombres = len(nombres)
            snap_reqs = len(reqs)
            elegidos[nombre] = entrada
            nuevas = []
            for dn, dr in entrada["dependencias"].items():
                if dn not in nombres:
                    nombres.append(dn)
                for op, ver in dr:
                    reqs.append((dn, op, ver, entrada))
                    nuevas.append((dn, op, ver))
            salto = None
            for dn, op, ver in nuevas:
                if dn in elegidos and not cumple_req(
                        elegidos[dn]["version"], op, ver):
                    razones.add("conflicto")
                    seq = aprende([entrada, elegidos[dn]],
                                  causa=3)
                    aprende_rango_par(entrada, elegidos[dn],
                                      op, ver, seq)
                    if dn != nombre:
                        conflicto.add(id(elegidos[dn]))
                    salto = False
                    break
            camino = (camino_ciclo(nombre)
                      if salto is None else None)
            if camino is not None:
                razones.add("ciclo")
                seq = aprende([e for e, _ in camino],
                              causa=4)
                aprende_rango_ciclo(camino, seq)
                conflicto |= {id(e) for e, _ in camino
                              if e is not entrada}
                salto = False
            if salto is None:
                hijo = busca()
                if hijo is True:
                    return True
                if id(entrada) not in hijo:
                    # Backjumping: el conflicto no incluye
                    # esta eleccion; ninguna otra version
                    # de este nombre lo deshace.
                    del elegidos[nombre]
                    del nombres[snap_nombres:]
                    del reqs[snap_reqs:]
                    return hijo
                conflicto |= hijo - {id(entrada)}
            del elegidos[nombre]
            del nombres[snap_nombres:]
            del reqs[snap_reqs:]
        # Marco agotado: el conjunto de conflicto mas las
        # fuentes que exigen el nombre es incompatible
        # (toda candidata fallo, estaba bloqueada o no
        # cumplia requisitos de esas fuentes).
        conflicto |= fuentes_de(nombre)
        miembros = [por_id[i] for i in conflicto]
        # Antecedentes v63: bloqueadores de candidatas
        # que cumplen requisitos, en orden del registro,
        # distintos, hasta 8 (resto ant_over), espejo de
        # cf_add_blockers_top en signos.
        antecedentes = []
        ant_over = 0
        for e in registro:
            if e["nombre"] != nombre:
                continue
            if not cumple(e["version"], propias):
                continue
            bloquea = bloqueador_indice(e)
            if bloquea is None:
                continue
            seq_b = (seq_exacta[bloquea[1]]
                     if bloquea[0] == 0
                     else seq_rango[bloquea[1]])
            if seq_b in antecedentes:
                continue
            if len(antecedentes) < 8:
                antecedentes.append(seq_b)
            else:
                ant_over += 1
        seq = aprende(miembros, causa=5,
                      antecedentes=antecedentes,
                      ant_over=ant_over)
        aprende_rango_marco(miembros, seq)
        return conflicto

    def explicacion(codigo):
        # v62: hasta 8 incompatibilidades aprendidas mas
        # chicas (rangos antes que exactas en empate, luego
        # orden de aprendizaje), en el formato numerico que
        # imprime el enlazador en signos antes del codigo:
        # 6200 codigo n_exactas n_rangos n_impresas, y por
        # incompatibilidad tipo(0 exacta/1 rango) indice
        # cuenta + payload. Exacta: indices de modulo en
        # orden ascendente. Rango, por termino: tipo
        # (0 req/1 violador/2 falta-ciclo/3 equivalente),
        # representante, lo y hi en componentes, aux,
        # aux2, op y requisito en componentes. Tipo 2:
        # aux/aux2 = FNV-1a 64 del nombre destino en
        # mitades de 32 bits y op = largo del nombre.
        def componentes(ver):
            return list(ver)

        def packed(ver):
            return (ver[0] << 42) | (ver[1] << 21) | ver[2]

        def desde_packed(valor):
            return [valor >> 42, (valor >> 21) & 0x1FFFFF,
                    valor & 0x1FFFFF]

        ops = {">=": 0, "<=": 1, ">": 2, "<": 3, "==": 4}
        candidatos = []
        for i, incompatibilidad in enumerate(rangos):
            candidatos.append((len(incompatibilidad), 0, i, 1))
        for i, ng in enumerate(nogoods):
            candidatos.append((len(ng), 1, i, 0))
        candidatos.sort()
        elegidas = candidatos[:8]
        def payload(tipo, indice):
            datos = []
            if tipo == 0:
                return sorted(
                    indice_registro[i] for i in nogoods[indice])
            for termino in rangos[indice]:
                if termino[0] == "req":
                    (_, nombre, lo, hi, destino, op, ver,
                     rep, aux) = termino
                    datos += [0, rep] + componentes(lo) + \
                        componentes(hi) + [aux, 0, ops[op]] + \
                        componentes(ver)
                elif termino[0] == "verx":
                    (_, nombre, lo, hi, lo_excl, hi_excl,
                     rep, aux) = termino
                    lo_p = packed(lo) + (1 if lo_excl else 0)
                    infinito = (1 << 21, 1 << 21, 1 << 21)
                    hi_p = packed(hi) - (1 if hi_excl
                                         and hi != infinito
                                         else 0)
                    datos += [1, rep] + desde_packed(lo_p) + \
                        desde_packed(hi_p) + [aux, 0, 0, 0, 0, 0]
                elif termino[0] == "falta":
                    _, nombre, lo, hi, destino, rep = termino
                    huella = fnv1a64(destino.encode())
                    datos += [2, rep] + componentes(lo) + \
                        componentes(hi) + \
                        [huella & 0xFFFFFFFF, huella >> 32,
                         len(destino.encode()), 0, 0, 0]
                else:
                    _, nombre, lo, hi, rep_id = termino
                    datos += [3, indice_registro[rep_id]] + \
                        componentes(lo) + componentes(hi) + \
                        [0, 0, 0, 0, 0, 0]
            return datos

        salida = [6200, codigo, len(nogoods), len(rangos),
                  len(elegidas)]
        for cuenta, _, indice, tipo in elegidas:
            salida += [tipo, indice, cuenta]
            salida += payload(tipo, indice)
        # v63: arbol de derivacion completo tras la
        # explicacion: 6300 codigo n_nodos, y por nodo en
        # orden de aprendizaje seq tipo indice causa
        # cuenta n_antecedentes ant_over antecedentes +
        # payload completo. Los antecedentes siempre
        # tienen seq menor: es un DAG, no un ciclo.
        salida += [6300, codigo, len(derivacion)]
        for seq, (tipo, indice, causa, antecedentes,
                  ant_over) in enumerate(derivacion):
            cuenta = (len(nogoods[indice]) if tipo == 0
                      else len(rangos[indice]))
            salida += [seq, tipo, indice, causa, cuenta,
                       len(antecedentes), ant_over]
            salida += antecedentes
            salida += payload(tipo, indice)
        return salida

    if busca() is not True:
        if "ciclo" in razones:
            codigo, mensaje = 22, "ciclo de dependencias"
        elif "falta" in razones:
            codigo, mensaje = 20, "dependencia no existe"
        else:
            codigo, mensaje = 21, "conflicto de version"
        error = ErrorModulo(mensaje)
        error.codigo = codigo
        error.explicacion = explicacion(codigo)
        raise error
    # Orden topologico: DFS desde nombres ordenados, como
    # antes; el ciclo ya se probo rama por rama.
    estado = {}
    orden = []

    def visita(nombre, pila):
        if estado.get(nombre) == 2:
            return
        if estado.get(nombre) == 1:
            raise ErrorModulo("ciclo de dependencias: " +
                              " -> ".join(pila + [nombre]))
        estado[nombre] = 1
        for dn in elegidos[nombre]["dependencias"]:
            if dn not in elegidos:
                raise ErrorModulo(f"dependencia no resuelta: {dn}")
            visita(dn, pila + [nombre])
        estado[nombre] = 2
        orden.append(nombre)

    for nombre in sorted(elegidos):
        visita(nombre, [])
    return {n: elegidos[n] for n in orden}


SALTO_OPS = {O[k] for k in ("JMP", "JEQ", "JNE", "JB", "JAE",
                            "JL", "JGE", "CALL", "LABEL")}
SALTO_REG_OPS = {O[k] for k in ("JZ", "JNZ")}


def reetiqueta(nodos, base, externos_resueltos, dueno):
    """Desplaza etiquetas locales por base y reescribe CALL
    externo 900+i a la etiqueta global resuelta. JZ/JNZ llevan
    la etiqueta en b (a es registro) y HILO LANZA en b>>4:
    v24 lo caza al espejar el enlazador en void."""
    salida = []
    for op, a, b in nodos:
        if op == O["CALL"] and a >= EXTERNO_BASE:
            i = a - EXTERNO_BASE
            if i >= len(externos_resueltos):
                raise ErrorModulo(f"externo imposible en {dueno}")
            a = externos_resueltos[i]
        elif op in SALTO_OPS:
            if a >= EXTERNO_BASE:
                raise ErrorModulo(f"externo imposible en {dueno}")
            a = a + base
        elif op in SALTO_REG_OPS:
            if b >= EXTERNO_BASE:
                raise ErrorModulo(f"externo imposible en {dueno}")
            b = b + base
        elif op == O["HILO"] and (b & 15) == 0:   # LANZA
            if (b >> 4) >= EXTERNO_BASE:
                raise ErrorModulo(f"externo imposible en {dueno}")
            b = (b & 15) | (((b >> 4) + base) << 4)
        salida.append((op, a, b))
    return salida


def _llaves_requeridas(nodos):
    """Capacidades que los efectos del fragmento exigen,
    por op/sub-op. EXTERNA/AZAR/EXTERNA6/RED6 no tienen
    llave en el vocabulario de la app: devuelven su nombre
    como capacidad imposible de otorgar."""
    req = set()
    for op, a, b in nodos:
        if op == O["RED"]:
            req.add("red")
        elif op == O["HILO"]:
            req.add("hilos")
        elif op == O["TIEMPO"]:
            req.add("tiempo")
        elif op == O["READFILE"]:
            req.add("disco.leer")
        elif op == O["WRITEFILE"]:
            req.add("disco.escribir")
        elif op == O["ARCHIVO"]:
            sub = b & 15
            if sub in voidc.ARCHIVO_LEER_SUBS:
                req.add("archivo.leer")
            elif sub in voidc.ARCHIVO_ESCRIBIR_SUBS:
                req.add("archivo.escribir")
            else:
                req.add("archivo.leer|archivo.escribir")
        elif op in (O["EXTERNA"], O["AZAR"], O["EXTERNA6"],
                    O["RED6"]):
            req.add({O["EXTERNA"]: "externa", O["AZAR"]: "azar",
                     O["EXTERNA6"]: "externa6",
                     O["RED6"]: "red6"}[op])
    return req


def _verifica_main(nodos_main, llaves, dueno):
    """El main no se verifica contra firma (es la app),
    pero no puede esconder llaves ni efectos fuera de las
    llaves declaradas por la app: una declaracion LLAVE_*
    en el fragmento main se auto-otorgaria el efecto en el
    compuesto, y EXTERNA/AZAR/RED6 no tienen llave en el
    vocabulario de la app. ARENA si vive en el main."""
    prohibidas = (DECLARACIONES - {O["ARENA"]}) | {
        O[k] for k in ("LLAVE_HILO", "LLAVE_RED", "LLAVE_TIEMPO",
                       "LLAVE_ARCHIVO_LEER",
                       "LLAVE_ARCHIVO_ESCRIBIR", "LLAVE_EXTERNA",
                       "LLAVE_AZAR", "SIN_AZAR", "LLAVE_EXTERNA6",
                       "LLAVE_EXTERNA6B", "LLAVE_RED6")}
    for op, a, b in nodos_main:
        if op in prohibidas or op < 21 and op != O["ARENA"]:
            raise ErrorModulo(
                f"declaracion escondida en main de {dueno}")
    for req in sorted(_llaves_requeridas(nodos_main)):
        if req == "archivo.leer|archivo.escribir":
            if not ({"archivo.leer", "archivo.escribir"}
                    & set(llaves)):
                raise ErrorModulo(
                    f"efecto archivo sin llave en main de {dueno}")
        elif req not in llaves:
            raise ErrorModulo(
                f"efecto {req} sin llave declarada en main "
                f"de {dueno}")



def _es_primo_mr(n):
    if n < 2: return False
    for q in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n % q == 0: return n == q
    d,r=n-1,0
    while d%2==0: d//=2; r+=1
    for a in (2,3,5,7,11,13,17,19,23,29,31,37):
        x=pow(a,d,n)
        if x in (1,n-1): continue
        for _ in range(r-1):
            x=x*x%n
            if x==n-1: break
        else: return False
    return True

def _valida_modulo_rsa(n):
    if n.bit_length()!=2048 or n%2==0:
        raise ErrorModulo("firma (29): modulo RSA debil")
    d=3
    while d<1000:
        if n%d==0: raise ErrorModulo("firma (29): factor chico")
        d+=2
    if n%PIN_MANIFIESTO_E==0 or _es_primo_mr(n):
        raise ErrorModulo("firma (29): modulo RSA debil")

def _verifica_manifiesto_firmado(directorio, pin_n=None):
    """Si el registro trae manifiesto.firmado (VOIDFIR1),
    el manifiesto que se usa debe ser el firmado: embebido
    identico a manifiesto.eco y firma RSA-2048 PKCS#1 v1.5
    SHA-256 valida contra clave-publica.txt junto al
    registro (../clave-publica.txt). Sin clave publica, o
    con firma que no calza, no se enlaza. Sin firmado, el
    registro sigue como antes (FNV, sin autenticidad)."""
    import hashlib
    ruta = os.path.join(directorio, "manifiesto.firmado")
    pin = PIN_MANIFIESTO_N if pin_n is None else pin_n
    if not os.path.exists(ruta):
        raise ErrorModulo("firma (29): sin manifiesto.firmado")
    paquete = open(ruta, "rb").read()
    manifiesto = open(os.path.join(
        directorio, "manifiesto.eco"), "rb").read()
    if len(paquete) < 16 + 1 + 512 or \
            paquete[:8] != b"VOIDFIR1":
        raise ErrorModulo("manifiesto firmado imposible")
    mlen = int.from_bytes(paquete[8:16], "little")
    if len(paquete) != 16 + mlen + 512 or \
            paquete[16:16 + mlen] != manifiesto:
        raise ErrorModulo(
            "manifiesto firmado no calza con manifiesto.eco")
    ruta_pub = os.path.join(
        os.path.dirname(os.path.abspath(directorio)),
        "clave-publica.txt")
    if not os.path.exists(ruta_pub):
        raise ErrorModulo(
            "manifiesto firmado sin clave-publica.txt")
    datos = {}
    for linea in open(ruta_pub, encoding="utf-8"):
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.strip().split("=", 1)
            if k in datos:
                raise ErrorModulo(
                    "clave-publica.txt con campo duplicado")
            datos[k] = v
    try:
        n_pub = int(datos["n"], 16)
        e_pub = int(datos["e"])
    except (KeyError, ValueError):
        raise ErrorModulo("clave-publica.txt imposible")
    firma = int.from_bytes(
        paquete[16 + mlen:16 + mlen + 256], "big")
    n_paq = int.from_bytes(paquete[16 + mlen + 256:], "big")
    # F5: modulo sano de 2048 bits (primo/par/factor
    # pequeno = d calculable desde la publica).
    _valida_modulo_rsa(pin)
    if e_pub != PIN_MANIFIESTO_E or n_pub != pin or n_paq != pin or firma >= pin \
            or n_pub.bit_length() != 2048 \
            or n_pub % 2 == 0 \
            or any(n_pub % p == 0 for p in
                   (3, 5, 7, 11, 13, 17, 19, 23, 29, 31,
                    37, 41, 43, 47, 53, 59, 61, 67, 71,
                    73, 79, 83, 89, 97)):
        raise ErrorModulo(
            "manifiesto firmado con otra clave")
    # v186 anti-replay: primera linea firmada
    # epoca/secuencia, minimo operador por entorno
    # solo puede subir el piso baked 2/194. Entorno
    # invalido veta limpio, sin ValueError crudo.
    import os as _os,re as _re
    _m=_re.match(rb"# void manifiesto epoca=(0|[1-9][0-9]{0,5}) secuencia=(0|[1-9][0-9]{0,5})\n",manifiesto)
    if not _m: raise ErrorModulo("firma (29): manifiesto epoca/secuencia no canonica")
    _ep,_sec=int(_m.group(1)),int(_m.group(2))
    def _min_entorno(nombre):
        crudo = _os.environ.get(nombre)
        if crudo is None:
            return None
        if not _re.fullmatch(r"0|[1-9][0-9]{0,5}", crudo):
            raise ErrorModulo(
                f"firma (29): entorno {nombre} invalido")
        return int(crudo)
    _ep_env = _min_entorno("VOID_ENLACE_EPOCA_MINIMA")
    _sec_env = _min_entorno(
        "VOID_ENLACE_SECUENCIA_MINIMA")
    _piso = (2, 194)
    if _ep_env is not None or _sec_env is not None:
        _cand = (_ep_env if _ep_env is not None else 2,
                 _sec_env if _sec_env is not None
                 else (194 if (_ep_env or 2) == 2 else 0))
        _piso = max(_piso, _cand)
    if (_ep, _sec) < _piso:
        raise ErrorModulo("firma (29): manifiesto replay epoca/secuencia")
    t = bytes.fromhex(
        "3031300d060960864801650304020105000420") + \
        hashlib.sha256(manifiesto).digest()
    bloque = b"\x00\x01" + b"\xff" * (256 - len(t) - 3) + \
        b"\x00" + t
    if pow(firma, e_pub, n_pub).to_bytes(256, "big") != bloque:
        raise ErrorModulo("firma de manifiesto no valida")
    # Marca alta durable opcional del operador:
    # solo tras firma valida. Sin estado, solo
    # piso baked/entorno (declarado, no anti-
    # rollback completo entre corridas).
    _estado = _os.environ.get("VOID_ENLACE_ESTADO")
    if _estado:
        import fcntl as _fcntl, json as _json
        _huella = hashlib.sha256(manifiesto).hexdigest()
        _clave = hashlib.sha256(
            pin.to_bytes(256, "big")).hexdigest()
        _lock_fd = _os.open(
            _estado + ".lock",
            _os.O_CREAT | _os.O_RDWR
            | getattr(_os, "O_NOFOLLOW", 0), 0o600)
        try:
            _fcntl.flock(_lock_fd, _fcntl.LOCK_EX)
            _prev = None
            if _os.path.lexists(_estado):
                if _os.path.islink(_estado):
                    raise ErrorModulo(
                        "firma (29): estado symlink")
                try:
                    _prev = _json.loads(open(
                        _estado, encoding="utf-8").read())
                except (OSError, ValueError):
                    raise ErrorModulo(
                        "firma (29): estado corrupto")
                if not isinstance(_prev, dict) \
                        or set(_prev) != {"v", "clave",
                            "epoca", "secuencia",
                            "sha256"} \
                        or _prev["v"] != 1:
                    raise ErrorModulo(
                        "firma (29): estado esquema")
                _tupla_prev = (_prev["epoca"],
                               _prev["secuencia"])
                if (_ep, _sec) < _tupla_prev:
                    raise ErrorModulo(
                        "firma (29): rollback marca alta")
                if (_ep, _sec) == _tupla_prev and (
                        _prev["sha256"] != _huella
                        or _prev["clave"] != _clave):
                    raise ErrorModulo(
                        "firma (29): equivocacion "
                        "misma epoca/secuencia")
                if _prev["clave"] != _clave and \
                        _ep <= _prev["epoca"]:
                    raise ErrorModulo(
                        "firma (29): otra clave sin "
                        "subir epoca")
            if _prev is None or (_ep, _sec) > (
                    _prev["epoca"], _prev["secuencia"]):
                _tmp = _estado + ".tmp"
                _fd = _os.open(
                    _tmp, _os.O_CREAT | _os.O_WRONLY
                    | _os.O_TRUNC
                    | getattr(_os, "O_NOFOLLOW", 0),
                    0o600)
                try:
                    _os.write(_fd, _json.dumps({
                        "v": 1, "clave": _clave,
                        "epoca": _ep, "secuencia": _sec,
                        "sha256": _huella},
                        sort_keys=True).encode() + b"\n")
                    _os.fsync(_fd)
                finally:
                    _os.close(_fd)
                _os.replace(_tmp, _estado)
                _dfd = _os.open(
                    _os.path.dirname(
                        _os.path.abspath(_estado)),
                    _os.O_RDONLY)
                try:
                    _os.fsync(_dfd)
                finally:
                    _os.close(_dfd)
        finally:
            _os.close(_lock_fd)
    # F5: devolver los bytes verificados; compone los
    # usa sin releer manifiesto.eco (TOCTOU).
    return manifiesto


def compone(app, directorio=MOD, pin_n=None):
    """app: dict nombre/version/llaves/dependencias/externos y
    nodos_main (fragmento ya parseado). Verifica huellas,
    resuelve versiones, exige llaves y enlaza. Devuelve
    (signos, elegidos). Sin escribir nada si algo falla."""
    llaves = [] if app["llaves"] in ("-", "") else app["llaves"].split(",")
    for llave in llaves:
        if llave not in LLAVES:
            raise ErrorModulo(f"llave imposible: {llave}")
    manifiesto_datos = _verifica_manifiesto_firmado(directorio, pin_n=pin_n)
    _verifica_main(app["nodos_main"], llaves, app["nombre"])
    elegidos = resuelve(app["dependencias"], directorio,
                        manifiesto_datos)
    # Huella de cada modulo elegido, contra el manifiesto.
    fragmentos = {}
    for nombre, e in elegidos.items():
        fragmentos[nombre] = verifica_huella(e, directorio)
        for cap in e["capacidades"]:
            if cap not in llaves:
                raise ErrorModulo(
                    f"capacidad no otorgada: {nombre} pide {cap} "
                    f"y la app solo otorga {llaves}")
        # Efectos del cuerpo sin capacidad declarada en el
        # manifiesto no enlazan, aunque la app otorgue la
        # llave para otra cosa.
        for req in sorted(_llaves_requeridas(
                fragmentos[nombre])):
            if req == "archivo.leer|archivo.escribir":
                if not ({"archivo.leer", "archivo.escribir"}
                        & set(e["capacidades"])):
                    raise ErrorModulo(
                        f"capacidad no declarada: {nombre} usa "
                        f"archivo sin declararla")
            elif req not in e["capacidades"]:
                raise ErrorModulo(
                    f"capacidad no declarada: {nombre} usa "
                    f"{req} sin declararla")
        # v34: cada exporta tipado cumple su firma por dentro
        # (pisa/preserva, salida definida, pila balanceada).
        externos_firmas = [
            parte_firma(r, r)[1] for r in e["externos"]]
        # Sin @firma ya no hay legado que enlace sin
        # verificar: toda exporta de modulo elegido lleva
        # contrato y su cuerpo se prueba contra el.
        for enombre, (etiqueta, firma) in e["exporta"].items():
            if firma is None:
                raise ErrorModulo(
                    f"exporta sin firma no enlaza: "
                    f"{nombre}.{enombre}")
            verifica_cuerpo(
                fragmentos[nombre], etiqueta, firma,
                externos_firmas,
                f"{nombre}.{enombre}",
                raices=[et for et, _ in e["exporta"].values()])
    # Etiquetas globales: main usa 1..899 sin desplazar (no
    # define etiquetas en nuestros ejemplos, pero si las
    # define quedan suyas); cada modulo recibe su bloque.
    bases = {}
    siguiente = EXTERNO_BASE
    for nombre, e in elegidos.items():
        bases[nombre] = siguiente
        locales = [a for op, a, b in fragmentos[nombre]
                   if op == O["LABEL"]]
        siguiente += (max(locales) + 1) if locales else 1

    # v45: guardas en corrida tras los modulos, en orden
    # topologico y de exporta; el externo apunta a la
    # guarda y esta salta al cuerpo real si el descriptor
    # cumple en corrida.
    guardas = {}
    nodos_guardas = []
    for nombre, e in elegidos.items():
        for enombre, (etiqueta, firma) in e["exporta"].items():
            nodos_g, usadas = guarda_descriptor(
                firma, siguiente, bases[nombre] + etiqueta)
            if usadas:
                guardas[(nombre, enombre)] = siguiente
                siguiente += usadas
                nodos_guardas += nodos_g

    def etiqueta_global(ref):
        ref, firma_esperada = parte_firma(ref, ref)
        if "." not in ref:
            raise ErrorModulo(f"externo imposible: {ref}")
        mnombre, exporta = ref.rsplit(".", 1)
        if mnombre not in elegidos:
            raise ErrorModulo(f"externo sin modulo resuelto: {ref}")
        e = elegidos[mnombre]
        if exporta not in e["exporta"]:
            raise ErrorModulo(f"exporta no existe: {ref}")
        etiqueta, firma_real = e["exporta"][exporta]
        if firma_esperada != firma_real:
            raise ErrorModulo(
                f"contrato no calza: {ref} espera "
                f"{firma_esperada} y {mnombre} {e['version']} "
                f"exporta {firma_real}")
        return guardas.get((mnombre, exporta),
                           bases[mnombre] + etiqueta)

    nodos = [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0)]
    for llave in llaves:
        nodos.append((O[LLAVES[llave]], 0, 0))
    externos_app = ([] if app["externos"] in ("-", "")
                    else app["externos"].split(","))
    nodos += reetiqueta(app["nodos_main"], 0,
                        [etiqueta_global(r) for r in externos_app],
                        app["nombre"])
    for nombre, e in elegidos.items():
        nodos += reetiqueta(
            fragmentos[nombre], bases[nombre],
            [etiqueta_global(r) for r in e["externos"]],
            f"{nombre} {e['version']}")
    nodos += nodos_guardas
    return voidc.a_signos(voidc.con_huella(nodos)), elegidos


def lee_app(nombre, directorio=MOD):
    lineas = [l for l in open(os.path.join(directorio, nombre + ".app"),
                              encoding="utf-8").read().splitlines()
              if l and not l.startswith("#")]
    nombre_a, version, llaves, deps, externos = lineas[0].split("|")
    main = voidc.de_signos(open(
        os.path.join(directorio, nombre + ".main.signos"),
        encoding="utf-8").read())
    return dict(nombre=nombre_a, version=version, llaves=llaves,
                dependencias=deps, externos=externos, nodos_main=main)


def escribe_apps_compuestas(directorio=MOD, destino=ECO):
    salida = {}
    for a in APPS:
        signos, elegidos = compone(lee_app(a["nombre"], directorio),
                                   directorio)
        with open(os.path.join(destino, a["nombre"] + ".signos"), "w",
                  encoding="utf-8") as f:
            f.write(signos + "\n")
        salida[a["nombre"]] = elegidos
    return salida


if __name__ == "__main__":
    escribe_registro()
    compuestas = escribe_apps_compuestas()
    for nombre, elegidos in compuestas.items():
        detalle = ", ".join(f"{n} {e['version']}"
                            for n, e in elegidos.items())
        print(f"{nombre}: enlazado con {detalle}")
    print(f"modulos en registro: {len(MODULOS)}")
