#!/usr/bin/env python3
# void v111 kernel GPU con llave de lanzamiento
# verificable en signos, sin op nuevo y sin
# fingir GPU real: eco/gpu-lanza lee la misma
# especificacion VOID-GPU de argv[1] que
# eco/gpu-ptx (v100) solo con llave disco.leer
# (READFILE), la valida entera igual (magia,
# version, reservado, op 1..4 suma/saxpy/relu/
# escala i32, n 1..16777216, bloque potencia
# de dos 32..1024, a i32 con signo extendido
# y regla de a por op) y NO lanza nada en una
# GPU: no hay GPU ni driver en esta maquina.
# Lo que hace es la compuerta de lanzamiento:
# solo con aprobacion humana exacta de ESA
# especificacion emite el recibo de lanzamiento
# que un lanzador real (CUDA/Vulkan, fuera de
# void hoy) tendria que exigir antes de tocar
# la GPU. Sin aprobacion, veto y nada se
# escribe, como iam-centinela v92.
#
# Llaves minimo privilegio: disco.leer pa' la
# spec de argv[1], archivo.leer confinado al
# cwd pa' gpu-aprueba.txt, archivo.escribir
# confinado al cwd pa' kernel.lanza y el nodo
# HUMANO_APRUEBA declarado, con SIN_RED_ENVIAR
# y SIN_AZAR. Sin disco.leer, archivo.leer o
# archivo.escribir no compila en x86 ni en ARM
# gen0/gen1, y SIN_DISCO tambien lo prohibe.
# Sin red, azar, hilos, tiempo ni
# disco.escribir (eso pisaria argv[1]). El
# nodo humano.aprueba es declaracion (como en
# v92): la compuerta real es el token en
# corrida, ligado a la spec exacta.
#
# Huella y token (formato definido aqui):
# huella = FNV-1a64 de los 56 B exactos de la
# especificacion VOID-GPU tal como llegaron en
# argv[1]. El token es esa huella en decimal
# sin signo, sin ceros a la izquierda (salvo
# el cero mismo), y gpu-aprueba.txt en el cwd
# tiene que traer exactamente ese decimal,
# solo o seguido de "\n" o de "\r\n". Nada
# mas: sin espacios, sin signo, sin prefijo.
# El veto imprime la huella pa' que el humano
# la copie a gpu-aprueba.txt si aprueba ese
# lanzamiento exacto; si cualquier campo de la
# spec cambia (op, n, bloque, a), la huella
# cambia y el token viejo deja de calzar: la
# aprobacion va ligada a la spec exacta, no a
# "si, lanza" en general. Es compuerta humana
# contra lanzar por error o por automatismo,
# no firma ni identidad: quien escribe el cwd
# puede aprobar, igual que en v92.
#
# Con token exacto: grid = ceil(n / bloque),
# calculado en signos, y escribe kernel.lanza
# en el cwd (archivo.escribir confinado,
# parciales en bucle, fsync y cierre) con el
# recibo binario VOID-GL1 de 72 B: 9 u64
# little-endian [magia "VOID-GL1", version=1,
# op, n, bloque, grid, a, huella, fnv], donde
# a va en bits u64 con signo extendido como
# en la spec y fnv es el FNV-1a64 de los 64 B
# anteriores, pa' recalcularlo fuera. Ese
# recibo es el permiso de lanzamiento
# verificable: op/n/bloque/grid/a/huella
# amarrados y con huella propia.
#
# Salida PRINT, un numero por linea: modo,
# op, n, bloque, grid, a (bits u64), huella,
# bytes_recibo, fnv_recibo. Modo 1 = aprobado
# y recibo escrito, exit 0, bytes_recibo=72.
# Modo 7 = veto exit 7 (sin token, token de
# otra spec, basura, largo o ilegible) con
# bytes_recibo=0, fnv_recibo=0 y kernel.lanza
# no se toca: si ya existia, queda byte a
# byte. Error de especificacion: "0 <codigo>"
# exit 9 y kernel.lanza no se toca (5001
# cabecera, 5002 op/n/bloque/a, 5003 salida,
# mismos codigos que gpu-ptx). Entrada ausente:
# la plantilla READFILE sale 3 sin salida.
#
# Honesto: esto NO ejecuta el kernel ni habla
# con ninguna GPU; gpu-ptx/gpu-spirv emiten el
# codigo (v100/v101) y gpu-lanza emite el
# permiso/recibo de lanzamiento con grid
# calculado, pero el lanzamiento real sigue
# pendiente de una maquina con GPU y driver
# (CUDA/Vulkan) que consuma kernel.ptx o
# kernel.spv junto a este kernel.lanza y
# verifique la huella antes de lanzar. El
# token FNV no es firma: no prueba quien
# aprobo, solo que el token de esa spec
# exacta estaba en el cwd. Sin emojis.
import os, struct, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_gpu as hg
from hace_gpu import Q, pon_bytes

MAGIA = hg.MAGIA
VERSION = hg.VERSION
N_MAX = hg.N_MAX
MAGIA_RECIBO = int.from_bytes(b"VOID-GL1", "little")
RECIBO_LEN = 72
RUTA_APRUEBA = b"gpu-aprueba.txt\x00"
RUTA_RECIBO = b"kernel.lanza\x00"

ERR_CABECERA = hg.ERR_CABECERA
ERR_SPEC = hg.ERR_SPEC
ERR_SALIDA = hg.ERR_SALIDA

FNV_BASE = hg.FNV_BASE
FNV_PRIMO = hg.FNV_PRIMO
U64 = hg.U64

LLAVES = ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
          "LLAVE_ARCHIVO_ESCRIBIR", "HUMANO_APRUEBA",
          "SIN_RED_ENVIAR", "SIN_AZAR"]

# Arena: slots 0..63, rutas/token/decimal en
# 512..703, recibo en 1024 (72 B).
ARENA_TAM = 65536
RUTA_APR_B = 512
RUTA_REC_B = 544
TOKEN_B = 576
DEC_B = 640
REV_B = 672
RECIBO_B = 1024

(BASE, TAM, OP, N, BLOQUE, A, GRID, HUELLA, FD,
 LEIDO, DEC_LEN, TMPV, I, H, OFF, ESCRITO, CODIGO,
 MODO, FNV_REC, REC_LEN, VAL) = range(21)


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
    p.pon(MODO, 0).pon(FNV_REC, 0).pon(REC_LEN, 0)

    # Entrada argv[1] con llave disco.leer.
    p.n("READFILE", 3, 4).st(3, BASE).st(4, TAM)

    # Validacion identica a gpu-ptx v100:
    # tamano exacto, magia, version, reservado.
    # Nada se escribe aun y el token ni se lee
    # si la spec es mala.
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

    # op 1..4, n 1..N_MAX, bloque potencia de
    # dos 32..1024, a i32 con signo extendido y
    # la regla de a por op, como gpu-ptx.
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

    # grid = ceil(n / bloque) en signos.
    p.ld(1, N).ld(2, BLOQUE).n("ADD", 1, 2)
    p.const(7, 1).n("SUB", 1, 7)
    p.ld(2, BLOQUE).n("DIV", 1, 2).st(1, GRID)

    # Huella: FNV-1a64 de los 56 B exactos de
    # la spec tal como llegaron.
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

    # Decimal de la huella pa' comparar el
    # token texto exacto (como iam v92).
    p.copia_slot(TMPV, HUELLA).pon(DEC_LEN, 0)
    p.cmp_const(TMPV, 0).salto("JNE", "dec_bucle")
    p.const(1, 48)
    p.n("STORE8X", 1, voidc.pack_x(0, 6, 1, DEC_B))
    p.pon(DEC_LEN, 1).jmp("dec_listo")
    p.etiqueta("dec_bucle")
    p.cmp_const(TMPV, 0).salto("JEQ", "dec_rev")
    p.ld(1, TMPV).const(7, 10).n("MOD", 1, 7)
    p.const(7, 48).n("ADD", 1, 7).st(1, VAL)
    p.ld(7, DEC_LEN).ld(1, VAL)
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

    # Aprobacion: gpu-aprueba.txt confinado al
    # cwd con archivo.leer. Ausente, ilegible,
    # largo o distinto = veto exit 7 sin
    # escribir kernel.lanza.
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
    # 64 B llenos: un byte mas y ya no es el token.
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, TOKEN_B).n("ADD", 5, 7)
    p.const(7, 1).archivo_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JNE", "apr_veto")
    p.etiqueta("apr_cierra")
    p.ld(4, FD).archivo_cierra(1, 4)
    # Largo: decimal exacto, o +"\n", o +"\r\n".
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

    # Aprobado: recibo VOID-GL1 en arena, FNV
    # de los primeros 64 B al final.
    p.etiqueta("ejecuta")
    for idx, v in enumerate((MAGIA_RECIBO, VERSION)):
        p.const(1, v)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, RECIBO_B + idx * 8))
    for idx, slot in enumerate(
            (OP, N, BLOQUE, GRID, A, HUELLA), start=2):
        p.ld(1, slot)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, RECIBO_B + idx * 8))
    p.pon(H, FNV_BASE).pon(I, 0)
    p.etiqueta("rec_fnv_bucle")
    p.cmp_const(I, 64).salto("JAE", "rec_fnv_fin")
    p.ld(7, I)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, RECIBO_B))
    p.ld(2, H).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7).st(2, H)
    p.inc_slot(I).jmp("rec_fnv_bucle")
    p.etiqueta("rec_fnv_fin")
    p.copia_slot(FNV_REC, H)
    p.ld(1, H)
    p.n("STORE64X", 1,
        voidc.pack_x(0, 6, 1, RECIBO_B + 64))
    p.pon(REC_LEN, RECIBO_LEN)

    # Escribe kernel.lanza entero, parciales en
    # bucle, sincroniza (fsync) y cierra.
    p.n("MOV", 4, 0).const(7, RUTA_REC_B).n("ADD", 4, 7)
    p.archivo_abre_escribir(1, 4).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", "falla_salida")
    p.pon(ESCRITO, 0)
    p.etiqueta("rec_escribe")
    p.cmp_slot(ESCRITO, REC_LEN).salto("JAE", "rec_sync")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, RECIBO_B).n("ADD", 5, 7)
    p.ld(7, ESCRITO).n("ADD", 5, 7)
    p.ld(7, REC_LEN).ld(2, ESCRITO).n("SUB", 7, 2)
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "rec_falla")
    p.salto("JEQ", "rec_falla")
    p.ld(2, ESCRITO).n("ADD", 2, 1).st(2, ESCRITO)
    p.jmp("rec_escribe")
    p.etiqueta("rec_sync")
    p.ld(4, FD).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "rec_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "falla_salida")
    p.pon(MODO, 1)
    p.jmp("imprime")
    p.etiqueta("rec_falla")
    p.ld(4, FD).archivo_cierra(1, 4)
    p.jmp("falla_salida")

    p.etiqueta("veto")
    p.pon(MODO, 7).pon(FNV_REC, 0).pon(REC_LEN, 0)
    p.etiqueta("imprime")
    for slot in (MODO, OP, N, BLOQUE, GRID, A,
                 HUELLA, REC_LEN, FNV_REC):
        p.ld(1, slot).n("PRINT", 1)
    p.cmp_const(MODO, 7).salto("JEQ", "sale7")
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("sale7")
    p.const(7, 7).n("EXIT", 7)

    # Errores: 0 <codigo>, exit 9, sin tocar
    # kernel.lanza (salvo fallo a mitad de la
    # escritura ya aprobada, 5003).
    for etiqueta, codigo in (
            ("falla_cabecera", ERR_CABECERA),
            ("falla_spec", ERR_SPEC),
            ("falla_salida", ERR_SALIDA)):
        p.etiqueta(etiqueta).pon(CODIGO, codigo)
        p.const(1, 0).n("PRINT", 1)
        p.ld(1, CODIGO).n("PRINT", 1)
        p.const(7, 9).n("EXIT", 7)
    return p


# Oraculo Python: misma spec, huella, token,
# grid y recibo, pa' verificar byte a byte sin
# confiar en signos.
def huella_spec(datos):
    return hg.fnv1a64(datos)


def token_de(op, n, bloque, a=0):
    # Contenido exacto de gpu-aprueba.txt (el
    # "\n" final es opcional en corrida).
    return str(huella_spec(
        hg.empaqueta(op, n, bloque, a))) + "\n"


def grid_de(n, bloque):
    return (n + bloque - 1) // bloque


def recibo_esperado(op, n, bloque, a=0):
    huella = huella_spec(hg.empaqueta(op, n, bloque, a))
    cuerpo = struct.pack(
        "<8Q", MAGIA_RECIBO, VERSION, op, n, bloque,
        grid_de(n, bloque), a & U64, huella)
    return cuerpo + struct.pack(
        "<Q", hg.fnv1a64(cuerpo))


def salida_esperada(op, n, bloque, a=0, aprobado=True):
    huella = huella_spec(hg.empaqueta(op, n, bloque, a))
    if not aprobado:
        return [7, op, n, bloque, grid_de(n, bloque),
                a & U64, huella, 0, 0]
    recibo = recibo_esperado(op, n, bloque, a)
    return [1, op, n, bloque, grid_de(n, bloque),
            a & U64, huella, len(recibo),
            struct.unpack_from("<Q", recibo, 64)[0]]


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "gpu-lanza.signos"),
              "w", encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"gpu-lanza.signos: {len(prog.nodes) + 1} nodos")
