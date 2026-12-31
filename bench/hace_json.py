#!/usr/bin/env python3
# void v119: autoria del escaner JSON en signos.
# Genera bench/json.signos: programa FORMA=3 que lee
# argv[1] solo con llave disco.leer y parsea un
# subconjunto real de JSON: arreglo de objetos
# planos con claves exactas "id" (entero sin signo),
# "riesgo" (entero sin signo) y "activo"
# (true/false), en cualquier orden, con espacios,
# clave duplicada = ultima gana, clave ausente = 0.
# Imprime cuenta, suma de id con activo y
# riesgo>80, y suma de riesgo. Fuera del
# subconjunto (clave desconocida, flotante,
# negativo, cadena como valor, anidado, null,
# escapes, cero a la izquierda, numero que pasa
# de u64 o suma que desborda u64: v120) sale
# exit 9 sin imprimir resultados.
# No es un parser JSON general: esa es la frontera
# honesta del benchmark. Sin emojis.
import os, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "ia"))
import void_ia

# Registros: r0 cursor, r1 fin, r2 cuenta,
# r3 suma filtrada, r4 suma riesgo, r5/r6 tmp,
# r7 arena. Slots arena: 0 id, 8 riesgo,
# 16 activo, 24 tipo de clave, 32 largo clave,
# 40..55 bufer clave, 56 acumulador numero,
# 64 estado (0 antes, 1 arreglo, 2 objeto,
# 3 cerrado, 4 tras objeto, 5 tras coma de
# arreglo, 6 tras valor, 7 tras coma de objeto).
N = []
_etiqueta = [0]


def nueva():
    _etiqueta[0] += 1
    return _etiqueta[0]


def op(codigo, a=0, b=0):
    N.append((codigo, a, b))


def const(r, v):
    op(21, r, v)


def mov(d, s):
    op(22, d, s)


def suma(d, s):
    op(23, d, s)


def resta(d, s):
    op(24, d, s)


def mul(d, s):
    op(25, d, s)


def cmp_(a, b):
    op(33, a, b)


def salta(codigo, etiqueta):
    op(codigo, etiqueta, 0)


def jmp(e):
    salta(34, e)


def jeq(e):
    salta(37, e)


def jne(e):
    salta(38, e)


def jb(e):
    salta(39, e)


def jae(e):
    salta(40, e)


def jz(r, e):
    op(35, r, e)


def etiqueta(e):
    op(43, e, 0)


def carga8(d, p):
    op(44, d, p)


def guarda8(v, p):
    # STORE8 a:b es [r[a]] = r[b] (direccion primero),
    # como emite el compilador; la spec v118 lo
    # decia al reves y v119 lo corrige.
    op(45, p, v)


def carga64(d, p):
    op(46, d, p)


def guarda64(v, p):
    op(47, p, v)  # [r[a]] = r[b], igual que STORE8


def push(r):
    op(53, r, 0)


def pop(r):
    op(54, r, 0)


def avanza():
    const(6, 1)
    suma(0, 6)


def carga_slot(d, desplazamiento):
    # r6 = r7 + desplazamiento; r[d] = [r6].
    # Pisa r5 y r6; d puede ser 5.
    mov(6, 7)
    const(5, desplazamiento)
    suma(6, 5)
    carga64(d, 6)


def guarda_slot(desplazamiento):
    # [r7+desplazamiento] = r5. Pisa r6.
    push(5)
    mov(6, 7)
    const(5, desplazamiento)
    suma(6, 5)
    pop(5)
    guarda64(5, 6)


def byte_es(valor, destino):
    # Si r5 == valor salta a destino. Pisa r6.
    const(6, valor)
    cmp_(5, 6)
    jeq(destino)


def construye():
    del N[:]
    _etiqueta[0] = 0
    L = {nombre: nueva() for nombre in (
        "main", "avanza", "fin", "error", "objeto",
        "cierra", "clave", "clave_bucle",
        "clave_fin", "colon", "colon_bucle",
        "valor", "valor_bucle", "verdadero",
        "falso", "numero", "numero_bucle",
        "asigna_num", "asigna_bool", "abre",
        "cierra_arreglo", "coma")}
    # FORMA=3, arena, registro, llave disco.leer.
    op(1, 3)
    op(5)
    op(20)
    op(14)
    op(12)  # SIN_RED_ENVIAR
    op(55, 0, 1)          # READFILE r0=base r1=tam
    suma(1, 0)            # r1 = fin
    const(6, 128)
    op(48, 7, 6)          # ALLOC r7 = arena 128 B
    const(2, 0)
    const(3, 0)
    const(4, 0)
    const(5, 0)
    guarda_slot(64)              # estado = antes

    # --- bucle principal ---
    etiqueta(L["main"])
    cmp_(0, 1)
    jae(L["fin"])
    carga8(5, 0)
    for ws in (32, 10, 13, 9):
        byte_es(ws, L["avanza"])
    byte_es(44, L["coma"])       # ,
    byte_es(91, L["abre"])       # [
    byte_es(93, L["cierra_arreglo"])  # ]
    byte_es(123, L["objeto"])    # {
    byte_es(125, L["cierra"])    # }
    byte_es(34, L["clave"])      # "
    jmp(L["error"])
    etiqueta(L["avanza"])
    avanza()
    jmp(L["main"])

    def exige_estado(*valores):
        carga_slot(5, 64)
        sigue = nueva()
        for valor in valores:
            const(6, valor)
            cmp_(5, 6)
            jeq(sigue)
        jmp(L["error"])
        etiqueta(sigue)

    def pon_estado(valor):
        const(5, valor)
        guarda_slot(64)

    etiqueta(L["abre"])
    exige_estado(0)
    pon_estado(1)
    jmp(L["avanza"])
    etiqueta(L["cierra_arreglo"])
    exige_estado(1, 4)
    pon_estado(3)
    jmp(L["avanza"])
    etiqueta(L["coma"])
    carga_slot(5, 64)
    en_arreglo, en_objeto = nueva(), nueva()
    const(6, 4)
    cmp_(5, 6)
    jeq(en_arreglo)
    const(6, 6)
    cmp_(5, 6)
    jeq(en_objeto)
    jmp(L["error"])
    etiqueta(en_arreglo)
    pon_estado(5)
    jmp(L["avanza"])
    etiqueta(en_objeto)
    pon_estado(7)
    jmp(L["avanza"])

    # --- { : reinicia el registro ---
    etiqueta(L["objeto"])
    exige_estado(1, 5)
    pon_estado(2)
    for slot in (0, 8, 16):
        const(5, 0)
        guarda_slot(slot)
    jmp(L["avanza"])

    # --- } : confirma el registro ---
    etiqueta(L["cierra"])
    exige_estado(2, 6)
    pon_estado(4)
    const(6, 1)
    suma(2, 6)                   # cuenta++
    carga_slot(5, 8)             # riesgo
    const(6, 0xFFFFFFFFFFFFFFFF)
    resta(6, 5)                  # MAX - riesgo
    cmp_(6, 4)
    jb(L["error"])               # suma_riesgo desborda
    suma(4, 5)                   # suma_riesgo += riesgo
    carga_slot(5, 16)            # activo
    jz(5, L["avanza"])
    carga_slot(5, 8)
    const(6, 81)
    cmp_(5, 6)
    jb(L["avanza"])              # riesgo <= 80
    carga_slot(5, 0)             # id
    const(6, 0xFFFFFFFFFFFFFFFF)
    resta(6, 5)                  # MAX - id
    cmp_(6, 3)
    jb(L["error"])               # filtrada desborda
    suma(3, 5)
    jmp(L["avanza"])

    # --- clave entre comillas al bufer ---
    etiqueta(L["clave"])
    exige_estado(2, 7)
    avanza()                     # salta la comilla
    const(5, 0)
    guarda_slot(32)              # largo = 0
    etiqueta(L["clave_bucle"])
    cmp_(0, 1)
    jae(L["error"])
    carga8(5, 0)
    byte_es(34, L["clave_fin"])
    push(5)                      # guarda el byte
    carga_slot(5, 32)
    const(6, 16)
    cmp_(5, 6)
    jae(L["error"])              # clave > 16 B
    mov(6, 7)
    push(5)
    const(5, 40)
    suma(6, 5)
    pop(5)
    suma(6, 5)                   # r6 = bufer+largo
    pop(5)
    guarda8(5, 6)
    carga_slot(5, 32)
    const(6, 1)
    suma(5, 6)
    guarda_slot(32)
    avanza()
    jmp(L["clave_bucle"])
    etiqueta(L["clave_fin"])
    avanza()                     # salta la comilla
    # Tipo de clave por comparacion exacta.
    candidatas = ((b"id", 0), (b"riesgo", 1),
                  (b"activo", 2))
    for texto, tipo in candidatas:
        siguiente = nueva()
        carga_slot(5, 32)
        const(6, len(texto))
        cmp_(5, 6)
        jne(siguiente)
        for i, ch in enumerate(texto):
            mov(6, 7)
            const(5, 40 + i)
            suma(6, 5)
            carga8(5, 6)
            const(6, ch)
            cmp_(5, 6)
            jne(siguiente)
        const(5, tipo)
        guarda_slot(24)
        jmp(L["colon"])
        etiqueta(siguiente)
    jmp(L["error"])              # clave desconocida

    # --- : ---
    etiqueta(L["colon"])
    etiqueta(L["colon_bucle"])
    cmp_(0, 1)
    jae(L["error"])
    carga8(5, 0)
    for ws in (32, 10, 13, 9):
        destino, sigue = nueva(), nueva()
        byte_es(ws, destino)
        jmp(sigue)
        etiqueta(destino)
        avanza()
        jmp(L["colon_bucle"])
        etiqueta(sigue)
    byte_es(58, L["valor"])      # :
    jmp(L["error"])

    # --- valor ---
    etiqueta(L["valor"])
    avanza()                     # salta :
    etiqueta(L["valor_bucle"])
    cmp_(0, 1)
    jae(L["error"])
    carga8(5, 0)
    for ws in (32, 10, 13, 9):
        destino, sigue = nueva(), nueva()
        byte_es(ws, destino)
        jmp(sigue)
        etiqueta(destino)
        avanza()
        jmp(L["valor_bucle"])
        etiqueta(sigue)
    byte_es(116, L["verdadero"])  # t
    byte_es(102, L["falso"])      # f
    const(6, 48)
    cmp_(5, 6)
    jb(L["error"])                # no digito
    # digito si 48 <= r5 < 58
    const(6, 58)
    cmp_(5, 6)
    jb(L["numero"])
    jmp(L["error"])

    def literal(texto, valor):
        # Exige texto exacto en el cursor.
        mov(6, 0)
        const(5, len(texto))
        suma(6, 5)
        cmp_(1, 6)
        jb(L["error"])            # fin < cursor+largo
        for i, ch in enumerate(texto):
            mov(6, 0)
            const(5, i)
            suma(6, 5)
            carga8(5, 6)
            const(6, ch)
            cmp_(5, 6)
            jne(L["error"])
        const(6, len(texto))
        suma(0, 6)
        const(5, valor)

    etiqueta(L["verdadero"])
    literal(b"true", 1)
    jmp(L["asigna_bool"])
    etiqueta(L["falso"])
    literal(b"false", 0)
    jmp(L["asigna_bool"])

    # --- numero sin signo ---
    etiqueta(L["numero"])
    const(5, 0)
    guarda_slot(56)
    guarda_slot(72)              # digitos = 0
    etiqueta(L["numero_bucle"])
    carga8(5, 0)
    const(6, 48)
    resta(5, 6)
    guarda_slot(80)              # digito
    # Cero a la izquierda (01 no es JSON): ya hubo
    # digito y el acumulador sigue 0.
    ok_cero = nueva()
    carga_slot(5, 72)
    jz(5, ok_cero)
    carga_slot(5, 56)
    jz(5, L["error"])
    etiqueta(ok_cero)
    # Overflow u64: acum >= ...162 no cabe; acum
    # == ...161 solo admite digito <= 5.
    carga_slot(5, 56)
    const(6, 1844674407370955162)
    cmp_(5, 6)
    jae(L["error"])
    const(6, 1844674407370955161)
    cmp_(5, 6)
    ok_lim = nueva()
    jne(ok_lim)
    carga_slot(5, 80)
    const(6, 6)
    cmp_(5, 6)
    jae(L["error"])
    etiqueta(ok_lim)
    carga_slot(5, 80)            # digito a pila:
    push(5)                      # carga_slot pisa r5
    carga_slot(5, 56)
    const(6, 10)
    mul(5, 6)
    pop(6)
    suma(5, 6)
    guarda_slot(56)
    carga_slot(5, 72)
    const(6, 1)
    suma(5, 6)
    guarda_slot(72)              # digitos++
    avanza()
    fin_num = nueva()
    cmp_(0, 1)
    jae(fin_num)
    carga8(5, 0)
    const(6, 48)
    cmp_(5, 6)
    jb(fin_num)
    const(6, 58)
    cmp_(5, 6)
    jb(L["numero_bucle"])
    etiqueta(fin_num)
    carga_slot(5, 56)
    jmp(L["asigna_num"])

    # --- asigna segun tipo, con tipo de valor ---
    def asigna(es_numero):
        push(5)                   # valor
        carga_slot(5, 24)         # tipo de clave
        ramas = []
        for tipo, slot in ((0, 0), (1, 8), (2, 16)):
            rama = nueva()
            ramas.append((rama, slot))
            const(6, tipo)
            cmp_(5, 6)
            jeq(rama)
        jmp(L["error"])
        for rama, slot in ramas:
            etiqueta(rama)
            if es_numero and slot == 16:
                jmp(L["error"])   # activo no es numero
            if not es_numero and slot != 16:
                jmp(L["error"])   # id/riesgo no bool
            pop(5)
            guarda_slot(slot)
            pon_estado(6)
            jmp(L["main"])

    etiqueta(L["asigna_num"])
    asigna(True)
    etiqueta(L["asigna_bool"])
    asigna(False)

    # --- fin / error ---
    etiqueta(L["fin"])
    exige_estado(3)
    op(49, 2)
    op(49, 3)
    op(49, 4)
    const(5, 0)
    op(50, 5)
    etiqueta(L["error"])
    const(5, 9)
    op(50, 5)

    nodos = list(N)
    nodos.append((13, void_ia.huella_de(nodos), 0))
    return nodos


def signos():
    return void_ia.a_signos(construye()) + "\n"


if __name__ == "__main__":
    destino = os.path.join(RAIZ, "bench",
                           "json.signos")
    texto = signos()
    with open(destino, "w", encoding="utf-8") as f:
        f.write(texto)
    print(f"bench/json.signos: {len(construye())} "
          f"nodos, {len(texto.encode())} B")
