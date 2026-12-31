#!/usr/bin/env python3
# voidc semilla: partera de arranque, no forma parte de void.
# Lee grafo binario .void, verifica llaves/prueba/presupuesto y emite
# ELF x86-64 nativo directo. Sin C, sin LLVM, sin VM en el binario void.
import struct, sys, os, stat

OPS = dict(FORMA=1, FLUJO_CAZA=2, LLAVE_RED_LEER=3, SIN_DISCO=4, ARENA=5,
           PRESUPUESTO_MS=6, PRUEBA_RIESGO=7, N=8, REPS=9, EFECTO_DISCO=10,
           EFECTO_RED_ENVIAR=11, SIN_RED_ENVIAR=12, HUELLA=13,
           LLAVE_DISCO_LEER=14, FUENTE_ARCHIVO=15,
           ACCION_REVOCA_SIM=16, LLAVE_SESION_REVOCAR=17, HUMANO_APRUEBA=18,
           SOMBRA=19, REGISTRO=20,
           # v5 general: grafo de computo arbitrario, no plantillas.
           # FORMA=3 abre programa general; nodos en orden, duplicados
           # permitidos, 8 registros void, etiquetas, memoria arena,
           # funciones y efectos solo con llave en el grafo.
           CONST=21, MOV=22, ADD=23, SUB=24, MUL=25, DIV=26, MOD=27,
           AND=28, OR=29, XOR=30, SHL=31, SHR=32, CMP=33, JMP=34,
           JZ=35, JNZ=36, JEQ=37, JNE=38, JB=39, JAE=40, JL=41, JGE=42,
           LABEL=43, LOAD8=44, STORE8=45, LOAD64=46, STORE64=47,
           ALLOC=48, PRINT=49, EXIT=50, CALL=51, RET=52, PUSH=53,
           POP=54, READFILE=55, WRITEFILE=56, LLAVE_DISCO_ESCRIBIR=57,
           # v11 todo: memoria indexada general. a=valor/destino,
           # b=base | indice<<3 | escala<<6 | disp32<<8. Una sola
           # instruccion x86 [base+indice*escala+disp], sin pasos.
           LOAD8X=58, STORE8X=59, LOAD64X=60, STORE64X=61,
           ADD64X=62,
           # v12 SIMD general AVX2: un nodo, sub-op en b[0:4].
           # a=registro vec 0..7 (ymm0..7) o escalar en reduccion.
           # b=sub | src<<4 (reg/escalar) o sub | pack_x<<4 (memoria).
           VEC=63,
           # v13 hilos/canales: un nodo, sub-op en b[0:4]. LANZA
           # b=etiqueta<<4, ESPERA/FUTEX b=sub|src<<4, ATOM
           # b=sub|addr<<4|val<<7, SALIDA b=2. a=registro void.
           # LLAVE_HILO es declaracion: sin llave no hay hilo.
           HILO=64, LLAVE_HILO=65,
           # v14 ancho AVX-512: zmm 64 B, sub-op en b[0:5] (17
           # sub-ops, DETECTA=16 no cabe en 4 bits). DETECTA deja
           # 1/0 en a segun CPUID+XCR0 y es obligatoria antes del
           # primer nodo zmm: sin despacho no compila, el fallback
           # AVX2 lo escribe el programa en signos.
           ANCHO=66,
           # v17 red con llave: un nodo, sub-op en b[0:4]. Solo
           # 127.0.0.1, siempre: la direccion no viaja en el grafo,
           # asi un programa void no puede salir a la red externa
           # ni por error de un LLM. ESCUCHA/CONECTA b=sub|puerto<<4,
           # ACEPTA/CIERRA/PUERTO b=sub|fd<<4, LEE/ESCRIBE
           # b=sub|fd<<4|buf<<7|len<<10. a=destino (fd/bytes/puerto
           # o -errno). LLAVE_RED es declaracion: sin llave no hay
           # red, y SIN_RED_ENVIAR la prohibe aunque haya llave.
           RED=67, LLAVE_RED=68,
           # v23 timers con llave: nodo TIEMPO=69, llave 70.
           # AHORA/CREA/PARED b=sub, DUERME/LEE/CIERRA
           # b=sub|src<<4, ARMA b=sub|fd<<4|ms<<7. Reloj
           # monotonico, timerfd y desde v138 reloj de
           # pared (PARED=6, segundos unix CLOCK_REALTIME,
           # misma llave: sin llave tiempo no hay hora).
           # el fd se vigila con epoll (llave red aparte).
           TIEMPO=69, LLAVE_TIEMPO=70,
           # v26 archivo por nombre con llaves separadas:
           # ARCHIVO=71, llave leer 72, llave escribir 73.
           # Abrir/leer exige leer; abrir-escribir/escribir/
           # truncar/sincronizar exige escribir; cerrar/tamano/
           # buscar exige cualquiera de las dos. La ruta vive
           # en arena (ptr a texto con NUL) pero la plantilla
           # solo acepta ruta relativa sin componente ".." y
           # abre con openat2 RESOLVE_BENEATH: absoluto, ".."
           # y symlink que sale del cwd dan -18, no se expresa
           # salir del territorio, como RED solo 127.0.0.1.
           ARCHIVO=71, LLAVE_ARCHIVO_LEER=72,
           LLAVE_ARCHIVO_ESCRIBIR=73,
           # v80 red externa segura minima, NO TLS: nodo
           # EXTERNA=74 y llave 75 separada de RED (localhost).
           # La llave clava destino unico en el grafo:
           # a=ipv4 (octeto1 en bits 0..7) | puerto<<32,
           # b=caducidad_unix_u32 | id_llave_u32<<32. Exactamente
           # una llave; el destino no viaja en registros y no se
           # puede cambiar en corrida. CONECTA b=0|buf_recibo<<4
           # escribe recibo de 64 B (intencion/destino/
           # caducidad/id/huella/resultado/instante/FNV-1a64).
           # Antes de conectar/leer/escribir la plantilla
           # comprueba caducidad contra CLOCK_REALTIME y
           # revocacion en la lista fija void-externa.revoca
           # del cwd (openat2 RESOLVE_BENEATH, fail-closed):
           # -1001 caducada, -1002 revocada, -1003 sin lista
           # legible/reloj. TCP en claro: sin cifrado ni
           # autenticacion del par, no fingir TLS.
           EXTERNA=74, LLAVE_EXTERNA=75,
           # v85 azar del kernel con llave separada:
           # AZAR=76, llave 77, prohibicion 78. Un
           # solo sub-op implicito 0: b=buf<<4|largo<<7,
           # getrandom(buf,largo,0) una syscall, sale
           # bytes o -errno en a (parcial visible como
           # LEE; completar es bucle del programa).
           # Flags clavados en 0 en la plantilla: ni
           # GRND_RANDOM ni no-bloqueante se expresan.
           # Sin llave azar no compila y SIN_AZAR lo
           # prohibe aunque haya llave. No es disco ni
           # red: SIN_DISCO/SIN_RED_ENVIAR no lo tocan.
           AZAR=76, LLAVE_AZAR=77, SIN_AZAR=78,
           # v90 red externa IPv6 con llave, NO TLS:
           # EXTERNA6=79 y llave en dos nodos porque
           # 128 bits + puerto/caducidad/id no caben
           # en un (a,b): LLAVE_EXTERNA6=80 lleva la
           # direccion (a=hi BE bytes 0..7, b=lo BE
           # bytes 8..15, como la salida AAAA v88) y
           # LLAVE_EXTERNA6B=81 lleva a=puerto|
           # caducidad<<16, b=id. Exactamente uno de
           # cada uno y la pareja completa o no
           # compila; el destino no viaja en
           # registros. Sin unspecified ::, sin
           # multicast ff00::/8, sin link/site-local
           # fe80::/10 y fec0::/10 (el scope no va en
           # la llave), sin v4-mapeada ::ffff:0:0/96
           # ni compatible ::/96 salvo loopback ::1
           # clavado exacto pa' prueba local. Misma
           # revocacion fail-closed y codigos
           # -1001/-1002/-1003 que v80; recibo
           # versionado VOIDEXT2 de 96 B (el v1 de
           # 64 B no se toca). TCP en claro.
           EXTERNA6=79, LLAVE_EXTERNA6=80,
           LLAVE_EXTERNA6B=81,
           # v95 red local IPv6 con llave: RED6=82 y
           # LLAVE_RED6=83 separada de RED (127.0.0.1)
           # y de EXTERNA6 (salida clavada). Solo
           # servidor sobre ::1: la direccion vive en
           # la plantilla (sockaddr_in6 ::1, V6ONLY),
           # no viaja en el grafo y no se expresa
           # otra, ni ::, ni externa. Sub-ops con el
           # paquete de RED pero solo ESCUCHA=0,
           # ACEPTA=1, LEE=3, ESCRIBE=4, CIERRA=5,
           # PUERTO=6, APAGA=8 y SUELTA=9; CONECTA,
           # ESPERA/poll y epoll no existen en RED6
           # (paquete imposible, no compila). ESCUCHA
           # b=0|puerto<<4 (0 efimero, PUERTO lo lee),
           # resto igual que RED. Sin llave red6 no
           # compila y SIN_RED_ENVIAR lo prohibe
           # aunque haya llave, como RED.
           RED6=82, LLAVE_RED6=83)

# Signos void: alfabeto IA, no sintaxis humana. Un signo = un nodo logico.
# La IA lee signo+numero; DK no necesita leerlo, pide logica y recibo.
SIGNOS = {1: "◈", 2: "⟁", 3: "⚷", 4: "∅", 5: "▦", 6: "◷", 7: "✓",
          8: "№", 9: "↻", 10: "⌫", 11: "⇪", 12: "⊘", 13: "⍟",
          14: "⚿", 15: "▤", 16: "⦸", 17: "⚸", 18: "⍰", 19: "◐", 20: "⧗",
          21: "◆", 22: "⇄", 23: "⊕", 24: "⊖", 25: "⊗", 26: "∕",
          27: "%", 28: "∧", 29: "∨", 30: "⊻", 31: "≪", 32: "≫",
          33: "≟", 34: "↪", 35: "◌", 36: "●", 37: "=", 38: "≠",
          39: "<", 40: "≥", 41: "≺", 42: "≽", 43: "⚑", 44: "↓",
          45: "↑", 46: "⇓", 47: "⇑", 48: "▣", 49: "⎙", 50: "⏻",
          51: "⤴", 52: "⤵", 53: "⇩", 54: "⇧", 55: "⇥", 56: "⇤",
          57: "⚶", 58: "{", 59: "}", 60: "[", 61: "]", 62: "+",
          63: "~", 64: "@", 65: "§", 66: "≋", 67: "⌁", 68: "⚴",
          69: "⏱", 70: "⌛", 71: "▥", 72: "⚹", 73: "⚺",
          74: "⌖", 75: "⚳", 76: "⚄", 77: "⚅",
          78: "⊝", 79: "⬡", 80: "⬢", 81: "⬣",
          82: "⬤", 83: "⬥"}
SIGNO_OP = {v: k for k, v in SIGNOS.items()}

def varint(x):
    out = bytearray()
    while True:
        b = x & 0x7F; x >>= 7
        out.append(b | (0x80 if x else 0))
        if not x: return bytes(out)

def leer_varint(data, off):
    # Canonico como ARM/voidc v120: maximo 10 bytes,
    # el decimo <= 1 (u64 sin envoltura) y grupo
    # final no cero salvo un solo byte.
    x = s = cuenta = 0
    while True:
        if off >= len(data): raise SystemExit("void: grafo truncado")
        b = data[off]; off += 1; cuenta += 1
        if cuenta == 10 and b > 1:
            raise SystemExit("void: varint imposible")
        x |= (b & 0x7F) << s; s += 7
        if not b & 0x80:
            if cuenta > 1 and b == 0:
                raise SystemExit("void: varint sobre-largo")
            return x, off

def encode(nodes):
    # VOID2 denso: magia 2 bytes + varints. Sin palabras, sin relleno.
    out = b"\xa7\x02" + varint(len(nodes))
    for op, a, b in nodes:
        out += varint(op) + varint(a) + varint(b)
    return out

def huella_de(nodes):
    # FNV-1a 32 sobre el grafo sin el nodo huella: si alguien toca un
    # signo, la huella deja de calzar y no compila.
    h = 2166136261
    for byte in encode([n for n in nodes if n[0] != OPS["HUELLA"]]):
        h = ((h ^ byte) * 16777619) & 0xFFFFFFFF
    return h

def con_huella(nodes):
    return nodes + [(OPS["HUELLA"], huella_de(nodes), 0)]

def decode(data):
    if data[:5] == b"VOID1":  # v0/v1 legado, solo lectura
        if len(data) < 7:
            raise SystemExit("void: grafo VOID1 truncado")
        n, = struct.unpack_from("<H", data, 5)
        if len(data) != 7 + 9 * n:
            raise SystemExit(
                "void: grafo VOID1 truncado o con sobrantes")
        nodes, off = [], 7
        for _ in range(n):
            op, a, b = struct.unpack_from("<BII", data, off)
            nodes.append((op, a, b)); off += 9
        return nodes
    if data[:2] != b"\xa7\x02":
        raise SystemExit("void: no es grafo void")
    n, off = leer_varint(data, 2)
    nodes = []
    for _ in range(n):
        op, off = leer_varint(data, off)
        a, off = leer_varint(data, off)
        b, off = leer_varint(data, off)
        nodes.append((op, a, b))
    if off != len(data):
        raise SystemExit("void: bytes sobrantes en grafo")
    return nodes

def a_signos(nodes):
    partes = []
    for op, a, b in nodes:
        s = SIGNOS[op]
        if a or b: s += str(a)
        if b: s += ":" + str(b)
        partes.append(s)
    return "·".join(partes)

def de_signos(texto):
    # Canonico total v121: una linea de signos, un
    # solo LF final opcional y nada de espacios.
    # Numero decimal sin cero a la izquierda; la
    # omision es la de a_signos: a=b=0 solo el
    # signo, b=0 y a>0 solo a, b>0 a:b con a
    # explicito aunque sea 0. Otra escritura del
    # mismo grafo no parsea, como en el conversor
    # signos en void.
    if texto.endswith("\n"):
        texto = texto[:-1]
    if not texto or any(c in texto for c in " \t\r\n"):
        raise SystemExit("void: signos no canonicos")
    nodes = []
    for parte in texto.split("·"):
        if not parte or parte[0] not in SIGNO_OP:
            raise SystemExit(f"void: signo desconocido {parte!r}")
        resto = parte[1:]
        if ":" in resto:
            a_s, b_s = resto.split(":", 1)
            if not (a_s.isascii() and a_s.isdigit()
                    and b_s.isascii() and b_s.isdigit()):
                raise SystemExit(f"void: operandos mal {parte!r}")
            if len(a_s) > 20 or len(b_s) > 20:
                raise SystemExit(
                    "void: numero pasa de u64")
            a, b = int(a_s), int(b_s)
            if b == 0:
                raise SystemExit(
                    f"void: b cero explicito {parte!r}")
        elif resto == "" or (resto.isascii()
                             and resto.isdigit()):
            if len(resto) > 20:
                raise SystemExit(
                    "void: numero pasa de u64")
            a, b = int(resto or 0), 0
            if resto and a == 0:
                raise SystemExit(
                    f"void: cero explicito {parte!r}")
        else:
            raise SystemExit(f"void: operandos mal {parte!r}")
        for s in resto.replace(":", " ").split():
            if len(s) > 1 and s[0] == "0":
                raise SystemExit(
                    f"void: cero a la izquierda {parte!r}")
        if a > 0xFFFFFFFFFFFFFFFF or b > 0xFFFFFFFFFFFFFFFF:
            raise SystemExit("void: numero pasa de u64")
        nodes.append((SIGNO_OP[parte[0]], a, b))
    return nodes

def pack_x(base, indice, escala=1, disp=0):
    # b de LOAD/STORE indexado: base/indice registros void, escala
    # 1/2/4/8 y desplazamiento con signo de 32 bits. Indice 4 es r12,
    # imposible como indice SIB x86: se rechaza al verificar.
    if escala not in (1, 2, 4, 8):
        raise ValueError("escala void imposible")
    if not -(1 << 31) <= disp < (1 << 31):
        raise ValueError("disp void imposible")
    zig = ((disp << 1) ^ (disp >> 31)) & 0xFFFFFFFF
    return (base | (indice << 3) | ((escala.bit_length() - 1) << 6)
            | (zig << 8))

def unpack_x(b):
    zig = (b >> 8) & 0xFFFFFFFF
    disp = (zig >> 1) ^ -(zig & 1)
    return b & 7, (b >> 3) & 7, 1 << ((b >> 6) & 3), disp

# Sub-ops SIMD v12 (b[0:4]). Reg: dst op= src vec. Memoria: 32 B
# sin alinear [base+indice*escala+disp]. Broadcast desde escalar
# void. Reduccion horizontal a escalar void. vzeroupper explicito.
VEC_SUB = dict(ZERO=0, LOAD=1, STORE=2, ADDQ=3, ADDD=4, XOR=5,
               AND=6, MULLD=7, BCASTQ=8, BCASTD=9, REDQ=10,
               REDD=11, MOV=12, ADDQM=13, SUBQ=14, UPPER=15)
VEC_MEM = {VEC_SUB[k] for k in ("LOAD", "STORE", "ADDQM")}
VEC_REG = {VEC_SUB[k] for k in ("ADDQ", "ADDD", "XOR", "AND",
                                "MULLD", "MOV", "SUBQ")}
VEC_ESC = {VEC_SUB[k] for k in ("BCASTQ", "BCASTD")}

def pack_vec_reg(sub, src):
    return VEC_SUB[sub] | (src << 4)

def pack_vec_mem(sub, base, indice, escala=1, disp=0):
    return VEC_SUB[sub] | (pack_x(base, indice, escala, disp) << 4)

def vec_valido(a, b):
    # a ya chequeado 0..7 como registro. Paquete sin bits sobrantes,
    # src 0..7, indice de memoria != 4 (r12, ley v11).
    sub = b & 15
    if sub in VEC_MEM:
        return not (b >> 44) and ((b >> 7) & 7) != 4
    if sub in VEC_REG or sub in VEC_ESC or sub in (
            VEC_SUB["REDQ"], VEC_SUB["REDD"]):
        return not (b >> 7) and ((b >> 4) & 7) < 8
    # ZERO usa a; UPPER (vzeroupper) lo ignora: a=0
    # canonico v121.
    return b == sub and (sub == VEC_SUB["ZERO"]
                         or a == 0)

# Sub-ops hilo v13 (b[0:4]). LANZA crea hilo real con clone en la
# etiqueta b>>4: el hijo hereda copia de los 8 registros void con
# a=0, el padre recibe en a el asa (bloque de control/pila) o 0 si
# falla. ESPERA une por futex sobre la palabra tid del asa y deja
# el resultado de SALIDA en a (-1 si asa=0). ATOM_SUMA/CAS son
# fetch-add y compare-exchange de 64 bits en memoria compartida.
# FUTEX_ESPERA duerme mientras [a] (u32) == src; FUTEX_DESPIERTA
# despierta hasta src esperando en [a]. Con eso el canal (ring
# SPSC) se escribe en signos, sin runtime escondido.
HILO_SUB = dict(LANZA=0, ESPERA=1, SALIDA=2, ATOM_SUMA=3,
                ATOM_CAS=4, FUTEX_ESPERA=5, FUTEX_DESPIERTA=6,
                BARRERA=7)  # mfence: orden total para canales

class ProcedenciaFd:
    # FD-022: token capacidad aleatorio y generacion
    # monotona por fd. Operar/cerrar exige token y
    # generacion vigentes; revocar sube generacion
    # y el token viejo nunca revive. Bloqueo cierre:
    # token fuera grafo plantilla y dup atomico con
    # barrera aun no medidos en nativo.
    def __init__(self):
        import threading
        self._lock = threading.Lock()
        self._tabla = {}
        self._generacion = 0
    def registrar(self, fd):
        import secrets
        with self._lock:
            self._generacion += 1
            token = secrets.token_bytes(32)
            self._tabla[fd] = (token, self._generacion)
            return token, self._generacion
    def autorizar(self, fd, token, generacion):
        import hmac
        with self._lock:
            vigente = self._tabla.get(fd)
            return bool(vigente and generacion == vigente[1]
                        and hmac.compare_digest(token, vigente[0]))
    def revocar(self, fd, token, generacion):
        if not self.autorizar(fd, token, generacion):
            return False
        with self._lock:
            self._generacion += 1
            del self._tabla[fd]
            return True
    def cerrar(self, fd, token, generacion):
        return self.revocar(fd, token, generacion)

def pack_hilo_lanza(etiqueta):
    return etiqueta << 4

def pack_hilo_reg(sub, src):
    return HILO_SUB[sub] | (src << 4)

def pack_hilo_atom(sub, addr, val):
    return HILO_SUB[sub] | (addr << 4) | (val << 7)

def hilo_valido(a, b):
    # a ya chequeado 0..7. Paquete sin bits sobrantes segun sub-op;
    # LANZA lleva etiqueta de hasta 60 bits en b>>4.
    sub = b & 15
    if sub > 7:
        return False
    if sub == HILO_SUB["LANZA"]:
        return True
    if sub in (HILO_SUB["SALIDA"], HILO_SUB["BARRERA"]):
        # SALIDA usa a (resultado); BARRERA lo
        # ignora: a=0 canonico v121.
        return b == sub and (
            sub == HILO_SUB["SALIDA"] or a == 0)
    if sub in (HILO_SUB["ATOM_SUMA"], HILO_SUB["ATOM_CAS"]):
        return b < 1024
    return b < 128

# Sub-ops ancho v14 (b[0:5]): espejo de VEC pero zmm 64 B
# (u64x8, u32x16) mas DETECTA. Reg: b=sub|src<<5. Memoria:
# b=sub|pack_x<<5. ZERO/UPPER/DETECTA: b=sub exacto.
ANCHO_SUB = dict(ZERO=0, LOAD=1, STORE=2, ADDQ=3, ADDD=4, XOR=5,
                 AND=6, MULLD=7, BCASTQ=8, BCASTD=9, REDQ=10,
                 REDD=11, MOV=12, ADDQM=13, SUBQ=14, UPPER=15,
                 DETECTA=16)
ANCHO_MEM = {ANCHO_SUB[k] for k in ("LOAD", "STORE", "ADDQM")}
ANCHO_REG = {ANCHO_SUB[k] for k in ("ADDQ", "ADDD", "XOR", "AND",
                                    "MULLD", "MOV", "SUBQ")}
ANCHO_ESC = {ANCHO_SUB[k] for k in ("BCASTQ", "BCASTD")}

def pack_ancho_reg(sub, src):
    return ANCHO_SUB[sub] | (src << 5)

def pack_ancho_mem(sub, base, indice, escala=1, disp=0):
    return ANCHO_SUB[sub] | (pack_x(base, indice, escala, disp) << 5)

def ancho_valido(a, b):
    # a ya chequeado 0..7. Paquete sin bits sobrantes segun
    # sub-op; indice de memoria != 4 (r12, ley v11).
    sub = b & 31
    if sub > 16:
        return False
    if sub in ANCHO_MEM:
        return not (b >> 45) and ((b >> 8) & 7) != 4
    if sub in ANCHO_REG or sub in ANCHO_ESC or sub in (
            ANCHO_SUB["REDQ"], ANCHO_SUB["REDD"]):
        return b < 256
    # ZERO/DETECTA usan a; UPPER lo ignora: a=0
    # canonico v121.
    return b == sub and (sub != ANCHO_SUB["UPPER"]
                         or a == 0)

# Sub-ops red v17 (b[0:4]). Todo TCP sobre 127.0.0.1: ESCUCHA
# crea socket+SO_REUSEADDR+bind+listen (puerto 0 = efimero del
# kernel, PUERTO lo lee de vuelta con getsockname), ACEPTA espera
# un cliente, CONECTA abre hacia un puerto local, LEE/ESCRIBE son
# read/write crudos (pueden volver parciales: el programa en
# signos hace el bucle de completar), CIERRA cierra el fd. El
# resultado va en a: fd, bytes, puerto, o -errno si el kernel
# dice no. Sin llave en el grafo, ninguna de estas compila.
# v19 event loop: ESPERA es poll(ptr, nfds, timeout_ms) sobre un
# arreglo pollfd en arena (fd i32 + events i16 + revents i16 por
# entrada de 8 B; el programa lo arma y lo lee en signos, fd<0 se
# ignora como manda poll), APAGA es shutdown(fd, como) con como
# 0=leer 1=escribir 2=ambos, SUELTA pone O_NONBLOCK con fcntl
# (GETFL/SETFL) pa' que un cliente que no lee no bloquee al unico
# obrero: LEE/ESCRIBE/ACEPTA sin bloqueo vuelven -11 (EAGAIN) y
# el bucle de eventos decide. Mismas llaves, mismo 127.0.0.1.
# v22 epoll con llave: EPOLL_CREA crea instancia, AGREGA/CAMBIA/
# QUITA registran fd con eventos en el registro fuente (bits bajos
# = eventos EPOLLIN/EPOLLOUT, bits altos = dato u32 que vuelve en
# el evento, pa' mapear slot sin buscar), ESPERA duerme hasta que
# haya listos y ESPERA0 vuelve ya. Arreglo de eventos en arena:
# 12 B por entrada (events u32 + dato u64 empaquetado, como manda
# el kernel). Misma llave red, mismo 127.0.0.1: epoll solo vigila
# fds que el programa ya tiene con llave.
RED_SUB = dict(ESCUCHA=0, ACEPTA=1, CONECTA=2, LEE=3, ESCRIBE=4,
               CIERRA=5, PUERTO=6, ESPERA=7, APAGA=8, SUELTA=9,
               EPOLL_CREA=10, EPOLL_AGREGA=11, EPOLL_CAMBIA=12,
               EPOLL_QUITA=13, EPOLL_ESPERA=14, EPOLL_ESPERA0=15)

def pack_red_reg(sub, src):
    return RED_SUB[sub] | (src << 4)

def pack_red_io(sub, fd, buf, largo):
    return RED_SUB[sub] | (fd << 4) | (buf << 7) | (largo << 10)

def pack_red_espera(ptr, nfds, timeout):
    return RED_SUB["ESPERA"] | (ptr << 4) | (nfds << 7) | (timeout << 10)

def pack_red_apaga(fd, como):
    return RED_SUB["APAGA"] | (fd << 4) | (como << 7)

def pack_red_epoll(sub, epfd, fd, eventos):
    return RED_SUB[sub] | (epfd << 4) | (fd << 7) | (eventos << 10)

def red_valido(a, b):
    # a ya chequeado 0..7. Paquete sin bits sobrantes segun sub-op.
    sub = b & 15
    if sub == RED_SUB["EPOLL_CREA"]:
        return b == sub
    if sub in (RED_SUB["LEE"], RED_SUB["ESCRIBE"], RED_SUB["ESPERA"],
               RED_SUB["EPOLL_AGREGA"], RED_SUB["EPOLL_CAMBIA"],
               RED_SUB["EPOLL_QUITA"], RED_SUB["EPOLL_ESPERA"],
               RED_SUB["EPOLL_ESPERA0"]):
        return b < 8192
    if sub == RED_SUB["APAGA"]:
        return b < 1024
    return b < 128

# Sub-ops red6 v95: mismos numeros que RED, solo
# servidor ::1. Sin CONECTA (2), sin ESPERA (7) y
# sin epoll (10..15): esos paquetes no compilan.
RED6_SUBS = {RED_SUB[k] for k in
             ("ESCUCHA", "ACEPTA", "LEE", "ESCRIBE",
              "CIERRA", "PUERTO", "APAGA", "SUELTA")}

def pack_red6_reg(sub, src):
    assert RED_SUB[sub] in RED6_SUBS, sub
    return pack_red_reg(sub, src)

def pack_red6_io(sub, fd, buf, largo):
    assert RED_SUB[sub] in RED6_SUBS, sub
    return pack_red_io(sub, fd, buf, largo)

def pack_red6_apaga(fd, como):
    return pack_red_apaga(fd, como)

def red6_valido(a, b):
    # a ya chequeado 0..7. Sub-op de servidor y
    # paquete sin bits sobrantes como RED.
    sub = b & 15
    if sub not in RED6_SUBS:
        return False
    if sub in (RED_SUB["LEE"], RED_SUB["ESCRIBE"]):
        return b < 8192
    if sub == RED_SUB["APAGA"]:
        return b < 1024
    return b < 128

# Sub-ops tiempo v23 (b[0:4]). AHORA deja ms monotonicos en a,
# DUERME duerme src ms, CREA crea timerfd no-bloqueante, ARMA
# lo arma periodico cada ms del registro (0 desarma), LEE deja
# expiraciones acumuladas o -11 si aun no vence, CIERRA cierra.
# v138 PARED=6 deja segundos unix de pared (CLOCK_REALTIME)
# en a o -errno; es efecto con la misma llave tiempo, pa'
# vigencia de certificados. No es monotonico: puede saltar
# si el operador mueve el reloj del sistema (limite honesto).
# Sin llave tiempo ninguna compila: ni reloj ni dormir gratis.
TIEMPO_SUB = dict(AHORA=0, DUERME=1, CREA=2, ARMA=3, LEE=4,
                  CIERRA=5, PARED=6)

def pack_tiempo_reg(sub, src):
    return TIEMPO_SUB[sub] | (src << 4)

def pack_tiempo_arma(fd, ms):
    return TIEMPO_SUB["ARMA"] | (fd << 4) | (ms << 7)

def tiempo_valido(a, b):
    sub = b & 15
    if sub > 6:
        return False
    if sub in (TIEMPO_SUB["AHORA"], TIEMPO_SUB["CREA"],
               TIEMPO_SUB["PARED"]):
        return b == sub
    if sub == TIEMPO_SUB["ARMA"]:
        return b < 1024
    return b < 128

# Sub-ops archivo v26 (b[0:4]). ABRE_* b=sub|ruta<<4 (ruta =
# registro con ptr a texto NUL en arena, relativa y confinada
# al cwd por la plantilla). LEE/ESCRIBE/BUSCA b=sub|fd<<4|
# x<<7|y<<10 (buf/largo o pos/desde). LEE_EN/ESCRIBE_EN
# agregan pos<<13 (pread/pwrite, no mueven el fd). CIERRA/
# TAMANO/SINCRONIZA/CANDADO b=sub|fd<<4. TRUNCA
# b=sub|fd<<4|largo<<7. CANDADO v129: flock(fd,
# LOCK_EX) bloqueante, llave archivo.escribir;
# el kernel lo suelta al cerrar el fd o salir el
# proceso (incluido kill -9). Advisory: quien no
# lo toma puede saltarlo, no es barrera del SO.
# Resultado en a: fd, bytes, tamano, posicion, 0 o -errno.
ARCHIVO_SUB = dict(ABRE_LEER=0, ABRE_ESCRIBIR=1, LEE=2,
                   ESCRIBE=3, CIERRA=4, TAMANO=5, BUSCA=6,
                   SINCRONIZA=7, ABRE_AGREGAR=8, LEE_EN=9,
                   ESCRIBE_EN=10, TRUNCA=11, CANDADO=12)
ARCHIVO_LEER_SUBS = {ARCHIVO_SUB[k] for k in
                     ("ABRE_LEER", "LEE", "LEE_EN")}
ARCHIVO_ESCRIBIR_SUBS = {ARCHIVO_SUB[k] for k in
                         ("ABRE_ESCRIBIR", "ABRE_AGREGAR",
                          "ESCRIBE", "ESCRIBE_EN", "TRUNCA",
                          "SINCRONIZA", "CANDADO")}

def pack_archivo_reg(sub, src):
    return ARCHIVO_SUB[sub] | (src << 4)

def pack_archivo_io(sub, fd, x, y):
    return ARCHIVO_SUB[sub] | (fd << 4) | (x << 7) | (y << 10)

def pack_archivo_en(sub, fd, buf, largo, pos):
    return (ARCHIVO_SUB[sub] | (fd << 4) | (buf << 7)
            | (largo << 10) | (pos << 13))

def pack_archivo_trunca(fd, largo):
    return ARCHIVO_SUB["TRUNCA"] | (fd << 4) | (largo << 7)

def archivo_valido(a, b):
    sub = b & 15
    if sub > 12:
        return False
    if sub in (ARCHIVO_SUB["LEE_EN"], ARCHIVO_SUB["ESCRIBE_EN"]):
        return b < 65536
    if sub in (ARCHIVO_SUB["LEE"], ARCHIVO_SUB["ESCRIBE"],
               ARCHIVO_SUB["BUSCA"]):
        return b < 8192
    if sub == ARCHIVO_SUB["TRUNCA"]:
        return b < 1024
    return b < 128

# Sub-ops externa v80 (b[0:4]). CONECTA b=0|buf<<4 (buf =
# registro con ptr a 64 B de recibo en arena), LEE/ESCRIBE
# b=sub|fd<<4|buf<<7|largo<<10 como RED, CIERRA b=3|fd<<4.
# No hay ESCUCHA/ACEPTA: la capacidad externa solo sale al
# destino clavado en la llave, nunca escucha ni acepta.
EXTERNA_SUB = dict(CONECTA=0, LEE=1, ESCRIBE=2, CIERRA=3)
EXTERNA_CADUCADA = -1001
EXTERNA_REVOCADA = -1002
EXTERNA_SIN_LISTA = -1003
EXTERNA_LISTA = "void-externa.revoca"
EXTERNA_MAGIA = int.from_bytes(b"VOIDEXT1", "little")

def pack_externa_conecta(buf):
    return EXTERNA_SUB["CONECTA"] | (buf << 4)

def pack_externa_io(sub, fd, buf, largo):
    return EXTERNA_SUB[sub] | (fd << 4) | (buf << 7) | (largo << 10)

def pack_externa_cierra(fd):
    return EXTERNA_SUB["CIERRA"] | (fd << 4)

def externa_valido(a, b):
    sub = b & 15
    if sub > 3:
        return False
    if sub in (EXTERNA_SUB["LEE"], EXTERNA_SUB["ESCRIBE"]):
        return b < 8192
    return b < 128

def _campo_llave(valor, maximo, nombre):
    # v191: sin solape de campos al empaquetar.
    # Antes puerto=65537 en externa6 salia
    # puerto 1 con caducidad+1, y caducidad/id
    # negativos o >u32 pasaban en externa:
    # el destino clavado no se reinterpreta.
    if type(valor) is not int \
            or not 1 <= valor <= maximo:
        raise ValueError(f"{nombre} imposible")
    return valor

def _ipv4_publica_exacta(o):
    # FD-033: loopback solo 127.0.0.1 exacto y
    # 127.0.0.2 intercept sandbox declarado v191;
    # resto no publico veta aunque firmado coincida.
    if o in ([127, 0, 0, 1], [127, 0, 0, 2]):
        return True
    if o[0] in (0, 10, 127) or o[0] >= 224:
        return False
    if o[0] == 100 and 64 <= o[1] <= 127:
        return False
    if o[0] == 169 and o[1] == 254:
        return False
    if o[0] == 172 and 16 <= o[1] <= 31:
        return False
    if o[0] == 192 and o[1] in (0, 88, 168):
        return False
    if o[0] == 198 and o[1] in (18, 51):
        return False
    if o[0] == 203 and o[1] == 0:
        return False
    return True

def pack_llave_externa(ip, puerto, caducidad, id_llave,
                       destino_firmado=None):
    # IPv4 canonica exacta: decimal sin signo,
    # espacios, guiones bajos ni ceros a la
    # izquierda (int() los aceptaba y "010"
    # se lee octal en otros parsers).
    partes = ip.split(".") if isinstance(ip, str) else []
    if len(partes) != 4 or any(
            not x.isascii() or not x.isdigit()
            or (len(x) > 1 and x[0] == "0")
            or int(x) > 255 for x in partes):
        raise ValueError("ipv4 imposible")
    octetos = [int(x) for x in partes]
    _campo_llave(puerto, 0xFFFF, "puerto")
    _campo_llave(caducidad, 0xFFFFFFFF, "caducidad")
    _campo_llave(id_llave, 0xFFFFFFFF, "id llave")
    if destino_firmado is not None and destino_firmado != (ip, puerto):
        raise ValueError("destino externo sin firmado exacto")
    if not _ipv4_publica_exacta(octetos):
        raise ValueError("destino externo no publico")
    a = (octetos[0] | (octetos[1] << 8) | (octetos[2] << 16)
         | (octetos[3] << 24) | (puerto << 32))
    b = caducidad | (id_llave << 32)
    if not llave_externa_valida(a, b):
        raise ValueError("llave externa imposible")
    return a, b

def llave_externa_valida(a, b):
    # Destino clavado sano: sin bits sobre el puerto, puerto
    # no cero, primer octeto unicast (1..223: fuera 0.x,
    # multicast y reservado/broadcast), caducidad e id no
    # cero. 127.0.0.1 cabe solo clavado exacto (simulacion
    # local); ningun registro puede mover el destino.
    if a >> 48 or not (a >> 32) & 0xFFFF:
        return False
    if not _ipv4_publica_exacta(
            [a & 0xFF, (a >> 8) & 0xFF,
             (a >> 16) & 0xFF, (a >> 24) & 0xFF]):
        return False
    return bool(b & 0xFFFFFFFF) and bool(b >> 32)

EXTERNA6_MAGIA = int.from_bytes(b"VOIDEXT2", "little")

def _ipv6_publica_exacta(addr):
    # FD-034: ::1 exacto clavado si; ULA/doc/NAT64/
    # 6to4/Teredo/mapped/ORCHID veta aunque firmado.
    import ipaddress
    if str(addr) == "::1":
        return True
    redes = ("::/128", "64:ff9b::/96",
             "64:ff9b:1::/48", "100::/64",
             "2001::/32", "2001:2::/48",
             "2001:db8::/32", "2001:20::/28",
             "2002::/16", "3fff::/20",
             "fc00::/7", "fe80::/10", "fec0::/10",
             "ff00::/8", "::ffff:0:0/96")
    return not any(addr in ipaddress.ip_network(r)
                   for r in redes)

def pack_llave_externa6(ip, puerto, caducidad, id_llave,
                        destino_firmado=None):
    # IPv6 textual -> dos nodos de llave. hi/lo en
    # big-endian como enteros (hi = bytes 0..7), la
    # misma lectura que imprime dns-aaaa v88.
    import ipaddress
    # Zona %eth0 no viaja en sockaddr_in6
    # (scope clavado 0): rechazar, no soltarla.
    if not isinstance(ip, str) or "%" in ip \
            or ip != ip.strip():
        raise ValueError("ipv6 imposible")
    _campo_llave(puerto, 0xFFFF, "puerto")
    _campo_llave(caducidad, 0xFFFFFFFF, "caducidad")
    _campo_llave(id_llave, 0xFFFFFFFF, "id llave")
    try:
        addr = ipaddress.IPv6Address(ip)
    except ValueError:
        raise ValueError("ipv6 imposible")
    if destino_firmado is not None and destino_firmado != (str(addr), puerto):
        raise ValueError("destino externo6 sin firmado exacto")
    if not _ipv6_publica_exacta(addr):
        raise ValueError("destino externo6 no publico")
    hi = int(addr) >> 64
    lo = int(addr) & 0xFFFFFFFFFFFFFFFF
    meta_a = puerto | (caducidad << 16)
    meta_b = id_llave
    if not llave_externa6_valida(hi, lo, meta_a, meta_b):
        raise ValueError("llave externa6 imposible")
    return (hi, lo), (meta_a, meta_b)

def llave_externa6_valida(hi, lo, meta_a, meta_b):
    # Destino clavado sano: meta sin bits sobrantes,
    # puerto/caducidad/id no cero, direccion no
    # unspecified, no multicast, no link/site-local
    # sin scope, no v4-mapeada/compatible que escape
    # la validacion IPv4; loopback ::1 si cabe.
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
    import ipaddress
    if not _ipv6_publica_exacta(ipaddress.IPv6Address(
            (hi << 64) | lo)):
        return False
    return True

# Azar v85: pack/validacion como los demas efectos.
def pack_azar(buf, largo):
    return (buf << 4) | (largo << 7)

def azar_valido(a, b):
    return b < 1024 and not (b & 15)

GENERAL_OPS = set(range(21, 84))
INDEXADAS = {OPS[k] for k in ("LOAD8X", "STORE8X", "LOAD64X",
                              "STORE64X", "ADD64X")}
# operandos que son registro void (0..7); resto segun op
REG_A = {OPS[k] for k in ("CONST", "MOV", "ADD", "SUB", "MUL", "DIV", "MOD",
         "AND", "OR", "XOR", "SHL", "SHR", "CMP", "JZ", "JNZ", "LOAD8",
         "STORE8", "LOAD64", "STORE64", "ALLOC", "PRINT", "EXIT",
         "PUSH", "POP", "READFILE", "WRITEFILE", "LOAD8X", "STORE8X",
         "LOAD64X", "STORE64X", "ADD64X", "VEC", "HILO", "ANCHO", "RED", "TIEMPO",
         "ARCHIVO", "EXTERNA", "AZAR", "EXTERNA6",
         "RED6")}
REG_B = {OPS[k] for k in ("MOV", "ADD", "SUB", "MUL", "DIV", "MOD", "AND",
         "OR", "XOR", "SHL", "SHR", "CMP", "LOAD8", "STORE8", "LOAD64",
         "STORE64", "ALLOC", "READFILE", "WRITEFILE")}
SALTO = {OPS[k] for k in ("JMP", "JEQ", "JNE", "JB", "JAE", "JL", "JGE", "CALL")}
# Banderas: salto condicional solo tras CMP o en
# cadena ininterrumpida desde un CMP (sin LABEL
# en medio); cualquier otro nodo entre CMP y salto
# veta. JZ/JNZ prueban registro, no banderas.
SALTO_COND = {OPS[k] for k in ("JEQ", "JNE", "JB",
                               "JAE", "JL", "JGE")}
SALTO_REG = {OPS["JZ"], OPS["JNZ"]}
# Canonico total v121: ningun campo ignorado lleva
# valor. Declaracion de presencia = a=b=0 (las
# llaves externa/6 si llevan destino en a/b);
# PRESUPUESTO_MS no vive en FORMA=3 (su valor se
# ignoraba entero; es nodo de plantilla 1/2).
DECL_PRESENCIA = {OPS[k] for k in (
    "SIN_DISCO", "ARENA", "SIN_RED_ENVIAR",
    "LLAVE_DISCO_LEER", "HUMANO_APRUEBA", "REGISTRO",
    "LLAVE_DISCO_ESCRIBIR", "LLAVE_HILO", "LLAVE_RED",
    "LLAVE_TIEMPO", "LLAVE_ARCHIVO_LEER",
    "LLAVE_ARCHIVO_ESCRIBIR", "LLAVE_AZAR", "SIN_AZAR",
    "LLAVE_RED6")}
# b no se usa: salto/call/etiqueta llevan destino
# en a; PRINT/EXIT/PUSH/POP llevan registro en a;
# RET no lleva nada (a=b=0).
B_IGNORADO = SALTO | {OPS[k] for k in (
    "LABEL", "PRINT", "EXIT", "RET", "PUSH", "POP")}

def es_general(nodes):
    return bool(nodes) and nodes[0][0] == OPS["FORMA"] and nodes[0][1] == 3

def check_general(nodes):
    # Programa general v5: orden manda, duplicados viven. La huella
    # amarra todo el grafo y va al final. Efectos sin llave no compilan:
    # imprimir exige registro, arena exige arena, leer exige disco.leer,
    # escribir exige disco.escribir. Sin disco/red prohibe esos efectos.
    if not nodes or nodes[-1][0] != OPS["HUELLA"]:
        raise SystemExit("void: NO COMPILA, programa general sin huella final")
    if nodes[0][2] != 0 or nodes[-1][2] != 0:
        raise SystemExit(
            "void: NO COMPILA, campo b ignorado de "
            "FORMA/HUELLA no es cero")
    if nodes[-1][1] != huella_de(nodes):
        raise SystemExit("void: NO COMPILA, huella no calza, grafo alterado")
    cuerpo = nodes[1:-1]
    # Limite comun de nodos totales (FORMA+cuerpo+
    # HUELLA) en todas las cadenas: 99999, el techo
    # que ya imponia x86-auto (n < 100000).
    if not cuerpo or len(cuerpo) > 99997:
        raise SystemExit("void: NO COMPILA, programa general vacio o imposible")
    ops = [op for op, a, b in cuerpo]
    if set(ops) - GENERAL_OPS - {OPS[k] for k in (
            "ARENA", "REGISTRO", "SIN_DISCO",
            "SIN_RED_ENVIAR", "LLAVE_DISCO_LEER", "LLAVE_DISCO_ESCRIBIR",
            "HUMANO_APRUEBA", "LLAVE_HILO", "LLAVE_RED",
            "LLAVE_TIEMPO", "LLAVE_ARCHIVO_LEER",
            "LLAVE_ARCHIVO_ESCRIBIR", "LLAVE_AZAR",
            "SIN_AZAR", "LLAVE_EXTERNA6",
            "LLAVE_EXTERNA6B", "LLAVE_RED6")}:
        raise SystemExit("void: NO COMPILA, nodo ajeno en programa general")
    etiquetas = [a for op, a, b in cuerpo if op == OPS["LABEL"]]
    if len(etiquetas) != len(set(etiquetas)):
        raise SystemExit("void: NO COMPILA, etiqueta duplicada")
    destino = set(etiquetas)
    detecta_visto = False
    cadena_cmp = False
    for _i, (op, a, b) in enumerate(cuerpo, 1):
        _nodo = f"nodo {_i} "
        if op in SALTO_COND and not cadena_cmp:
            raise SystemExit(
                "void: NO COMPILA, " + _nodo + "salto condicional "
                "sin CMP en cadena")
        cadena_cmp = op == OPS["CMP"] or (
            cadena_cmp and op in SALTO_COND)
        if op in DECL_PRESENCIA and (a or b):
            raise SystemExit(
                "void: NO COMPILA, " + _nodo + "declaracion de "
                "presencia con a/b no cero")
        if op in B_IGNORADO and b:
            raise SystemExit(
                "void: NO COMPILA, " + _nodo + "campo b ignorado "
                "no es cero")
        if op == OPS["RET"] and a:
            raise SystemExit(
                "void: NO COMPILA, " + _nodo + "RET con a no cero")
        if op == OPS["LABEL"] and a >= (1 << 63):
            raise SystemExit(
                "void: NO COMPILA, " + _nodo + "etiqueta imposible")
        if op in REG_A and not 0 <= a < 8:
            raise SystemExit("void: NO COMPILA, " + _nodo + "registro void imposible")
        if op in REG_B and not 0 <= b < 8:
            raise SystemExit("void: NO COMPILA, " + _nodo + "registro void imposible")
        if op in SALTO and a not in destino:
            raise SystemExit("void: NO COMPILA, " + _nodo + "salto a etiqueta que no existe")
        if op in SALTO_REG and b not in destino:
            raise SystemExit("void: NO COMPILA, " + _nodo + "salto a etiqueta que no existe")
        if op == OPS["CONST"] and b > 0xFFFFFFFFFFFFFFFF:
            raise SystemExit("void: NO COMPILA, " + _nodo + "constante imposible")
        if op == OPS["READFILE"] and a == b:
            raise SystemExit("void: NO COMPILA, " + _nodo + "leer archivo pisa su propio tamano")
        if op in INDEXADAS and (b >> 40 or ((b >> 3) & 7) == 4):
            raise SystemExit("void: NO COMPILA, " + _nodo + "direccion indexada imposible")
        if op == OPS["VEC"] and not vec_valido(a, b):
            raise SystemExit("void: NO COMPILA, " + _nodo + "paquete SIMD imposible")
        if op == OPS["HILO"]:
            if not hilo_valido(a, b):
                raise SystemExit("void: NO COMPILA, " + _nodo + "paquete hilo imposible")
            if (b & 15) == HILO_SUB["LANZA"] and (b >> 4) not in destino:
                raise SystemExit("void: NO COMPILA, " + _nodo + "hilo a etiqueta que no existe")
        if op == OPS["RED"] and not red_valido(a, b):
            raise SystemExit("void: NO COMPILA, " + _nodo + "paquete red imposible")
        if op == OPS["RED6"] and not red6_valido(a, b):
            raise SystemExit("void: NO COMPILA, " + _nodo + "paquete red6 imposible")
        if op == OPS["TIEMPO"] and not tiempo_valido(a, b):
            raise SystemExit("void: NO COMPILA, " + _nodo + "paquete tiempo imposible")
        if op == OPS["ARCHIVO"] and not archivo_valido(a, b):
            raise SystemExit("void: NO COMPILA, " + _nodo + "paquete archivo imposible")
        if op == OPS["EXTERNA"] and not externa_valido(a, b):
            raise SystemExit("void: NO COMPILA, " + _nodo + "paquete externa imposible")
        if op == OPS["EXTERNA6"] and not externa_valido(a, b):
            raise SystemExit("void: NO COMPILA, " + _nodo + "paquete externa6 imposible")
        if op == OPS["LLAVE_EXTERNA"] and not llave_externa_valida(a, b):
            raise SystemExit("void: NO COMPILA, " + _nodo + "llave externa imposible")
        if op == OPS["AZAR"] and not azar_valido(a, b):
            raise SystemExit("void: NO COMPILA, " + _nodo + "paquete azar imposible")
        if op == OPS["ANCHO"]:
            if not ancho_valido(a, b):
                raise SystemExit("void: NO COMPILA, " + _nodo + "paquete ancho imposible")
            if (b & 31) == ANCHO_SUB["DETECTA"]:
                detecta_visto = True
            elif not detecta_visto:
                raise SystemExit("void: NO COMPILA, " + _nodo + "zmm sin DETECTA antes")
    presentes = set(ops)
    for efecto, llave, nombre in (
            ("PRINT", "REGISTRO", "imprimir sin registro"),
            ("ALLOC", "ARENA", "arena sin nodo arena"),
            ("READFILE", "LLAVE_DISCO_LEER", "leer sin llave disco.leer"),
            ("WRITEFILE", "LLAVE_DISCO_ESCRIBIR", "escribir sin llave disco.escribir"),
            ("HILO", "LLAVE_HILO", "hilo sin llave hilo"),
            ("RED", "LLAVE_RED", "red sin llave red"),
            ("RED6", "LLAVE_RED6", "red6 sin llave red6"),
            ("EXTERNA", "LLAVE_EXTERNA",
             "externa sin llave externa"),
            ("EXTERNA6", "LLAVE_EXTERNA6",
             "externa6 sin llave externa6"),
            ("EXTERNA6", "LLAVE_EXTERNA6B",
             "externa6 sin llave externa6b"),
            ("TIEMPO", "LLAVE_TIEMPO", "tiempo sin llave tiempo"),
            ("AZAR", "LLAVE_AZAR", "azar sin llave azar")):
        if OPS[efecto] in presentes and OPS[llave] not in presentes:
            raise SystemExit(f"void: NO COMPILA, {nombre}")
    subs_archivo = {b & 15 for op, a, b in cuerpo
                    if op == OPS["ARCHIVO"]}
    if subs_archivo & ARCHIVO_LEER_SUBS and \
            OPS["LLAVE_ARCHIVO_LEER"] not in presentes:
        raise SystemExit("void: NO COMPILA, archivo leer sin llave archivo.leer")
    if subs_archivo & ARCHIVO_ESCRIBIR_SUBS and \
            OPS["LLAVE_ARCHIVO_ESCRIBIR"] not in presentes:
        raise SystemExit(
            "void: NO COMPILA, archivo escribir sin llave archivo.escribir")
    if subs_archivo and not (
            {OPS["LLAVE_ARCHIVO_LEER"],
             OPS["LLAVE_ARCHIVO_ESCRIBIR"]} & presentes):
        raise SystemExit("void: NO COMPILA, archivo sin llave archivo")
    if sum(1 for op in ops if op == OPS["LLAVE_EXTERNA"]) > 1:
        raise SystemExit(
            "void: NO COMPILA, mas de una llave externa")
    llaves6 = [(a, b) for op, a, b in cuerpo
               if op == OPS["LLAVE_EXTERNA6"]]
    metas6 = [(a, b) for op, a, b in cuerpo
              if op == OPS["LLAVE_EXTERNA6B"]]
    if len(llaves6) > 1 or len(metas6) > 1:
        raise SystemExit(
            "void: NO COMPILA, mas de una llave externa6")
    if bool(llaves6) != bool(metas6):
        raise SystemExit(
            "void: NO COMPILA, llave externa6 incompleta")
    if llaves6 and not llave_externa6_valida(
            llaves6[0][0], llaves6[0][1],
            metas6[0][0], metas6[0][1]):
        raise SystemExit(
            "void: NO COMPILA, llave externa6 imposible")
    if OPS["SIN_DISCO"] in presentes and (
            OPS["READFILE"] in presentes or OPS["WRITEFILE"] in presentes
            or OPS["ARCHIVO"] in presentes
            or OPS["EXTERNA"] in presentes
            or OPS["EXTERNA6"] in presentes):
        # EXTERNA lee la lista fija de revocacion del cwd:
        # sin disco la prohibe tambien, no hay lectura escondida.
        raise SystemExit("void: NO COMPILA, sin disco pero efecto disco")
    if OPS["SIN_RED_ENVIAR"] in presentes and (
            OPS["RED"] in presentes
            or OPS["RED6"] in presentes
            or OPS["EXTERNA"] in presentes
            or OPS["EXTERNA6"] in presentes):
        raise SystemExit("void: NO COMPILA, sin red pero efecto red")
    if OPS["SIN_AZAR"] in presentes and OPS["AZAR"] in presentes:
        raise SystemExit("void: NO COMPILA, sin azar pero efecto azar")
    # v195 auditor REPORT-9cb364e8 mitigaba con
    # una sola familia de red por grafo; v196
    # la levanta: la procedencia fd por rangos
    # en plantilla (FD_RANGOS) hace que el fd
    # de una familia de -9 en las demas, y
    # co-otorgar RED+RED6+EXTERNA+EXTERNA6+
    # ARCHIVO+TIEMPO compila en los cuatro
    # compiladores.
    if OPS["EXIT"] not in presentes:
        raise SystemExit("void: NO COMPILA, programa general sin salida")
    return nodes[-1][1]

def check(nodes):
    if es_general(nodes):
        return 0, 1, 0, False, False, check_general(nodes)
    ops = {op for op, a, b in nodes}
    par = {op: a for op, a, b in nodes}
    if ops - set(SIGNOS):
        raise SystemExit("void: NO COMPILA, signo logico desconocido")
    # Canonico total v121 en plantilla 1/2: FORMA
    # primero, HUELLA al final si vive, b=0 en todo
    # nodo y a=0 en declaracion de presencia; solo
    # FORMA/PRESUPUESTO/PRUEBA/N/REPS/HUELLA llevan
    # valor en a. Caza cerrada a ops 1..15: un nodo
    # general ahi se ignoraba entero.
    if not nodes or nodes[0][0] != OPS["FORMA"] \
            or nodes[0][1] not in (1, 2):
        raise SystemExit("void: NO COMPILA, forma imposible")
    presencia12 = {OPS[k] for k in (
        "FLUJO_CAZA", "LLAVE_RED_LEER", "SIN_DISCO",
        "ARENA", "EFECTO_DISCO", "EFECTO_RED_ENVIAR",
        "SIN_RED_ENVIAR", "LLAVE_DISCO_LEER",
        "FUENTE_ARCHIVO", "ACCION_REVOCA_SIM",
        "LLAVE_SESION_REVOCAR", "HUMANO_APRUEBA",
        "SOMBRA", "REGISTRO")}
    for i, (op, a, b) in enumerate(nodes):
        if b:
            raise SystemExit(
                "void: NO COMPILA, campo b ignorado "
                "de plantilla no es cero")
        if op in presencia12 and a:
            raise SystemExit(
                "void: NO COMPILA, declaracion de "
                "presencia con a no cero")
        if op == OPS["HUELLA"] and i != len(nodes) - 1:
            raise SystemExit(
                "void: NO COMPILA, huella no va al final")
    if OPS["HUELLA"] in ops and par[OPS["HUELLA"]] != huella_de(nodes):
        raise SystemExit("void: NO COMPILA, huella no calza, grafo alterado")
    if OPS["SIN_DISCO"] in ops and OPS["EFECTO_DISCO"] in ops:
        raise SystemExit("void: NO COMPILA, sin disco pero efecto disco")
    if OPS["SIN_RED_ENVIAR"] in ops and OPS["EFECTO_RED_ENVIAR"] in ops:
        raise SystemExit("void: NO COMPILA, sin red.enviar pero efecto red.enviar")
    if len(nodes) != len(ops):
        raise SystemExit("void: NO COMPILA, nodo logico duplicado")
    iam = {OPS[k] for k in ("ACCION_REVOCA_SIM", "LLAVE_SESION_REVOCAR",
                            "HUMANO_APRUEBA", "SOMBRA", "REGISTRO")}
    if OPS["ACCION_REVOCA_SIM"] in ops:
        # Accion irreversible (simulada): humano.aprueba es tipo/llave
        # obligatoria en el grafo. Sin ese nodo no existe ruta que
        # compile, no es un aviso ni una politica en un documento.
        if OPS["HUMANO_APRUEBA"] not in ops:
            raise SystemExit("void: NO COMPILA, accion sin humano.aprueba")
        if OPS["LLAVE_SESION_REVOCAR"] not in ops:
            raise SystemExit("void: NO COMPILA, accion sin llave sesion.revocar")
        if OPS["HUELLA"] not in ops:
            raise SystemExit("void: NO COMPILA, accion sin huella que amarre el grafo")
        permitidos = iam | {OPS[k] for k in (
            "FORMA", "LLAVE_DISCO_LEER", "SIN_RED_ENVIAR", "ARENA",
            "PRESUPUESTO_MS", "PRUEBA_RIESGO", "FUENTE_ARCHIVO", "REPS", "HUELLA")}
        if ops - permitidos:
            raise SystemExit("void: NO COMPILA, nodo sobrante o prohibido en accion (minimo privilegio)")
        for req in ("FORMA", "SOMBRA", "REGISTRO", "LLAVE_DISCO_LEER",
                    "SIN_RED_ENVIAR", "ARENA", "PRESUPUESTO_MS",
                    "PRUEBA_RIESGO", "FUENTE_ARCHIVO", "REPS"):
            if OPS[req] not in ops:
                raise SystemExit(f"void: NO COMPILA, accion sin {req}")
        if par[OPS["FORMA"]] != 2:
            raise SystemExit("void: NO COMPILA, accion exige forma sesion (2)")
        if par[OPS["REPS"]] != 1:
            raise SystemExit("void: NO COMPILA, accion irreversible no se repite (reps=1)")
        if (par[OPS["PRUEBA_RIESGO"]] > 100
                or not 0 < par[OPS["PRESUPUESTO_MS"]] < 1 << 31):
            raise SystemExit("void: NO COMPILA, logica imposible en umbral/presupuesto")
        return 0, 1, par[OPS["PRUEBA_RIESGO"]], True, True, par[OPS["HUELLA"]]
    if ops & iam:
        raise SystemExit("void: NO COMPILA, llave/humano/sombra/registro sin accion")
    if ops - set(range(1, 16)):
        raise SystemExit(
            "void: NO COMPILA, nodo ajeno en plantilla caza")
    for req in ("FORMA", "FLUJO_CAZA", "ARENA", "PRESUPUESTO_MS", "PRUEBA_RIESGO", "REPS"):
        if OPS[req] not in ops:
            raise SystemExit(f"void: NO COMPILA, falta {req}")
    archivo = OPS["FUENTE_ARCHIVO"] in ops
    if archivo:
        # Datos reales exigen llave disco.leer. Sin llave, el efecto de
        # leer archivo es imposible desde el grafo, no un error tardio.
        if OPS["LLAVE_DISCO_LEER"] not in ops:
            raise SystemExit("void: NO COMPILA, fuente archivo sin llave disco.leer")
        if OPS["SIN_DISCO"] in ops:
            raise SystemExit("void: NO COMPILA, sin disco pero fuente archivo")
        if OPS["N"] in ops:
            raise SystemExit("void: NO COMPILA, N lo manda el archivo, no el grafo")
        n = 0
    else:
        if OPS["N"] not in ops:
            raise SystemExit("void: NO COMPILA, falta N")
        if OPS["LLAVE_DISCO_LEER"] in ops:
            raise SystemExit("void: NO COMPILA, llave disco.leer sin fuente archivo")
        n = par[OPS["N"]]
    reps, umbral = par[OPS["REPS"]], par[OPS["PRUEBA_RIESGO"]]
    if ((not archivo and not 0 < n < 1 << 31)
            or not 0 < reps < 1 << 31 or umbral > 100
            or not 0 < par[OPS["PRESUPUESTO_MS"]] < 1 << 31):
        raise SystemExit("void: NO COMPILA, logica imposible en N/reps/umbral/presupuesto")
    return n, reps, umbral, archivo, False, par.get(OPS["HUELLA"], 0)

class Asm:
    def __init__(self):
        self.buf = bytearray(); self.labels = {}; self.fix = []; self.fix8 = []
    def e(self, *bs):
        for b in bs:
            self.buf += b if isinstance(b, bytes) else bytes([b])
    def label(self, name): self.labels[name] = len(self.buf)
    def rel32(self, name):
        self.fix.append((len(self.buf), name)); self.e(b"\0\0\0\0")
    def rel8(self, name):
        self.fix8.append((len(self.buf), name)); self.e(b"\0")
    def jmp(self, name): self.e(0xE9); self.rel32(name)
    def jcc(self, cc, name): self.e(0x0F, cc); self.rel32(name)
    def jmp_corto(self, name): self.e(0xEB); self.rel8(name)
    def jcc_corto(self, cc, name): self.e(cc - 0x10); self.rel8(name)
    def call(self, name): self.e(0xE8); self.rel32(name)
    def done(self):
        for pos, name in self.fix:
            struct.pack_into("<i", self.buf, pos, self.labels[name] - (pos + 4))
        for pos, name in self.fix8:
            disp = self.labels[name] - (pos + 1)
            if not -128 <= disp <= 127:
                raise SystemExit("void: salto corto fuera de rango")
            struct.pack_into("<b", self.buf, pos, disp)
        return bytes(self.buf)

def cola_imprimir(a):
    # r13=cuenta r14=suma. Imprime recibo y sale 0.
    for txt, reg in ((b"void cuenta=", b"\x4c\x89\xe8"), (b" suma=", b"\x4c\x89\xf0")):
        a.e(b"\x48\x8d\x35"); a.rel32("s_" + txt.decode().strip().split()[-1].strip("="))
        a.e(b"\xba" + struct.pack("<i", len(txt)) + b"\xb8\x01\x00\x00\x00\xbf\x01\x00\x00\x00\x0f\x05")
        a.e(reg); a.call("print_u64")
    a.e(b"\x48\x8d\x35"); a.rel32("s_nl")
    a.e(b"\xba\x01\x00\x00\x00\xb8\x01\x00\x00\x00\xbf\x01\x00\x00\x00\x0f\x05")
    a.e(b"\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05")
    a.label("print_u64")
    a.e(b"\x48\x83\xec\x40\x48\x8d\x74\x24\x40\xb9\x0a\x00\x00\x00")
    a.label("dig")
    a.e(b"\x31\xd2\x48\xf7\xf1\x80\xc2\x30\x48\xff\xce\x88\x16\x48\x85\xc0")
    a.jcc(0x85, "dig")
    a.e(b"\x48\x89\xe2\x48\x83\xc2\x40\x48\x29\xf2")
    a.e(b"\xb8\x01\x00\x00\x00\xbf\x01\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x83\xc4\x40\xc3")
    a.label("s_cuenta"); a.e(b"void cuenta=")
    a.label("s_suma"); a.e(b" suma=")
    a.label("s_nl"); a.e(b"\n")
    return a.done()

def codegen_scalar(n, reps, umbral):
    a = Asm()
    # r15=reps r12=i r13=cuenta r14=suma ebx=riesgo ecx=i%3
    a.e(b"\x49\xc7\xc7" + struct.pack("<i", reps))
    a.label("outer")
    a.e(b"\x4d\x31\xe4\x4d\x31\xed\x4d\x31\xf6")          # xor r12,r13,r14
    a.e(b"\xbb\x0b\x00\x00\x00\x31\xc9")                  # ebx=11 ecx=0
    a.label("inner")
    a.e(b"\x85\xc9"); a.jcc(0x85, "skip")                 # activo (i%3!=0) salta
    a.e(b"\x83\xfb" + bytes([umbral])); a.jcc(0x8E, "skip")  # riesgo<=umbral salta
    a.e(b"\x49\xff\xc5\x4d\x01\xe6")                      # cuenta++ suma+=i
    a.label("skip")
    a.e(b"\x83\xc3\x25\x83\xfb\x65"); a.jcc(0x8C, "ok")   # riesgo+=37, mod101
    a.e(b"\x83\xeb\x65"); a.label("ok")
    a.e(b"\xff\xc1\x83\xf9\x03"); a.jcc(0x85, "m3")       # ecx=(ecx+1)%3
    a.e(b"\x31\xc9"); a.label("m3")
    a.e(b"\x49\xff\xc4\x49\x81\xfc" + struct.pack("<i", n))
    a.jcc(0x8C, "inner")
    a.e(b"\x49\xff\xcf"); a.jcc(0x85, "outer")             # reps--
    return cola_imprimir(a)

def codegen_simd(n, reps, umbral):
    # Ruta SIMD columnar AVX2: columnas riesgo u8 + inactivo mascara en
    # arena mmap una vez; cada pasada compara 32 bytes por instruccion,
    # popcnt cuenta y los bits encendidos suman ids. Padding en cero.
    a = Asm()
    col = ((n + 63) // 64) * 64
    scan = ((n + 31) // 32) * 32
    m = min(n, 303)
    # mmap(0, 2*col, PROT_READ|WRITE, MAP_PRIVATE|ANON, -1, 0)
    a.e(b"\xb8\x09\x00\x00\x00\x31\xff")
    a.e(b"\xbe" + struct.pack("<i", 2 * col))
    a.e(b"\xba\x03\x00\x00\x00\x41\xba\x22\x00\x00\x00")
    a.e(b"\x49\xc7\xc0\xff\xff\xff\xff\x45\x31\xc9\x0f\x05")
    a.e(b"\x48\x89\xc3")                                  # rbx = base riesgo
    a.e(b"\x48\x8d\xab" + struct.pack("<i", col))         # rbp = base inactivo
    # semilla de periodo 303: riesgo (11+37i)%101, inactivo i%3==0
    a.e(b"\x4d\x31\xe4\xba\x0b\x00\x00\x00\x31\xc9")      # r12=0 edx=11 ecx=0
    a.label("fill")
    a.e(b"\x42\x88\x14\x23")                              # riesgo[i]=dl
    a.e(b"\x31\xc0\x85\xc9"); a.jcc(0x85, "act")          # al=0; ecx!=0 salta
    a.e(b"\xb0\xff"); a.label("act")                      # inactivo=0xFF
    a.e(b"\x42\x88\x44\x25\x00")                          # inactivo[i]=al
    a.e(b"\x83\xc2\x25\x83\xfa\x65"); a.jcc(0x8C, "rok")  # riesgo+=37 mod101
    a.e(b"\x83\xea\x65"); a.label("rok")
    a.e(b"\xff\xc1\x83\xf9\x03"); a.jcc(0x85, "m3")       # ecx=(ecx+1)%3
    a.e(b"\x31\xc9"); a.label("m3")
    a.e(b"\x49\xff\xc4\x49\x81\xfc" + struct.pack("<i", m))
    a.jcc(0x8C, "fill")
    if n > m:  # extender patron 303 a toda la columna
        for src, dst in ((b"\x48\x89\xde", b"\x48\x8d\xbb"),
                         (b"\x48\x89\xee", b"\x48\x8d\xbd")):
            a.e(src); a.e(dst + struct.pack("<i", m))
            a.e(b"\xb9" + struct.pack("<i", n - m) + b"\xf3\xa4")
    a.e(b"\xb8" + struct.pack("<i", umbral))
    a.e(b"\xc5\xf9\x6e\xd0\xc4\xe2\x7d\x78\xd2")          # ymm2 = umbral x32
    a.e(b"\x49\xc7\xc7" + struct.pack("<i", reps))        # r15=reps
    a.label("outer")
    a.e(b"\x4d\x31\xe4\x4d\x31\xed\x4d\x31\xf6")          # i=cuenta=suma=0
    a.label("inner")
    a.e(b"\xc4\xa1\x7e\x6f\x04\x23")                      # vmovdqu ymm0,[rbx+r12]
    a.e(b"\xc5\xfd\x64\xc2")                              # vpcmpgtb ymm0,ymm0,ymm2
    a.e(b"\xc4\xa1\x7e\x6f\x4c\x25\x00")                  # vmovdqu ymm1,[rbp+r12]
    a.e(b"\xc5\xfd\xdb\xc1")                              # vpand ymm0,ymm0,ymm1
    a.e(b"\xc5\xfd\xd7\xc0")                              # vpmovmskb eax,ymm0
    a.e(b"\xf3\x0f\xb8\xd0\x49\x01\xd5")                  # popcnt edx,eax; cuenta+=edx
    a.e(b"\x85\xc0"); a.jcc(0x84, "next")
    a.label("bits")
    a.e(b"\xf3\x0f\xbc\xc8")                              # tzcnt ecx,eax
    a.e(b"\x49\x8d\x14\x0c\x49\x01\xd6")                  # suma += i+bit
    a.e(b"\xc4\xe2\x78\xf3\xc8\x85\xc0")                  # blsr eax,eax; test
    a.jcc(0x85, "bits")
    a.label("next")
    a.e(b"\x49\x83\xc4\x20\x49\x81\xfc" + struct.pack("<i", scan))
    a.jcc(0x8C, "inner")
    a.e(b"\x49\xff\xcf"); a.jcc(0x85, "outer")
    a.e(b"\xc5\xf8\x77")                                  # vzeroupper
    return cola_imprimir(a)

MAGIA_COL = b"VOIDCOL3"

def prologo_archivo(simd, magia=MAGIA_COL):
    # argv[1] = archivo .vcol: magia 8 + N u64 + columna riesgo u8
    # pegada + columna inactivo mascara, cada columna alineada a 64.
    # Sale con rbx=riesgo rbp=inactivo r10=scan(SIMD) o N(escalar).
    a = Asm()
    a.e(b"\x48\x83\x3c\x24\x02"); a.jcc(0x82, "error")   # argc<2
    a.e(b"\x48\x8b\x7c\x24\x10\x31\xf6\x31\xd2")          # open(argv[1], O_RDONLY)
    a.e(b"\xb8\x02\x00\x00\x00\x0f\x05\x48\x85\xc0"); a.jcc(0x88, "error")
    a.e(b"\x48\x89\xc3\x48\x81\xec\xa0\x00\x00\x00")      # rbx=fd, espacio stat
    a.e(b"\x48\x89\xdf\x48\x89\xe6\xb8\x05\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "error")            # fstat
    a.e(b"\x48\x8b\x74\x24\x30\x31\xff\xba\x01\x00\x00\x00")
    a.e(b"\x41\xba\x02\x00\x00\x00\x49\x89\xd8\x45\x31\xc9")
    a.e(b"\xb8\x09\x00\x00\x00\x0f\x05\x48\x85\xc0"); a.jcc(0x88, "error")
    a.e(b"\x48\x89\xc3\x48\x8b\x03")                      # rbx=base, rax=magia
    a.e(b"\x48\xb9" + magia + b"\x48\x39\xc8"); a.jcc(0x85, "error")
    a.e(b"\x4c\x8b\x63\x08\x4d\x85\xe4"); a.jcc(0x8E, "error")  # r12=N>0
    a.e(b"\x48\x8d\x5b\x10\x4c\x89\xe0\x48\x83\xc0\x3f\x48\x83\xe0\xc0")
    a.e(b"\x48\x8d\x2c\x03")                              # rbp=inactivo
    a.e(b"\x4d\x89\xe2")                                  # r10=N
    if simd:
        a.e(b"\x49\x83\xc2\x1f\x49\x83\xe2\xe0")          # r10=scan alineado 32
    return a

def cola_error(a):
    a.jmp("imprimir")
    a.label("error")
    a.e(b"\xb8\x3c\x00\x00\x00\xbf\x03\x00\x00\x00\x0f\x05")  # exit(3)
    a.label("imprimir")
    return cola_imprimir(a)

def codegen_archivo_simd(reps, umbral):
    a = prologo_archivo(True)
    a.e(b"\xb8" + struct.pack("<i", umbral))
    a.e(b"\xc5\xf9\x6e\xd0\xc4\xe2\x7d\x78\xd2")          # ymm2 = umbral x32
    a.e(b"\x49\xc7\xc7" + struct.pack("<i", reps))
    a.label("outer")
    a.e(b"\x4d\x31\xe4\x4d\x31\xed\x4d\x31\xf6")
    a.label("inner")
    a.e(b"\xc4\xa1\x7e\x6f\x04\x23\xc5\xfd\x64\xc2")
    a.e(b"\xc4\xa1\x7e\x6f\x4c\x25\x00\xc5\xfd\xdb\xc1\xc5\xfd\xd7\xc0")
    a.e(b"\xf3\x0f\xb8\xd0\x49\x01\xd5\x85\xc0"); a.jcc(0x84, "next")
    a.label("bits")
    a.e(b"\xf3\x0f\xbc\xc8\x49\x8d\x14\x0c\x49\x01\xd6")
    a.e(b"\xc4\xe2\x78\xf3\xc8\x85\xc0"); a.jcc(0x85, "bits")
    a.label("next")
    a.e(b"\x49\x83\xc4\x20\x4d\x39\xd4"); a.jcc(0x8C, "inner")
    a.e(b"\x49\xff\xcf"); a.jcc(0x85, "outer")
    a.e(b"\xc5\xf8\x77")
    return cola_error(a)

def codegen_archivo_scalar(reps, umbral):
    a = prologo_archivo(False)
    a.e(b"\x49\xc7\xc7" + struct.pack("<i", reps))
    a.label("outer")
    a.e(b"\x4d\x31\xe4\x4d\x31\xed\x4d\x31\xf6")
    a.label("inner")
    a.e(b"\x42\x0f\xb6\x04\x23\x83\xf8" + bytes([umbral])); a.jcc(0x86, "skip")
    a.e(b"\x42\x0f\xb6\x44\x25\x00\x84\xc0"); a.jcc(0x84, "skip")
    a.e(b"\x49\xff\xc5\x4d\x01\xe6")
    a.label("skip")
    a.e(b"\x49\xff\xc4\x4d\x39\xd4"); a.jcc(0x8C, "inner")
    a.e(b"\x49\xff\xcf"); a.jcc(0x85, "outer")
    return cola_error(a)

MAGIA_SES = b"VOIDSES4"

def _escribe(a, label, txt):
    a.e(b"\x48\x8d\x35"); a.rel32(label)
    a.e(b"\xba" + struct.pack("<i", len(txt)))
    a.e(b"\xb8\x01\x00\x00\x00\xbf\x01\x00\x00\x00\x0f\x05")

def _imprime(a, mov_rax):
    a.e(mov_rax); a.call("print_u64")

def codegen_iam(umbral, huella):
    # Simulacion local de revoca sesiones: lee .vcol de sesiones
    # (riesgo u8 + viva mascara) mmap solo lectura, cuenta vivas con
    # riesgo>umbral. Nunca muta el archivo ni toca red/cuentas.
    # Sombra por defecto: sin aprobacion explicita argv[2] exacta
    # "⍰<huella del grafo>" sale veto exit 7 con impacto y registro,
    # ejecutadas=0. Con aprobacion: ejecutada (simulada) exit 0.
    # Registro: FNV-1a 64 sobre palabras [huella, N, cuenta, suma,
    # modo] (modo 0 sombra, 1 ejecutada), verificable fuera.
    a = prologo_archivo(False, MAGIA_SES)  # rbx=riesgo rbp=viva r10=N
    a.e(b"\x4d\x31\xe4\x4d\x31\xed\x4d\x31\xf6")      # i=cuenta=suma=0
    a.label("inner")
    a.e(b"\x42\x0f\xb6\x04\x23\x83\xf8" + bytes([umbral])); a.jcc(0x86, "skip")
    a.e(b"\x42\x0f\xb6\x44\x25\x00\x84\xc0"); a.jcc(0x84, "skip")
    a.e(b"\x49\xff\xc5\x4d\x01\xe6")                      # cuenta++ suma+=i
    a.label("skip")
    a.e(b"\x49\xff\xc4\x4d\x39\xd4"); a.jcc(0x8C, "inner")
    # aprobacion: argc>=3 y argv[2] byte a byte == token, con NUL final
    a.e(b"\x4d\x31\xc9")                                    # r9=modo 0 sombra
    # ojo: prologo deja rsp corrido -0xa0 (stat); argc vive en rsp+0xa0
    a.e(b"\x48\x83\xbc\x24\xa0\x00\x00\x00\x03"); a.jcc(0x82, "registro")
    a.e(b"\x48\x8b\xb4\x24\xb8\x00\x00\x00")             # rsi=argv[2]
    a.e(b"\x48\x8d\x3d"); a.rel32("s_token")                # rdi=token
    a.e(b"\x31\xc9")                                         # ecx=0
    a.label("cmp_tok")
    a.e(b"\x8a\x04\x0e\x8a\x14\x0f\x38\xd0"); a.jcc(0x85, "registro")
    a.e(b"\x84\xc0"); a.jcc(0x84, "aprobado")
    a.e(b"\xff\xc1"); a.jmp("cmp_tok")
    a.label("aprobado")
    a.e(b"\x41\xb9\x01\x00\x00\x00")                      # r9=1
    a.label("registro")
    a.e(b"\x49\xbf" + struct.pack("<Q", 14695981039346656037))  # r15=base FNV-1a 64
    a.e(b"\x49\xb8" + struct.pack("<Q", 1099511628211))      # r8=primo FNV
    # r15 = registro; mezclar palabra a palabra: h ^= w; h *= primo
    for xor_w in (None, b"\x4d\x31\xd7", b"\x4d\x31\xef",
                  b"\x4d\x31\xf7", b"\x4d\x31\xcf"):
        if xor_w is None:
            a.e(b"\xb8" + struct.pack("<I", huella) + b"\x49\x31\xc7")
        else:
            a.e(xor_w)
        a.e(b"\x4d\x0f\xaf\xf8")                            # imul r15,r8
    a.e(b"\x4d\x85\xc9"); a.jcc(0x85, "ejecutada")           # modo!=0
    # veto / sombra: impacto visible, cero ejecutadas, exit 7
    _escribe(a, "s_sombra", b"void sombra impacto_cuenta=")
    _imprime(a, b"\x4c\x89\xe8")
    _escribe(a, "s_isuma", b" impacto_suma=")
    _imprime(a, b"\x4c\x89\xf0")
    _escribe(a, "s_ejec0", b" ejecutadas=0 huella=")
    _imprime(a, b"\xb8" + struct.pack("<I", huella))
    _escribe(a, "s_reg", b" registro=")
    _imprime(a, b"\x4c\x89\xf8")
    _escribe(a, "s_nl", b"\n")
    a.e(b"\xb8\x3c\x00\x00\x00\xbf\x07\x00\x00\x00\x0f\x05")
    a.label("ejecutada")
    _escribe(a, "s_ejec", b"void ejecutada cuenta=")
    _imprime(a, b"\x4c\x89\xe8")
    _escribe(a, "s_suma", b" suma=")
    _imprime(a, b"\x4c\x89\xf0")
    _escribe(a, "s_huella", b" huella=")
    _imprime(a, b"\xb8" + struct.pack("<I", huella))
    _escribe(a, "s_reg", b" registro=")
    _imprime(a, b"\x4c\x89\xf8")
    _escribe(a, "s_nl", b"\n")
    a.e(b"\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05")
    a.label("error")
    a.e(b"\xb8\x3c\x00\x00\x00\xbf\x03\x00\x00\x00\x0f\x05")
    a.label("print_u64")
    a.e(b"\x48\x83\xec\x40\x48\x8d\x74\x24\x40\xb9\x0a\x00\x00\x00")
    a.label("dig")
    a.e(b"\x31\xd2\x48\xf7\xf1\x80\xc2\x30\x48\xff\xce\x88\x16\x48\x85\xc0")
    a.jcc(0x85, "dig")
    a.e(b"\x48\x89\xe2\x48\x83\xc2\x40\x48\x29\xf2")
    a.e(b"\xb8\x01\x00\x00\x00\xbf\x01\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x83\xc4\x40\xc3")
    for label, txt in (("s_sombra", b"void sombra impacto_cuenta="),
                       ("s_isuma", b" impacto_suma="),
                       ("s_ejec0", b" ejecutadas=0 huella="),
                       ("s_ejec", b"void ejecutada cuenta="),
                       ("s_suma", b" suma="), ("s_huella", b" huella="),
                       ("s_reg", b" registro="), ("s_nl", b"\n")):
        a.label(label); a.e(txt)
    a.label("s_token"); a.e(("⍰" + str(huella)).encode("utf-8") + b"\0")
    return a.done()


# v5 general: 8 registros void sobre rbx,r8,r9,r10,r12,r13,r14,r15.
# rax/rcx/rdx/rsi/rdi/r11 son del compilador y syscalls; rbp guarda
# argv[1] (o la pagina contador de arena si hay ALLOC, con argv[1]
# en [rbp+8]). Ningun registro void se pierde en imprimir/arena/archivo.
VREG = [(3, 0), (0, 1), (1, 1), (2, 1), (4, 1), (5, 1), (6, 1), (7, 1)]
# v188 arena acumulada comun x86/WASM/ARM: cada ALLOC pide
# 1..ARENA_TOTAL y la huella align8(tamano) se suma atomica al
# contador del proceso; pasar ARENA_TOTAL en total sale 255 sin
# escribir el destino (PRINT previo ya salio y se conserva). Es
# la capacidad exacta del bump WASM (64 MiB - 262144).
ARENA_TOTAL = 66846720

def _rex(reg_ext=0, rm_ext=0):
    return bytes([0x48 | (reg_ext << 2) | rm_ext])

def _mov_rr(a, dst, src):
    # dst,src: tuplas (codigo, ext) o codigos bajos con ext=0 via int
    dc, de = dst if isinstance(dst, tuple) else (dst, 0)
    sc, se = src if isinstance(src, tuple) else (src, 0)
    a.e(_rex(se, de) + bytes([0x89, 0xC0 | (sc << 3) | dc]))

def _alu_rr(a, opcode, dst, src):
    dc, de = VREG[dst]; sc, se = VREG[src]
    a.e(_rex(se, de) + bytes([opcode, 0xC0 | (sc << 3) | dc]))

def _mem(a, opcode2, reg, addr, store=False):
    # reg/addr registros void. r13 como base exige disp8=0.
    rc, re_ = VREG[reg]; ac, ae = VREG[addr]
    if store:
        rex = _rex(re_, ae)
    else:
        rex = _rex(re_, ae)
    mod = 0x40 if ac == 5 else 0x00
    a.e(rex + opcode2 + bytes([mod | (rc << 3) | ac]))
    if ac == 4: a.e(b"\x24")   # r12 base exige SIB sin indice
    if ac == 5: a.e(b"\x00")   # r13 base exige disp8=0

def _memx(a, opcode2, reg, b):
    # reg = valor/destino void; b empaqueta base+indice*escala+disp.
    # SIB directo: una instruccion, cero registros temporales.
    rc, re_ = VREG[reg]
    base, indice, escala, disp = unpack_x(b)
    bc, be = VREG[base]; ic, ie = VREG[indice]
    rex = 0x48 | (re_ << 2) | (ie << 1) | be
    if disp == 0 and bc != 5:
        mod = 0x00
    elif -128 <= disp <= 127:
        mod = 0x40
    else:
        mod = 0x80
    sib = ((escala.bit_length() - 1) << 6) | (ic << 3) | bc
    a.e(bytes([rex]) + opcode2 + bytes([mod | (rc << 3) | 4, sib]))
    if mod == 0x40:
        a.e(bytes([disp & 0xFF]))
    elif mod == 0x80:
        a.e(struct.pack("<i", disp))

def _magia_div(d):
    # Division unsigned por constante sin div: q = mulhi(M,n)>>s, o con
    # suma q = ((n-mulhi(M',n))>>1 + mulhi)>>(s-1) si M>=2^64 (M'=M-2^64).
    # M = ceil(2^(64+s)/d); exacto para todo n<2^64 si el error
    # e = M*d-2^(64+s) cumple e<=2^s (Hacker Delight). Es la misma
    # forma que emite gcc -O2 para x%101, sin depender de el.
    if d <= 1 or d & (d - 1) == 0:
        return None
    for s in range(65):
        m = ((1 << (64 + s)) + d - 1) // d
        if m >= 1 << 65:
            continue
        if m * d - (1 << (64 + s)) <= 1 << s:
            if m < 1 << 64:
                if s > 63:
                    continue
                return m, s, False
            if s == 0:
                continue
            return m - (1 << 64), s, True
    return None

def _live_out(cuerpo):
    # Vida de los 8 registros void a la salida de cada nodo, sobre el
    # CFG real (saltos, call/ret entre sitios de llamada). La fusion de
    # constante solo elimina el CONST si el registro muere tras el uso:
    # sin esto, un salto que rodea la reescritura o una vuelta de loop
    # que lee el registro antes del CONST leeria un valor nunca puesto.
    n = len(cuerpo)
    labels = {a: i for i, (op, a, b) in enumerate(cuerpo)
              if op == OPS["LABEL"]}
    uso, defn, succ = [0] * n, [0] * n, [[] for _ in range(n)]
    calls = [i for i, (op, a, b) in enumerate(cuerpo) if op == OPS["CALL"]]
    alu = {OPS[k] for k in ("ADD", "SUB", "MUL", "DIV", "MOD", "AND",
                            "OR", "XOR", "SHL", "SHR")}
    for i, (op, a, b) in enumerate(cuerpo):
        nxt = [i + 1] if i + 1 < n else []
        if op in (OPS["CONST"], OPS["POP"]):
            defn[i] = 1 << a
        elif op in (OPS["MOV"], OPS["LOAD8"], OPS["LOAD64"], OPS["ALLOC"]):
            uso[i], defn[i] = 1 << b, 1 << a
        elif op in (OPS["LOAD8X"], OPS["LOAD64X"]):
            base, indice, _, _ = unpack_x(b)
            uso[i], defn[i] = (1 << base) | (1 << indice), 1 << a
        elif op in (OPS["STORE8X"], OPS["STORE64X"], OPS["ADD64X"]):
            base, indice, _, _ = unpack_x(b)
            uso[i] = (1 << a) | (1 << base) | (1 << indice)
        elif op == OPS["VEC"]:
            # Vida escalar SIMD: memoria usa base+indice, broadcast
            # usa el escalar fuente, reduccion define el escalar a.
            sub = b & 15
            if sub in VEC_MEM:
                uso[i] = (1 << ((b >> 4) & 7)) | (1 << ((b >> 7) & 7))
            elif sub in VEC_ESC:
                uso[i] = 1 << ((b >> 4) & 7)
            elif sub in (VEC_SUB["REDQ"], VEC_SUB["REDD"]):
                defn[i] = 1 << a
        elif op == OPS["ANCHO"]:
            # Igual que VEC con sub de 5 bits; DETECTA define a.
            sub = b & 31
            if sub in ANCHO_MEM:
                uso[i] = (1 << ((b >> 5) & 7)) | (1 << ((b >> 8) & 7))
            elif sub in ANCHO_ESC:
                uso[i] = 1 << ((b >> 5) & 7)
            elif sub in (ANCHO_SUB["REDQ"], ANCHO_SUB["REDD"],
                         ANCHO_SUB["DETECTA"]):
                defn[i] = 1 << a
        elif op == OPS["HILO"]:
            # LANZA: el hijo hereda los 8 registros, todos vivos;
            # define el asa en a. SALIDA usa a y no vuelve. ATOM
            # usa addr+val (CAS tambien el esperado en a) y define
            # a. ESPERA usa el asa src y define a. FUTEX usa a+src.
            sub = b & 15
            if sub == HILO_SUB["LANZA"]:
                uso[i], defn[i] = 0xFF, 1 << a
            elif sub == HILO_SUB["ESPERA"]:
                uso[i], defn[i] = 1 << ((b >> 4) & 7), 1 << a
            elif sub == HILO_SUB["SALIDA"]:
                uso[i] = 1 << a
            elif sub in (HILO_SUB["ATOM_SUMA"], HILO_SUB["ATOM_CAS"]):
                uso[i] = (1 << ((b >> 4) & 7)) | (1 << ((b >> 7) & 7))
                if sub == HILO_SUB["ATOM_CAS"]:
                    uso[i] |= 1 << a
                defn[i] = 1 << a
            elif sub == HILO_SUB["BARRERA"]:
                pass
            else:
                uso[i] = (1 << a) | (1 << ((b >> 4) & 7))
        elif op in (OPS["RED"], OPS["RED6"]):
            # ESCUCHA/CONECTA usan el puerto, ACEPTA/CIERRA/PUERTO
            # el fd, LEE/ESCRIBE fd+buf+len; todos definen a.
            sub = b & 15
            uso[i] = 0 if sub == RED_SUB["EPOLL_CREA"] else \
                1 << ((b >> 4) & 7)
            if sub in (RED_SUB["LEE"], RED_SUB["ESCRIBE"],
                       RED_SUB["ESPERA"], RED_SUB["APAGA"],
                       RED_SUB["EPOLL_AGREGA"], RED_SUB["EPOLL_CAMBIA"],
                       RED_SUB["EPOLL_QUITA"], RED_SUB["EPOLL_ESPERA"],
                       RED_SUB["EPOLL_ESPERA0"]):
                uso[i] |= (1 << ((b >> 7) & 7)) | (1 << ((b >> 10) & 7))
            defn[i] = 1 << a
        elif op == OPS["TIEMPO"]:
            sub = b & 15
            uso[i] = 0 if sub in (TIEMPO_SUB["AHORA"],
                                  TIEMPO_SUB["CREA"],
                                  TIEMPO_SUB["PARED"]) else \
                1 << ((b >> 4) & 7)
            if sub == TIEMPO_SUB["ARMA"]:
                uso[i] |= 1 << ((b >> 7) & 7)
            defn[i] = 1 << a
        elif op == OPS["ARCHIVO"]:
            sub = b & 15
            uso[i] = 1 << ((b >> 4) & 7)
            if sub in (ARCHIVO_SUB["LEE"], ARCHIVO_SUB["ESCRIBE"],
                       ARCHIVO_SUB["BUSCA"], ARCHIVO_SUB["TRUNCA"],
                       ARCHIVO_SUB["LEE_EN"],
                       ARCHIVO_SUB["ESCRIBE_EN"]):
                uso[i] |= 1 << ((b >> 7) & 7)
            if sub in (ARCHIVO_SUB["LEE"], ARCHIVO_SUB["ESCRIBE"],
                       ARCHIVO_SUB["BUSCA"], ARCHIVO_SUB["LEE_EN"],
                       ARCHIVO_SUB["ESCRIBE_EN"]):
                uso[i] |= 1 << ((b >> 10) & 7)
            if sub in (ARCHIVO_SUB["LEE_EN"],
                       ARCHIVO_SUB["ESCRIBE_EN"]):
                uso[i] |= 1 << ((b >> 13) & 7)
            defn[i] = 1 << a
        elif op in (OPS["EXTERNA"], OPS["EXTERNA6"]):
            sub = b & 15
            uso[i] = 1 << ((b >> 4) & 7)
            if sub in (EXTERNA_SUB["LEE"], EXTERNA_SUB["ESCRIBE"]):
                uso[i] |= (1 << ((b >> 7) & 7)) | (1 << ((b >> 10) & 7))
            defn[i] = 1 << a
        elif op == OPS["AZAR"]:
            uso[i] = (1 << ((b >> 4) & 7)) | (1 << ((b >> 7) & 7))
            defn[i] = 1 << a
        elif op in alu:
            uso[i], defn[i] = (1 << a) | (1 << b), 1 << a
        elif op in (OPS["CMP"], OPS["STORE8"], OPS["STORE64"],
                    OPS["WRITEFILE"]):
            uso[i] = (1 << a) | (1 << b)
        elif op in (OPS["JZ"], OPS["JNZ"], OPS["PRINT"], OPS["EXIT"],
                    OPS["PUSH"]):
            uso[i] = 1 << a
        elif op == OPS["READFILE"]:
            defn[i] = (1 << a) | (1 << b)
        if op == OPS["HILO"] and (b & 15) == HILO_SUB["LANZA"]:
            succ[i] = [labels[b >> 4]] + nxt  # hijo + padre
        elif op == OPS["HILO"] and (b & 15) == HILO_SUB["SALIDA"]:
            succ[i] = []
        elif op == OPS["JMP"]:
            succ[i] = [labels[a]]
        elif op in SALTO:  # JEQ..JGE y CALL: destino + caida
            succ[i] = [labels[a]] + nxt
        elif op in SALTO_REG:
            succ[i] = [labels[b]] + nxt
        elif op == OPS["RET"]:
            succ[i] = ([c + 1 for c in calls if c + 1 < n]
                       if len(calls) <= 64 else [])
        elif op == OPS["EXIT"]:
            succ[i] = []
        else:
            succ[i] = nxt
    pred = [[] for _ in range(n)]
    for i, ss in enumerate(succ):
        for s in ss:
            pred[s].append(i)
    live_in, live_out = [0] * n, [0] * n
    base = [0] * n
    if len(calls) > 64:  # ret sin sitios acotados: todo vivo, seguro
        for i, (op, a, b) in enumerate(cuerpo):
            if op == OPS["RET"]:
                base[i] = 0xFF
    work, en = list(range(n - 1, -1, -1)), [True] * n
    while work:
        i = work.pop(); en[i] = False
        out = base[i]
        for s in succ[i]:
            out |= live_in[s]
        inn = uso[i] | (out & ~defn[i])
        if out != live_out[i] or inn != live_in[i]:
            live_out[i], live_in[i] = out, inn
            for p in pred[i]:
                if not en[p]:
                    work.append(p); en[p] = True
    return live_out

def _max_bytes(op):
    # Cota superior de bytes emitidos por un nodo (con su fusion): solo
    # decide si un salto hacia adelante cabe en rel8. Pasarse de largo
    # pierde un salto corto; quedarse corto lo caza Asm.done.
    if op in (OPS["CONST"], OPS["MOV"]):
        return 48  # par/triple con MOD magico incluido
    if op == OPS["ALLOC"]:
        return 128
    if op == OPS["WRITEFILE"]:
        return 56
    if op == OPS["READFILE"]:
        return 112
    if op in (OPS["DIV"], OPS["MOD"], OPS["EXIT"]):
        return 12
    if op in (OPS["JZ"], OPS["JNZ"]):
        return 9
    if op in (OPS["SHL"], OPS["SHR"]):
        return 7
    if op in SALTO:
        return 6
    if op in (OPS["LOAD8"], OPS["STORE8"], OPS["LOAD64"], OPS["STORE64"],
              OPS["CALL"]):
        return 5
    if op in INDEXADAS:
        return 9
    if op == OPS["VEC"]:
        return 48  # reduccion horizontal, la mas larga
    if op == OPS["ANCHO"]:
        return 96  # plantilla DETECTA CPUID, la mas larga
    if op == OPS["HILO"]:
        return 160  # plantilla LANZA clone+mmap, la mas larga
    if op == OPS["RED"]:
        return 384  # plantilla ESCUCHA socket+bind+listen
    if op == OPS["RED6"]:
        return 448  # plantilla ESCUCHA6 sockaddr_in6+V6ONLY
    if op == OPS["TIEMPO"]:
        return 192  # plantilla ARMA itimerspec
    if op == OPS["ARCHIVO"]:
        return 512  # plantilla ABRE con escaneo de ruta
    if op == OPS["EXTERNA"]:
        return 1152  # plantilla CONECTA con chequeo+recibo
    if op == OPS["EXTERNA6"]:
        return 1408  # conecta6: recibo 96 B + sockaddr_in6
    if op == OPS["AZAR"]:
        return 48  # RED_PRE + movs + getrandom + RED_POST
    if op in (OPS["PUSH"], OPS["POP"]):
        return 2
    if op == OPS["RET"]:
        return 1
    if op in (OPS["LABEL"], OPS["ARENA"], OPS["PRESUPUESTO_MS"],
              OPS["REGISTRO"], OPS["SIN_DISCO"], OPS["SIN_RED_ENVIAR"],
              OPS["LLAVE_DISCO_LEER"], OPS["LLAVE_DISCO_ESCRIBIR"],
              OPS["HUMANO_APRUEBA"], OPS["LLAVE_HILO"],
              OPS["LLAVE_RED"], OPS["LLAVE_TIEMPO"],
              OPS["LLAVE_ARCHIVO_LEER"],
              OPS["LLAVE_ARCHIVO_ESCRIBIR"],
              OPS["LLAVE_EXTERNA"], OPS["LLAVE_AZAR"],
              OPS["SIN_AZAR"], OPS["LLAVE_EXTERNA6"],
              OPS["LLAVE_EXTERNA6B"], OPS["LLAVE_RED6"]):
        return 0
    return 8  # PRINT y ALU/CMP/MUL sueltos

def _vec(a, x, y):
    # Emision AVX2 v12: ymm0..7 = registros vec void, ymm15 scratch
    # solo en reduccion. No toca banderas ni r11/rsi/rdi (LICM).
    sub, src = y & 15, (y >> 4) & 7
    def vex2(vvvv, pp):
        a.e(bytes([0xC5, 0x80 | ((~vvvv & 15) << 3) | 4 | pp]))
    def vex3(r, xx, bb, m, w, vvvv, l, pp):
        a.e(bytes([0xC4, (r << 7) | (xx << 6) | (bb << 5) | m,
                   (w << 7) | ((~vvvv & 15) << 3) | (l << 2) | pp]))
    def modrm_mem(reg, paquete):
        base, indice, escala, disp = unpack_x(paquete)
        bc, be = VREG[base]; ic, ie = VREG[indice]
        if disp == 0 and bc != 5:
            mod = 0x00
        elif -128 <= disp <= 127:
            mod = 0x40
        else:
            mod = 0x80
        sib = ((escala.bit_length() - 1) << 6) | (ic << 3) | bc
        a.e(bytes([mod | (reg << 3) | 4, sib]))
        if mod == 0x40:
            a.e(bytes([disp & 0xFF]))
        elif mod == 0x80:
            a.e(struct.pack("<i", disp))
        return be, ie
    if sub == VEC_SUB["UPPER"]:
        a.e(b"\xc5\xf8\x77")  # vzeroupper
    elif sub == VEC_SUB["ZERO"]:
        vex2(x, 1); a.e(bytes([0xEF, 0xC0 | (x << 3) | x]))
    elif sub in VEC_MEM:
        paquete = y >> 4
        base, indice, _, _ = unpack_x(paquete)
        be, ie = VREG[base][1], VREG[indice][1]
        if sub == VEC_SUB["ADDQM"]:
            vex3(1, 1 - ie, 1 - be, 1, 0, x, 1, 1); a.e(b"\xd4")
        else:
            vex3(1, 1 - ie, 1 - be, 1, 0, 0, 1, 2)
            a.e(bytes([0x6F if sub == VEC_SUB["LOAD"] else 0x7F]))
        modrm_mem(x, paquete)
    elif sub in VEC_REG:
        opcode = {VEC_SUB["ADDQ"]: 0xD4, VEC_SUB["ADDD"]: 0xFE,
                  VEC_SUB["XOR"]: 0xEF, VEC_SUB["AND"]: 0xDB,
                  VEC_SUB["SUBQ"]: 0xFB}.get(sub)
        if sub == VEC_SUB["MULLD"]:
            vex3(1, 1, 1, 2, 0, x, 1, 1); a.e(bytes([0x40, 0xC0 | (x << 3) | src]))
        elif sub == VEC_SUB["MOV"]:
            vex2(0, 1); a.e(bytes([0x6F, 0xC0 | (x << 3) | src]))
        else:
            vex2(x, 1); a.e(bytes([opcode, 0xC0 | (x << 3) | src]))
    elif sub in VEC_ESC:
        # escalar -> xmm_dst -> broadcast ymm_dst (AVX2, sin EVEX)
        sc, se = VREG[src]
        w = 1 if sub == VEC_SUB["BCASTQ"] else 0
        vex3(1, 1, 1 - se, 1, w, 0, 0, 1)
        a.e(bytes([0x6E, 0xC0 | (x << 3) | sc]))
        vex3(1, 1, 1, 2, 0, 0, 1, 1)
        a.e(bytes([0x59 if w else 0x58, 0xC0 | (x << 3) | x]))
    elif sub in (VEC_SUB["REDQ"], VEC_SUB["REDD"]):
        es_q = sub == VEC_SUB["REDQ"]
        vex3(1, 1, 0, 3, 0, 0, 1, 1)          # vextracti128 xmm15
        a.e(bytes([0x39, 0xC0 | (src << 3) | 7, 1]))
        a.e(bytes([0xC5, 0x01, 0xD4 if es_q else 0xFE,
                   0xC0 | (7 << 3) | src]))     # vpadd xmm15,xmm15,src
        dc, de = VREG[x]
        vex3(0, 1, 1 - de, 1, 1 if es_q else 0, 0, 0, 1)
        a.e(bytes([0x7E, 0xC0 | (7 << 3) | dc]))  # vmovq/d dst,xmm15
        for lane in ((1,) if es_q else (1, 2, 3)):
            vex3(0, 1, 1, 3, 1 if es_q else 0, 0, 0, 1)
            a.e(bytes([0x16, 0xF8, lane]))      # vpextrq/d rax,xmm15,lane
            a.e(_rex(0, de) + bytes([0x01, 0xC0 | dc]))  # add dst,rax


def _plantilla_detecta():
    # DETECTA v14: sale rax=1 si AVX-512 usable de verdad, 0 si
    # no. Exige CPUID hoja 7, OSXSAVE+AVX en hoja 1, XCR0 con
    # xmm/ymm/opmask/ZMM_hi256/Hi16_ZMM (mascara 0xE6) y hoja 7
    # EBX AVX512F+DQ+BW+VL (0xC0030000). Sin XCR0 el SO puede no
    # guardar zmm y la instruccion truena igual: por eso se mide.
    # Preserva los 8 registros void (rbx se guarda, CPUID lo pisa)
    # y r11/rsi/rdi de LICM; pisa rax/rcx/rdx y banderas.
    a = Asm()
    a.e(b"\x53")                                  # push rbx
    a.e(b"\x31\xc0\x0f\xa2")                      # xor eax,eax; cpuid
    a.e(b"\x83\xf8\x07"); a.jcc_corto(0x82, "no")  # hoja max < 7
    a.e(b"\xb8\x01\x00\x00\x00\x0f\xa2")          # hoja 1
    a.e(b"\x81\xe1\x00\x00\x00\x18")              # and ecx,OSXSAVE|AVX
    a.e(b"\x81\xf9\x00\x00\x00\x18"); a.jcc_corto(0x85, "no")
    a.e(b"\x31\xc9\x0f\x01\xd0")                  # xor ecx,ecx; xgetbv
    a.e(b"\x25\xe6\x00\x00\x00")                  # and eax,0xE6
    a.e(b"\x3d\xe6\x00\x00\x00"); a.jcc_corto(0x85, "no")
    a.e(b"\xb8\x07\x00\x00\x00\x31\xc9\x0f\xa2")  # hoja 7 sub 0
    a.e(b"\x81\xe3\x00\x00\x03\xc0")              # and ebx,F|DQ|BW|VL
    a.e(b"\x81\xfb\x00\x00\x03\xc0"); a.jcc_corto(0x85, "no")
    a.e(b"\xb8\x01\x00\x00\x00")                  # mov eax,1
    a.jmp_corto("fin")
    a.label("no"); a.e(b"\x31\xc0")               # xor eax,eax
    a.label("fin"); a.e(b"\x5b")                  # pop rbx
    return a.done()

DETECTA_PLANTILLA = _plantilla_detecta()

def _ancho(a, x, y):
    # Emision EVEX v14: zmm0..7 registros ancho void, zmm15/14
    # scratch de reduccion. No toca banderas (salvo DETECTA) ni
    # r11/rsi/rdi. Encodings verificados contra el ensamblador.
    sub, src = y & 31, (y >> 5) & 7
    def evex(mm, w, pp, vvvv, ll, opcode, modrm,
             r_ext=0, x_ext=0, b_ext=0):
        # P0: R X B R' 00 mm (extensiones invertidas, R'=1: regs
        # void y scratch viven bajo 16). P1: W vvvv~ 1 pp.
        # P2: 0 LL 0 V' 000 con V'=1.
        a.e(bytes([0x62,
                   ((1 - r_ext) << 7) | ((1 - x_ext) << 6)
                   | ((1 - b_ext) << 5) | 0x10 | mm,
                   (w << 7) | ((~vvvv & 15) << 3) | 4 | pp,
                   (ll << 5) | 0x08, opcode]))
        if modrm is not None:
            a.e(bytes([modrm]))
    def modrm_mem(reg, paquete):
        # Ojo EVEX: disp8 va comprimido, se multiplica por 64
        # (ancho del vector). Solo cabe si disp es multiplo de
        # 64; si no, disp32 completo. Sin esto la direccion
        # salta 64 veces mas lejos y truena o lee basura.
        base, indice, escala, disp = unpack_x(paquete)
        bc, be = VREG[base]; ic, ie = VREG[indice]
        if disp == 0 and bc != 5:
            mod = 0x00
        elif disp % 64 == 0 and -128 <= disp // 64 <= 127:
            mod = 0x40
        else:
            mod = 0x80
        sib = ((escala.bit_length() - 1) << 6) | (ic << 3) | bc
        a.e(bytes([mod | (reg << 3) | 4, sib]))
        if mod == 0x40:
            a.e(bytes([(disp // 64) & 0xFF]))
        elif mod == 0x80:
            a.e(struct.pack("<i", disp))
        return be, ie
    if sub == ANCHO_SUB["UPPER"]:
        a.e(b"\xc5\xf8\x77")  # vzeroupper
    elif sub == ANCHO_SUB["DETECTA"]:
        a.e(DETECTA_PLANTILLA)
        _mov_rr(a, VREG[x], 0)
    elif sub == ANCHO_SUB["ZERO"]:
        evex(1, 1, 1, x, 2, 0xEF, 0xC0 | (x << 3) | x)
    elif sub in ANCHO_MEM:
        paquete = y >> 5
        base, indice, _, _ = unpack_x(paquete)
        be, ie = VREG[base][1], VREG[indice][1]
        if sub == ANCHO_SUB["ADDQM"]:
            # vpaddq zmm,zmm,[mem] 66 0F.W1 D4, modrm via SIB
            evex(1, 1, 1, x, 2, 0xD4, None, x_ext=ie, b_ext=be)
            modrm_mem(x, paquete)
        else:
            # vmovdqu64 zmm,[mem] / [mem],zmm F3 0F.W1 6F/7F
            evex(1, 1, 2, 0, 2,
                 0x6F if sub == ANCHO_SUB["LOAD"] else 0x7F, None,
                 x_ext=ie, b_ext=be)
            modrm_mem(x, paquete)
    elif sub in ANCHO_REG:
        opcode = {ANCHO_SUB["ADDQ"]: 0xD4, ANCHO_SUB["ADDD"]: 0xFE,
                  ANCHO_SUB["XOR"]: 0xEF, ANCHO_SUB["AND"]: 0xDB,
                  ANCHO_SUB["SUBQ"]: 0xFB}.get(sub)
        if sub == ANCHO_SUB["MULLD"]:
            evex(2, 0, 1, x, 2, 0x40, 0xC0 | (x << 3) | src)
        elif sub == ANCHO_SUB["MOV"]:
            evex(1, 1, 1, 0, 2, 0x6F, 0xC0 | (x << 3) | src)
        elif sub == ANCHO_SUB["ADDD"]:
            evex(1, 0, 1, x, 2, opcode, 0xC0 | (x << 3) | src)
        else:
            evex(1, 1, 1, x, 2, opcode, 0xC0 | (x << 3) | src)
    elif sub in ANCHO_ESC:
        # vpbroadcastq/d zmm, r64/r32 directo: 66 0F38 7C
        sc, se = VREG[src]
        evex(2, 1 if sub == ANCHO_SUB["BCASTQ"] else 0, 1, 0, 2,
             0x7C, 0xC0 | (x << 3) | sc, b_ext=se)
    elif sub in (ANCHO_SUB["REDQ"], ANCHO_SUB["REDD"]):
        es_q = sub == ANCHO_SUB["REDQ"]
        w = 1 if es_q else 0
        # vextracti64x4/32x8 ymm15, zmm_src, 1 (reg=src, rm=15)
        a.e(bytes([0x62, 0xD3, 0xFD if es_q else 0x7D, 0x48, 0x3B,
                   0xC0 | (src << 3) | 7, 1]))
        # vpaddq/d ymm15, ymm15, ymm_src (VEX2, rm<8)
        a.e(bytes([0xC5, 0x05, 0xD4 if es_q else 0xFE,
                   0xC0 | (7 << 3) | src]))
        # vextracti64x2/32x4 xmm14, ymm15, 1
        a.e(bytes([0x62, 0x53, 0xFD if es_q else 0x7D, 0x28, 0x39,
                   0xFE, 1]))
        # vpaddq/d xmm14, xmm14, xmm15
        a.e(bytes([0xC4, 0x41, 0x09, 0xD4 if es_q else 0xFE, 0xF7]))
        dc, de = VREG[x]
        # vmovq/d escalar, xmm14
        a.e(bytes([0xC4, 0x61 - (de << 5), 0xF9 if es_q else 0x79,
                   0x7E, 0xC0 | (6 << 3) | dc]))
        for lane in ((1,) if es_q else (1, 2, 3)):
            # vpextrq/d rax, xmm14, lane; add escalar, rax
            a.e(bytes([0xC4, 0x63, 0xF9 if es_q else 0x79, 0x16,
                       0xF0, lane]))
            a.e(_rex(0, de) + bytes([0x01, 0xC0 | dc]))


# Plantillas hilo v13: bytes x86 compartidos por la partera y por
# voidc-en-void (que las incrusta en su grafo y elige por sub-op,
# igual que ALLOC/READFILE). Preservan los 8 registros void salvo
# el destino a; pisan rax/rcx/rdx/rsi/rdi/r11 y banderas.
HILO_PILA = 1048576  # pila por hilo, paginas bajo demanda

def _plantilla_lanza():
    # pre termina donde entra el hijo: ahi van xor a,a (3 B) y
    # jmp etiqueta (5 B) emitidos por el compilador; post sigue.
    # Bloque: [base]=tid u32 (PARENT_SETTID lo pone antes de que
    # clone vuelva, CHILD_CLEARTID lo limpia y despierta futex al
    # salir), [base+8]=resultado, pila crece desde base+1MiB con
    # el asa guardada en [rsp] inicial del hijo para SALIDA.
    a = Asm()
    a.e(b"\x41\x50\x41\x51\x41\x52")              # push r8,r9,r10
    a.e(b"\x31\xff")                              # xor edi,edi
    a.e(b"\xbe" + struct.pack("<i", HILO_PILA))   # mov esi,pila
    a.e(b"\xba\x03\x00\x00\x00")                  # edx=RW
    a.e(b"\x41\xba\x22\x00\x02\x00")              # r10=PRIV|ANON|STACK
    a.e(b"\x49\xc7\xc0\xff\xff\xff\xff")          # r8=-1
    a.e(b"\x45\x31\xc9")                          # xor r9d,r9d
    a.e(b"\xb8\x09\x00\x00\x00\x0f\x05")          # mmap
    a.e(b"\x48\x3d\x01\xf0\xff\xff")              # cmp rax,-4095
    a.jcc_corto(0x83, "err0")                     # jae: sin memoria
    # r8/r9/r10 son registros void 1/2/3 y mmap/clone los pisan:
    # los valores guardados en pila van al bloque y el hijo los
    # restaura antes de entrar, asi hereda los 8 registros.
    a.e(b"\x48\x8b\x4c\x24\x10\x48\x89\x48\x10")  # [asa+16]=r8 void
    a.e(b"\x48\x8b\x4c\x24\x08\x48\x89\x48\x18")  # [asa+24]=r9 void
    a.e(b"\x48\x8b\x0c\x24\x48\x89\x48\x20")      # [asa+32]=r10 void
    a.e(b"\x48\x8d\x88" + struct.pack("<i", HILO_PILA - 16))
    a.e(b"\x48\x89\x01")                          # [tope-16]=asa
    a.e(b"\x50")                                  # push asa (padre)
    a.e(b"\xbf\x00\x0f\x35\x00")                  # flags clone
    a.e(b"\x48\x89\xce")                          # rsi=pila hijo
    a.e(b"\x48\x89\xc2")                          # rdx=ptid=asa
    a.e(b"\x49\x89\xc2")                          # r10=ctid=asa
    a.e(b"\x45\x31\xc0")                          # xor r8d,r8d (tls=0)
    a.e(b"\xb8\x38\x00\x00\x00\x0f\x05")          # clone
    a.e(b"\x48\x85\xc0")                          # test rax,rax
    a.jcc_corto(0x84, "hijo")
    a.jcc_corto(0x88, "clone_err")                # js: error
    a.e(b"\x58")                                  # pop rax=asa
    a.jmp_corto("have")
    a.label("clone_err")
    a.e(b"\x5f")                                  # pop rdi=asa
    a.e(b"\xbe" + struct.pack("<i", HILO_PILA))
    a.e(b"\xb8\x0b\x00\x00\x00\x0f\x05")          # munmap
    a.e(b"\x31\xc0")                              # xor eax,eax
    a.jmp_corto("have")
    a.label("err0")
    a.e(b"\x31\xc0")
    a.jmp_corto("have")
    a.label("hijo")
    a.e(b"\x48\x8b\x04\x24")                      # rax=[rsp] asa
    a.e(b"\x4c\x8b\x40\x10")                      # r8=[asa+16]
    a.e(b"\x4c\x8b\x48\x18")                      # r9=[asa+24]
    a.e(b"\x4c\x8b\x50\x20")                      # r10=[asa+32]
    hijo = len(a.buf)
    a.e(b"\x90" * 8)                              # xor a,a + jmp etiq
    a.label("have")
    a.e(b"\x41\x5a\x41\x59\x41\x58")              # pop r10,r9,r8
    codigo = a.done()
    return codigo[:hijo], codigo[hijo + 8:]

LANZA_PRE, LANZA_POST = _plantilla_lanza()

def _plantilla_espera():
    # Entra rax=asa, sale rax=resultado o -1. Futex privado sobre
    # la palabra tid: duerme mientras tid != 0, rechequea al
    # despertar (espurios incluidos). Al final munmap del bloque.
    a = Asm()
    a.e(b"\x48\x85\xc0")                          # test rax,rax
    a.jcc_corto(0x84, "err")
    a.e(b"\x41\x52")                              # push r10
    a.label("loop")
    a.e(b"\x8b\x10")                              # mov edx,[rax] tid
    a.e(b"\x85\xd2")                              # test edx,edx
    a.jcc_corto(0x84, "done")
    a.e(b"\x48\x89\xc7")                          # rdi=asa
    a.e(b"\x31\xf6")                              # esi=FUTEX_WAIT: el
    # kernel despierta el ctid con futex compartido, no privado;
    # con WAIT_PRIVATE el join duerme para siempre (medido).
    a.e(b"\x45\x31\xd2")                          # xor r10d,r10d
    a.e(b"\x50\xb8\xca\x00\x00\x00\x0f\x05\x58")  # futex, pop rax
    a.jmp_corto("loop")
    a.label("done")
    a.e(b"\x48\x8b\x48\x08")                      # rcx=[asa+8] result
    a.e(b"\x51")                                  # push rcx
    a.e(b"\x48\x89\xc7")                          # rdi=asa
    a.e(b"\xbe" + struct.pack("<i", HILO_PILA))
    a.e(b"\xb8\x0b\x00\x00\x00\x0f\x05")          # munmap
    a.e(b"\x58")                                  # pop rax=resultado
    a.e(b"\x41\x5a")                              # pop r10
    a.jmp_corto("have")
    a.label("err")
    a.e(b"\x48\xc7\xc0\xff\xff\xff\xff")          # rax=-1
    a.label("have")
    return a.done()

ESPERA_PLANTILLA = _plantilla_espera()
SALIDA_PRE = b"\x48\x8b\x04\x24"                  # mov rax,[rsp] asa
SALIDA_POST = (b"\x48\x89\x48\x08"                # mov [rax+8],rcx
               b"\x31\xff\xb8\x3c\x00\x00\x00\x0f\x05\xcc")  # exit(60)
FUTEX_ESPERA_PRE = b"\x41\x52"                    # push r10
FUTEX_ESPERA_POST = (b"\xbe\x80\x00\x00\x00"      # esi=WAIT_PRIVATE
                     b"\x45\x31\xd2"              # xor r10d,r10d
                     b"\xb8\xca\x00\x00\x00\x0f\x05\x41\x5a")
FUTEX_DESPIERTA_POST = (b"\xbe\x81\x00\x00\x00"   # esi=WAKE_PRIVATE
                        b"\xb8\xca\x00\x00\x00\x0f\x05")

def plantilla_atom(sub, addr):
    # lock xadd [addr],rax o lock cmpxchg [addr],rcx segun sub.
    c, e = VREG[addr]
    reg = 0 if sub == HILO_SUB["ATOM_SUMA"] else 1
    opcode = b"\x0f\xc1" if sub == HILO_SUB["ATOM_SUMA"] else b"\x0f\xb1"
    mod = 0x40 if c == 5 else 0x00
    out = b"\xf0" + bytes([0x48 | e]) + opcode
    out += bytes([mod | (reg << 3) | c])
    if c == 4: out += b"\x24"   # r12 base exige SIB sin indice
    if c == 5: out += b"\x00"   # r13 base exige disp8=0
    return out

# Plantillas red v17: bytes x86 compartidos por la partera y por
# voidc-en-void (que las incrusta en su grafo y elige por sub-op,
# igual que HILO). Entran con los argumentos ya en registros del
# compilador y salen con el resultado en rax; el llamador empuja
# r8/r9/r10 (registros void 1/2/3) antes y los restaura despues,
# asi ningun registro void se pierde salvo el destino a. La
# direccion es siempre 127.0.0.1 escrita en la plantilla: no hay
# forma de expresar otra en el grafo.
RED_PRE = b"\x41\x50\x41\x51\x41\x52"      # push r8,r9,r10
RED_POST = b"\x41\x5a\x41\x59\x41\x58"     # pop r10,r9,r8

# v196 procedencia fd por rangos (cierre del
# residual auditor REPORT-9cb364e8): cada creador
# mueve su fd con fcntl F_DUPFD_CLOEXEC a un
# rango numerico exclusivo de su familia y
# cierra el original; cada consumidor valida
# el rango antes de la syscall y fuera de
# rango da -9 EBADF sin tocar el kernel. El
# numero fd ES la procedencia: no hay tabla
# en memoria que un grafo adversarial forje
# con STORE crudo, y el reuso tras close
# nunca cruza de familia porque los rangos
# son disjuntos. 0..63 queda pa' stdio y fds
# internos de plantilla (lista revocacion,
# READFILE/WRITEFILE), nunca devueltos: stdin/
# stdout ya no se usan via ARCHIVO/RED.
# Rangos bajo 1024 pa' no exigir prlimit en
# shell tipica; si el limite blando es menor
# o el rango se llena, el creador da -24
# EMFILE fail-closed y cierra todo. Con esto
# se levanta la mitigacion v195 de una sola
# familia: co-otorgar RED+EXTERNA+ARCHIVO+
# TIEMPO compila y el fd revocado de EXTERNA
# via ARCHIVO/RED da -9 sin entregar bytes.
FD_RANGOS = {
    "archivo_leer": (64, 192),
    "archivo_escribir": (192, 320),
    "red_escucha": (320, 352),
    "red_conexion": (352, 608),
    "red6_escucha": (608, 640),
    "red6_conexion": (640, 768),
    "externa": (768, 800),
    "externa6": (800, 832),
    "tiempo": (832, 864),
    "epoll": (864, 896),
}

def _fd_mueve(a, familia):
    # rax=fd>=0 o -errno -> rax=fd en rango de
    # la familia, -errno intacto, o -24 si el
    # rango se lleno / limite blando corto.
    # Pisa r8/r9 (empujados por RED_PRE).
    base, fin = FD_RANGOS[familia]
    a.e(b"\x48\x85\xc0"); a.jcc_corto(0x88, "fd_fin")
    a.e(b"\x49\x89\xc0")                  # r8=fd original
    a.e(b"\x48\x89\xc7")                  # rdi=fd
    a.e(b"\xbe\x06\x04\x00\x00")          # rsi=1030 F_DUPFD_CLOEXEC
    a.e(b"\xba" + base.to_bytes(4, "little"))
    a.e(b"\xb8\x48\x00\x00\x00\x0f\x05")  # fcntl (72)
    a.e(b"\x48\x3d" + base.to_bytes(4, "little"))
    a.jcc_corto(0x82, "fd_lleno")         # jb: bajo el rango
    a.e(b"\x48\x3d" + fin.to_bytes(4, "little"))
    a.jcc_corto(0x83, "fd_lleno")         # jae: rango lleno
    a.e(b"\x49\x89\xc1")                  # r9=fd nuevo
    a.e(b"\x4c\x89\xc7")                  # rdi=original
    a.e(b"\xb8\x03\x00\x00\x00\x0f\x05")  # close original
    a.e(b"\x4c\x89\xc8")                  # rax=fd nuevo
    a.jmp_corto("fd_fin")
    a.label("fd_lleno")
    # rax puede ser fd valido fuera de rango
    # (cerrarlo) o -errno (no cerrar nada).
    a.e(b"\x48\x85\xc0"); a.jcc_corto(0x88, "fd_solo")
    a.e(b"\x48\x89\xc7")
    a.e(b"\xb8\x03\x00\x00\x00\x0f\x05")  # close dup fuera
    a.label("fd_solo")
    a.e(b"\x4c\x89\xc7")
    a.e(b"\xb8\x03\x00\x00\x00\x0f\x05")  # close original
    a.e(b"\x48\xc7\xc0\xe8\xff\xff\xff")  # rax=-24 EMFILE
    a.label("fd_fin")

def _fd_guardia(a, rangos, desde_rsi=False):
    # Chequea rdi (o rsi si desde_rsi) contra
    # rangos [(base,fin),...]: dentro salta a
    # "fd_ok", fuera cae a -9 y salta "fd_malo"
    # (el llamador pone ambas etiquetas; la
    # mala debe aterrizar tras el cuerpo).
    # Pisa solo rax.
    a.e(b"\x48\x89\xf0" if desde_rsi else b"\x48\x89\xf8")
    for base, fin in rangos:
        a.e(b"\x48\x2d" + base.to_bytes(4, "little"))
        a.e(b"\x48\x3d" + (fin - base).to_bytes(4, "little"))
        a.jcc_corto(0x82, "fd_ok")        # jb: dentro
        a.e(b"\x48\x05" + base.to_bytes(4, "little"))
    a.e(b"\x48\xc7\xc0\xf7\xff\xff\xff")  # rax=-9 EBADF
    a.jmp("fd_malo")
    a.label("fd_ok")

def _con_guardia(cuerpo, *rangos):
    # Plantilla consumidora: guardia de rango
    # sobre rdi + cuerpo ya ensamblado.
    a = Asm()
    _fd_guardia(a, rangos)
    a.e(cuerpo)
    a.label("fd_malo")
    return a.done()

def _rango(*familias):
    return tuple(FD_RANGOS[f] for f in familias)

def _chequea_puerto(a):
    # v189 puerto clavado: rax=puerto runtime;
    # >65535 (incluido negativo u64) salta a
    # "invalido" sin socket/bind/connect: el
    # destino devuelve -22 EINVAL, nunca el
    # puerto bajo truncado u16 de v188.
    a.e(b"\x48\x3d\xff\xff\x00\x00")  # cmp rax,65535
    a.jcc(0x87, "invalido")               # ja invalido

def _cierra_puerto(a, marco):
    # Cierre comun escucha/conecta v189: fin
    # restaura el marco; invalido no lo abrio.
    a.label("fin")
    a.e(b"\x48\x83\xc4" + bytes([marco]))
    a.jmp_corto("listo")
    a.label("invalido")
    a.e(b"\x48\xc7\xc0\xea\xff\xff\xff")
    # mov rax,-22 EINVAL
    a.label("listo")

def sockaddr_local_permitido(ip):
    # FD-031/032 politica exacta: solo loopback
    # canonico de plantilla. Imposicion kernel
    # BPF/netns es requisito de cierre, no esto.
    return ip in ("127.0.0.1", "::1")

def _sockaddr_local(a):
    # sockaddr_in 127.0.0.1:puerto en [rsp], optval=1 en [rsp+16].
    # Entra rax=puerto ya chequeado 0..65535, sale rsp -32.
    a.e(b"\x48\x83\xec\x20")                # sub rsp,32
    a.e(b"\x89\xc1\x66\xc1\xc1\x08")          # ecx=puerto, rol cx,8
    a.e(b"\x66\x89\x4c\x24\x02")              # [rsp+2]=puerto red
    a.e(b"\x66\xc7\x04\x24\x02\x00")          # [rsp]=AF_INET
    a.e(b"\xc7\x44\x24\x04\x7f\x00\x00\x01")  # 127.0.0.1
    a.e(b"\x48\xc7\x44\x24\x08\x00\x00\x00\x00")
    a.e(b"\xc7\x44\x24\x10\x01\x00\x00\x00")  # optval=1

def _socket_tcp(a):
    # socket(AF_INET, SOCK_STREAM, 0) -> rax=fd o -errno
    a.e(b"\xbf\x02\x00\x00\x00\xbe\x01\x00\x00\x00\x31\xd2")
    a.e(b"\xb8\x29\x00\x00\x00\x0f\x05")

def _plantilla_escucha():
    # Entra rax=puerto, sale rax=fd escuchando o -errno.
    a = Asm(); _chequea_puerto(a)
    _sockaddr_local(a); _socket_tcp(a)
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "fin")   # js: -errno
    a.e(b"\x48\x89\xc7")                      # rdi=fd
    # setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &1, 4), se ignora
    a.e(b"\xbe\x01\x00\x00\x00\xba\x02\x00\x00\x00")
    a.e(b"\x4c\x8d\x54\x24\x10\x41\xb8\x04\x00\x00\x00")
    a.e(b"\xb8\x36\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x89\xe6\xba\x10\x00\x00\x00")  # bind(fd, rsp, 16)
    a.e(b"\xb8\x31\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "err")
    a.e(b"\xbe\x80\x00\x00\x00")              # listen(fd, 128)
    a.e(b"\xb8\x32\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "err")
    a.e(b"\x48\x89\xf8"); a.jmp("mueve")  # rax=fd
    a.label("err")
    a.e(b"\x49\x89\xc2\xb8\x03\x00\x00\x00\x0f\x05")  # r10=-errno, close(fd)
    a.e(b"\x4c\x89\xd0")                      # rax=-errno (syscall pisa rcx)
    a.jmp("fin")
    a.label("mueve")
    _fd_mueve(a, "red_escucha")
    _cierra_puerto(a, 32)
    return a.done()

ESCUCHA_PLANTILLA = _plantilla_escucha()

def _plantilla_conecta():
    # Entra rax=puerto, sale rax=fd conectado o -errno.
    a = Asm(); _chequea_puerto(a)
    _sockaddr_local(a); _socket_tcp(a)
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "fin")
    a.e(b"\x48\x89\xc7\x48\x89\xe6\xba\x10\x00\x00\x00")
    a.e(b"\xb8\x2a\x00\x00\x00\x0f\x05")      # connect(fd, rsp, 16)
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "err")
    a.e(b"\x48\x89\xf8"); a.jmp("mueve")
    a.label("err")
    a.e(b"\x49\x89\xc2\xb8\x03\x00\x00\x00\x0f\x05")
    a.e(b"\x4c\x89\xd0")
    a.jmp("fin")
    a.label("mueve")
    _fd_mueve(a, "red_conexion")
    _cierra_puerto(a, 32)
    return a.done()

CONECTA_PLANTILLA = _plantilla_conecta()

# ACEPTA: rdi=fd escucha -> rax=fd cliente o -errno (accept 43)
ACEPTA_PLANTILLA = (b"\x31\xf6\x31\xd2"
                    b"\xb8\x2b\x00\x00\x00\x0f\x05")
# LEE/ESCRIBE: rdi=fd rsi=buf rdx=len -> rax=bytes o -errno.
# Parcial es normal en TCP: completar es bucle del programa.
# ESCRIBE es sendto con MSG_NOSIGNAL, no write: si el par ya
# cerro, vuelve -EPIPE visible en vez de matar el proceso con
# SIGPIPE. r8/r9/r10 van empujados por RED_PRE, se pueden pisar.
LEE_PLANTILLA = b"\x31\xc0\x0f\x05"                       # read
ESCRIBE_PLANTILLA = (b"\x41\xba\x00\x40\x00\x00"          # r10=MSG_NOSIGNAL
                     b"\x45\x31\xc0\x45\x31\xc9"          # r8=r9=0 sin dir
                     b"\xb8\x2c\x00\x00\x00\x0f\x05")     # sendto (44)
CIERRA_PLANTILLA = b"\xb8\x03\x00\x00\x00\x0f\x05"       # close
# AZAR v85: rdi=buf rsi=largo -> rax=bytes o -errno.
# getrandom (318) con flags=0 clavados: bloquea hasta
# que la piscina urandom esta lista y despues nunca
# bloquea por entropia; parcial/EINTR se ven en a.
AZAR_PLANTILLA = (b"\x31\xd2"                    # xor edx,edx flags=0
                  b"\xb8\x3e\x01\x00\x00\x0f\x05")  # getrandom

def _plantilla_puerto():
    # Entra rdi=fd, sale rax=puerto local o -errno (getsockname).
    a = Asm()
    a.e(b"\x48\x83\xec\x20")                  # sub rsp,32
    a.e(b"\xc7\x44\x24\x10\x10\x00\x00\x00")  # [rsp+16]=16 len
    a.e(b"\x48\x89\xe6\x48\x8d\x54\x24\x10")  # rsi=rsp rdx=&len
    a.e(b"\xb8\x33\x00\x00\x00\x0f\x05")      # getsockname (51)
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "fin")
    a.e(b"\x0f\xb7\x44\x24\x02\x66\xc1\xc0\x08")  # puerto, rol ax,8
    a.e(b"\x0f\xb7\xc0")                      # cero-extiende
    a.label("fin")
    a.e(b"\x48\x83\xc4\x20")
    return a.done()

PUERTO_PLANTILLA = _plantilla_puerto()

def _sockaddr_local6(a):
    # sockaddr_in6 ::1:puerto en [rsp] (28 B),
    # optval=1 en [rsp+32]. Entra rax=puerto (u16
    # util), sale rsp corrido -48. La direccion
    # ::1 es literal de la plantilla: el grafo no
    # puede expresar otra, ni :: ni externa.
    a.e(b"\x48\x83\xec\x30")                # sub rsp,48
    a.e(b"\x89\xc1\x66\xc1\xc1\x08")          # ecx=puerto, rol cx,8
    a.e(b"\x66\x89\x4c\x24\x02")              # [rsp+2]=puerto red
    a.e(b"\x66\xc7\x04\x24\x0a\x00")          # [rsp]=AF_INET6
    a.e(b"\x48\xc7\x44\x24\x04\x00\x00\x00\x00")  # flowinfo=0
    a.e(b"\x48\xc7\x44\x24\x08\x00\x00\x00\x00")  # addr 0..7
    a.e(b"\x48\xc7\x44\x24\x10\x00\x00\x00\x00")  # addr 8..15=0
    a.e(b"\xc6\x44\x24\x17\x01")              # addr[15]=1 (::1)
    a.e(b"\xc7\x44\x24\x18\x00\x00\x00\x00")  # scope=0
    a.e(b"\xc7\x44\x24\x20\x01\x00\x00\x00")  # optval=1

def _plantilla_escucha6():
    # Entra rax=puerto, sale rax=fd escuchando en
    # ::1 o -errno. socket(AF_INET6, SOCK_STREAM,
    # 0), SO_REUSEADDR e IPV6_V6ONLY=1 (nivel 41,
    # opcion 26: ni mapeo v4), bind 28 B, listen.
    # Fallo de bind/listen cierra y devuelve el
    # -errno original, como ESCUCHA v17.
    a = Asm(); _chequea_puerto(a)
    _sockaddr_local6(a)
    a.e(b"\xbf\x0a\x00\x00\x00\xbe\x01\x00\x00\x00\x31\xd2")
    a.e(b"\xb8\x29\x00\x00\x00\x0f\x05")      # socket
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "fin")
    a.e(b"\x48\x89\xc7")                      # rdi=fd
    a.e(b"\xbe\x01\x00\x00\x00\xba\x02\x00\x00\x00")
    a.e(b"\x4c\x8d\x54\x24\x20\x41\xb8\x04\x00\x00\x00")
    a.e(b"\xb8\x36\x00\x00\x00\x0f\x05")      # SO_REUSEADDR
    a.e(b"\xbe\x29\x00\x00\x00\xba\x1a\x00\x00\x00")
    a.e(b"\x4c\x8d\x54\x24\x20\x41\xb8\x04\x00\x00\x00")
    a.e(b"\xb8\x36\x00\x00\x00\x0f\x05")      # IPV6_V6ONLY
    a.e(b"\x48\x89\xe6\xba\x1c\x00\x00\x00")  # bind(fd, rsp, 28)
    a.e(b"\xb8\x31\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "err")
    a.e(b"\xbe\x80\x00\x00\x00")              # listen(fd, 128)
    a.e(b"\xb8\x32\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "err")
    a.e(b"\x48\x89\xf8"); a.jmp("mueve")  # rax=fd
    a.label("err")
    a.e(b"\x49\x89\xc2\xb8\x03\x00\x00\x00\x0f\x05")
    a.e(b"\x4c\x89\xd0")                      # rax=-errno
    a.jmp("fin")
    a.label("mueve")
    _fd_mueve(a, "red6_escucha")
    _cierra_puerto(a, 48)
    return a.done()

ESCUCHA6_PLANTILLA = _plantilla_escucha6()

def _plantilla_puerto6():
    # Entra rdi=fd, sale rax=puerto local o
    # -errno (getsockname con marco sockaddr_in6
    # entero de 28 B, sin truncar).
    a = Asm()
    a.e(b"\x48\x83\xec\x30")                  # sub rsp,48
    a.e(b"\xc7\x44\x24\x20\x1c\x00\x00\x00")  # [rsp+32]=28 len
    a.e(b"\x48\x89\xe6\x48\x8d\x54\x24\x20")
    a.e(b"\xb8\x33\x00\x00\x00\x0f\x05")      # getsockname (51)
    a.e(b"\x48\x85\xc0"); a.jcc_corto(0x88, "fin")
    a.e(b"\x0f\xb7\x44\x24\x02\x66\xc1\xc0\x08")
    a.e(b"\x0f\xb7\xc0")
    a.label("fin")
    a.e(b"\x48\x83\xc4\x30")
    return a.done()

PUERTO6_PLANTILLA = _plantilla_puerto6()

# POLL (sub-op ESPERA): rdi=ptr pollfd rsi=nfds rdx=timeout_ms -> rax=listos
# o -errno (poll 7). APAGA: rdi=fd rsi=como -> rax=0 o -errno
# (shutdown 48; rdx no se usa). SUELTA: rdi=fd -> fcntl GETFL,
# OR O_NONBLOCK (0x800), fcntl SETFL; rax=0 o -errno del primer
# fcntl que falle. r8 va empujado por RED_PRE, se puede pisar.
POLL_PLANTILLA = b"\xb8\x07\x00\x00\x00\x0f\x05"          # poll
APAGA_PLANTILLA = b"\xb8\x30\x00\x00\x00\x0f\x05"           # shutdown

def _plantilla_suelta():
    a = Asm()
    a.e(b"\x49\x89\xf8")                      # r8=fd
    a.e(b"\xbe\x03\x00\x00\x00\x31\xd2")      # rsi=F_GETFL rdx=0
    a.e(b"\xb8\x48\x00\x00\x00\x0f\x05")      # fcntl (72)
    a.e(b"\x48\x85\xc0"); a.jcc_corto(0x88, "fin")   # js: -errno
    a.e(b"\x48\x89\xc2")                      # rdx=flags
    a.e(b"\x48\x81\xca\x00\x08\x00\x00")      # or rdx,O_NONBLOCK
    a.e(b"\x4c\x89\xc7")                      # rdi=fd
    a.e(b"\xbe\x04\x00\x00\x00")              # rsi=F_SETFL
    a.e(b"\xb8\x48\x00\x00\x00\x0f\x05")
    a.label("fin")
    return a.done()

SUELTA_PLANTILLA = _plantilla_suelta()

# EPOLL v22: CREA rdi=0 -> rax=epfd (epoll_create1 291). AGREGA/
# CAMBIA: rdi=epfd rsi=fd rdx=eventos|dato<<32 -> epoll_ctl (233)
# con evento de 12 B armado en pila (events u32, dato u64). El
# mov [rsp],edx pasa el eventos u32 intacto: EPOLLET=0x80000000
# (v25 edge-triggered) cabe sin opcode ni plantilla nueva, el
# programa drena hasta -11. QUITA
# igual sin evento. ESPERA/ESPERA0: rdi=epfd rsi=ptr rdx=max ->
# epoll_wait (232) timeout -1 o 0 en r10. r10 va empujado por
# RED_PRE, se puede pisar.
EPOLL_CREA_PLANTILLA = b"\x31\xff\xb8\x23\x01\x00\x00\x0f\x05"

def _plantilla_epoll_ctl(op):
    return (b"\x48\x83\xec\x10"              # sub rsp,16
            b"\x89\x14\x24"                  # [rsp]=eventos u32
            b"\x48\xc1\xea\x20"              # shr rdx,32 (dato)
            b"\x48\x89\x54\x24\x04"          # [rsp+4]=dato u64
            b"\x48\x89\xf2"                  # rdx=fd
            + b"\xbe" + op.to_bytes(4, "little")  # rsi=op ctl
            + b"\x4c\x8d\x14\x24"            # r10=&evento
            b"\xb8\xe9\x00\x00\x00\x0f\x05"  # epoll_ctl
            b"\x48\x83\xc4\x10")             # add rsp,16

EPOLL_AGREGA_PLANTILLA = _plantilla_epoll_ctl(1)   # EPOLL_CTL_ADD
EPOLL_CAMBIA_PLANTILLA = _plantilla_epoll_ctl(3)   # EPOLL_CTL_MOD
EPOLL_QUITA_PLANTILLA = (b"\x48\x89\xf2"         # rdx=fd
                         b"\xbe\x02\x00\x00\x00"  # rsi=DEL
                         b"\x4d\x31\xd2"         # r10=0 sin evento
                         b"\xb8\xe9\x00\x00\x00\x0f\x05")
EPOLL_ESPERA_PLANTILLA = (b"\x49\xc7\xc2\xff\xff\xff\xff"
                          b"\xb8\xe8\x00\x00\x00\x0f\x05")
EPOLL_ESPERA0_PLANTILLA = (b"\x4d\x31\xd2"
                           b"\xb8\xe8\x00\x00\x00\x0f\x05")

# TIEMPO v23: mismas reglas que RED (r8/r9/r10 empujados por
# RED_PRE, resultado en rax). AHORA: clock_gettime MONOTONIC
# (228) -> ms. DUERME: rdi=ms -> nanosleep (35). CREA:
# timerfd_create (283) MONOTONIC|NONBLOCK. ARMA: rdi=fd
# rsi=ms -> timerfd_settime (286) periodico, 0 desarma.
# LEE: rdi=fd -> expiraciones u64 o -errno (-11 si no vence).
# CIERRA: close. El timerfd se registra en epoll como un fd
# mas: servidor con reloj sin hilo dormido aparte.
def _plantilla_ahora():
    a = Asm()
    a.e(b"\x48\x83\xec\x10")                  # sub rsp,16
    a.e(b"\xbf\x01\x00\x00\x00\x48\x89\xe6")  # rdi=1 rsi=rsp
    a.e(b"\xb8\xe4\x00\x00\x00\x0f\x05")      # clock_gettime
    a.e(b"\x48\x85\xc0"); a.jcc_corto(0x88, "fin")
    a.e(b"\x48\x8b\x44\x24\x08\x31\xd2")      # rax=nsec rdx=0
    a.e(b"\xb9\x40\x42\x0f\x00\x48\xf7\xf1")  # div 1000000
    a.e(b"\x48\x89\xc1\x48\x8b\x04\x24")      # rcx=ms_parte rax=sec
    a.e(b"\x48\x69\xc0\xe8\x03\x00\x00")      # imul rax,1000
    a.e(b"\x48\x01\xc8")                        # add rax,rcx
    a.label("fin")
    a.e(b"\x48\x83\xc4\x10")
    return a.done()

AHORA_PLANTILLA = _plantilla_ahora()

def _plantilla_pared():
    # v138: clock_gettime CLOCK_REALTIME (0) -> sec
    # unix en rax, o -errno si la syscall falla.
    a = Asm()
    a.e(b"\x48\x83\xec\x10")                  # sub rsp,16
    a.e(b"\x31\xff\x48\x89\xe6")              # rdi=0 rsi=rsp
    a.e(b"\xb8\xe4\x00\x00\x00\x0f\x05")      # clock_gettime
    a.e(b"\x48\x85\xc0"); a.jcc_corto(0x88, "fin")
    a.e(b"\x48\x8b\x04\x24")                    # rax=sec
    a.label("fin")
    a.e(b"\x48\x83\xc4\x10")
    return a.done()

PARED_PLANTILLA = _plantilla_pared()

def _ms_a_ts(a, off):
    # rdi=ms -> [rsp+off]=sec [rsp+off+8]=nsec. Pisa rax/rcx/rdx.
    a.e(b"\x48\x89\xf8\x31\xd2")              # rax=ms rdx=0
    a.e(b"\xb9\xe8\x03\x00\x00\x48\xf7\xf1")  # div 1000
    a.e(b"\x48\x89\x44\x24" + bytes([off]))    # sec
    a.e(b"\x48\x69\xd2\x40\x42\x0f\x00")      # imul rdx,1000000
    a.e(b"\x48\x89\x54\x24" + bytes([off + 8]))  # nsec

def _plantilla_duerme():
    a = Asm()
    a.e(b"\x48\x83\xec\x10")
    _ms_a_ts(a, 0)
    a.e(b"\x48\x89\xe7\x31\xf6")              # rdi=rsp rsi=0
    a.e(b"\xb8\x23\x00\x00\x00\x0f\x05")      # nanosleep
    a.e(b"\x48\x83\xc4\x10")
    return a.done()

DUERME_PLANTILLA = _plantilla_duerme()
# CREA: timerfd_create(CLOCK_MONOTONIC=1, TFD_NONBLOCK=0x800)
TIMER_CREA_PLANTILLA = (b"\xbf\x01\x00\x00\x00"
                        b"\xbe\x00\x08\x00\x00"
                        b"\xb8\x1b\x01\x00\x00\x0f\x05")

def _plantilla_arma():
    # rdi=fd rsi=ms. itimerspec en rsp: intervalo y valor.
    a = Asm()
    a.e(b"\x48\x83\xec\x20\x49\x89\xf8")      # sub rsp,32 r8=fd
    a.e(b"\x48\x89\xf7")                        # rdi=ms
    _ms_a_ts(a, 0)
    a.e(b"\x48\x8b\x04\x24\x48\x89\x44\x24\x10")
    a.e(b"\x48\x8b\x44\x24\x08\x48\x89\x44\x24\x18")
    a.e(b"\x4c\x89\xc7\x31\xf6\x48\x89\xe2\x4d\x31\xd2")
    a.e(b"\xb8\x1e\x01\x00\x00\x0f\x05")      # timerfd_settime
    a.e(b"\x48\x83\xc4\x20")
    return a.done()

ARMA_PLANTILLA = _plantilla_arma()

def _plantilla_lee_timer():
    a = Asm()
    a.e(b"\x48\x83\xec\x10\x48\x89\xe6")      # rsi=rsp
    a.e(b"\xba\x08\x00\x00\x00\x31\xc0\x0f\x05")  # read 8
    a.e(b"\x48\x83\xf8\x08"); a.jcc_corto(0x85, "fin")
    a.e(b"\x48\x8b\x04\x24")                    # rax=expiraciones
    a.label("fin")
    a.e(b"\x48\x83\xc4\x10")
    return a.done()

LEE_TIMER_PLANTILLA = _plantilla_lee_timer()

# ARCHIVO v26/v192: mismas reglas que RED (r8/r9/r10
# empujados por RED_PRE, resultado en rax o -errno).
# ABRE_* entra rdi=ruta (texto NUL en arena) y la
# plantilla confina: ptr nulo -14, vacia -2, absoluta
# o componente ".." -18, mas de 4096 B -36; despues
# openat2 (437) AT_FDCWD con RESOLVE_BENEATH|
# NO_MAGICLINKS (0x0a), asi un symlink que sale del
# cwd tambien da -18 en el kernel. v192 inode: tras
# abrir, fstat; archivo regular con st_nlink>1 se
# cierra y da -18 (hardlink a fuera o dentro: el
# nombre dentro no basta, fail-closed). ABRE_ESCRIBIR
# ya no pasa O_TRUNC al open: trunca con ftruncate
# solo tras pasar el chequeo de inode, pa' no pisar
# el archivo de fuera antes de vetarlo. Directorios
# (nlink>=2 por naturaleza) no se vetan aqui.
# O_CLOEXEC siempre.
def _plantilla_abre(flags, modo, truncar=False,
                    familia="archivo_leer"):
    a = Asm()
    a.e(b"\x48\x85\xff"); a.jcc(0x84, "err14")  # test rdi
    a.e(b"\x80\x3f\x00"); a.jcc(0x84, "err2")   # vacia
    a.e(b"\x80\x3f\x2f"); a.jcc(0x84, "err18")  # absoluta
    a.e(b"\x49\x89\xf8\x49\x89\xf9\x49\x89\xfa")      # r8=r9=r10=rdi
    a.label("scan")
    a.e(b"\x41\x8a\x01")                              # al=[r9]
    a.e(b"\x84\xc0"); a.jcc(0x84, "ultimo")     # NUL
    a.e(b"\x3c\x2f"); a.jcc(0x84, "comp")       # '/'
    a.e(b"\x49\xff\xc1")                              # r9++
    a.e(b"\x4c\x89\xc8\x4c\x29\xd0")                  # rax=r9-r10
    a.e(b"\x48\x3d\x01\x10\x00\x00")                  # cmp rax,4097
    a.jcc(0x83, "err36")                        # jae: larga
    a.jmp("scan")
    a.label("comp")                                   # fin de comp.
    a.e(b"\x4c\x89\xc8\x4c\x29\xc0")                  # rax=r9-r8
    a.e(b"\x48\x83\xf8\x02"); a.jcc(0x85, "sig")  # len != 2
    a.e(b"\x66\x41\x81\x38\x2e\x2e")                  # cmp word [r8],".."
    a.jcc(0x84, "err18")
    a.label("sig")
    a.e(b"\x49\xff\xc1\x4d\x89\xc8")                  # r9++, r8=r9
    a.jmp("scan")
    a.label("ultimo")
    a.e(b"\x4c\x89\xc8\x4c\x29\xc0")
    a.e(b"\x48\x83\xf8\x02"); a.jcc(0x85, "abre")
    a.e(b"\x66\x41\x81\x38\x2e\x2e")
    a.jcc(0x84, "err18")
    a.label("abre")
    a.e(b"\x48\x83\xec\x30")                          # sub rsp,48
    a.e(b"\x48\xc7\x04\x24" + struct.pack("<i", flags))
    a.e(b"\x48\xc7\x44\x24\x08" + struct.pack("<i", modo))
    a.e(b"\x48\xc7\x44\x24\x10\x0a\x00\x00\x00")       # resolve
    a.e(b"\x48\xc7\xc7\x9c\xff\xff\xff")               # rdi=AT_FDCWD
    a.e(b"\x4c\x89\xd6")                              # rsi=ruta
    a.e(b"\x48\x89\xe2")                              # rdx=&how
    a.e(b"\x41\xba\x18\x00\x00\x00")                  # r10=24
    a.e(b"\xb8\xb5\x01\x00\x00\x0f\x05")               # openat2
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "fin48")          # -errno
    a.e(b"\x48\x89\xc7")                              # rdi=fd
    a.e(b"\x48\x81\xec\x90\x00\x00\x00")               # sub rsp,144 stat
    a.e(b"\x48\x89\xe6")                              # rsi=stat
    a.e(b"\xb8\x05\x00\x00\x00\x0f\x05")               # fstat
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "cierra_err")
    a.e(b"\x8b\x44\x24\x18")                          # eax=st_mode
    a.e(b"\x25\x00\xf0\x00\x00")                      # & S_IFMT
    a.e(b"\x3d\x00\x80\x00\x00")                      # S_IFREG
    a.jcc(0x85, "inode_ok")                            # no regular
    a.e(b"\x48\x83\x7c\x24\x10\x01")                  # cmp st_nlink,1
    a.jcc(0x87, "inode_err")                           # ja: hardlink
    a.label("inode_ok")
    if truncar:
        a.e(b"\x31\xf6")                              # rsi=0
        a.e(b"\xb8\x4d\x00\x00\x00\x0f\x05")           # ftruncate
        a.e(b"\x48\x85\xc0"); a.jcc(0x88, "cierra_err")
    a.e(b"\x48\x89\xf8")                              # rax=fd
    _fd_mueve(a, familia)
    a.jmp("fin_stat")
    a.label("inode_err")
    a.e(b"\xb8\x03\x00\x00\x00\x0f\x05")               # close
    a.e(b"\x48\xc7\xc0\xee\xff\xff\xff")               # -18
    a.jmp("fin_stat")
    a.label("cierra_err")
    a.e(b"\x49\x89\xc1")                              # r9=-errno
    a.e(b"\xb8\x03\x00\x00\x00\x0f\x05")               # close
    a.e(b"\x4c\x89\xc8")                              # rax=r9
    a.label("fin_stat")
    a.e(b"\x48\x81\xc4\x90\x00\x00\x00")               # add rsp,144
    a.label("fin48")
    a.e(b"\x48\x83\xc4\x30")                          # add rsp,48
    a.jmp("fin")
    a.label("err14"); a.e(b"\x48\xc7\xc0\xf2\xff\xff\xff")
    a.jmp("fin")
    a.label("err2"); a.e(b"\x48\xc7\xc0\xfe\xff\xff\xff")
    a.jmp("fin")
    a.label("err18"); a.e(b"\x48\xc7\xc0\xee\xff\xff\xff")
    a.jmp("fin")
    a.label("err36"); a.e(b"\x48\xc7\xc0\xdc\xff\xff\xff")
    a.label("fin")
    return a.done()

ABRE_LEER_PLANTILLA = _plantilla_abre(0x80000, 0)
ABRE_ESCRIBIR_PLANTILLA = _plantilla_abre(
    0x80041, 0o644, truncar=True,
    familia="archivo_escribir")
ABRE_AGREGAR_PLANTILLA = _plantilla_abre(
    0x80441, 0o644, familia="archivo_escribir")
# ESCRIBE archivo: write (1), no sendto. BUSCA: lseek (8)
# rdi=fd rsi=pos rdx=desde. SINCRONIZA: fsync (74).
# TRUNCA: ftruncate (77) rdi=fd rsi=largo. CANDADO
# v129: flock (73) rdi=fd rsi=LOCK_EX(2) clavado en
# la plantilla, bloqueante; 0 o -errno en rax.
ESCRIBE_ARCHIVO_PLANTILLA = b"\xb8\x01\x00\x00\x00\x0f\x05"
BUSCA_PLANTILLA = b"\xb8\x08\x00\x00\x00\x0f\x05"
SINCRONIZA_PLANTILLA = b"\xb8\x4a\x00\x00\x00\x0f\x05"
TRUNCA_PLANTILLA = b"\xb8\x4d\x00\x00\x00\x0f\x05"
CANDADO_PLANTILLA = (b"\xbe\x02\x00\x00\x00"
                     b"\xb8\x49\x00\x00\x00\x0f\x05")
# LEE_EN/ESCRIBE_EN: entra rdi=fd rsi=buf rcx=largo rdx=pos;
# pread64 (17) / pwrite64 (18) quieren rdx=largo r10=pos.
def _plantilla_en(numero):
    return (b"\x49\x89\xd2"                            # r10=pos
            b"\x48\x89\xca"                            # rdx=largo
            + b"\xb8" + numero.to_bytes(4, "little")
            + b"\x0f\x05")

LEE_EN_PLANTILLA = _plantilla_en(17)
ESCRIBE_EN_PLANTILLA = _plantilla_en(18)

def _plantilla_tamano():
    # rdi=fd -> rax=st_size o -errno (fstat 5, stat de 144 B,
    # st_size en +48).
    a = Asm()
    a.e(b"\x48\x83\xec\x90")                          # sub rsp,144
    a.e(b"\x48\x89\xe6")                              # rsi=rsp
    a.e(b"\xb8\x05\x00\x00\x00\x0f\x05")               # fstat
    a.e(b"\x48\x85\xc0"); a.jcc_corto(0x88, "fin")    # js: -errno
    a.e(b"\x48\x8b\x44\x24\x30")                      # rax=st_size
    a.label("fin")
    a.e(b"\x48\x83\xc4\x90")
    return a.done()

TAMANO_PLANTILLA = _plantilla_tamano()

# v196 variantes con procedencia: el despacho
# x86 y voidc-auto eligen estas, nunca las
# crudas de arriba (que quedan solo como
# cuerpo interno, p.ej. LEE dentro de EXTERNA
# ya chequeada). Estricto por subtipo:
# archivo leer solo lee, escribir solo
# escribe/trunca/sincroniza/candado, busca/
# tamano/cierra ambos; red escucha acepta,
# conexion lee/escribe/apaga, puerto/suelta/
# cierra ambos y cierra red tambien epoll
# (asi se cerraba); tiempo arma/lee/cierra
# solo tiempo; externa cierra solo su rango.
def _plantilla_acepta(escucha, conexion):
    a = Asm()
    _fd_guardia(a, _rango(escucha))
    a.e(ACEPTA_PLANTILLA)
    _fd_mueve(a, conexion)
    a.label("fd_malo")
    return a.done()

ACEPTA_RED_PLANTILLA = _plantilla_acepta(
    "red_escucha", "red_conexion")
ACEPTA_RED6_PLANTILLA = _plantilla_acepta(
    "red6_escucha", "red6_conexion")
LEE_RED_PLANTILLA = _con_guardia(
    LEE_PLANTILLA, *_rango("red_conexion"))
ESCRIBE_RED_PLANTILLA = _con_guardia(
    ESCRIBE_PLANTILLA, *_rango("red_conexion"))
APAGA_RED_PLANTILLA = _con_guardia(
    APAGA_PLANTILLA, *_rango("red_conexion"))
PUERTO_RED_PLANTILLA = _con_guardia(
    PUERTO_PLANTILLA,
    *_rango("red_escucha", "red_conexion"))
SUELTA_RED_PLANTILLA = _con_guardia(
    SUELTA_PLANTILLA,
    *_rango("red_escucha", "red_conexion"))
CIERRA_RED_PLANTILLA = _con_guardia(
    CIERRA_PLANTILLA,
    *_rango("red_escucha", "red_conexion", "epoll"))
LEE_RED6_PLANTILLA = _con_guardia(
    LEE_PLANTILLA, *_rango("red6_conexion"))
ESCRIBE_RED6_PLANTILLA = _con_guardia(
    ESCRIBE_PLANTILLA, *_rango("red6_conexion"))
APAGA_RED6_PLANTILLA = _con_guardia(
    APAGA_PLANTILLA, *_rango("red6_conexion"))
PUERTO_RED6_PLANTILLA = _con_guardia(
    PUERTO6_PLANTILLA,
    *_rango("red6_escucha", "red6_conexion"))
SUELTA_RED6_PLANTILLA = _con_guardia(
    SUELTA_PLANTILLA,
    *_rango("red6_escucha", "red6_conexion"))
CIERRA_RED6_PLANTILLA = _con_guardia(
    CIERRA_PLANTILLA,
    *_rango("red6_escucha", "red6_conexion"))

def _plantilla_poll():
    # ESPERA v199 poll puntero: copia con
    # process_vm_readv(getpid(),...) a marco
    # de 8288 B y vuelta de revents con
    # process_vm_writev por entrada: ptr malo
    # con nfds>0 da -14 EFAULT, no segfault;
    # copia parcial tambien -14. Si el kernel
    # o un seccomp viejo niega process_vm
    # (-1 EPERM/-38 ENOSYS) cae a la copia
    # directa v197 (declarado: ahi el ptr malo
    # vuelve a segfault, pero no se rompe el
    # programa legitimo). Escaneo y poll sobre
    # la copia (TOCTOU FD-043-POLL cerrado v197):
    # fd>=0 fuera red/red6/tiempo/epoll da -9
    # sin esperar, fd<0 se salta, nfds>1024
    # -22, nfds=0 ptr malo da 0. Solo revents
    # vuelve con rax>=0; -9/-errno no toca el
    # arreglo. Marco fijo: recursion con poll
    # paga 8288 B por nivel, pila hilo 1 MiB.
    a = Asm()
    a.e(b"\x48\x81\xfe\x00\x04\x00\x00")  # cmp rsi,1024
    a.jcc(0x87, "poll_invalido")          # ja
    a.e(b"\x48\x81\xec\x00\x10\x00\x00")  # sub rsp,4096
    a.e(b"\x48\x83\x0c\x24\x00")          # or [rsp],0
    a.e(b"\x48\x81\xec\x60\x10\x00\x00")  # sub rsp,4192
    a.e(b"\x48\x83\x0c\x24\x00")          # or [rsp],0
    a.e(b"\x48\x89\xbc\x24\x00\x20\x00\x00")
    # [rsp+8192]=ptr original
    a.e(b"\x48\x89\xb4\x24\x08\x20\x00\x00")
    # [rsp+8200]=nfds
    a.e(b"\x48\x89\x94\x24\x10\x20\x00\x00")
    # [rsp+8208]=timeout
    a.e(b"\x48\x85\xf6"); a.jcc(0x84, "poll_escaneo")
    # getpid -> [rsp+8256]
    a.e(b"\xb8\x27\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x89\x84\x24\x40\x20\x00\x00")
    # local_iov=[rsp+8224]={rsp,nfds*8}
    a.e(b"\x48\x89\xe0")
    a.e(b"\x48\x89\x84\x24\x20\x20\x00\x00")
    a.e(b"\x48\x8b\x84\x24\x08\x20\x00\x00")
    a.e(b"\x48\xc1\xe0\x03")              # shl rax,3
    a.e(b"\x48\x89\x84\x24\x28\x20\x00\x00")
    a.e(b"\x48\x89\x84\x24\x38\x20\x00\x00")
    # remote_iov=[rsp+8240]={ptr,nfds*8}
    a.e(b"\x48\x8b\x84\x24\x00\x20\x00\x00")
    a.e(b"\x48\x89\x84\x24\x30\x20\x00\x00")
    a.e(b"\x48\x8b\xbc\x24\x40\x20\x00\x00")  # rdi=pid
    a.e(b"\x48\x8d\xb4\x24\x20\x20\x00\x00")  # rsi=&local
    a.e(b"\xba\x01\x00\x00\x00")              # rdx=1
    a.e(b"\x4c\x8d\x94\x24\x30\x20\x00\x00")  # r10=&remote
    a.e(b"\x41\xb8\x01\x00\x00\x00")          # r8=1
    a.e(b"\x45\x31\xc9")                      # r9=0 flags
    a.e(b"\xb8\x36\x01\x00\x00\x0f\x05")      # process_vm_readv 310
    a.e(b"\x48\x3b\x84\x24\x28\x20\x00\x00")
    a.jcc(0x84, "poll_escaneo")               # total exacto
    a.e(b"\x48\x83\xf8\xff"); a.jcc(0x84, "poll_directa")
    a.e(b"\x48\x83\xf8\xda"); a.jcc(0x84, "poll_directa")
    a.e(b"\x48\xc7\xc0\xf2\xff\xff\xff")      # -14 EFAULT
    a.jmp("poll_fin")
    a.label("poll_directa")
    a.e(b"\x4c\x8b\x84\x24\x00\x20\x00\x00")  # r8=src
    a.e(b"\x49\x89\xe1")                      # r9=rsp dst
    a.e(b"\x48\x8b\x8c\x24\x08\x20\x00\x00")  # rcx=nfds
    a.label("poll_copia")
    a.e(b"\x48\x85\xc9"); a.jcc_corto(0x84, "poll_escaneo")
    a.e(b"\x49\x8b\x00")                  # rax=[r8]
    a.e(b"\x49\x89\x01")                  # [r9]=rax
    a.e(b"\x49\x83\xc0\x08")
    a.e(b"\x49\x83\xc1\x08")
    a.e(b"\x48\xff\xc9")
    a.jmp_corto("poll_copia")
    a.label("poll_escaneo")
    a.e(b"\x49\x89\xe0")                  # r8=rsp copia
    a.e(b"\x4c\x8b\x8c\x24\x08\x20\x00\x00")  # r9=nfds
    a.label("poll_scan")
    a.e(b"\x4d\x85\xc9"); a.jcc_corto(0x84, "poll_ok")
    a.e(b"\x49\x63\x00")                  # movsxd rax,[r8] fd
    a.e(b"\x48\x85\xc0"); a.jcc_corto(0x88, "poll_sig")
    a.e(b"\x48\x2d\x40\x01\x00\x00")      # fd-320
    a.e(b"\x48\x3d\xc0\x01\x00\x00")      # <448 red+red6
    a.jcc_corto(0x82, "poll_sig")
    a.e(b"\x48\x05\x40\x01\x00\x00")
    a.e(b"\x48\x2d\x40\x03\x00\x00")      # fd-832
    a.e(b"\x48\x3d\x40\x00\x00\x00")      # <64 tiempo+epoll
    a.jcc_corto(0x82, "poll_sig")
    a.e(b"\x48\xc7\xc0\xf7\xff\xff\xff")  # -9
    a.jmp("poll_fin")
    a.label("poll_sig")
    a.e(b"\x49\x83\xc0\x08")
    a.e(b"\x49\xff\xc9")
    a.jmp_corto("poll_scan")
    a.label("poll_ok")
    a.e(b"\x48\x89\xe7")                  # rdi=rsp copia
    a.e(b"\x48\x8b\xb4\x24\x08\x20\x00\x00")  # rsi=nfds
    a.e(b"\x48\x8b\x94\x24\x10\x20\x00\x00")  # rdx=timeout
    a.e(POLL_PLANTILLA)
    a.e(b"\x48\x89\x84\x24\x18\x20\x00\x00")  # [8216]=resultado
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "poll_fin")
    # Vuelta revents: r8=copia r9=original
    # [rsp+8264]=quedan; syscall pisa rcx/r11.
    a.e(b"\x49\x89\xe0")
    a.e(b"\x4c\x8b\x8c\x24\x00\x20\x00\x00")
    a.e(b"\x48\x8b\x84\x24\x08\x20\x00\x00")
    a.e(b"\x48\x89\x84\x24\x48\x20\x00\x00")
    a.label("poll_vuelta")
    a.e(b"\x48\x83\xbc\x24\x48\x20\x00\x00\x00")
    a.jcc(0x84, "poll_vuelta_ok")
    a.e(b"\x49\x8d\x40\x06")              # rax=&copia[i]+6
    a.e(b"\x48\x89\x84\x24\x20\x20\x00\x00")
    a.e(b"\x48\xc7\x84\x24\x28\x20\x00\x00\x02\x00\x00\x00")
    a.e(b"\x49\x8d\x41\x06")              # rax=&orig[i]+6
    a.e(b"\x48\x89\x84\x24\x30\x20\x00\x00")
    a.e(b"\x48\xc7\x84\x24\x38\x20\x00\x00\x02\x00\x00\x00")
    a.e(b"\x48\x8b\xbc\x24\x40\x20\x00\x00")
    a.e(b"\x48\x8d\xb4\x24\x20\x20\x00\x00")
    a.e(b"\xba\x01\x00\x00\x00")
    a.e(b"\x4c\x8d\x94\x24\x30\x20\x00\x00")
    a.e(b"\x41\xb8\x01\x00\x00\x00")
    a.e(b"\x45\x31\xc9")
    a.e(b"\xb8\x37\x01\x00\x00\x0f\x05")  # process_vm_writev 311
    # r8/r9 eran cursores y la syscall los usa
    # como riovcnt/flags: recuperar de iovs.
    a.e(b"\x48\x8b\x8c\x24\x20\x20\x00\x00")
    a.e(b"\x4c\x8d\x41\xfa")              # r8=local-6
    a.e(b"\x48\x8b\x8c\x24\x30\x20\x00\x00")
    a.e(b"\x4c\x8d\x49\xfa")              # r9=remote-6
    a.e(b"\x48\x83\xf8\x02"); a.jcc(0x84, "poll_vuelta_sig")
    a.e(b"\x48\x83\xf8\xff"); a.jcc(0x84, "poll_vuelta_directa")
    a.e(b"\x48\x83\xf8\xda"); a.jcc(0x84, "poll_vuelta_directa")
    a.e(b"\x48\xc7\xc0\xf2\xff\xff\xff")  # -14
    a.jmp("poll_fin")
    a.label("poll_vuelta_sig")
    a.e(b"\x49\x83\xc0\x08")
    a.e(b"\x49\x83\xc1\x08")
    a.e(b"\x48\xff\x8c\x24\x48\x20\x00\x00")  # quedan--
    a.jmp("poll_vuelta")
    a.label("poll_vuelta_directa")
    a.e(b"\x48\x83\xbc\x24\x48\x20\x00\x00\x00")
    a.jcc(0x84, "poll_vuelta_ok")
    a.e(b"\x66\x41\x8b\x50\x06")          # dx=revents
    a.e(b"\x66\x41\x89\x51\x06")
    a.e(b"\x49\x83\xc0\x08")
    a.e(b"\x49\x83\xc1\x08")
    a.e(b"\x48\xff\x8c\x24\x48\x20\x00\x00")
    a.jmp_corto("poll_vuelta_directa")
    a.label("poll_vuelta_ok")
    a.e(b"\x48\x8b\x84\x24\x18\x20\x00\x00")  # rax=resultado
    a.label("poll_fin")
    a.e(b"\x48\x81\xc4\x60\x20\x00\x00")  # add rsp,8288
    a.jmp_corto("poll_listo")
    a.label("poll_invalido")
    a.e(b"\x48\xc7\xc0\xea\xff\xff\xff")  # -22
    a.label("poll_listo")
    return a.done()

POLL_RED_PLANTILLA = _plantilla_poll()

def _plantilla_epoll_ctl_guardia(cuerpo):
    # epfd en rango epoll y objetivo en red/
    # red6/tiempo/epoll; externa/archivo -9.
    a = Asm()
    _fd_guardia(a, _rango("epoll"))
    # segunda guardia sobre rsi con etiquetas
    # propias: se emite a mano pa' no chocar.
    a.e(b"\x48\x89\xf0")                  # rax=rsi fd
    for base, fin in ((320, 768), (832, 896)):
        a.e(b"\x48\x2d" + base.to_bytes(4, "little"))
        a.e(b"\x48\x3d"
            + (fin - base).to_bytes(4, "little"))
        a.jcc_corto(0x82, "fd_ok2")
        a.e(b"\x48\x05" + base.to_bytes(4, "little"))
    a.e(b"\x48\xc7\xc0\xf7\xff\xff\xff")
    a.jmp("fd_malo")
    a.label("fd_ok2")
    a.e(cuerpo)
    a.label("fd_malo")
    return a.done()

EPOLL_AGREGA_RED_PLANTILLA = \
    _plantilla_epoll_ctl_guardia(EPOLL_AGREGA_PLANTILLA)
EPOLL_CAMBIA_RED_PLANTILLA = \
    _plantilla_epoll_ctl_guardia(EPOLL_CAMBIA_PLANTILLA)
EPOLL_QUITA_RED_PLANTILLA = \
    _plantilla_epoll_ctl_guardia(EPOLL_QUITA_PLANTILLA)
EPOLL_ESPERA_RED_PLANTILLA = _con_guardia(
    EPOLL_ESPERA_PLANTILLA, *_rango("epoll"))
EPOLL_ESPERA0_RED_PLANTILLA = _con_guardia(
    EPOLL_ESPERA0_PLANTILLA, *_rango("epoll"))

def _plantilla_crea(cuerpo, familia):
    a = Asm()
    a.e(cuerpo)
    _fd_mueve(a, familia)
    return a.done()

EPOLL_CREA_RED_PLANTILLA = _plantilla_crea(
    EPOLL_CREA_PLANTILLA, "epoll")
TIMER_CREA_TIEMPO_PLANTILLA = _plantilla_crea(
    TIMER_CREA_PLANTILLA, "tiempo")
ARMA_TIEMPO_PLANTILLA = _con_guardia(
    ARMA_PLANTILLA, *_rango("tiempo"))
LEE_TIEMPO_PLANTILLA = _con_guardia(
    LEE_TIMER_PLANTILLA, *_rango("tiempo"))
CIERRA_TIEMPO_PLANTILLA = _con_guardia(
    CIERRA_PLANTILLA, *_rango("tiempo"))
LEE_ARCHIVO_PLANTILLA = _con_guardia(
    LEE_PLANTILLA, *_rango("archivo_leer"))
LEE_EN_ARCHIVO_PLANTILLA = _con_guardia(
    LEE_EN_PLANTILLA, *_rango("archivo_leer"))
ESCRIBE_ARCHIVO_G_PLANTILLA = _con_guardia(
    ESCRIBE_ARCHIVO_PLANTILLA,
    *_rango("archivo_escribir"))
ESCRIBE_EN_ARCHIVO_PLANTILLA = _con_guardia(
    ESCRIBE_EN_PLANTILLA, *_rango("archivo_escribir"))
BUSCA_ARCHIVO_PLANTILLA = _con_guardia(
    BUSCA_PLANTILLA,
    *_rango("archivo_leer", "archivo_escribir"))
TAMANO_ARCHIVO_PLANTILLA = _con_guardia(
    TAMANO_PLANTILLA,
    *_rango("archivo_leer", "archivo_escribir"))
SINCRONIZA_ARCHIVO_PLANTILLA = _con_guardia(
    SINCRONIZA_PLANTILLA, *_rango("archivo_escribir"))
TRUNCA_ARCHIVO_PLANTILLA = _con_guardia(
    TRUNCA_PLANTILLA, *_rango("archivo_escribir"))
CANDADO_ARCHIVO_PLANTILLA = _con_guardia(
    CANDADO_PLANTILLA, *_rango("archivo_escribir"))
CIERRA_ARCHIVO_PLANTILLA = _con_guardia(
    CIERRA_PLANTILLA,
    *_rango("archivo_leer", "archivo_escribir"))
CIERRA_EXTERNA_PLANTILLA = _con_guardia(
    CIERRA_PLANTILLA, *_rango("externa"))
CIERRA_EXTERNA6_PLANTILLA = _con_guardia(
    CIERRA_PLANTILLA, *_rango("externa6"))


# EXTERNA v80: plantillas con constantes clavadas de la
# llave (destino/caducidad/id/huella entran como inmediatos
# del compilador, nunca de registros del programa). Marco
# de pila 8320 B: timespec 0, sockaddr/fd-lista 16,
# resultado/fd 32, buf 40, fd-conecta/largo 48, instante
# 56, lista de revocacion 64..8256, open_how 8256, ruta
# fija 8288. r8/r9/r10 van empujados por RED_PRE.
EXT_MARCO = 8320
EXT_HOW = 8256
EXT_RUTA = 8288
# Marcadores pa' que voidc-en-signos emita la misma
# plantilla parcheando inmediatos desde la llave del
# grafo que compila (hace_voidc los sustituye por e64/e32).
EXT_PH_DESTINO = 0xE17E000000000001
EXT_PH_CAD = 0xC0DEC0DE
EXT_PH_ID = 0x1D1D1D1D
EXT_PH_HUELLA = 0xB0B0B0B0B0B0B0B0
EXT6_PH_HI = 0xE176111111111111
EXT6_PH_LO = 0xE176222222222222
EXT6_PH_META_A = 0xE176333333333333
EXT6_PH_META_B = 0xE176444444444444
EXT6_PH_PUERTO = 0xE1765555

def _ext_q_rsp(a, off, valor):
    # mov qword [rsp+off], imm32 con signo
    a.e(b"\x48\xc7\x84\x24" + struct.pack("<i", off)
        + struct.pack("<i", valor))

def _ext_chequeo(a, caducidad, id_llave, pre):
    # Caducidad + revocacion antes de tocar la red.
    # Sale rax=0 ok, -1001 caducada, -1002 revocada o
    # -1003 sin lista legible/reloj (fail-closed: sin
    # lista no hay externa). Instante unix en [rsp+56].
    # La lista es el archivo fijo void-externa.revoca del
    # cwd, ids decimales separados por blanco, max 4096 B,
    # abierto con openat2 RESOLVE_BENEATH|NO_MAGICLINKS.
    _ext_q_rsp(a, 56, 0)
    a.e(b"\x31\xff\x48\x89\xe6")          # rdi=0 rsi=rsp
    a.e(b"\xb8\xe4\x00\x00\x00\x0f\x05")  # clock_gettime
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, pre + "_sin")
    a.e(b"\x48\x8b\x04\x24\x48\x89\x44\x24\x38")
    a.e(b"\xb9" + struct.pack("<I", caducidad))
    a.e(b"\x48\x39\xc8"); a.jcc(0x83, pre + "_cad")
    ruta = EXTERNA_LISTA.encode() + b"\0"
    ruta += b"\0" * (24 - len(ruta))
    for i in range(0, 24, 8):
        a.e(b"\x48\xb8" + ruta[i:i + 8])
        a.e(b"\x48\x89\x84\x24"
            + struct.pack("<i", EXT_RUTA + i))
    _ext_q_rsp(a, EXT_HOW, 0x80000)      # O_RDONLY|CLOEXEC
    _ext_q_rsp(a, EXT_HOW + 8, 0)
    _ext_q_rsp(a, EXT_HOW + 16, 0x0A)    # BENEATH|NO_MAGIC
    a.e(b"\xbf\x9c\xff\xff\xff")          # AT_FDCWD
    a.e(b"\x48\x8d\xb4\x24" + struct.pack("<i", EXT_RUTA))
    a.e(b"\x48\x8d\x94\x24" + struct.pack("<i", EXT_HOW))
    a.e(b"\x41\xba\x18\x00\x00\x00")      # r10=24
    a.e(b"\xb8\xb5\x01\x00\x00\x0f\x05")  # openat2
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, pre + "_sin")
    a.e(b"\x48\x89\x44\x24\x10")          # [rsp+16]=fd
    # total en r10: syscall pisa rcx y r11, r10 sobrevive.
    a.e(b"\x4d\x31\xd2")                   # r10=total
    a.label(pre + "_lee")
    a.e(b"\x49\x81\xfa\x01\x10\x00\x00")  # cmp r10,4097
    a.jcc(0x83, pre + "_cierra_sin")
    a.e(b"\x48\x8b\x7c\x24\x10")          # rdi=fd
    a.e(b"\x48\x8d\xb4\x24\x40\x00\x00\x00")
    a.e(b"\x4c\x01\xd6")                   # rsi+=r10
    a.e(b"\xba\x01\x10\x00\x00\x4c\x29\xd2")
    a.e(b"\x31\xc0\x0f\x05")               # read
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, pre + "_cierra_sin")
    a.jcc(0x84, pre + "_leido")
    a.e(b"\x49\x01\xc2"); a.jmp(pre + "_lee")
    a.label(pre + "_leido")
    a.e(b"\x49\x81\xfa\x00\x10\x00\x00")  # cmp r10,4096
    a.jcc(0x87, pre + "_cierra_sin")
    a.e(b"\x48\x8b\x7c\x24\x10\xb8\x03\x00\x00\x00\x0f\x05")
    a.e(b"\x4c\x8d\x84\x24\x40\x00\x00\x00")  # r8=buf
    a.e(b"\x4d\x89\xc1\x4d\x01\xd1")       # r9=r8+r10
    a.e(b"\x4d\x31\xd2\x4d\x31\xdb")       # r10=valor r11=en_num
    a.label(pre + "_parse")
    a.e(b"\x4d\x39\xc8"); a.jcc(0x83, pre + "_parse_fin")
    a.e(b"\x41\x0f\xb6\x00\x49\xff\xc0")  # al=[r8], r8++
    a.e(b"\x83\xf8\x30"); a.jcc(0x82, pre + "_sep")
    a.e(b"\x83\xf8\x39"); a.jcc(0x87, pre + "_sep")
    a.e(b"\x83\xe8\x30\x4d\x6b\xd2\x0a\x49\x01\xc2")
    a.e(b"\xb8\xff\xff\xff\xff\x49\x39\xc2")
    a.jcc(0x87, pre + "_sin")             # id sobre u32: mal
    a.e(b"\x41\xbb\x01\x00\x00\x00")
    a.jmp(pre + "_parse")
    a.label(pre + "_sep")
    for blanco in (32, 9, 10, 13):
        a.e(b"\x83\xf8" + bytes([blanco]))
        a.jcc(0x84, pre + "_blanco")
    a.jmp(pre + "_sin")                   # byte ajeno: mal
    a.label(pre + "_blanco")
    a.e(b"\x4d\x85\xdb"); a.jcc(0x84, pre + "_parse")
    a.e(b"\xb8" + struct.pack("<I", id_llave))
    a.e(b"\x49\x39\xc2"); a.jcc(0x84, pre + "_rev")
    a.e(b"\x4d\x31\xd2\x4d\x31\xdb")
    a.jmp(pre + "_parse")
    a.label(pre + "_parse_fin")
    a.e(b"\x4d\x85\xdb"); a.jcc(0x84, pre + "_ok")
    a.e(b"\xb8" + struct.pack("<I", id_llave))
    a.e(b"\x49\x39\xc2"); a.jcc(0x84, pre + "_rev")
    a.label(pre + "_ok")
    a.e(b"\x31\xc0"); a.jmp(pre + "_fin")
    a.label(pre + "_cad")
    a.e(b"\x48\xc7\xc0" + struct.pack("<i", EXTERNA_CADUCADA))
    a.jmp(pre + "_fin")
    a.label(pre + "_rev")
    a.e(b"\x48\xc7\xc0" + struct.pack("<i", EXTERNA_REVOCADA))
    a.jmp(pre + "_fin")
    a.label(pre + "_cierra_sin")
    a.e(b"\x48\x8b\x7c\x24\x10\xb8\x03\x00\x00\x00\x0f\x05")
    a.label(pre + "_sin")
    a.e(b"\x48\xc7\xc0" + struct.pack("<i", EXTERNA_SIN_LISTA))
    a.label(pre + "_fin")


def _ext_plazo_conecta(a, pre, emite_sockaddr):
    # v199 plazo externa/DNS: socket recien
    # creado en [rsp+48]. SO_RCVTIMEO y
    # SO_SNDTIMEO 1.5 s, connect no bloqueante
    # con poll 1500 ms y SO_ERROR, luego se
    # restaura bloqueante (los timeouts de IO
    # quedan). Plazo por operacion, no total:
    # goteo lento que resetea cada read puede
    # pasar de 1.5 s en total (residual). Sale
    # por pre_ok (fd en [rsp+48]) o pre_error
    # (resultado en [rsp+32], fd cerrado).
    # Scratch [rsp+64..96]: timeval/pollfd/
    # so_error/flags originales (lista ya leida).
    _ext_q_rsp(a, 64, 1)
    _ext_q_rsp(a, 72, 500000)
    for opt in (20, 21):               # RCV/SNDTIMEO
        a.e(b"\x48\x8b\x7c\x24\x30")   # rdi=fd
        a.e(b"\xbe\x01\x00\x00\x00")   # SOL_SOCKET
        a.e(b"\xba" + opt.to_bytes(4, "little"))
        a.e(b"\x4c\x8d\x54\x24\x40")   # r10=&timeval
        a.e(b"\x41\xb8\x10\x00\x00\x00")  # r8=16
        a.e(b"\xb8\x36\x00\x00\x00\x0f\x05")  # setsockopt 54
        a.e(b"\x48\x85\xc0"); a.jcc(0x88, pre + "_error")
    a.e(b"\x48\x8b\x7c\x24\x30")
    a.e(b"\xbe\x03\x00\x00\x00\x31\xd2")  # F_GETFL
    a.e(b"\xb8\x48\x00\x00\x00\x0f\x05")  # fcntl 72
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, pre + "_error")
    a.e(b"\x48\x89\x44\x24\x50")          # [80]=flags
    a.e(b"\x48\x89\xc2\x48\x81\xca\x00\x08\x00\x00")
    # rdx=flags|O_NONBLOCK
    a.e(b"\x48\x8b\x7c\x24\x30")
    a.e(b"\xbe\x04\x00\x00\x00")          # F_SETFL
    a.e(b"\xb8\x48\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, pre + "_error")
    emite_sockaddr(a)
    a.e(b"\xb8\x2a\x00\x00\x00\x0f\x05")  # connect 42
    a.e(b"\x48\x85\xc0"); a.jcc(0x89, pre + "_restaura")
    a.e(b"\x48\x83\xf8\x8d")              # -115 EINPROGRESS
    a.jcc(0x85, pre + "_error")
    a.label(pre + "_espera")
    # pollfd en [rsp+64]: fd, POLLOUT, 0
    a.e(b"\x48\x8b\x44\x24\x30")
    a.e(b"\x89\x44\x24\x40")
    a.e(b"\x66\xc7\x44\x24\x44\x04\x00")
    a.e(b"\x66\xc7\x44\x24\x46\x00\x00")
    a.e(b"\x48\x8d\x7c\x24\x40")          # rdi=&pollfd
    a.e(b"\xbe\x01\x00\x00\x00")          # nfds=1
    a.e(b"\xba\xdc\x05\x00\x00")          # 1500 ms
    a.e(b"\xb8\x07\x00\x00\x00\x0f\x05")  # poll 7
    a.e(b"\x48\x83\xf8\xfc")              # -4 EINTR reintenta
    a.jcc(0x84, pre + "_espera")
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, pre + "_error")
    a.jcc(0x85, pre + "_soerror")
    a.e(b"\x48\xc7\xc0\x92\xff\xff\xff")  # -110 ETIMEDOUT
    a.jmp(pre + "_error")
    a.label(pre + "_soerror")
    _ext_q_rsp(a, 72, 0)
    _ext_q_rsp(a, 80, 4)
    # Ojo: [80] era flags; se guarda antes.
    a.e(b"\x48\x8b\x7c\x24\x30")
    a.e(b"\xbe\x01\x00\x00\x00")
    a.e(b"\xba\x04\x00\x00\x00")          # SO_ERROR
    a.e(b"\x4c\x8d\x54\x24\x48")          # r10=&err [72]
    a.e(b"\x4c\x8d\x44\x24\x50")          # r8=&len [80]
    a.e(b"\xb8\x37\x00\x00\x00\x0f\x05")  # getsockopt 55
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, pre + "_error")
    a.e(b"\x8b\x44\x24\x48")              # eax=so_error
    a.e(b"\x85\xc0"); a.jcc(0x84, pre + "_restaura2")
    a.e(b"\xf7\xd8")                      # neg eax
    a.jmp(pre + "_error")
    a.label(pre + "_restaura")
    # connect inmediato ok: flags en [80]
    a.jmp(pre + "_restaura_flags")
    a.label(pre + "_restaura2")
    # flags originales se pisaron con len=4:
    # restaurar es quitar O_NONBLOCK de lo
    # que GETFL diga ahora.
    a.e(b"\x48\x8b\x7c\x24\x30")
    a.e(b"\xbe\x03\x00\x00\x00\x31\xd2")
    a.e(b"\xb8\x48\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, pre + "_error")
    a.e(b"\x48\x89\x44\x24\x50")
    a.label(pre + "_restaura_flags")
    a.e(b"\x48\x8b\x54\x24\x50")          # rdx=flags
    a.e(b"\x48\x81\xe2\xff\xf7\xff\xff")  # sin O_NONBLOCK
    a.e(b"\x48\x8b\x7c\x24\x30")
    a.e(b"\xbe\x04\x00\x00\x00")
    a.e(b"\xb8\x48\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, pre + "_error")
    a.jmp(pre + "_ok")
    a.label(pre + "_error")
    a.e(b"\x48\x89\x44\x24\x20")          # resultado
    a.e(b"\x48\x8b\x7c\x24\x30")
    a.e(b"\xb8\x03\x00\x00\x00\x0f\x05")  # close fd
    a.jmp(pre + "_recibo")

def plantilla_externa_conecta(destino, llave_b, huella):
    # Entra rdi=buf recibo 64 B, sale rax=fd o negativo
    # (-errno, -1001 caducada, -1002 revocada, -1003 sin
    # lista). Recibo u64x8: magia VOIDEXT1, destino,
    # caducidad|id<<32, huella, resultado, instante,
    # intencion=1 conecta, FNV-1a64 de los 56 B previos.
    # La plantilla lo escribe entero: intencion/destino
    # salen de la llave clavada, resultado del intento.
    a = Asm()
    a.e(b"\x48\x81\xec" + struct.pack("<i", EXT_MARCO))
    a.e(b"\x48\x89\x7c\x24\x28")          # [rsp+40]=buf
    _ext_q_rsp(a, 32, 0)
    a.e(b"\x48\x8b\x4c\x24\x28")          # rcx=buf
    for off, valor in ((0, EXTERNA_MAGIA), (8, destino),
                       (16, llave_b), (24, huella),
                       (32, 0), (40, 0), (48, 1), (56, 0)):
        a.e(b"\x48\xb8" + struct.pack("<Q", valor))
        if off:
            a.e(b"\x48\x89\x41" + bytes([off]))
        else:
            a.e(b"\x48\x89\x01")
    _ext_chequeo(a, llave_b & 0xFFFFFFFF, llave_b >> 32,
                 "extqc")
    a.e(b"\x48\x89\x44\x24\x20\x48\x85\xc0")
    a.jcc(0x85, "extc_recibo")
    _socket_tcp(a)
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "extc_guarda")
    a.e(b"\x48\x89\x44\x24\x30")          # [rsp+48]=fd
    def _sockaddr4(a):
        a.e(b"\x66\xc7\x44\x24\x10\x02\x00")  # AF_INET
        a.e(b"\x48\xb8" + struct.pack("<Q", destino))
        a.e(b"\x89\x44\x24\x14")              # ipv4
        a.e(b"\x48\xc1\xe8\x20\x66\xc1\xc0\x08")
        a.e(b"\x66\x89\x44\x24\x12")          # puerto red
        _ext_q_rsp(a, 24, 0)
        a.e(b"\x48\x8b\x7c\x24\x30\x48\x8d\x74\x24\x10")
        a.e(b"\xba\x10\x00\x00\x00")
    _ext_plazo_conecta(a, "extc", _sockaddr4)
    a.label("extc_ok")
    a.e(b"\x48\x8b\x44\x24\x30")          # rax=fd
    _fd_mueve(a, "externa")
    a.e(b"\x48\x89\x44\x24\x20")          # resultado=fd final
    a.jmp("extc_recibo")
    a.label("extc_guarda")
    a.e(b"\x48\x89\x44\x24\x20")
    a.label("extc_recibo")
    a.e(b"\x48\x8b\x4c\x24\x28")
    a.e(b"\x48\x8b\x44\x24\x20\x48\x89\x41\x20")
    a.e(b"\x48\x8b\x44\x24\x38\x48\x89\x41\x28")
    a.e(b"\x49\x89\xc8\xbe\x38\x00\x00\x00")
    a.e(b"\x48\xb8" + struct.pack("<Q", 14695981039346656037))
    a.e(b"\x48\xba" + struct.pack("<Q", 1099511628211))
    a.label("extc_fnv")
    a.e(b"\x45\x0f\xb6\x08\x4c\x31\xc8\x48\x0f\xaf\xc2")
    a.e(b"\x49\xff\xc0\xff\xce")
    a.jcc(0x85, "extc_fnv")
    a.e(b"\x48\x8b\x4c\x24\x28\x48\x89\x41\x38")
    a.e(b"\x48\x8b\x44\x24\x20")
    a.e(b"\x48\x81\xc4" + struct.pack("<i", EXT_MARCO))
    return a.done()

def plantilla_externa_io(sub, llave_b,
                         familia="externa"):
    # LEE/ESCRIBE con chequeo previo: caducada/revocada/
    # sin lista devuelve el codigo y no lee ni envia un
    # byte. Entra rdi=fd rsi=buf rdx=largo, sale rax.
    a = Asm()
    # v196: rango antes del chequeo de
    # revocacion: un fd de archivo/red da -9
    # y ni lee la lista; el fd externa
    # revocado sigue dando -1002/-1001.
    _fd_guardia(a, _rango(familia))
    a.e(b"\x48\x81\xec" + struct.pack("<i", EXT_MARCO))
    a.e(b"\x48\x89\x7c\x24\x20\x48\x89\x74\x24\x28")
    a.e(b"\x48\x89\x54\x24\x30")
    _ext_chequeo(a, llave_b & 0xFFFFFFFF, llave_b >> 32,
                 "extqi")
    a.e(b"\x48\x85\xc0"); a.jcc(0x85, "exti_fin")
    a.e(b"\x48\x8b\x7c\x24\x20\x48\x8b\x74\x24\x28")
    a.e(b"\x48\x8b\x54\x24\x30")
    a.e(LEE_PLANTILLA if sub == EXTERNA_SUB["LEE"]
        else ESCRIBE_PLANTILLA)
    a.label("exti_fin")
    a.e(b"\x48\x81\xc4" + struct.pack("<i", EXT_MARCO))
    a.label("fd_malo")
    return a.done()

def plantilla_externa6_conecta(hi, lo, meta_a, meta_b,
                               huella, puerto=None,
                               cad=None, id_llave=None):
    # puerto/cad/id explicitos solo pa' marcadores
    # de voidc-en-signos; en corrida salen de meta.
    if puerto is None:
        puerto = meta_a & 0xFFFF
    if cad is None:
        cad = meta_a >> 16
    if id_llave is None:
        id_llave = meta_b
    # Entra rdi=buf recibo 96 B, sale rax=fd o
    # negativo. Recibo u64x12: magia VOIDEXT2, hi,
    # lo, meta_a (puerto|caducidad<<16), meta_b
    # (id), huella, resultado, instante,
    # intencion=1, familia=10, 0, FNV-1a64 de los
    # 88 B previos. sockaddr_in6 de 28 B en
    # [rsp+64] (la lista ya se leyo): familia 10,
    # puerto de red, flowinfo 0, direccion de los
    # inmediatos hi/lo con bswap (hi/lo van en
    # big-endian como enteros), scope 0.
    a = Asm()
    a.e(b"\x48\x81\xec" + struct.pack("<i", EXT_MARCO))
    a.e(b"\x48\x89\x7c\x24\x28")          # [rsp+40]=buf
    _ext_q_rsp(a, 32, 0)
    a.e(b"\x48\x8b\x4c\x24\x28")          # rcx=buf
    for off, valor in ((0, EXTERNA6_MAGIA), (8, hi),
                       (16, lo), (24, meta_a),
                       (32, meta_b), (40, huella),
                       (48, 0), (56, 0), (64, 1),
                       (72, 10), (80, 0), (88, 0)):
        a.e(b"\x48\xb8" + struct.pack("<Q", valor))
        if off:
            a.e(b"\x48\x89\x41" + bytes([off]))
        else:
            a.e(b"\x48\x89\x01")
    _ext_chequeo(a, cad, id_llave, "ext6qc")
    a.e(b"\x48\x89\x44\x24\x20\x48\x85\xc0")
    a.jcc(0x85, "ext6c_recibo")
    # socket(AF_INET6=10, SOCK_STREAM, 0)
    a.e(b"\xbf\x0a\x00\x00\x00\xbe\x01\x00\x00\x00\x31\xd2")
    a.e(b"\xb8\x29\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x85\xc0"); a.jcc(0x88, "ext6c_guarda")
    a.e(b"\x48\x89\x44\x24\x30")          # [rsp+48]=fd
    def _sockaddr6(a):
        a.e(b"\x66\xc7\x84\x24\x40\x00\x00\x00\x0a\x00")
        a.e(b"\xb8" + struct.pack("<I", puerto))
        a.e(b"\x66\xc1\xc0\x08\x66\x89\x84\x24\x42\x00\x00\x00")
        _ext_q_rsp(a, 68, 0)
        a.e(b"\x48\xb8" + struct.pack("<Q", hi))
        a.e(b"\x48\x0f\xc8")
        a.e(b"\x48\x89\x84\x24\x48\x00\x00\x00")
        a.e(b"\x48\xb8" + struct.pack("<Q", lo))
        a.e(b"\x48\x0f\xc8")
        a.e(b"\x48\x89\x84\x24\x50\x00\x00\x00")
        _ext_q_rsp(a, 88, 0)
        a.e(b"\x48\x8b\x7c\x24\x30")
        a.e(b"\x48\x8d\xb4\x24\x40\x00\x00\x00")
        a.e(b"\xba\x1c\x00\x00\x00")
    _ext_plazo_conecta(a, "ext6c", _sockaddr6)
    a.label("ext6c_ok")
    a.e(b"\x48\x8b\x44\x24\x30")
    _fd_mueve(a, "externa6")
    a.e(b"\x48\x89\x44\x24\x20")
    a.jmp("ext6c_recibo")
    a.label("ext6c_guarda")
    a.e(b"\x48\x89\x44\x24\x20")
    a.label("ext6c_recibo")
    a.e(b"\x48\x8b\x4c\x24\x28")
    a.e(b"\x48\x8b\x44\x24\x20\x48\x89\x41\x30")
    a.e(b"\x48\x8b\x44\x24\x38\x48\x89\x41\x38")
    a.e(b"\x49\x89\xc8\xbe\x58\x00\x00\x00")
    a.e(b"\x48\xb8" + struct.pack("<Q", 14695981039346656037))
    a.e(b"\x48\xba" + struct.pack("<Q", 1099511628211))
    a.label("ext6c_fnv")
    a.e(b"\x45\x0f\xb6\x08\x4c\x31\xc8\x48\x0f\xaf\xc2")
    a.e(b"\x49\xff\xc0\xff\xce")
    a.jcc(0x85, "ext6c_fnv")
    a.e(b"\x48\x8b\x4c\x24\x28\x48\x89\x41\x58")
    a.e(b"\x48\x8b\x44\x24\x20")
    a.e(b"\x48\x81\xc4" + struct.pack("<i", EXT_MARCO))
    return a.done()

def plantilla_externa6_io(sub, meta_a, meta_b):
    # Como plantilla_externa_io: chequeo previo con
    # caducidad/id de la llave6, sin byte si falla.
    return plantilla_externa_io(
        sub, (meta_a >> 16) | (meta_b << 32),
        familia="externa6")

def codegen_general(nodes):
    a = Asm()
    # rbp = argv[1] si existe, si no 0. rsp intacto: call/ret viven.
    a.e(b"\x48\x83\x3c\x24\x02"); a.jcc_corto(0x82, "sin_arg")
    a.e(b"\x48\x8b\x6c\x24\x10"); a.jmp_corto("con_arg")
    a.label("sin_arg"); a.e(b"\x48\x31\xed")
    a.label("con_arg")
    for i in range(8):  # registros void nacen en cero, determinista
        c, e = VREG[i]
        a.e(_rex(e, e) + bytes([0x31, 0xC0 | (c << 3) | c]))
    hay_alloc = any(o == OPS["ALLOC"] for o, _, _ in nodes)
    if hay_alloc:
        # v188: pagina contador de arena (mmap 4096, no cuenta en
        # ARENA_TOTAL); [rbp]=usado, [rbp+8]=argv[1]. Compartida
        # por hilos (clone VM), suma con lock xadd en ALLOC.
        a.e(b"\x41\x50\x41\x51\x41\x52")      # push r8,r9,r10
        a.e(b"\x31\xff\xbe\x00\x10\x00\x00")  # rdi=0 rsi=4096
        a.e(b"\xba\x03\x00\x00\x00")          # rdx=RW
        a.e(b"\x41\xba\x22\x00\x00\x00")      # r10=PRIVATE|ANON
        a.e(b"\x49\xc7\xc0\xff\xff\xff\xff\x45\x31\xc9")
        a.e(b"\xb8\x09\x00\x00\x00\x0f\x05")  # mmap
        a.e(b"\x41\x5a\x41\x59\x41\x58")      # pop r10,r9,r8
        a.e(b"\x48\x3d\x01\xf0\xff\xff")      # cmp rax,-4095
        a.jcc(0x83, "error255")               # jae: sin pagina
        a.e(b"\x48\x89\x68\x08")              # [rax+8]=rbp argv
        a.e(b"\x48\x89\xc5")                  # rbp=contador
    cuerpo = nodes[1:-1]
    live_out = _live_out(cuerpo)
    label_idx = {x: i for i, (op, x, y) in enumerate(cuerpo)
                 if op == OPS["LABEL"]}
    # Etiquetas con salto hacia atras: cabeza de loop, se alinean a 16
    # (la cabecera ELF mide 120; el relleno cae antes de la etiqueta y
    # los saltos aterrizan ya alineados, como hace gcc con su loop).
    cabezas = set()
    for i, (op, x, y) in enumerate(cuerpo):
        destino = y if op in SALTO_REG else x
        if (op in SALTO or op in SALTO_REG) and op != OPS["CALL"] \
                and label_idx.get(destino, i) < i:
            cabezas.add(destino)
    puro = {OPS[k] for k in ("CONST", "MOV", "LOAD8", "LOAD64",
                             "LOAD8X", "LOAD64X", "ALLOC", "POP",
                             "READFILE")}
    decl = {OPS[k] for k in ("ARENA", "PRESUPUESTO_MS", "REGISTRO",
                             "SIN_DISCO", "SIN_RED_ENVIAR",
                             "LLAVE_DISCO_LEER", "LLAVE_DISCO_ESCRIBIR",
                             "HUMANO_APRUEBA", "LLAVE_HILO", "LLAVE_RED",
                             "LLAVE_TIEMPO", "LLAVE_ARCHIVO_LEER",
                             "LLAVE_ARCHIVO_ESCRIBIR",
                             "LLAVE_EXTERNA", "LLAVE_AZAR",
                             "SIN_AZAR", "LLAVE_EXTERNA6",
                             "LLAVE_EXTERNA6B",
                             "LLAVE_RED6")}
    def imm32(v):
        if v < 0x80000000: return v
        if v >= (1 << 64) - 0x80000000: return v - (1 << 64)
        return None
    # LICM: constantes grandes de un loop se cargan una vez antes de su
    # cabeza en registros del compilador que el loop no pisa (r11, rsi,
    # rdi; el resto del codegen general usa rax/rcx/rdx), en vez de un
    # movabs por vuelta. Solo loops sin call/syscall/salida dentro, sin
    # saltos desde fuera a ninguna etiqueta del loop (la unica entrada
    # es caer por la cabeza, tras la carga) y sin solapar otro loop
    # aceptado. Maximo 3 constantes distintas; si no, no se hoistea.
    hoist_en, hoist_uso = {}, {}
    pisadores = {OPS[k] for k in ("CALL", "RET", "PRINT", "EXIT",
                                  "ALLOC", "READFILE", "WRITEFILE",
                                  "HILO", "RED", "TIEMPO",
                                  "ARCHIVO", "EXTERNA",
                                  "AZAR", "EXTERNA6",
                                  "RED6")}  # syscall
    loops = []
    for i, (op, x, y) in enumerate(cuerpo):
        destino = y if op in SALTO_REG else x
        if (op in SALTO or op in SALTO_REG) and op != OPS["CALL"] \
                and label_idx.get(destino, i) < i:
            loops.append((label_idx[destino], i))
    aceptados = []
    for ini, fin in sorted(loops, key=lambda t: t[1] - t[0], reverse=True):
        if any(not (fin < a2 or ini > b2) for a2, b2 in aceptados):
            continue
        if any(op in pisadores for op, x, y in cuerpo[ini:fin + 1]):
            continue
        if any(((op in SALTO or op in SALTO_REG)
                and ini <= label_idx[y if op in SALTO_REG else x] <= fin
                or (op == OPS["HILO"]
                    and (y & 15) == HILO_SUB["LANZA"]
                    and ini <= label_idx[y >> 4] <= fin))
               and not ini <= j <= fin
               for j, (op, x, y) in enumerate(cuerpo)):
            continue  # entrada de hilo dentro del loop: no hoistea
        valores, uso = {}, {}
        for j in range(ini, fin):
            op, x, y = cuerpo[j]
            op2, x2, y2 = cuerpo[j + 1]
            if op != OPS["CONST"] or y2 != x or x2 == x \
                    or (live_out[j + 1] >> x) & 1:
                continue
            if op2 in (OPS["ADD"], OPS["SUB"], OPS["AND"], OPS["OR"],
                       OPS["XOR"], OPS["CMP"], OPS["MUL"]) \
                    and imm32(y) is None:
                valor = y
            elif op2 == OPS["MOV"] and (1 << 32) <= y \
                    < (1 << 64) - 0x80000000:
                valor = y
            elif op2 in (OPS["DIV"], OPS["MOD"]) and y > 1 \
                    and y & (y - 1):
                magia = _magia_div(y)
                if magia is None or magia[0] < (1 << 32) \
                        or magia[0] >= (1 << 64) - 0x80000000:
                    continue  # magia de carga corta, no vale registro
                valor = magia[0]
            else:
                continue
            if valor not in valores:
                if len(valores) >= 3:
                    valores = None; break
                valores[valor] = [(3, 1), (6, 0), (7, 0)][len(valores)]
            uso[j] = valores[valor]
        if valores:
            aceptados.append((ini, fin))
            hoist_en[ini] = [(reg, valor) for valor, reg in valores.items()]
            hoist_uso.update(uso)
    def banderas_muertas(desde):
        # True si ningun salto condicional puede leer las banderas que
        # habia antes de `desde`: un nodo que las pone/pisa llega antes
        # que un consumidor, etiqueta o salto a ciegas.
        ponen = {OPS[k] for k in ("ADD", "SUB", "MUL", "DIV", "MOD",
                                  "AND", "OR", "XOR", "SHL", "SHR",
                                  "CMP", "PRINT", "ALLOC", "READFILE",
                                  "WRITEFILE", "EXIT", "JZ", "JNZ",
                                  "HILO", "ANCHO", "RED", "TIEMPO",
                                  "ARCHIVO", "EXTERNA",
                                  "AZAR", "EXTERNA6",
                                  "RED6")}
        for op, x, y in cuerpo[desde:]:
            if op in ponen:
                return True
            if op in SALTO or op in (OPS["LABEL"], OPS["RET"]):
                return False
        return True
    # If-conversion: CMP + salto condicional sobre un bloque corto de
    # ADD/MOV hasta su etiqueta se emite sin salto, con lea+cmov por
    # operacion (lea no toca las banderas del CMP, cmov decide). Un
    # salto impredecible por vuelta cuesta mas que las instrucciones
    # extra; es la transformacion que gcc no hizo en el IAM de prueba.
    # Solo si las banderas tras la etiqueta estan muertas (el bloque
    # original las dejaba del ultimo ADD) y la etiqueta no es cabeza
    # de loop (su relleno de alineado caeria en cada vuelta).
    ifconv = {}
    jcc_ops = {OPS[k] for k in ("JEQ", "JNE", "JB", "JAE", "JL", "JGE")}
    j = 0
    while j < len(cuerpo):
        op, x, y = cuerpo[j]
        if op == OPS["CMP"]:
            cmp_info, k = ("reg", x, y), j + 1
        elif op == OPS["CONST"] and j + 1 < len(cuerpo) \
                and cuerpo[j + 1][0] == OPS["CMP"] \
                and cuerpo[j + 1][2] == x and cuerpo[j + 1][1] != x \
                and not (live_out[j + 1] >> x) & 1:
            if j in hoist_uso:
                cmp_info = ("hoist", cuerpo[j + 1][1], hoist_uso[j])
            elif imm32(y) is not None:
                cmp_info = ("imm", cuerpo[j + 1][1], y)
            else:
                j += 1; continue
            k = j + 2
        else:
            j += 1; continue
        if k >= len(cuerpo) or cuerpo[k][0] not in jcc_ops \
                or cuerpo[k][1] in cabezas:
            j += 1; continue
        etiqueta, bloque, m = cuerpo[k][1], [], k + 1
        while m < len(cuerpo) and cuerpo[m][0] != OPS["LABEL"] \
                and len(bloque) <= 3:
            opb, xb, yb = cuerpo[m]
            if opb == OPS["ADD"]:
                bloque.append(("add_reg", xb, yb)); m += 1
            elif opb == OPS["MOV"] and xb != yb:
                bloque.append(("mov", xb, yb)); m += 1
            elif opb == OPS["CONST"] and m + 1 < len(cuerpo) \
                    and cuerpo[m + 1][0] in (OPS["ADD"], OPS["SUB"]) \
                    and cuerpo[m + 1][2] == xb \
                    and cuerpo[m + 1][1] != xb \
                    and not (live_out[m + 1] >> xb) & 1 \
                    and imm32(yb) is not None:
                disp = imm32(yb) if cuerpo[m + 1][0] == OPS["ADD"] \
                    else -imm32(yb)
                if not -(1 << 31) <= disp < (1 << 31):
                    break
                bloque.append(("add_imm", cuerpo[m + 1][1], disp)); m += 2
            else:
                break
        if bloque and len(bloque) <= 3 and m < len(cuerpo) \
                and cuerpo[m][0] == OPS["LABEL"] \
                and cuerpo[m][1] == etiqueta \
                and banderas_muertas(m + 1):
            ifconv[j] = (m, cmp_info, cuerpo[k][0], bloque)
            j = m + 1
        else:
            j += 1
    def mov_const(reg, v):
        # Carga constante en registro (void o del compilador) sin tocar
        # banderas: imm32 cero-extendido, imm32 con signo o movabs.
        c, e = reg
        if v < (1 << 32):
            a.e((bytes([0x40 | e]) if e else b"") +
                bytes([0xB8 + c]) + struct.pack("<I", v))
        elif v >= (1 << 64) - 0x80000000:
            a.e(_rex(0, e) + bytes([0xC7, 0xC0 | c]) +
                struct.pack("<i", v - (1 << 64)))
        else:
            a.e(_rex(0, e) + bytes([0xB8 + c]) + struct.pack("<Q", v))
    def alu_imm(ext, dst, v):
        # ADD/OR/AND/SUB/XOR/CMP dst, imm con signo: imm8 si cabe (el
        # inc de gcc es add imm8; inc/dec deja CF viejo y no ahorra uop).
        c, e = VREG[dst]
        if -128 <= v <= 127:
            a.e(_rex(0, e) + bytes([0x83, 0xC0 | (ext << 3) | c, v & 0xFF]))
        else:
            a.e(_rex(0, e) + bytes([0x81, 0xC0 | (ext << 3) | c]) +
                struct.pack("<i", v))
    def salto(cc, etiqueta, idx):
        # cc None = jmp; si no, 0x8x de jcc rel32. Corto rel8 si el
        # destino ya se emitio y cabe, o si la cota de bytes de los
        # nodos intermedios (+ alineado de cabeza) garantiza que cabe.
        nombre = f"L{etiqueta}"
        corto = False
        if nombre in a.labels:
            corto = -128 <= a.labels[nombre] - (len(a.buf) + 2) <= 127
        elif label_idx.get(etiqueta, idx) > idx:
            destino = label_idx[etiqueta]
            cota = 0
            for j in range(idx + 1, destino):
                cota += _max_bytes(cuerpo[j][0])
                if cuerpo[j][0] == OPS["LABEL"]:
                    if cuerpo[j][1] in cabezas:
                        cota += 15
                    if j in hoist_en:
                        cota += 30
            if etiqueta in cabezas:
                cota += 15
            if destino in hoist_en:
                cota += 30
            corto = cota + 2 <= 127
        if corto and cc is None:
            a.jmp_corto(nombre)
        elif corto:
            a.jcc_corto(cc, nombre)
        elif cc is None:
            a.jmp(nombre)
        else:
            a.jcc(cc, nombre)
    def lea_rr(dst, base, index):
        # dst registro void o tupla del compilador (rax en if-conversion)
        dc, de = dst if isinstance(dst, tuple) else VREG[dst]
        bc, be = VREG[base]; ic, ie = VREG[index]
        rex = 0x48 | (de << 2) | (ie << 1) | be
        mod = 0x40 if bc == 5 else 0x00  # r13 base exige disp8=0
        a.e(bytes([rex, 0x8D, mod | (dc << 3) | 4, (ic << 3) | bc]))
        if bc == 5: a.e(b"\x00")
    def lea_disp(dst, base, disp):
        dc, de = dst if isinstance(dst, tuple) else VREG[dst]
        bc, be = VREG[base]
        if disp == 0 and bc != 5:
            mod = 0x00
        elif -128 <= disp <= 127:
            mod = 0x40
        else:
            mod = 0x80
        rm = 4 if bc == 4 else bc  # r12 base exige SIB sin indice
        a.e(bytes([0x48 | (de << 2) | be, 0x8D, mod | (dc << 3) | rm]))
        if bc == 4: a.e(b"\x24")
        if mod == 0x40: a.e(bytes([disp & 0xFF]))
        elif mod == 0x80: a.e(struct.pack("<i", disp))
    def alu_reg(opcode, dst, reg):
        # ADD/SUB/AND/OR/XOR/CMP/MUL dst void contra registro del
        # compilador (constante hoisteada de un loop).
        dc, de = VREG[dst]; sc, se = reg
        if opcode == 0x0FAF:  # imul dst, reg
            a.e(bytes([0x48 | (de << 2) | se, 0x0F, 0xAF,
                       0xC0 | (dc << 3) | sc]))
        else:
            a.e(bytes([0x48 | (se << 2) | de, opcode,
                       0xC0 | (sc << 3) | dc]))
    def cmov(cc, dst, src):
        # cmov<cc> dst void, src (tupla); cc en forma 0x8x de jcc.
        dc, de = VREG[dst]; sc, se = src
        a.e(bytes([0x48 | (de << 2) | se, 0x0F, cc - 0x40,
                   0xC0 | (dc << 3) | sc]))
    def divmod_const(dst, src, d, es_mod, reg_magia=None):
        # dst = src / d o src % d, d>=1 constante, sin div. Pisa solo
        # rax/rcx/rdx del compilador; src y dst pueden ser el mismo.
        # reg_magia: magia ya cargada fuera del loop por LICM.
        if d == 1:
            if es_mod:
                c, e = VREG[dst]
                a.e(_rex(e, e) + bytes([0x31, 0xC0 | (c << 3) | c]))
            elif dst != src:
                _mov_rr(a, VREG[dst], VREG[src])
            return
        if d & (d - 1) == 0:  # potencia de dos: shift o mascara
            k = d.bit_length() - 1
            if dst != src:
                _mov_rr(a, VREG[dst], VREG[src])
            c, e = VREG[dst]
            if not es_mod:
                a.e(_rex(0, e) + bytes([0xC1, 0xC0 | (5 << 3) | c, k]))
            elif k <= 31:
                alu_imm(4, dst, d - 1)
            elif k == 32:  # cero-extender la mitad baja: mov dst32,dst32
                a.e((bytes([0x40 | (e << 2) | e]) if e else b"") +
                    bytes([0x89, 0xC0 | (c << 3) | c]))
            else:
                a.e(_rex(0, e) + bytes([0xC1, 0xC0 | (4 << 3) | c, 64 - k]))
                a.e(_rex(0, e) + bytes([0xC1, 0xC0 | (5 << 3) | c, 64 - k]))
            return
        magia = _magia_div(d)
        if magia is None:  # no deberia pasar; div de respaldo exacto
            mov_const((1, 0), d)
            _mov_rr(a, 0, VREG[src]); a.e(b"\x31\xd2\x48\xf7\xf1")
            _mov_rr(a, VREG[dst], 2 if es_mod else 0)
            return
        m, s, con_suma = magia
        _mov_rr(a, 0, VREG[src])          # rax = n
        if reg_magia is not None:
            c, e = reg_magia
            a.e(bytes([0x48 | e, 0xF7, 0xE0 | c]))  # mul reg, rdx=mulhi
        else:
            mov_const((1, 0), m)          # rcx = magia
            a.e(b"\x48\xf7\xe1")          # mul rcx, rdx = mulhi
        if con_suma:
            _mov_rr(a, 0, VREG[src])      # rax = n
            a.e(b"\x48\x29\xd0")          # sub rax, rdx
            a.e(b"\x48\xd1\xe8")          # shr rax, 1
            a.e(b"\x48\x01\xc2")          # add rdx, rax
            if s > 1:
                a.e(bytes([0x48, 0xC1, 0xEA, s - 1]))  # shr rdx, s-1
        elif s:
            a.e(bytes([0x48, 0xC1, 0xEA, s]))          # shr rdx, s
        if not es_mod:
            _mov_rr(a, VREG[dst], 2)      # dst = q
            return
        if d < 0x80000000:
            a.e(b"\x48\x69\xc2" + struct.pack("<i", d))  # imul rax,rdx,d
        else:
            mov_const((1, 0), d)
            a.e(b"\x48\x89\xd0\x48\x0f\xaf\xc1")  # mov rax,rdx; imul rax,rcx
        if dst != src:
            _mov_rr(a, VREG[dst], VREG[src])
        c, e = VREG[dst]
        a.e(_rex(0, e) + bytes([0x29, 0xC0 | c]))  # sub dst, rax
    i = 0
    while i < len(cuerpo):
        idx = i
        op, x, y = cuerpo[i]; i += 1
        if idx in ifconv:
            fin, cmp_info, cc_op, bloque = ifconv[idx]
            if cmp_info[0] == "reg":
                _alu_rr(a, 0x39, cmp_info[1], cmp_info[2])
            elif cmp_info[0] == "hoist":
                alu_reg(0x39, cmp_info[1], cmp_info[2])
            elif cmp_info[2] == 0:
                c, e = VREG[cmp_info[1]]
                a.e(_rex(e, e) + bytes([0x85, 0xC0 | (c << 3) | c]))
            else:
                alu_imm(7, cmp_info[1], imm32(cmp_info[2]))
            # condicion de ejecutar el bloque: la contraria del salto
            cc = {OPS["JEQ"]: 0x84, OPS["JNE"]: 0x85, OPS["JB"]: 0x82,
                  OPS["JAE"]: 0x83, OPS["JL"]: 0x8C,
                  OPS["JGE"]: 0x8D}[cc_op] ^ 1
            for tipo, dst, src in bloque:
                if tipo == "mov":
                    cmov(cc, dst, VREG[src])
                elif tipo == "add_reg":
                    lea_rr((0, 0), dst, src); cmov(cc, dst, (0, 0))
                else:
                    lea_disp((0, 0), dst, src); cmov(cc, dst, (0, 0))
            i = fin  # la etiqueta se emite en la siguiente vuelta
            continue
        if op in decl:
            continue  # declaracion de llave/presupuesto, ya verificada
        elif op == OPS["LABEL"]:
            for reg, valor in hoist_en.get(idx, ()):
                mov_const(reg, valor)  # LICM: una vez, antes del loop
            if x in cabezas:
                pad = (16 - (len(a.buf) + 120) % 16) % 16
                a.e(b"\x90" * pad)
            a.label(f"L{x}")
        elif op in (OPS["CONST"], OPS["MOV"]) and i < len(cuerpo) \
                and cuerpo[i][0] in puro and cuerpo[i][1] == x \
                and not (cuerpo[i][0] in (OPS["MOV"], OPS["LOAD8"],
                                          OPS["LOAD64"], OPS["ALLOC"])
                         and cuerpo[i][2] == x) \
                and not (cuerpo[i][0] in (OPS["LOAD8X"], OPS["LOAD64X"])
                         and x in unpack_x(cuerpo[i][2])[:2]):
            # Escritura muerta: el siguiente nodo pisa x sin leerlo
            # (ojo: LOAD/MOV/ALLOC x,x si leen x como fuente).
            continue
        elif op == OPS["CONST"] and i < len(cuerpo) \
                and not (live_out[i] >> x) & 1:
            # Fusion de constante: el registro muere tras el uso, la
            # constante entra como inmediata o magia, sin materializar.
            op2, x2, y2 = cuerpo[i]
            v = imm32(y)
            if idx in hoist_uso and y2 == x and x2 != x and op2 in (
                    OPS["ADD"], OPS["SUB"], OPS["AND"], OPS["OR"],
                    OPS["XOR"], OPS["CMP"], OPS["MUL"]):
                alu_reg({OPS["ADD"]: 0x01, OPS["SUB"]: 0x29,
                         OPS["AND"]: 0x21, OPS["OR"]: 0x09,
                         OPS["XOR"]: 0x31, OPS["CMP"]: 0x39,
                         OPS["MUL"]: 0x0FAF}[op2], x2, hoist_uso[idx])
                i += 1
            elif op2 == OPS["MOV"] and y2 == x and x2 != x:
                if idx in hoist_uso:
                    _mov_rr(a, VREG[x2], hoist_uso[idx])
                else:
                    mov_const(VREG[x2], y)
                i += 1
            elif y2 == x and x2 != x and op2 in (
                    OPS["ADD"], OPS["SUB"], OPS["AND"], OPS["OR"],
                    OPS["XOR"], OPS["CMP"]) and v is not None:
                if op2 == OPS["CMP"] and y == 0:
                    c, e = VREG[x2]  # test: mismas banderas de salto que cmp 0
                    a.e(_rex(e, e) + bytes([0x85, 0xC0 | (c << 3) | c]))
                else:
                    alu_imm({OPS["ADD"]: 0, OPS["OR"]: 1, OPS["AND"]: 4,
                             OPS["SUB"]: 5, OPS["XOR"]: 6,
                             OPS["CMP"]: 7}[op2], x2, v)
                i += 1
            elif y2 == x and x2 != x and op2 == OPS["MUL"] and v is not None:
                c, e = VREG[x2]
                if -128 <= v <= 127:
                    a.e(_rex(e, e) + bytes([0x6B, 0xC0 | (c << 3) | c,
                                            v & 0xFF]))
                else:
                    a.e(_rex(e, e) + b"\x69" +
                        bytes([0xC0 | (c << 3) | c]) + struct.pack("<i", v))
                i += 1
            elif y2 == x and x2 != x and op2 in (OPS["SHL"], OPS["SHR"]) \
                    and y < 64:
                if y:  # shift 0 no hace nada y no toca banderas
                    c, e = VREG[x2]
                    ext = 4 if op2 == OPS["SHL"] else 5
                    a.e(_rex(0, e) + bytes([0xC1, 0xC0 | (ext << 3) | c, y]))
                i += 1
            elif y2 == x and x2 != x and op2 in (OPS["DIV"], OPS["MOD"]) \
                    and y >= 1:
                divmod_const(x2, x2, y, op2 == OPS["MOD"],
                             hoist_uso.get(idx)); i += 1
            elif op2 in SALTO_REG and x2 == x \
                    and banderas_muertas(i + 1) \
                    and banderas_muertas(label_idx[y2]):
                # Salto sobre constante conocida; sin el test solo si
                # nadie lee esas banderas en ninguna de las dos rutas.
                if (y == 0) == (op2 == OPS["JZ"]):
                    salto(None, y2, i)
                i += 1
            elif y == 0 and banderas_muertas(i):
                c, e = VREG[x]  # xor x,x en vez de mov x,0
                a.e(_rex(e, e) + bytes([0x31, 0xC0 | (c << 3) | c]))
            else:
                mov_const(VREG[x], y)
        elif op == OPS["CONST"]:
            if y == 0 and banderas_muertas(i):
                c, e = VREG[x]
                a.e(_rex(e, e) + bytes([0x31, 0xC0 | (c << 3) | c]))
            else:
                mov_const(VREG[x], y)
        elif op == OPS["MOV"]:
            if x == y:
                continue
            hecho = False
            if i < len(cuerpo):
                op2, x2, y2 = cuerpo[i]
                if op2 == OPS["ADD"] and x2 == x \
                        and banderas_muertas(i + 1):
                    # MOV x,y; ADD x,z -> lea x,[y+z] (z==x vale y tras
                    # el mov). Lea no pone banderas: solo si estan muertas.
                    lea_rr(x, y, y if y2 == x else y2)
                    i += 1; hecho = True
                elif op2 in (OPS["DIV"], OPS["MOD"]) and x2 == x and y2 != x:
                    _mov_rr(a, 0, VREG[y])  # rax = fuente, sin pasar por x
                    a.e(b"\x31\xd2")
                    sc, se = VREG[y2]
                    a.e(_rex(0, se) + bytes([0xF7, 0xC0 | (6 << 3) | sc]))
                    _mov_rr(a, VREG[x], 0 if op2 == OPS["DIV"] else 2)
                    i += 1; hecho = True
                elif op2 == OPS["CMP"] and x2 == x \
                        and not (live_out[i] >> x) & 1:
                    _alu_rr(a, 0x39, y, y if y2 == x else y2)
                    i += 1; hecho = True
                elif op2 == OPS["CONST"] and i + 1 < len(cuerpo):
                    # Triple MOV x,y; CONST s,K; OP x,s con s muerto:
                    # la fuente es y directo, sin materializar x ni s.
                    s, k = x2, y2
                    op3, x3, y3 = cuerpo[i + 1]
                    if y3 == s and x3 == x and s != x \
                            and not (live_out[i + 1] >> s) & 1:
                        v = imm32(k)
                        if op3 in (OPS["DIV"], OPS["MOD"]) and k >= 1:
                            divmod_const(x, y, k, op3 == OPS["MOD"],
                                         hoist_uso.get(idx + 1))
                            i += 2; hecho = True
                        elif idx + 1 in hoist_uso and op3 in (
                                OPS["ADD"], OPS["SUB"], OPS["AND"],
                                OPS["OR"], OPS["XOR"], OPS["MUL"]):
                            _mov_rr(a, VREG[x], VREG[y])
                            alu_reg({OPS["ADD"]: 0x01, OPS["SUB"]: 0x29,
                                     OPS["AND"]: 0x21, OPS["OR"]: 0x09,
                                     OPS["XOR"]: 0x31,
                                     OPS["MUL"]: 0x0FAF}[op3],
                                    x, hoist_uso[idx + 1])
                            i += 2; hecho = True
                        elif idx + 1 in hoist_uso \
                                and op3 == OPS["CMP"] \
                                and not (live_out[i + 1] >> x) & 1:
                            alu_reg(0x39, y, hoist_uso[idx + 1])
                            i += 2; hecho = True
                        elif op3 == OPS["ADD"] and v is not None \
                                and banderas_muertas(i + 2):
                            lea_disp(x, y, v); i += 2; hecho = True
                        elif op3 == OPS["CMP"] and v is not None \
                                and not (live_out[i + 1] >> x) & 1:
                            if k == 0:
                                c, e = VREG[y]
                                a.e(_rex(e, e) +
                                    bytes([0x85, 0xC0 | (c << 3) | c]))
                            else:
                                alu_imm(7, y, v)
                            i += 2; hecho = True
            if not hecho:
                _mov_rr(a, VREG[x], VREG[y])
        elif op in (OPS["ADD"], OPS["SUB"], OPS["AND"], OPS["OR"],
                    OPS["XOR"], OPS["CMP"]):
            _alu_rr(a, {OPS["ADD"]: 0x01, OPS["SUB"]: 0x29, OPS["AND"]: 0x21,
                        OPS["OR"]: 0x09, OPS["XOR"]: 0x31,
                        OPS["CMP"]: 0x39}[op], x, y)
        elif op == OPS["MUL"]:
            dc, de = VREG[x]; sc, se = VREG[y]
            a.e(_rex(de, se) + b"\x0f\xaf" + bytes([0xC0 | (dc << 3) | sc]))
        elif op in (OPS["DIV"], OPS["MOD"]):
            _mov_rr(a, 0, VREG[x])               # rax = dst
            a.e(b"\x31\xd2")                     # xor edx,edx
            sc, se = VREG[y]
            a.e(_rex(0, se) + bytes([0xF7, 0xC0 | (6 << 3) | sc]))
            _mov_rr(a, VREG[x], 0 if op == OPS["DIV"] else 2)
        elif op in (OPS["SHL"], OPS["SHR"]):
            _mov_rr(a, 1, VREG[y])               # rcx = cuenta
            dc, de = VREG[x]
            a.e(_rex(0, de) + bytes([0xD3, 0xC0 | ((4 if op == OPS["SHL"] else 5) << 3) | dc]))
        elif op == OPS["JMP"]:
            if not (i < len(cuerpo) and cuerpo[i][0] == OPS["LABEL"]
                    and cuerpo[i][1] == x):
                salto(None, x, idx)
        elif op in SALTO_REG:
            c, e = VREG[x]
            a.e(_rex(e, e) + bytes([0x85, 0xC0 | (c << 3) | c]))
            salto(0x84 if op == OPS["JZ"] else 0x85, y, idx)
        elif op in SALTO:
            if op == OPS["CALL"]:
                a.call(f"L{x}")
            else:
                salto({OPS["JEQ"]: 0x84, OPS["JNE"]: 0x85, OPS["JB"]: 0x82,
                       OPS["JAE"]: 0x83, OPS["JL"]: 0x8C,
                       OPS["JGE"]: 0x8D}[op], x, idx)
        elif op == OPS["RET"]:
            a.e(b"\xc3")
        elif op in (OPS["PUSH"], OPS["POP"]):
            c, e = VREG[x]
            if e: a.e(b"\x41")
            a.e(bytes([(0x50 if op == OPS["PUSH"] else 0x58) + c]))
        elif op == OPS["LOAD8"]:
            _mem(a, b"\x0f\xb6", x, y)
        elif op == OPS["STORE8"]:
            _mem(a, b"\x88", y, x, store=True)
        elif op == OPS["LOAD64"]:
            _mem(a, b"\x8b", x, y)
        elif op == OPS["STORE64"]:
            _mem(a, b"\x89", y, x, store=True)
        elif op == OPS["LOAD8X"]:
            _memx(a, b"\x0f\xb6", x, y)
        elif op == OPS["STORE8X"]:
            _memx(a, b"\x88", x, y)
        elif op == OPS["LOAD64X"]:
            _memx(a, b"\x8b", x, y)
        elif op == OPS["STORE64X"]:
            _memx(a, b"\x89", x, y)
        elif op == OPS["ADD64X"]:
            _memx(a, b"\x01", x, y)
        elif op == OPS["VEC"]:
            _vec(a, x, y)
        elif op == OPS["ANCHO"]:
            _ancho(a, x, y)
        elif op == OPS["ALLOC"]:
            # mmap anonimo tamano=y -> x. Preserva r8/r9/r10 void.
            a.e(b"\x41\x50\x41\x51\x41\x52")
            _mov_rr(a, 6, VREG[y])               # rsi = tamano
            # v187/v188 ALLOC fail-closed: 1..66846720 y huella
            # align8 acumulada <= ARENA_TOTAL; si no, 255 sin
            # escribir x. (v187 comparaba 0x3fbff7f: tope real
            # 66846592, 128 menos que lo declarado.)
            a.e(b"\x48\x8d\x46\xff\x48\x3d\xff\xff\xfb\x03")
            a.jcc(0x87, "error255")  # ja: 0 o >MAX
            a.e(b"\x48\x8d\x4e\x07\x48\x83\xe1\xf8")  # rcx=align8
            a.e(b"\x48\x89\xc8")                  # rax=huella
            a.e(b"\xf0\x48\x0f\xc1\x4d\x00")      # lock xadd [rbp],rcx
            a.e(b"\x48\x01\xc8")                  # rax=usado nuevo
            a.e(b"\x48\x3d\x00\x00\xfc\x03")      # cmp rax,TOTAL
            a.jcc(0x87, "error255")  # ja: arena acumulada agotada
            a.e(b"\x31\xff\xba\x03\x00\x00\x00")  # rdi=0 edx=RW
            a.e(b"\x41\xba\x22\x00\x00\x00")      # r10=PRIVATE|ANON
            a.e(b"\x49\xc7\xc0\xff\xff\xff\xff\x45\x31\xc9")
            a.e(b"\xb8\x09\x00\x00\x00\x0f\x05")
            a.e(b"\x41\x5a\x41\x59\x41\x58")      # pop r10,r9,r8
            a.e(b"\x48\x3d\x01\xf0\xff\xff")  # cmp rax,-4095
            a.jcc(0x83, "error255")  # jae: -errno
            _mov_rr(a, VREG[x], 0)
        elif op == OPS["PRINT"]:
            _mov_rr(a, 0, VREG[x]); a.call("print_u64_nl")
        elif op == OPS["EXIT"]:
            if any(o in (OPS["VEC"], OPS["ANCHO"]) for o, _, _ in cuerpo):
                a.e(b"\xc5\xf8\x77")  # vzeroupper seguro al salir
            _mov_rr(a, 7, VREG[x])
            # Con hilos, salir es exit_group (231): exit(60) solo
            # mataria este hilo y el proceso quedaria colgado.
            if any(o == OPS["HILO"] for o, _, _ in cuerpo):
                a.e(b"\xb8\xe7\x00\x00\x00\x0f\x05")
            else:
                a.e(b"\xb8\x3c\x00\x00\x00\x0f\x05")
        elif op == OPS["HILO"]:
            sub = y & 15
            if sub == HILO_SUB["LANZA"]:
                a.e(LANZA_PRE)
                c, e = VREG[x]  # hijo: a=0, padre: a=asa
                a.e(bytes([0x48 | (e << 2) | e, 0x31,
                           0xC0 | (c << 3) | c]))
                a.jmp(f"L{y >> 4}")
                a.e(LANZA_POST)
                _mov_rr(a, VREG[x], 0)
            elif sub == HILO_SUB["ESPERA"]:
                _mov_rr(a, 0, VREG[(y >> 4) & 7])
                a.e(ESPERA_PLANTILLA)
                _mov_rr(a, VREG[x], 0)
            elif sub == HILO_SUB["SALIDA"]:
                a.e(SALIDA_PRE)
                _mov_rr(a, 1, VREG[x])
                a.e(SALIDA_POST)
            elif sub == HILO_SUB["ATOM_SUMA"]:
                _mov_rr(a, 0, VREG[(y >> 7) & 7])
                a.e(plantilla_atom(sub, (y >> 4) & 7))
                _mov_rr(a, VREG[x], 0)
            elif sub == HILO_SUB["ATOM_CAS"]:
                _mov_rr(a, 0, VREG[x])
                _mov_rr(a, 1, VREG[(y >> 7) & 7])
                a.e(plantilla_atom(sub, (y >> 4) & 7))
                _mov_rr(a, VREG[x], 0)
            elif sub == HILO_SUB["FUTEX_ESPERA"]:
                a.e(FUTEX_ESPERA_PRE)
                _mov_rr(a, 7, VREG[x])
                _mov_rr(a, 2, VREG[(y >> 4) & 7])
                a.e(FUTEX_ESPERA_POST)
            elif sub == HILO_SUB["BARRERA"]:
                a.e(b"\x0f\xae\xf0")  # mfence
            else:  # FUTEX_DESPIERTA
                _mov_rr(a, 7, VREG[x])
                _mov_rr(a, 2, VREG[(y >> 4) & 7])
                a.e(FUTEX_DESPIERTA_POST)
        elif op == OPS["RED"]:
            sub = y & 15
            a.e(RED_PRE)
            if sub in (RED_SUB["ESCUCHA"], RED_SUB["CONECTA"]):
                _mov_rr(a, 0, VREG[(y >> 4) & 7])   # rax=puerto
                a.e(ESCUCHA_PLANTILLA if sub == RED_SUB["ESCUCHA"]
                    else CONECTA_PLANTILLA)
            elif sub in (RED_SUB["LEE"], RED_SUB["ESCRIBE"],
                         RED_SUB["ESPERA"], RED_SUB["APAGA"],
                         RED_SUB["EPOLL_AGREGA"], RED_SUB["EPOLL_CAMBIA"],
                         RED_SUB["EPOLL_QUITA"], RED_SUB["EPOLL_ESPERA"],
                         RED_SUB["EPOLL_ESPERA0"]):
                _mov_rr(a, 7, VREG[(y >> 4) & 7])   # rdi=fd/ptr/epfd
                _mov_rr(a, 6, VREG[(y >> 7) & 7])   # rsi=buf/nfds/fd
                _mov_rr(a, 2, VREG[(y >> 10) & 7])  # rdx=len/eventos
                a.e({RED_SUB["LEE"]: LEE_RED_PLANTILLA,
                     RED_SUB["ESCRIBE"]: ESCRIBE_RED_PLANTILLA,
                     RED_SUB["ESPERA"]: POLL_RED_PLANTILLA,
                     RED_SUB["APAGA"]: APAGA_RED_PLANTILLA,
                     RED_SUB["EPOLL_AGREGA"]:
                         EPOLL_AGREGA_RED_PLANTILLA,
                     RED_SUB["EPOLL_CAMBIA"]:
                         EPOLL_CAMBIA_RED_PLANTILLA,
                     RED_SUB["EPOLL_QUITA"]:
                         EPOLL_QUITA_RED_PLANTILLA,
                     RED_SUB["EPOLL_ESPERA"]:
                         EPOLL_ESPERA_RED_PLANTILLA,
                     RED_SUB["EPOLL_ESPERA0"]:
                         EPOLL_ESPERA0_RED_PLANTILLA}[sub])
            elif sub == RED_SUB["EPOLL_CREA"]:
                a.e(EPOLL_CREA_RED_PLANTILLA)
            else:  # ACEPTA / CIERRA / PUERTO / SUELTA: rdi=fd
                _mov_rr(a, 7, VREG[(y >> 4) & 7])
                a.e({RED_SUB["ACEPTA"]: ACEPTA_RED_PLANTILLA,
                     RED_SUB["CIERRA"]: CIERRA_RED_PLANTILLA,
                     RED_SUB["PUERTO"]: PUERTO_RED_PLANTILLA,
                     RED_SUB["SUELTA"]: SUELTA_RED_PLANTILLA}[sub])
            a.e(RED_POST)
            _mov_rr(a, VREG[x], 0)
        elif op == OPS["RED6"]:
            # v95: como RED pero solo servidor ::1;
            # ESCUCHA/PUERTO con plantilla in6, el
            # resto comparte plantilla con RED.
            sub = y & 15
            a.e(RED_PRE)
            if sub == RED_SUB["ESCUCHA"]:
                _mov_rr(a, 0, VREG[(y >> 4) & 7])
                a.e(ESCUCHA6_PLANTILLA)
            elif sub in (RED_SUB["LEE"],
                         RED_SUB["ESCRIBE"],
                         RED_SUB["APAGA"]):
                _mov_rr(a, 7, VREG[(y >> 4) & 7])
                _mov_rr(a, 6, VREG[(y >> 7) & 7])
                _mov_rr(a, 2, VREG[(y >> 10) & 7])
                a.e({RED_SUB["LEE"]: LEE_RED6_PLANTILLA,
                     RED_SUB["ESCRIBE"]:
                         ESCRIBE_RED6_PLANTILLA,
                     RED_SUB["APAGA"]:
                         APAGA_RED6_PLANTILLA}[sub])
            else:  # ACEPTA / CIERRA / PUERTO / SUELTA
                _mov_rr(a, 7, VREG[(y >> 4) & 7])
                a.e({RED_SUB["ACEPTA"]:
                         ACEPTA_RED6_PLANTILLA,
                     RED_SUB["CIERRA"]:
                         CIERRA_RED6_PLANTILLA,
                     RED_SUB["PUERTO"]:
                         PUERTO_RED6_PLANTILLA,
                     RED_SUB["SUELTA"]:
                         SUELTA_RED6_PLANTILLA}[sub])
            a.e(RED_POST)
            _mov_rr(a, VREG[x], 0)
        elif op == OPS["TIEMPO"]:
            sub = y & 15
            a.e(RED_PRE)
            if sub in (TIEMPO_SUB["AHORA"], TIEMPO_SUB["CREA"],
                       TIEMPO_SUB["PARED"]):
                a.e({TIEMPO_SUB["AHORA"]: AHORA_PLANTILLA,
                     TIEMPO_SUB["CREA"]: TIMER_CREA_TIEMPO_PLANTILLA,
                     TIEMPO_SUB["PARED"]: PARED_PLANTILLA}[sub])
            elif sub == TIEMPO_SUB["ARMA"]:
                _mov_rr(a, 7, VREG[(y >> 4) & 7])   # rdi=fd
                _mov_rr(a, 6, VREG[(y >> 7) & 7])   # rsi=ms
                a.e(ARMA_TIEMPO_PLANTILLA)
            else:  # DUERME/LEE/CIERRA: rdi=ms/fd
                _mov_rr(a, 7, VREG[(y >> 4) & 7])
                a.e({TIEMPO_SUB["DUERME"]: DUERME_PLANTILLA,
                     TIEMPO_SUB["LEE"]: LEE_TIEMPO_PLANTILLA,
                     TIEMPO_SUB["CIERRA"]:
                         CIERRA_TIEMPO_PLANTILLA}[sub])
            a.e(RED_POST)
            _mov_rr(a, VREG[x], 0)
        elif op == OPS["ARCHIVO"]:
            sub = y & 15
            a.e(RED_PRE)
            if sub in (ARCHIVO_SUB["ABRE_LEER"],
                       ARCHIVO_SUB["ABRE_ESCRIBIR"],
                       ARCHIVO_SUB["ABRE_AGREGAR"]):
                _mov_rr(a, 7, VREG[(y >> 4) & 7])   # rdi=ruta
                a.e({ARCHIVO_SUB["ABRE_LEER"]: ABRE_LEER_PLANTILLA,
                     ARCHIVO_SUB["ABRE_ESCRIBIR"]:
                         ABRE_ESCRIBIR_PLANTILLA,
                     ARCHIVO_SUB["ABRE_AGREGAR"]:
                         ABRE_AGREGAR_PLANTILLA}[sub])
            elif sub in (ARCHIVO_SUB["LEE_EN"],
                         ARCHIVO_SUB["ESCRIBE_EN"]):
                _mov_rr(a, 7, VREG[(y >> 4) & 7])   # rdi=fd
                _mov_rr(a, 6, VREG[(y >> 7) & 7])   # rsi=buf
                _mov_rr(a, 1, VREG[(y >> 10) & 7])  # rcx=largo
                _mov_rr(a, 2, VREG[(y >> 13) & 7])  # rdx=pos
                a.e(LEE_EN_ARCHIVO_PLANTILLA
                    if sub == ARCHIVO_SUB["LEE_EN"]
                    else ESCRIBE_EN_ARCHIVO_PLANTILLA)
            elif sub in (ARCHIVO_SUB["LEE"], ARCHIVO_SUB["ESCRIBE"],
                         ARCHIVO_SUB["BUSCA"]):
                _mov_rr(a, 7, VREG[(y >> 4) & 7])   # rdi=fd
                _mov_rr(a, 6, VREG[(y >> 7) & 7])   # rsi=buf/pos
                _mov_rr(a, 2, VREG[(y >> 10) & 7])  # rdx=largo/desde
                a.e({ARCHIVO_SUB["LEE"]:
                         LEE_ARCHIVO_PLANTILLA,
                     ARCHIVO_SUB["ESCRIBE"]:
                         ESCRIBE_ARCHIVO_G_PLANTILLA,
                     ARCHIVO_SUB["BUSCA"]:
                         BUSCA_ARCHIVO_PLANTILLA}[sub])
            elif sub == ARCHIVO_SUB["TRUNCA"]:
                _mov_rr(a, 7, VREG[(y >> 4) & 7])   # rdi=fd
                _mov_rr(a, 6, VREG[(y >> 7) & 7])   # rsi=largo
                a.e(TRUNCA_ARCHIVO_PLANTILLA)
            else:  # CIERRA/TAMANO/SINCRONIZA/CANDADO
                _mov_rr(a, 7, VREG[(y >> 4) & 7])
                a.e({ARCHIVO_SUB["CIERRA"]:
                         CIERRA_ARCHIVO_PLANTILLA,
                     ARCHIVO_SUB["TAMANO"]:
                         TAMANO_ARCHIVO_PLANTILLA,
                     ARCHIVO_SUB["SINCRONIZA"]:
                         SINCRONIZA_ARCHIVO_PLANTILLA,
                     ARCHIVO_SUB["CANDADO"]:
                         CANDADO_ARCHIVO_PLANTILLA}[sub])
            a.e(RED_POST)
            _mov_rr(a, VREG[x], 0)
        elif op == OPS["EXTERNA"]:
            sub = y & 15
            llave = next((aa, bb) for oo, aa, bb in cuerpo
                         if oo == OPS["LLAVE_EXTERNA"])
            a.e(RED_PRE)
            if sub == EXTERNA_SUB["CONECTA"]:
                _mov_rr(a, 7, VREG[(y >> 4) & 7])   # rdi=buf
                a.e(plantilla_externa_conecta(
                    llave[0], llave[1], nodes[-1][1]))
            elif sub in (EXTERNA_SUB["LEE"],
                         EXTERNA_SUB["ESCRIBE"]):
                _mov_rr(a, 7, VREG[(y >> 4) & 7])   # rdi=fd
                _mov_rr(a, 6, VREG[(y >> 7) & 7])   # rsi=buf
                _mov_rr(a, 2, VREG[(y >> 10) & 7])  # rdx=largo
                a.e(plantilla_externa_io(sub, llave[1]))
            else:  # CIERRA: siempre, ni caducada lo impide
                _mov_rr(a, 7, VREG[(y >> 4) & 7])
                a.e(CIERRA_EXTERNA_PLANTILLA)
            a.e(RED_POST)
            _mov_rr(a, VREG[x], 0)
        elif op == OPS["EXTERNA6"]:
            sub = y & 15
            llave6 = next((aa, bb) for oo, aa, bb in cuerpo
                          if oo == OPS["LLAVE_EXTERNA6"])
            meta6 = next((aa, bb) for oo, aa, bb in cuerpo
                         if oo == OPS["LLAVE_EXTERNA6B"])
            a.e(RED_PRE)
            if sub == EXTERNA_SUB["CONECTA"]:
                _mov_rr(a, 7, VREG[(y >> 4) & 7])
                a.e(plantilla_externa6_conecta(
                    llave6[0], llave6[1], meta6[0],
                    meta6[1], nodes[-1][1]))
            elif sub in (EXTERNA_SUB["LEE"],
                         EXTERNA_SUB["ESCRIBE"]):
                _mov_rr(a, 7, VREG[(y >> 4) & 7])
                _mov_rr(a, 6, VREG[(y >> 7) & 7])
                _mov_rr(a, 2, VREG[(y >> 10) & 7])
                a.e(plantilla_externa6_io(
                    sub, meta6[0], meta6[1]))
            else:  # CIERRA siempre
                _mov_rr(a, 7, VREG[(y >> 4) & 7])
                a.e(CIERRA_EXTERNA6_PLANTILLA)
            a.e(RED_POST)
            _mov_rr(a, VREG[x], 0)
        elif op == OPS["AZAR"]:
            a.e(RED_PRE)
            _mov_rr(a, 7, VREG[(y >> 4) & 7])   # rdi=buf
            _mov_rr(a, 6, VREG[(y >> 7) & 7])   # rsi=largo
            a.e(AZAR_PLANTILLA)
            a.e(RED_POST)
            _mov_rr(a, VREG[x], 0)
        elif op == OPS["READFILE"]:
            # mmap solo lectura de argv[1] -> x=base, y=tamano. exit 3 si falla.
            a.e(b"\x41\x50\x41\x51\x41\x52")      # guarda r8,r9,r10
            # rdi=argv[1]: en rbp, o en [rbp+8] si hay ALLOC (v188)
            a.e(b"\x48\x8b\x7d\x08" if hay_alloc else b"\x48\x89\xef")
            a.e(b"\x31\xf6\x31\xd2")              # rsi=0 rdx=0
            a.e(b"\xb8\x02\x00\x00\x00\x0f\x05\x48\x85\xc0")
            a.jcc(0x88, "error3")
            a.e(b"\x48\x81\xec\xb0\x00\x00\x00")  # stat + fd + tamano
            a.e(b"\x48\x89\x84\x24\xa0\x00\x00\x00")  # fd guardado
            a.e(b"\x48\x89\xc7\x48\x89\xe6")      # rdi=fd rsi=rsp
            a.e(b"\xb8\x05\x00\x00\x00\x0f\x05\x48\x85\xc0")
            a.jcc(0x88, "error3")
            a.e(b"\x48\x8b\x74\x24\x30")          # rsi = st_size
            a.e(b"\x48\x89\xb4\x24\xa8\x00\x00\x00")
            a.e(b"\x31\xff\xba\x01\x00\x00\x00")  # rdi=0 edx=READ
            a.e(b"\x41\xba\x02\x00\x00\x00")      # r10=PRIVATE
            a.e(b"\x4c\x8b\x84\x24\xa0\x00\x00\x00")  # r8=fd
            a.e(b"\x45\x31\xc9\xb8\x09\x00\x00\x00\x0f\x05")
            a.e(b"\x48\x85\xc0"); a.jcc(0x88, "error3")
            a.e(b"\x48\x8b\x94\x24\xa8\x00\x00\x00")  # rdx=tamano
            a.e(b"\x48\x81\xc4\xb0\x00\x00\x00")
            a.e(b"\x41\x5a\x41\x59\x41\x58")      # pop r10,r9,r8
            _mov_rr(a, VREG[y], 2)                # y = tamano (rdx)
            _mov_rr(a, VREG[x], 0)                # x = base (rax)
        elif op == OPS["WRITEFILE"]:
            # escribe x[0..y) en argv[1], crea/trunca. exit 3 si falla.
            a.e(b"\x48\x8b\x7d\x08" if hay_alloc else b"\x48\x89\xef")
            a.e(b"\xbe\x41\x02\x00\x00")          # rsi=O_WRONLY|CREAT|TRUNC
            a.e(b"\xba\xa4\x01\x00\x00")          # rdx=0644
            a.e(b"\xb8\x02\x00\x00\x00\x0f\x05\x48\x85\xc0")
            a.jcc(0x88, "error3")
            a.e(b"\x50")                          # guarda fd
            _mov_rr(a, 6, VREG[x])                # rsi=buf
            _mov_rr(a, 2, VREG[y])                # rdx=len
            a.e(b"\x48\x8b\x3c\x24")              # rdi=fd
            a.e(b"\xb8\x01\x00\x00\x00\x0f\x05")
            a.e(b"\x5f")                          # rdi=fd
            a.e(b"\xb8\x03\x00\x00\x00\x0f\x05")  # close
        else:
            raise SystemExit("void: NO COMPILA, nodo general sin ruta")
    if any(o in (OPS["VEC"], OPS["ANCHO"]) for o, _, _ in cuerpo):
        a.e(b"\xc5\xf8\x77")
    if any(o == OPS["HILO"] for o, _, _ in cuerpo):
        a.e(b"\xb8\xe7\x00\x00\x00\xbf\xff\x00\x00\x00\x0f\x05")  # caida 255 grupo
    else:
        a.e(b"\xb8\x3c\x00\x00\x00\xbf\xff\x00\x00\x00\x0f\x05")  # caida 255
    a.label("error255")
    a.e(b"\xb8\xe7\x00\x00\x00\xbf\xff\x00\x00\x00\x0f\x05")
    a.label("error3")
    a.e(b"\xb8\x3c\x00\x00\x00\xbf\x03\x00\x00\x00\x0f\x05")
    a.label("print_u64_nl")
    a.e(b"\x48\x83\xec\x40\x48\x8d\x74\x24\x40\xb9\x0a\x00\x00\x00")
    a.e(b"\x48\xff\xce\xc6\x06\x0a")              # '\n' al final
    a.label("gdig")
    a.e(b"\x31\xd2\x48\xf7\xf1\x80\xc2\x30\x48\xff\xce\x88\x16\x48\x85\xc0")
    a.jcc(0x85, "gdig")
    a.e(b"\x48\x89\xe2\x48\x83\xc2\x40\x48\x29\xf2")
    a.e(b"\xb8\x01\x00\x00\x00\xbf\x01\x00\x00\x00\x0f\x05")
    a.e(b"\x48\x83\xc4\x40\xc3")
    return a.done()

def crear_datos(path, n, semilla):
    # Columnas reales .vcol. LCG propio: riesgo 0..100, inactivo ~1/5.
    col = ((n + 63) // 64) * 64
    riesgo, inactivo = bytearray(col), bytearray(col)
    x = semilla & 0xFFFFFFFFFFFFFFFF
    for i in range(n):
        x = (6364136223846793005 * x + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        riesgo[i] = (x >> 33) % 101
        inactivo[i] = 0xFF if (x >> 17) % 5 == 0 else 0
    open(path, "wb").write(MAGIA_COL + struct.pack("<Q", n) + riesgo + inactivo)

def codegen(n, reps, umbral, archivo=False):
    # Despacho en runtime: AVX2+BMI1+POPCNT -> SIMD, si no escalar.
    # vpcmpgtb es con signo: umbral>=127 cae a escalar.
    if archivo:
        if umbral >= 127:
            return codegen_archivo_scalar(reps, umbral)
        simd = codegen_archivo_simd(reps, umbral)
        scalar = codegen_archivo_scalar(reps, umbral)
    elif umbral >= 127:
        return codegen_scalar(n, reps, umbral)
    else:
        simd = codegen_simd(n, reps, umbral)
        scalar = codegen_scalar(n, reps, umbral)
    a = Asm()
    a.e(b"\x31\xc0\x0f\xa2\x83\xf8\x07"); a.jcc(0x8C, "fail")   # max leaf>=7
    a.e(b"\xb8\x01\x00\x00\x00\x0f\xa2")                        # leaf1
    a.e(b"\x81\xe1\x00\x00\x80\x18\x81\xf9\x00\x00\x80\x18")    # OSXSAVE|AVX|POPCNT
    a.jcc(0x85, "fail")
    a.e(b"\x31\xc9\x0f\x01\xd0\x83\xe0\x06\x83\xf8\x06")        # xgetbv xmm+ymm
    a.jcc(0x85, "fail")
    a.e(b"\xb8\x07\x00\x00\x00\x31\xc9\x0f\xa2")                # leaf7
    a.e(b"\x83\xe3\x28\x83\xfb\x28"); a.jcc(0x85, "fail")       # AVX2|BMI1
    a.jmp("simd")
    a.label("fail"); a.jmp("scalar")
    stub_len = len(a.buf)
    a.labels["simd"] = stub_len
    a.labels["scalar"] = stub_len + len(simd)
    return a.done() + simd + scalar

def elf(code):
    base, hdr = 0x400000, 64 + 56
    eh = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\0" * 9,
                     2, 62, 1, base + hdr, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, hdr + len(code), hdr + len(code), 0x1000)
    return eh + ph + code

def ejemplo(malo=False):
    nodes = [(OPS["FORMA"], 1, 0), (OPS["FLUJO_CAZA"], 0, 0), (OPS["LLAVE_RED_LEER"], 0, 0),
             (OPS["SIN_DISCO"], 0, 0), (OPS["SIN_RED_ENVIAR"], 0, 0), (OPS["ARENA"], 0, 0),
             (OPS["PRESUPUESTO_MS"], 50, 0), (OPS["PRUEBA_RIESGO"], 80, 0),
             (OPS["N"], 10000000, 0), (OPS["REPS"], 20, 0)]
    if malo: nodes.append((OPS["EFECTO_DISCO"], 0, 0))
    return encode(con_huella(nodes))

def ejemplo_datos():
    nodes = [(OPS["FORMA"], 1, 0), (OPS["FLUJO_CAZA"], 0, 0),
             (OPS["LLAVE_DISCO_LEER"], 0, 0), (OPS["SIN_RED_ENVIAR"], 0, 0),
             (OPS["ARENA"], 0, 0), (OPS["PRESUPUESTO_MS"], 50, 0),
             (OPS["PRUEBA_RIESGO"], 80, 0), (OPS["FUENTE_ARCHIVO"], 0, 0),
             (OPS["REPS"], 1, 0)]
    return encode(con_huella(nodes))

def crear_sesiones(path, n, semilla):
    # Sesiones simuladas .vcol propio: magia VOIDSES4 + N + riesgo u8
    # pegado + viva mascara (0xFF viva), columnas alineadas a 64.
    col = ((n + 63) // 64) * 64
    riesgo, viva = bytearray(col), bytearray(col)
    x = semilla & 0xFFFFFFFFFFFFFFFF
    for i in range(n):
        x = (6364136223846793005 * x + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        riesgo[i] = (x >> 33) % 101
        viva[i] = 0xFF if (x >> 17) % 5 != 0 else 0
    open(path, "wb").write(MAGIA_SES + struct.pack("<Q", n) + riesgo + viva)

def ejemplo_revoca(humano=True):
    nodes = [(OPS["FORMA"], 2, 0), (OPS["ACCION_REVOCA_SIM"], 0, 0),
             (OPS["LLAVE_SESION_REVOCAR"], 0, 0)]
    if humano: nodes.append((OPS["HUMANO_APRUEBA"], 0, 0))
    nodes += [(OPS["SOMBRA"], 0, 0), (OPS["LLAVE_DISCO_LEER"], 0, 0),
              (OPS["SIN_RED_ENVIAR"], 0, 0), (OPS["ARENA"], 0, 0),
              (OPS["PRESUPUESTO_MS"], 50, 0), (OPS["PRUEBA_RIESGO"], 80, 0),
              (OPS["FUENTE_ARCHIVO"], 0, 0), (OPS["REPS"], 1, 0),
              (OPS["REGISTRO"], 0, 0)]
    return encode(con_huella(nodes))

def leer_grafo(path):
    if path.endswith(".signos"):
        return de_signos(open(path, encoding="utf-8").read())
    return decode(open(path, "rb").read())

if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--ejemplo"]:
        open(args[1], "wb").write(ejemplo()); print("grafo", args[1]); sys.exit()
    if args[:1] == ["--ejemplo-malo"]:
        open(args[1], "wb").write(ejemplo(True)); print("grafo malo", args[1]); sys.exit()
    if args[:1] == ["--ejemplo-datos"]:
        open(args[1], "wb").write(ejemplo_datos()); print("grafo datos", args[1]); sys.exit()
    if args[:1] == ["--crear-datos"]:
        crear_datos(args[1], int(args[2]), int(args[3]))
        print("datos", args[1], "N=" + args[2]); sys.exit()
    if args[:1] == ["--ejemplo-revoca"]:
        open(args[1], "wb").write(ejemplo_revoca()); print("grafo revoca", args[1]); sys.exit()
    if args[:1] == ["--ejemplo-revoca-sin-humano"]:
        open(args[1], "wb").write(ejemplo_revoca(False)); print("grafo revoca sin humano", args[1]); sys.exit()
    if args[:1] == ["--crear-sesiones"]:
        crear_sesiones(args[1], int(args[2]), int(args[3]))
        print("sesiones", args[1], "N=" + args[2]); sys.exit()
    if args[:1] == ["--ver-signos"]:
        print(a_signos(leer_grafo(args[1]))); sys.exit()
    if args[:1] == ["--a-signos"]:
        open(args[2], "w", encoding="utf-8").write(a_signos(leer_grafo(args[1])) + "\n")
        print("signos", args[2]); sys.exit()
    src, out = args[0], args[args.index("-o") + 1]
    grafo = leer_grafo(src)
    n, reps, umbral, archivo, accion, huella = check(grafo)
    if es_general(grafo):
        codigo = codegen_general(grafo)
        open(out, "wb").write(elf(codigo)); os.chmod(out, 0o755)
        print(f"void compila general: {len(grafo)} nodos huella={huella} "
              f"-> {out} nativo x86-64, sin VM, llaves verificadas")
        sys.exit()
    codigo = codegen_iam(umbral, huella) if accion else codegen(n, reps, umbral, archivo)
    open(out, "wb").write(elf(codigo))
    os.chmod(out, 0o755)
    if accion:
        print(f"void compila accion simulada sombra llave sesion.revocar humano.aprueba huella={huella} aprobacion=⍰{huella} -> {out} nativo x86-64, sin VM, sin red")
    else:
        fuente = "archivo .vcol llave disco.leer" if archivo else f"N={n}"
        print(f"void compila: {fuente} reps={reps} umbral={umbral} -> {out} nativo x86-64 SIMD AVX2 + fallback escalar, sin VM")
