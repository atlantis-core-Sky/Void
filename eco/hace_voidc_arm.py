#!/usr/bin/env python3
# void v95: RED6=82 servidor ::1 en ARM gen0 con
# LLAVE_RED6=83 (solo escucha/acepta/lee/escribe/
# cierra/puerto/apaga/suelta, sockaddr_in6 ::1 y
# V6ONLY en plantilla, SIN_RED_ENVIAR lo prohibe,
# sin llave no compila); v90 EXTERNA6=79 IPv6 en
# ARM gen0
# (llave 80/81, recibo VOIDEXT2 96 B, misma
# semantica x86 v90); v81 EXTERNA=74 (v80 x86,
# v79 ANCHO NEON, v75 limite de nodos 131072,
# v74 ARCHIVO, v73 VEC, v72
# hilos, v71 timers, v70 epoll, v69 red, v68
# disco).
# eco/voidc-arm64 es un binario AArch64
# nativo (Termux) que lee un grafo VOID2 FORMA=3
# por stdin, valida magia, varints canonicos,
# huella FNV-1a 32 canonica y llaves (PRINT exige
# REGISTRO, ALLOC exige ARENA, READFILE exige
# LLAVE_DISCO_LEER, WRITEFILE exige
# LLAVE_DISCO_ESCRIBIR, SIN_DISCO prohibe ambos
# y ARCHIVO, RED exige LLAVE_RED y
# SIN_RED_ENVIAR lo prohibe, TIEMPO exige
# LLAVE_TIEMPO, HILO exige LLAVE_HILO, ARCHIVO
# exige LLAVE_ARCHIVO_LEER/ESCRIBIR segun la
# sub-op y cualquiera de las dos pa' las neutras
# cierra/tamano/busca),
# y
# emite ELF64 ARM64 por stdout. Grafo alterado, sin
# llave, op no soportada o etiqueta mala: exit 9 sin
# salida (todo se valida y emite en buffer antes de
# escribir un solo byte). Subconjunto: CONST MOV ADD
# SUB MUL DIV MOD AND OR XOR SHL SHR CMP JMP JZ JNZ
# JEQ JNE JB JAE JL JGE LABEL LOAD8 STORE8 LOAD64
# STORE64 ALLOC PRINT EXIT CALL RET PUSH POP, las
# indexadas LOAD8X STORE8X LOAD64X STORE64X ADD64X y
# desde v68 READFILE/WRITEFILE con la semantica
# exacta x86 (src/voidc.py): el unico camino es
# argv[1] del programa emitido, capturado en x27 al
# arrancar solo si hay efecto disco (sin disco los
# bytes emitidos son los de v67). READFILE a,b con
# a!=b: openat(argv[1], O_RDONLY), fstat, mmap
# PROT_READ/MAP_PRIVATE de st_size; a=base, b=tamano;
# cualquier fallo (sin argv[1], no existe, vacio,
# directorio) exit 3. WRITEFILE a,b: openat(argv[1],
# O_WRONLY|O_CREAT|O_TRUNC, 0644), una escritura de
# a[0..b) sin reintentar parciales, close; fallo al
# abrir exit 3. Desde v69 RED sub-ops 0..9 con la
# semantica exacta x86 (src/voidc.py): escucha,
# acepta, conecta, lee, escribe (sendto con
# MSG_NOSIGNAL, -EPIPE visible), cierra, puerto,
# espera (poll; en ARM ppoll con timespec desde el
# timeout ms int32, negativo = sin timeout), apaga
# (shutdown) y suelta (O_NONBLOCK). La direccion
# 127.0.0.1 vive escrita en la plantilla: no viaja
# en el grafo y no se puede expresar otra. El
# resultado o -errno va al registro destino a; los
# demas registros void se preservan. Llave o
# SIN_RED_ENVIAR sin efecto red no cambian los
# bytes emitidos. Desde v70 epoll sub-ops 10..15:
# el epoll_event del kernel ARM mide 16 B (events
# u32, hueco, dato u64 en +8) y el layout void en
# arena sigue siendo 12 B como x86 (events u32,
# dato u64 en +4). Ctl arma el evento de 16 B en
# pila; espera recibe en un mmap temporal de
# max*16 B y compacta cada evento a 12 B en el
# puntero del programa, luego munmap. Sin epoll
# los bytes emitidos son los de v69. Desde v71
# TIEMPO sub-ops 0..6 con la semantica exacta x86:
# ahora (clock_gettime monotonico a ms), pared
# v138 (CLOCK_REALTIME a segundos unix), duerme
# (nanosleep), crea timerfd no-bloqueante, arma
# periodico (0 desarma), lee expiraciones o -11 y
# cierra; el timerfd se vigila con epoll de v70.
# Sin TIEMPO los bytes emitidos son los de v70.
# Desde v72 HILO sub-ops 0..7 con la semantica
# exacta x86: LANZA clone con pila mmap 1 MiB y
# asa tid/resultado, ESPERA futex+munmap, SALIDA
# guarda resultado y exit de hilo, ATOM_SUMA/CAS
# con ldxr/stxr, FUTEX espera/despierta privados
# y BARRERA dmb ish. Con HILO, EXIT y la caida
# son exit_group; sin HILO los bytes son los de
# v71. Desde v73 VEC sub-ops 0..15 con la
# semantica exacta x86: el registro vec void de
# 32 B vive en un par de registros NEON q (vec r
# = q2r bajo + q2r+1 alto, scratch q16/q17 en
# memoria/reduccion); LOAD/STORE/ADDQM de 32 B
# sobre [base+indice*escala+disp] por el camino
# indexado v11, ADDQ/SUBQ por u64, ADDD/MULLD
# por u32, XOR/AND por byte, BCASTQ/D desde
# escalar void, REDQ/REDD reduccion horizontal
# a escalar void con la misma aritmetica por
# mitades que AVX2, MOV y ZERO; UPPER ceroa la
# mitad alta de los 8 vec (q impares), como
# vzeroupper en x86.
# Paquete invalido como vec_valido x86 no
# compila, exit 9 sin salida. VEC no lleva llave
# en x86 y tampoco en ARM: computo puro sobre
# memoria ya alcanzable, sin efecto nuevo. Sin
# VEC los bytes emitidos son los de v72. Desde
# v74 ARCHIVO sub-ops 0..11 y v129 candado 12
# (flock LOCK_EX bloqueante, aarch64 32, llave
# escribir; suelta al cerrar/salir/kill -9,
# advisory) con la semantica
# exacta x86 (src/voidc.py): abre-leer/escribir/
# agregar, lee, escribe, cierra, tamano, busca,
# sincroniza, lee-en/escribe-en (pread/pwrite sin
# mover el fd) y trunca, resultado o -errno en el
# destino y fuentes preservadas. Llaves separadas
# por sub-op: abre-leer/lee/lee-en exigen
# LLAVE_ARCHIVO_LEER; abre-escribir/agregar,
# escribe/escribe-en, trunca, sincroniza y
# candado exigen
# LLAVE_ARCHIVO_ESCRIBIR; cierra/tamano/busca
# exigen cualquiera de las dos. Paquete invalido
# como archivo_valido, sin llave, con la llave
# equivocada o con SIN_DISCO: exit 9 sin un byte
# de salida, validado en buffer antes de emitir.
# La ruta (texto NUL en arena, registro fuente)
# se confina al cwd en la plantilla como x86:
# ptr nulo -14, vacia -2, absoluta o componente
# ".." -18, mas de 4096 B -36, y abre con
# openat2 (437) AT_FDCWD RESOLVE_BENEATH|
# NO_MAGICLINKS (0x0a), asi un symlink que sale
# del cwd tambien da -18 en el kernel; O_CLOEXEC
# siempre y modo 0644 al crear. Sin ARCHIVO los
# bytes emitidos son los de v73 (llave archivo
# sola tampoco cambia la emision). Desde v79
# ANCHO sub-ops 0..16 sin llave (computo puro):
# el registro ancho void de 64 B vive en 4
# registros NEON q (ancho r = q2r, q2r+1,
# q16+2r, q17+2r; la mitad baja de 32 B es el
# vec r de v73). ADDQ/SUBQ por u64, ADDD/MULLD
# por u32, XOR/AND por byte, BCASTQ/D, MOV,
# ZERO, LOAD/STORE/ADDQM de 64 B por el camino
# indexado (ADDQM derrama un q ajeno en pila y
# lo restaura: no hay q libre, los 32 viven en
# los 8 ancho), REDQ/REDD suma horizontal de
# las 8 lanes u64 / 16 lanes u32 a escalar void
# y UPPER ceroa los bytes 16..63 de los 8 ancho
# (q impares bajos y q16..31), como vzeroupper
# tras zmm en x86. DETECTA deja 1 en a siempre:
# NEON es base en AArch64 y el ancho de 64 B se
# emula con 4 q, asi el despacho del programa
# elige la ruta ancha en ARM; preserva los demas
# registros void y los vectoriales. Como en x86
# (check_general), DETECTA es obligatoria antes
# del primer nodo ANCHO que no sea DETECTA en
# orden de programa, y el paquete se valida
# como ancho_valido (sub 5 bits, memoria b>>45
# cero e indice != 4, registro/escalar/reduccion
# b<256, ZERO/UPPER/DETECTA exactos); si no,
# exit 9 sin salida. Mezcla VEC/ANCHO honesta:
# la mitad baja se comparte (vec r = bytes
# 0..31 de ancho r) pero una escritura VEC no
# ceroa la mitad alta ancha ni VEC UPPER toca
# q16..31 (bytes v73 intactos), y VEC RED/ADDQM
# usan q16/q17 de scratch y pisan la mitad alta
# de ancho 0; en x86 VEX ceroa bits 256..511 y
# vzeroupper es uno solo. ANCHO UPPER si ceroa
# 16..63. Sin ANCHO los bytes emitidos son los
# de v78. Desde v81 EXTERNA=74 sub-ops 0..3 con
# LLAVE_EXTERNA=75, misma semantica v80 x86:
# exactamente una llave validada en compilacion
# (destino IPv4:puerto en a, caducidad|id en b;
# sin bits sobre el puerto, puerto no cero,
# primer octeto unicast 1..223, caducidad e id
# no cero), destino/caducidad/id/huella como
# inmediatos movz/movk fijos en la plantilla
# (ningun registro del programa los mueve, el
# sockaddr sale del inmediato), chequeo de
# caducidad CLOCK_REALTIME y revocacion en la
# lista fija void-externa.revoca del cwd
# (openat2 RESOLVE_BENEATH|NO_MAGICLINKS, max
# 4096 B) antes de conectar/leer/escribir,
# fail-closed -1001 caducada, -1002 revocada,
# -1003 sin lista legible/reloj, CIERRA siempre
# cierra, recibo de 64 B VOIDEXT1 en CONECTA y
# SIN_RED_ENVIAR/SIN_DISCO la prohiben. TCP en
# claro, NO TLS, igual que x86. Sin EXTERNA los
# bytes emitidos son los de v79 (llave sola
# tampoco cambia la emision). Desde v85 AZAR=76
# con llave 77 separada y SIN_AZAR=78 que lo
# prohibe: getrandom(buf,largo,0) aarch64 278,
# flags clavados en 0, bytes o -errno en a,
# parcial visible, misma semantica x86; sin
# llave no compila exit 9 sin salida. Sin AZAR
# los bytes emitidos son los de v81. Registros void 0..7
# viven en x19..x26 del programa emitido; PRINT es
# u64 decimal + newline y preserva x30 y los void;
# STORE a=addr b=valor, LOAD a=dst b=addr, ALLOC
# a=dst b=reg tamano mmap anonimo RW, EXIT a=reg
# codigo. DIV/MOD por cero emite cbz+brk: el proceso
# muere, como la trampa x86, no devuelve un cero
# silencioso. Limites honestos del compilador ARM:
# entrada <= 2 MiB, nodos <= 99999 (limite comun
# de todas las cadenas), salida <= 524416
# palabras; pasarse es exit 9 sin salida.
# Autoria: la IR numerica de abajo la codifica el
# backend general en signos (eco/arm64-general,
# limite 4096 desde v67) corriendo en x86; el
# compilador ARM resultante ya no necesita x86.
# Oraculo: compila_oraculo() espeja aceptacion,
# rechazo y bytes emitidos pa' la verificacion.
# Sin emojis en codigo.
import hashlib, os, struct, subprocess, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_arm
O = voidc.OPS

# Layout de la arena del compilador ARM (mmap 16 MiB).
IN_CAP = 2097152  # v184: igual WASM ENTRADA_MAX
MAXN = 99999  # limite comun de nodos (todas las cadenas)
ARR_B = MAXN * 8            # cada arreglo u64
OP_B = IN_CAP
A_B = OP_B + ARR_B
B_B = A_B + ARR_B
LABID_B = B_B + ARR_B
LABPOS_B = LABID_B + ARR_B
FIXPOS_B = LABPOS_B + ARR_B
FIXLAB_B = FIXPOS_B + ARR_B
FIXKIND_B = FIXLAB_B + ARR_B
OUT_B = FIXKIND_B + ARR_B
OUT_CAP = 524416            # palabras de 4 B
ARENA_TAM = 16777216
assert OUT_B + OUT_CAP * 4 <= ARENA_TAM
BASE_VADDR = 0x400000
CABECERA = 120
# v188 arena acumulada comun x86/WASM/ARM: ALLOC
# 1..ARENA_TOTAL y huella align8 acumulada en el
# proceso <= ARENA_TOTAL; si no, exit_group 255
# sin escribir destino. Contador en pagina mmap
# apuntada por x28 del programa emitido (x19..x26
# void, x27 argv; ninguna plantilla toca x28).
ARENA_TOTAL = 66846720

EQ, NE, HS, LO, GE, LT, GT, LE, HI = \
    0, 1, 2, 3, 10, 11, 12, 13, 8

# Slots de pila del compilador (sp fijo, marco 320 B).
S_LAST, S_AFTER, S_B, S_XA, S_XB = 0, 8, 16, 24, 32
S_IXB, S_IXI, S_IXS, S_IXD = 40, 48, 56, 64
S_WOFF, S_TOTAL, S_PRINT, S_TMP = 72, 80, 88, 96
S_RS0, S_RS1, S_RS2 = 104, 112, 120
S_VA, S_VA1, S_VS, S_VS1, S_XS = 128, 136, 144, 152, 160
S_VSUB, S_VECMEM, S_RS3 = 168, 176, 184
S_VA2, S_VA3, S_VS2, S_VS3, S_VSCR = \
    192, 200, 208, 216, 224
# Llave externa v81: destino a, caducidad|id b y
# huella del grafo pa' los inmediatos plantilla.
S_EXT_A, S_EXT_B, S_EXT_HUELLA = 232, 240, 248
# Llave externa6 v90: hi/lo direccion y meta
# puerto|caducidad / id, pa' inmediatos plantilla.
S_EXT6_HI, S_EXT6_LO = 256, 264
S_EXT6_META_A, S_EXT6_META_B = 272, 280
# Banderas: cadena CMP vigente en la pasada valida.
S_BANDERA = 288


class A:
    # Ensamblador de autoria sobre la IR numerica del
    # backend general (op a b c d), etiquetas 1..511.
    def __init__(self):
        self.R = []
        self.labels = {}
        self.siguiente = 1

    def lab(self, nombre):
        if nombre not in self.labels:
            self.labels[nombre] = self.siguiente
            self.siguiente += 1
        return nombre

    def mark(self, nombre):
        self.e(0, self.labels[self.lab(nombre)])

    def e(self, op, a=0, b=0, c=0, d=0):
        self.R.append((op, a, b, c, d))

    def movz(self, r, imm, sh=0): self.e(1, r, imm, sh)
    def movk(self, r, imm, sh=0): self.e(2, r, imm, sh)
    def mov(self, d, s): self.e(3, d, s)
    def add(self, d, a, b): self.e(4, d, a, b)
    def sub(self, d, a, b): self.e(5, d, a, b)
    def mul(self, d, a, b): self.e(6, d, a, b)
    def addi(self, d, a, imm): self.e(7, d, a, imm)
    def subi(self, d, a, imm): self.e(8, d, a, imm)
    def cmp(self, a, b): self.e(9, a, b)
    def cmpi(self, a, imm): self.e(10, a, imm)
    def b(self, n): self.e(11, self.labels[self.lab(n)])
    def bcond(self, cond, n):
        self.e(12, cond, self.labels[self.lab(n)])
    def bl(self, n): self.e(13, self.labels[self.lab(n)])
    def ret(self): self.e(14, 30)
    def ldr(self, d, base, off=0): self.e(15, d, base, off)
    def str(self, s, base, off=0): self.e(16, s, base, off)
    def ldrb(self, d, base, off=0): self.e(17, d, base, off)
    def strb(self, s, base, off=0): self.e(18, s, base, off)
    def udiv(self, d, a, b): self.e(19, d, a, b)
    def msub(self, d, a, b, c): self.e(20, d, a, b, c)
    def svc(self): self.e(21)
    def and_(self, d, a, b): self.e(22, d, a, b)
    def orr(self, d, a, b): self.e(23, d, a, b)
    def eor(self, d, a, b): self.e(24, d, a, b)
    def cbz(self, r, n): self.e(26, r, self.labels[self.lab(n)])
    def cbnz(self, r, n): self.e(27, r, self.labels[self.lab(n)])
    def movn(self, r, imm, sh=0): self.e(28, r, imm, sh)
    def lslv(self, d, a, b): self.e(29, d, a, b)
    def lsrv(self, d, a, b): self.e(30, d, a, b)
    def ldrx(self, d, base, idx): self.e(32, d, base, idx)
    def strx(self, s, base, idx): self.e(33, s, base, idx)
    def ldrbx(self, d, base, idx): self.e(34, d, base, idx)
    def brk(self): self.e(36)

    def const(self, r, val):
        val &= (1 << 64) - 1
        trozos = [(val >> (16 * i)) & 0xFFFF
                  for i in range(4)]
        if not any(trozos):
            self.movz(r, 0)
            return
        primero = True
        for i, t in enumerate(trozos):
            if t:
                if primero:
                    self.movz(r, t, i)
                    primero = False
                else:
                    self.movk(r, t, i)

    # Arreglos u64 en la arena: base x19 + off, indice
    # en registro; x17 es scratch de base.
    def arr_ld(self, d, off, idx):
        self.const(17, off)
        self.add(17, 19, 17)
        self.ldrx(d, 17, idx)

    def arr_st(self, s, off, idx):
        self.const(17, off)
        self.add(17, 19, 17)
        self.strx(s, 17, idx)

    def ld_s(self, d, slot):
        self.ldr(d, 31, slot)

    def st_s(self, s, slot):
        self.str(s, 31, slot)

    def emite_const(self, palabra):
        self.const(0, palabra)
        self.bl("emite")

    def campo(self, slot, corr):
        # x0 |= pila[slot] << corr (campo de la palabra
        # AArch64 que se esta emitiendo).
        self.ld_s(9, slot)
        if corr:
            self.const(10, corr)
            self.lslv(9, 9, 10)
        self.orr(0, 0, 9)

    def emite_base(self, base, campos=()):
        self.const(0, base)
        for slot, corr in campos:
            self.campo(slot, corr)
        self.bl("emite")

    def fixup(self, base, kind, etiqueta_slot,
              campos=()):
        # x0=base|campos, x1=etiqueta, x2=kind; la
        # subrutina guarda el arreglo y emite.
        self.const(0, base)
        for slot, corr in campos:
            self.campo(slot, corr)
        if etiqueta_slot is None:
            self.const(1, 0)
        else:
            self.ld_s(1, etiqueta_slot)
        self.const(2, kind)
        self.bl("fixup")


def _plantilla_print():
    # Subrutina PRINT del programa emitido: x0 valor,
    # imprime u64 decimal + newline, preserva x19..x26
    # y x30, usa x9..x14 y 64 B de pila.
    a = A()
    a.subi(31, 31, 64)
    a.addi(9, 31, 64)
    a.mov(10, 9)
    a.subi(10, 10, 1)
    a.movz(11, 10)
    a.strb(11, 10)
    a.mark("dig")
    a.movz(12, 10)
    a.udiv(13, 0, 12)
    a.msub(14, 13, 12, 0)
    a.addi(14, 14, 48)
    a.subi(10, 10, 1)
    a.strb(14, 10)
    a.mov(0, 13)
    a.cbnz(0, "dig")
    a.sub(2, 9, 10)
    a.mov(1, 10)
    a.movz(0, 1)
    a.movz(8, 64)
    a.svc()
    a.addi(31, 31, 64)
    a.ret()
    return hace_arm.palabras_general(a.R)


PLANTILLA_PRINT = _plantilla_print()

# Plantillas disco del programa emitido (v68), unica
# fuente pa' compilador ARM y oraculo: entero =
# palabra fija; tupla (base, campo, corr) = base con
# el registro void xa/xb (x19..x26) en ese corr.
# Prologo argv: x27 = argv[1] si argc>=2, si no 0
# (openat de NULL falla EFAULT -> exit 3, como x86).
PROLOGO_ARGV = (0xF94003E9,          # ldr x9,[sp] argc
                0xF100093F,          # cmp x9,#2
                0x54000063,          # b.lo +3
                0xF9400BFB,          # ldr x27,[sp,#16]
                0x14000002,          # b +2
                0xD280001B)          # movz x27,#0
# READFILE: marco 160 B (fd, tamano, stat 128 B en
# sp+16, st_size en +48). Syscalls aarch64 openat 56
# (AT_FDCWD=-100), fstat 80, mmap 222. Fallo exit 3
# en el acto, sin restaurar marco: el proceso muere.
PLANTILLA_READFILE = (
    0xD10283FF,                      # sub sp,sp,#160
    0x92800C60,                      # movn x0,#99
    0xAA1B03E1,                      # mov x1,x27
    0xD2800002, 0xD2800003,          # O_RDONLY, modo 0
    0xD2800708, 0xD4000001,          # openat, svc
    0xF100001F, 0x5400008A,          # cmp x0,#0, b.ge +4
    0xD2800060, 0xD2800BA8, 0xD4000001,   # exit 3
    0xF90003E0,                      # str fd,[sp]
    0x910043E1,                      # add x1,sp,#16
    0xD2800A08, 0xD4000001,          # fstat, svc
    0xF100001F, 0x5400008A,
    0xD2800060, 0xD2800BA8, 0xD4000001,
    0xF94023E9,                      # ldr x9,[sp,#64] size
    0xF90007E9,                      # str x9,[sp,#8]
    0xD2800000,                      # addr NULL
    0xAA0903E1,                      # mov x1,x9 largo
    0xD2800022,                      # PROT_READ
    0xD2800043,                      # MAP_PRIVATE
    0xF94003E4,                      # ldr x4,[sp] fd
    0xD2800005,                      # offset 0
    0xD2801BC8, 0xD4000001,          # mmap, svc
    0xF100001F, 0x5400008A,
    0xD2800060, 0xD2800BA8, 0xD4000001,
    0xF94007E9,                      # ldr x9,[sp,#8] size
    0x910283FF,                      # add sp,sp,#160
    (0xAA0903E0, "xb", 0),           # mov xb,x9 tamano
    (0xAA0003E0, "xa", 0))           # mov xa,x0 base
# WRITEFILE: openat O_WRONLY|O_CREAT|O_TRUNC 0644,
# una escritura a[0..b) (parcial no se reintenta,
# como x86), close 57. fd vive en x9 entre syscalls.
PLANTILLA_WRITEFILE = (
    0x92800C60,                      # movn x0,#99
    0xAA1B03E1,                      # mov x1,x27
    0xD2804822,                      # 0x241
    0xD2803483,                      # 0644
    0xD2800708, 0xD4000001,          # openat, svc
    0xF100001F, 0x5400008A,
    0xD2800060, 0xD2800BA8, 0xD4000001,
    0xAA0003E9,                      # mov x9,x0 fd
    (0xAA0003E1, "xa", 16),          # mov x1,xa buf
    (0xAA0003E2, "xb", 16),          # mov x2,xb len
    0xD2800808, 0xD4000001,          # write 64, svc
    0xAA0903E0,                      # mov x0,x9 fd
    0xD2800728, 0xD4000001)          # close 57, svc

# v188 ALLOC espejo x86/WASM, unica fuente pa'
# gen0, signos y oraculo. Prologo (solo con ALLOC):
# mmap 4096 contador -> x28; fallo exit_group 255.
# La pagina no cuenta en ARENA_TOTAL.
PLANTILLA_ARENA_PROLOGO = (
    0xD2800000,                      # movz x0,#0
    0xD2820001,                      # movz x1,#4096
    0xD2800062,                      # movz x2,#3 RW
    0xD2800443,                      # movz x3,#0x22 PRIV|ANON
    0x92800004,                      # movn x4,#0 fd=-1
    0xD2800005,                      # movz x5,#0
    0xD2801BC8, 0xD4000001,          # mmap 222, svc
    0xF100001F, 0x5400008A,          # cmp x0,#0, b.ge +4
    0xD2801FE0, 0xD2800BC8, 0xD4000001,  # exit_group 255
    0xAA0003FC)                      # mov x28,x0 contador
# ALLOC xa,xb: tamano 1..ARENA_TOTAL, huella
# align8 sumada atomica (ldxr/stxr sobre [x28],
# compartido por hilos clone VM) sin pasar
# ARENA_TOTAL; cualquier fallo exit_group 255 sin
# escribir xa. mmap anonimo RW como antes, con
# chequeo de error que v187 no tenia en ARM.
PLANTILLA_ALLOC = (
    (0xAA0003E1, "xb", 16),          # mov x1,xb tamano
    0xD1000429,                      # sub x9,x1,#1
    0xD29FFFEA,                      # movz x10,#0xffff
    0xF2A07F6A,                      # movk x10,#0x03fb,lsl16
    0xEB0A013F,                      # cmp x9,x10 (TOTAL-1)
    0x54000089,                      # b.ls +4
    0xD2801FE0, 0xD2800BC8, 0xD4000001,
    0x91001C29,                      # add x9,x1,#7
    0xD28000EA,                      # movz x10,#7
    0x8A2A0129,                      # bic x9,x9,x10 align8
    0xC85F7F8A,                      # ldxr x10,[x28] usado
    0x8B09014B,                      # add x11,x10,x9
    0xD280000C,                      # movz x12,#0
    0xF2A07F8C,                      # movk x12,#0x03fc,lsl16
    0xEB0C017F,                      # cmp x11,x12 (TOTAL)
    0x54000089,                      # b.ls +4
    0xD2801FE0, 0xD2800BC8, 0xD4000001,
    0xC80C7F8B,                      # stxr w12,x11,[x28]
    0x35FFFECC,                      # cbnz w12,-10 reintenta
    0xD2800000,                      # movz x0,#0
    0xD2800062, 0xD2800443,          # RW, PRIV|ANON
    0x92800004, 0xD2800005,          # fd=-1, offset 0
    0xD2801BC8, 0xD4000001,          # mmap 222, svc
    0xF100001F, 0x5400008A,          # cmp x0,#0, b.ge +4
    0xD2801FE0, 0xD2800BC8, 0xD4000001,
    (0xAA0003E0, "xa", 0))           # mov xa,x0 base


# Plantillas RED v69/v70 del programa emitido, unica
# fuente pa' compilador ARM y oraculo, mismo
# formato que disco: entero = palabra fija; tupla
# (base, campo, corr) = base con el registro void
# xa (destino) o rs0/rs1/rs2 (fuentes del paquete
# b: bits 4/7/10) en ese corr. Solo se usan x0..x17
# y pila balanceada: x19..x26 void, x27 argv y x30
# se preservan, y el destino se escribe al final
# (a puede ser el mismo registro que una fuente).
# Syscalls aarch64: epoll_create1 20, epoll_ctl 21,
# epoll_pwait 22, fcntl 25, ppoll 73, close 57,
# read 63, socket 198, bind 200, listen 201,
# accept 202, connect 203, getsockname 204,
# sendto 206, setsockopt 208, shutdown 210.
class _T:
    # Mini ensamblador de autoria pa' plantillas con
    # saltos relativos internos ya resueltos.
    def __init__(self):
        self.items = []
        self.labels = {}
        self.saltos = []

    def mark(self, nombre):
        assert nombre not in self.labels, nombre
        self.labels[nombre] = len(self.items)

    def e(self, palabra):
        self.items.append(palabra)

    def movz(self, r, imm):
        self.e(0xD2800000 | (imm << 5) | r)

    def const(self, r, val):
        trozos = [(val >> (16 * i)) & 0xFFFF
                  for i in range(4)]
        if not any(trozos):
            self.movz(r, 0)
            return
        primero = True
        for i, t in enumerate(trozos):
            if t:
                base = 0xD2800000 if primero else 0xF2800000
                self.e(base | (i << 21) | (t << 5) | r)
                primero = False

    def const_k(self, r, fuente, trozos):
        # Inmediato de la llave externa v81: trozos
        # fijos movz/movk (destino 3, cad/id/huella
        # 2, llave_b 4) pa' que los saltos internos
        # de la plantilla no dependan del valor.
        # El compilador (gen0/gen1/oraculo) parchea
        # cada trozo desde la llave del grafo; el
        # programa emitido nunca ve el destino en
        # un registro suyo.
        for i in range(trozos):
            self.e(("k", r, fuente, i))

    def mov(self, d, s):
        self.e(0xAA0003E0 | (s << 16) | d)

    def mov_de(self, d, campo):
        # mov d, x<campo> (fuente void del paquete).
        self.e((0xAA0003E0 | d, campo, 16))

    def mov_a(self, campo, s):
        # mov x<campo>, s (destino void).
        self.e((0xAA0003E0 | (s << 16), campo, 0))

    def addi(self, d, a, imm):
        self.e(0x91000000 | (imm << 10) | (a << 5) | d)

    def subi(self, d, a, imm):
        self.e(0xD1000000 | (imm << 10) | (a << 5) | d)

    def cmpi(self, a, imm):
        self.e(0xF100001F | (imm << 10) | (a << 5))

    def reg3(self, base, d, a, b):
        self.e(base | (b << 16) | (a << 5) | d)

    def str(self, s, base, off=0):
        self.e(0xF9000000 | ((off // 8) << 10)
               | (base << 5) | s)

    def strb(self, s, base, off=0):
        self.e(0x39000000 | (off << 10) | (base << 5) | s)

    def ldrb(self, d, base, off=0):
        self.e(0x39400000 | (off << 10) | (base << 5) | d)

    def ldr(self, d, base, off=0):
        self.e(0xF9400000 | ((off // 8) << 10)
               | (base << 5) | d)

    def ldrw(self, d, base, off=0):
        self.e(0xB9400000 | ((off // 4) << 10)
               | (base << 5) | d)

    def strw(self, s, base, off=0):
        self.e(0xB9000000 | ((off // 4) << 10)
               | (base << 5) | s)

    def ldrh(self, d, base, off=0):
        self.e(0x79400000 | ((off // 2) << 10)
               | (base << 5) | d)

    def strh(self, s, base, off=0):
        self.e(0x79000000 | ((off // 2) << 10)
               | (base << 5) | s)

    def movn(self, r, imm):
        self.e(0x92800000 | (imm << 5) | r)

    def stur(self, s, base, off=0):
        self.e(0xF8000000 | ((off & 0x1FF) << 12)
               | (base << 5) | s)

    def svc(self, num):
        self.movz(8, num)
        self.e(0xD4000001)

    def b(self, nombre):
        self.saltos.append((len(self.items), "b", 0, nombre))
        self.e(0)

    def bcond(self, cond, nombre):
        self.saltos.append(
            (len(self.items), "cond", cond, nombre))
        self.e(0)

    def cbz(self, r, nombre):
        self.saltos.append(
            (len(self.items), "cbz", r, nombre))
        self.e(0)

    def cbnz(self, r, nombre):
        self.saltos.append(
            (len(self.items), "cbnz", r, nombre))
        self.e(0)

    def fin(self):
        for pos, tipo, cond, nombre in self.saltos:
            desp = self.labels[nombre] - pos
            if tipo == "b":
                self.items[pos] = \
                    0x14000000 | (desp & 0x3FFFFFF)
            elif tipo in ("cbz", "cbnz"):
                base = 0xB4000000 if tipo == "cbz" \
                    else 0xB5000000
                self.items[pos] = (base
                                   | ((desp & 0x7FFFF) << 5)
                                   | cond)
            else:
                self.items[pos] = (0x54000000
                                   | ((desp & 0x7FFFF) << 5)
                                   | cond)
        return tuple(self.items)


# v196 procedencia fd por rangos, mismos
# rangos que x86 (voidc.FD_RANGOS): creador
# mueve con fcntl F_DUPFD_CLOEXEC=1030 a su
# rango y cierra el original; consumidor
# valida rango y fuera da -9 sin syscall.
# Rango lleno o limite blando corto: -24.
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

def _fd_mueve(t, familia):
    # x0=fd>=0 o -errno -> x0 fd en rango,
    # -errno intacto o -24. Pisa x9/x10.
    base, fin = FD_RANGOS[familia]
    t.cmpi(0, 0)
    t.bcond(LT, "fd_fin")
    t.mov(9, 0)                        # original
    t.movz(1, 1030)                    # F_DUPFD_CLOEXEC
    t.movz(2, base)
    t.svc(25)                          # fcntl
    t.cmpi(0, base)
    t.bcond(LO, "fd_lleno")
    t.cmpi(0, fin)
    t.bcond(HS, "fd_lleno")
    t.mov(10, 0)                       # fd nuevo
    t.mov(0, 9)
    t.svc(57)                          # close original
    t.mov(0, 10)
    t.b("fd_fin")
    t.mark("fd_lleno")
    t.cmpi(0, 0)
    t.bcond(LT, "fd_solo")
    t.svc(57)                          # close dup fuera
    t.mark("fd_solo")
    t.mov(0, 9)
    t.svc(57)                          # close original
    t.movn(0, 23)                      # -24 EMFILE
    t.mark("fd_fin")

def _fd_guardia(t, campo, rangos):
    # rs-campo dentro de algun rango sigue;
    # fuera x0=-9 y salta a "salida" (la
    # plantilla pone esa etiqueta junto al
    # mov_a xa final, sin marco abierto).
    t.mov_de(9, campo)
    for base, fin in rangos:
        t.subi(10, 9, base)
        t.cmpi(10, fin - base)
        t.bcond(LO, "fd_ok")
    t.movn(0, 8)                       # -9 EBADF
    t.b("salida")
    t.mark("fd_ok")

def _rango(*familias):
    return tuple(FD_RANGOS[f] for f in familias)

def _chequea_puerto(t):
    # v189 puerto clavado ARM: rs0>65535
    # (incluido negativo u64) salta a
    # "invalido" sin socket/bind/connect;
    # destino -22 EINVAL, nunca truncado u16.
    t.movz(10, 65535)
    t.e((0xEB00001F | (10 << 16), "rs0", 5))
    # cmp x<rs0>, x10
    t.bcond(HI, "invalido")


def _cierra_puerto(t, marco):
    t.mark("fin")
    t.addi(31, 31, marco)
    t.mov_a("xa", 0)
    t.b("listo")
    t.mark("invalido")
    t.movn(0, 21)                      # -22 EINVAL
    t.mov_a("xa", 0)
    t.mark("listo")

def _sockaddr_local(t):
    # Marco 32 B: sockaddr_in 127.0.0.1:puerto en
    # [sp] (puerto = rs0 ya chequeado 0..65535, bytes de
    # red), optval=1 en [sp+16]. La direccion es
    # literal: no hay forma de expresar otra.
    t.subi(31, 31, 32)
    t.movz(10, 65535)
    t.e((0x8A000000 | (10 << 16) | 9, "rs0", 5))
    # and x9, x<rs0>, x10 (puerto u16 util)
    t.movz(11, 8)
    t.reg3(0x9AC02400, 10, 9, 11)      # lsr x10,x9,#8
    t.strb(10, 31, 2)
    t.strb(9, 31, 3)
    t.movz(9, 2)
    t.strb(9, 31, 0)                   # AF_INET
    t.movz(9, 0)
    t.strb(9, 31, 1)
    t.movz(9, 127)
    t.strb(9, 31, 4)
    t.movz(9, 0)
    t.strb(9, 31, 5)
    t.strb(9, 31, 6)
    t.movz(9, 1)
    t.strb(9, 31, 7)                   # 127.0.0.1
    t.movz(9, 0)
    t.str(9, 31, 8)                    # sin_zero
    t.movz(9, 1)
    t.str(9, 31, 16)                   # optval=1


def _plantilla_escucha_conecta(conecta):
    # Entra puerto en rs0, sale fd en xa o -errno.
    # Fallo de socket devuelve -errno; fallo de
    # bind/listen/connect cierra el fd y devuelve el
    # -errno original, igual que x86.
    t = _T()
    _chequea_puerto(t)
    _sockaddr_local(t)
    t.movz(0, 2)
    t.movz(1, 1)
    t.movz(2, 0)
    t.svc(198)                         # socket
    t.cmpi(0, 0)
    t.bcond(LT, "fin")
    t.mov(9, 0)                        # fd
    if conecta:
        t.mov(0, 9)
        t.addi(1, 31, 0)
        t.movz(2, 16)
        t.svc(203)                     # connect
        t.cmpi(0, 0)
        t.bcond(LT, "err")
    else:
        t.mov(0, 9)
        t.movz(1, 1)                   # SOL_SOCKET
        t.movz(2, 2)                   # SO_REUSEADDR
        t.addi(3, 31, 16)
        t.movz(4, 4)
        t.svc(208)                     # setsockopt, ignorado
        t.mov(0, 9)
        t.addi(1, 31, 0)
        t.movz(2, 16)
        t.svc(200)                     # bind
        t.cmpi(0, 0)
        t.bcond(LT, "err")
        t.mov(0, 9)
        t.movz(1, 128)
        t.svc(201)                     # listen
        t.cmpi(0, 0)
        t.bcond(LT, "err")
    t.mov(0, 9)
    t.b("mueve")
    t.mark("err")
    t.mov(10, 0)                       # -errno
    t.mov(0, 9)
    t.svc(57)                          # close
    t.mov(0, 10)
    t.b("fin")
    t.mark("mueve")
    _fd_mueve(t, "red_conexion" if conecta
              else "red_escucha")
    _cierra_puerto(t, 32)
    return t.fin()


def _plantilla_red_simple(sub, familia="red"):
    # v196 guardia/mueve por familia: red y
    # red6 ya no comparten plantilla ciega.
    t = _T()
    esc = familia + "_escucha"
    con = familia + "_conexion"
    if sub == 1:
        _fd_guardia(t, "rs0", _rango(esc))
    elif sub in (3, 4, 8):
        _fd_guardia(t, "rs0", _rango(con))
    elif sub == 5:
        _fd_guardia(t, "rs0", _rango(esc, con, "epoll")
                    if familia == "red"
                    else _rango(esc, con))
    elif sub in (6, 9):
        _fd_guardia(t, "rs0", _rango(esc, con))
    elif sub == 7:
        # poll FD-043-POLL: aqui solo nfds>1024 -22
        # sin marco; copia a marco, escaneo y
        # ppoll sobre la copia van en el cuerpo.
        t.mov_de(9, "rs1")
        t.cmpi(9, 1024)
        t.bcond(HI, "poll_invalido")
        t.b("poll_cuerpo")
        t.mark("poll_invalido")
        t.movn(0, 21)                  # -22
        t.b("salida")
        t.mark("poll_cuerpo")
    if sub == 1:                       # acepta
        t.mov_de(0, "rs0")
        t.movz(1, 0)
        t.movz(2, 0)
        t.svc(202)                     # accept
        _fd_mueve(t, con)
    elif sub == 3:                     # lee
        t.mov_de(0, "rs0")
        t.mov_de(1, "rs1")
        t.mov_de(2, "rs2")
        t.svc(63)                      # read
    elif sub == 4:                     # escribe
        t.mov_de(0, "rs0")
        t.mov_de(1, "rs1")
        t.mov_de(2, "rs2")
        t.const(3, 16384)              # MSG_NOSIGNAL
        t.movz(4, 0)
        t.movz(5, 0)
        t.svc(206)                     # sendto
    elif sub == 5:                     # cierra
        t.mov_de(0, "rs0")
        t.svc(57)                      # close
    elif sub == 6:                     # puerto
        t.subi(31, 31, 32)
        t.movz(9, 16)
        t.str(9, 31, 16)               # largo sockaddr
        t.mov_de(0, "rs0")
        t.addi(1, 31, 0)
        t.addi(2, 31, 16)
        t.svc(204)                     # getsockname
        t.cmpi(0, 0)
        t.bcond(LT, "fin")
        t.ldrb(9, 31, 2)
        t.ldrb(10, 31, 3)
        t.movz(11, 8)
        t.reg3(0x9AC02000, 9, 9, 11)   # lsl x9,x9,#8
        t.reg3(0xAA000000, 0, 9, 10)   # orr puerto
        t.mark("fin")
        t.addi(31, 31, 32)
    elif sub == 7:                     # espera (poll)
        # v199 espejo x86: copia process_vm_
        # readv(getpid) a marco 8320 B, vuelta
        # revents process_vm_writev por entrada:
        # ptr malo nfds>0 da -14, no segfault;
        # -1/-38 de process_vm cae a copia
        # directa v197 declarada. Escaneo y
        # ppoll sobre la copia (TOCTOU cerrado):
        # fd fuera red/red6/tiempo/epoll -9,
        # fd<0 se salta, nfds>1024 -22 antes.
        # ppoll(copia,nfds,timespec o NULL,
        # NULL,0); timeout ms int32 como x86.
        t.subi(31, 31, 4080)
        t.str(31, 31, 0)               # sonda
        t.subi(31, 31, 4080)
        t.str(31, 31, 0)               # sonda
        t.subi(31, 31, 160)
        t.str(31, 31, 0)               # sonda
        t.mov_de(9, "rs0")
        t.str(9, 31, 8192)             # ptr original
        t.mov_de(9, "rs1")
        t.str(9, 31, 8200)             # nfds
        t.mov_de(9, "rs2")
        t.str(9, 31, 8208)             # timeout
        t.ldr(9, 31, 8200)
        t.cbz(9, "poll_escaneo")
        t.svc(172)                     # getpid
        t.str(0, 31, 8280)             # pid
        t.mov(9, 31)
        t.str(9, 31, 8248)             # local_iov ptr
        t.ldr(9, 31, 8200)
        t.movz(10, 3)
        t.reg3(0x9AC02000, 9, 9, 10)   # lsl nfds*8
        t.str(9, 31, 8256)
        t.str(9, 31, 8272)
        t.ldr(9, 31, 8192)
        t.str(9, 31, 8264)             # remote_iov ptr
        t.ldr(0, 31, 8280)
        t.const(9, 8248)
        t.reg3(0x8B000000, 1, 31, 9)
        t.movz(2, 1)
        t.const(9, 8264)
        t.reg3(0x8B000000, 3, 31, 9)
        t.movz(4, 1)
        t.movz(5, 0)
        t.svc(270)                     # process_vm_readv
        t.ldr(9, 31, 8256)
        t.reg3(0xEB00001F, 31, 0, 9)   # cmp x0,largo
        t.bcond(EQ, "poll_escaneo")
        t.const(9, (1 << 64) - 1)
        t.reg3(0xEB00001F, 31, 0, 9)
        t.bcond(EQ, "poll_directa")
        t.const(9, (1 << 64) - 38)
        t.reg3(0xEB00001F, 31, 0, 9)
        t.bcond(EQ, "poll_directa")
        t.movn(0, 13)                  # -14 EFAULT
        t.b("poll_fin")
        t.mark("poll_directa")
        t.ldr(9, 31, 8192)             # src
        t.addi(10, 31, 0)              # dst=copia
        t.ldr(11, 31, 8200)            # quedan
        t.mark("poll_copia")
        t.cbz(11, "poll_escaneo")
        t.ldr(12, 9, 0)
        t.str(12, 10, 0)
        t.addi(9, 9, 8)
        t.addi(10, 10, 8)
        t.subi(11, 11, 1)
        t.b("poll_copia")
        t.mark("poll_escaneo")
        t.addi(10, 31, 0)              # cursor copia
        t.ldr(11, 31, 8200)            # quedan
        t.mark("poll_scan")
        t.cbz(11, "poll_ok")
        t.ldrw(12, 10, 0)              # fd i32
        t.const(13, 0x80000000)
        t.reg3(0xEB00001F, 31, 12, 13)
        t.bcond(HS, "poll_sig")        # fd<0 se salta
        t.subi(13, 12, 320)
        t.cmpi(13, 448)
        t.bcond(LO, "poll_sig")
        t.subi(13, 12, 832)
        t.cmpi(13, 64)
        t.bcond(LO, "poll_sig")
        # tiempo/epoll 832..896 exacto.
        t.movn(0, 8)                   # -9
        t.b("poll_fin")
        t.mark("poll_sig")
        t.addi(10, 10, 8)
        t.subi(11, 11, 1)
        t.b("poll_scan")
        t.mark("poll_ok")
        t.addi(0, 31, 0)               # ptr copia
        t.ldr(1, 31, 8200)             # nfds
        t.movz(10, 32)
        t.e((0x9AC02000 | (10 << 16) | 9, "rs2", 5))
        t.reg3(0x9AC02800, 9, 9, 10)   # asr int32
        t.cmpi(9, 0)
        t.bcond(LT, "infinito")
        t.const(10, 1000)
        t.reg3(0x9AC00800, 11, 9, 10)  # udiv segundos
        t.e(0x9B008000 | (10 << 16) | (9 << 10)
            | (11 << 5) | 12)          # msub resto ms
        t.str(11, 31, 8224)            # timespec sec
        t.const(10, 1000000)
        t.reg3(0x9B007C00, 12, 12, 10)  # mul nsec
        t.str(12, 31, 8232)            # timespec nsec
        t.const(2, 8224)
        t.reg3(0x8B000000, 2, 31, 2)   # x2=sp+8224
        t.b("llama")
        t.mark("infinito")
        t.movz(2, 0)
        t.mark("llama")
        t.movz(3, 0)
        t.movz(4, 0)
        t.svc(73)                      # ppoll
        t.str(0, 31, 8240)             # resultado
        t.cmpi(0, 0)
        t.bcond(LT, "poll_fin")        # -errno: sin vuelta
        t.addi(9, 31, 0)               # src copia
        t.ldr(10, 31, 8192)            # dst original
        t.ldr(11, 31, 8200)
        t.str(11, 31, 8288)            # quedan
        t.mark("poll_vuelta")
        t.ldr(11, 31, 8288)
        t.cbz(11, "poll_vuelta_ok")
        t.addi(12, 9, 6)
        t.str(12, 31, 8248)
        t.movz(12, 2)
        t.str(12, 31, 8256)
        t.addi(12, 10, 6)
        t.str(12, 31, 8264)
        t.movz(12, 2)
        t.str(12, 31, 8272)
        t.ldr(0, 31, 8280)
        t.const(9, 8248)
        # x9 se pisa: cursor copia se recupera
        # de local_iov ptr-6 tras la syscall.
        t.reg3(0x8B000000, 1, 31, 9)
        t.movz(2, 1)
        t.const(9, 8264)
        t.reg3(0x8B000000, 3, 31, 9)
        t.movz(4, 1)
        t.movz(5, 0)
        t.svc(271)                     # process_vm_writev
        t.ldr(9, 31, 8248)
        t.subi(9, 9, 6)                # cursor copia
        t.cmpi(0, 2)
        t.bcond(EQ, "poll_vuelta_sig")
        t.const(12, (1 << 64) - 1)
        t.reg3(0xEB00001F, 31, 0, 12)
        t.bcond(EQ, "poll_vuelta_directa")
        t.const(12, (1 << 64) - 38)
        t.reg3(0xEB00001F, 31, 0, 12)
        t.bcond(EQ, "poll_vuelta_directa")
        t.movn(0, 13)                  # -14
        t.b("poll_fin")
        t.mark("poll_vuelta_sig")
        t.addi(9, 9, 8)
        t.addi(10, 10, 8)
        t.ldr(11, 31, 8288)
        t.subi(11, 11, 1)
        t.str(11, 31, 8288)
        t.b("poll_vuelta")
        t.mark("poll_vuelta_directa")
        t.ldr(11, 31, 8288)
        t.cbz(11, "poll_vuelta_ok")
        t.ldrh(12, 9, 6)               # revents
        t.strh(12, 10, 6)
        t.addi(9, 9, 8)
        t.addi(10, 10, 8)
        t.subi(11, 11, 1)
        t.str(11, 31, 8288)
        t.b("poll_vuelta_directa")
        t.mark("poll_vuelta_ok")
        t.ldr(0, 31, 8240)             # resultado
        t.mark("poll_fin")
        t.addi(31, 31, 160)
        t.addi(31, 31, 4080)
        t.addi(31, 31, 4080)
    elif sub == 8:                     # apaga
        t.mov_de(0, "rs0")
        t.mov_de(1, "rs1")
        t.svc(210)                     # shutdown
    elif sub == 9:                     # suelta
        t.mov_de(9, "rs0")             # fd
        t.mov(0, 9)
        t.movz(1, 3)                   # F_GETFL
        t.movz(2, 0)
        t.svc(25)                      # fcntl
        t.cmpi(0, 0)
        t.bcond(LT, "fin")
        t.const(10, 2048)              # O_NONBLOCK
        t.reg3(0xAA000000, 2, 0, 10)   # orr flags
        t.mov(0, 9)
        t.movz(1, 4)                   # F_SETFL
        t.svc(25)                      # fcntl
        t.mark("fin")
    else:
        raise AssertionError(sub)
    t.mark("salida")
    t.mov_a("xa", 0)
    return t.fin()


def _plantilla_epoll(sub):
    t = _T()
    if sub == 10:                      # epoll_crea
        t.movz(0, 0)
        t.svc(20)                      # epoll_create1
        _fd_mueve(t, "epoll")
    elif sub in (11, 12):              # agrega/cambia
        _fd_guardia(t, "rs0", _rango("epoll"))
        # objetivo red/red6/tiempo/epoll
        t.mov_de(9, "rs1")
        t.subi(10, 9, 320)
        t.cmpi(10, 448)
        t.bcond(LO, "fd_ok2")
        t.subi(10, 9, 832)
        t.cmpi(10, 64)
        t.bcond(LO, "fd_ok2")
        t.movn(0, 8)
        t.b("salida")
        t.mark("fd_ok2")
        # Evento kernel ARM 16 B en pila: events u32
        # en +0, dato u64 (eventos>>32) en +8.
        t.subi(31, 31, 16)
        t.mov_de(9, "rs2")
        t.strw(9, 31, 0)
        t.movz(10, 32)
        t.reg3(0x9AC02400, 9, 9, 10)   # lsr dato
        t.str(9, 31, 8)
        t.mov_de(0, "rs0")             # epfd
        t.movz(1, 1 if sub == 11 else 3)
        t.mov_de(2, "rs1")             # fd
        t.addi(3, 31, 0)
        t.svc(21)                      # epoll_ctl
        t.addi(31, 31, 16)
    elif sub == 13:                    # quita
        _fd_guardia(t, "rs0", _rango("epoll"))
        t.mov_de(9, "rs1")
        t.subi(10, 9, 320)
        t.cmpi(10, 448)
        t.bcond(LO, "fd_ok2")
        t.subi(10, 9, 832)
        t.cmpi(10, 64)
        t.bcond(LO, "fd_ok2")
        t.movn(0, 8)
        t.b("salida")
        t.mark("fd_ok2")
        t.mov_de(0, "rs0")
        t.movz(1, 2)                   # EPOLL_CTL_DEL
        t.mov_de(2, "rs1")
        t.movz(3, 0)
        t.svc(21)                      # epoll_ctl
    elif sub in (14, 15):              # espera/espera0
        _fd_guardia(t, "rs0", _rango("epoll"))
        # rs0=epfd rs1=ptr rs2=max. El kernel ARM
        # escribe eventos de 16 B; el layout void en
        # arena es 12 B. Buffer temporal mmap max*16,
        # epoll_pwait ahi y compactacion 16->12 al
        # puntero del programa. max<=0 va directo al
        # kernel pa' conservar su -errno exacto.
        t.subi(31, 31, 48)
        t.mov_de(9, "rs0")
        t.str(9, 31, 0)                # epfd
        t.mov_de(10, "rs1")
        t.str(10, 31, 8)               # ptr
        t.mov_de(11, "rs2")
        t.str(11, 31, 16)              # max
        t.cmpi(11, 0)
        t.bcond(LE, "directo")
        t.movz(12, 4)
        t.reg3(0x9AC02000, 12, 11, 12) # size=max*16
        t.str(12, 31, 24)
        t.movz(0, 0)
        t.mov(1, 12)
        t.movz(2, 3)                   # PROT_READ|WRITE
        t.movz(3, 34)                  # PRIVATE|ANON
        t.movn(4, 0)                   # fd=-1
        t.movz(5, 0)
        t.svc(222)                     # mmap
        t.cmpi(0, 0)
        t.bcond(LT, "fin")             # -errno mmap
        t.str(0, 31, 32)               # temp
        t.ldr(0, 31, 0)
        t.ldr(1, 31, 32)
        t.ldr(2, 31, 16)
        if sub == 14:
            t.movn(3, 0)               # timeout -1
        else:
            t.movz(3, 0)               # timeout 0
        t.movz(4, 0)
        t.movz(5, 0)
        t.svc(22)                      # epoll_pwait
        t.str(0, 31, 40)               # resultado
        t.cmpi(0, 0)
        t.bcond(LE, "libera")
        t.movz(15, 0)                  # i
        t.mark("compacta")
        t.ldr(14, 31, 40)
        t.reg3(0xEB00001F, 31, 15, 14) # cmp i,resultado
        t.bcond(GE, "libera")
        t.movz(16, 4)
        t.reg3(0x9AC02000, 16, 15, 16) # i*16
        t.ldr(17, 31, 32)
        t.reg3(0x8B000000, 16, 17, 16) # src=temp+i*16
        t.movz(17, 12)
        t.reg3(0x9B007C00, 17, 15, 17) # i*12
        t.ldr(9, 31, 8)
        t.reg3(0x8B000000, 17, 9, 17)  # dst=ptr+i*12
        t.ldrw(9, 16, 0)               # events u32
        t.strw(9, 17, 0)
        t.ldr(10, 16, 8)               # dato u64
        t.stur(10, 17, 4)              # layout 12 B
        t.addi(15, 15, 1)
        t.b("compacta")
        t.mark("libera")
        t.ldr(0, 31, 32)
        t.ldr(1, 31, 24)
        t.svc(215)                     # munmap, ignorado
        t.ldr(0, 31, 40)
        t.b("fin")
        t.mark("directo")
        t.ldr(0, 31, 0)
        t.ldr(1, 31, 8)
        t.ldr(2, 31, 16)
        if sub == 14:
            t.movn(3, 0)
        else:
            t.movz(3, 0)
        t.movz(4, 0)
        t.movz(5, 0)
        t.svc(22)                      # epoll_pwait
        t.mark("fin")
        t.addi(31, 31, 48)
    else:
        raise AssertionError(sub)
    t.mark("salida")
    t.mov_a("xa", 0)
    return t.fin()




def _ms_a_ts(t, fuente):
    # fuente = registro con ms; deja sec en x11 y
    # nsec en x12, como _ms_a_ts x86.
    t.mov(9, fuente)
    t.const(10, 1000)
    t.reg3(0x9AC00800, 11, 9, 10)      # udiv sec
    t.e(0x9B008000 | (10 << 16) | (9 << 10)
        | (11 << 5) | 12)              # msub resto
    t.const(10, 1000000)
    t.reg3(0x9B007C00, 12, 12, 10)     # mul nsec


def _plantilla_tiempo(sub):
    t = _T()
    if sub in (3, 4, 5):
        _fd_guardia(t, "rs0", _rango("tiempo"))
    if sub == 0:                       # ahora
        t.subi(31, 31, 16)
        t.movz(0, 1)                   # CLOCK_MONOTONIC
        t.addi(1, 31, 0)
        t.svc(113)                     # clock_gettime
        t.cmpi(0, 0)
        t.bcond(LT, "fin")
        t.ldr(9, 31, 8)                # nsec
        t.const(10, 1000000)
        t.reg3(0x9AC00800, 9, 9, 10)   # ms parte
        t.ldr(0, 31, 0)                # sec
        t.const(10, 1000)
        t.reg3(0x9B007C00, 0, 0, 10)
        t.reg3(0x8B000000, 0, 0, 9)    # sec*1000+ms
        t.mark("fin")
        t.addi(31, 31, 16)
    elif sub == 1:                     # duerme
        t.subi(31, 31, 16)
        t.mov_de(9, "rs0")
        _ms_a_ts(t, 9)
        t.str(11, 31, 0)
        t.str(12, 31, 8)
        t.addi(0, 31, 0)
        t.movz(1, 0)
        t.svc(101)                     # nanosleep
        t.addi(31, 31, 16)
    elif sub == 2:                     # crea
        t.movz(0, 1)                   # CLOCK_MONOTONIC
        t.const(1, 2048)               # TFD_NONBLOCK
        t.svc(85)                      # timerfd_create
        _fd_mueve(t, "tiempo")
    elif sub == 3:                     # arma
        t.subi(31, 31, 32)
        t.mov_de(13, "rs0")            # fd
        t.mov_de(9, "rs1")             # ms
        _ms_a_ts(t, 9)
        t.str(11, 31, 0)               # intervalo sec
        t.str(12, 31, 8)
        t.str(11, 31, 16)              # valor sec
        t.str(12, 31, 24)
        t.mov(0, 13)
        t.movz(1, 0)
        t.addi(2, 31, 0)
        t.movz(3, 0)
        t.svc(86)                      # timerfd_settime
        t.addi(31, 31, 32)
    elif sub == 4:                     # lee
        t.subi(31, 31, 16)
        t.mov_de(0, "rs0")
        t.addi(1, 31, 0)
        t.movz(2, 8)
        t.svc(63)                      # read
        t.cmpi(0, 8)
        t.bcond(NE, "fin")
        t.ldr(0, 31, 0)                # expiraciones
        t.mark("fin")
        t.addi(31, 31, 16)
    elif sub == 5:                     # cierra
        t.mov_de(0, "rs0")
        t.svc(57)                      # close
    elif sub == 6:                     # pared v138
        t.subi(31, 31, 16)
        t.movz(0, 0)                   # CLOCK_REALTIME
        t.addi(1, 31, 0)
        t.svc(113)                     # clock_gettime
        t.cmpi(0, 0)
        t.bcond(LT, "fin")
        t.ldr(0, 31, 0)                # sec unix
        t.mark("fin")
        t.addi(31, 31, 16)
    else:
        raise AssertionError(sub)
    t.mark("salida")
    t.mov_a("xa", 0)
    return t.fin()



# Plantillas HILO v72 del programa emitido, misma
# semantica x86 (src/voidc.py): LANZA clone con
# pila mmap de 1 MiB, asa [tid u32, resultado] al
# inicio del bloque y asa guardada en [sp] inicial
# del hijo pa' SALIDA; el hijo hereda los 8
# registros void con a=0 y el padre recibe el asa
# o 0 si mmap/clone falla. ESPERA futex sobre tid
# (WAIT sin privado: el cleartid despierta
# compartido, como x86) y munmap al unir. ATOM con
# ldxr/stxr en bucle. FUTEX privados en la palabra
# u32 de a. BARRERA dmb ish. Solo x0..x17 y pila
# balanceada: x19..x26 void, x27 argv y x30 se
# preservan salvo el destino xa.
def _plantilla_lanza():
    t = _T()
    t.movz(0, 0)
    t.const(1, 1048576)
    t.movz(2, 3)                       # RW
    t.const(3, 0x20022)                # PRIV|ANON|STACK
    t.movn(4, 0)                       # fd=-1
    t.movz(5, 0)
    t.svc(222)                         # mmap
    t.cmpi(0, 0)
    t.bcond(LT, "err0")
    t.mov(9, 0)                        # asa
    t.const(10, 1048560)
    t.reg3(0x8B000000, 1, 9, 10)       # pila hijo
    t.str(9, 1, 0)                     # [sp hijo]=asa
    t.const(0, 0x350F00)               # flags clone
    t.mov(2, 9)                        # ptid=asa
    t.movz(3, 0)                       # tls=0
    t.mov(4, 9)                        # ctid=asa
    t.svc(220)                         # clone
    t.cbz(0, "hijo")
    t.cmpi(0, 0)
    t.bcond(LT, "clone_err")
    t.mov(0, 9)
    t.b("have")
    t.mark("clone_err")
    t.mov(0, 9)
    t.const(1, 1048576)
    t.svc(215)                         # munmap
    t.movz(0, 0)
    t.b("have")
    t.mark("err0")
    t.movz(0, 0)
    t.b("have")
    t.mark("hijo")
    hijo = len(t.items)
    t.e(0)
    t.e(0)                             # mov xa,0 + b etiq
    t.mark("have")
    t.mov_a("xa", 0)
    items = t.fin()
    return items[:hijo], items[hijo + 2:]


LANZA_PRE, LANZA_POST = _plantilla_lanza()


def _plantilla_hilo(sub):
    t = _T()
    if sub == 1:                       # espera
        t.mov_de(9, "rs0")             # asa
        t.cbz(9, "err")
        t.mark("loop")
        t.ldrw(10, 9, 0)               # tid u32
        t.cbz(10, "done")
        t.mov(0, 9)
        t.movz(1, 0)                   # FUTEX_WAIT
        t.mov(2, 10)
        t.movz(3, 0)
        t.svc(98)                      # futex
        t.b("loop")
        t.mark("done")
        t.ldr(10, 9, 8)                # resultado
        t.mov(0, 9)
        t.const(1, 1048576)
        t.svc(215)                     # munmap
        t.mov(0, 10)
        t.b("fin")
        t.mark("err")
        t.movn(0, 0)                   # -1
        t.mark("fin")
        t.mov_a("xa", 0)
    elif sub == 2:                     # salida
        t.ldr(9, 31, 0)                # asa en [sp]
        t.e((0xF9000520, "xa", 0))     # str xa,[x9,#8]
        t.movz(0, 0)
        t.svc(93)                      # exit de hilo
        t.e(0xD4200000)                # brk
    elif sub in (3, 4):                # atom suma/cas
        t.mov_de(12, "rs0")            # addr
        t.mov_de(13, "rs1")            # val
        if sub == 4:
            t.mov_de(14, "xa")         # esperado
        t.mark("loop")
        t.e(0xC85F7C00 | (12 << 5) | 9)        # ldxr
        if sub == 3:
            t.reg3(0x8B000000, 10, 9, 13)      # add
            t.e(0xC8007C00 | (11 << 16)
                | (12 << 5) | 10)              # stxr
        else:
            t.reg3(0xEB00001F, 31, 9, 14)      # cmp
            t.bcond(NE, "done")
            t.e(0xC8007C00 | (11 << 16)
                | (12 << 5) | 13)              # stxr
        t.cbnz(11, "loop")
        t.mark("done")
        t.mov_a("xa", 9)               # valor viejo
    elif sub in (5, 6):                # futex
        t.mov_de(0, "xa")              # addr
        t.movz(1, 128 if sub == 5 else 129)
        t.mov_de(2, "rs0")             # val/cuenta
        t.movz(3, 0)
        t.svc(98)                      # futex
    elif sub == 7:                     # barrera
        t.e(0xD5033BBF)                # dmb ish
    else:
        raise AssertionError(sub)
    return t.fin()


PLANTILLAS_HILO = {sub: _plantilla_hilo(sub)
                   for sub in range(1, 8)}


PLANTILLAS_TIEMPO = {sub: _plantilla_tiempo(sub)
                     for sub in range(7)}


# Plantilla AZAR v85: buf en rs0, largo en rs1,
# flags 0 clavados, getrandom aarch64 278, sale
# bytes o -errno en xa al final (a puede ser una
# fuente). Solo x0..x2/x8: void x19..x26 intactos.
def _plantilla_azar():
    t = _T()
    t.mov_de(0, "rs0")                 # buf
    t.mov_de(1, "rs1")                 # largo
    t.movz(2, 0)                       # flags=0
    t.svc(278)                         # getrandom
    t.mov_a("xa", 0)
    return t.fin()


PLANTILLA_AZAR = _plantilla_azar()


PLANTILLAS_RED = {0: _plantilla_escucha_conecta(False),
                  2: _plantilla_escucha_conecta(True)}
for _sub in (1, 3, 4, 5, 6, 7, 8, 9):
    PLANTILLAS_RED[_sub] = _plantilla_red_simple(_sub)
for _sub in (10, 11, 12, 13, 14, 15):
    PLANTILLAS_RED[_sub] = _plantilla_epoll(_sub)


def _sockaddr_local6(t):
    # Marco 48 B: sockaddr_in6 ::1:puerto en [sp]
    # (28 B, puerto = rs0 ya chequeado, bytes de
    # red), optval=1 en [sp+32]. La direccion ::1
    # es literal: no hay forma de expresar otra,
    # ni :: ni externa.
    t.subi(31, 31, 48)
    t.movz(10, 65535)
    t.e((0x8A000000 | (10 << 16) | 9, "rs0", 5))
    # and x9, x<rs0>, x10 (puerto u16 util)
    t.movz(11, 8)
    t.reg3(0x9AC02400, 10, 9, 11)      # lsr x10,x9,#8
    t.strb(10, 31, 2)
    t.strb(9, 31, 3)
    t.movz(9, 10)
    t.strb(9, 31, 0)                   # AF_INET6
    t.movz(9, 0)
    t.strb(9, 31, 1)
    t.strw(9, 31, 4)                   # flowinfo=0
    t.str(9, 31, 8)                    # addr 0..7
    t.str(9, 31, 16)                   # addr 8..15=0
    t.movz(9, 1)
    t.strb(9, 31, 23)                  # addr[15]=1 (::1)
    t.movz(9, 0)
    t.strw(9, 31, 24)                  # scope=0
    t.movz(9, 1)
    t.str(9, 31, 32)                   # optval=1


def _plantilla_escucha6():
    # Entra puerto en rs0, sale fd en xa o -errno.
    # socket(AF_INET6, SOCK_STREAM, 0),
    # SO_REUSEADDR e IPV6_V6ONLY=1 (nivel 41,
    # opcion 26: ni mapeo v4), bind 28 B, listen.
    # Fallo de bind/listen cierra y devuelve el
    # -errno original, igual que x86.
    t = _T()
    _chequea_puerto(t)
    _sockaddr_local6(t)
    t.movz(0, 10)
    t.movz(1, 1)
    t.movz(2, 0)
    t.svc(198)                         # socket
    t.cmpi(0, 0)
    t.bcond(LT, "fin")
    t.mov(9, 0)                        # fd
    t.mov(0, 9)
    t.movz(1, 1)                   # SOL_SOCKET
    t.movz(2, 2)                   # SO_REUSEADDR
    t.addi(3, 31, 32)
    t.movz(4, 4)
    t.svc(208)                     # setsockopt, ignorado
    t.mov(0, 9)
    t.movz(1, 41)                  # IPPROTO_IPV6
    t.movz(2, 26)                  # IPV6_V6ONLY
    t.addi(3, 31, 32)
    t.movz(4, 4)
    t.svc(208)                     # setsockopt, ignorado
    t.mov(0, 9)
    t.addi(1, 31, 0)
    t.movz(2, 28)
    t.svc(200)                     # bind
    t.cmpi(0, 0)
    t.bcond(LT, "err")
    t.mov(0, 9)
    t.movz(1, 128)
    t.svc(201)                     # listen
    t.cmpi(0, 0)
    t.bcond(LT, "err")
    t.mov(0, 9)
    t.b("mueve")
    t.mark("err")
    t.mov(10, 0)                       # -errno
    t.mov(0, 9)
    t.svc(57)                          # close
    t.mov(0, 10)
    t.b("fin")
    t.mark("mueve")
    _fd_mueve(t, "red6_escucha")
    _cierra_puerto(t, 48)
    return t.fin()


def _plantilla_puerto6():
    # getsockname con marco sockaddr_in6 entero
    # de 28 B (sin truncar), puerto en +2/+3.
    t = _T()
    _fd_guardia(t, "rs0",
                _rango("red6_escucha", "red6_conexion"))
    t.subi(31, 31, 48)
    t.movz(9, 28)
    t.str(9, 31, 32)               # largo sockaddr
    t.mov_de(0, "rs0")
    t.addi(1, 31, 0)
    t.addi(2, 31, 32)
    t.svc(204)                     # getsockname
    t.cmpi(0, 0)
    t.bcond(LT, "fin")
    t.ldrb(9, 31, 2)
    t.ldrb(10, 31, 3)
    t.movz(11, 8)
    t.reg3(0x9AC02000, 9, 9, 11)   # lsl x9,x9,#8
    t.reg3(0xAA000000, 0, 9, 10)   # orr puerto
    t.mark("fin")
    t.addi(31, 31, 48)
    t.mark("salida")
    t.mov_a("xa", 0)
    return t.fin()


PLANTILLAS_RED6 = {0: _plantilla_escucha6(),
                   6: _plantilla_puerto6()}
for _sub in (1, 3, 4, 5, 8, 9):
    PLANTILLAS_RED6[_sub] = _plantilla_red_simple(
        _sub, "red6")


# Plantillas ARCHIVO v74 del programa emitido,
# misma semantica x86 (src/voidc.py): ABRE_* entra
# ruta en rs0 (texto NUL en arena) y la plantilla
# confina al cwd: ptr nulo -14, vacia -2,
# absoluta o componente ".." -18, mas de 4096 B
# -36; despues openat2 (437) AT_FDCWD con
# RESOLVE_BENEATH|NO_MAGICLINKS (0x0a), asi un
# symlink que sale del cwd tambien da -18 en el
# kernel. v192 inode: regular con st_nlink>1 se
# cierra y da -18; escribir trunca tras el chequeo.
# O_CLOEXEC siempre, modo 0644 al crear.
# Resto: lee read 63, escribe write 64, cierra
# close 57, tamano fstat 80 (st_size en +48 del
# stat ARM de 128 B), busca lseek 62, sincroniza
# fsync 82, lee-en pread64 67, escribe-en
# pwrite64 68, trunca ftruncate 46. Solo x0..x17
# y pila balanceada: x19..x26 void, x27 argv y
# x30 se preservan salvo el destino xa, que se
# escribe al final (a puede ser una fuente).
def _plantilla_abre_archivo(flags, modo, truncar=False,
                            familia="archivo_leer"):
    t = _T()
    t.mov_de(9, "rs0")                 # ruta
    t.cbz(9, "err14")
    t.ldrb(10, 9, 0)
    t.cbz(10, "err2")                  # vacia
    t.cmpi(10, 47)                     # '/'
    t.bcond(EQ, "err18")               # absoluta
    t.mov(11, 9)                       # inicio comp.
    t.mov(12, 9)                       # escaneo
    t.mov(13, 9)                       # inicio ruta
    t.mark("scan")
    t.ldrb(10, 12, 0)
    t.cbz(10, "ultimo")                # NUL
    t.cmpi(10, 47)
    t.bcond(EQ, "comp")
    t.addi(12, 12, 1)
    t.reg3(0xCB000000, 10, 12, 13)     # largo parcial
    t.const(14, 4097)
    t.reg3(0xEB00001F, 31, 10, 14)     # cmp largo,4097
    t.bcond(HS, "err36")               # larga, como x86
    t.b("scan")
    t.mark("comp")                     # fin de comp.
    t.reg3(0xCB000000, 10, 12, 11)
    t.cmpi(10, 2)
    t.bcond(NE, "sig")
    t.ldrb(10, 11, 0)
    t.cmpi(10, 46)                     # '.'
    t.bcond(NE, "sig")
    t.ldrb(10, 11, 1)
    t.cmpi(10, 46)
    t.bcond(EQ, "err18")               # componente ".."
    t.mark("sig")
    t.addi(12, 12, 1)
    t.mov(11, 12)
    t.b("scan")
    t.mark("ultimo")
    t.reg3(0xCB000000, 10, 12, 11)
    t.cmpi(10, 2)
    t.bcond(NE, "abre")
    t.ldrb(10, 11, 0)
    t.cmpi(10, 46)
    t.bcond(NE, "abre")
    t.ldrb(10, 11, 1)
    t.cmpi(10, 46)
    t.bcond(EQ, "err18")
    t.mark("abre")
    t.subi(31, 31, 32)                 # open_how 24 B
    t.const(10, flags)
    t.str(10, 31, 0)
    t.const(10, modo)
    t.str(10, 31, 8)
    t.movz(10, 10)                     # resolve 0x0a
    t.str(10, 31, 16)
    t.movn(0, 99)                      # AT_FDCWD
    t.mov(1, 9)                        # ruta
    t.addi(2, 31, 0)                   # &how
    t.movz(3, 24)                      # sizeof how
    t.svc(437)                         # openat2
    t.cmpi(0, 0)
    t.bcond(LT, "fin32")               # -errno
    t.mov(9, 0)                        # fd
    t.subi(31, 31, 128)                # stat
    t.mov(0, 9)
    t.addi(1, 31, 0)
    t.svc(80)                          # fstat
    t.cmpi(0, 0)
    t.bcond(LT, "cierra_err")
    t.ldrw(10, 31, 16)                 # st_mode
    t.const(11, 0o170000)
    t.reg3(0x8A000000, 10, 10, 11)     # and S_IFMT
    t.const(11, 0o100000)
    t.reg3(0xEB00001F, 31, 10, 11)     # cmp S_IFREG
    t.bcond(NE, "inode_ok")
    t.ldrw(10, 31, 20)                 # st_nlink
    t.cmpi(10, 1)
    t.bcond(HI, "inode_err")           # hardlink
    t.mark("inode_ok")
    t.mov(0, 9)                        # fd
    if truncar:
        t.movz(1, 0)
        t.svc(46)                      # ftruncate
        t.cmpi(0, 0)
        t.bcond(LT, "cierra_err")
        t.mov(0, 9)
    _fd_mueve(t, familia)
    t.b("fin_stat")
    t.mark("inode_err")
    t.mov(0, 9)
    t.svc(57)                          # close
    t.movn(0, 17)                      # -18
    t.b("fin_stat")
    t.mark("cierra_err")
    t.mov(10, 0)                       # -errno
    t.mov(0, 9)
    t.svc(57)                          # close
    t.mov(0, 10)
    t.mark("fin_stat")
    t.addi(31, 31, 128)
    t.mark("fin32")
    t.addi(31, 31, 32)
    t.b("fin")
    t.mark("err14")
    t.movn(0, 13)                      # -14
    t.b("fin")
    t.mark("err2")
    t.movn(0, 1)                       # -2
    t.b("fin")
    t.mark("err18")
    t.movn(0, 17)                      # -18
    t.b("fin")
    t.mark("err36")
    t.movn(0, 35)                      # -36
    t.mark("fin")
    t.mov_a("xa", 0)
    return t.fin()


def _plantilla_archivo(sub):
    if sub == 0:                       # abre-leer
        return _plantilla_abre_archivo(0x80000, 0)
    if sub == 1:                       # abre-escribir
        return _plantilla_abre_archivo(
            0x80041, 0o644, truncar=True,
            familia="archivo_escribir")
    if sub == 8:                       # abre-agregar
        return _plantilla_abre_archivo(
            0x80441, 0o644, familia="archivo_escribir")
    t = _T()
    if sub in (2, 9):
        _fd_guardia(t, "rs0", _rango("archivo_leer"))
    elif sub in (3, 7, 10, 11, 12):
        _fd_guardia(t, "rs0",
                    _rango("archivo_escribir"))
    elif sub in (4, 5, 6):
        _fd_guardia(t, "rs0", _rango(
            "archivo_leer", "archivo_escribir"))
    if sub in (2, 3, 6, 9, 10):
        # lee/escribe/busca/lee-en/escribe-en:
        # fd rs0, buf/pos rs1, largo/desde rs2 y
        # pos rs3 solo en lee-en/escribe-en.
        t.mov_de(0, "rs0")
        t.mov_de(1, "rs1")
        t.mov_de(2, "rs2")
        if sub in (9, 10):
            t.mov_de(3, "rs3")
        t.svc({2: 63, 3: 64, 6: 62,
               9: 67, 10: 68}[sub])
    elif sub == 11:                    # trunca
        t.mov_de(0, "rs0")
        t.mov_de(1, "rs1")
        t.svc(46)                      # ftruncate
    elif sub == 5:                     # tamano
        t.subi(31, 31, 128)
        t.mov_de(0, "rs0")
        t.addi(1, 31, 0)
        t.svc(80)                      # fstat
        t.cmpi(0, 0)
        t.bcond(LT, "fin")
        t.ldr(0, 31, 48)               # st_size
        t.mark("fin")
        t.addi(31, 31, 128)
    elif sub in (4, 7):                # cierra/sincroniza
        t.mov_de(0, "rs0")
        t.svc(57 if sub == 4 else 82)
    elif sub == 12:                    # candado flock
        t.mov_de(0, "rs0")
        t.movz(1, 2)                   # LOCK_EX
        t.svc(32)                      # flock aarch64
    else:
        raise AssertionError(sub)
    t.mark("salida")
    t.mov_a("xa", 0)
    return t.fin()


PLANTILLAS_ARCHIVO = {sub: _plantilla_archivo(sub)
                      for sub in range(13)}


# Plantillas EXTERNA v81 del programa emitido,
# misma semantica v80 x86 (src/voidc.py): marco
# de pila 4224 B (timespec 0, sockaddr/fd-lista
# 16, resultado/fd-io 32, buf 40, fd-conecta/
# largo-io 48, instante 56, lista de revocacion
# 64..4161, open_how 4168, ruta fija 4192).
# Solo x0..x17 y pila balanceada: x19..x26 void,
# x27 argv y x30 se preservan salvo el destino
# xa, que se escribe al final. Syscalls aarch64:
# clock_gettime 113, openat2 437, read 63,
# close 57, socket 198, connect 203, sendto 206.
# Pieza ("k", reg, fuente, trozo) = movz/movk
# fijo del inmediato de la llave (destino,
# llave_b, huella, cad, id) parcheado por el
# compilador desde el grafo, nunca de registros
# del programa.
EXT_MARCO_A, EXT_MARCO_B = 4080, 144   # suma 4224
EXT_HOW, EXT_RUTA = 4168, 4192


def _ext_marco(t, abre):
    if abre:
        t.subi(31, 31, EXT_MARCO_A)
        t.subi(31, 31, EXT_MARCO_B)
    else:
        t.addi(31, 31, EXT_MARCO_A)
        t.addi(31, 31, EXT_MARCO_B)


def _ext_chequeo(t, cad_fuente="cad", id_fuente="id"):
    # Caducidad + revocacion antes de tocar la
    # red, como _ext_chequeo x86. Sale x0=0 ok,
    # -1001 caducada, -1002 revocada o -1003 sin
    # lista legible/reloj (fail-closed: sin lista
    # no hay externa). Instante unix en [sp+56]
    # (0 si el reloj falla). La lista es el
    # archivo fijo void-externa.revoca del cwd,
    # ids decimales separados por blanco, max
    # 4096 B, openat2 RESOLVE_BENEATH|NO_MAGIC.
    t.str(31, 31, 56)                  # instante=0
    t.movz(0, 0)                       # CLOCK_REALTIME
    t.addi(1, 31, 0)
    t.svc(113)                         # clock_gettime
    t.cmpi(0, 0)
    t.bcond(LT, "q_sin")
    t.ldr(9, 31, 0)
    t.str(9, 31, 56)                   # instante
    t.const_k(10, cad_fuente, 2)
    t.reg3(0xEB00001F, 31, 9, 10)      # cmp ahora,cad
    t.bcond(HS, "q_caducada")
    ruta = voidc.EXTERNA_LISTA.encode() + b"\0"
    ruta += b"\0" * (24 - len(ruta))
    for i in range(0, 24, 8):
        t.const(9, int.from_bytes(ruta[i:i + 8],
                                  "little"))
        t.str(9, 31, EXT_RUTA + i)
    t.const(9, 0x80000)                # O_RDONLY|CLOEXEC
    t.str(9, 31, EXT_HOW)
    t.movz(9, 0)
    t.str(9, 31, EXT_HOW + 8)          # modo 0
    t.movz(9, 10)                      # BENEATH|NO_MAGIC
    t.str(9, 31, EXT_HOW + 16)
    t.movn(0, 99)                      # AT_FDCWD
    t.addi(1, 31, EXT_MARCO_A)
    t.addi(1, 1, EXT_RUTA - EXT_MARCO_A)
    t.addi(2, 31, EXT_MARCO_A)
    t.addi(2, 2, EXT_HOW - EXT_MARCO_A)
    t.movz(3, 24)                      # sizeof how
    t.svc(437)                         # openat2
    t.cmpi(0, 0)
    t.bcond(LT, "q_sin")
    t.str(0, 31, 16)                   # fd lista
    t.movz(10, 0)                      # total
    t.mark("q_lee")
    t.const(11, 4097)
    t.reg3(0xEB00001F, 31, 10, 11)
    t.bcond(HS, "q_cierra_sin")
    t.ldr(0, 31, 16)
    t.addi(1, 31, 64)
    t.reg3(0x8B000000, 1, 1, 10)       # buf+total
    t.const(11, 4097)
    t.reg3(0xCB000000, 2, 11, 10)      # 4097-total
    t.svc(63)                          # read
    t.cmpi(0, 0)
    t.bcond(LT, "q_cierra_sin")
    t.cbz(0, "q_leido")
    t.reg3(0x8B000000, 10, 10, 0)
    t.b("q_lee")
    t.mark("q_leido")
    t.const(11, 4096)
    t.reg3(0xEB00001F, 31, 10, 11)
    t.bcond(HI, "q_cierra_sin")          # lista grande
    t.ldr(0, 31, 16)
    t.svc(57)                          # close
    t.addi(9, 31, 64)                  # cursor
    t.reg3(0x8B000000, 11, 9, 10)      # fin
    t.movz(12, 0)                      # valor
    t.movz(13, 0)                      # en_num
    t.const_k(17, id_fuente, 2)
    t.mark("q_parse")
    t.reg3(0xEB00001F, 31, 9, 11)
    t.bcond(HS, "q_parse_fin")
    t.ldrb(14, 9, 0)
    t.addi(9, 9, 1)
    t.cmpi(14, 48)                     # '0'
    t.bcond(LO, "q_sep")
    t.cmpi(14, 57)                     # '9'
    t.bcond(HI, "q_sep")
    t.subi(14, 14, 48)
    t.movz(15, 10)
    t.reg3(0x9B007C00, 12, 12, 15)     # valor*=10
    t.reg3(0x8B000000, 12, 12, 14)
    t.const(15, 0xFFFFFFFF)
    t.reg3(0xEB00001F, 31, 12, 15)
    t.bcond(HI, "q_sin")                 # id sobre u32
    t.movz(13, 1)
    t.b("q_parse")
    t.mark("q_sep")
    for blanco in (32, 9, 10, 13):
        t.cmpi(14, blanco)
        t.bcond(EQ, "q_blanco")
    t.b("q_sin")                         # byte ajeno
    t.mark("q_blanco")
    t.cbz(13, "q_parse")
    t.reg3(0xEB00001F, 31, 12, 17)
    t.bcond(EQ, "q_revocada")
    t.movz(12, 0)
    t.movz(13, 0)
    t.b("q_parse")
    t.mark("q_parse_fin")
    t.cbz(13, "q_ok")
    t.reg3(0xEB00001F, 31, 12, 17)
    t.bcond(EQ, "q_revocada")
    t.mark("q_ok")
    t.movz(0, 0)
    t.b("q_fin")
    t.mark("q_caducada")
    t.movn(0, 1000)                    # -1001
    t.b("q_fin")
    t.mark("q_revocada")
    t.movn(0, 1001)                    # -1002
    t.b("q_fin")
    t.mark("q_cierra_sin")
    t.ldr(0, 31, 16)
    t.svc(57)                          # close
    t.mark("q_sin")
    t.movn(0, 1002)                    # -1003
    t.mark("q_fin")



def _ext_plazo_conecta(t, emite_sockaddr):
    # v199 espejo x86: SO_RCV/SNDTIMEO 1.5 s,
    # connect no bloqueante + ppoll 1500 ms +
    # SO_ERROR, restaura bloqueante. Plazo por
    # operacion, no total (goteo residual).
    # fd en [sp+48], scratch [sp+96..136].
    t.movz(9, 1)
    t.str(9, 31, 96)                   # timeval sec
    t.const(9, 500000)
    t.str(9, 31, 104)                  # usec
    for opt in (20, 21):
        t.ldr(0, 31, 48)
        t.movz(1, 1)                   # SOL_SOCKET
        t.movz(2, opt)
        t.addi(3, 31, 96)
        t.movz(4, 16)
        t.svc(208)                     # setsockopt
        t.cmpi(0, 0)
        t.bcond(LT, "plazo_error")
    t.ldr(0, 31, 48)
    t.movz(1, 3)                       # F_GETFL
    t.movz(2, 0)
    t.svc(25)                          # fcntl
    t.cmpi(0, 0)
    t.bcond(LT, "plazo_error")
    t.str(0, 31, 128)                  # flags
    t.const(9, 2048)                   # O_NONBLOCK
    t.reg3(0xAA000000, 2, 0, 9)        # orr
    t.ldr(0, 31, 48)
    t.movz(1, 4)                       # F_SETFL
    t.svc(25)
    t.cmpi(0, 0)
    t.bcond(LT, "plazo_error")
    emite_sockaddr(t)
    t.svc(203)                         # connect
    t.cmpi(0, 0)
    t.bcond(GE, "plazo_restaura")
    t.const(9, (1 << 64) - 115)        # EINPROGRESS
    t.reg3(0xEB00001F, 31, 0, 9)
    t.bcond(NE, "plazo_error")
    t.mark("plazo_espera")
    t.ldr(9, 31, 48)
    t.strw(9, 31, 112)                 # pollfd fd
    t.movz(9, 4)                       # POLLOUT
    t.strh(9, 31, 116)
    t.movz(9, 0)
    t.strh(9, 31, 118)                 # revents
    t.movz(9, 1)
    t.str(9, 31, 120)                  # timespec sec
    t.const(9, 500000000)
    t.str(9, 31, 128)                  # nsec
    t.addi(0, 31, 112)
    t.movz(1, 1)
    t.addi(2, 31, 120)
    t.movz(3, 0)
    t.movz(4, 0)
    t.svc(73)                          # ppoll
    t.const(9, (1 << 64) - 4)          # EINTR
    t.reg3(0xEB00001F, 31, 0, 9)
    t.bcond(EQ, "plazo_espera")
    t.cmpi(0, 0)
    t.bcond(LT, "plazo_error")
    t.cbnz(0, "plazo_soerror")
    t.movn(0, 109)                     # -110 ETIMEDOUT
    t.b("plazo_error")
    t.mark("plazo_soerror")
    t.str(31, 31, 120)                 # so_error=0
    t.movz(9, 4)
    t.str(9, 31, 128)                  # len (pisa flags)
    t.ldr(0, 31, 48)
    t.movz(1, 1)
    t.movz(2, 4)                       # SO_ERROR
    t.addi(3, 31, 120)
    t.addi(4, 31, 128)
    t.svc(209)                         # getsockopt
    t.cmpi(0, 0)
    t.bcond(LT, "plazo_error")
    t.ldrw(0, 31, 120)
    t.cbz(0, "plazo_restaura2")
    t.reg3(0xCB000000, 0, 31, 0)       # neg
    t.b("plazo_error")
    t.mark("plazo_restaura2")
    t.ldr(0, 31, 48)
    t.movz(1, 3)
    t.movz(2, 0)
    t.svc(25)
    t.cmpi(0, 0)
    t.bcond(LT, "plazo_error")
    t.str(0, 31, 128)
    t.b("plazo_restaura_flags")
    t.mark("plazo_restaura")
    t.mark("plazo_restaura_flags")
    t.ldr(2, 31, 128)
    t.const(9, 2048)
    t.reg3(0x8A200000, 2, 2, 9)        # bic O_NONBLOCK
    t.ldr(0, 31, 48)
    t.movz(1, 4)
    t.svc(25)
    t.cmpi(0, 0)
    t.bcond(LT, "plazo_error")
    t.b("ok_fd")
    t.mark("plazo_error")
    t.str(0, 31, 32)                   # resultado
    t.ldr(0, 31, 48)
    t.svc(57)                          # close
    t.b("recibo")

def _plantilla_externa_conecta():
    # Entra buf recibo 64 B en rs0, sale fd o
    # negativo en xa. Recibo u64x8: magia
    # VOIDEXT1, destino, caducidad|id<<32, huella,
    # resultado, instante, intencion=1 conecta,
    # FNV-1a64 de los 56 B previos, como x86.
    t = _T()
    _ext_marco(t, True)
    t.mov_de(9, "rs0")
    t.str(9, 31, 40)                   # buf
    t.str(31, 31, 32)                  # resultado=0
    t.ldr(10, 31, 40)
    t.const(9, voidc.EXTERNA_MAGIA)
    t.str(9, 10, 0)
    t.const_k(9, "destino", 3)
    t.str(9, 10, 8)
    t.const_k(9, "llave_b", 4)
    t.str(9, 10, 16)
    t.const_k(9, "huella", 2)
    t.str(9, 10, 24)
    t.movz(9, 0)
    t.str(9, 10, 32)
    t.str(9, 10, 40)
    t.movz(9, 1)                       # intencion
    t.str(9, 10, 48)
    t.movz(9, 0)
    t.str(9, 10, 56)
    _ext_chequeo(t)
    t.str(0, 31, 32)                   # resultado
    t.cbnz(0, "recibo")
    t.movz(0, 2)                       # AF_INET
    t.movz(1, 1)                       # SOCK_STREAM
    t.movz(2, 0)
    t.svc(198)                         # socket
    t.cmpi(0, 0)
    t.bcond(LT, "guarda")
    t.str(0, 31, 48)                   # fd
    def _sockaddr4(t):
        t.movz(9, 2)
        t.strb(9, 31, 16)
        t.movz(9, 0)
        t.strb(9, 31, 17)
        t.const_k(9, "destino", 3)
        t.strw(9, 31, 20)
        t.movz(11, 32)
        t.reg3(0x9AC02400, 10, 9, 11)
        t.movz(11, 8)
        t.reg3(0x9AC02400, 12, 10, 11)
        t.strb(12, 31, 18)
        t.strb(10, 31, 19)
        t.movz(9, 0)
        t.str(9, 31, 24)
        t.ldr(0, 31, 48)
        t.addi(1, 31, 16)
        t.movz(2, 16)
    _ext_plazo_conecta(t, _sockaddr4)
    t.mark("ok_fd")
    t.ldr(0, 31, 48)
    _fd_mueve(t, "externa")
    t.str(0, 31, 32)
    t.b("recibo")
    t.mark("guarda")
    t.str(0, 31, 32)
    t.mark("recibo")
    t.ldr(10, 31, 40)
    t.ldr(9, 31, 32)
    t.str(9, 10, 32)                   # resultado
    t.ldr(9, 31, 56)
    t.str(9, 10, 40)                   # instante
    t.mov(9, 10)                       # cursor FNV
    t.movz(13, 56)
    t.const(0, 14695981039346656037)
    t.const(11, 1099511628211)
    t.mark("fnv")
    t.ldrb(14, 9, 0)
    t.reg3(0xCA000000, 0, 0, 14)       # eor
    t.reg3(0x9B007C00, 0, 0, 11)       # mul primo
    t.addi(9, 9, 1)
    t.subi(13, 13, 1)
    t.cbnz(13, "fnv")
    t.ldr(10, 31, 40)
    t.str(0, 10, 56)                   # FNV-1a64
    t.ldr(0, 31, 32)
    _ext_marco(t, False)
    t.mov_a("xa", 0)
    return t.fin()


def _plantilla_externa_io(sub, cad_fuente="cad",
                          id_fuente="id",
                          familia="externa"):
    # LEE/ESCRIBE con chequeo previo: caducada/
    # revocada/sin lista devuelve el codigo y no
    # lee ni envia un byte. fd rs0, buf rs1,
    # largo rs2, resultado en xa. ESCRIBE es
    # sendto MSG_NOSIGNAL como RED/x86.
    t = _T()
    _fd_guardia(t, "rs0", _rango(familia))
    _ext_marco(t, True)
    t.mov_de(9, "rs0")
    t.str(9, 31, 32)                   # fd
    t.mov_de(9, "rs1")
    t.str(9, 31, 40)                   # buf
    t.mov_de(9, "rs2")
    t.str(9, 31, 48)                   # largo
    _ext_chequeo(t, cad_fuente, id_fuente)
    t.cbnz(0, "fin")
    t.ldr(0, 31, 32)
    t.ldr(1, 31, 40)
    t.ldr(2, 31, 48)
    if sub == 1:                       # lee
        t.svc(63)                      # read
    else:                              # escribe
        t.const(3, 16384)              # MSG_NOSIGNAL
        t.movz(4, 0)
        t.movz(5, 0)
        t.svc(206)                     # sendto
    t.mark("fin")
    _ext_marco(t, False)
    t.mark("salida")
    t.mov_a("xa", 0)
    return t.fin()


def _plantilla_externa_cierra(familia="externa"):
    # CIERRA siempre cierra, ni caducada lo
    # impide; v196 solo su rango.
    t = _T()
    _fd_guardia(t, "rs0", _rango(familia))
    t.mov_de(0, "rs0")
    t.svc(57)                          # close
    t.mark("salida")
    t.mov_a("xa", 0)
    return t.fin()


PLANTILLAS_EXTERNA = {
    0: _plantilla_externa_conecta(),
    1: _plantilla_externa_io(1),
    2: _plantilla_externa_io(2),
    3: _plantilla_externa_cierra(),
}


def _plantilla_externa6_conecta():
    # Como _plantilla_externa_conecta pero
    # AF_INET6, sockaddr_in6 28 B en [sp+64] y
    # recibo VOIDEXT2 de 96 B: magia, hi, lo,
    # meta_a, meta_b, huella, resultado,
    # instante, intencion=1, familia=10, 0, FNV
    # de 88 B. hi/lo inmediatos big-endian como
    # enteros; rev los deja en orden de red.
    t = _T()
    _ext_marco(t, True)
    t.mov_de(9, "rs0")
    t.str(9, 31, 40)
    t.str(31, 31, 32)
    t.ldr(10, 31, 40)
    t.const(9, voidc.EXTERNA6_MAGIA)
    t.str(9, 10, 0)
    t.const_k(9, "hi6", 4)
    t.str(9, 10, 8)
    t.const_k(9, "lo6", 4)
    t.str(9, 10, 16)
    t.const_k(9, "meta6a", 4)
    t.str(9, 10, 24)
    t.const_k(9, "meta6b", 4)
    t.str(9, 10, 32)
    t.const_k(9, "huella", 2)
    t.str(9, 10, 40)
    t.movz(9, 0)
    t.str(9, 10, 48)
    t.str(9, 10, 56)
    t.movz(9, 1)
    t.str(9, 10, 64)
    t.movz(9, 10)
    t.str(9, 10, 72)
    t.movz(9, 0)
    t.str(9, 10, 80)
    t.str(9, 10, 88)
    _ext_chequeo(t, "cad6", "id6")
    t.str(0, 31, 32)
    t.cbnz(0, "recibo")
    t.movz(0, 10)                      # AF_INET6
    t.movz(1, 1)
    t.movz(2, 0)
    t.svc(198)
    t.cmpi(0, 0)
    t.bcond(LT, "guarda")
    t.str(0, 31, 48)
    def _sockaddr6(t):
        t.str(31, 31, 64)
        t.movz(9, 10)
        t.strb(9, 31, 64)
        t.const_k(9, "puerto6", 1)
        t.movz(11, 8)
        t.reg3(0x9AC02400, 12, 9, 11)
        t.strb(12, 31, 66)
        t.strb(9, 31, 67)
        t.const_k(9, "hi6", 4)
        t.e(0xDAC00C00 | (9 << 5) | 9)
        t.str(9, 31, 72)
        t.const_k(9, "lo6", 4)
        t.e(0xDAC00C00 | (9 << 5) | 9)
        t.str(9, 31, 80)
        t.str(31, 31, 88)
        t.ldr(0, 31, 48)
        t.addi(1, 31, 64)
        t.movz(2, 28)
    _ext_plazo_conecta(t, _sockaddr6)
    t.mark("ok_fd")
    t.ldr(0, 31, 48)
    _fd_mueve(t, "externa6")
    t.str(0, 31, 32)
    t.b("recibo")
    t.mark("guarda")
    t.str(0, 31, 32)
    t.mark("recibo")
    t.ldr(10, 31, 40)
    t.ldr(9, 31, 32)
    t.str(9, 10, 48)
    t.ldr(9, 31, 56)
    t.str(9, 10, 56)
    t.mov(9, 10)
    t.movz(13, 88)
    t.const(0, 14695981039346656037)
    t.const(11, 1099511628211)
    t.mark("fnv")
    t.ldrb(14, 9, 0)
    t.reg3(0xCA000000, 0, 0, 14)
    t.reg3(0x9B007C00, 0, 0, 11)
    t.addi(9, 9, 1)
    t.subi(13, 13, 1)
    t.cbnz(13, "fnv")
    t.ldr(10, 31, 40)
    t.str(0, 10, 88)
    t.ldr(0, 31, 32)
    _ext_marco(t, False)
    t.mov_a("xa", 0)
    return t.fin()


PLANTILLAS_EXTERNA6 = {
    0: _plantilla_externa6_conecta(),
    1: _plantilla_externa_io(1, "cad6", "id6",
                             "externa6"),
    2: _plantilla_externa_io(2, "cad6", "id6",
                             "externa6"),
    3: _plantilla_externa_cierra("externa6"),
}


# Plantillas VEC v73: pieza = palabra fija o
# (base, ((campo, corr), ...)) con campos va/va1
# (par NEON destino), vs/vs1 (par fuente), xa
# (escalar destino) y xs (escalar fuente).
# Codificaciones NEON verificadas con clang
# aarch64: movi q,0; add/sub .2d; add/mul .4s;
# and/eor/orr .16b; dup .2d/.4s; umov d/s; ldr/
# str q. Cada sub-op emite el par bajo y alto.
def _vec_reg(base):
    # Escribir el ymm destino pone a cero la mitad
    # alta del zmm ancho del mismo indice (va2/va3),
    # como VEX.256 en x86: sin esto, mezclar VEC y
    # ANCHO del mismo indice diverge entre backends.
    return [(base, (("vs", 16), ("va", 5), ("va", 0))),
            (base, (("vs1", 16), ("va1", 5),
                    ("va1", 0))),
            (0x4F00E400, (("va2", 0),)),
            (0x4F00E400, (("va3", 0),))]

PLANTILLAS_VEC = {
    0: [(0x4F00E400, (("va", 0),)),
        (0x4F00E400, (("va1", 0),)),
        (0x4F00E400, (("va2", 0),)),
        (0x4F00E400, (("va3", 0),))],
    3: _vec_reg(0x4EE08400),    # ADDQ .2d
    4: _vec_reg(0x4E208400),    # ADDD .4s
    5: _vec_reg(0x6E201C00),    # XOR .16b
    6: _vec_reg(0x4E201C00),    # AND .16b
    7: _vec_reg(0x4E209C00),    # MULLD .4s
    14: _vec_reg(0x6EE08400),   # SUBQ .2d
    12: [(0x4EA01C00, (("vs", 16), ("vs", 5),
                        ("va", 0))),
         (0x4EA01C00, (("vs1", 16), ("vs1", 5),
                        ("va1", 0))),
         (0x4F00E400, (("va2", 0),)),
         (0x4F00E400, (("va3", 0),))],
    8: [(0x4E080C00, (("xs", 5), ("va", 0))),
        (0x4E080C00, (("xs", 5), ("va1", 0))),
        (0x4F00E400, (("va2", 0),)),
        (0x4F00E400, (("va3", 0),))],
    9: [(0x4E040C00, (("xs", 5), ("va", 0))),
        (0x4E040C00, (("xs", 5), ("va1", 0))),
        (0x4F00E400, (("va2", 0),)),
        (0x4F00E400, (("va3", 0),))],
    # REDQ: derrama q16 (va2 de ANCHO 0), suma
    # q16.2d=vs+vs1, xa=d[0]+d[1], restaura q16.
    10: [0xD10043FF, 0x3D8003F0,
         (0x4EE08410, (("vs1", 16), ("vs", 5))),
         (0x4E083E00, (("xa", 0),)),
         0x4E183E09,
         (0x8B090000, (("xa", 5), ("xa", 0))),
         0x3DC003F0, 0x910043FF],
    # REDD: add q16.4s,vs,vs1; xa=suma u64 de las
    # 4 lanes u32 (umov w extiende con cero).
    11: [0xD10043FF, 0x3D8003F0,
         (0x4E208410, (("vs1", 16), ("vs", 5))),
         (0x0E043E00, (("xa", 0),)),
         0x0E0C3E09,
         (0x8B090000, (("xa", 5), ("xa", 0))),
         0x0E143E09,
         (0x8B090000, (("xa", 5), ("xa", 0))),
         0x0E1C3E09,
         (0x8B090000, (("xa", 5), ("xa", 0))),
         0x3DC003F0, 0x910043FF],
    # UPPER: vzeroupper: bits 128..511 a cero en
    # los 8 registros: q impares y q16..31, igual
    # que ANCHO UPPER.
    15: [0x4F00E400 | r for r in list(range(1, 16, 2))
         + list(range(16, 32))],
}
# Memoria VEC tras la direccion en x9 emitido.
PLANTILLAS_VEC_MEM = {
    1: [(0x3DC00120, (("va", 0),)),
        (0x3DC00520, (("va1", 0),)),
        (0x4F00E400, (("va2", 0),)),
        (0x4F00E400, (("va3", 0),))],
    2: [(0x3D800120, (("va", 0),)),
        (0x3D800520, (("va1", 0),))],
    13: [0xD10083FF, 0x3D8003F0, 0x3D8043F1,
         0x3DC00130, 0x3DC00531,
         (0x4EF08400, (("va", 5), ("va", 0))),
         (0x4EF08400, (("va1", 5), ("va1", 0))),
         0x3DC003F0, 0x3DC043F1, 0x910083FF,
         (0x4F00E400, (("va2", 0),)),
         (0x4F00E400, (("va3", 0),))],
}
# ADDQM segundo add usa q17, no q16: se corrige
# la base del par alto (rm=17 en bits 16..20).
PLANTILLAS_VEC_MEM[13][6] = (
    0x4EE08400 | (17 << 16),
    (("va1", 5), ("va1", 0)))

# Plantillas ANCHO v79: ancho r = q2r (va),
# q2r+1 (va1), q16+2r (va2), q17+2r (va3); la
# fuente igual con vs..vs3. Campos va/va1/va2/
# va3, vs/vs1/vs2/vs3, xa escalar destino, xs
# escalar fuente y vscr q derramado en ADDQM.
# Codificaciones NEON verificadas con clang
# aarch64 (movi/ldr/str q, add/sub .2d, add/mul
# .4s, and/eor/orr .16b, dup .2d/.4s, umov
# d/s): las mismas bases de VEC por trozo.
def _ancho_reg(base):
    return [(base, (("vs", 16), ("va", 5), ("va", 0))),
            (base, (("vs1", 16), ("va1", 5),
                    ("va1", 0))),
            (base, (("vs2", 16), ("va2", 5),
                    ("va2", 0))),
            (base, (("vs3", 16), ("va3", 5),
                    ("va3", 0)))]


def _ancho_red(es_q):
    # xa = suma de lanes de vs,vs1,vs2,vs3: umov
    # primera lane a xa y el resto a x9 sumando.
    # REDQ 8 lanes u64, REDD 16 lanes u32 con
    # cero-extension (umov w), como x86.
    piezas = []
    for campo in ("vs", "vs1", "vs2", "vs3"):
        lanes = (0, 1) if es_q else (0, 1, 2, 3)
        for lane in lanes:
            if es_q:
                base = 0x4E083C00 if lane == 0 \
                    else 0x4E183C00
            else:
                base = 0x0E003C00 | ((4 + 8 * lane) << 16)
            if not piezas:
                piezas.append(
                    (base, ((campo, 5), ("xa", 0))))
            else:
                piezas.append(
                    (base | 9, ((campo, 5),)))
                piezas.append(
                    (0x8B090000, (("xa", 5), ("xa", 0))))
    return piezas


PLANTILLAS_ANCHO = {
    0: [(0x4F00E400, ((c, 0),))
        for c in ("va", "va1", "va2", "va3")],
    3: _ancho_reg(0x4EE08400),    # ADDQ .2d
    4: _ancho_reg(0x4E208400),    # ADDD .4s
    5: _ancho_reg(0x6E201C00),    # XOR .16b
    6: _ancho_reg(0x4E201C00),    # AND .16b
    7: _ancho_reg(0x4E209C00),    # MULLD .4s
    14: _ancho_reg(0x6EE08400),   # SUBQ .2d
    12: [(0x4EA01C00, ((f, 16), (f, 5), (d, 0)))
         for d, f in (("va", "vs"), ("va1", "vs1"),
                      ("va2", "vs2"),
                      ("va3", "vs3"))],
    8: [(0x4E080C00, (("xs", 5), (c, 0)))
        for c in ("va", "va1", "va2", "va3")],
    9: [(0x4E040C00, (("xs", 5), (c, 0)))
        for c in ("va", "va1", "va2", "va3")],
    10: _ancho_red(True),         # REDQ 8 u64
    # REDD: reduccion en arbol mod 2^32 como x86
    # (vpaddd ymm + vpaddd xmm + suma escalar), no
    # suma matematica de las 16 lanes: q16=vs+vs2,
    # q17=vs1+vs3, q16+=q17, xa=suma dwords q16.
    # q16/q17 son va2/va3 de ANCHO 0: se derraman.
    11: [0xD10083FF, 0x3D8003F0, 0x3D8043F1,
         (0x4E208410, (("vs2", 16), ("vs", 5))),
         (0x4E208411, (("vs3", 16), ("vs1", 5))),
         0x4E208400 | (17 << 16) | (16 << 5) | 16,
         (0x0E043E00, (("xa", 0),)),
         0x0E0C3E09,
         (0x8B090000, (("xa", 5), ("xa", 0))),
         0x0E143E09,
         (0x8B090000, (("xa", 5), ("xa", 0))),
         0x0E1C3E09,
         (0x8B090000, (("xa", 5), ("xa", 0))),
         0x3DC003F0, 0x3DC043F1, 0x910083FF],
    # UPPER: bytes 16..63 de los 8 ancho a cero.
    15: [0x4F00E400 | r
         for r in list(range(1, 16, 2))
         + list(range(16, 32))],
    # DETECTA: NEON base + 4 q siempre hay: 1.
    16: [(0xD2800020, (("xa", 0),))],
}
# Memoria ANCHO tras la direccion en x9 emitido.
PLANTILLAS_ANCHO_MEM = {
    1: [(0x3DC00120 | (i << 10), ((c, 0),))
        for i, c in enumerate(
            ("va", "va1", "va2", "va3"))],
    2: [(0x3D800120 | (i << 10), ((c, 0),))
        for i, c in enumerate(
            ("va", "va1", "va2", "va3"))],
    # ADDQM: derrama vscr (q de otro ancho) en
    # pila, suma trozo a trozo desde [x9] y lo
    # restaura; ningun ancho se pisa.
    13: [0xD10043FF,
         (0x3D8003E0, (("vscr", 0),))] + [
        pieza for i, c in enumerate(
            ("va", "va1", "va2", "va3"))
        for pieza in (
            (0x3DC00120 | (i << 10), (("vscr", 0),)),
            (0x4EE08400, (("vscr", 16), (c, 5),
                          (c, 0))))] + [
         (0x3DC003E0, (("vscr", 0),)),
         0x910043FF],
}

# v121: PRESUPUESTO=6 fuera de FORMA=3 (valor
# ignorado entero); declaracion de presencia
# a=b=0 y b ignorado = 0, como x86.
DECL = (4, 5, 12, 14, 18, 20, 57, 65, 68, 70, 72, 73,
        75, 77, 78, 80, 81, 83)
DECL_PRESENCIA = tuple(op for op in DECL
                       if op not in (75, 80, 81))
B_IGNORADO = (34, 37, 38, 39, 40, 41, 42, 43, 49,
              50, 51, 52, 53, 54)
SALTO_A = (34, 37, 38, 39, 40, 41, 42, 51)
COND_SALTO = {37: EQ, 38: NE, 39: LO, 40: HS,
              41: LT, 42: GE}


def registros():
    a = A()
    # x19 arena, x20 inlen, x21 n, x22 pos/idx,
    # x23 nlabels, x24 nfix, x25 outpos palabras,
    # x26 banderas, x27/x28 temporales de fase.
    a.subi(31, 31, 320)
    # mmap anonimo RW 16 MiB.
    a.const(0, 0)
    a.const(1, ARENA_TAM)
    a.const(2, 3)
    a.const(3, 34)
    a.movn(4, 0)
    a.const(5, 0)
    a.const(8, 222)
    a.svc()
    a.cmpi(0, 0)
    a.bcond(LT, "rechaza")
    a.mov(19, 0)
    # Leer stdin entero hasta IN_CAP; un byte mas
    # que la capacidad rechaza.
    a.const(20, 0)
    a.mark("lee")
    a.const(9, IN_CAP)
    a.cmp(20, 9)
    a.bcond(HS, "lee_extra")
    a.const(0, 0)
    a.add(1, 19, 20)
    a.const(9, IN_CAP)
    a.sub(2, 9, 20)
    a.const(8, 63)
    a.svc()
    a.cmpi(0, 0)
    a.bcond(LT, "rechaza")
    a.cbz(0, "leido")
    a.add(20, 20, 0)
    a.b("lee")
    a.mark("lee_extra")
    a.const(0, 0)
    a.addi(1, 31, 128)
    a.const(2, 1)
    a.const(8, 63)
    a.svc()
    a.cmpi(0, 0)
    a.bcond(NE, "rechaza")
    a.mark("leido")
    # Magia VOID2.
    a.cmpi(20, 2)
    a.bcond(LO, "rechaza")
    a.ldrb(9, 19, 0)
    a.cmpi(9, 0xA7)
    a.bcond(NE, "rechaza")
    a.ldrb(9, 19, 1)
    a.cmpi(9, 2)
    a.bcond(NE, "rechaza")
    a.const(22, 2)
    a.bl("varint")
    a.mov(21, 0)
    a.cmpi(21, 3)
    a.bcond(LO, "rechaza")
    # n > MAXN rechaza: cmp n, MAXN+1 / hs rechaza.
    a.const(9, MAXN + 1)
    a.cmp(21, 9)
    a.bcond(HS, "rechaza")
    a.st_s(22, S_AFTER)
    # Parsear triples op/a/b a los arreglos.
    a.const(27, 0)
    a.mark("parsea")
    a.cmp(27, 21)
    a.bcond(HS, "parseado")
    a.subi(9, 21, 1)
    a.cmp(27, 9)
    a.bcond(NE, "parsea_op")
    a.st_s(22, S_LAST)
    a.mark("parsea_op")
    a.bl("varint")
    a.arr_st(0, OP_B, 27)
    a.bl("varint")
    a.arr_st(0, A_B, 27)
    a.bl("varint")
    a.arr_st(0, B_B, 27)
    a.addi(27, 27, 1)
    a.b("parsea")
    a.mark("parseado")
    a.cmp(22, 20)
    a.bcond(NE, "rechaza")
    # FORMA=3 al frente, HUELLA al final.
    a.const(9, 0)
    a.arr_ld(10, OP_B, 9)
    a.cmpi(10, O["FORMA"])
    a.bcond(NE, "rechaza")
    a.arr_ld(10, A_B, 9)
    a.cmpi(10, 3)
    a.bcond(NE, "rechaza")
    a.arr_ld(10, B_B, 9)       # FORMA b=0 v121
    a.cbnz(10, "rechaza")
    a.subi(9, 21, 1)
    a.arr_ld(10, OP_B, 9)
    a.cmpi(10, O["HUELLA"])
    a.bcond(NE, "rechaza")
    a.arr_ld(10, B_B, 9)       # HUELLA b=0 v121
    a.cbnz(10, "rechaza")
    a.arr_ld(28, A_B, 9)       # huella declarada
    a.st_s(28, S_EXT_HUELLA)
    # Huella FNV-1a 32 canonica: magia + varint(n-1)
    # + triples sin el ultimo, byte a byte de la
    # entrada ya validada como canonica.
    a.const(27, 2166136261)
    a.const(13, 16777619)
    a.const(14, 0xFFFFFFFF)
    for byte in (0xA7, 0x02):
        a.const(10, byte)
        a.eor(27, 27, 10)
        a.mul(27, 27, 13)
        a.and_(27, 27, 14)
    a.subi(9, 21, 1)           # tmp = n-1
    a.mark("huella_varint")
    a.const(10, 127)
    a.and_(10, 9, 10)
    a.const(11, 7)
    a.lsrv(9, 9, 11)
    a.cbz(9, "huella_byte")
    a.const(11, 128)
    a.orr(10, 10, 11)
    a.mark("huella_byte")
    a.eor(27, 27, 10)
    a.mul(27, 27, 13)
    a.and_(27, 27, 14)
    a.cbnz(9, "huella_varint")
    a.ld_s(9, S_AFTER)         # i
    a.ld_s(10, S_LAST)         # fin
    a.mark("huella_slice")
    a.cmp(9, 10)
    a.bcond(HS, "huella_fin")
    a.ldrbx(11, 19, 9)
    a.eor(27, 27, 11)
    a.mul(27, 27, 13)
    a.and_(27, 27, 14)
    a.addi(9, 9, 1)
    a.b("huella_slice")
    a.mark("huella_fin")
    a.cmp(27, 28)
    a.bcond(NE, "rechaza")
    # Validacion del cuerpo: ops, registros, llaves,
    # etiquetas sin duplicar.
    a.const(23, 0)
    a.const(26, 0)
    a.const(22, 1)
    a.const(9, 0)
    a.st_s(9, S_BANDERA)
    a.mark("valida")
    a.subi(9, 21, 1)
    a.cmp(22, 9)
    a.bcond(HS, "validado")
    a.arr_ld(27, OP_B, 22)
    a.arr_ld(28, A_B, 22)
    a.arr_ld(9, B_B, 22)
    a.st_s(9, S_B)
    # Banderas: condicional (37..42) solo tras CMP
    # o en cadena ininterrumpida desde un CMP
    # (sin LABEL en medio), como x86/WASM.
    a.cmpi(27, O["CMP"])
    a.bcond(NE, "val_band_no_cmp")
    a.const(9, 1)
    a.st_s(9, S_BANDERA)
    a.b("val_band_ok")
    a.mark("val_band_no_cmp")
    a.cmpi(27, 37)
    a.bcond(LO, "val_band_rompe")
    a.cmpi(27, 43)
    a.bcond(HS, "val_band_rompe")
    a.ld_s(9, S_BANDERA)
    a.cbz(9, "rechaza")
    a.b("val_band_ok")
    a.mark("val_band_rompe")
    a.const(9, 0)
    a.st_s(9, S_BANDERA)
    a.mark("val_band_ok")
    # v121 canonico: declaracion de presencia
    # a=b=0, b ignorado = 0 y RET a = 0, antes de
    # marcar banderas o registrar etiqueta.
    for op_decl in DECL_PRESENCIA:
        sig = f"val_canon_decl{op_decl}"
        a.cmpi(27, op_decl)
        a.bcond(NE, sig)
        a.cbnz(28, "rechaza")
        a.ld_s(9, S_B)
        a.cbnz(9, "rechaza")
        a.b("val_canon_decl_ok")
        a.mark(sig)
    a.mark("val_canon_decl_ok")
    for op_b in B_IGNORADO:
        sig = f"val_canon_b{op_b}"
        a.cmpi(27, op_b)
        a.bcond(NE, sig)
        a.ld_s(9, S_B)
        a.cbnz(9, "rechaza")
        a.b("val_canon_b_ok")
        a.mark(sig)
    a.mark("val_canon_b_ok")
    a.cmpi(27, O["RET"])
    a.bcond(NE, "val_canon_ret_ok")
    a.cbnz(28, "rechaza")
    a.mark("val_canon_ret_ok")
    # Declaraciones: banderas registro/arena/llaves
    # disco/sin_disco (1/2/32/64/512), llave red /
    # sin_red_enviar (1024/2048), llave tiempo
    # (8192), llave hilo (32768) y llaves archivo
    # leer/escribir (131072/262144).
    for op_decl, bit, sig in (
            (O["REGISTRO"], 1, "val_no_reg"),
            (O["ARENA"], 2, "val_no_arena"),
            (O["LLAVE_DISCO_LEER"], 32, "val_no_ll"),
            (O["LLAVE_DISCO_ESCRIBIR"], 64, "val_no_le"),
            (O["SIN_DISCO"], 512, "val_no_sd"),
            (O["LLAVE_RED"], 1024, "val_no_lr"),
            (O["SIN_RED_ENVIAR"], 2048, "val_no_sr"),
            (O["LLAVE_TIEMPO"], 8192, "val_no_lt"),
            (O["LLAVE_HILO"], 32768, "val_no_lh"),
            (O["LLAVE_ARCHIVO_LEER"], 131072,
             "val_no_al"),
            (O["LLAVE_ARCHIVO_ESCRIBIR"], 262144,
             "val_no_ae"),
            (O["LLAVE_AZAR"], 33554432, "val_no_laz"),
            (O["LLAVE_RED6"], 2147483648, "val_no_lr6"),
            (O["SIN_AZAR"], 67108864, "val_decl")):
        a.cmpi(27, op_decl)
        a.bcond(NE, sig)
        a.const(9, bit)
        a.orr(26, 26, 9)
        a.b("valida_sig")
        a.mark(sig)
    # LLAVE_EXTERNA=75: exactamente una, validada
    # como llave_externa_valida x86 (sin bits
    # sobre el puerto, puerto no cero, primer
    # octeto unicast 1..223, caducidad e id no
    # cero); se guarda pa' los inmediatos de la
    # plantilla. Bit llave 16777216 en banderas.
    a.cmpi(27, O["LLAVE_EXTERNA"])
    a.bcond(NE, "val_no_llave_ext")
    a.const(9, 16777216)
    a.and_(10, 26, 9)
    a.cbnz(10, "rechaza")      # mas de una llave
    a.const(11, 48)
    a.lsrv(10, 28, 11)
    a.cbnz(10, "rechaza")      # bits sobre puerto
    a.const(11, 32)
    a.lsrv(10, 28, 11)
    a.const(11, 0xFFFF)
    a.and_(10, 10, 11)
    a.cbz(10, "rechaza")       # puerto cero
    a.const(11, 0xFF)
    a.and_(10, 28, 11)
    a.cbz(10, "rechaza")       # octeto 0.x
    a.cmpi(10, 224)
    a.bcond(HS, "rechaza")     # multicast/reservado
    a.ld_s(9, S_B)
    a.const(11, 0xFFFFFFFF)
    a.and_(10, 9, 11)
    a.cbz(10, "rechaza")       # caducidad cero
    a.const(11, 32)
    a.lsrv(10, 9, 11)
    a.cbz(10, "rechaza")       # id cero
    a.st_s(28, S_EXT_A)
    a.st_s(9, S_EXT_B)
    a.const(9, 16777216)
    a.orr(26, 26, 9)
    a.b("valida_sig")
    a.mark("val_no_llave_ext")
    # LLAVE_EXTERNA6=80 direccion hi/lo y
    # LLAVE_EXTERNA6B=81 meta puerto|caducidad/id:
    # exactamente una de cada una, validadas como
    # llave_externa6_valida x86; bits llave
    # 536870912 y meta 1073741824 en banderas.
    a.cmpi(27, O["LLAVE_EXTERNA6"])
    a.bcond(NE, "val_no_llave_ext6")
    a.const(9, 536870912)
    a.and_(10, 26, 9)
    a.cbnz(10, "rechaza")
    a.ld_s(9, S_B)
    a.cbnz(28, "val_ext6_no_cero")
    a.cbz(9, "rechaza")        # unspecified ::
    a.mark("val_ext6_no_cero")
    a.const(11, 56)
    a.lsrv(10, 28, 11)
    a.cmpi(10, 255)
    a.bcond(EQ, "rechaza")     # multicast
    a.const(11, 54)
    a.lsrv(10, 28, 11)
    a.cmpi(10, 1018)
    a.bcond(EQ, "rechaza")     # link-local
    a.cmpi(10, 1019)
    a.bcond(EQ, "rechaza")     # site-local
    a.cbnz(28, "val_ext6_guarda")
    a.const(11, 32)
    a.lsrv(10, 9, 11)
    a.const(11, 65535)
    a.cmp(10, 11)
    a.bcond(EQ, "rechaza")     # v4-mapeada
    a.cbnz(10, "val_ext6_guarda")
    a.cmpi(9, 1)
    a.bcond(NE, "rechaza")     # compatible no ::1
    a.mark("val_ext6_guarda")
    a.st_s(28, S_EXT6_HI)
    a.st_s(9, S_EXT6_LO)
    a.const(9, 536870912)
    a.orr(26, 26, 9)
    a.b("valida_sig")
    a.mark("val_no_llave_ext6")
    a.cmpi(27, O["LLAVE_EXTERNA6B"])
    a.bcond(NE, "val_no_llave_ext6b")
    a.const(9, 1073741824)
    a.and_(10, 26, 9)
    a.cbnz(10, "rechaza")
    a.const(11, 48)
    a.lsrv(10, 28, 11)
    a.cbnz(10, "rechaza")      # bits sobrantes
    a.const(11, 65535)
    a.and_(10, 28, 11)
    a.cbz(10, "rechaza")       # puerto cero
    a.const(11, 16)
    a.lsrv(10, 28, 11)
    a.cbz(10, "rechaza")       # caducidad cero
    a.ld_s(9, S_B)
    a.const(11, 32)
    a.lsrv(10, 9, 11)
    a.cbnz(10, "rechaza")      # id sobre u32
    a.cbz(9, "rechaza")        # id cero
    a.st_s(28, S_EXT6_META_A)
    a.st_s(9, S_EXT6_META_B)
    a.const(9, 1073741824)
    a.orr(26, 26, 9)
    a.b("valida_sig")
    a.mark("val_no_llave_ext6b")
    for decl in DECL:
        if decl in (O["REGISTRO"], O["ARENA"]):
            continue
        a.cmpi(27, decl)
        a.bcond(EQ, "valida_sig")
    # Soportadas: 21..56, 58..64 (indexadas, VEC,
    # HILO), ANCHO=66, RED=67, TIEMPO=69,
    # ARCHIVO=71, EXTERNA=74, AZAR=76,
    # EXTERNA6=79 y RED6=82.
    a.cmpi(27, 21)
    a.bcond(LO, "rechaza")
    a.cmpi(27, 57)
    a.bcond(LO, "val_rango_ok")
    a.cmpi(27, 58)
    a.bcond(LO, "rechaza")
    a.cmpi(27, 65)
    a.bcond(LO, "val_rango_ok")
    a.cmpi(27, 66)
    a.bcond(EQ, "val_rango_ok")
    a.cmpi(27, 67)
    a.bcond(EQ, "val_rango_ok")
    a.cmpi(27, 69)
    a.bcond(EQ, "val_rango_ok")
    a.cmpi(27, 71)
    a.bcond(EQ, "val_rango_ok")
    a.cmpi(27, 74)
    a.bcond(EQ, "val_rango_ok")
    a.cmpi(27, 76)
    a.bcond(EQ, "val_rango_ok")
    a.cmpi(27, 79)
    a.bcond(EQ, "val_rango_ok")
    a.cmpi(27, 82)
    a.bcond(NE, "rechaza")
    a.mark("val_rango_ok")
    # Banderas de efecto.
    for op, bit in ((O["PRINT"], 4), (O["ALLOC"], 8),
                    (O["EXIT"], 16),
                    (O["READFILE"], 128),
                    (O["WRITEFILE"], 256),
                    (O["RED"], 4096),
                    (O["TIEMPO"], 16384),
                    (O["HILO"], 65536),
                    (O["EXTERNA"], 8388608),
                    (O["AZAR"], 134217728),
                    (O["EXTERNA6"], 268435456),
                    (O["RED6"], 4294967296)):
        a.cmpi(27, op)
        a.bcond(NE, f"val_bit{bit}")
        a.const(9, bit)
        a.orr(26, 26, 9)
        a.mark(f"val_bit{bit}")
    # LABEL: sin duplicados, se registra.
    a.cmpi(27, O["LABEL"])
    a.bcond(NE, "val_no_label")
    a.const(9, 1 << 63)        # etiqueta < 2^63 v121
    a.cmp(28, 9)
    a.bcond(HS, "rechaza")
    a.mov(0, 28)
    a.bl("busca_label")
    a.cmpi(0, 0)
    a.bcond(GE, "rechaza")
    a.arr_st(28, LABID_B, 23)
    a.movn(9, 0)
    a.arr_st(9, LABPOS_B, 23)
    a.addi(23, 23, 1)
    a.b("valida_sig")
    a.mark("val_no_label")
    # Registro a: todo menos saltos/call/ret.
    for op in SALTO_A + (O["RET"],):
        a.cmpi(27, op)
        a.bcond(EQ, "val_b")
    a.cmpi(28, 8)
    a.bcond(HS, "rechaza")
    a.mark("val_b")
    # Registro b: MOV..CMP (22..33), LOAD8..ALLOC
    # (44..48) y READFILE/WRITEFILE (55/56).
    a.cmpi(27, O["READFILE"])
    a.bcond(EQ, "val_b_reg")
    a.cmpi(27, O["WRITEFILE"])
    a.bcond(EQ, "val_b_reg")
    a.cmpi(27, 22)
    a.bcond(LO, "val_ix")
    a.cmpi(27, 34)
    a.bcond(LO, "val_b_reg")
    a.cmpi(27, 44)
    a.bcond(LO, "val_ix")
    a.cmpi(27, 49)
    a.bcond(HS, "val_ix")
    a.mark("val_b_reg")
    a.ld_s(9, S_B)
    a.cmpi(9, 8)
    a.bcond(HS, "rechaza")
    a.mark("val_ix")
    # HILO: sub-op 0..7 y paquete sin bits
    # sobrantes como hilo_valido x86: lanza lleva
    # etiqueta en b>>4, salida/barrera b==sub,
    # atom b<1024, resto b<128.
    a.cmpi(27, O["HILO"])
    a.bcond(NE, "val_ix_red")
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(10, 9, 11)
    a.cmpi(10, 8)
    a.bcond(HS, "rechaza")
    a.cmpi(10, 0)
    a.bcond(EQ, "valida_sig")
    a.cmpi(10, 2)
    a.bcond(EQ, "val_hilo_exacto")
    a.cmpi(10, 7)
    a.bcond(NE, "val_hilo_no_barrera")
    a.cbnz(28, "rechaza")      # BARRERA a=0 v121
    a.b("val_hilo_exacto")
    a.mark("val_hilo_no_barrera")
    a.cmpi(10, 3)
    a.bcond(EQ, "val_hilo_1024")
    a.cmpi(10, 4)
    a.bcond(EQ, "val_hilo_1024")
    a.cmpi(9, 128)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_hilo_exacto")
    a.cmp(9, 10)
    a.bcond(NE, "rechaza")
    a.b("valida_sig")
    a.mark("val_hilo_1024")
    a.const(11, 1024)
    a.cmp(9, 11)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_ix_red")
    # RED: sub-op 0..15 y paquete sin bits
    # sobrantes como red_valido x86: crea b==10,
    # lee/escribe/espera/epoll b<8192, apaga
    # b<1024, resto b<128.
    a.cmpi(27, O["RED"])
    a.bcond(NE, "val_ix_red6")
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(10, 9, 11)
    a.cmpi(10, 10)
    a.bcond(NE, "val_red_no_crea")
    a.cmpi(9, 10)
    a.bcond(NE, "rechaza")
    a.b("valida_sig")
    a.mark("val_red_no_crea")
    for sub in (3, 4, 7, 11, 12, 13, 14, 15):
        a.cmpi(10, sub)
        a.bcond(EQ, "val_red_8192")
    a.cmpi(10, 8)
    a.bcond(EQ, "val_red_1024")
    a.cmpi(9, 128)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_red_8192")
    a.const(11, 8192)
    a.cmp(9, 11)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_red_1024")
    a.cmpi(9, 1024)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_ix_red6")
    # RED6 v95: solo sub-ops servidor (0,1,3,4,5,
    # 6,8,9; conecta/espera/epoll no existen) y
    # paquete sin bits sobrantes como red6_valido
    # x86: lee/escribe b<8192, apaga b<1024,
    # resto b<128.
    a.cmpi(27, O["RED6"])
    a.bcond(NE, "val_ix_disco")
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(10, 9, 11)
    for sub in (0, 1, 5, 6, 9):
        a.cmpi(10, sub)
        a.bcond(EQ, "val_red6_128")
    for sub in (3, 4):
        a.cmpi(10, sub)
        a.bcond(EQ, "val_red6_8192")
    a.cmpi(10, 8)
    a.bcond(NE, "rechaza")
    a.cmpi(9, 1024)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_red6_8192")
    a.const(11, 8192)
    a.cmp(9, 11)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_red6_128")
    a.cmpi(9, 128)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_ix_disco")
    # TIEMPO: sub-op 0..6 y paquete sin bits
    # sobrantes como tiempo_valido x86:
    # ahora/crea/pared b==sub, arma b<1024,
    # resto b<128.
    a.cmpi(27, O["TIEMPO"])
    a.bcond(NE, "val_ix_archivo")
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(10, 9, 11)
    a.cmpi(10, 7)
    a.bcond(HS, "rechaza")
    a.cmpi(10, 0)
    a.bcond(EQ, "val_tiempo_exacto")
    a.cmpi(10, 2)
    a.bcond(EQ, "val_tiempo_exacto")
    a.cmpi(10, 6)
    a.bcond(EQ, "val_tiempo_exacto")
    a.cmpi(10, 3)
    a.bcond(EQ, "val_tiempo_1024")
    a.cmpi(9, 128)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_tiempo_exacto")
    a.cmp(9, 10)
    a.bcond(NE, "rechaza")
    a.b("valida_sig")
    a.mark("val_tiempo_1024")
    a.cmpi(9, 1024)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_ix_archivo")
    # ARCHIVO: sub-op 0..12 y paquete sin bits
    # sobrantes como archivo_valido x86: lee-en/
    # escribe-en b<65536, lee/escribe/busca
    # b<8192, trunca b<1024, resto b<128. Efecto
    # por sub-op: cualquiera 2097152, leer
    # (0/2/9) 524288, escribir (1/3/7/8/10/11/12)
    # 1048576; neutras cierra/tamano/busca (4/5/6)
    # solo el cualquiera.
    a.cmpi(27, O["ARCHIVO"])
    a.bcond(NE, "val_ix_externa")
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(10, 9, 11)
    a.cmpi(10, 13)
    a.bcond(HS, "rechaza")
    a.const(11, 2097152)
    a.orr(26, 26, 11)
    for sub in (0, 2, 9):
        a.cmpi(10, sub)
        a.bcond(EQ, "val_archivo_leer")
    for sub in (1, 3, 7, 8, 10, 11, 12):
        a.cmpi(10, sub)
        a.bcond(EQ, "val_archivo_escribir")
    a.b("val_archivo_pack")
    a.mark("val_archivo_leer")
    a.const(11, 524288)
    a.orr(26, 26, 11)
    a.b("val_archivo_pack")
    a.mark("val_archivo_escribir")
    a.const(11, 1048576)
    a.orr(26, 26, 11)
    a.mark("val_archivo_pack")
    for sub in (9, 10):
        a.cmpi(10, sub)
        a.bcond(EQ, "val_archivo_65536")
    for sub in (2, 3, 6):
        a.cmpi(10, sub)
        a.bcond(EQ, "val_archivo_8192")
    a.cmpi(10, 11)
    a.bcond(EQ, "val_archivo_1024")
    a.cmpi(9, 128)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_archivo_65536")
    a.const(11, 65536)
    a.cmp(9, 11)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_archivo_8192")
    a.const(11, 8192)
    a.cmp(9, 11)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_archivo_1024")
    a.cmpi(9, 1024)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_ix_externa")
    # EXTERNA: sub-op 0..3 y paquete sin bits
    # sobrantes como externa_valido x86: lee/
    # escribe b<8192, conecta/cierra b<128.
    a.cmpi(27, O["EXTERNA"])
    a.bcond(EQ, "val_externa_pack")
    a.cmpi(27, O["EXTERNA6"])
    a.bcond(NE, "val_ix_azar")
    a.mark("val_externa_pack")
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(10, 9, 11)
    a.cmpi(10, 4)
    a.bcond(HS, "rechaza")
    a.cmpi(10, 1)
    a.bcond(EQ, "val_externa_8192")
    a.cmpi(10, 2)
    a.bcond(EQ, "val_externa_8192")
    a.cmpi(9, 128)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_externa_8192")
    a.const(11, 8192)
    a.cmp(9, 11)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_ix_azar")
    # AZAR v85: paquete como azar_valido x86, sub
    # implicito 0 y b<1024 (buf/largo de 3 bits).
    a.cmpi(27, O["AZAR"])
    a.bcond(NE, "val_ix_leer")
    a.ld_s(9, S_B)
    a.cmpi(9, 1024)
    a.bcond(HS, "rechaza")
    a.const(11, 15)
    a.and_(10, 9, 11)
    a.cbnz(10, "rechaza")
    a.b("valida_sig")
    a.mark("val_ix_leer")
    # READFILE a != b: leer pisa su propio tamano.
    a.cmpi(27, O["READFILE"])
    a.bcond(NE, "val_ix_real")
    a.ld_s(9, S_B)
    a.cmp(28, 9)
    a.bcond(EQ, "rechaza")
    a.b("valida_sig")
    a.mark("val_ix_real")
    # ANCHO: paquete como ancho_valido x86 y
    # DETECTA antes del primer nodo ancho que no
    # sea DETECTA (bit 4194304 en banderas, en
    # orden de programa como check_general).
    # Memoria (1/2/13): b>>45 cero e indice != 4.
    # Registro/escalar/reduccion: b<256. ZERO/
    # UPPER/DETECTA (0/15/16): b==sub exacto.
    a.cmpi(27, O["ANCHO"])
    a.bcond(NE, "val_vec_real")
    a.ld_s(9, S_B)
    a.const(11, 31)
    a.and_(10, 9, 11)
    a.cmpi(10, 17)
    a.bcond(HS, "rechaza")
    a.cmpi(10, 16)
    a.bcond(EQ, "val_ancho_detecta")
    a.const(11, 4194304)
    a.and_(12, 26, 11)
    a.cbz(12, "rechaza")
    for sub in (1, 2, 13):
        a.cmpi(10, sub)
        a.bcond(EQ, "val_ancho_mem")
    a.cmpi(10, 0)
    a.bcond(EQ, "val_ancho_exacto")
    a.cmpi(10, 15)
    a.bcond(NE, "val_ancho_no_upper")
    a.cbnz(28, "rechaza")      # UPPER a=0 v121
    a.b("val_ancho_exacto")
    a.mark("val_ancho_no_upper")
    a.cmpi(9, 256)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_ancho_detecta")
    a.cmpi(9, 16)
    a.bcond(NE, "rechaza")
    a.const(11, 4194304)
    a.orr(26, 26, 11)
    a.b("valida_sig")
    a.mark("val_ancho_exacto")
    a.cmp(9, 10)
    a.bcond(NE, "rechaza")
    a.b("valida_sig")
    a.mark("val_ancho_mem")
    a.const(11, 45)
    a.lsrv(12, 9, 11)
    a.cbnz(12, "rechaza")
    a.const(11, 8)
    a.lsrv(12, 9, 11)
    a.const(11, 7)
    a.and_(12, 12, 11)
    a.cmpi(12, 4)
    a.bcond(EQ, "rechaza")
    a.b("valida_sig")
    a.mark("val_vec_real")
    # VEC: paquete como vec_valido x86. Memoria
    # (1/2/13): b>>44 cero e indice != 4. Registro/
    # escalar/reduccion (3..12/14): b<128. ZERO/
    # UPPER (0/15): b==sub exacto.
    a.cmpi(27, O["VEC"])
    a.bcond(NE, "val_ix_real2")
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(10, 9, 11)
    for sub in (1, 2, 13):
        a.cmpi(10, sub)
        a.bcond(EQ, "val_vec_mem")
    a.cmpi(10, 0)
    a.bcond(EQ, "val_vec_exacto")
    a.cmpi(10, 15)
    a.bcond(NE, "val_vec_no_upper")
    a.cbnz(28, "rechaza")      # UPPER a=0 v121
    a.b("val_vec_exacto")
    a.mark("val_vec_no_upper")
    a.cmpi(9, 128)
    a.bcond(HS, "rechaza")
    a.b("valida_sig")
    a.mark("val_vec_exacto")
    a.cmp(9, 10)
    a.bcond(NE, "rechaza")
    a.b("valida_sig")
    a.mark("val_vec_mem")
    a.const(11, 44)
    a.lsrv(12, 9, 11)
    a.cbnz(12, "rechaza")
    a.const(11, 7)
    a.lsrv(12, 9, 11)
    a.const(11, 7)
    a.and_(12, 12, 11)
    a.cmpi(12, 4)
    a.bcond(EQ, "rechaza")
    a.b("valida_sig")
    a.mark("val_ix_real2")
    # Indexadas: paquete de 40 bits exacto e
    # indice != 4 (ley v11, como x86/WASM y como
    # ya hacen VEC/ANCHO arriba).
    a.cmpi(27, 58)
    a.bcond(LO, "valida_sig")
    a.ld_s(9, S_B)
    a.const(10, 40)
    a.lsrv(9, 9, 10)
    a.cbnz(9, "rechaza")
    a.ld_s(9, S_B)
    a.const(11, 3)
    a.lsrv(12, 9, 11)
    a.const(11, 7)
    a.and_(12, 12, 11)
    a.cmpi(12, 4)
    a.bcond(EQ, "rechaza")
    a.mark("valida_sig")
    a.addi(22, 22, 1)
    a.b("valida")
    a.mark("validado")
    # EXIT presente; PRINT->REGISTRO; ALLOC->ARENA.
    a.const(9, 16)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    a.const(9, 4)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_alloc")
    a.const(9, 1)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    a.mark("val_llave_alloc")
    a.const(9, 8)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_leer")
    a.const(9, 2)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    # READFILE exige llave leer; WRITEFILE, escribir;
    # SIN_DISCO prohibe ambos efectos.
    for entrada, efecto, llave, sig in (
            ("val_llave_leer", 128, 32,
             "val_llave_escribir"),
            ("val_llave_escribir", 256, 64,
             "val_sin_disco")):
        a.mark(entrada)
        a.const(9, efecto)
        a.and_(9, 26, 9)
        a.cbz(9, sig)
        a.const(9, llave)
        a.and_(9, 26, 9)
        a.cbz(9, "rechaza")
    a.mark("val_sin_disco")
    a.const(9, 512)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_red")
    # SIN_DISCO prohibe READFILE/WRITEFILE (384),
    # cualquier ARCHIVO (2097152), EXTERNA
    # (8388608) y EXTERNA6 (268435456, leen la
    # lista de revocacion), como x86.
    a.const(9, 278921600)
    a.and_(9, 26, 9)
    a.cbnz(9, "rechaza")
    # RED exige llave red; SIN_RED_ENVIAR lo prohibe
    # aunque haya llave.
    a.mark("val_llave_red")
    a.const(9, 4096)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_red6")
    a.const(9, 1024)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    a.const(9, 2048)
    a.and_(9, 26, 9)
    a.cbnz(9, "rechaza")
    # RED6 exige llave red6; SIN_RED_ENVIAR lo
    # prohibe aunque haya llave (bits efecto
    # 4294967296 y llave 2147483648).
    a.mark("val_llave_red6")
    a.const(9, 4294967296)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_tiempo")
    a.const(9, 2147483648)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    a.const(9, 2048)
    a.and_(9, 26, 9)
    a.cbnz(9, "rechaza")
    # TIEMPO exige llave tiempo.
    a.mark("val_llave_tiempo")
    a.const(9, 16384)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_hilo")
    a.const(9, 8192)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    # HILO exige llave hilo.
    a.mark("val_llave_hilo")
    a.const(9, 65536)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_archivo")
    a.const(9, 32768)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    # ARCHIVO: efecto leer exige llave leer,
    # efecto escribir exige llave escribir y
    # cualquier ARCHIVO (neutras incluidas) exige
    # al menos una de las dos, como x86.
    a.mark("val_llave_archivo")
    a.const(9, 524288)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_arch_esc")
    a.const(9, 131072)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    a.mark("val_llave_arch_esc")
    a.const(9, 1048576)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_arch_cual")
    a.const(9, 262144)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    a.mark("val_llave_arch_cual")
    a.const(9, 2097152)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_externa")
    a.const(9, 393216)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    # EXTERNA exige llave externa; SIN_RED_ENVIAR
    # lo prohibe aunque haya llave, como x86.
    a.mark("val_llave_externa")
    a.const(9, 8388608)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_externa6")
    a.const(9, 16777216)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    a.const(9, 2048)
    a.and_(9, 26, 9)
    a.cbnz(9, "rechaza")
    # EXTERNA6 exige la pareja de llaves completa
    # (tambien sin efecto: media llave rechaza) y
    # SIN_RED_ENVIAR lo prohibe, como x86.
    a.mark("val_llave_externa6")
    a.const(9, 536870912)
    a.and_(10, 26, 9)
    a.const(9, 1073741824)
    a.and_(11, 26, 9)
    a.cbnz(10, "val_ext6_par_meta")
    a.cbnz(11, "rechaza")
    a.b("val_ext6_par_ok")
    a.mark("val_ext6_par_meta")
    a.cbz(11, "rechaza")
    a.mark("val_ext6_par_ok")
    a.const(9, 268435456)
    a.and_(9, 26, 9)
    a.cbz(9, "val_llave_azar")
    a.const(9, 536870912)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    a.const(9, 1073741824)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    a.const(9, 2048)
    a.and_(9, 26, 9)
    a.cbnz(9, "rechaza")
    # AZAR exige llave azar; SIN_AZAR lo prohibe
    # aunque haya llave, como x86.
    a.mark("val_llave_azar")
    a.const(9, 134217728)
    a.and_(9, 26, 9)
    a.cbz(9, "val_saltos")
    a.const(9, 33554432)
    a.and_(9, 26, 9)
    a.cbz(9, "rechaza")
    a.const(9, 67108864)
    a.and_(9, 26, 9)
    a.cbnz(9, "rechaza")
    # Destinos de salto existen.
    a.mark("val_saltos")
    a.const(22, 1)
    a.mark("val_salto")
    a.subi(9, 21, 1)
    a.cmp(22, 9)
    a.bcond(HS, "emite_ini")
    a.arr_ld(27, OP_B, 22)
    for op in SALTO_A:
        a.cmpi(27, op)
        a.bcond(EQ, "val_salto_a")
    a.cmpi(27, O["JZ"])
    a.bcond(EQ, "val_salto_b")
    a.cmpi(27, O["JNZ"])
    a.bcond(EQ, "val_salto_b")
    a.cmpi(27, O["HILO"])
    a.bcond(NE, "val_salto_sig")
    a.arr_ld(0, B_B, 22)
    a.const(11, 15)
    a.and_(9, 0, 11)
    a.cbnz(9, "val_salto_sig")
    a.const(11, 4)
    a.lsrv(0, 0, 11)
    a.b("val_salto_busca")
    a.mark("val_salto_a")
    a.arr_ld(0, A_B, 22)
    a.b("val_salto_busca")
    a.mark("val_salto_b")
    a.arr_ld(0, B_B, 22)
    a.mark("val_salto_busca")
    a.bl("busca_label")
    a.cmpi(0, 0)
    a.bcond(LT, "rechaza")
    a.mark("val_salto_sig")
    a.addi(22, 22, 1)
    a.b("val_salto")
    # Emision: prologo cero, un handler por op,
    # fixups de salto, caida exit 0, plantilla PRINT.
    a.mark("emite_ini")
    a.const(24, 0)
    a.const(25, CABECERA // 4)
    # Con efecto disco, prologo captura argv[1] en
    # x27 del programa emitido; sin disco, bytes v67.
    a.const(9, 384)
    a.and_(9, 26, 9)
    a.cbz(9, "prologo_cero")
    for palabra in PROLOGO_ARGV:
        a.emite_const(palabra)
    a.mark("prologo_cero")
    a.const(27, 0)
    a.mark("prologo")
    a.cmpi(27, 8)
    a.bcond(HS, "emite_loop_ini")
    a.const(0, 0xD2800000)
    a.addi(9, 27, 19)
    a.orr(0, 0, 9)
    a.bl("emite")
    a.addi(27, 27, 1)
    a.b("prologo")
    # Con ALLOC, prologo contador arena v188 (x28).
    a.const(9, 8)
    a.and_(9, 26, 9)
    a.cbz(9, "emite_loop_ini")
    for palabra in PLANTILLA_ARENA_PROLOGO:
        a.emite_const(palabra)
    a.mark("emite_loop_ini")
    a.const(22, 1)
    a.mark("emite_loop")
    a.subi(9, 21, 1)
    a.cmp(22, 9)
    a.bcond(HS, "emite_fin")
    a.arr_ld(27, OP_B, 22)
    a.arr_ld(28, A_B, 22)
    a.arr_ld(9, B_B, 22)
    a.st_s(9, S_B)
    a.addi(9, 28, 19)
    a.st_s(9, S_XA)
    a.ld_s(9, S_B)
    a.addi(9, 9, 19)
    a.st_s(9, S_XB)
    a.st_s(28, S_TMP)
    # Declaraciones no emiten.
    a.cmpi(27, 21)
    a.bcond(LO, "emite_sig")
    a.cmpi(27, 57)
    a.bcond(LO, "despacha")
    a.cmpi(27, 58)
    a.bcond(LO, "emite_sig")
    a.cmpi(27, 65)
    a.bcond(LO, "despacha")
    a.cmpi(27, 66)
    a.bcond(EQ, "despacha")
    a.cmpi(27, 67)
    a.bcond(EQ, "despacha")
    a.cmpi(27, 69)
    a.bcond(EQ, "despacha")
    a.cmpi(27, 71)
    a.bcond(EQ, "despacha")
    a.cmpi(27, 74)
    a.bcond(EQ, "despacha")
    a.cmpi(27, 76)
    a.bcond(EQ, "despacha")
    a.cmpi(27, 79)
    a.bcond(EQ, "despacha")
    a.cmpi(27, 82)
    a.bcond(NE, "emite_sig")
    a.mark("despacha")
    for op in range(21, 57):
        a.cmpi(27, op)
        a.bcond(EQ, f"op{op}")
    for op in range(58, 63):
        a.cmpi(27, op)
        a.bcond(EQ, "op_ix")
    a.cmpi(27, 63)
    a.bcond(EQ, "op63")
    a.cmpi(27, 64)
    a.bcond(EQ, "op64")
    a.cmpi(27, 66)
    a.bcond(EQ, "op66")
    a.cmpi(27, 67)
    a.bcond(EQ, "op67")
    a.cmpi(27, 69)
    a.bcond(EQ, "op69")
    a.cmpi(27, 71)
    a.bcond(EQ, "op71")
    a.cmpi(27, 74)
    a.bcond(EQ, "op74")
    a.cmpi(27, 76)
    a.bcond(EQ, "op76")
    a.cmpi(27, 79)
    a.bcond(EQ, "op79")
    a.cmpi(27, 82)
    a.bcond(EQ, "op82")
    a.b("rechaza")
    # LABEL: posicion actual de salida.
    a.mark("op43")
    a.mov(0, 28)
    a.bl("busca_label")
    a.arr_st(25, LABPOS_B, 0)
    a.b("emite_sig")
    # CONST a,b: movz/movk por trozos.
    a.mark("op21")
    a.ld_s(0, S_XA)
    a.ld_s(1, S_B)
    a.bl("emite_const_reg")
    a.b("emite_sig")
    # MOV a,b.
    a.mark("op22")
    a.emite_base(0xAA0003E0, [(S_XB, 16), (S_XA, 0)])
    a.b("emite_sig")
    # ALU a op= b y CMP a,b.
    for op, base in ((23, 0x8B000000), (24, 0xCB000000),
                     (25, 0x9B007C00), (28, 0x8A000000),
                     (29, 0xAA000000), (30, 0xCA000000),
                     (31, 0x9AC02000), (32, 0x9AC02400)):
        a.mark(f"op{op}")
        a.emite_base(base, [(S_XB, 16), (S_XA, 5),
                            (S_XA, 0)])
        a.b("emite_sig")
    a.mark("op33")
    a.emite_base(0xEB00001F, [(S_XB, 16), (S_XA, 5)])
    a.b("emite_sig")
    # DIV/MOD: cbz+brk si divisor cero.
    a.mark("op26")
    a.emite_base(0xB5000040, [(S_XB, 0)])
    a.emite_const(0xD4200000)
    a.emite_base(0x9AC00800, [(S_XB, 16), (S_XA, 5),
                              (S_XA, 0)])
    a.b("emite_sig")
    a.mark("op27")
    a.emite_base(0xB5000040, [(S_XB, 0)])
    a.emite_const(0xD4200000)
    a.emite_base(0x9AC00809, [(S_XB, 16), (S_XA, 5)])
    a.emite_base(0x9B008120, [(S_XB, 16), (S_XA, 10),
                              (S_XA, 0)])
    a.b("emite_sig")
    # Saltos y llamada: fixup contra etiqueta a.
    a.mark("op34")
    a.fixup(0x14000000, 0, S_TMP)
    a.b("emite_sig")
    a.mark("op51")
    # CALL guarda x30 en pila como el call x86 guarda
    # la direccion de retorno: recursion sin perderla.
    a.emite_const(0xD10043FF)
    a.emite_const(0xF90003FE)
    a.fixup(0x94000000, 1, S_TMP)
    a.emite_const(0xF94003FE)
    a.emite_const(0x910043FF)
    a.b("emite_sig")
    for op, cond in COND_SALTO.items():
        a.mark(f"op{op}")
        a.fixup(0x54000000 | cond, 2, S_TMP)
        a.b("emite_sig")
    # JZ/JNZ a, etiqueta b.
    a.mark("op35")
    a.fixup(0xB4000000, 2, S_B, [(S_XA, 0)])
    a.b("emite_sig")
    a.mark("op36")
    a.fixup(0xB5000000, 2, S_B, [(S_XA, 0)])
    a.b("emite_sig")
    # RET, PUSH, POP.
    a.mark("op52")
    a.emite_const(0xD65F03C0)
    a.b("emite_sig")
    a.mark("op53")
    a.emite_const(0xD10043FF)
    a.emite_base(0xF90003E0, [(S_XA, 0)])
    a.b("emite_sig")
    a.mark("op54")
    a.emite_base(0xF94003E0, [(S_XA, 0)])
    a.emite_const(0x910043FF)
    a.b("emite_sig")
    # READFILE/WRITEFILE: plantilla compartida con
    # el oraculo, campos xa/xb desde los slots.
    for op, plantilla in ((55, PLANTILLA_READFILE),
                          (56, PLANTILLA_WRITEFILE)):
        a.mark(f"op{op}")
        for pieza in plantilla:
            if isinstance(pieza, tuple):
                base, campo, corr = pieza
                slot = S_XA if campo == "xa" else S_XB
                a.emite_base(base, [(slot, corr)])
            else:
                a.emite_const(pieza)
        a.b("emite_sig")
    # VEC: slots va/va1/vs/vs1/xs desde a y el
    # src del paquete; memoria va por el camino
    # indexado con S_VECMEM=1 y sub guardado.
    a.mark("op63")
    a.add(9, 28, 28)
    a.st_s(9, S_VA)
    a.addi(9, 9, 1)
    a.st_s(9, S_VA1)
    a.addi(9, 9, 15)
    a.st_s(9, S_VA2)
    a.addi(9, 9, 1)
    a.st_s(9, S_VA3)
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(10, 9, 11)
    a.st_s(10, S_VSUB)
    a.const(11, 4)
    a.lsrv(9, 9, 11)
    a.const(11, 7)
    a.and_(9, 9, 11)
    a.add(10, 9, 9)
    a.st_s(10, S_VS)
    a.addi(10, 10, 1)
    a.st_s(10, S_VS1)
    a.addi(9, 9, 19)
    a.st_s(9, S_XS)
    a.ld_s(10, S_VSUB)
    for sub in (1, 2, 13):
        a.cmpi(10, sub)
        a.bcond(EQ, "op63_mem")
    for sub in (0, 3, 4, 5, 6, 7, 8, 9, 10, 11,
                12, 14, 15):
        a.cmpi(10, sub)
        a.bcond(EQ, f"op63_{sub}")
    a.b("rechaza")
    slots_vec = {"va": S_VA, "va1": S_VA1,
                 "va2": S_VA2, "va3": S_VA3,
                 "vs": S_VS, "vs1": S_VS1,
                 "xa": S_XA, "xs": S_XS}
    for sub, plantilla in PLANTILLAS_VEC.items():
        a.mark(f"op63_{sub}")
        for pieza in plantilla:
            if isinstance(pieza, tuple):
                base, campos = pieza
                a.emite_base(base, [
                    (slots_vec[c], corr)
                    for c, corr in campos])
            else:
                a.emite_const(pieza)
        a.b("emite_sig")
    a.mark("op63_mem")
    a.const(9, 1)
    a.st_s(9, S_VECMEM)
    a.ld_s(9, S_B)
    a.const(11, 4)
    a.lsrv(9, 9, 11)
    a.st_s(9, S_B)
    a.b("op_ix")
    a.mark("op63_mem2")
    a.ld_s(10, S_VSUB)
    for sub in (1, 2, 13):
        a.cmpi(10, sub)
        a.bcond(EQ, f"op63_m{sub}")
    a.b("rechaza")
    for sub, plantilla in PLANTILLAS_VEC_MEM.items():
        a.mark(f"op63_m{sub}")
        for pieza in plantilla:
            if isinstance(pieza, tuple):
                base, campos = pieza
                a.emite_base(base, [
                    (slots_vec[c], corr)
                    for c, corr in campos])
            else:
                a.emite_const(pieza)
        a.b("emite_sig")
    # ANCHO: 4 q va/va1/va2/va3 destino y
    # vs/vs1/vs2/vs3 fuente desde a y el src del
    # paquete (b>>5); vscr es el q alto bajo del
    # ancho siguiente, derramado en ADDQM.
    # Memoria va por el camino indexado con
    # S_VECMEM=2 y sub guardado.
    a.mark("op66")
    a.add(9, 28, 28)
    a.st_s(9, S_VA)
    a.addi(9, 9, 1)
    a.st_s(9, S_VA1)
    a.addi(9, 9, 15)
    a.st_s(9, S_VA2)
    a.addi(9, 9, 1)
    a.st_s(9, S_VA3)
    a.mov(9, 28)
    a.addi(9, 9, 1)
    a.const(11, 7)
    a.and_(9, 9, 11)
    a.add(9, 9, 9)
    a.addi(9, 9, 16)
    a.st_s(9, S_VSCR)
    a.ld_s(9, S_B)
    a.const(11, 31)
    a.and_(10, 9, 11)
    a.st_s(10, S_VSUB)
    a.const(11, 5)
    a.lsrv(9, 9, 11)
    a.const(11, 7)
    a.and_(9, 9, 11)
    a.add(10, 9, 9)
    a.st_s(10, S_VS)
    a.addi(10, 10, 1)
    a.st_s(10, S_VS1)
    a.addi(10, 10, 15)
    a.st_s(10, S_VS2)
    a.addi(10, 10, 1)
    a.st_s(10, S_VS3)
    a.addi(9, 9, 19)
    a.st_s(9, S_XS)
    a.ld_s(10, S_VSUB)
    for sub in (1, 2, 13):
        a.cmpi(10, sub)
        a.bcond(EQ, "op66_mem")
    for sub in (0, 3, 4, 5, 6, 7, 8, 9, 10, 11,
                12, 14, 15, 16):
        a.cmpi(10, sub)
        a.bcond(EQ, f"op66_{sub}")
    a.b("rechaza")
    slots_ancho = {"va": S_VA, "va1": S_VA1,
                   "va2": S_VA2, "va3": S_VA3,
                   "vs": S_VS, "vs1": S_VS1,
                   "vs2": S_VS2, "vs3": S_VS3,
                   "xa": S_XA, "xs": S_XS,
                   "vscr": S_VSCR}
    for sub, plantilla in PLANTILLAS_ANCHO.items():
        a.mark(f"op66_{sub}")
        for pieza in plantilla:
            if isinstance(pieza, tuple):
                base, campos = pieza
                a.emite_base(base, [
                    (slots_ancho[c], corr)
                    for c, corr in campos])
            else:
                a.emite_const(pieza)
        a.b("emite_sig")
    a.mark("op66_mem")
    a.const(9, 2)
    a.st_s(9, S_VECMEM)
    a.ld_s(9, S_B)
    a.const(11, 5)
    a.lsrv(9, 9, 11)
    a.st_s(9, S_B)
    a.b("op_ix")
    a.mark("op66_mem2")
    a.ld_s(10, S_VSUB)
    for sub in (1, 2, 13):
        a.cmpi(10, sub)
        a.bcond(EQ, f"op66_m{sub}")
    a.b("rechaza")
    for sub, plantilla in \
            PLANTILLAS_ANCHO_MEM.items():
        a.mark(f"op66_m{sub}")
        for pieza in plantilla:
            if isinstance(pieza, tuple):
                base, campos = pieza
                a.emite_base(base, [
                    (slots_ancho[c], corr)
                    for c, corr in campos])
            else:
                a.emite_const(pieza)
        a.b("emite_sig")
    # HILO: fuentes rs0/rs1 del paquete b. LANZA
    # emite pre, mov xa,0 y salto a la etiqueta
    # b>>4 en el hijo, luego post en el padre; el
    # resto emite la plantilla de la sub-op,
    # compartida con el oraculo.
    a.mark("op64")
    for corr, slot in ((4, S_RS0), (7, S_RS1)):
        a.ld_s(9, S_B)
        a.const(11, corr)
        a.lsrv(9, 9, 11)
        a.const(11, 7)
        a.and_(9, 9, 11)
        a.addi(9, 9, 19)
        a.st_s(9, slot)
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(9, 9, 11)
    a.cmpi(9, 0)
    a.bcond(EQ, "op64_0")
    for sub in range(1, 8):
        a.cmpi(9, sub)
        a.bcond(EQ, f"op64_{sub}")
    a.b("rechaza")
    slots_hilo = {"xa": S_XA, "rs0": S_RS0,
                  "rs1": S_RS1}
    a.mark("op64_0")
    for pieza in LANZA_PRE:
        a.emite_const(pieza)
    a.emite_base(0xD2800000, [(S_XA, 0)])
    a.ld_s(9, S_B)
    a.const(11, 4)
    a.lsrv(9, 9, 11)
    a.st_s(9, S_TMP)
    a.fixup(0x14000000, 0, S_TMP)
    for pieza in LANZA_POST:
        if isinstance(pieza, tuple):
            base, campo, corr = pieza
            a.emite_base(
                base, [(slots_hilo[campo], corr)])
        else:
            a.emite_const(pieza)
    a.b("emite_sig")
    for sub in range(1, 8):
        a.mark(f"op64_{sub}")
        for pieza in PLANTILLAS_HILO[sub]:
            if isinstance(pieza, tuple):
                base, campo, corr = pieza
                a.emite_base(
                    base, [(slots_hilo[campo], corr)])
            else:
                a.emite_const(pieza)
        a.b("emite_sig")
    # RED: decodifica fuentes del paquete b a los
    # slots rs0/rs1/rs2 (registro void +19) y emite
    # la plantilla de la sub-op, compartida con el
    # oraculo, campos xa/rs0/rs1/rs2 desde slots.
    a.mark("op67")
    for corr, slot in ((4, S_RS0), (7, S_RS1),
                       (10, S_RS2)):
        a.ld_s(9, S_B)
        a.const(11, corr)
        a.lsrv(9, 9, 11)
        a.const(11, 7)
        a.and_(9, 9, 11)
        a.addi(9, 9, 19)
        a.st_s(9, slot)
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(9, 9, 11)
    for sub in range(16):
        a.cmpi(9, sub)
        a.bcond(EQ, f"op67_{sub}")
    a.b("rechaza")
    slots_red = {"xa": S_XA, "rs0": S_RS0,
                 "rs1": S_RS1, "rs2": S_RS2}
    for sub in range(16):
        a.mark(f"op67_{sub}")
        for pieza in PLANTILLAS_RED[sub]:
            if isinstance(pieza, tuple):
                base, campo, corr = pieza
                a.emite_base(
                    base, [(slots_red[campo], corr)])
            else:
                a.emite_const(pieza)
        a.b("emite_sig")
    # RED6 v95: como RED pero solo sub-ops
    # servidor ::1 y plantillas PLANTILLAS_RED6.
    a.mark("op82")
    for corr, slot in ((4, S_RS0), (7, S_RS1),
                       (10, S_RS2)):
        a.ld_s(9, S_B)
        a.const(11, corr)
        a.lsrv(9, 9, 11)
        a.const(11, 7)
        a.and_(9, 9, 11)
        a.addi(9, 9, 19)
        a.st_s(9, slot)
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(9, 9, 11)
    for sub in (0, 1, 3, 4, 5, 6, 8, 9):
        a.cmpi(9, sub)
        a.bcond(EQ, f"op82_{sub}")
    a.b("rechaza")
    for sub in (0, 1, 3, 4, 5, 6, 8, 9):
        a.mark(f"op82_{sub}")
        for pieza in PLANTILLAS_RED6[sub]:
            if isinstance(pieza, tuple):
                base, campo, corr = pieza
                a.emite_base(
                    base, [(slots_red[campo], corr)])
            else:
                a.emite_const(pieza)
        a.b("emite_sig")
    # TIEMPO: fuentes rs0/rs1 del paquete b y
    # plantilla de la sub-op, compartida con el
    # oraculo, campos xa/rs0/rs1 desde slots.
    a.mark("op69")
    for corr, slot in ((4, S_RS0), (7, S_RS1)):
        a.ld_s(9, S_B)
        a.const(11, corr)
        a.lsrv(9, 9, 11)
        a.const(11, 7)
        a.and_(9, 9, 11)
        a.addi(9, 9, 19)
        a.st_s(9, slot)
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(9, 9, 11)
    for sub in range(7):
        a.cmpi(9, sub)
        a.bcond(EQ, f"op69_{sub}")
    a.b("rechaza")
    slots_tiempo = {"xa": S_XA, "rs0": S_RS0,
                    "rs1": S_RS1}
    for sub in range(7):
        a.mark(f"op69_{sub}")
        for pieza in PLANTILLAS_TIEMPO[sub]:
            if isinstance(pieza, tuple):
                base, campo, corr = pieza
                a.emite_base(
                    base, [(slots_tiempo[campo], corr)])
            else:
                a.emite_const(pieza)
        a.b("emite_sig")
    # ARCHIVO: fuentes rs0/rs1/rs2/rs3 del paquete
    # b (ruta/fd, buf/pos/largo, largo/desde, pos)
    # y plantilla de la sub-op, compartida con el
    # oraculo, campos xa/rs0..rs3 desde slots.
    a.mark("op71")
    for corr, slot in ((4, S_RS0), (7, S_RS1),
                       (10, S_RS2), (13, S_RS3)):
        a.ld_s(9, S_B)
        a.const(11, corr)
        a.lsrv(9, 9, 11)
        a.const(11, 7)
        a.and_(9, 9, 11)
        a.addi(9, 9, 19)
        a.st_s(9, slot)
    a.ld_s(9, S_B)
    a.const(11, 15)
    a.and_(9, 9, 11)
    for sub in range(13):
        a.cmpi(9, sub)
        a.bcond(EQ, f"op71_{sub}")
    a.b("rechaza")
    slots_archivo = {"xa": S_XA, "rs0": S_RS0,
                     "rs1": S_RS1, "rs2": S_RS2,
                     "rs3": S_RS3}
    for sub in range(13):
        a.mark(f"op71_{sub}")
        for pieza in PLANTILLAS_ARCHIVO[sub]:
            if isinstance(pieza, tuple):
                base, campo, corr = pieza
                a.emite_base(
                    base, [(slots_archivo[campo], corr)])
            else:
                a.emite_const(pieza)
        a.b("emite_sig")
    # EXTERNA/EXTERNA6: fuentes rs0/rs1/rs2 del
    # paquete b y plantilla de la sub-op,
    # compartida con el oraculo. Pieza ("k", reg,
    # fuente, trozo) se parchea aqui desde la
    # llave guardada en la validacion: movz/movk
    # fijo del trozo, el destino nunca sale de un
    # registro void.
    for nombre_op, plantillas in (
            ("op74", PLANTILLAS_EXTERNA),
            ("op79", PLANTILLAS_EXTERNA6)):
        a.mark(nombre_op)
        for corr, slot in ((4, S_RS0), (7, S_RS1),
                           (10, S_RS2)):
            a.ld_s(9, S_B)
            a.const(11, corr)
            a.lsrv(9, 9, 11)
            a.const(11, 7)
            a.and_(9, 9, 11)
            a.addi(9, 9, 19)
            a.st_s(9, slot)
        a.ld_s(9, S_B)
        a.const(11, 15)
        a.and_(9, 9, 11)
        for sub in range(4):
            a.cmpi(9, sub)
            a.bcond(EQ, f"{nombre_op}_{sub}")
        a.b("rechaza")
        slots_externa = {"xa": S_XA, "rs0": S_RS0,
                         "rs1": S_RS1, "rs2": S_RS2}
        for sub in range(4):
            a.mark(f"{nombre_op}_{sub}")
            for pieza in plantillas[sub]:
                if isinstance(pieza, tuple) \
                        and pieza[0] == "k":
                    _, reg_k, fuente, trozo = pieza
                    slots_k = {
                        "destino": S_EXT_A,
                        "huella": S_EXT_HUELLA,
                        "hi6": S_EXT6_HI,
                        "lo6": S_EXT6_LO,
                        "meta6a": S_EXT6_META_A,
                        "meta6b": S_EXT6_META_B,
                        "id6": S_EXT6_META_B,
                        "puerto6": S_EXT6_META_A}
                    if fuente in slots_k:
                        a.ld_s(12, slots_k[fuente])
                    elif fuente == "cad6":
                        a.ld_s(12, S_EXT6_META_A)
                        a.const(11, 16)
                        a.lsrv(12, 12, 11)
                    else:
                        a.ld_s(12, S_EXT_B)
                        if fuente == "cad":
                            a.const(11, 0xFFFFFFFF)
                            a.and_(12, 12, 11)
                        elif fuente == "id":
                            a.const(11, 32)
                            a.lsrv(12, 12, 11)
                    if trozo:
                        a.const(11, 16 * trozo)
                        a.lsrv(12, 12, 11)
                    a.const(11, 0xFFFF)
                    a.and_(12, 12, 11)
                    a.const(11, 5)
                    a.lslv(12, 12, 11)
                    base_k = (0xD2800000 if trozo == 0
                              else 0xF2800000)
                    a.const(0, base_k | (trozo << 21)
                            | reg_k)
                    a.orr(0, 0, 12)
                    a.bl("emite")
                elif isinstance(pieza, tuple):
                    base, campo, corr = pieza
                    a.emite_base(
                        base, [(slots_externa[campo],
                                corr)])
                else:
                    a.emite_const(pieza)
            a.b("emite_sig")
    # AZAR v85: fuentes rs0/rs1 del paquete b y
    # plantilla getrandom compartida con oraculo.
    a.mark("op76")
    for corr, slot in ((4, S_RS0), (7, S_RS1)):
        a.ld_s(9, S_B)
        a.const(11, corr)
        a.lsrv(9, 9, 11)
        a.const(11, 7)
        a.and_(9, 9, 11)
        a.addi(9, 9, 19)
        a.st_s(9, slot)
    slots_azar = {"xa": S_XA, "rs0": S_RS0,
                  "rs1": S_RS1}
    for pieza in PLANTILLA_AZAR:
        if isinstance(pieza, tuple):
            base, campo, corr = pieza
            a.emite_base(
                base, [(slots_azar[campo], corr)])
        else:
            a.emite_const(pieza)
    a.b("emite_sig")
    # Memoria simple: LOAD a=dst b=addr,
    # STORE a=addr b=valor.
    a.mark("op44")
    a.emite_base(0x39400000, [(S_XB, 5), (S_XA, 0)])
    a.b("emite_sig")
    a.mark("op45")
    a.emite_base(0x39000000, [(S_XA, 5), (S_XB, 0)])
    a.b("emite_sig")
    a.mark("op46")
    a.emite_base(0xF9400000, [(S_XB, 5), (S_XA, 0)])
    a.b("emite_sig")
    a.mark("op47")
    a.emite_base(0xF9000000, [(S_XA, 5), (S_XB, 0)])
    a.b("emite_sig")
    # PRINT a: guarda x30, bl plantilla, restaura.
    a.mark("op49")
    a.emite_const(0xD10043FF)
    a.emite_const(0xF90003FE)
    a.emite_base(0xAA0003E0, [(S_XA, 16)])
    a.fixup(0x94000000, 3, None)
    a.emite_const(0xF94003FE)
    a.emite_const(0x910043FF)
    a.b("emite_sig")
    # ALLOC a=dst, b=tamano: plantilla v188 espejo
    # x86/WASM (1..ARENA_TOTAL, acumulado align8).
    a.mark("op48")
    for pieza in PLANTILLA_ALLOC:
        if isinstance(pieza, tuple):
            base, campo, corr = pieza
            a.emite_base(base, [(S_XA if campo == "xa"
                                 else S_XB, corr)])
        else:
            a.emite_const(pieza)
    a.b("emite_sig")
    # EXIT a: con HILO es exit_group, como x86.
    a.mark("op50")
    a.emite_base(0xAA0003E0, [(S_XA, 16)])
    a.const(9, 65536)
    a.and_(9, 26, 9)
    a.cbz(9, "op50_exit")
    a.emite_const(0xD2800BC8)
    a.b("op50_svc")
    a.mark("op50_exit")
    a.emite_const(0xD2800BA8)
    a.mark("op50_svc")
    a.emite_const(0xD4000001)
    a.b("emite_sig")
    # Indexadas: addr = base + indice*escala + disp
    # en x9 del programa emitido, luego la memoria.
    a.mark("op_ix")
    a.cmpi(27, 63)
    a.bcond(EQ, "op_ix_addr")
    a.cmpi(27, 66)
    a.bcond(EQ, "op_ix_addr")
    a.const(9, 0)
    a.st_s(9, S_VECMEM)
    a.mark("op_ix_addr")
    a.ld_s(9, S_B)
    a.const(11, 7)
    a.and_(10, 9, 11)
    a.addi(10, 10, 19)
    a.st_s(10, S_IXB)
    a.const(11, 3)
    a.lsrv(10, 9, 11)
    a.const(11, 7)
    a.and_(10, 10, 11)
    a.addi(10, 10, 19)
    a.st_s(10, S_IXI)
    a.const(11, 6)
    a.lsrv(10, 9, 11)
    a.const(11, 3)
    a.and_(10, 10, 11)
    a.st_s(10, S_IXS)
    a.const(11, 8)
    a.lsrv(10, 9, 11)
    a.const(11, 0xFFFFFFFF)
    a.and_(10, 10, 11)
    a.const(11, 1)
    a.lsrv(12, 10, 11)
    a.and_(13, 10, 11)
    a.sub(13, 31, 13)
    a.eor(10, 12, 13)
    a.st_s(10, S_IXD)
    a.ld_s(9, S_IXS)
    a.cbnz(9, "ix_escala")
    a.emite_base(0x8B000009, [(S_IXI, 16), (S_IXB, 5)])
    a.b("ix_disp")
    a.mark("ix_escala")
    a.const(11, 1)
    a.lslv(11, 11, 9)
    a.const(0, 0xD280000A)
    a.const(12, 5)
    a.lslv(11, 11, 12)
    a.orr(0, 0, 11)
    a.bl("emite")
    a.emite_base(0x9B0A7C0A, [(S_IXI, 5)])
    a.emite_base(0x8B0A0009, [(S_IXB, 5)])
    a.mark("ix_disp")
    a.ld_s(9, S_IXD)
    a.cbz(9, "ix_mem")
    a.const(0, 10)
    a.mov(1, 9)
    a.bl("emite_const_reg")
    a.emite_const(0x8B0A0129)
    a.mark("ix_mem")
    a.ld_s(9, S_VECMEM)
    a.cmpi(9, 1)
    a.bcond(EQ, "op63_mem2")
    a.cmpi(9, 2)
    a.bcond(EQ, "op66_mem2")
    a.cmpi(27, 58)
    a.bcond(NE, "ix_59")
    a.emite_base(0x39400120, [(S_XA, 0)])
    a.b("emite_sig")
    a.mark("ix_59")
    a.cmpi(27, 59)
    a.bcond(NE, "ix_60")
    a.emite_base(0x39000120, [(S_XA, 0)])
    a.b("emite_sig")
    a.mark("ix_60")
    a.cmpi(27, 60)
    a.bcond(NE, "ix_61")
    a.emite_base(0xF9400120, [(S_XA, 0)])
    a.b("emite_sig")
    a.mark("ix_61")
    a.cmpi(27, 61)
    a.bcond(NE, "ix_62")
    a.emite_base(0xF9000120, [(S_XA, 0)])
    a.b("emite_sig")
    a.mark("ix_62")
    a.emite_const(0xF940012A)
    a.emite_base(0x8B00014A, [(S_XA, 16)])
    a.emite_const(0xF900012A)
    a.mark("emite_sig")
    a.addi(22, 22, 1)
    a.b("emite_loop")
    # Caida: exit 0, exit_group con HILO. PRINT
    # despues.
    a.mark("emite_fin")
    a.emite_const(0xD2801FE0)
    a.const(9, 65536)
    a.and_(9, 26, 9)
    a.cbz(9, "fin_exit")
    a.emite_const(0xD2800BC8)
    a.b("fin_svc")
    a.mark("fin_exit")
    a.emite_const(0xD2800BA8)
    a.mark("fin_svc")
    a.emite_const(0xD4000001)
    a.st_s(25, S_PRINT)
    for palabra in PLANTILLA_PRINT:
        a.emite_const(palabra)
    # Parchear fixups contra posiciones de etiqueta.
    a.const(22, 0)
    a.mark("parchea")
    a.cmp(22, 24)
    a.bcond(HS, "parcheado")
    a.arr_ld(27, FIXPOS_B, 22)
    a.arr_ld(28, FIXKIND_B, 22)
    a.cmpi(28, 3)
    a.bcond(NE, "parche_label")
    a.ld_s(9, S_PRINT)
    a.b("parche_desp")
    a.mark("parche_label")
    a.arr_ld(0, FIXLAB_B, 22)
    a.bl("busca_label")
    a.arr_ld(9, LABPOS_B, 0)
    a.mark("parche_desp")
    a.sub(9, 9, 27)            # desp en palabras
    a.cmpi(28, 2)
    a.bcond(EQ, "parche_19")
    a.const(10, -33554432)
    a.cmp(9, 10)
    a.bcond(LT, "rechaza")
    a.const(10, 33554432)
    a.cmp(9, 10)
    a.bcond(GE, "rechaza")
    a.const(11, 0x3FFFFFF)
    a.and_(11, 9, 11)
    a.b("parche_word")
    a.mark("parche_19")
    a.const(10, -262144)
    a.cmp(9, 10)
    a.bcond(LT, "rechaza")
    a.const(10, 262144)
    a.cmp(9, 10)
    a.bcond(GE, "rechaza")
    a.const(11, 0x7FFFF)
    a.and_(11, 9, 11)
    a.const(12, 5)
    a.lslv(11, 11, 12)
    a.mark("parche_word")
    # Leer palabra en OUT_B + pos*4, OR campo, guardar.
    a.const(16, OUT_B)
    a.add(16, 19, 16)
    a.const(17, 4)
    a.mul(17, 27, 17)
    a.add(16, 16, 17)
    a.const(10, 0)
    for i in range(4):
        a.ldrb(12, 16, i)
        if i:
            a.const(13, 8 * i)
            a.lslv(12, 12, 13)
        a.orr(10, 10, 12)
    a.orr(10, 10, 11)
    for i in range(4):
        if i:
            a.const(13, 8)
            a.lsrv(10, 10, 13)
        a.strb(10, 16, i)
    a.addi(22, 22, 1)
    a.b("parchea")
    a.mark("parcheado")
    # Cabecera ELF64 + PT_LOAD R+X, 15 palabras u64.
    a.const(9, 4)
    a.mul(9, 25, 9)
    a.st_s(9, S_TOTAL)
    cabecera = [
        0x00010102464C457F, 0, 0x0000000100B70002,
        BASE_VADDR + CABECERA, 64, 0,
        0x0038004000000000, 1, 0x0000000500000001,
        0, BASE_VADDR, BASE_VADDR, None, None, 0x1000]
    for i, palabra in enumerate(cabecera):
        if palabra is None:
            a.ld_s(0, S_TOTAL)
        else:
            a.const(0, palabra)
        a.const(16, OUT_B + 8 * i)
        a.add(16, 19, 16)
        a.str(0, 16, 0)
    # Escribir ELF entero a stdout, parcial incluido.
    a.const(9, 0)
    a.st_s(9, S_WOFF)
    a.mark("escribe")
    a.ld_s(9, S_WOFF)
    a.ld_s(10, S_TOTAL)
    a.cmp(9, 10)
    a.bcond(HS, "escrito")
    a.const(0, 1)
    a.const(16, OUT_B)
    a.add(1, 19, 16)
    a.add(1, 1, 9)
    a.sub(2, 10, 9)
    a.const(8, 64)
    a.svc()
    a.cmpi(0, 0)
    a.bcond(LE, "rechaza")
    a.ld_s(9, S_WOFF)
    a.add(9, 9, 0)
    a.st_s(9, S_WOFF)
    a.b("escribe")
    a.mark("escrito")
    a.movz(0, 0)
    a.movz(8, 93)
    a.svc()
    a.mark("rechaza")
    a.movz(0, 9)
    a.movz(8, 93)
    a.svc()
    # varint canonico: x22 pos -> x0 valor, avanza.
    # Max 10 bytes, valor u64, grupo final no cero
    # salvo un solo byte. Pisa x9..x13.
    a.mark("varint")
    a.const(0, 0)
    a.const(9, 0)
    a.const(10, 0)
    a.mark("varint_loop")
    a.cmp(22, 20)
    a.bcond(HS, "rechaza")
    a.ldrbx(11, 19, 22)
    a.addi(22, 22, 1)
    a.addi(10, 10, 1)
    a.cmpi(10, 10)
    a.bcond(NE, "varint_norm")
    a.cmpi(11, 2)
    a.bcond(HS, "rechaza")
    a.mark("varint_norm")
    a.const(13, 127)
    a.and_(12, 11, 13)
    a.lslv(12, 12, 9)
    a.orr(0, 0, 12)
    a.cmpi(11, 128)
    a.bcond(LO, "varint_fin")
    a.addi(9, 9, 7)
    a.b("varint_loop")
    a.mark("varint_fin")
    a.cmpi(10, 1)
    a.bcond(EQ, "varint_ret")
    a.cbz(11, "rechaza")
    a.mark("varint_ret")
    a.ret()
    # busca_label: x0 id -> x0 indice o -1.
    a.mark("busca_label")
    a.const(9, 0)
    a.mark("busca_loop")
    a.cmp(9, 23)
    a.bcond(HS, "busca_no")
    a.arr_ld(10, LABID_B, 9)
    a.cmp(10, 0)
    a.bcond(EQ, "busca_si")
    a.addi(9, 9, 1)
    a.b("busca_loop")
    a.mark("busca_si")
    a.mov(0, 9)
    a.ret()
    a.mark("busca_no")
    a.movn(0, 0)
    a.ret()
    # emite: x0 palabra -> OUT_B + outpos*4, byte a
    # byte. Pisa x0, x16, x17.
    a.mark("emite")
    a.const(16, OUT_CAP)
    a.cmp(25, 16)
    a.bcond(HS, "rechaza")
    a.const(16, OUT_B)
    a.add(16, 19, 16)
    a.const(17, 4)
    a.mul(17, 25, 17)
    a.add(16, 16, 17)
    a.strb(0, 16, 0)
    a.const(17, 8)
    a.lsrv(0, 0, 17)
    a.strb(0, 16, 1)
    a.lsrv(0, 0, 17)
    a.strb(0, 16, 2)
    a.lsrv(0, 0, 17)
    a.strb(0, 16, 3)
    a.addi(25, 25, 1)
    a.ret()
    # fixup: x0 base, x1 etiqueta, x2 kind; guarda y
    # emite la palabra base en cola.
    a.mark("fixup")
    a.const(16, MAXN)
    a.cmp(24, 16)
    a.bcond(HS, "rechaza")
    a.arr_st(25, FIXPOS_B, 24)
    a.arr_st(1, FIXLAB_B, 24)
    a.arr_st(2, FIXKIND_B, 24)
    a.addi(24, 24, 1)
    a.b("emite")
    # emite_const_reg: x0 registro destino del
    # programa emitido, x1 valor u64; movz/movk por
    # trozos no cero, movz 0 si valor cero.
    a.mark("emite_const_reg")
    a.subi(31, 31, 16)
    a.str(30, 31, 0)
    a.mov(12, 0)
    a.mov(11, 1)
    a.cbnz(11, "const_loop_ini")
    a.const(0, 0xD2800000)
    a.orr(0, 0, 12)
    a.bl("emite")
    a.b("const_fin")
    a.mark("const_loop_ini")
    a.const(13, 0)
    a.const(14, 1)
    a.mark("const_loop")
    a.cmpi(13, 4)
    a.bcond(HS, "const_fin")
    a.const(15, 16)
    a.mul(15, 13, 15)
    a.lsrv(15, 11, 15)
    a.const(16, 0xFFFF)
    a.and_(15, 15, 16)
    a.cbnz(15, "const_chunk")
    a.b("const_sig")
    a.mark("const_chunk")
    a.cbz(14, "const_movk")
    a.const(0, 0xD2800000)
    a.const(14, 0)
    a.b("const_campos")
    a.mark("const_movk")
    a.const(0, 0xF2800000)
    a.mark("const_campos")
    a.orr(0, 0, 12)
    a.const(16, 5)
    a.lslv(15, 15, 16)
    a.orr(0, 0, 15)
    a.const(16, 21)
    a.lslv(16, 13, 16)
    a.orr(0, 0, 16)
    a.bl("emite")
    a.mark("const_sig")
    a.addi(13, 13, 1)
    a.b("const_loop")
    a.mark("const_fin")
    a.ldr(30, 31, 0)
    a.addi(31, 31, 16)
    a.ret()
    assert a.siguiente - 1 <= 511, a.siguiente - 1
    return a.R


def compila_oraculo(datos):
    # Espejo exacto del compilador ARM: mismos
    # rechazos (None) y mismos bytes emitidos.
    if len(datos) > IN_CAP or len(datos) < 2:
        return None
    if datos[:2] != b"\xa7\x02":
        return None
    pos = 2

    def varint():
        nonlocal pos
        valor = corr = cuenta = 0
        while True:
            if pos >= len(datos):
                return None
            byte = datos[pos]
            pos += 1
            cuenta += 1
            if cuenta == 10 and byte > 1:
                return None
            valor |= (byte & 127) << corr
            if byte < 128:
                if cuenta > 1 and byte == 0:
                    return None
                return valor
            corr += 7

    n = varint()
    if n is None or n < 3 or n > MAXN:
        return None
    tras_cuenta = pos
    nodos = []
    ultimo_off = None
    for i in range(n):
        if i == n - 1:
            ultimo_off = pos
        op, a, b = varint(), varint(), varint()
        if op is None or a is None or b is None:
            return None
        nodos.append((op, a, b))
    if pos != len(datos):
        return None
    if nodos[0][0] != O["FORMA"] or nodos[0][1] != 3:
        return None
    if nodos[0][2] != 0 or nodos[-1][2] != 0:
        return None            # FORMA/HUELLA b=0 v121
    if nodos[-1][0] != O["HUELLA"]:
        return None
    h = 2166136261
    prefijo = b"\xa7\x02" + voidc.varint(n - 1)
    for byte in prefijo + datos[tras_cuenta:ultimo_off]:
        h = ((h ^ byte) * 16777619) & 0xFFFFFFFF
    if h != nodos[-1][1]:
        return None
    cuerpo = nodos[1:-1]
    banderas = 0
    detecta_visto = False
    llave_externa = None
    llave_externa6 = None
    meta_externa6 = None
    etiquetas = {}
    cadena_cmp = False
    for op, a, b in cuerpo:
        # Banderas: condicional solo tras CMP o en
        # cadena ininterrumpida desde un CMP.
        if 37 <= op <= 42 and not cadena_cmp:
            return None
        cadena_cmp = op == O["CMP"] or (
            cadena_cmp and 37 <= op <= 42)
        # v121 canonico, espejo de registros().
        if op in DECL_PRESENCIA and (a or b):
            return None
        if op in B_IGNORADO and b:
            return None
        if op == O["RET"] and a:
            return None
        if op == O["LABEL"] and a >= (1 << 63):
            return None
        if op == O["REGISTRO"]:
            banderas |= 1
            continue
        if op == O["ARENA"]:
            banderas |= 2
            continue
        if op == O["LLAVE_DISCO_LEER"]:
            banderas |= 32
            continue
        if op == O["LLAVE_DISCO_ESCRIBIR"]:
            banderas |= 64
            continue
        if op == O["SIN_DISCO"]:
            banderas |= 512
            continue
        if op == O["LLAVE_RED"]:
            banderas |= 1024
            continue
        if op == O["SIN_RED_ENVIAR"]:
            banderas |= 2048
            continue
        if op == O["LLAVE_TIEMPO"]:
            banderas |= 8192
            continue
        if op == O["LLAVE_HILO"]:
            banderas |= 32768
            continue
        if op == O["LLAVE_ARCHIVO_LEER"]:
            banderas |= 131072
            continue
        if op == O["LLAVE_ARCHIVO_ESCRIBIR"]:
            banderas |= 262144
            continue
        if op == O["LLAVE_AZAR"]:
            banderas |= 33554432
            continue
        if op == O["SIN_AZAR"]:
            banderas |= 67108864
            continue
        if op == O["LLAVE_RED6"]:
            banderas |= 2147483648
            continue
        if op == O["LLAVE_EXTERNA"]:
            # Exactamente una, valida como x86.
            if llave_externa is not None:
                return None
            if not voidc.llave_externa_valida(a, b):
                return None
            llave_externa = (a, b)
            banderas |= 16777216
            continue
        if op == O["LLAVE_EXTERNA6"]:
            if llave_externa6 is not None:
                return None
            llave_externa6 = (a, b)
            banderas |= 536870912
            continue
        if op == O["LLAVE_EXTERNA6B"]:
            if meta_externa6 is not None:
                return None
            meta_externa6 = (a, b)
            banderas |= 1073741824
            continue
        if op in DECL:
            continue
        if not (21 <= op <= 56 or 58 <= op <= 64
                or op in (66, 67, 69, 71, 74, 76, 79,
                          82)):
            return None
        if op == O["PRINT"]:
            banderas |= 4
        if op == O["ALLOC"]:
            banderas |= 8
        if op == O["EXIT"]:
            banderas |= 16
        if op == O["READFILE"]:
            banderas |= 128
        if op == O["WRITEFILE"]:
            banderas |= 256
        if op == O["HILO"]:
            if not voidc.hilo_valido(a, b):
                return None
        if op == O["VEC"]:
            if not voidc.vec_valido(a, b):
                return None
        if op == O["ANCHO"]:
            if not voidc.ancho_valido(a, b):
                return None
            if (b & 31) == 16:
                detecta_visto = True
            elif not detecta_visto:
                return None
        if op == O["RED"]:
            banderas |= 4096
        if op == O["RED6"]:
            if not voidc.red6_valido(a, b):
                return None
            banderas |= 4294967296
        if op == O["TIEMPO"]:
            banderas |= 16384
        if op == O["HILO"]:
            banderas |= 65536
        if op == O["EXTERNA"]:
            if not voidc.externa_valido(a, b):
                return None
            banderas |= 8388608
        if op == O["EXTERNA6"]:
            if not voidc.externa_valido(a, b):
                return None
            banderas |= 268435456
        if op == O["AZAR"]:
            if not voidc.azar_valido(a, b):
                return None
            banderas |= 134217728
        if op == O["ARCHIVO"]:
            if not voidc.archivo_valido(a, b):
                return None
            banderas |= 2097152
            if (b & 15) in voidc.ARCHIVO_LEER_SUBS:
                banderas |= 524288
            if (b & 15) in voidc.ARCHIVO_ESCRIBIR_SUBS:
                banderas |= 1048576
        if op == O["LABEL"]:
            if a in etiquetas:
                return None
            etiquetas[a] = -1
            continue
        if op not in SALTO_A and op != O["RET"] and a > 7:
            return None
        if (22 <= op <= 33 or 44 <= op <= 48
                or op in (55, 56)) and b > 7:
            return None
        if op == O["READFILE"] and a == b:
            return None
        if op == O["RED"]:
            sub = b & 15
            if sub == 10:
                if b != 10:
                    return None
            elif sub in (3, 4, 7, 11, 12, 13, 14, 15):
                if b >= 8192:
                    return None
            elif sub == 8:
                if b >= 1024:
                    return None
            elif b >= 128:
                return None
        if op == O["TIEMPO"]:
            sub = b & 15
            if sub > 6:
                return None
            if sub in (0, 2, 6):
                if b != sub:
                    return None
            elif sub == 3:
                if b >= 1024:
                    return None
            elif b >= 128:
                return None
        if 58 <= op <= 62 and (b >> 40
                               or ((b >> 3) & 7) == 4):
            return None
    if not banderas & 16:
        return None
    if banderas & 4 and not banderas & 1:
        return None
    if banderas & 8 and not banderas & 2:
        return None
    if banderas & 128 and not banderas & 32:
        return None
    if banderas & 256 and not banderas & 64:
        return None
    if banderas & 512 and banderas & 278921600:
        return None
    if bool(llave_externa6) != bool(meta_externa6):
        return None
    if llave_externa6 and not voidc.llave_externa6_valida(
            llave_externa6[0], llave_externa6[1],
            meta_externa6[0], meta_externa6[1]):
        return None
    if banderas & 268435456 and not (
            banderas & 536870912
            and banderas & 1073741824):
        return None
    if banderas & 268435456 and banderas & 2048:
        return None
    if banderas & 8388608 and not banderas & 16777216:
        return None
    if banderas & 8388608 and banderas & 2048:
        return None
    if banderas & 134217728 and not banderas & 33554432:
        return None
    if banderas & 134217728 and banderas & 67108864:
        return None
    if banderas & 4096 and not banderas & 1024:
        return None
    if banderas & 4096 and banderas & 2048:
        return None
    if banderas & 4294967296 and not banderas & 2147483648:
        return None
    if banderas & 4294967296 and banderas & 2048:
        return None
    if banderas & 16384 and not banderas & 8192:
        return None
    if banderas & 65536 and not banderas & 32768:
        return None
    if banderas & 524288 and not banderas & 131072:
        return None
    if banderas & 1048576 and not banderas & 262144:
        return None
    if banderas & 2097152 and not banderas & 393216:
        return None
    for op, a, b in cuerpo:
        if op in SALTO_A and a not in etiquetas:
            return None
        if op in (O["JZ"], O["JNZ"]) and b not in etiquetas:
            return None
        if (op == O["HILO"] and (b & 15) == 0
                and (b >> 4) not in etiquetas):
            return None
    palabras = [0] * (CABECERA // 4)
    fixups = []

    def emite(palabra):
        palabras.append(palabra & 0xFFFFFFFF)

    def fixup(base, kind, etiqueta):
        fixups.append((len(palabras), kind, etiqueta))
        emite(base)

    def const_reg(dst, valor):
        valor &= (1 << 64) - 1
        trozos = [(valor >> (16 * i)) & 0xFFFF
                  for i in range(4)]
        if not any(trozos):
            emite(0xD2800000 | dst)
            return
        primero = True
        for i, t in enumerate(trozos):
            if t:
                base = 0xD2800000 if primero else 0xF2800000
                emite(base | (i << 21) | (t << 5) | dst)
                primero = False

    if banderas & 384:
        for palabra in PROLOGO_ARGV:
            emite(palabra)
    for r in range(8):
        emite(0xD2800000 | (19 + r))
    if banderas & 8:  # ALLOC: contador arena v188
        for palabra in PLANTILLA_ARENA_PROLOGO:
            emite(palabra)
    alu = {23: 0x8B000000, 24: 0xCB000000,
           25: 0x9B007C00, 28: 0x8A000000,
           29: 0xAA000000, 30: 0xCA000000,
           31: 0x9AC02000, 32: 0x9AC02400}
    for op, a, b in cuerpo:
        if op in DECL:
            continue
        xa, xb = 19 + a, 19 + b
        if op == O["LABEL"]:
            etiquetas[a] = len(palabras)
        elif op == O["CONST"]:
            const_reg(xa, b)
        elif op == O["MOV"]:
            emite(0xAA0003E0 | (xb << 16) | xa)
        elif op in alu:
            emite(alu[op] | (xb << 16) | (xa << 5) | xa)
        elif op == O["CMP"]:
            emite(0xEB00001F | (xb << 16) | (xa << 5))
        elif op == O["DIV"]:
            emite(0xB5000040 | xb)
            emite(0xD4200000)
            emite(0x9AC00800 | (xb << 16) | (xa << 5) | xa)
        elif op == O["MOD"]:
            emite(0xB5000040 | xb)
            emite(0xD4200000)
            emite(0x9AC00809 | (xb << 16) | (xa << 5))
            emite(0x9B008120 | (xb << 16) | (xa << 10) | xa)
        elif op == O["JMP"]:
            fixup(0x14000000, 0, a)
        elif op == O["CALL"]:
            emite(0xD10043FF)
            emite(0xF90003FE)
            fixup(0x94000000, 1, a)
            emite(0xF94003FE)
            emite(0x910043FF)
        elif op in COND_SALTO:
            fixup(0x54000000 | COND_SALTO[op], 2, a)
        elif op == O["JZ"]:
            fixup(0xB4000000 | xa, 2, b)
        elif op == O["JNZ"]:
            fixup(0xB5000000 | xa, 2, b)
        elif op == O["RET"]:
            emite(0xD65F03C0)
        elif op == O["PUSH"]:
            emite(0xD10043FF)
            emite(0xF90003E0 | xa)
        elif op == O["POP"]:
            emite(0xF94003E0 | xa)
            emite(0x910043FF)
        elif op == O["LOAD8"]:
            emite(0x39400000 | (xb << 5) | xa)
        elif op == O["STORE8"]:
            emite(0x39000000 | (xa << 5) | xb)
        elif op == O["LOAD64"]:
            emite(0xF9400000 | (xb << 5) | xa)
        elif op == O["STORE64"]:
            emite(0xF9000000 | (xa << 5) | xb)
        elif op == O["PRINT"]:
            emite(0xD10043FF)
            emite(0xF90003FE)
            emite(0xAA0003E0 | (xa << 16))
            fixup(0x94000000, 3, None)
            emite(0xF94003FE)
            emite(0x910043FF)
        elif op == O["ALLOC"]:
            for pieza in PLANTILLA_ALLOC:
                if isinstance(pieza, tuple):
                    base, campo, corr = pieza
                    reg = xa if campo == "xa" else xb
                    emite(base | (reg << corr))
                else:
                    emite(pieza)
        elif op == O["EXIT"]:
            emite(0xAA0003E0 | (xa << 16))
            emite(0xD2800BC8 if banderas & 65536
                  else 0xD2800BA8)
            emite(0xD4000001)
        elif op in (O["READFILE"], O["WRITEFILE"]):
            plantilla = (PLANTILLA_READFILE
                         if op == O["READFILE"]
                         else PLANTILLA_WRITEFILE)
            for pieza in plantilla:
                if isinstance(pieza, tuple):
                    base, campo, corr = pieza
                    reg = xa if campo == "xa" else xb
                    emite(base | (reg << corr))
                else:
                    emite(pieza)
        elif op == O["HILO"]:
            regs_hilo = {"xa": xa,
                         "rs0": 19 + ((b >> 4) & 7),
                         "rs1": 19 + ((b >> 7) & 7)}
            if (b & 15) == 0:
                for pieza in LANZA_PRE:
                    emite(pieza)
                emite(0xD2800000 | xa)
                fixup(0x14000000, 0, b >> 4)
                for pieza in LANZA_POST:
                    if isinstance(pieza, tuple):
                        base, campo, corr = pieza
                        emite(base
                              | (regs_hilo[campo] << corr))
                    else:
                        emite(pieza)
            else:
                for pieza in PLANTILLAS_HILO[b & 15]:
                    if isinstance(pieza, tuple):
                        base, campo, corr = pieza
                        emite(base
                              | (regs_hilo[campo] << corr))
                    else:
                        emite(pieza)
        elif op in (O["RED"], O["RED6"]):
            regs_red = {"xa": xa,
                        "rs0": 19 + ((b >> 4) & 7),
                        "rs1": 19 + ((b >> 7) & 7),
                        "rs2": 19 + ((b >> 10) & 7)}
            plantillas = (PLANTILLAS_RED6
                          if op == O["RED6"]
                          else PLANTILLAS_RED)
            for pieza in plantillas[b & 15]:
                if isinstance(pieza, tuple):
                    base, campo, corr = pieza
                    emite(base
                          | (regs_red[campo] << corr))
                else:
                    emite(pieza)
        elif op == O["TIEMPO"]:
            regs_tiempo = {"xa": xa,
                           "rs0": 19 + ((b >> 4) & 7),
                           "rs1": 19 + ((b >> 7) & 7)}
            for pieza in PLANTILLAS_TIEMPO[b & 15]:
                if isinstance(pieza, tuple):
                    base, campo, corr = pieza
                    emite(base
                          | (regs_tiempo[campo] << corr))
                else:
                    emite(pieza)
        elif op == O["ARCHIVO"]:
            regs_archivo = {
                "xa": xa,
                "rs0": 19 + ((b >> 4) & 7),
                "rs1": 19 + ((b >> 7) & 7),
                "rs2": 19 + ((b >> 10) & 7),
                "rs3": 19 + ((b >> 13) & 7)}
            for pieza in PLANTILLAS_ARCHIVO[b & 15]:
                if isinstance(pieza, tuple):
                    base, campo, corr = pieza
                    emite(base
                          | (regs_archivo[campo] << corr))
                else:
                    emite(pieza)
        elif op in (O["EXTERNA"], O["EXTERNA6"]):
            regs_externa = {
                "xa": xa,
                "rs0": 19 + ((b >> 4) & 7),
                "rs1": 19 + ((b >> 7) & 7),
                "rs2": 19 + ((b >> 10) & 7)}
            if op == O["EXTERNA"]:
                destino_k, llave_b_k = llave_externa
                valores_k = {
                    "destino": destino_k,
                    "llave_b": llave_b_k,
                    "huella": nodos[-1][1],
                    "cad": llave_b_k & 0xFFFFFFFF,
                    "id": llave_b_k >> 32}
                plantillas_k = PLANTILLAS_EXTERNA
            else:
                valores_k = {
                    "hi6": llave_externa6[0],
                    "lo6": llave_externa6[1],
                    "meta6a": meta_externa6[0],
                    "meta6b": meta_externa6[1],
                    "huella": nodos[-1][1],
                    "cad6": meta_externa6[0] >> 16,
                    "id6": meta_externa6[1],
                    "puerto6": meta_externa6[0] & 0xFFFF}
                plantillas_k = PLANTILLAS_EXTERNA6
            for pieza in plantillas_k[b & 15]:
                if isinstance(pieza, tuple) \
                        and pieza[0] == "k":
                    _, reg_k, fuente, trozo = pieza
                    chunk = (valores_k[fuente]
                             >> (16 * trozo)) & 0xFFFF
                    base_k = (0xD2800000 if trozo == 0
                              else 0xF2800000)
                    emite(base_k | (trozo << 21)
                          | (chunk << 5) | reg_k)
                elif isinstance(pieza, tuple):
                    base, campo, corr = pieza
                    emite(base
                          | (regs_externa[campo] << corr))
                else:
                    emite(pieza)
        elif op == O["AZAR"]:
            regs_azar = {
                "xa": xa,
                "rs0": 19 + ((b >> 4) & 7),
                "rs1": 19 + ((b >> 7) & 7)}
            for pieza in PLANTILLA_AZAR:
                if isinstance(pieza, tuple):
                    base, campo, corr = pieza
                    emite(base
                          | (regs_azar[campo] << corr))
                else:
                    emite(pieza)
        elif op == O["VEC"]:
            sub = b & 15
            regs_vec = {"va": 2 * a, "va1": 2 * a + 1,
                        "va2": 16 + 2 * a,
                        "va3": 17 + 2 * a,
                        "vs": 2 * ((b >> 4) & 7),
                        "vs1": 2 * ((b >> 4) & 7) + 1,
                        "xa": xa,
                        "xs": 19 + ((b >> 4) & 7)}
            if sub in (1, 2, 13):
                base_r, idx_r, escala, disp = \
                    voidc.unpack_x(b >> 4)
                xbase, xidx = 19 + base_r, 19 + idx_r
                if escala == 1:
                    emite(0x8B000009 | (xidx << 16)
                          | (xbase << 5))
                else:
                    emite(0xD280000A | (escala << 5))
                    emite(0x9B0A7C0A | (xidx << 5))
                    emite(0x8B0A0009 | (xbase << 5))
                if disp:
                    const_reg(10, disp)
                    emite(0x8B0A0129)
                plantilla = PLANTILLAS_VEC_MEM[sub]
            else:
                plantilla = PLANTILLAS_VEC[sub]
            for pieza in plantilla:
                if isinstance(pieza, tuple):
                    base, campos = pieza
                    palabra = base
                    for campo, corr in campos:
                        palabra |= regs_vec[campo] << corr
                    emite(palabra)
                else:
                    emite(pieza)
        elif op == O["ANCHO"]:
            sub = b & 31
            src = (b >> 5) & 7
            regs_ancho = {
                "va": 2 * a, "va1": 2 * a + 1,
                "va2": 16 + 2 * a, "va3": 17 + 2 * a,
                "vs": 2 * src, "vs1": 2 * src + 1,
                "vs2": 16 + 2 * src,
                "vs3": 17 + 2 * src,
                "xa": xa, "xs": 19 + src,
                "vscr": 16 + 2 * ((a + 1) & 7)}
            if sub in (1, 2, 13):
                base_r, idx_r, escala, disp = \
                    voidc.unpack_x(b >> 5)
                xbase, xidx = 19 + base_r, 19 + idx_r
                if escala == 1:
                    emite(0x8B000009 | (xidx << 16)
                          | (xbase << 5))
                else:
                    emite(0xD280000A | (escala << 5))
                    emite(0x9B0A7C0A | (xidx << 5))
                    emite(0x8B0A0009 | (xbase << 5))
                if disp:
                    const_reg(10, disp)
                    emite(0x8B0A0129)
                plantilla = PLANTILLAS_ANCHO_MEM[sub]
            else:
                plantilla = PLANTILLAS_ANCHO[sub]
            for pieza in plantilla:
                if isinstance(pieza, tuple):
                    base, campos = pieza
                    palabra = base
                    for campo, corr in campos:
                        palabra |= regs_ancho[campo] << corr
                    emite(palabra)
                else:
                    emite(pieza)
        elif 58 <= op <= 62:
            base_r, idx_r, escala, disp = voidc.unpack_x(b)
            xbase, xidx = 19 + base_r, 19 + idx_r
            if escala == 1:
                emite(0x8B000009 | (xidx << 16)
                      | (xbase << 5))
            else:
                emite(0xD280000A | (escala << 5))
                emite(0x9B0A7C0A | (xidx << 5))
                emite(0x8B0A0009 | (xbase << 5))
            if disp:
                const_reg(10, disp)
                emite(0x8B0A0129)
            if op == 58:
                emite(0x39400120 | xa)
            elif op == 59:
                emite(0x39000120 | xa)
            elif op == 60:
                emite(0xF9400120 | xa)
            elif op == 61:
                emite(0xF9000120 | xa)
            else:
                emite(0xF940012A)
                emite(0x8B00014A | (xa << 16))
                emite(0xF900012A)
        else:
            return None
        if len(palabras) > OUT_CAP:
            return None
    emite(0xD2801FE0)
    emite(0xD2800BC8 if banderas & 65536
          else 0xD2800BA8)
    emite(0xD4000001)
    pos_print = len(palabras)
    for palabra in PLANTILLA_PRINT:
        emite(palabra)
    if len(palabras) > OUT_CAP or len(fixups) > MAXN:
        return None
    for pos_f, kind, etiqueta in fixups:
        destino = (pos_print if kind == 3
                   else etiquetas[etiqueta])
        desp = destino - pos_f
        if kind == 2:
            if not -262144 <= desp < 262144:
                return None
            palabras[pos_f] |= (desp & 0x7FFFF) << 5
        else:
            if not -33554432 <= desp < 33554432:
                return None
            palabras[pos_f] |= desp & 0x3FFFFFF
    total = 4 * len(palabras)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    ehdr = ident + struct.pack(
        "<HHIQQQIHHHHHH", 2, 183, 1,
        BASE_VADDR + CABECERA, 64, 0, 0, 64, 56, 1,
        0, 0, 0)
    phdr = struct.pack(
        "<IIQQQQQQ", 1, 5, 0, BASE_VADDR, BASE_VADDR,
        total, total, 0x1000)
    codigo = b"".join(struct.pack("<I", w)
                       for w in palabras[CABECERA // 4:])
    return ehdr + phdr + codigo


def cfg_texto(salida="voidc-arm64"):
    return ("VOID-ARM64-GEN-1\n" + salida + "\n"
            + "\n".join(" ".join(map(str, r))
                        for r in registros()) + "\n")


def construye():
    # Regenera backend general en signos, lo compila
    # signos -> grafo -> voidc-auto (x86) y emite el
    # compilador ARM con el propio backend void.
    import tempfile
    cfg_ruta = os.path.join(ECO, "voidc-arm64.cfg")
    with open(cfg_ruta, "w") as f:
        f.write(cfg_texto())
    signos = hace_arm.construye_general().signos() + "\n"
    with open(os.path.join(ECO, "arm64-general.signos"),
              "w", encoding="utf-8") as f:
        f.write(signos)
    with tempfile.TemporaryDirectory() as td:
        backend = os.path.join(td, "arm64-general")
        with open(backend, "w", encoding="utf-8") as f:
            f.write(signos)
        for herramienta in ("signos", "voidc-auto"):
            subprocess.run(
                [os.path.join(EJ, herramienta), backend],
                check=True, capture_output=True, text=True)
            os.chmod(backend, 0o755)
        r = subprocess.run([backend, cfg_ruta], cwd=ECO,
                           check=True, capture_output=True,
                           text=True)
    destino = os.path.join(ECO, "voidc-arm64")
    os.chmod(destino, 0o755)
    datos = open(destino, "rb").read()
    assert datos == hace_arm.elf_general(registros())
    copia = os.path.join(RAIZ, "prueba-termux",
                         "voidc-arm64")
    with open(copia, "wb") as f:
        f.write(datos)
    os.chmod(copia, 0o755)
    return datos


if __name__ == "__main__":
    datos = construye()
    regs = registros()
    print(f"eco/voidc-arm64: {len(datos)} B, "
          f"{sum(1 for r in regs if r[0] != 0)} "
          f"instrucciones ARM64, sha256 "
          f"{hashlib.sha256(datos).hexdigest()[:16]}")
    print("copia: prueba-termux/voidc-arm64")
