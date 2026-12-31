#!/usr/bin/env python3
# Autor de programas void de computo general (v11 todo, v12 SIMD,
# v13 hilos/canales, v14 ancho AVX-512 con despacho/fallback,
# v15 pool de hilos + canal MPMC en signos, v16 pool por lote,
# v17 red con llave TCP solo localhost, v18 servidor pool
# paralelo, v22 epoll, v23 timers, v25 epoll edge-triggered,
# v26 archivo por nombre confinado al cwd con dos llaves,
# v80 red externa segura minima sin TLS: destino clavado
# en la llave, caducidad/revocacion y recibo; v90
# EXTERNA6 IPv6 llave en dos nodos y recibo 96 B; v95
# RED6=82 servidor ::1 con LLAVE_RED6=83 (solo
# escucha/acepta/lee/escribe/cierra/puerto/apaga/
# suelta, sin conecta ni epoll); v85 azar
# del kernel con llave separada, getrandom sin archivo).
# Solo escribe grafos de signos; compilar corre en signos+voidc-auto,
# binarios escritos EN void. Sin emojis en codigo.
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import voidc
O = voidc.OPS

class P:
    def __init__(self):
        self.nodes = [(O["FORMA"], 3, 0), (O["REGISTRO"], 0, 0),
                      (O["ARENA"], 0, 0)]
        self.labels = {}
    def lab(self, nombre):
        return self.labels.setdefault(nombre, len(self.labels) + 1)
    def n(self, op, a=0, b=0):
        self.nodes.append((O[op], a, b)); return self
    def const(self, r, v):
        return self.n("CONST", r, v & 0xFFFFFFFFFFFFFFFF)
    def mov(self, d, s):
        return self.n("MOV", d, s)
    def inc(self, r, scratch=7):
        return self.const(scratch, 1).n("ADD", r, scratch)
    def cmpi(self, r, v, scratch=7):
        return self.const(scratch, v).n("CMP", r, scratch)
    def etiqueta(self, nombre):
        return self.n("LABEL", self.lab(nombre))
    def salto(self, op, nombre):
        return self.n(op, self.lab(nombre))
    def jmp(self, nombre):
        return self.salto("JMP", nombre)
    def loadx(self, dst, base, indice, escala=8, disp=0, byte=False):
        return self.n("LOAD8X" if byte else "LOAD64X", dst,
                      voidc.pack_x(base, indice, escala, disp))
    def storex(self, src, base, indice, escala=8, disp=0, byte=False):
        return self.n("STORE8X" if byte else "STORE64X", src,
                      voidc.pack_x(base, indice, escala, disp))
    def addx(self, src, base, indice, escala=8, disp=0):
        return self.n("ADD64X", src,
                      voidc.pack_x(base, indice, escala, disp))
    def vec(self, sub, a, src=0):
        return self.n("VEC", a, voidc.pack_vec_reg(sub, src))
    def vec_mem(self, sub, a, base, indice, escala=1, disp=0):
        return self.n("VEC", a,
                      voidc.pack_vec_mem(sub, base, indice, escala, disp))
    def vzero(self, r): return self.vec("ZERO", r)
    def vload(self, r, base, indice, escala=1, disp=0):
        return self.vec_mem("LOAD", r, base, indice, escala, disp)
    def vstore(self, r, base, indice, escala=1, disp=0):
        return self.vec_mem("STORE", r, base, indice, escala, disp)
    def vaddqm(self, r, base, indice, escala=1, disp=0):
        return self.vec_mem("ADDQM", r, base, indice, escala, disp)
    def vaddq(self, r, s): return self.vec("ADDQ", r, s)
    def vaddd(self, r, s): return self.vec("ADDD", r, s)
    def vsubq(self, r, s): return self.vec("SUBQ", r, s)
    def vxor(self, r, s): return self.vec("XOR", r, s)
    def vand(self, r, s): return self.vec("AND", r, s)
    def vmulld(self, r, s): return self.vec("MULLD", r, s)
    def vmov(self, r, s): return self.vec("MOV", r, s)
    def vbcastq(self, r, esc): return self.vec("BCASTQ", r, esc)
    def vbcastd(self, r, esc): return self.vec("BCASTD", r, esc)
    def vredq(self, esc, r): return self.vec("REDQ", esc, r)
    def vredd(self, esc, r): return self.vec("REDD", esc, r)
    def vupper(self): return self.vec("UPPER", 0)
    def ancho(self, sub, a, src=0):
        return self.n("ANCHO", a, voidc.pack_ancho_reg(sub, src))
    def ancho_mem(self, sub, a, base, indice, escala=1, disp=0):
        return self.n("ANCHO", a, voidc.pack_ancho_mem(
            sub, base, indice, escala, disp))
    def adetecta(self, r): return self.ancho("DETECTA", r)
    def azero(self, r): return self.ancho("ZERO", r)
    def aload(self, r, base, indice, escala=1, disp=0):
        return self.ancho_mem("LOAD", r, base, indice, escala, disp)
    def astore(self, r, base, indice, escala=1, disp=0):
        return self.ancho_mem("STORE", r, base, indice, escala, disp)
    def aaddqm(self, r, base, indice, escala=1, disp=0):
        return self.ancho_mem("ADDQM", r, base, indice, escala, disp)
    def aaddq(self, r, s): return self.ancho("ADDQ", r, s)
    def aaddd(self, r, s): return self.ancho("ADDD", r, s)
    def asubq(self, r, s): return self.ancho("SUBQ", r, s)
    def axor(self, r, s): return self.ancho("XOR", r, s)
    def aand(self, r, s): return self.ancho("AND", r, s)
    def amulld(self, r, s): return self.ancho("MULLD", r, s)
    def amov(self, r, s): return self.ancho("MOV", r, s)
    def abcastq(self, r, esc): return self.ancho("BCASTQ", r, esc)
    def abcastd(self, r, esc): return self.ancho("BCASTD", r, esc)
    def aredq(self, esc, r): return self.ancho("REDQ", esc, r)
    def aredd(self, esc, r): return self.ancho("REDD", esc, r)
    def aupper(self): return self.ancho("UPPER", 0)
    def llave_hilo(self):
        return self.n("LLAVE_HILO", 0, 0)
    def llave_red(self):
        return self.n("LLAVE_RED", 0, 0)
    def llave_red6(self):
        return self.n("LLAVE_RED6", 0, 0)
    def llave_tiempo(self):
        return self.n("LLAVE_TIEMPO", 0, 0)
    def llave_archivo_leer(self):
        return self.n("LLAVE_ARCHIVO_LEER", 0, 0)
    def llave_archivo_escribir(self):
        return self.n("LLAVE_ARCHIVO_ESCRIBIR", 0, 0)
    def llave_externa(self, ip, puerto, caducidad, id_llave):
        a, b = voidc.pack_llave_externa(ip, puerto,
                                        caducidad, id_llave,
                                        destino_firmado=(ip, puerto))
        return self.n("LLAVE_EXTERNA", a, b)
    def externa_conecta(self, dst, buf):
        return self.n("EXTERNA", dst,
                      voidc.pack_externa_conecta(buf))
    def externa_lee(self, dst, fd, buf, largo):
        return self.n("EXTERNA", dst,
                      voidc.pack_externa_io("LEE", fd, buf, largo))
    def externa_escribe(self, dst, fd, buf, largo):
        return self.n("EXTERNA", dst, voidc.pack_externa_io(
            "ESCRIBE", fd, buf, largo))
    def externa_cierra(self, dst, fd):
        return self.n("EXTERNA", dst,
                      voidc.pack_externa_cierra(fd))
    def llave_externa6(self, ip, puerto, caducidad,
                       id_llave):
        (hi, lo), (meta_a, meta_b) = \
            voidc.pack_llave_externa6(
                ip, puerto, caducidad, id_llave,
                destino_firmado=(ip, puerto))
        self.n("LLAVE_EXTERNA6", hi, lo)
        return self.n("LLAVE_EXTERNA6B", meta_a, meta_b)
    def externa6_conecta(self, dst, buf):
        return self.n("EXTERNA6", dst,
                      voidc.pack_externa_conecta(buf))
    def externa6_lee(self, dst, fd, buf, largo):
        return self.n("EXTERNA6", dst,
                      voidc.pack_externa_io(
                          "LEE", fd, buf, largo))
    def externa6_escribe(self, dst, fd, buf, largo):
        return self.n("EXTERNA6", dst,
                      voidc.pack_externa_io(
                          "ESCRIBE", fd, buf, largo))
    def externa6_cierra(self, dst, fd):
        return self.n("EXTERNA6", dst,
                      voidc.pack_externa_cierra(fd))
    def llave_azar(self):
        return self.n("LLAVE_AZAR", 0, 0)
    def sin_azar(self):
        return self.n("SIN_AZAR", 0, 0)
    def azar(self, dst, buf, largo):
        # Una syscall getrandom(buf,largo,0): salen
        # bytes o -errno en dst; parcial visible.
        return self.n("AZAR", dst,
                      voidc.pack_azar(buf, largo))
    def archivo_abre_leer(self, dst, ruta):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_reg("ABRE_LEER", ruta))
    def archivo_abre_escribir(self, dst, ruta):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_reg("ABRE_ESCRIBIR", ruta))
    def archivo_abre_agregar(self, dst, ruta):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_reg("ABRE_AGREGAR", ruta))
    def archivo_lee(self, dst, fd, buf, largo):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_io("LEE", fd, buf, largo))
    def archivo_escribe(self, dst, fd, buf, largo):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_io("ESCRIBE", fd, buf, largo))
    def archivo_lee_en(self, dst, fd, buf, largo, pos):
        return self.n("ARCHIVO", dst, voidc.pack_archivo_en(
            "LEE_EN", fd, buf, largo, pos))
    def archivo_escribe_en(self, dst, fd, buf, largo, pos):
        return self.n("ARCHIVO", dst, voidc.pack_archivo_en(
            "ESCRIBE_EN", fd, buf, largo, pos))
    def archivo_cierra(self, dst, fd):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_reg("CIERRA", fd))
    def archivo_tamano(self, dst, fd):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_reg("TAMANO", fd))
    def archivo_busca(self, dst, fd, pos, desde):
        return self.n("ARCHIVO", dst, voidc.pack_archivo_io(
            "BUSCA", fd, pos, desde))
    def archivo_sincroniza(self, dst, fd):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_reg("SINCRONIZA", fd))
    def archivo_candado(self, dst, fd):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_reg("CANDADO", fd))
    def archivo_trunca(self, dst, fd, largo):
        return self.n("ARCHIVO", dst,
                      voidc.pack_archivo_trunca(fd, largo))
    def tiempo_ahora(self, dst):
        return self.n("TIEMPO", dst, voidc.TIEMPO_SUB["AHORA"])
    def tiempo_pared(self, dst):
        # v138: segundos unix CLOCK_REALTIME, misma
        # llave tiempo que AHORA monotonico.
        return self.n("TIEMPO", dst, voidc.TIEMPO_SUB["PARED"])
    def tiempo_duerme(self, dst, ms):
        return self.n("TIEMPO", dst,
                      voidc.pack_tiempo_reg("DUERME", ms))
    def tiempo_crea(self, dst):
        return self.n("TIEMPO", dst, voidc.TIEMPO_SUB["CREA"])
    def tiempo_arma(self, dst, fd, ms):
        return self.n("TIEMPO", dst, voidc.pack_tiempo_arma(fd, ms))
    def tiempo_lee(self, dst, fd):
        return self.n("TIEMPO", dst,
                      voidc.pack_tiempo_reg("LEE", fd))
    def tiempo_cierra(self, dst, fd):
        return self.n("TIEMPO", dst,
                      voidc.pack_tiempo_reg("CIERRA", fd))
    def red_escucha(self, dst, puerto):
        return self.n("RED", dst, voidc.pack_red_reg("ESCUCHA", puerto))
    def red_acepta(self, dst, fd):
        return self.n("RED", dst, voidc.pack_red_reg("ACEPTA", fd))
    def red_conecta(self, dst, puerto):
        return self.n("RED", dst, voidc.pack_red_reg("CONECTA", puerto))
    def red_lee(self, dst, fd, buf, largo):
        return self.n("RED", dst,
                      voidc.pack_red_io("LEE", fd, buf, largo))
    def red_escribe(self, dst, fd, buf, largo):
        return self.n("RED", dst,
                      voidc.pack_red_io("ESCRIBE", fd, buf, largo))
    def red_cierra(self, dst, fd):
        return self.n("RED", dst, voidc.pack_red_reg("CIERRA", fd))
    def red_puerto(self, dst, fd):
        return self.n("RED", dst, voidc.pack_red_reg("PUERTO", fd))
    def red_espera(self, dst, ptr, nfds, timeout):
        return self.n("RED", dst,
                      voidc.pack_red_espera(ptr, nfds, timeout))
    def red_apaga(self, dst, fd, como):
        return self.n("RED", dst, voidc.pack_red_apaga(fd, como))
    def red_suelta(self, dst, fd):
        return self.n("RED", dst, voidc.pack_red_reg("SUELTA", fd))
    def epoll_crea(self, dst):
        return self.n("RED", dst, voidc.RED_SUB["EPOLL_CREA"])
    def epoll_agrega(self, dst, epfd, fd, eventos):
        return self.n("RED", dst, voidc.pack_red_epoll(
            "EPOLL_AGREGA", epfd, fd, eventos))
    def epoll_cambia(self, dst, epfd, fd, eventos):
        return self.n("RED", dst, voidc.pack_red_epoll(
            "EPOLL_CAMBIA", epfd, fd, eventos))
    def epoll_quita(self, dst, epfd, fd, cero):
        return self.n("RED", dst, voidc.pack_red_epoll(
            "EPOLL_QUITA", epfd, fd, cero))
    def epoll_espera(self, dst, epfd, ptr, maximo):
        return self.n("RED", dst, voidc.pack_red_epoll(
            "EPOLL_ESPERA", epfd, ptr, maximo))
    def red6_escucha(self, dst, puerto):
        return self.n("RED6", dst,
                      voidc.pack_red6_reg("ESCUCHA", puerto))
    def red6_acepta(self, dst, fd):
        return self.n("RED6", dst,
                      voidc.pack_red6_reg("ACEPTA", fd))
    def red6_lee(self, dst, fd, buf, largo):
        return self.n("RED6", dst,
                      voidc.pack_red6_io("LEE", fd, buf, largo))
    def red6_escribe(self, dst, fd, buf, largo):
        return self.n("RED6", dst, voidc.pack_red6_io(
            "ESCRIBE", fd, buf, largo))
    def red6_cierra(self, dst, fd):
        return self.n("RED6", dst,
                      voidc.pack_red6_reg("CIERRA", fd))
    def red6_puerto(self, dst, fd):
        return self.n("RED6", dst,
                      voidc.pack_red6_reg("PUERTO", fd))
    def red6_apaga(self, dst, fd, como):
        return self.n("RED6", dst,
                      voidc.pack_red6_apaga(fd, como))
    def red6_suelta(self, dst, fd):
        return self.n("RED6", dst,
                      voidc.pack_red6_reg("SUELTA", fd))
    def epoll_espera0(self, dst, epfd, ptr, maximo):
        return self.n("RED", dst, voidc.pack_red_epoll(
            "EPOLL_ESPERA0", epfd, ptr, maximo))
    def lanza(self, dst, nombre):
        return self.n("HILO", dst,
                      voidc.pack_hilo_lanza(self.lab(nombre)))
    def espera(self, dst, src):
        return self.n("HILO", dst, voidc.pack_hilo_reg("ESPERA", src))
    def salida(self, src):
        return self.n("HILO", src, voidc.HILO_SUB["SALIDA"])
    def atom_suma(self, dst, addr, val):
        return self.n("HILO", dst,
                      voidc.pack_hilo_atom("ATOM_SUMA", addr, val))
    def atom_cas(self, dst, addr, val):
        return self.n("HILO", dst,
                      voidc.pack_hilo_atom("ATOM_CAS", addr, val))
    def futex_espera(self, addr, val):
        return self.n("HILO", addr,
                      voidc.pack_hilo_reg("FUTEX_ESPERA", val))
    def barrera(self):
        return self.n("HILO", 0, voidc.HILO_SUB["BARRERA"])
    def futex_despierta(self, addr, cuenta):
        return self.n("HILO", addr,
                      voidc.pack_hilo_reg("FUTEX_DESPIERTA", cuenta))
    def arena(self, tam):
        return self.const(7, tam).n("ALLOC", 0, 7)
    def salir(self):
        return self.const(7, 0).n("EXIT", 7)
    def signos(self):
        return voidc.a_signos(voidc.con_huella(self.nodes))


def bordes():
    # Todas las escalas, disp negativo/chico/grande, bases r12/r13,
    # destino que tambien es base. Salida exacta conocida.
    p = P(); p.arena(4096).const(1, 3)
    for j, (esc, disp) in enumerate(((1, 0), (2, 16), (4, -4),
                                     (8, 128), (8, 1000), (1, -3))):
        p.const(2, 1000 + j * 17).storex(2, 0, 1, esc, disp)
        p.loadx(3, 0, 1, esc, disp).n("PRINT", 3)
    p.mov(4, 0).const(5, 10).const(2, 231)
    p.storex(2, 4, 5, 2, -2, byte=True)
    p.loadx(3, 4, 5, 2, -2, byte=True).n("PRINT", 3)
    p.mov(5, 0).const(6, 4).const(2, 123456789)
    p.storex(2, 5, 6, 8, 0).loadx(3, 5, 6, 8, 0).n("PRINT", 3)
    p.mov(2, 0).const(7, 64).n("ADD", 2, 7).const(3, 777)
    p.storex(3, 2, 1, 8, 0).loadx(2, 2, 1, 8, 0).n("PRINT", 2)
    p.mov(2, 0).const(7, 64).n("ADD", 2, 7).const(3, 23)
    p.addx(3, 2, 1, 8, 0).loadx(2, 2, 1, 8, 0).n("PRINT", 2)
    return p.salir()


def suma(indexada=True, n=2000000, reps=50):
    # Suma reps veces un arreglo u64. La ruta vieja calcula direccion
    # con MOV+SHL+ADD+LOAD64; la nueva un solo LOAD64X SIB.
    p = P(); p.arena(n * 8).const(1, 0)
    p.etiqueta("llena").cmpi(1, n).salto("JAE", "llena_fin")
    p.mov(5, 1).inc(5).storex(5, 0, 1).inc(1).jmp("llena")
    p.etiqueta("llena_fin").const(2, 0).const(4, 0)
    p.etiqueta("rep").cmpi(4, reps).salto("JAE", "fin")
    p.const(1, 0)
    p.etiqueta("suma").cmpi(1, n).salto("JAE", "rep_sig")
    if indexada:
        p.loadx(5, 0, 1)
    else:
        p.mov(5, 0).mov(6, 1).const(7, 3).n("SHL", 6, 7)
        p.n("ADD", 5, 6).n("LOAD64", 5, 5)
    p.n("ADD", 2, 5).inc(1).jmp("suma")
    p.etiqueta("rep_sig").inc(4).jmp("rep")
    p.etiqueta("fin").n("PRINT", 2)
    return p.salir()


def ordena(n=1000000):
    # Radix sort 32 bits, 2 pasadas de 16. Arena: A, B, conteos.
    # Desplazamientos en el nodo indexado separan las tres zonas.
    a_off, b_off, c_off = 0, n * 8, 2 * n * 8
    p = P(); p.arena(c_off + 65536 * 8)
    p.const(2, 88172645463325252).const(1, 0)
    p.etiqueta("gen").cmpi(1, n).salto("JAE", "gen_fin")
    p.const(7, 6364136223846793005).n("MUL", 2, 7)
    p.const(7, 1442695040888963407).n("ADD", 2, 7)
    p.mov(5, 2).const(7, 32).n("SHR", 5, 7).storex(5, 0, 1, 8, a_off)
    p.inc(1).jmp("gen")
    p.etiqueta("gen_fin")

    def pasada(src, dst, shift, pre):
        p.const(1, 0).const(2, 0)
        p.etiqueta(pre + "zero").cmpi(1, 65536)
        p.salto("JAE", pre + "cuenta_ini")
        p.storex(2, 0, 1, 8, c_off).inc(1).jmp(pre + "zero")
        p.etiqueta(pre + "cuenta_ini").const(1, 0)
        p.etiqueta(pre + "cuenta").cmpi(1, n)
        p.salto("JAE", pre + "pref_ini")
        p.loadx(5, 0, 1, 8, src).mov(6, 5)
        if shift:
            p.const(7, shift).n("SHR", 6, 7)
        p.const(7, 65535).n("AND", 6, 7)
        p.loadx(2, 0, 6, 8, c_off).inc(2).storex(2, 0, 6, 8, c_off)
        p.inc(1).jmp(pre + "cuenta")
        p.etiqueta(pre + "pref_ini").const(1, 0).const(2, 0)
        p.etiqueta(pre + "pref").cmpi(1, 65536)
        p.salto("JAE", pre + "scatter_ini")
        p.loadx(5, 0, 1, 8, c_off).storex(2, 0, 1, 8, c_off)
        p.n("ADD", 2, 5).inc(1).jmp(pre + "pref")
        p.etiqueta(pre + "scatter_ini").const(1, 0)
        p.etiqueta(pre + "scatter").cmpi(1, n)
        p.salto("JAE", pre + "fin")
        p.loadx(5, 0, 1, 8, src).mov(6, 5)
        if shift:
            p.const(7, shift).n("SHR", 6, 7)
        p.const(7, 65535).n("AND", 6, 7)
        p.loadx(2, 0, 6, 8, c_off).storex(5, 0, 2, 8, dst)
        p.inc(2).storex(2, 0, 6, 8, c_off).inc(1).jmp(pre + "scatter")
        p.etiqueta(pre + "fin")

    pasada(a_off, b_off, 0, "p0_")
    pasada(b_off, a_off, 16, "p1_")
    # Huella de orden: suma ponderada + xor + extremos.
    p.const(1, 0).const(2, 0).const(4, 0)
    p.etiqueta("huella").cmpi(1, n).salto("JAE", "huella_fin")
    p.loadx(5, 0, 1, 8, a_off).mov(6, 1).inc(6).n("MUL", 6, 5)
    p.n("ADD", 2, 6).n("XOR", 4, 5).inc(1).jmp("huella")
    p.etiqueta("huella_fin").n("PRINT", 2).n("PRINT", 4)
    p.const(1, 0).loadx(5, 0, 1, 8, a_off).n("PRINT", 5)
    p.const(1, n - 1).loadx(5, 0, 1, 8, a_off).n("PRINT", 5)
    return p.salir()


def hash_tabla(n=1000000, cap=2097152):
    # Hash abierto lineal: claves y valores columnares en una arena.
    v_off = cap * 8
    mascara = cap - 1
    p = P(); p.arena(cap * 16)

    def genera():
        p.const(7, 6364136223846793005).n("MUL", 2, 7)
        p.const(7, 1442695040888963407).n("ADD", 2, 7)
        p.mov(5, 2).const(7, 11).n("SHR", 5, 7)
        p.const(7, 1).n("OR", 5, 7)
        p.mov(6, 5).const(7, mascara).n("AND", 6, 7)

    p.const(2, 1442695040888963407).const(1, 0).const(3, 0)
    p.etiqueta("ins").cmpi(1, n).salto("JAE", "ins_fin")
    genera()
    p.etiqueta("ins_probe").loadx(4, 0, 6, 8, 0)
    p.n("JZ", 4, p.lab("ins_guarda"))
    p.n("CMP", 4, 5).salto("JEQ", "ins_guarda")
    p.inc(6).const(7, mascara).n("AND", 6, 7).inc(3)
    p.jmp("ins_probe")
    p.etiqueta("ins_guarda").storex(5, 0, 6, 8, 0)
    p.storex(1, 0, 6, 8, v_off).inc(1).jmp("ins")
    p.etiqueta("ins_fin").n("PRINT", 3)       # colisiones al insertar

    p.const(2, 1442695040888963407).const(1, 0).const(3, 0)
    p.etiqueta("busca").cmpi(1, n).salto("JAE", "busca_fin")
    genera()
    p.etiqueta("busca_probe").loadx(4, 0, 6, 8, 0)
    p.n("CMP", 4, 5).salto("JEQ", "hallado")
    p.inc(6).const(7, mascara).n("AND", 6, 7).jmp("busca_probe")
    p.etiqueta("hallado").loadx(4, 0, 6, 8, v_off)
    p.n("CMP", 4, 1).salto("JNE", "busca_sig").inc(3)
    p.etiqueta("busca_sig").inc(1).jmp("busca")
    p.etiqueta("busca_fin").n("PRINT", 3)     # hallados con valor exacto
    return p.salir()


def matriz(m=256):
    # C = A*B u64, triple loop general con memoria indexada.
    celdas = m * m
    b_off, c_off = celdas * 8, 2 * celdas * 8
    p = P(); p.arena(3 * celdas * 8).const(1, 0)
    p.etiqueta("llena").cmpi(1, celdas).salto("JAE", "llena_fin")
    p.mov(5, 1).const(7, 97).n("MOD", 5, 7).inc(5)
    p.storex(5, 0, 1, 8, 0)
    p.mov(5, 1).const(7, 89).n("MOD", 5, 7).inc(5)
    p.storex(5, 0, 1, 8, b_off).inc(1).jmp("llena")
    # Orden i-k-j por punteros: B y C seguidos, ADD64X acumula en
    # memoria sin temporal. r6=puntero B, r7=puntero C, j baja.
    p.etiqueta("llena_fin").const(1, 0)
    p.etiqueta("i").cmpi(1, m).salto("JAE", "suma_ini")
    p.mov(2, 1).const(4, m * 8).n("MUL", 2, 4)
    p.mov(7, 0).n("ADD", 7, 2).const(4, c_off).n("ADD", 7, 4)
    p.const(3, 0)
    p.etiqueta("k").cmpi(3, m, scratch=4).salto("JAE", "i_sig")
    p.mov(6, 1).const(4, m).n("MUL", 6, 4).n("ADD", 6, 3)
    p.loadx(5, 0, 6, 8, 0)                       # A[i,k]
    p.mov(6, 3).const(4, m * 8).n("MUL", 6, 4).n("ADD", 6, 0)
    p.const(4, b_off).n("ADD", 6, 4)             # puntero B[k]
    p.const(2, m)
    p.etiqueta("j").loadx(4, 6, 2, 8, -8).n("MUL", 4, 5)
    p.addx(4, 7, 2, 8, -8)                       # C[i,j] += producto
    p.const(4, 1).n("SUB", 2, 4).n("JNZ", 2, p.lab("j"))
    p.inc(3, scratch=4).jmp("k")
    p.etiqueta("i_sig").inc(1, scratch=4).jmp("i")
    p.etiqueta("suma_ini").const(1, 0).const(2, 0)
    p.etiqueta("suma").cmpi(1, celdas).salto("JAE", "suma_fin")
    p.loadx(5, 0, 1, 8, c_off).n("ADD", 2, 5).inc(1).jmp("suma")
    p.etiqueta("suma_fin").n("PRINT", 2)
    for idx in (0, celdas // 2, celdas - 1):
        p.const(1, idx).loadx(5, 0, 1, 8, c_off).n("PRINT", 5)
    return p.salir()


def bordes_vec():
    # Todas las sub-ops SIMD, escalas, disp negativo, bases r12/r13,
    # carga sin alinear y vzeroupper con semantica exacta.
    p = P(); p.arena(8192).const(3, 0)
    p.etiqueta("llena").cmpi(3, 8).salto("JAE", "bytes_ini")
    p.mov(2, 3).inc(2).const(7, 10).n("MUL", 2, 7)
    p.storex(2, 0, 3, 8, 64).inc(3).jmp("llena")  # u64 10..80
    p.etiqueta("bytes_ini").const(3, 0)
    p.etiqueta("bytes").cmpi(3, 64).salto("JAE", "listo")
    p.storex(3, 0, 3, 1, 256, byte=True).inc(3).jmp("bytes")
    p.etiqueta("listo")
    p.const(1, 0).vzero(0).vload(1, 0, 1, 8, 64).vaddq(0, 1)
    p.vredq(2, 0).n("PRINT", 2)                       # 100: 4 lanes u64
    p.const(1, 0).vload(1, 0, 1, 1, 259)              # sin alinear +3
    p.vredq(2, 1).n("PRINT", 2)
    for esc, idx in ((1, 64), (2, 32), (4, 16), (8, 8)):
        p.const(1, idx).vload(1, 0, 1, esc, 0)         # mismo bloque
        p.vredq(2, 1).n("PRINT", 2)                   # 100 x4
    p.mov(4, 0).const(7, 128).n("ADD", 4, 7)          # base r12
    p.const(1, 0).vload(1, 4, 1, 8, -64).vredq(2, 1)
    p.n("PRINT", 2)                                    # 100: 4 lanes u64
    p.mov(5, 0).const(7, 64).n("ADD", 5, 7)           # base r13
    p.const(1, 0).vload(1, 5, 1, 8, 0).vredq(2, 1)
    p.n("PRINT", 2)                                    # 100: 4 lanes u64
    p.vzero(0).const(1, 0).vaddqm(0, 0, 1, 8, 64)
    p.vaddqm(0, 0, 1, 8, 64).vredq(2, 0).n("PRINT", 2)  # 200
    p.const(3, 7).vbcastd(1, 3).vzero(2).vaddd(2, 1)
    p.vmulld(2, 1).vredd(2, 2).n("PRINT", 2)          # 8*49=392
    p.const(3, 100).vbcastq(1, 3).vmov(2, 1)
    p.const(3, 30).vbcastq(1, 3).vsubq(2, 1)
    p.vredq(2, 2).n("PRINT", 2)                       # 4*70=280
    p.const(3, 0xFF00).vbcastq(1, 3).vmov(2, 1)
    p.const(3, 0x0FF0).vbcastq(1, 3).vand(2, 1)
    p.vredq(2, 2).n("PRINT", 2)                       # 4*0x0F00
    p.const(3, 0xFF00).vbcastq(1, 3).vxor(2, 1)
    p.vredq(2, 2).n("PRINT", 2)                       # 4*0xF000
    p.const(1, 0).vstore(2, 0, 1, 8, 512)             # guarda y relee
    p.loadx(2, 0, 1, 8, 512).n("PRINT", 2)            # 0xF000
    p.const(3, 5).vbcastq(0, 3).vupper()
    p.vredq(2, 0).n("PRINT", 2)                       # 10: mitad baja
    return p.salir()


def suma_vec(n=2000000, reps=50, accs=8):
    # Suma u64 reps veces: accs acumuladores ymm, bloques de
    # accs*4 elementos, resto escalar exacto. n no multiplo vale.
    bloque = accs * 4
    limite = n - (n % bloque)
    p = P(); p.arena(max(n * 8, 64)).const(1, 0)
    p.etiqueta("llena").cmpi(1, n).salto("JAE", "llena_fin")
    p.mov(5, 1).inc(5).storex(5, 0, 1).inc(1).jmp("llena")
    p.etiqueta("llena_fin").const(2, 0).const(4, 0)
    p.etiqueta("rep").cmpi(4, reps).salto("JAE", "fin")
    for k in range(accs):
        p.vzero(k)
    p.const(1, 0)
    p.etiqueta("bloque").cmpi(1, limite).salto("JAE", "resto")
    for k in range(accs):
        p.vaddqm(k, 0, 1, 8, k * 32)
    p.const(7, bloque).n("ADD", 1, 7).jmp("bloque")
    p.etiqueta("resto")
    for k in range(1, accs):
        p.vaddq(0, k)
    p.vredq(5, 0).n("ADD", 2, 5)
    p.etiqueta("resto_l").cmpi(1, n).salto("JAE", "rep_sig")
    p.loadx(5, 0, 1).n("ADD", 2, 5).inc(1).jmp("resto_l")
    p.etiqueta("rep_sig").inc(4).jmp("rep")
    p.etiqueta("fin").vupper().n("PRINT", 2)
    return p.salir()


def matriz_vec(m=256):
    # C=A*B u32 i-k-j SIMD: fila C += broadcast(A[i,k]) * fila B[k]
    # en bloques de 16 u32 (2 ymm). Columnas con padding a
    # multiplo de 16 (ceros), m no multiplo exacto sin resto.
    stride = ((m + 15) // 16) * 16
    celdas = m * stride
    b_off, c_off = celdas * 4, 2 * celdas * 4
    p = P(); p.arena(3 * celdas * 4 + 64).const(1, 0)
    # llena A y B: byte en cada u32, resto cero de la arena
    p.etiqueta("llena_i").cmpi(1, m).salto("JAE", "llena_fin")
    p.const(3, 0)
    p.etiqueta("llena_j").cmpi(3, m).salto("JAE", "llena_sig")
    p.mov(5, 1).const(7, stride).n("MUL", 5, 7).n("ADD", 5, 3)
    p.mov(2, 1).const(7, m).n("MUL", 2, 7).n("ADD", 2, 3)
    p.mov(6, 2).const(7, 97).n("MOD", 6, 7).inc(6)
    p.storex(6, 0, 5, 4, 0, byte=True)
    p.mov(6, 2).const(7, 89).n("MOD", 6, 7).inc(6)
    p.storex(6, 0, 5, 4, b_off, byte=True)
    p.inc(3).jmp("llena_j")
    p.etiqueta("llena_sig").inc(1).jmp("llena_i")
    p.etiqueta("llena_fin").const(1, 0)
    p.etiqueta("i").cmpi(1, m).salto("JAE", "suma_ini")
    p.const(3, 0)
    p.etiqueta("k").cmpi(3, m, scratch=4).salto("JAE", "i_sig")
    p.mov(5, 1).const(4, stride).n("MUL", 5, 4).n("ADD", 5, 3)
    p.loadx(5, 0, 5, 4, 0, byte=True)                  # A[i,k]
    p.vbcastd(1, 5)
    p.mov(4, 3).const(7, stride * 4).n("MUL", 4, 7).n("ADD", 4, 0)
    p.const(7, b_off).n("ADD", 4, 7)                   # fila B[k]
    p.mov(6, 1).const(7, stride * 4).n("MUL", 6, 7).n("ADD", 6, 0)
    p.const(7, c_off).n("ADD", 6, 7)                   # fila C[i]
    p.const(2, 0)
    p.etiqueta("j").cmpi(2, stride).salto("JAE", "k_sig")
    p.vload(2, 6, 2, 4, 0).vload(3, 4, 2, 4, 0)
    p.vmulld(3, 1).vaddd(2, 3).vstore(2, 6, 2, 4, 0)
    p.vload(4, 6, 2, 4, 32).vload(5, 4, 2, 4, 32)
    p.vmulld(5, 1).vaddd(4, 5).vstore(4, 6, 2, 4, 32)
    p.const(7, 16).n("ADD", 2, 7).jmp("j")
    p.etiqueta("k_sig").inc(3, scratch=4).jmp("k")
    p.etiqueta("i_sig").inc(1, scratch=4).jmp("i")
    p.etiqueta("suma_ini").vupper().const(1, 0).const(2, 0)
    p.etiqueta("suma").cmpi(1, celdas).salto("JAE", "suma_fin")
    p.loadx(5, 0, 1, 4, c_off)
    p.const(7, 0xFFFFFFFF).n("AND", 5, 7).n("ADD", 2, 5)
    p.inc(1).jmp("suma")
    p.etiqueta("suma_fin").n("PRINT", 2)
    for (i, j) in ((0, 0), (m // 2, m // 2), (m - 1, m - 1)):
        p.const(1, i * stride + j).loadx(5, 0, 1, 4, c_off)
        p.const(7, 0xFFFFFFFF).n("AND", 5, 7).n("PRINT", 5)
    return p.salir()


def bordes_hilo():
    # Atomicos exactos (incluidas bases r12/r13), futex sin dormir
    # cuando el valor no calza, herencia de registros con asa=0 en
    # el hijo, 64 lanzamientos seguidos y espera de asa 0 = -1.
    p = P(); p.llave_hilo().arena(4096)
    p.const(2, 100).const(7, 0).storex(2, 0, 7)   # [r0]=100
    p.mov(5, 0).const(6, 23).atom_suma(2, 5, 6).n("PRINT", 2)
    p.const(7, 0).loadx(2, 0, 7).n("PRINT", 2)    # 123
    p.const(2, 123).const(6, 200).atom_cas(2, 5, 6).n("PRINT", 2)
    p.const(7, 0).loadx(2, 0, 7).n("PRINT", 2)    # 200
    p.const(2, 999).const(6, 300).atom_cas(2, 5, 6).n("PRINT", 2)
    p.const(7, 0).loadx(2, 0, 7).n("PRINT", 2)    # 200, CAS fallo
    p.mov(4, 0).const(6, 1).atom_suma(2, 4, 6).n("PRINT", 2)
    p.mov(5, 0).atom_suma(2, 5, 6).n("PRINT", 2)  # bases r12/r13
    p.const(7, 0).loadx(2, 0, 7).n("PRINT", 2)    # 202
    p.const(2, 7).const(7, 1).storex(2, 0, 7)     # [r0+8]=7
    p.mov(5, 0).const(7, 8).n("ADD", 5, 7)
    p.const(6, 9).futex_espera(5, 6)              # 7 != 9: no duerme
    p.const(2, 111).n("PRINT", 2)
    p.const(6, 1).futex_despierta(5, 6)           # nadie esperando
    p.const(2, 222).n("PRINT", 2)
    p.const(1, 41).lanza(2, "hijo").espera(3, 2).n("PRINT", 3)
    p.const(4, 0).const(5, 0)
    p.etiqueta("muchos").cmpi(5, 64).salto("JAE", "muchos_fin")
    p.mov(1, 5).lanza(2, "hijo_doble").espera(3, 2)
    p.n("ADD", 4, 3).inc(5).jmp("muchos")
    p.etiqueta("muchos_fin").n("PRINT", 4)         # suma 2i+1 = 4096
    p.const(2, 0).espera(3, 2).n("PRINT", 3)      # asa 0 -> -1
    p.salir()
    p.etiqueta("hijo").inc(1).n("ADD", 1, 2).salida(1)
    p.etiqueta("hijo_doble").mov(3, 1).n("ADD", 1, 3).inc(1)
    return p.salida(1)


def contador_par(hilos=4, vueltas=100000):
    # Contencion real: cada hilo suma vueltas con fetch-add y
    # vueltas con CAS en loop sobre la misma memoria. Totales
    # exactos solo si los atomicos son atomicos de verdad.
    p = P(); p.llave_hilo().arena(4096)
    for t in range(hilos):
        p.const(1, vueltas).lanza(2, "trabaja")
        p.const(7, t).storex(2, 0, 7, 8, 64)
    p.const(4, 0)
    for t in range(hilos):
        p.const(7, t).loadx(2, 0, 7, 8, 64).espera(3, 2)
        p.n("ADD", 4, 3)
    p.const(7, 0).loadx(2, 0, 7).n("PRINT", 2)
    p.const(7, 1).loadx(2, 0, 7).n("PRINT", 2)
    p.n("PRINT", 4)
    p.salir()
    p.etiqueta("trabaja").mov(5, 0).const(6, 1).const(3, 0)
    p.etiqueta("fetch").n("CMP", 3, 1).salto("JAE", "cas_ini")
    p.atom_suma(7, 5, 6).inc(3).jmp("fetch")
    p.etiqueta("cas_ini").mov(5, 0).const(7, 8).n("ADD", 5, 7)
    p.const(3, 0)
    p.etiqueta("cas").n("CMP", 3, 1).salto("JAE", "fin")
    p.n("LOAD64", 2, 5).mov(4, 2).inc(4).mov(6, 2)
    p.atom_cas(2, 5, 4).n("CMP", 2, 6).salto("JNE", "cas")
    p.inc(3).jmp("cas")
    p.etiqueta("fin").mov(3, 1).n("ADD", 1, 3)
    return p.salida(1)


def canal(n=100000, cap=16):
    # Canal SPSC en signos: ring acotado cap (potencia de dos),
    # productor en hilo, consumidor en main. Futex en head/tail
    # con bandera de dormido + barrera (mfence) para no perder
    # wakes ni despertar por item. Sin runtime: el canal ES el
    # programa. Memoria: head[0] tail[8] duerme_p[16]
    # duerme_c[24] asa[32] ring[64..].
    p = P(); p.llave_hilo().arena(4096)
    p.mov(5, 0)                                   # r5 = &head
    p.mov(6, 0).const(7, 8).n("ADD", 6, 7)        # r6 = &tail
    p.const(1, n + 1).lanza(2, "productor")
    p.const(7, 4).storex(2, 0, 7)                 # asa en [32]
    p.const(1, n).const(3, 0).const(4, 0)
    p.etiqueta("cons").n("CMP", 3, 1).salto("JAE", "cons_fin")
    p.n("LOAD64", 2, 6).n("CMP", 3, 2).salto("JAE", "cons_espera")
    p.mov(2, 3).const(7, cap - 1).n("AND", 2, 7)
    p.loadx(2, 0, 2, 8, 64).n("ADD", 4, 2).inc(3, scratch=2)
    p.n("STORE64", 5, 3).barrera()
    p.const(7, 2).loadx(2, 0, 7)                  # duerme_p?
    p.n("JZ", 2, p.lab("cons"))
    p.const(2, 1).futex_despierta(5, 2).jmp("cons")
    p.etiqueta("cons_espera")
    p.const(2, 1).const(7, 3).storex(2, 0, 7)     # duerme_c=1
    p.barrera()
    p.n("LOAD64", 2, 6).n("CMP", 3, 2).salto("JB", "cons_listo")
    p.futex_espera(6, 2)
    p.etiqueta("cons_listo")
    p.const(2, 0).const(7, 3).storex(2, 0, 7)     # duerme_c=0
    p.jmp("cons")
    p.etiqueta("cons_fin")
    p.const(7, 4).loadx(2, 0, 7).espera(7, 2)
    p.n("PRINT", 4).n("PRINT", 3).n("PRINT", 7)
    p.salir()
    p.etiqueta("productor").const(3, 0).const(4, 1)
    p.etiqueta("prod").n("CMP", 4, 1).salto("JAE", "prod_fin")
    p.n("LOAD64", 2, 5).mov(7, 3).n("SUB", 7, 2)
    p.const(2, cap).n("CMP", 7, 2).salto("JAE", "prod_espera")
    p.mov(2, 3).const(7, cap - 1).n("AND", 2, 7)
    p.storex(4, 0, 2, 8, 64).inc(3, scratch=2)
    p.n("STORE64", 6, 3).barrera()
    p.const(7, 3).loadx(2, 0, 7)                  # duerme_c?
    p.n("JZ", 2, p.lab("prod_sig"))
    p.const(2, 1).futex_despierta(6, 2)
    p.etiqueta("prod_sig").inc(4).jmp("prod")
    p.etiqueta("prod_espera")
    p.const(2, 1).const(7, 2).storex(2, 0, 7)     # duerme_p=1
    p.barrera()
    p.n("LOAD64", 2, 5).const(7, 5).storex(2, 0, 7)  # head esperado
    p.mov(7, 3).n("SUB", 7, 2)
    p.const(2, cap).n("CMP", 7, 2)
    p.salto("JB", "prod_listo")
    # futex con el head del rechequeo, no recargado: recargar
    # pierde el wake que ya paso y duerme con el ring vacio.
    p.const(7, 5).loadx(2, 0, 7).futex_espera(5, 2)
    p.etiqueta("prod_listo")
    p.const(2, 0).const(7, 2).storex(2, 0, 7)     # duerme_p=0
    p.jmp("prod")
    p.etiqueta("prod_fin")
    return p.salida(3)


def suma_par(n=2000000, reps=50, hilos=4):
    # Suma u64 reps veces partida en hilos: cada hilo suma su
    # pedazo reps veces y devuelve por SALIDA; main une y suma.
    chunk = (n + hilos - 1) // hilos if n else 0
    p = P(); p.llave_hilo().arena(max(n * 8 + 4096, 4096))
    p.const(1, 0)
    p.etiqueta("llena").cmpi(1, n).salto("JAE", "llena_fin")
    p.mov(5, 1).inc(5).storex(5, 0, 1).inc(1).jmp("llena")
    p.etiqueta("llena_fin")
    for t in range(hilos):
        ini = min(t * chunk, n)
        p.const(1, ini).const(2, min(ini + chunk, n))
        p.const(3, reps).lanza(4, "trabaja")
        p.const(7, t).storex(4, 0, 7, 8, n * 8)
    p.const(5, 0)
    for t in range(hilos):
        p.const(7, t).loadx(4, 0, 7, 8, n * 8).espera(6, 4)
        p.n("ADD", 5, 6)
    p.n("PRINT", 5)
    p.salir()
    p.etiqueta("trabaja").const(4, 0).const(5, 0)
    p.etiqueta("rep").n("CMP", 5, 3).salto("JAE", "fin")
    p.mov(6, 1)
    p.etiqueta("suma").n("CMP", 6, 2).salto("JAE", "rep_sig")
    p.loadx(7, 0, 6).n("ADD", 4, 7).inc(6).jmp("suma")
    p.etiqueta("rep_sig").inc(5).jmp("rep")
    p.etiqueta("fin")
    return p.salida(4)


def suma_vec_par(n=2000000, reps=50, hilos=4):
    # SIMD + hilos: cada hilo suma su pedazo con 8 acumuladores
    # ymm y resto escalar, reps veces; main une y suma.
    chunk = (n + hilos - 1) // hilos if n else 0
    p = P(); p.llave_hilo().arena(max(n * 8 + 4096, 4096))
    p.const(1, 0)
    p.etiqueta("llena").cmpi(1, n).salto("JAE", "llena_fin")
    p.mov(5, 1).inc(5).storex(5, 0, 1).inc(1).jmp("llena")
    p.etiqueta("llena_fin")
    for t in range(hilos):
        ini = min(t * chunk, n)
        fin = min(ini + chunk, n)
        limite = ini + ((fin - ini) // 32) * 32
        p.const(1, ini).const(2, fin).const(3, reps)
        p.const(5, limite).lanza(4, "trabaja")
        p.const(7, t).storex(4, 0, 7, 8, n * 8)
    p.const(5, 0)
    for t in range(hilos):
        p.const(7, t).loadx(4, 0, 7, 8, n * 8).espera(6, 4)
        p.n("ADD", 5, 6)
    p.vupper().n("PRINT", 5)
    p.salir()
    p.etiqueta("trabaja").const(4, 0)
    p.etiqueta("rep").n("JZ", 3, p.lab("fin"))
    for k in range(8):
        p.vzero(k)
    p.mov(6, 1)
    p.etiqueta("bloque").n("CMP", 6, 5).salto("JAE", "resto")
    for k in range(8):
        p.vaddqm(k, 0, 6, 8, k * 32)
    p.const(7, 32).n("ADD", 6, 7).jmp("bloque")
    p.etiqueta("resto")
    for k in range(1, 8):
        p.vaddq(0, k)
    p.vredq(7, 0).n("ADD", 4, 7)
    p.etiqueta("resto_l").n("CMP", 6, 2).salto("JAE", "rep_sig")
    p.loadx(7, 0, 6).n("ADD", 4, 7).inc(6).jmp("resto_l")
    p.etiqueta("rep_sig").const(7, 1).n("SUB", 3, 7).jmp("rep")
    p.etiqueta("fin").vupper()
    return p.salida(4)


def bordes_ancho():
    # Todas las sub-ops zmm, escalas, disp negativo, bases
    # r12/r13, carga sin alinear, DETECTA que preserva registros
    # y vzeroupper. Sin AVX-512 imprime solo 0 y sale: ningun
    # nodo zmm se ejecuta sin guardia.
    p = P(); p.arena(8192)
    p.adetecta(2).n("PRINT", 2)
    p.n("JZ", 2, p.lab("sin512"))
    p.const(3, 0)
    p.etiqueta("llena").cmpi(3, 8).salto("JAE", "bytes_ini")
    p.mov(2, 3).inc(2).const(7, 10).n("MUL", 2, 7)
    p.storex(2, 0, 3, 8, 64).inc(3).jmp("llena")  # u64 10..80
    p.etiqueta("bytes_ini").const(3, 0)
    p.etiqueta("bytes").cmpi(3, 64).salto("JAE", "listo")
    p.storex(3, 0, 3, 1, 256, byte=True).inc(3).jmp("bytes")
    p.etiqueta("listo")
    p.const(1, 0).azero(0).aload(1, 0, 1, 8, 64).aaddq(0, 1)
    p.aredq(2, 0).n("PRINT", 2)                       # 360: 8 lanes
    p.const(1, 0).aload(1, 0, 1, 1, 259)              # sin alinear +3
    p.aredq(2, 1).n("PRINT", 2)
    for esc, idx in ((1, 64), (2, 32), (4, 16), (8, 8)):
        p.const(1, idx).aload(1, 0, 1, esc, 0)         # mismo bloque
        p.aredq(2, 1).n("PRINT", 2)                   # 360 x4
    p.mov(4, 0).const(7, 128).n("ADD", 4, 7)          # base r12
    p.const(1, 0).aload(1, 4, 1, 8, -64).aredq(2, 1)
    p.n("PRINT", 2)                                    # 360
    p.mov(5, 0).const(7, 64).n("ADD", 5, 7)           # base r13
    p.const(1, 0).aload(1, 5, 1, 8, 0).aredq(2, 1)
    p.n("PRINT", 2)                                    # 360
    p.azero(0).const(1, 0).aaddqm(0, 0, 1, 8, 64)
    p.aaddqm(0, 0, 1, 8, 64).aredq(2, 0).n("PRINT", 2)  # 720
    p.const(3, 7).abcastd(1, 3).azero(2).aaddd(2, 1)
    p.amulld(2, 1).aredd(2, 2).n("PRINT", 2)          # 16*49=784
    p.const(3, 100).abcastq(1, 3).amov(2, 1)
    p.const(3, 30).abcastq(1, 3).asubq(2, 1)
    p.aredq(2, 2).n("PRINT", 2)                       # 8*70=560
    p.const(3, 0xFF00).abcastq(1, 3).amov(2, 1)
    p.const(3, 0x0FF0).abcastq(1, 3).aand(2, 1)
    p.aredq(2, 2).n("PRINT", 2)                       # 8*0x0F00
    p.const(3, 0xFF00).abcastq(1, 3).axor(2, 1)
    p.aredq(2, 2).n("PRINT", 2)                       # 8*0xF000
    p.const(1, 0).astore(2, 0, 1, 8, 512)             # guarda 64 B
    p.loadx(2, 0, 1, 8, 512).n("PRINT", 2)            # 0xF000
    p.loadx(2, 0, 1, 8, 512 + 56).n("PRINT", 2)       # ultima lane
    p.const(1, 12345).adetecta(2).n("PRINT", 2)       # 1 otra vez
    p.n("PRINT", 1)                                    # 12345 intacto
    p.const(3, 5).abcastq(0, 3).aupper()
    p.aredq(2, 0).n("PRINT", 2)                       # 10: baja vive
    p.etiqueta("sin512")
    return p.salir()


def suma_ancha(n=2000000, reps=50, fuerza=0):
    # Suma u64 reps veces con despacho real: DETECTA elige zmm
    # (8 acumuladores de 64 B, bloques de 64) o fallback AVX2
    # (8 ymm, bloques de 32) en el mismo binario; resto escalar
    # exacto en ambas rutas. fuerza=1/2 fuerza ruta pa' probar
    # las dos en la misma maquina (0 = despacho).
    p = P(); p.arena(max(n * 8, 64)).const(1, 0)
    p.etiqueta("llena").cmpi(1, n).salto("JAE", "llena_fin")
    p.mov(5, 1).inc(5).storex(5, 0, 1).inc(1).jmp("llena")
    p.etiqueta("llena_fin").const(2, 0)
    p.adetecta(6)
    if fuerza == 1:
        p.jmp("vec_ini")
    elif fuerza == 2:
        p.jmp("ancho_ini")
    else:
        p.n("JNZ", 6, p.lab("ancho_ini"))
    # fallback AVX2
    limite_v = n - (n % 32)
    p.etiqueta("vec_ini").const(4, 0)
    p.etiqueta("vec_rep").cmpi(4, reps).salto("JAE", "fin")
    for k in range(8):
        p.vzero(k)
    p.const(1, 0)
    p.etiqueta("vec_bloque").cmpi(1, limite_v).salto("JAE", "vec_resto")
    for k in range(8):
        p.vaddqm(k, 0, 1, 8, k * 32)
    p.const(7, 32).n("ADD", 1, 7).jmp("vec_bloque")
    p.etiqueta("vec_resto")
    for k in range(1, 8):
        p.vaddq(0, k)
    p.vredq(5, 0).n("ADD", 2, 5)
    p.etiqueta("vec_resto_l").cmpi(1, n).salto("JAE", "vec_sig")
    p.loadx(5, 0, 1).n("ADD", 2, 5).inc(1).jmp("vec_resto_l")
    p.etiqueta("vec_sig").inc(4).jmp("vec_rep")
    # ruta zmm 64 B
    limite_a = n - (n % 64)
    p.etiqueta("ancho_ini").const(4, 0)
    p.etiqueta("ancho_rep").cmpi(4, reps).salto("JAE", "fin")
    for k in range(8):
        p.azero(k)
    p.const(1, 0)
    p.etiqueta("ancho_bloque").cmpi(1, limite_a)
    p.salto("JAE", "ancho_resto")
    for k in range(8):
        p.aaddqm(k, 0, 1, 8, k * 64)
    p.const(7, 64).n("ADD", 1, 7).jmp("ancho_bloque")
    p.etiqueta("ancho_resto")
    for k in range(1, 8):
        p.aaddq(0, k)
    p.aredq(5, 0).n("ADD", 2, 5)
    p.etiqueta("ancho_resto_l").cmpi(1, n).salto("JAE", "ancho_sig")
    p.loadx(5, 0, 1).n("ADD", 2, 5).inc(1).jmp("ancho_resto_l")
    p.etiqueta("ancho_sig").inc(4).jmp("ancho_rep")
    p.etiqueta("fin").vupper().n("PRINT", 2)
    return p.salir()


def matriz_ancha(m=256, fuerza=0):
    # C=A*B u32 i-k-j con despacho: zmm bloques de 32 u32 o
    # fallback AVX2 bloques de 16, padding a multiplo de 32.
    stride = ((m + 31) // 32) * 32
    celdas = m * stride
    b_off, c_off = celdas * 4, 2 * celdas * 4
    p = P(); p.arena(3 * celdas * 4 + 64).const(1, 0)
    p.etiqueta("llena_i").cmpi(1, m).salto("JAE", "llena_fin")
    p.const(3, 0)
    p.etiqueta("llena_j").cmpi(3, m).salto("JAE", "llena_sig")
    p.mov(5, 1).const(7, stride).n("MUL", 5, 7).n("ADD", 5, 3)
    p.mov(2, 1).const(7, m).n("MUL", 2, 7).n("ADD", 2, 3)
    p.mov(6, 2).const(7, 97).n("MOD", 6, 7).inc(6)
    p.storex(6, 0, 5, 4, 0, byte=True)
    p.mov(6, 2).const(7, 89).n("MOD", 6, 7).inc(6)
    p.storex(6, 0, 5, 4, b_off, byte=True)
    p.inc(3).jmp("llena_j")
    p.etiqueta("llena_sig").inc(1).jmp("llena_i")
    p.etiqueta("llena_fin")
    p.adetecta(7)
    if fuerza == 1:
        p.jmp("vec_i_ini")
    elif fuerza == 2:
        p.jmp("ancho_i_ini")
    else:
        p.n("JNZ", 7, p.lab("ancho_i_ini"))

    def computa(ancho, pre):
        p.etiqueta(pre + "i_ini").const(1, 0)
        p.etiqueta(pre + "i").cmpi(1, m).salto("JAE", "suma_ini")
        p.const(3, 0)
        p.etiqueta(pre + "k").cmpi(3, m, scratch=4)
        p.salto("JAE", pre + "i_sig")
        p.mov(5, 1).const(4, stride).n("MUL", 5, 4).n("ADD", 5, 3)
        p.loadx(5, 0, 5, 4, 0, byte=True)              # A[i,k]
        if ancho:
            p.abcastd(1, 5)
        else:
            p.vbcastd(1, 5)
        p.mov(4, 3).const(7, stride * 4).n("MUL", 4, 7).n("ADD", 4, 0)
        p.const(7, b_off).n("ADD", 4, 7)               # fila B[k]
        p.mov(6, 1).const(7, stride * 4).n("MUL", 6, 7).n("ADD", 6, 0)
        p.const(7, c_off).n("ADD", 6, 7)               # fila C[i]
        p.const(2, 0)
        p.etiqueta(pre + "j").cmpi(2, stride)
        p.salto("JAE", pre + "k_sig")
        if ancho:
            p.aload(2, 6, 2, 4, 0).aload(3, 4, 2, 4, 0)
            p.amulld(3, 1).aaddd(2, 3).astore(2, 6, 2, 4, 0)
            p.aload(4, 6, 2, 4, 64).aload(5, 4, 2, 4, 64)
            p.amulld(5, 1).aaddd(4, 5).astore(4, 6, 2, 4, 64)
        else:
            for disp in (0, 64):
                p.vload(2, 6, 2, 4, disp).vload(3, 4, 2, 4, disp)
                p.vmulld(3, 1).vaddd(2, 3).vstore(2, 6, 2, 4, disp)
                p.vload(4, 6, 2, 4, disp + 32)
                p.vload(5, 4, 2, 4, disp + 32)
                p.vmulld(5, 1).vaddd(4, 5).vstore(4, 6, 2, 4, disp + 32)
        p.const(7, 32).n("ADD", 2, 7).jmp(pre + "j")
        p.etiqueta(pre + "k_sig").inc(3, scratch=4).jmp(pre + "k")
        p.etiqueta(pre + "i_sig").inc(1, scratch=4).jmp(pre + "i")

    computa(False, "vec_")
    computa(True, "ancho_")
    p.etiqueta("suma_ini").vupper().const(1, 0).const(2, 0)
    p.etiqueta("suma").cmpi(1, celdas).salto("JAE", "suma_fin")
    p.loadx(5, 0, 1, 4, c_off)
    p.const(7, 0xFFFFFFFF).n("AND", 5, 7).n("ADD", 2, 5)
    p.inc(1).jmp("suma")
    p.etiqueta("suma_fin").n("PRINT", 2)
    for (i, j) in ((0, 0), (m // 2, m // 2), (m - 1, m - 1)):
        p.const(1, i * stride + j).loadx(5, 0, 1, 4, c_off)
        p.const(7, 0xFFFFFFFF).n("AND", 5, 7).n("PRINT", 5)
    return p.salir()


def suma_ancha_par(n=2000000, reps=50, hilos=4, fuerza=0):
    # Hilos + despacho: main DETECTA una vez y deja la bandera
    # en arena; cada hilo suma su pedazo con zmm o ymm segun
    # bandera, reps veces. Limites por hilo en arena.
    chunk = (n + hilos - 1) // hilos if n else 0
    p = P(); p.llave_hilo().arena(max(n * 8 + 4096, 4096))
    p.const(1, 0)
    p.etiqueta("llena").cmpi(1, n).salto("JAE", "llena_fin")
    p.mov(5, 1).inc(5).storex(5, 0, 1).inc(1).jmp("llena")
    p.etiqueta("llena_fin")
    p.adetecta(6)
    if fuerza == 1:
        p.const(6, 0)
    elif fuerza == 2:
        p.const(6, 1)
    p.const(7, 0).storex(6, 0, 7, 8, n * 8 + 64)      # bandera
    for t in range(hilos):
        ini = min(t * chunk, n)
        fin = min(ini + chunk, n)
        limite_v = ini + ((fin - ini) // 32) * 32
        limite_a = ini + ((fin - ini) // 64) * 64
        p.const(6, limite_a).const(7, t)
        p.storex(6, 0, 7, 8, n * 8 + 128)              # limite zmm
        p.const(1, ini).const(2, fin).const(3, reps)
        p.const(5, limite_v).const(6, t).lanza(4, "trabaja")
        p.const(7, t).storex(4, 0, 7, 8, n * 8)
    p.const(5, 0)
    for t in range(hilos):
        p.const(7, t).loadx(4, 0, 7, 8, n * 8).espera(6, 4)
        p.n("ADD", 5, 6)
    p.vupper().n("PRINT", 5)
    p.salir()
    # hijo: 1=ini 2=fin 3=reps 5=limite ymm 6=t, 4=0 resultado
    p.etiqueta("trabaja")
    p.const(7, 0).loadx(7, 0, 7, 8, n * 8 + 64)
    p.n("JNZ", 7, p.lab("trabaja_ancho"))
    p.etiqueta("vec_rep").n("JZ", 3, p.lab("fin"))
    for k in range(8):
        p.vzero(k)
    p.mov(6, 1)
    p.etiqueta("vec_bloque").n("CMP", 6, 5).salto("JAE", "vec_resto")
    for k in range(8):
        p.vaddqm(k, 0, 6, 8, k * 32)
    p.const(7, 32).n("ADD", 6, 7).jmp("vec_bloque")
    p.etiqueta("vec_resto")
    for k in range(1, 8):
        p.vaddq(0, k)
    p.vredq(7, 0).n("ADD", 4, 7)
    p.etiqueta("vec_resto_l").n("CMP", 6, 2).salto("JAE", "vec_sig")
    p.loadx(7, 0, 6).n("ADD", 4, 7).inc(6).jmp("vec_resto_l")
    p.etiqueta("vec_sig").const(7, 1).n("SUB", 3, 7).jmp("vec_rep")
    p.etiqueta("trabaja_ancho")
    p.loadx(5, 0, 6, 8, n * 8 + 128)                   # limite zmm
    p.etiqueta("ancho_rep").n("JZ", 3, p.lab("fin"))
    for k in range(8):
        p.azero(k)
    p.mov(6, 1)
    p.etiqueta("ancho_bloque").n("CMP", 6, 5)
    p.salto("JAE", "ancho_resto")
    for k in range(8):
        p.aaddqm(k, 0, 6, 8, k * 64)
    p.const(7, 64).n("ADD", 6, 7).jmp("ancho_bloque")
    p.etiqueta("ancho_resto")
    for k in range(1, 8):
        p.aaddq(0, k)
    p.aredq(7, 0).n("ADD", 4, 7)
    p.etiqueta("ancho_resto_l").n("CMP", 6, 2)
    p.salto("JAE", "ancho_sig")
    p.loadx(7, 0, 6).n("ADD", 4, 7).inc(6).jmp("ancho_resto_l")
    p.etiqueta("ancho_sig").const(7, 1).n("SUB", 3, 7)
    p.jmp("ancho_rep")
    p.etiqueta("fin").vupper()
    return p.salida(4)


# v15 pool + canal MPMC. Sin runtime y sin opcode nuevo: la cola
# ES el programa en signos, igual que el canal SPSC de v13. Cola
# acotada tipo Vyukov: ticket atomico por lado (fetch-add en tail
# y head, lineas de cache separadas), una celda de 64 B por slot
# (seq en +0, valor en +8) pa' que celdas vecinas no se peleen la
# misma linea. Publicar es store plano seq=ticket+1 y liberar
# store plano seq=ticket+cap: en x86 TSO store-store y load-load
# no se reordenan, el valor queda visible antes que seq sin lock
# xadd por item; el unico atomico por item y lado es el ticket.
# Pero entre seq y leer dormidos va mfence: sin el, el store de
# seq queda en el store buffer, dormidos se lee 0, el que duerme
# rechequea seq viejo y el wake se pierde (Dekker, cazado en
# vivo: deadlock 1M y 99999). Si la celda aun no toca, spin y luego
# futex sobre la palabra seq con contador de dormidos por lado:
# el que publica solo despierta si hay dormidos, y el que duerme
# rechequea seq tras registrarse, asi no se pierde ningun wake.
# El wake de celda despierta a todos sus dormidos: con cap chica
# varios tickets duermen en la misma celda y despertar a uno solo
# puede despertar al equivocado y colgar al bueno (cazado cap=2).
# Convencion: r0 = arena siempre; encola entra valor en r1 y lo
# preserva, desencola deja valor en r1; ambas pisan r2..r7.
COLA_TAIL, COLA_HEAD = 0, 64
ESPERA_PROD, ESPERA_CONS = 128, 192
HECHAS, MAIN_DORMIDO = 256, 320
CFG_TROZO, CFG_REPS, CFG_N = 384, 448, 512
CFG_BANDERA = 576
CELDAS = 4096
GIRO = 512


def _inicia_celdas(p, cap):
    # seq[i] = i: la celda i espera el ticket i.
    p.const(1, 0).mov(5, 0).const(7, CELDAS).n("ADD", 5, 7)
    p.etiqueta("celdas").cmpi(1, cap).salto("JAE", "celdas_fin")
    p.n("STORE64", 5, 1).const(7, 64).n("ADD", 5, 7)
    p.inc(1).jmp("celdas")
    p.etiqueta("celdas_fin")
    return p


def _guarda(p, off, src):
    # [r0+off] = src; pisa r3 y r7.
    return (p.mov(3, 0).const(7, off).n("ADD", 3, 7)
            .n("STORE64", 3, src))


def _carga(p, dst, off):
    # dst = [r0+off]; pisa r7 (y dst).
    return (p.mov(7, 0).const(3, off).n("ADD", 7, 3)
            .n("LOAD64", dst, 7))


def _celda(p, pre):
    # r4 = ticket ya tomado; deja r5 = &celda.seq. Pisa r5, r7.
    p.mov(5, 4).const(7, _celda.cap - 1).n("AND", 5, 7)
    p.const(7, 6).n("SHL", 5, 7).n("ADD", 5, 0)
    return p.const(7, CELDAS).n("ADD", 5, 7)


def _encola(p, pre, cap):
    _celda.cap = cap
    p.mov(2, 0).const(3, 1).atom_suma(4, 2, 3)      # ticket tail
    _celda(p, pre)
    p.etiqueta(pre + "giro_ini").const(6, GIRO)
    p.etiqueta(pre + "giro").n("LOAD64", 7, 5).n("CMP", 7, 4)
    p.salto("JEQ", pre + "listo")
    p.const(3, 1).n("SUB", 6, 3).n("JNZ", 6, p.lab(pre + "giro"))
    p.mov(2, 0).const(7, ESPERA_PROD).n("ADD", 2, 7)
    p.const(3, 1).atom_suma(7, 2, 3).barrera()       # dormidos++
    p.n("LOAD64", 7, 5).n("CMP", 7, 4)
    p.salto("JEQ", pre + "despierto")
    p.futex_espera(5, 7)                             # duerme en seq
    p.etiqueta(pre + "despierto")
    p.mov(2, 0).const(7, ESPERA_PROD).n("ADD", 2, 7)
    p.const(3, -1).atom_suma(7, 2, 3)                # dormidos--
    p.jmp(pre + "giro_ini")
    p.etiqueta(pre + "listo")
    p.mov(6, 5).const(7, 8).n("ADD", 6, 7)
    p.n("STORE64", 6, 1)                             # valor
    p.mov(3, 4).inc(3).n("STORE64", 5, 3)            # seq = ticket+1
    p.barrera()                                      # Dekker: ver arriba
    p.mov(2, 0).const(7, ESPERA_CONS).n("ADD", 2, 7)
    p.n("LOAD64", 7, 2).n("JZ", 7, p.lab(pre + "fin"))
    # despertar a TODOS los de esta celda: con cap chica varios
    # tickets distintos duermen en la misma celda y despertar a
    # uno puede despertar al equivocado (medido: deadlock cap=2).
    p.const(7, 2147483647).futex_despierta(5, 7)
    p.etiqueta(pre + "fin")
    return p


def _desencola(p, pre, cap):
    _celda.cap = cap
    p.mov(2, 0).const(7, COLA_HEAD).n("ADD", 2, 7)
    p.const(3, 1).atom_suma(4, 2, 3)                 # ticket head
    _celda(p, pre)
    p.etiqueta(pre + "giro_ini").const(6, GIRO)
    p.etiqueta(pre + "giro").n("LOAD64", 7, 5)
    p.mov(3, 7).n("SUB", 3, 4).const(7, 1).n("SUB", 3, 7)
    p.n("JZ", 3, p.lab(pre + "listo"))               # seq == ticket+1
    p.const(3, 1).n("SUB", 6, 3).n("JNZ", 6, p.lab(pre + "giro"))
    p.mov(2, 0).const(7, ESPERA_CONS).n("ADD", 2, 7)
    p.const(3, 1).atom_suma(7, 2, 3).barrera()       # dormidos++
    p.n("LOAD64", 7, 5)
    p.mov(3, 7).n("SUB", 3, 4).const(6, 1).n("SUB", 3, 6)
    p.n("JZ", 3, p.lab(pre + "despierto"))
    p.futex_espera(5, 7)                             # duerme en seq
    p.etiqueta(pre + "despierto")
    p.mov(2, 0).const(7, ESPERA_CONS).n("ADD", 2, 7)
    p.const(3, -1).atom_suma(7, 2, 3)                # dormidos--
    p.jmp(pre + "giro_ini")
    p.etiqueta(pre + "listo")
    p.mov(6, 5).const(7, 8).n("ADD", 6, 7)
    p.n("LOAD64", 1, 6)                              # valor -> r1
    p.mov(3, 4).const(7, cap).n("ADD", 3, 7)
    p.n("STORE64", 5, 3)                             # seq = ticket+cap
    p.barrera()                                      # Dekker: ver arriba
    p.mov(2, 0).const(7, ESPERA_PROD).n("ADD", 2, 7)
    p.n("LOAD64", 7, 2).n("JZ", 7, p.lab(pre + "fin"))
    # despertar a TODOS los de esta celda: con cap chica varios
    # tickets distintos duermen en la misma celda y despertar a
    # uno puede despertar al equivocado (medido: deadlock cap=2).
    p.const(7, 2147483647).futex_despierta(5, 7)
    p.etiqueta(pre + "fin")
    return p


def _lanza_seguro(p, etiqueta, pre):
    # LANZA deja asa=0 si mmap/clone falla: reintentar con una
    # pausa de giro en vez de seguir con un hilo fantasma que
    # dejaria la cola colgada. r1 (id/tarea) se preserva, asa en
    # r4, pisa r6 y r7.
    p.etiqueta(pre).lanza(4, etiqueta)
    p.n("JNZ", 4, p.lab(pre + "ok"))
    p.const(6, 100000)
    p.etiqueta(pre + "pausa").const(7, 1).n("SUB", 6, 7)
    p.n("JNZ", 6, p.lab(pre + "pausa")).jmp(pre)
    p.etiqueta(pre + "ok")
    return p


def canal_mpmc(n=1000000, cap=1024, productores=2, consumidores=2):
    # P productores mandan ids 1..n partidos en rangos, C
    # consumidores sacan su cuota exacta y acumulan suma, xor y
    # cuenta en slots propios. Main une todos e imprime suma,
    # xor, cuenta, enviados y lanzas. Suma+xor+cuenta exactos
    # prueban que no se perdio ni se duplico ningun item.
    asas = CELDAS + cap * 64
    prod_cfg, cons_cfg = asas + 512, asas + 1024
    cons_slots = asas + 1536
    p = P(); p.llave_hilo().arena(cons_slots + 1024)
    _inicia_celdas(p, cap)
    trozo = (n + productores - 1) // productores if n else 0
    for i in range(productores):
        ini, fin = min(i * trozo, n), min((i + 1) * trozo, n)
        p.const(2, ini + 1); _guarda(p, prod_cfg + i * 16, 2)
        p.const(2, fin + 1); _guarda(p, prod_cfg + i * 16 + 8, 2)
    base, resto = divmod(n, consumidores)
    for c in range(consumidores):
        p.const(2, base + (1 if c < resto else 0))
        _guarda(p, cons_cfg + c * 8, 2)
    for i in range(productores):
        p.const(1, i); _lanza_seguro(p, "productor", f"lp{i}_")
        p.const(7, i).storex(4, 0, 7, 8, asas)
    for c in range(consumidores):
        p.const(1, c); _lanza_seguro(p, "consumidor", f"lc{c}_")
        p.const(7, c).storex(4, 0, 7, 8, asas + 256)
    p.const(4, 0)                                    # enviados
    for i in range(productores):
        p.const(7, i).loadx(2, 0, 7, 8, asas).espera(6, 2)
        p.n("ADD", 4, 6)
    p.const(5, 0)                                    # suma
    for c in range(consumidores):
        p.const(7, c).loadx(2, 0, 7, 8, asas + 256).espera(6, 2)
        p.n("ADD", 5, 6)
    p.const(6, 0).const(2, 0)                        # xor, cuenta
    for c in range(consumidores):
        p.const(7, c * 3 + 1).loadx(3, 0, 7, 8, cons_slots)
        p.n("XOR", 6, 3)
        p.const(7, c * 3 + 2).loadx(3, 0, 7, 8, cons_slots)
        p.n("ADD", 2, 3)
    p.n("PRINT", 5).n("PRINT", 6).n("PRINT", 2).n("PRINT", 4)
    p.const(3, productores + consumidores).n("PRINT", 3)
    p.salir()
    # productor: r1 = id; cfg ini/fin en slot; pila [fin, enviados]
    p.etiqueta("productor")
    p.mov(5, 0).const(7, prod_cfg).n("ADD", 5, 7)
    p.mov(6, 1).const(7, 4).n("SHL", 6, 7).n("ADD", 5, 6)
    p.n("LOAD64", 1, 5)
    p.mov(6, 5).const(7, 8).n("ADD", 6, 7).n("LOAD64", 2, 6)
    p.n("PUSH", 2).const(3, 0).n("PUSH", 3)
    p.etiqueta("prod").n("POP", 3).n("POP", 2)
    p.n("CMP", 1, 2).salto("JAE", "prod_fin")
    p.n("PUSH", 2).n("PUSH", 3)
    _encola(p, "pe_", cap)
    p.n("POP", 3).inc(3).n("PUSH", 3).inc(1).jmp("prod")
    p.etiqueta("prod_fin")
    return _consumidor(p, cap, cons_cfg, cons_slots, 3)


def _consumidor(p, cap, cons_cfg, cons_slots, salida_reg):
    p.salida(salida_reg)
    # consumidor: r1 = id; pila [id, cuota, suma, xor, cuenta]
    p.etiqueta("consumidor")
    p.mov(5, 0).const(7, cons_cfg).n("ADD", 5, 7)
    p.mov(6, 1).const(7, 3).n("SHL", 6, 7).n("ADD", 5, 6)
    p.n("LOAD64", 2, 5)
    p.n("JZ", 2, p.lab("cons_cero"))
    p.n("PUSH", 1).n("PUSH", 2)
    p.const(2, 0).n("PUSH", 2).n("PUSH", 2).n("PUSH", 2)
    p.etiqueta("cons")
    _desencola(p, "cd_", cap)
    p.n("POP", 2).n("POP", 3).n("POP", 4).n("POP", 5)
    p.n("ADD", 4, 1).n("XOR", 3, 1).inc(2)
    p.n("CMP", 2, 5).salto("JAE", "cons_fin")
    p.n("PUSH", 5).n("PUSH", 4).n("PUSH", 3).n("PUSH", 2)
    p.jmp("cons")
    p.etiqueta("cons_fin").n("POP", 5)               # id
    p.mov(1, 0).const(7, cons_slots).n("ADD", 1, 7)
    p.mov(6, 5).const(7, 24).n("MUL", 6, 7).n("ADD", 1, 6)
    p.n("STORE64", 1, 4)
    p.mov(6, 1).const(7, 8).n("ADD", 6, 7).n("STORE64", 6, 3)
    p.mov(6, 1).const(7, 16).n("ADD", 6, 7).n("STORE64", 6, 2)
    p.salida(4)
    p.etiqueta("cons_cero").const(2, 0)
    return p.salida(2)


def _suma_trozo(p, arreglo):
    # r1 = tarea; deja parcial en r6 sumando su trozo del arreglo
    # CFG_REPS veces. Pisa r2..r5 y r7, preserva r0 y r1.
    _carga(p, 3, CFG_TROZO)
    p.mov(2, 1).n("MUL", 2, 3)                       # ini
    p.mov(4, 2).n("ADD", 4, 3)                       # fin candidato
    _carga(p, 5, CFG_N)
    p.n("CMP", 4, 5).salto("JB", "trozo_ok").mov(4, 5)
    p.etiqueta("trozo_ok")
    _carga(p, 3, CFG_REPS)
    p.const(6, 0)
    p.etiqueta("trozo_rep").n("JZ", 3, p.lab("trozo_fin"))
    p.mov(5, 2)
    p.etiqueta("trozo_suma").n("CMP", 5, 4)
    p.salto("JAE", "trozo_sig")
    p.loadx(7, 0, 5, 8, arreglo).n("ADD", 6, 7).inc(5)
    p.jmp("trozo_suma")
    p.etiqueta("trozo_sig").const(7, 1).n("SUB", 3, 7)
    p.jmp("trozo_rep")
    p.etiqueta("trozo_fin")
    return p


def _llena_arreglo(p, n, arreglo):
    p.const(1, 0)
    p.etiqueta("llena").cmpi(1, n).salto("JAE", "llena_fin")
    p.mov(5, 1).inc(5).storex(5, 0, 1, 8, arreglo)
    p.inc(1).jmp("llena")
    p.etiqueta("llena_fin")
    return p


def pool(n=2000000, reps=50, tareas=512, hilos=4, cap=1024):
    # Pool de verdad: W obreros lanzados UNA vez, T tareas por la
    # cola MPMC, veneno -1 pa' cerrar, SALIDA devuelve el parcial
    # de cada obrero. Main espera HECHAS==T con giro+futex y
    # bandera de dormido. Imprime total, hechas y lanzas (=W,
    # no T: esa es la prueba de reuso).
    asas = CELDAS + cap * 64
    arreglo = asas + 4096
    trozo = (n + tareas - 1) // tareas if tareas else 0
    p = P(); p.llave_hilo().arena(arreglo + max(n * 8, 64))
    _llena_arreglo(p, n, arreglo)
    _inicia_celdas(p, cap)
    p.const(2, trozo); _guarda(p, CFG_TROZO, 2)
    p.const(2, reps); _guarda(p, CFG_REPS, 2)
    p.const(2, n); _guarda(p, CFG_N, 2)
    for w in range(hilos):
        p.const(1, w); _lanza_seguro(p, "obrero", f"lo{w}_")
        p.const(7, w).storex(4, 0, 7, 8, asas)
    p.const(1, 0)
    p.etiqueta("manda").cmpi(1, tareas).salto("JAE", "manda_fin")
    _encola(p, "me_", cap)
    p.inc(1).jmp("manda")
    p.etiqueta("manda_fin")
    p.mov(5, 0).const(7, HECHAS).n("ADD", 5, 7)      # &hechas
    p.etiqueta("espera_ini").const(6, GIRO)
    p.etiqueta("espera_giro").n("LOAD64", 2, 5)
    p.cmpi(2, tareas, scratch=7).salto("JAE", "espera_fin")
    p.const(7, 1).n("SUB", 6, 7)
    p.n("JNZ", 6, p.lab("espera_giro"))
    p.const(2, 1); _guarda(p, MAIN_DORMIDO, 2); p.barrera()
    p.n("LOAD64", 2, 5).cmpi(2, tareas, scratch=7)
    p.salto("JAE", "espera_limpia")
    p.futex_espera(5, 2)
    p.etiqueta("espera_limpia")
    p.const(2, 0); _guarda(p, MAIN_DORMIDO, 2)
    p.n("LOAD64", 2, 5).cmpi(2, tareas, scratch=7)
    p.salto("JAE", "espera_fin").jmp("espera_ini")
    p.etiqueta("espera_fin")
    p.const(2, hilos).n("PUSH", 2)
    p.etiqueta("veneno").n("POP", 2)
    p.n("JZ", 2, p.lab("veneno_fin"))
    p.const(7, 1).n("SUB", 2, 7).n("PUSH", 2)
    p.const(1, -1)
    _encola(p, "ve_", cap)
    p.jmp("veneno")
    p.etiqueta("veneno_fin").const(5, 0)
    for w in range(hilos):
        p.const(7, w).loadx(2, 0, 7, 8, asas).espera(6, 2)
        p.n("ADD", 5, 6)
    p.n("PRINT", 5)
    _carga(p, 2, HECHAS); p.n("PRINT", 2)
    p.const(3, hilos).n("PRINT", 3)
    p.salir()
    # obrero: pila [id, acumulado]; duerme en la cola sin tareas
    p.etiqueta("obrero").n("PUSH", 1)
    p.const(2, 0).n("PUSH", 2)
    p.etiqueta("obrero_loop")
    _desencola(p, "od_", cap)
    p.cmpi(1, -1).salto("JEQ", "obrero_fin")
    _suma_trozo(p, arreglo)
    p.n("POP", 2).n("ADD", 2, 6).n("PUSH", 2)
    p.mov(5, 0).const(7, HECHAS).n("ADD", 5, 7)
    p.const(3, 1).atom_suma(7, 5, 3)                 # hechas++
    _carga(p, 7, MAIN_DORMIDO)
    p.n("JZ", 7, p.lab("obrero_loop"))
    p.const(7, 1).futex_despierta(5, 7)
    p.jmp("obrero_loop")
    p.etiqueta("obrero_fin").n("POP", 2).n("POP", 3)
    return p.salida(2)


def lote_adaptativo(tareas, hilos):
    # Al menos ~32 reclamos por obrero pa' balancear, tope 64
    # pa' que el atomico de reclamo casi desaparezca en tareas
    # chicas. Con pocas tareas el lote baja solo.
    return max(1, min(64, tareas // max(1, hilos * 32)))


def _suma_rango_vec(p, arreglo):
    # r1 = tarea ini, r2 = tarea fin; deja parcial en r6 sumando
    # el rango contiguo de elementos del lote CFG_REPS veces con
    # 8 acumuladores ymm que viven entre pasadas (reduccion una
    # sola vez al final) y resto escalar. Pisa r1..r5 y r7,
    # preserva r0 y la pila. Las tareas parten el arreglo en
    # rangos contiguos, asi que el lote entero es un solo rango:
    # ni config por tarea ni reduccion por tarea.
    _carga(p, 3, CFG_TROZO)
    p.mov(5, 1).n("MUL", 5, 3)                       # ini elem
    p.mov(4, 2).n("MUL", 4, 3)                       # fin elem cand.
    _carga(p, 7, CFG_N)
    p.n("CMP", 4, 7).salto("JB", "rango_fin_ok").mov(4, 7)
    p.etiqueta("rango_fin_ok")
    p.n("CMP", 5, 7).salto("JB", "rango_ini_ok").mov(5, 7)
    p.etiqueta("rango_ini_ok")
    _carga(p, 3, CFG_REPS)
    p.mov(2, 4).n("SUB", 2, 5)                       # limite vec:
    p.const(7, 5).n("SHR", 2, 7).n("SHL", 2, 7)      # ini + len//32*32
    p.n("ADD", 2, 5)
    for k in range(8):
        p.vzero(k)
    p.const(6, 0)                                    # resto escalar
    p.etiqueta("rango_rep").n("JZ", 3, p.lab("rango_fin"))
    p.mov(1, 5)
    p.etiqueta("rango_bloque").n("CMP", 1, 2)
    p.salto("JAE", "rango_resto")
    for k in range(8):
        p.vaddqm(k, 0, 1, 8, arreglo + k * 32)
    p.const(7, 32).n("ADD", 1, 7).jmp("rango_bloque")
    p.etiqueta("rango_resto").n("CMP", 1, 4)
    p.salto("JAE", "rango_sig")
    p.loadx(7, 0, 1, 8, arreglo).n("ADD", 6, 7).inc(1)
    p.jmp("rango_resto")
    p.etiqueta("rango_sig").const(7, 1).n("SUB", 3, 7)
    p.jmp("rango_rep")
    p.etiqueta("rango_fin")
    for k in range(1, 8):
        p.vaddq(0, k)
    p.vredq(7, 0).n("ADD", 6, 7).vupper()
    return p


def _suma_rango_despacho(p, arreglo):
    # v21: igual que _suma_rango_vec pero el obrero elige ruta
    # por la bandera que main dejo tras DETECTA: zmm bloques de
    # 64 elementos u64 (8 acumuladores de 64 B) si hay AVX-512,
    # ymm bloques de 32 si no. Mismo reclamo por lote, misma
    # reduccion una sola vez al final, resto escalar exacto en
    # ambas rutas. Entra r1 = tarea ini, r2 = tarea fin; sale
    # parcial en r6. Pisa r1..r5 y r7, preserva r0 y la pila.
    _carga(p, 3, CFG_TROZO)
    p.mov(5, 1).n("MUL", 5, 3)                       # ini elem
    p.mov(4, 2).n("MUL", 4, 3)                       # fin elem cand.
    _carga(p, 7, CFG_N)
    p.n("CMP", 4, 7).salto("JB", "desp_fin_ok").mov(4, 7)
    p.etiqueta("desp_fin_ok")
    p.n("CMP", 5, 7).salto("JB", "desp_ini_ok").mov(5, 7)
    p.etiqueta("desp_ini_ok")
    _carga(p, 7, CFG_BANDERA)                        # pisa r3, r7
    p.n("JNZ", 7, p.lab("rangoa_ini"))
    # fallback AVX2, bloques de 32
    _carga(p, 3, CFG_REPS)
    p.mov(2, 4).n("SUB", 2, 5)
    p.const(7, 5).n("SHR", 2, 7).n("SHL", 2, 7)
    p.n("ADD", 2, 5)
    for k in range(8):
        p.vzero(k)
    p.const(6, 0)
    p.etiqueta("rango_rep").n("JZ", 3, p.lab("rango_fin"))
    p.mov(1, 5)
    p.etiqueta("rango_bloque").n("CMP", 1, 2)
    p.salto("JAE", "rango_resto")
    for k in range(8):
        p.vaddqm(k, 0, 1, 8, arreglo + k * 32)
    p.const(7, 32).n("ADD", 1, 7).jmp("rango_bloque")
    p.etiqueta("rango_resto").n("CMP", 1, 4)
    p.salto("JAE", "rango_sig")
    p.loadx(7, 0, 1, 8, arreglo).n("ADD", 6, 7).inc(1)
    p.jmp("rango_resto")
    p.etiqueta("rango_sig").const(7, 1).n("SUB", 3, 7)
    p.jmp("rango_rep")
    p.etiqueta("rango_fin")
    for k in range(1, 8):
        p.vaddq(0, k)
    p.vredq(7, 0).n("ADD", 6, 7).vupper()
    p.jmp("desp_fin")
    # ruta zmm, bloques de 64
    p.etiqueta("rangoa_ini")
    _carga(p, 3, CFG_REPS)
    p.mov(2, 4).n("SUB", 2, 5)
    p.const(7, 6).n("SHR", 2, 7).n("SHL", 2, 7)
    p.n("ADD", 2, 5)
    for k in range(8):
        p.azero(k)
    p.const(6, 0)
    p.etiqueta("rangoa_rep").n("JZ", 3, p.lab("rangoa_fin"))
    p.mov(1, 5)
    p.etiqueta("rangoa_bloque").n("CMP", 1, 2)
    p.salto("JAE", "rangoa_resto")
    for k in range(8):
        p.aaddqm(k, 0, 1, 8, arreglo + k * 64)
    p.const(7, 64).n("ADD", 1, 7).jmp("rangoa_bloque")
    p.etiqueta("rangoa_resto").n("CMP", 1, 4)
    p.salto("JAE", "rangoa_sig")
    p.loadx(7, 0, 1, 8, arreglo).n("ADD", 6, 7).inc(1)
    p.jmp("rangoa_resto")
    p.etiqueta("rangoa_sig").const(7, 1).n("SUB", 3, 7)
    p.jmp("rangoa_rep")
    p.etiqueta("rangoa_fin")
    for k in range(1, 8):
        p.aaddq(0, k)
    p.aredq(7, 0).n("ADD", 6, 7).vupper()
    p.etiqueta("desp_fin")
    return p


def pool_lote(n=2000000, reps=50, tareas=512, hilos=4, lote=None,
              ancho=False, fuerza=0):
    # v16: pool sin cola por tarea. Cada obrero reclama un rango
    # [ini, fin) con UN fetch-add sobre SIGUIENTE, suma el rango
    # contiguo del lote con SIMD y sube HECHAS por lote con otro
    # fetch-add. La cola MPMC de v15 sigue siendo la pieza
    # general pa' mensajes; pa' repartir rangos de trabajo
    # conocidos, encola/desencola por tarea es trabajo que se
    # elimina, no que se acelera. Sin veneno: reclamar mas alla
    # de tareas es la senal de salida. Imprime total, hechas y
    # lanzas (=W: el reuso se prueba igual que en v15).
    # v21 ancho=True: main DETECTA una vez y deja la bandera en
    # arena; cada obrero suma su rango con zmm o ymm segun
    # bandera, en el mismo binario. Imprime ademas la bandera
    # (la ruta tomada se prueba, no se canta). fuerza=1/2 fija
    # la bandera pa' probar ambas rutas en la misma maquina.
    if lote is None:
        lote = lote_adaptativo(tareas, hilos)
    asas, arreglo = 4096, 8192
    siguiente = 0
    trozo = (n + tareas - 1) // tareas if tareas else 0
    p = P(); p.llave_hilo().arena(arreglo + max(n * 8, 64))
    _llena_arreglo(p, n, arreglo)
    p.const(2, trozo); _guarda(p, CFG_TROZO, 2)
    p.const(2, reps); _guarda(p, CFG_REPS, 2)
    p.const(2, n); _guarda(p, CFG_N, 2)
    p.const(2, 0); _guarda(p, siguiente, 2)
    _guarda(p, HECHAS, 2); _guarda(p, MAIN_DORMIDO, 2)
    if ancho:
        p.adetecta(2)
        if fuerza == 1:
            p.const(2, 0)
        elif fuerza == 2:
            p.const(2, 1)
        _guarda(p, CFG_BANDERA, 2)
    for w in range(hilos):
        p.const(1, w); _lanza_seguro(p, "obrero_lote", f"ll{w}_")
        p.const(7, w).storex(4, 0, 7, 8, asas)
    p.mov(5, 0).const(7, HECHAS).n("ADD", 5, 7)      # &hechas
    p.etiqueta("espera_ini").const(6, GIRO)
    p.etiqueta("espera_giro").n("LOAD64", 2, 5)
    p.cmpi(2, tareas, scratch=7).salto("JAE", "espera_fin")
    p.const(7, 1).n("SUB", 6, 7)
    p.n("JNZ", 6, p.lab("espera_giro"))
    p.const(2, 1); _guarda(p, MAIN_DORMIDO, 2); p.barrera()
    p.n("LOAD64", 2, 5).cmpi(2, tareas, scratch=7)
    p.salto("JAE", "espera_limpia")
    p.futex_espera(5, 2)
    p.etiqueta("espera_limpia")
    p.const(2, 0); _guarda(p, MAIN_DORMIDO, 2)
    p.n("LOAD64", 2, 5).cmpi(2, tareas, scratch=7)
    p.salto("JAE", "espera_fin").jmp("espera_ini")
    p.etiqueta("espera_fin").const(5, 0)
    for w in range(hilos):
        p.const(7, w).loadx(2, 0, 7, 8, asas).espera(6, 2)
        p.n("ADD", 5, 6)
    p.n("PRINT", 5)
    _carga(p, 2, HECHAS); p.n("PRINT", 2)
    p.const(3, hilos).n("PRINT", 3)
    if ancho:
        _carga(p, 2, CFG_BANDERA); p.n("PRINT", 2)
    p.salir()
    # obrero: pila [id, acumulado]; reclama rangos hasta pasar
    # tareas y suma cada lote como un rango contiguo SIMD.
    p.etiqueta("obrero_lote").n("PUSH", 1)
    p.const(2, 0).n("PUSH", 2)
    p.etiqueta("reclama")
    p.mov(2, 0).const(7, siguiente).n("ADD", 2, 7)
    p.const(3, lote).atom_suma(1, 2, 3)              # ini = viejo
    p.cmpi(1, tareas).salto("JAE", "obrero_lote_fin")
    p.mov(2, 1).const(7, lote).n("ADD", 2, 7)        # fin candidato
    p.cmpi(2, tareas).salto("JB", "fin_ok")
    p.const(2, tareas)
    p.etiqueta("fin_ok")
    p.mov(3, 2).n("SUB", 3, 1)                       # cuenta
    p.n("PUSH", 3)
    if ancho:
        _suma_rango_despacho(p, arreglo)             # parcial r6
    else:
        _suma_rango_vec(p, arreglo)                  # parcial r6
    p.n("POP", 3)                                    # cuenta
    p.n("POP", 4).n("ADD", 4, 6).n("PUSH", 4)        # acumulado
    p.mov(5, 0).const(7, HECHAS).n("ADD", 5, 7)
    p.atom_suma(7, 5, 3)                             # hechas += cuenta
    _carga(p, 7, MAIN_DORMIDO)
    p.n("JZ", 7, p.lab("reclama"))
    p.const(7, 1).futex_despierta(5, 7)
    p.jmp("reclama")
    p.etiqueta("obrero_lote_fin").n("POP", 2).n("POP", 3)
    return p.salida(2)


def lanza_tareas(n=2000000, reps=50, tareas=512, hilos=4):
    # Linea base v13: un hilo nuevo por tarea (clone+mmap de pila
    # cada vez), en lotes de W pa' mantener la misma concurrencia
    # que el pool. Imprime total, hechas y lanzas (=T).
    asas, arreglo = 4096, 8192
    sig, total, en_lote, jota = 640, 704, 768, 832
    trozo = (n + tareas - 1) // tareas if tareas else 0
    p = P(); p.llave_hilo().arena(arreglo + max(n * 8, 64))
    _llena_arreglo(p, n, arreglo)
    p.const(2, trozo); _guarda(p, CFG_TROZO, 2)
    p.const(2, reps); _guarda(p, CFG_REPS, 2)
    p.const(2, n); _guarda(p, CFG_N, 2)
    p.const(2, 0); _guarda(p, sig, 2); _guarda(p, total, 2)
    p.etiqueta("lote")
    _carga(p, 1, sig); p.cmpi(1, tareas).salto("JAE", "fin_main")
    p.const(2, 0); _guarda(p, en_lote, 2)
    p.etiqueta("lanza_loop")
    _carga(p, 2, en_lote); p.cmpi(2, hilos)
    p.salto("JAE", "une_ini")
    _carga(p, 1, sig); p.cmpi(1, tareas).salto("JAE", "une_ini")
    _lanza_seguro(p, "trabaja", "lt_")
    _carga(p, 2, en_lote); p.storex(4, 0, 2, 8, asas)
    _carga(p, 1, sig); p.inc(1); _guarda(p, sig, 1)
    _carga(p, 2, en_lote); p.inc(2); _guarda(p, en_lote, 2)
    p.jmp("lanza_loop")
    p.etiqueta("une_ini")
    p.const(2, 0); _guarda(p, jota, 2)
    p.etiqueta("une_loop")
    _carga(p, 2, jota); _carga(p, 3, en_lote)
    p.n("CMP", 2, 3).salto("JAE", "lote")
    p.loadx(4, 0, 2, 8, asas).espera(6, 4)
    _carga(p, 5, total); p.n("ADD", 5, 6); _guarda(p, total, 5)
    _carga(p, 2, jota); p.inc(2); _guarda(p, jota, 2)
    p.jmp("une_loop")
    p.etiqueta("fin_main")
    _carga(p, 5, total); p.n("PRINT", 5)
    p.const(3, tareas).n("PRINT", 3).n("PRINT", 3)
    p.salir()
    p.etiqueta("trabaja")
    _suma_trozo(p, arreglo)
    return p.salida(6)


# --- v17 red con llave, v19 event loop --------------------------------
# TCP solo 127.0.0.1 en signos. LEE/ESCRIBE vuelven parciales como
# manda TCP: completar el bucle es trabajo del programa, no runtime.
# Resultado negativo = -errno del kernel, visible en el recibo.
RED_BUF = 4096
RED_CHUNK = 65536

def _red_error(p, pre, reg):
    # Bloque de error: imprime el -errno y sale 1.
    p.etiqueta(pre + "_error").n("PRINT", reg)
    return p.const(7, 1).n("EXIT", 7)

def _si_neg_error(p, pre, reg):
    # Si reg < 0: lo deja en r4 (lo imprime el bloque de error).
    ok = f"{pre}_ok{len(p.labels)}"
    p.cmpi(reg, 0).salto("JGE", ok)
    if reg != 4:
        p.mov(4, reg)
    p.jmp(pre + "_error").etiqueta(ok)
    return p

def red_servidor(puerto=0, chunk=RED_CHUNK, clientes=1,
                 ipv6=False):
    # Eco TCP: escucha (0 = puerto efimero), imprime el puerto real,
    # acepta clientes en secuencia (uno tras otro, no en paralelo)
    # y a cada uno le devuelve todo hasta EOF. Imprime el total de
    # bytes ecoados al final. Herramienta de sistema pa' LLM, no
    # servidor publico: el numero de clientes va en el grafo.
    assert 0 < chunk <= RED_CHUNK and clientes >= 1
    # ipv6=True: RED6 ::1 con llave red6 (v95), el
    # resto del eco es el mismo grafo; sin ipv6 los
    # nodos son los de v17, byte a byte.
    escucha = "red6_escucha" if ipv6 else "red_escucha"
    acepta = "red6_acepta" if ipv6 else "red_acepta"
    lee = "red6_lee" if ipv6 else "red_lee"
    escribe = "red6_escribe" if ipv6 else "red_escribe"
    cierra = "red6_cierra" if ipv6 else "red_cierra"
    puerto_m = "red6_puerto" if ipv6 else "red_puerto"
    p = P()
    (p.llave_red6() if ipv6 else p.llave_red())
    p.arena(RED_BUF + chunk + 4096)
    p.const(4, puerto)
    getattr(p, escucha)(1, 4)
    _si_neg_error(p, "srv", 1)
    p.const(7, 0).storex(1, 0, 7)               # [0]=listen
    getattr(p, puerto_m)(4, 1).n("PRINT", 4)    # puerto real
    p.const(4, clientes).const(7, 2).storex(4, 0, 7)  # [16]=restan
    p.const(3, 0)                               # total
    p.mov(6, 0).const(7, RED_BUF).n("ADD", 6, 7)  # buf
    p.etiqueta("srv_cliente")
    p.const(7, 0).loadx(1, 0, 7)                # listen de vuelta
    getattr(p, acepta)(2, 1)
    _si_neg_error(p, "srv", 2)
    p.etiqueta("srv_lee")
    p.const(7, chunk)
    getattr(p, lee)(4, 2, 6, 7)                 # n = read(conn)
    p.cmpi(4, 0).salto("JEQ", "srv_fin")
    _si_neg_error(p, "srv", 4)
    p.n("ADD", 3, 4)                            # total += n
    p.const(5, 0)                               # escrito
    p.etiqueta("srv_escribe")
    p.n("CMP", 5, 4).salto("JAE", "srv_lee")
    p.mov(1, 6).n("ADD", 1, 5)                  # ptr = buf+escrito
    p.mov(7, 4).n("SUB", 7, 5)                  # quedan = n-escrito
    getattr(p, escribe)(1, 2, 1, 7)
    _si_neg_error(p, "srv", 1)
    p.n("ADD", 5, 1).jmp("srv_escribe")
    p.etiqueta("srv_fin")
    getattr(p, cierra)(4, 2)                    # cierra el cliente
    p.const(7, 2).loadx(4, 0, 7)                # restan--
    p.const(7, 1).n("SUB", 4, 7)
    p.const(7, 2).storex(4, 0, 7)
    p.cmpi(4, 1).salto("JAE", "srv_cliente")    # siguiente cliente
    p.n("PRINT", 3)                             # total ecoado
    p.const(7, 0).loadx(1, 0, 7)
    getattr(p, cierra)(4, 1)
    p.salir()
    return _red_error(p, "srv", 4)


def red6_servidor(puerto=0, chunk=RED_CHUNK, clientes=1):
    # Eco TCP sobre RED6 ::1 (v95): escucha solo
    # ::1 (0 = efimero), imprime el puerto real,
    # acepta clientes en secuencia y devuelve todo
    # hasta EOF, imprime el total ecoado. Sin
    # conecta: RED6 no puede salir a la red.
    return red_servidor(puerto, chunk, clientes,
                        ipv6=True)

def _cliente_bucle(p, pre, total, chunk, buf_off):
    # Entra r1=fd conectado. Manda total bytes de patron i%251 en
    # trozos de chunk, recibe el eco de cada trozo completo antes
    # del siguiente y suma los bytes recibidos. Sale r3=checksum.
    # Patron por posicion dentro del trozo: el esperado se calcula
    # fuera sin ambiguedad de parciales TCP.
    p.mov(6, 0).const(7, buf_off).n("ADD", 6, 7)  # buf
    p.const(5, 0)
    p.etiqueta(pre + "_llena")
    p.cmpi(5, chunk).salto("JAE", pre + "_llena_fin")
    p.mov(4, 5).const(7, 251).n("MOD", 4, 7)
    p.storex(4, 6, 5, 1, 0, byte=True)
    p.inc(5).jmp(pre + "_llena")
    p.etiqueta(pre + "_llena_fin")
    p.const(2, total).const(3, 0)               # restante, checksum
    p.etiqueta(pre + "_trozo")
    p.cmpi(2, 0).salto("JEQ", pre + "_fin")
    p.mov(5, 2).cmpi(5, chunk).salto("JB", pre + "_trozo_ok")
    p.const(5, chunk)                           # trozo = min(chunk, resto)
    p.etiqueta(pre + "_trozo_ok")
    p.n("PUSH", 3)                              # checksum a salvo
    p.const(3, 0)                               # offset enviado
    p.etiqueta(pre + "_manda")
    p.n("CMP", 3, 5).salto("JAE", pre + "_recibe_ini")
    p.mov(4, 6).n("ADD", 4, 3)
    p.mov(7, 5).n("SUB", 7, 3)
    p.red_escribe(4, 1, 4, 7)
    _si_neg_error(p, pre, 4)
    p.n("ADD", 3, 4).jmp(pre + "_manda")
    p.etiqueta(pre + "_recibe_ini").const(3, 0)
    p.etiqueta(pre + "_recibe")
    p.n("CMP", 3, 5).salto("JAE", pre + "_suma_ini")
    p.mov(4, 6).n("ADD", 4, 3)
    p.mov(7, 5).n("SUB", 7, 3)
    p.red_lee(4, 1, 4, 7)
    p.cmpi(4, 0).salto("JEQ", pre + "_error")   # EOF antes de tiempo
    _si_neg_error(p, pre, 4)
    p.n("ADD", 3, 4).jmp(pre + "_recibe")
    p.etiqueta(pre + "_suma_ini").n("POP", 3)
    p.n("PUSH", 5).mov(4, 6).n("ADD", 5, 6)    # r4=ptr, r5=fin
    p.etiqueta(pre + "_suma")
    p.n("CMP", 4, 5).salto("JAE", pre + "_trozo_fin")
    p.n("LOAD8", 7, 4).n("ADD", 3, 7)
    p.inc(4).jmp(pre + "_suma")
    p.etiqueta(pre + "_trozo_fin").n("POP", 5)
    p.n("SUB", 2, 5).jmp(pre + "_trozo")
    p.etiqueta(pre + "_fin")
    return p

def red_cliente(puerto, total=100000, chunk=RED_CHUNK):
    # Conecta a 127.0.0.1:puerto, eco verificado por checksum.
    # Imprime checksum y restante (0 si todo volvio).
    assert 0 < chunk <= RED_CHUNK and total >= 0
    p = P(); p.llave_red().arena(RED_BUF + chunk + 4096)
    p.const(4, puerto).red_conecta(1, 4)
    _si_neg_error(p, "cli", 1)
    _cliente_bucle(p, "cli", total, chunk, RED_BUF)
    p.red_cierra(4, 1).n("PRINT", 3).n("PRINT", 2)
    p.salir()
    return _red_error(p, "cli", 4)

def red_sistema(total=1000000, chunk=RED_CHUNK):
    # Sistema completo en un binario: escucha en puerto efimero,
    # lanza el cliente en un hilo void, acepta y ecoa en main.
    # Imprime puerto, total ecoado y checksum del cliente.
    assert 0 < chunk <= RED_CHUNK and total >= 0
    p = P(); p.llave_red().llave_hilo()
    p.arena(RED_BUF + 2 * chunk + 4096)
    p.const(4, 0).red_escucha(1, 4)
    _si_neg_error(p, "sis", 1)
    p.const(7, 0).storex(1, 0, 7)               # [0]=listen
    p.red_puerto(2, 1).n("PRINT", 2)            # puerto efimero
    p.lanza(3, "sis_cliente")                   # hijo hereda r2=puerto
    p.const(7, 1).storex(3, 0, 7)               # [8]=asa
    p.red_acepta(4, 1)
    _si_neg_error(p, "sis", 4)
    p.const(5, 0)                               # total ecoado
    p.mov(6, 0).const(7, RED_BUF).n("ADD", 6, 7)
    p.etiqueta("sis_lee")
    p.const(7, chunk).red_lee(2, 4, 6, 7)
    p.cmpi(2, 0).salto("JEQ", "sis_fin")
    _si_neg_error(p, "sis", 2)
    p.n("ADD", 5, 2)
    p.const(1, 0)                               # escrito
    p.etiqueta("sis_escribe")
    p.n("CMP", 1, 2).salto("JAE", "sis_lee")
    p.mov(7, 6).n("ADD", 7, 1)
    p.mov(3, 2).n("SUB", 3, 1)
    p.red_escribe(3, 4, 7, 3)
    _si_neg_error(p, "sis", 3)
    p.n("ADD", 1, 3).jmp("sis_escribe")
    p.etiqueta("sis_fin").n("PRINT", 5)         # total ecoado
    p.red_cierra(2, 4)
    p.const(7, 0).loadx(1, 0, 7).red_cierra(2, 1)
    p.const(7, 1).loadx(3, 0, 7).espera(2, 3)
    p.n("PRINT", 2)                             # checksum cliente
    p.salir()
    _red_error(p, "sis", 4)
    p.etiqueta("sis_cliente")
    p.red_conecta(1, 2)
    _si_neg_error(p, "siscli", 1)
    _cliente_bucle(p, "siscli", total, chunk, RED_BUF + chunk)
    p.red_cierra(4, 1)
    p.salida(3)
    return _red_error(p, "siscli", 4)

def red_pool(puerto=0, chunk=RED_CHUNK, clientes=8, obreros=4):
    # Servidor pool en signos: W obreros lanzados una vez aceptan
    # sobre el mismo listen fd. Cada cliente se reclama con un
    # fetch-add (ticket) antes de aceptar: exactamente clientes
    # aceptados, ni uno mas, y un cliente lento no bloquea a los
    # demas. Buffer propio por obrero, total y activos atomicos,
    # maximo de conexiones simultaneas con CAS. Imprime puerto,
    # total ecoado, clientes servidos (suma de SALIDA de obreros),
    # maximo simultaneo y obreros lanzados. Sin opcode nuevo:
    # RED v17 + HILO v13 componen el sistema.
    assert 0 < chunk <= RED_CHUNK and clientes >= 1
    assert 1 <= obreros <= 64
    p = P(); p.llave_red().llave_hilo()
    p.arena(RED_BUF + obreros * chunk + 4096)
    p.const(4, puerto).red_escucha(1, 4)
    _si_neg_error(p, "pool", 1)
    p.const(7, 0).storex(1, 0, 7)               # [0]=listen
    p.red_puerto(4, 1).n("PRINT", 4)            # puerto real
    for w in range(obreros):
        p.const(5, w)                           # r5=id obrero
        _lanza_seguro(p, "pool_obrero", f"rp{w}_")
        p.const(7, w).storex(4, 0, 7, 8, 64)    # asa[w]
    p.const(3, 0)                               # servidos suma
    for w in range(obreros):
        p.const(7, w).loadx(2, 0, 7, 8, 64).espera(2, 2)
        p.n("ADD", 3, 2)
    p.const(7, 2).loadx(4, 0, 7).n("PRINT", 4)  # [16]=total
    p.n("PRINT", 3)                             # servidos
    p.const(7, 4).loadx(4, 0, 7).n("PRINT", 4)  # [32]=maximo
    p.const(4, obreros).n("PRINT", 4)           # lanzas
    p.const(7, 0).loadx(1, 0, 7).red_cierra(4, 1)
    p.salir()
    _red_error(p, "pool", 4)
    # Obrero: r5=id, r1=listen, r0=arena. Pila: [servidos].
    p.etiqueta("pool_obrero")
    p.mov(6, 5).const(7, chunk).n("MUL", 6, 7)
    p.n("ADD", 6, 0).const(7, RED_BUF).n("ADD", 6, 7)  # buf propio
    p.const(3, 0).n("PUSH", 3)
    p.etiqueta("pool_reclama")
    p.const(7, 0).loadx(1, 0, 7)                # listen de vuelta
    p.mov(4, 0).const(7, 8).n("ADD", 4, 7)      # &ticket [8]
    p.const(7, 1).atom_suma(3, 4, 7)            # ticket viejo
    p.cmpi(3, clientes).salto("JAE", "pool_fin")
    p.red_acepta(2, 1)                          # conn en r2
    _si_neg_error(p, "pool", 2)
    p.mov(4, 0).const(7, 24).n("ADD", 4, 7)     # &activos [24]
    p.const(7, 1).atom_suma(3, 4, 7).inc(3)     # activos ahora
    p.mov(1, 0).const(7, 32).n("ADD", 1, 7)     # &maximo [32]
    p.etiqueta("pool_max")
    p.n("LOAD64", 4, 1)
    p.n("CMP", 4, 3).salto("JAE", "pool_lee")
    p.mov(7, 4).atom_cas(4, 1, 3)
    p.n("CMP", 4, 7).salto("JNE", "pool_max")
    p.etiqueta("pool_lee")
    p.const(7, chunk).red_lee(4, 2, 6, 7)       # n en r4
    p.cmpi(4, 0).salto("JEQ", "pool_cliente_fin")
    _si_neg_error(p, "pool", 4)
    p.mov(3, 0).const(7, 16).n("ADD", 3, 7)     # &total [16]
    p.atom_suma(7, 3, 4)                        # total += n
    p.const(3, 0)                               # escrito
    p.etiqueta("pool_escribe")
    p.n("CMP", 3, 4).salto("JAE", "pool_lee")
    p.mov(1, 6).n("ADD", 1, 3)                  # ptr = buf+escrito
    p.mov(7, 4).n("SUB", 7, 3)                  # quedan
    p.red_escribe(1, 2, 1, 7)
    _si_neg_error(p, "pool", 1)
    p.n("ADD", 3, 1).jmp("pool_escribe")
    p.etiqueta("pool_cliente_fin")
    p.red_cierra(4, 2)
    p.mov(4, 0).const(7, 24).n("ADD", 4, 7)
    p.const(7, -1).atom_suma(3, 4, 7)           # activos--
    p.n("POP", 3).inc(3).n("PUSH", 3)           # servidos++
    p.jmp("pool_reclama")
    p.etiqueta("pool_fin").n("POP", 3)
    return p.salida(3)

def _carga_h(p, dst, off):
    # dst = [r0+off]; pisa r7. dst != 7.
    return p.const(7, off).n("ADD", 7, 0).n("LOAD64", dst, 7)


def _guarda_h(p, off, src):
    # [r0+off] = src; pisa r7, src se preserva. src != 7.
    p.n("PUSH", src).const(7, off).n("ADD", 7, 0)
    return p.n("POP", src).n("STORE64", 7, src)


def red_evento(puerto=0, chunk=4096, clientes=32):
    # Servidor event-loop en signos: UN solo obrero, sin hilos,
    # atiende clientes concurrentes con ESPERA (poll). Listen y
    # clientes van SUELTA (O_NONBLOCK): aceptar/leer/escribir
    # nunca bloquean, vuelven -11 y el bucle decide. Cada cliente
    # tiene slot (fd, pendiente desde, pendiente hasta) y buffer
    # propio; si un cliente no lee su eco, el resto queda
    # pendiente y ese slot pide POLLOUT en vez de POLLIN
    # (backpressure: no se lee mas de quien no recibe), los demas
    # siguen. Cliente vacio o que corta a mitad (EOF/RST) cierra
    # su slot sin tumbar el bucle. Al completar los clientes del
    # grafo: APAGA listen y sale limpio. Imprime puerto, total
    # ecoado (bytes escritos de verdad), servidos, cortados,
    # maximo simultaneo, obreros (1) y aceptados.
    assert 0 < chunk <= RED_CHUNK and 1 <= clientes <= 64
    N = clientes
    LISTEN, TOTAL, SERV, CORT, ACEPT, ACT, MAXI = 0, 8, 16, 24, 32, 40, 48
    SLOTS = 128
    POLL = SLOTS + N * 32
    BUF = 4096
    assert POLL + (N + 1) * 8 < BUF
    p = P(); p.llave_red().arena(BUF + N * chunk + 4096)
    p.const(4, puerto).red_escucha(1, 4)
    _si_neg_error(p, "ev", 1)
    _guarda_h(p, LISTEN, 1)
    p.red_suelta(4, 1)
    _si_neg_error(p, "ev", 4)
    p.red_puerto(4, 1).n("PRINT", 4)            # puerto real
    # slots libres: fd=-1, pendiente 0/0
    p.const(1, 0).etiqueta("ev_init")
    p.cmpi(1, N).salto("JAE", "ev_bucle")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(2, -1).storex(2, 0, 5, 8, SLOTS)
    p.const(2, 0).storex(2, 0, 5, 8, SLOTS + 8)
    p.storex(2, 0, 5, 8, SLOTS + 16)
    p.inc(1).jmp("ev_init")
    # bucle de eventos
    p.etiqueta("ev_bucle")
    _carga_h(p, 2, SERV); _carga_h(p, 3, CORT); p.n("ADD", 2, 3)
    p.cmpi(2, N).salto("JAE", "ev_fin")
    # entrada 0 del poll: listen con POLLIN si faltan clientes
    _carga_h(p, 2, ACEPT); p.cmpi(2, N).salto("JAE", "ev_listen_off")
    _carga_h(p, 2, LISTEN)
    p.const(6, 1 << 32).n("ADD", 2, 6)
    p.const(5, 0).storex(2, 0, 5, 8, POLL).jmp("ev_build_ini")
    p.etiqueta("ev_listen_off")
    p.const(2, -1).const(5, 0).storex(2, 0, 5, 8, POLL)
    # entradas 1..N: slot i, POLLOUT si pendiente, POLLIN si no
    p.etiqueta("ev_build_ini").const(1, 0)
    p.etiqueta("ev_build").cmpi(1, N).salto("JAE", "ev_poll")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.loadx(2, 0, 5, 8, SLOTS)                  # fd
    p.cmpi(2, 0).salto("JL", "ev_build_libre")
    p.loadx(4, 0, 5, 8, SLOTS + 16)             # pendiente hasta
    p.cmpi(4, 0).salto("JEQ", "ev_build_in")
    p.const(6, 4 << 32).jmp("ev_build_pon")     # POLLOUT
    p.etiqueta("ev_build_in").const(6, 1 << 32)  # POLLIN
    p.etiqueta("ev_build_pon").n("ADD", 2, 6)
    p.mov(5, 1).inc(5).storex(2, 0, 5, 8, POLL)
    p.inc(1).jmp("ev_build")
    p.etiqueta("ev_build_libre")
    p.const(2, -1).mov(5, 1).inc(5).storex(2, 0, 5, 8, POLL)
    p.inc(1).jmp("ev_build")
    # ESPERA: poll sin timeout, -4 (EINTR) reintenta
    p.etiqueta("ev_poll")
    p.mov(6, 0).const(7, POLL).n("ADD", 6, 7)
    p.const(5, N + 1).const(4, -1).red_espera(2, 6, 5, 4)
    p.const(7, -4).n("CMP", 2, 7).salto("JEQ", "ev_bucle")
    _si_neg_error(p, "ev", 2)
    # listen listo: acepta uno, lo suelta y lo mete en slot libre
    p.const(5, 0).loadx(6, 0, 5, 8, POLL)
    p.const(7, 48).n("SHR", 6, 7).const(7, 1).n("AND", 6, 7)
    p.n("JZ", 6, p.lab("ev_scan_ini"))
    _carga_h(p, 2, ACEPT); p.cmpi(2, N).salto("JAE", "ev_scan_ini")
    _carga_h(p, 2, LISTEN).red_acepta(2, 2)     # conn en r2
    p.const(7, -11).n("CMP", 2, 7).salto("JEQ", "ev_scan_ini")
    _si_neg_error(p, "ev", 2)
    p.red_suelta(4, 2)
    _si_neg_error(p, "ev", 4)
    p.const(1, 0).etiqueta("ev_busca")
    p.cmpi(1, N).salto("JAE", "ev_scan_ini")    # inalcanzable
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.loadx(3, 0, 5, 8, SLOTS).cmpi(3, 0)
    p.salto("JGE", "ev_busca_sig")
    p.storex(2, 0, 5, 8, SLOTS)
    p.const(3, 0).storex(3, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    _carga_h(p, 3, ACEPT); p.inc(3); _guarda_h(p, ACEPT, 3)
    _carga_h(p, 3, ACT); p.inc(3); _guarda_h(p, ACT, 3)
    _carga_h(p, 4, MAXI); p.n("CMP", 4, 3)
    p.salto("JAE", "ev_scan_ini")
    _guarda_h(p, MAXI, 3).jmp("ev_scan_ini")
    p.etiqueta("ev_busca_sig").inc(1).jmp("ev_busca")
    # barrido de clientes con revents
    p.etiqueta("ev_scan_ini").const(1, 0)
    p.etiqueta("ev_scan").cmpi(1, N).salto("JAE", "ev_bucle")
    p.mov(5, 1).inc(5).loadx(6, 0, 5, 8, POLL)
    p.const(7, 48).n("SHR", 6, 7)               # revents en r6
    p.n("JZ", 6, p.lab("ev_scan_sig"))
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.loadx(2, 0, 5, 8, SLOTS)                  # fd en r2
    p.cmpi(2, 0).salto("JL", "ev_scan_sig")
    p.loadx(4, 0, 5, 8, SLOTS + 16)
    p.cmpi(4, 0).salto("JNE", "ev_drena")
    # sin pendiente: POLLIN|POLLERR|POLLHUP = 25
    p.mov(3, 6).const(7, 25).n("AND", 3, 7)
    p.n("JZ", 3, p.lab("ev_scan_sig"))
    p.mov(6, 1).const(7, chunk).n("MUL", 6, 7).n("ADD", 6, 0)
    p.const(7, BUF).n("ADD", 6, 7)              # buf propio
    p.const(4, chunk).red_lee(3, 2, 6, 4)       # n en r3
    p.cmpi(3, 0).salto("JEQ", "ev_eof")
    p.const(7, -11).n("CMP", 3, 7).salto("JEQ", "ev_scan_sig")
    p.cmpi(3, 0).salto("JL", "ev_corte")
    # eco inmediato hasta drenar o EAGAIN: r4=desde, r3=hasta,
    # r5=buf, r2=fd, r1=slot
    p.mov(5, 1).const(7, chunk).n("MUL", 5, 7).n("ADD", 5, 0)
    p.const(7, BUF).n("ADD", 5, 7).const(4, 0)
    p.etiqueta("ev_eco").n("CMP", 4, 3).salto("JAE", "ev_scan_sig")
    p.mov(6, 5).n("ADD", 6, 4)
    p.mov(7, 3).n("SUB", 7, 4)
    p.red_escribe(6, 2, 6, 7)                   # escritos en r6
    p.const(7, -11).n("CMP", 6, 7).salto("JEQ", "ev_pendiente")
    p.cmpi(6, 0).salto("JL", "ev_corte")
    p.cmpi(6, 0).salto("JEQ", "ev_pendiente")
    p.n("ADD", 4, 6)
    p.n("PUSH", 3); p.n("PUSH", 4)
    _carga_h(p, 3, TOTAL); p.n("ADD", 3, 6); _guarda_h(p, TOTAL, 3)
    p.n("POP", 4); p.n("POP", 3)
    p.jmp("ev_eco")
    p.etiqueta("ev_pendiente")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.storex(4, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    p.jmp("ev_scan_sig")
    # con pendiente: POLLOUT|POLLERR|POLLHUP = 28, un intento
    p.etiqueta("ev_drena")
    p.mov(3, 6).const(7, 28).n("AND", 3, 7)
    p.n("JZ", 3, p.lab("ev_scan_sig"))
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.loadx(3, 0, 5, 8, SLOTS + 8)              # desde
    p.loadx(4, 0, 5, 8, SLOTS + 16)             # hasta
    p.mov(5, 1).const(7, chunk).n("MUL", 5, 7).n("ADD", 5, 0)
    p.const(7, BUF).n("ADD", 5, 7)
    p.mov(6, 5).n("ADD", 6, 3)
    p.mov(7, 4).n("SUB", 7, 3)
    p.red_escribe(6, 2, 6, 7)
    p.const(7, -11).n("CMP", 6, 7).salto("JEQ", "ev_scan_sig")
    p.cmpi(6, 0).salto("JL", "ev_corte")
    p.cmpi(6, 0).salto("JEQ", "ev_scan_sig")
    p.n("ADD", 3, 6)
    p.n("PUSH", 3); p.n("PUSH", 4)
    _carga_h(p, 3, TOTAL); p.n("ADD", 3, 6); _guarda_h(p, TOTAL, 3)
    p.n("POP", 4); p.n("POP", 3)
    p.n("CMP", 3, 4).salto("JAE", "ev_drenado")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.storex(3, 0, 5, 8, SLOTS + 8)
    p.jmp("ev_scan_sig")
    p.etiqueta("ev_drenado")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(3, 0).storex(3, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    p.jmp("ev_scan_sig")
    # EOF limpio: apaga, cierra, servido. Corte: cierra, cortado.
    p.etiqueta("ev_eof")
    p.const(4, 2).red_apaga(4, 2, 4).red_cierra(4, 2)
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(3, -1).storex(3, 0, 5, 8, SLOTS)
    _carga_h(p, 3, SERV); p.inc(3); _guarda_h(p, SERV, 3)
    _carga_h(p, 3, ACT); p.const(7, 1).n("SUB", 3, 7)
    _guarda_h(p, ACT, 3).jmp("ev_scan_sig")
    p.etiqueta("ev_corte")
    p.red_cierra(4, 2)
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(3, -1).storex(3, 0, 5, 8, SLOTS)
    p.const(3, 0).storex(3, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    _carga_h(p, 3, CORT); p.inc(3); _guarda_h(p, CORT, 3)
    _carga_h(p, 3, ACT); p.const(7, 1).n("SUB", 3, 7)
    _guarda_h(p, ACT, 3).jmp("ev_scan_sig")
    p.etiqueta("ev_scan_sig").inc(1).jmp("ev_scan")
    # fin limpio: APAGA listen, recibo, cierra
    p.etiqueta("ev_fin")
    _carga_h(p, 2, LISTEN)
    p.const(4, 2).red_apaga(4, 2, 4)
    for off in (TOTAL, SERV, CORT, MAXI):
        _carga_h(p, 4, off); p.n("PRINT", 4)
    p.const(4, 1).n("PRINT", 4)                 # obreros: uno
    _carga_h(p, 4, ACEPT); p.n("PRINT", 4)
    _carga_h(p, 2, LISTEN).red_cierra(4, 2)
    p.salir()
    return _red_error(p, "ev", 4)


def bordes_evento():
    # Bordes exactos ESPERA/APAGA/SUELTA contra si mismo en
    # 127.0.0.1: suelta 0, apaga escritura -> el par ve POLLIN y
    # EOF 0, poll vacio 0, poll fd malo POLLNVAL, -errno visible.
    p = P(); p.llave_red().arena(8192)
    p.const(4, 0).red_escucha(1, 4)
    _si_neg_error(p, "bev", 1)
    _guarda_h(p, 0, 1)                          # [0]=listen
    p.red_puerto(4, 1).n("PRINT", 4)            # puerto > 0
    _guarda_h(p, 8, 4)                          # [8]=puerto
    _carga_h(p, 2, 8).red_conecta(2, 2)
    _si_neg_error(p, "bev", 2)
    p.n("PRINT", 2); _guarda_h(p, 16, 2)        # fd cliente
    _carga_h(p, 1, 0).red_acepta(3, 1)
    _si_neg_error(p, "bev", 3)
    p.n("PRINT", 3); _guarda_h(p, 24, 3)        # fd servidor
    p.red_suelta(4, 3).n("PRINT", 4)            # 0
    _carga_h(p, 2, 16)
    p.const(4, 1).red_apaga(4, 2, 4).n("PRINT", 4)   # apaga WR: 0
    # poll sobre el fd servidor con POLLIN, timeout 0
    _carga_h(p, 3, 24)
    p.const(6, 1 << 32).n("ADD", 3, 6)
    p.const(5, 0).storex(3, 0, 5, 8, 512)
    p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
    p.const(5, 1).const(4, 0).red_espera(4, 6, 5, 4)
    p.n("PRINT", 4)                             # listos: 1
    p.const(5, 0).loadx(4, 0, 5, 8, 512)
    p.const(7, 48).n("SHR", 4, 7).n("PRINT", 4)  # revents POLLIN|HUP
    _carga_h(p, 3, 24)
    p.mov(6, 0).const(7, 1024).n("ADD", 6, 7)
    p.const(4, 16).red_lee(4, 3, 6, 4).n("PRINT", 4)  # EOF: 0
    p.const(4, 2).red_apaga(4, 3, 4).n("PRINT", 4)    # 0
    p.red_cierra(4, 3).n("PRINT", 4)            # 0
    _carga_h(p, 2, 16).red_cierra(4, 2).n("PRINT", 4)  # 0
    # poll vacio: entrada fd=-1 y nfds=0, timeout 0
    p.const(3, -1).const(5, 0).storex(3, 0, 5, 8, 512)
    p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
    p.const(5, 1).const(4, 0).red_espera(4, 6, 5, 4)
    p.n("PRINT", 4)                             # 0
    p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
    p.const(5, 0).const(4, 0).red_espera(4, 6, 5, 4)
    p.n("PRINT", 4)                             # 0
    # poll fd malo: listos 1, revents POLLNVAL=32
    p.const(3, 9999).const(6, 1 << 32).n("ADD", 3, 6)
    p.const(5, 0).storex(3, 0, 5, 8, 512)
    p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
    p.const(5, 1).const(4, 0).red_espera(4, 6, 5, 4)
    p.n("PRINT", 4)                             # 1
    p.const(5, 0).loadx(4, 0, 5, 8, 512)
    p.const(7, 48).n("SHR", 4, 7).n("PRINT", 4)  # 32
    p.const(3, 9999).const(4, 2).red_apaga(4, 3, 4)
    p.n("PRINT", 4)                             # -9
    p.const(3, 9999).red_suelta(4, 3).n("PRINT", 4)   # -9
    _carga_h(p, 1, 0)
    p.const(4, 2).red_apaga(4, 1, 4).n("PRINT", 4)    # 0
    p.red_cierra(4, 1).n("PRINT", 4)            # 0
    p.salir()
    return _red_error(p, "bev", 4)



def bordes_red():
    # Bordes exactos: registros void sobreviven a RED, destino ==
    # fuente, -errno visible (EBADF, EADDRINUSE, ECONNREFUSED) y
    # puerto efimero leido de vuelta. Salida se chequea por
    # relaciones porque fd/puerto los asigna el kernel.
    p = P(); p.llave_red().arena(8192)
    p.const(1, 111).const(2, 222).const(3, 0)
    p.const(5, 555).const(6, 666)
    p.red_escucha(4, 3)                         # fd en r4, puerto 0
    p.n("PRINT", 1).n("PRINT", 2).n("PRINT", 3)
    p.n("PRINT", 5).n("PRINT", 6)               # centinelas intactos
    p.const(7, 0).storex(4, 0, 7)               # [0]=listen
    p.red_puerto(4, 4)                          # destino == fuente
    p.n("PRINT", 4)                             # puerto efimero > 0
    p.const(7, 1).storex(4, 0, 7)               # [8]=puerto
    p.red_escucha(4, 4)                         # ocupado: -98
    p.n("PRINT", 4)
    p.const(4, 9999).red_cierra(4, 4)           # fd malo: -9
    p.n("PRINT", 4)
    p.const(7, 0).loadx(1, 0, 7).red_cierra(4, 1)
    p.n("PRINT", 4)                             # 0
    p.const(7, 1).loadx(2, 0, 7).red_conecta(4, 2)
    p.n("PRINT", 4)                             # cerrado: -111
    p.const(7, 1).loadx(2, 0, 7).red_escucha(4, 2)
    p.cmpi(4, 0).salto("JL", "bordes_malo")
    p.const(4, 1).n("PRINT", 4)                 # re-escucha ok: 1
    p.salir()
    p.etiqueta("bordes_malo").n("PRINT", 4)
    return p.const(7, 1).n("EXIT", 7)

def red_epoll(puerto=0, chunk=4096, clientes=128, timer_ms=0):
    # Servidor epoll en signos v22: UN obrero atiende hasta 128
    # clientes sin barrido poll por vuelta. El kernel devuelve
    # solo los listos (max 64 por espera) con dato=slot+1, dato 0
    # es listen. Backpressure igual que v19: pendiente cambia el
    # registro a EPOLLOUT, drenado vuelve a EPOLLIN, con
    # EPOLL_CAMBIA en signos. EOF/RST quita el fd de epoll y
    # cierra su slot sin tumbar el bucle. Imprime puerto, total,
    # servidos, cortados, maximo simultaneo, obreros y aceptados.
    assert 0 < chunk <= RED_CHUNK and 1 <= clientes <= 128
    N = clientes
    LISTEN, TOTAL, SERV, CORT, ACEPT, ACT, MAXI = 0, 8, 16, 24, 32, 40, 48
    EPFD, EVN, EVI, EVENTO, DATO = 56, 64, 72, 80, 88
    TIMER, TICKS = 96, 104
    SLOTS = 128
    EV = SLOTS + N * 32
    BUF = 8192
    assert EV + 64 * 12 < BUF
    p = P(); p.llave_red()
    if timer_ms:
        p.llave_tiempo()
    p.arena(BUF + N * chunk + 4096)
    p.const(4, puerto).red_escucha(1, 4)
    _si_neg_error(p, "ep", 1)
    _guarda_h(p, LISTEN, 1)
    p.red_suelta(4, 1); _si_neg_error(p, "ep", 4)
    p.epoll_crea(2); _si_neg_error(p, "ep", 2)
    _guarda_h(p, EPFD, 2)
    p.const(4, 1).epoll_agrega(4, 2, 1, 4)      # listen, dato 0
    _si_neg_error(p, "ep", 4)
    if timer_ms:
        # timerfd periodico registrado en el mismo epoll con
        # dato 999: el servidor tiene reloj sin hilo dormido.
        p.tiempo_crea(3); _si_neg_error(p, "ep", 3)
        _guarda_h(p, TIMER, 3)
        p.const(4, timer_ms).tiempo_arma(4, 3, 4)
        _si_neg_error(p, "ep", 4)
        _carga_h(p, 2, EPFD); _carga_h(p, 3, TIMER)
        p.const(4, 1 | (999 << 32)).epoll_agrega(4, 2, 3, 4)
        _si_neg_error(p, "ep", 4)
    p.red_puerto(4, 1).n("PRINT", 4)
    p.const(1, 0).etiqueta("ep_init")
    p.cmpi(1, N).salto("JAE", "ep_bucle")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(2, -1).storex(2, 0, 5, 8, SLOTS)
    p.const(2, 0).storex(2, 0, 5, 8, SLOTS + 8)
    p.storex(2, 0, 5, 8, SLOTS + 16)
    p.inc(1).jmp("ep_init")
    p.etiqueta("ep_bucle")
    _carga_h(p, 2, SERV); _carga_h(p, 3, CORT); p.n("ADD", 2, 3)
    p.cmpi(2, N).salto("JAE", "ep_fin")
    _carga_h(p, 2, EPFD)
    p.mov(6, 0).const(7, EV).n("ADD", 6, 7)
    p.const(5, 64).epoll_espera(3, 2, 6, 5)     # listos en r3
    p.const(7, -4).n("CMP", 3, 7).salto("JEQ", "ep_bucle")
    _si_neg_error(p, "ep", 3)
    _guarda_h(p, EVN, 3)
    p.const(3, 0); _guarda_h(p, EVI, 3)
    p.etiqueta("ep_scan")
    _carga_h(p, 1, EVI); _carga_h(p, 2, EVN)
    p.n("CMP", 1, 2).salto("JAE", "ep_bucle")
    p.mov(6, 1).const(7, 12).n("MUL", 6, 7)
    p.loadx(3, 0, 6, 1, EV)                     # eventos bajos
    p.const(7, 0xFFFFFFFF).n("AND", 3, 7)
    _guarda_h(p, EVENTO, 3)
    p.loadx(3, 0, 6, 1, EV + 4)                 # dato u64
    _guarda_h(p, DATO, 3)
    if timer_ms:
        p.cmpi(3, 999).salto("JEQ", "ep_tick")
    p.cmpi(3, 0).salto("JEQ", "ep_acepta")
    p.const(7, 1).n("SUB", 3, 7).mov(1, 3)      # slot en r1
    p.cmpi(1, N).salto("JAE", "ep_sig")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.loadx(2, 0, 5, 8, SLOTS)                  # fd en r2
    p.cmpi(2, 0).salto("JL", "ep_sig")
    p.loadx(4, 0, 5, 8, SLOTS + 16)
    p.cmpi(4, 0).salto("JNE", "ep_drena")
    _carga_h(p, 6, EVENTO)
    p.mov(3, 6).const(7, 25).n("AND", 3, 7)
    p.n("JZ", 3, p.lab("ep_sig"))
    p.mov(6, 1).const(7, chunk).n("MUL", 6, 7).n("ADD", 6, 0)
    p.const(7, BUF).n("ADD", 6, 7)
    p.const(4, chunk).red_lee(3, 2, 6, 4)       # n en r3
    p.cmpi(3, 0).salto("JEQ", "ep_eof")
    p.const(7, -11).n("CMP", 3, 7).salto("JEQ", "ep_sig")
    p.cmpi(3, 0).salto("JL", "ep_corte")
    p.mov(5, 1).const(7, chunk).n("MUL", 5, 7).n("ADD", 5, 0)
    p.const(7, BUF).n("ADD", 5, 7).const(4, 0)
    p.etiqueta("ep_eco").n("CMP", 4, 3).salto("JAE", "ep_sig")
    p.mov(6, 5).n("ADD", 6, 4)
    p.mov(7, 3).n("SUB", 7, 4)
    p.red_escribe(6, 2, 6, 7)
    p.const(7, -11).n("CMP", 6, 7).salto("JEQ", "ep_pendiente")
    p.cmpi(6, 0).salto("JL", "ep_corte")
    p.cmpi(6, 0).salto("JEQ", "ep_pendiente")
    p.n("ADD", 4, 6)
    p.n("PUSH", 3); p.n("PUSH", 4)
    _carga_h(p, 3, TOTAL); p.n("ADD", 3, 6); _guarda_h(p, TOTAL, 3)
    p.n("POP", 4); p.n("POP", 3)
    p.jmp("ep_eco")
    p.etiqueta("ep_pendiente")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.storex(4, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    _carga_h(p, 3, EPFD)
    p.mov(4, 1).inc(4).const(7, 32).n("SHL", 4, 7)
    p.const(7, 4).n("ADD", 4, 7)                # EPOLLOUT|dato
    p.epoll_cambia(4, 3, 2, 4); _si_neg_error(p, "ep", 4)
    p.jmp("ep_sig")
    p.etiqueta("ep_drena")
    _carga_h(p, 6, EVENTO)
    p.mov(3, 6).const(7, 28).n("AND", 3, 7)
    p.n("JZ", 3, p.lab("ep_sig"))
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.loadx(3, 0, 5, 8, SLOTS + 8)
    p.loadx(4, 0, 5, 8, SLOTS + 16)
    p.mov(5, 1).const(7, chunk).n("MUL", 5, 7).n("ADD", 5, 0)
    p.const(7, BUF).n("ADD", 5, 7)
    p.mov(6, 5).n("ADD", 6, 3)
    p.mov(7, 4).n("SUB", 7, 3)
    p.red_escribe(6, 2, 6, 7)
    p.const(7, -11).n("CMP", 6, 7).salto("JEQ", "ep_sig")
    p.cmpi(6, 0).salto("JL", "ep_corte")
    p.cmpi(6, 0).salto("JEQ", "ep_sig")
    p.n("ADD", 3, 6)
    p.n("PUSH", 3); p.n("PUSH", 4)
    _carga_h(p, 3, TOTAL); p.n("ADD", 3, 6); _guarda_h(p, TOTAL, 3)
    p.n("POP", 4); p.n("POP", 3)
    p.n("CMP", 3, 4).salto("JAE", "ep_drenado")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.storex(3, 0, 5, 8, SLOTS + 8)
    p.jmp("ep_sig")
    p.etiqueta("ep_drenado")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(3, 0).storex(3, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    _carga_h(p, 3, EPFD)
    p.mov(4, 1).inc(4).const(7, 32).n("SHL", 4, 7)
    p.const(7, 1).n("ADD", 4, 7)                # EPOLLIN|dato
    p.epoll_cambia(4, 3, 2, 4); _si_neg_error(p, "ep", 4)
    p.jmp("ep_sig")
    p.etiqueta("ep_acepta")
    _carga_h(p, 2, ACEPT); p.cmpi(2, N).salto("JAE", "ep_sig")
    _carga_h(p, 2, LISTEN).red_acepta(2, 2)     # conn en r2
    p.const(7, -11).n("CMP", 2, 7).salto("JEQ", "ep_sig")
    _si_neg_error(p, "ep", 2)
    p.red_suelta(4, 2); _si_neg_error(p, "ep", 4)
    p.const(1, 0).etiqueta("ep_busca")
    p.cmpi(1, N).salto("JAE", "ep_sig")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.loadx(3, 0, 5, 8, SLOTS).cmpi(3, 0)
    p.salto("JGE", "ep_busca_sig")
    p.storex(2, 0, 5, 8, SLOTS)
    p.const(3, 0).storex(3, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    _carga_h(p, 3, EPFD)
    p.mov(4, 1).inc(4).const(7, 32).n("SHL", 4, 7)
    p.const(7, 1).n("ADD", 4, 7)
    p.epoll_agrega(4, 3, 2, 4); _si_neg_error(p, "ep", 4)
    _carga_h(p, 3, ACEPT); p.inc(3); _guarda_h(p, ACEPT, 3)
    _carga_h(p, 3, ACT); p.inc(3); _guarda_h(p, ACT, 3)
    _carga_h(p, 4, MAXI); p.n("CMP", 4, 3)
    p.salto("JAE", "ep_sig")
    _guarda_h(p, MAXI, 3).jmp("ep_sig")
    p.etiqueta("ep_busca_sig").inc(1).jmp("ep_busca")
    p.etiqueta("ep_eof")
    _carga_h(p, 3, EPFD); p.const(4, 0)
    p.epoll_quita(4, 3, 2, 4)
    p.const(4, 2).red_apaga(4, 2, 4).red_cierra(4, 2)
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(3, -1).storex(3, 0, 5, 8, SLOTS)
    _carga_h(p, 3, SERV); p.inc(3); _guarda_h(p, SERV, 3)
    _carga_h(p, 3, ACT); p.const(7, 1).n("SUB", 3, 7)
    _guarda_h(p, ACT, 3).jmp("ep_sig")
    p.etiqueta("ep_corte")
    _carga_h(p, 3, EPFD); p.const(4, 0)
    p.epoll_quita(4, 3, 2, 4)
    p.red_cierra(4, 2)
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(3, -1).storex(3, 0, 5, 8, SLOTS)
    p.const(3, 0).storex(3, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    _carga_h(p, 3, CORT); p.inc(3); _guarda_h(p, CORT, 3)
    _carga_h(p, 3, ACT); p.const(7, 1).n("SUB", 3, 7)
    _guarda_h(p, ACT, 3).jmp("ep_sig")
    if timer_ms:
        p.etiqueta("ep_tick")
        _carga_h(p, 2, TIMER).tiempo_lee(3, 2)
        p.cmpi(3, 1).salto("JL", "ep_sig")
        _carga_h(p, 4, TICKS); p.n("ADD", 4, 3)
        _guarda_h(p, TICKS, 4).jmp("ep_sig")
    p.etiqueta("ep_sig")
    _carga_h(p, 1, EVI); p.inc(1); _guarda_h(p, EVI, 1)
    p.jmp("ep_scan")
    p.etiqueta("ep_fin")
    _carga_h(p, 2, LISTEN); _carga_h(p, 3, EPFD)
    p.const(4, 0).epoll_quita(4, 3, 2, 4)
    p.const(4, 2).red_apaga(4, 2, 4)
    for off in (TOTAL, SERV, CORT, MAXI):
        _carga_h(p, 4, off); p.n("PRINT", 4)
    p.const(4, 1).n("PRINT", 4)
    _carga_h(p, 4, ACEPT); p.n("PRINT", 4)
    if timer_ms:
        _carga_h(p, 4, TICKS); p.n("PRINT", 4)
        _carga_h(p, 2, TIMER)
        p.const(4, 0).tiempo_arma(4, 2, 4)
        _carga_h(p, 2, TIMER).tiempo_cierra(4, 2)
    _carga_h(p, 2, LISTEN).red_cierra(4, 2)
    _carga_h(p, 2, EPFD).red_cierra(4, 2)
    p.salir()
    return _red_error(p, "ep", 4)


EPOLLET = 0x80000000


def red_epoll_et(puerto=0, chunk=4096, clientes=128):
    # Servidor epoll edge-triggered en signos v25: UN obrero,
    # listener y clientes EPOLLIN|EPOLLET, SUELTA en todos.
    # Sin opcode nuevo: EPOLLET es el bit alto del eventos u32
    # que la plantilla epoll_ctl ya pasa intacto en [rsp] y el
    # dato sigue en bits altos del registro fuente. ET obliga
    # a drenar: accept hasta -11, lectura de a chunk hasta -11
    # por cliente en un solo evento, escritura hasta -11 con
    # resto pendiente y cambio a EPOLLOUT|EPOLLET; drenado el
    # pendiente vuelve a EPOLLIN|EPOLLET y el MOD re-evalua,
    # asi datos que llegaron durante el pendiente no se
    # pierden. EOF/RST quita el fd y cierra su slot. Imprime
    # puerto, total, servidos, cortados, maximo, obreros,
    # aceptados, esperas (retornos de EPOLL_ESPERA), eventos
    # procesados y lecturas con datos: con ET eventos queda
    # muy por debajo de lecturas si el drenado es de verdad.
    assert 0 < chunk <= RED_CHUNK and 1 <= clientes <= 128
    N = clientes
    IN_ET = 1 | EPOLLET
    OUT_ET = 4 | EPOLLET
    LISTEN, TOTAL, SERV, CORT, ACEPT, ACT, MAXI = 0, 8, 16, 24, 32, 40, 48
    EPFD, EVN, EVI, EVENTO, DATO = 56, 64, 72, 80, 88
    ESPERAS, EVENTOS, LECTURAS = 96, 104, 112
    SLOTS = 128
    EV = SLOTS + N * 32
    BUF = 8192
    assert EV + 64 * 12 < BUF
    p = P(); p.llave_red().arena(BUF + N * chunk + 4096)
    p.const(4, puerto).red_escucha(1, 4)
    _si_neg_error(p, "et", 1)
    _guarda_h(p, LISTEN, 1)
    p.red_suelta(4, 1); _si_neg_error(p, "et", 4)
    p.epoll_crea(2); _si_neg_error(p, "et", 2)
    _guarda_h(p, EPFD, 2)
    p.const(4, IN_ET).epoll_agrega(4, 2, 1, 4)  # listen ET, dato 0
    _si_neg_error(p, "et", 4)
    p.red_puerto(4, 1).n("PRINT", 4)
    p.const(1, 0).etiqueta("et_init")
    p.cmpi(1, N).salto("JAE", "et_bucle")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(2, -1).storex(2, 0, 5, 8, SLOTS)
    p.const(2, 0).storex(2, 0, 5, 8, SLOTS + 8)
    p.storex(2, 0, 5, 8, SLOTS + 16)
    p.inc(1).jmp("et_init")
    p.etiqueta("et_bucle")
    _carga_h(p, 2, SERV); _carga_h(p, 3, CORT); p.n("ADD", 2, 3)
    p.cmpi(2, N).salto("JAE", "et_fin")
    _carga_h(p, 2, EPFD)
    p.mov(6, 0).const(7, EV).n("ADD", 6, 7)
    p.const(5, 64).epoll_espera(3, 2, 6, 5)     # listos en r3
    p.const(7, -4).n("CMP", 3, 7).salto("JEQ", "et_bucle")
    p.cmpi(3, 0).salto("JEQ", "et_bucle")
    _si_neg_error(p, "et", 3)
    _guarda_h(p, EVN, 3)
    _carga_h(p, 4, ESPERAS); p.inc(4); _guarda_h(p, ESPERAS, 4)
    _carga_h(p, 4, EVENTOS); p.n("ADD", 4, 3)
    _guarda_h(p, EVENTOS, 4)
    p.const(3, 0); _guarda_h(p, EVI, 3)
    p.etiqueta("et_scan")
    _carga_h(p, 1, EVI); _carga_h(p, 2, EVN)
    p.n("CMP", 1, 2).salto("JAE", "et_bucle")
    p.mov(6, 1).const(7, 12).n("MUL", 6, 7)
    p.loadx(3, 0, 6, 1, EV)                     # eventos bajos
    p.const(7, 0xFFFFFFFF).n("AND", 3, 7)
    _guarda_h(p, EVENTO, 3)
    p.loadx(3, 0, 6, 1, EV + 4)                 # dato u64
    _guarda_h(p, DATO, 3)
    p.cmpi(3, 0).salto("JEQ", "et_acepta")
    p.const(7, 1).n("SUB", 3, 7).mov(1, 3)      # slot en r1
    p.cmpi(1, N).salto("JAE", "et_sig")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.loadx(2, 0, 5, 8, SLOTS)                  # fd en r2
    p.cmpi(2, 0).salto("JL", "et_sig")
    p.loadx(4, 0, 5, 8, SLOTS + 16)
    p.cmpi(4, 0).salto("JNE", "et_drena")
    _carga_h(p, 6, EVENTO)
    p.mov(3, 6).const(7, 25).n("AND", 3, 7)     # IN|ERR|HUP
    p.n("JZ", 3, p.lab("et_sig"))
    # drena lectura hasta -11: un evento ET, muchas lecturas
    p.etiqueta("et_lee")
    p.mov(6, 1).const(7, chunk).n("MUL", 6, 7).n("ADD", 6, 0)
    p.const(7, BUF).n("ADD", 6, 7)
    p.const(4, chunk).red_lee(3, 2, 6, 4)       # n en r3
    p.cmpi(3, 0).salto("JEQ", "et_eof")
    p.const(7, -11).n("CMP", 3, 7).salto("JEQ", "et_sig")
    p.const(7, -4).n("CMP", 3, 7).salto("JEQ", "et_lee")
    p.cmpi(3, 0).salto("JL", "et_corte")
    _carga_h(p, 4, LECTURAS); p.inc(4); _guarda_h(p, LECTURAS, 4)
    p.mov(5, 1).const(7, chunk).n("MUL", 5, 7).n("ADD", 5, 0)
    p.const(7, BUF).n("ADD", 5, 7).const(4, 0)
    p.etiqueta("et_eco").n("CMP", 4, 3).salto("JAE", "et_lee")
    p.mov(6, 5).n("ADD", 6, 4)
    p.mov(7, 3).n("SUB", 7, 4)
    p.red_escribe(6, 2, 6, 7)                   # escritos en r6
    p.const(7, -11).n("CMP", 6, 7).salto("JEQ", "et_pendiente")
    p.const(7, -4).n("CMP", 6, 7).salto("JEQ", "et_eco")
    p.cmpi(6, 0).salto("JL", "et_corte")
    p.cmpi(6, 0).salto("JEQ", "et_pendiente")
    p.n("ADD", 4, 6)
    p.n("PUSH", 3); p.n("PUSH", 4)
    _carga_h(p, 3, TOTAL); p.n("ADD", 3, 6); _guarda_h(p, TOTAL, 3)
    p.n("POP", 4); p.n("POP", 3)
    p.jmp("et_eco")
    p.etiqueta("et_pendiente")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.storex(4, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    _carga_h(p, 3, EPFD)
    p.mov(4, 1).inc(4).const(7, 32).n("SHL", 4, 7)
    p.const(7, OUT_ET).n("ADD", 4, 7)           # EPOLLOUT|ET|dato
    p.epoll_cambia(4, 3, 2, 4); _si_neg_error(p, "et", 4)
    p.jmp("et_sig")
    # con pendiente: drena escritura hasta -11 o completar
    p.etiqueta("et_drena")
    _carga_h(p, 6, EVENTO)
    p.mov(3, 6).const(7, 28).n("AND", 3, 7)     # OUT|ERR|HUP
    p.n("JZ", 3, p.lab("et_sig"))
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.loadx(3, 0, 5, 8, SLOTS + 8)              # desde en r3
    p.loadx(4, 0, 5, 8, SLOTS + 16)             # hasta en r4
    p.mov(5, 1).const(7, chunk).n("MUL", 5, 7).n("ADD", 5, 0)
    p.const(7, BUF).n("ADD", 5, 7)              # buf en r5
    p.etiqueta("et_drena_esc").n("CMP", 3, 4)
    p.salto("JAE", "et_drenado")
    p.mov(6, 5).n("ADD", 6, 3)
    p.mov(7, 4).n("SUB", 7, 3)
    p.red_escribe(6, 2, 6, 7)
    p.const(7, -11).n("CMP", 6, 7).salto("JEQ", "et_drena_guarda")
    p.const(7, -4).n("CMP", 6, 7).salto("JEQ", "et_drena_esc")
    p.cmpi(6, 0).salto("JL", "et_corte")
    p.cmpi(6, 0).salto("JEQ", "et_drena_guarda")
    p.n("ADD", 3, 6)
    p.n("PUSH", 3); p.n("PUSH", 4)
    _carga_h(p, 3, TOTAL); p.n("ADD", 3, 6); _guarda_h(p, TOTAL, 3)
    p.n("POP", 4); p.n("POP", 3)
    p.jmp("et_drena_esc")
    p.etiqueta("et_drena_guarda")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.storex(3, 0, 5, 8, SLOTS + 8)
    p.jmp("et_sig")
    p.etiqueta("et_drenado")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(3, 0).storex(3, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    _carga_h(p, 3, EPFD)
    p.mov(4, 1).inc(4).const(7, 32).n("SHL", 4, 7)
    p.const(7, IN_ET).n("ADD", 4, 7)            # EPOLLIN|ET|dato
    p.epoll_cambia(4, 3, 2, 4); _si_neg_error(p, "et", 4)
    p.jmp("et_sig")
    # listener ET: drena accept hasta -11 en un solo evento
    p.etiqueta("et_acepta")
    _carga_h(p, 2, LISTEN).red_acepta(2, 2)     # conn en r2
    p.const(7, -11).n("CMP", 2, 7).salto("JEQ", "et_sig")
    p.const(7, -4).n("CMP", 2, 7).salto("JEQ", "et_acepta")
    p.const(7, -103).n("CMP", 2, 7).salto("JEQ", "et_acepta")
    _si_neg_error(p, "et", 2)
    _carga_h(p, 3, ACEPT); p.cmpi(3, N)
    p.salto("JB", "et_acepta_ok")
    p.red_cierra(4, 2).jmp("et_acepta")         # exceso: drena
    p.etiqueta("et_acepta_ok")
    p.red_suelta(4, 2); _si_neg_error(p, "et", 4)
    p.const(1, 0).etiqueta("et_busca")
    p.cmpi(1, N).salto("JAE", "et_sin_slot")
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.loadx(3, 0, 5, 8, SLOTS).cmpi(3, 0)
    p.salto("JGE", "et_busca_sig")
    p.storex(2, 0, 5, 8, SLOTS)
    p.const(3, 0).storex(3, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    _carga_h(p, 3, EPFD)
    p.mov(4, 1).inc(4).const(7, 32).n("SHL", 4, 7)
    p.const(7, IN_ET).n("ADD", 4, 7)
    p.epoll_agrega(4, 3, 2, 4); _si_neg_error(p, "et", 4)
    _carga_h(p, 3, ACEPT); p.inc(3); _guarda_h(p, ACEPT, 3)
    _carga_h(p, 3, ACT); p.inc(3); _guarda_h(p, ACT, 3)
    _carga_h(p, 4, MAXI); p.n("CMP", 4, 3)
    p.salto("JAE", "et_acepta")
    _guarda_h(p, MAXI, 3).jmp("et_acepta")
    p.etiqueta("et_busca_sig").inc(1).jmp("et_busca")
    p.etiqueta("et_sin_slot")
    p.red_cierra(4, 2).jmp("et_acepta")
    p.etiqueta("et_eof")
    _carga_h(p, 3, EPFD); p.const(4, 0)
    p.epoll_quita(4, 3, 2, 4)
    p.const(4, 2).red_apaga(4, 2, 4).red_cierra(4, 2)
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(3, -1).storex(3, 0, 5, 8, SLOTS)
    p.const(3, 0).storex(3, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    _carga_h(p, 3, SERV); p.inc(3); _guarda_h(p, SERV, 3)
    _carga_h(p, 3, ACT); p.const(7, 1).n("SUB", 3, 7)
    _guarda_h(p, ACT, 3).jmp("et_sig")
    p.etiqueta("et_corte")
    _carga_h(p, 3, EPFD); p.const(4, 0)
    p.epoll_quita(4, 3, 2, 4)
    p.red_cierra(4, 2)
    p.mov(5, 1).const(7, 2).n("SHL", 5, 7)
    p.const(3, -1).storex(3, 0, 5, 8, SLOTS)
    p.const(3, 0).storex(3, 0, 5, 8, SLOTS + 8)
    p.storex(3, 0, 5, 8, SLOTS + 16)
    _carga_h(p, 3, CORT); p.inc(3); _guarda_h(p, CORT, 3)
    _carga_h(p, 3, ACT); p.const(7, 1).n("SUB", 3, 7)
    _guarda_h(p, ACT, 3).jmp("et_sig")
    p.etiqueta("et_sig")
    _carga_h(p, 1, EVI); p.inc(1); _guarda_h(p, EVI, 1)
    p.jmp("et_scan")
    p.etiqueta("et_fin")
    _carga_h(p, 2, LISTEN); _carga_h(p, 3, EPFD)
    p.const(4, 0).epoll_quita(4, 3, 2, 4)
    p.const(4, 2).red_apaga(4, 2, 4)
    for off in (TOTAL, SERV, CORT, MAXI):
        _carga_h(p, 4, off); p.n("PRINT", 4)
    p.const(4, 1).n("PRINT", 4)                 # obreros: uno
    for off in (ACEPT, ESPERAS, EVENTOS, LECTURAS):
        _carga_h(p, 4, off); p.n("PRINT", 4)
    _carga_h(p, 2, LISTEN).red_cierra(4, 2)
    _carga_h(p, 2, EPFD).red_cierra(4, 2)
    p.salir()
    return _red_error(p, "et", 4)


def bordes_epoll_et():
    # Bordes ET contra si mismo: la prueba que separa flanco
    # de nivel. Con EPOLLET un fd listo no vuelve a avisar sin
    # rafaga nueva: conexion pendiente sin aceptar, datos sin
    # leer y resto parcial dan espera0=0 tras el primer aviso;
    # rafaga nueva y MOD a EPOLLOUT|ET si avisan una vez.
    # Drenado hasta -11 visible. -errno como u64 en PRINT.
    IN_ET = 1 | EPOLLET
    OUT_ET = 4 | EPOLLET
    p = P(); p.llave_red().arena(8192)

    def espera0():
        _carga_h(p, 2, 16)
        p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
        p.const(5, 4).epoll_espera0(4, 2, 6, 5).n("PRINT", 4)

    def espera_evento():
        _carga_h(p, 2, 16)
        p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
        p.const(5, 4).epoll_espera(4, 2, 6, 5).n("PRINT", 4)
        p.const(6, 0).loadx(4, 0, 6, 1, 512)
        p.const(7, 0xFFFFFFFF).n("AND", 4, 7).n("PRINT", 4)
        p.const(6, 0).loadx(4, 0, 6, 1, 516).n("PRINT", 4)

    def manda(datos):
        for i, b in enumerate(datos):
            p.const(3, b).const(5, i)
            p.storex(3, 0, 5, 1, 1024, byte=True)
        _carga_h(p, 2, 24)
        p.mov(6, 0).const(7, 1024).n("ADD", 6, 7)
        p.const(4, len(datos)).red_escribe(4, 2, 6, 4)
        p.n("PRINT", 4)

    def lee(n):
        _carga_h(p, 3, 32)
        p.mov(6, 0).const(7, 2048).n("ADD", 6, 7)
        p.const(4, n).red_lee(4, 3, 6, 4).n("PRINT", 4)

    p.const(4, 0).red_escucha(1, 4)
    _si_neg_error(p, "bet", 1)
    _guarda_h(p, 0, 1)
    p.red_suelta(4, 1); _si_neg_error(p, "bet", 4)
    p.red_puerto(4, 1).n("PRINT", 4); _guarda_h(p, 8, 4)
    p.epoll_crea(2); _si_neg_error(p, "bet", 2)
    p.n("PRINT", 2); _guarda_h(p, 16, 2)        # epfd
    _carga_h(p, 1, 0)
    p.const(4, IN_ET | (777 << 32)).epoll_agrega(4, 2, 1, 4)
    p.n("PRINT", 4)                             # 0
    espera0()                                   # 0 sin clientes
    _carga_h(p, 2, 8).red_conecta(2, 2)
    _si_neg_error(p, "bet", 2)
    p.n("PRINT", 2); _guarda_h(p, 24, 2)        # cliente
    espera_evento()                             # 1, IN, 777
    espera0()                                   # 0 ET: sin aceptar
    _carga_h(p, 1, 0).red_acepta(3, 1)
    _si_neg_error(p, "bet", 3)
    p.n("PRINT", 3); _guarda_h(p, 32, 3)        # servidor
    p.red_suelta(4, 3).n("PRINT", 4)            # 0
    espera0()                                   # 0 drenado accept
    _carga_h(p, 2, 16); _carga_h(p, 3, 32)
    p.const(4, IN_ET | (888 << 32)).epoll_agrega(4, 2, 3, 4)
    p.n("PRINT", 4)                             # 0
    espera0()                                   # 0 sin datos
    manda(b"0123456789")                        # 10
    espera_evento()                             # 1, IN, 888
    espera0()                                   # 0 ET: sin leer
    lee(4)                                      # 4 parcial
    espera0()                                   # 0 ET: resto sin leer
    manda(b"abcde")                             # 5 rafaga nueva
    espera_evento()                             # 1, IN, 888
    lee(64)                                     # 11 todo el resto
    lee(64)                                     # -11 drenado
    espera0()                                   # 0
    _carga_h(p, 2, 16); _carga_h(p, 3, 32)
    p.const(4, OUT_ET | (999 << 32)).epoll_cambia(4, 2, 3, 4)
    p.n("PRINT", 4)                             # 0
    espera_evento()                             # 1, OUT, 999
    espera0()                                   # 0 ET: OUT no repite
    _carga_h(p, 2, 16); _carga_h(p, 3, 32)
    p.const(4, IN_ET | (888 << 32)).epoll_cambia(4, 2, 3, 4)
    p.n("PRINT", 4)                             # 0
    espera0()                                   # 0 sin datos
    _carga_h(p, 2, 24)
    p.const(4, 1).red_apaga(4, 2, 4).n("PRINT", 4)  # 0 EOF
    espera_evento()                             # 1, IN|HUP, 888
    lee(64)                                     # 0 EOF
    _carga_h(p, 2, 16); _carga_h(p, 3, 32); p.const(4, 0)
    p.epoll_quita(4, 2, 3, 4).n("PRINT", 4)     # 0
    _carga_h(p, 2, 16); _carga_h(p, 3, 32); p.const(4, 0)
    p.epoll_quita(4, 2, 3, 4).n("PRINT", 4)     # -2
    _carga_h(p, 2, 24).red_cierra(4, 2).n("PRINT", 4)
    _carga_h(p, 3, 32).red_cierra(4, 3).n("PRINT", 4)
    _carga_h(p, 1, 0)
    p.const(4, 2).red_apaga(4, 1, 4).n("PRINT", 4)
    p.red_cierra(4, 1).n("PRINT", 4)
    _carga_h(p, 2, 16).red_cierra(4, 2).n("PRINT", 4)
    p.salir()
    return _red_error(p, "bet", 4)


def bordes_epoll():
    # Bordes exactos epoll contra si mismo: crea, agrega con
    # dato, duplicado -17, espera0 vacio, evento listen con dato
    # exacto, agrega servidor, EOF evento, cambia, quita, quita
    # ausente -2, fd/epfd malos -9 visibles.
    p = P(); p.llave_red().arena(8192)
    p.const(4, 0).red_escucha(1, 4)
    _si_neg_error(p, "bep", 1)
    _guarda_h(p, 0, 1)
    p.red_puerto(4, 1).n("PRINT", 4); _guarda_h(p, 8, 4)
    p.epoll_crea(2); _si_neg_error(p, "bep", 2)
    p.n("PRINT", 2); _guarda_h(p, 16, 2)        # epfd
    p.const(4, 1 | (777 << 32)).epoll_agrega(4, 2, 1, 4)
    p.n("PRINT", 4)                             # 0
    _carga_h(p, 2, 16); _carga_h(p, 1, 0)
    p.const(4, 1 | (777 << 32)).epoll_agrega(4, 2, 1, 4)
    p.n("PRINT", 4)                             # -17 EEXIST
    _carga_h(p, 2, 16)
    p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
    p.const(5, 4).epoll_espera0(4, 2, 6, 5).n("PRINT", 4)   # 0
    _carga_h(p, 2, 8).red_conecta(2, 2)
    _si_neg_error(p, "bep", 2)
    p.n("PRINT", 2); _guarda_h(p, 24, 2)        # cliente
    _carga_h(p, 2, 16)
    p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
    p.const(5, 4).epoll_espera0(4, 2, 6, 5).n("PRINT", 4)   # 1
    p.const(6, 0).loadx(4, 0, 6, 1, 512)
    p.const(7, 0xFFFFFFFF).n("AND", 4, 7).n("PRINT", 4)      # 1
    p.const(6, 0).loadx(4, 0, 6, 1, 516).n("PRINT", 4)       # 777
    _carga_h(p, 1, 0).red_acepta(3, 1)
    _si_neg_error(p, "bep", 3)
    p.n("PRINT", 3); _guarda_h(p, 32, 3)        # servidor
    _carga_h(p, 2, 16)
    p.const(4, 1 | (888 << 32)).epoll_agrega(4, 2, 3, 4)
    p.n("PRINT", 4)                             # 0
    _carga_h(p, 2, 24)
    p.const(4, 1).red_apaga(4, 2, 4).n("PRINT", 4)           # 0
    _carga_h(p, 2, 16)
    p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
    p.const(5, 4).epoll_espera0(4, 2, 6, 5).n("PRINT", 4)   # 1
    p.const(6, 0).loadx(4, 0, 6, 1, 512)
    p.const(7, 0xFFFFFFFF).n("AND", 4, 7).n("PRINT", 4)      # IN|HUP
    p.const(6, 0).loadx(4, 0, 6, 1, 516).n("PRINT", 4)       # 888
    _carga_h(p, 3, 32)
    p.mov(6, 0).const(7, 1024).n("ADD", 6, 7)
    p.const(4, 16).red_lee(4, 3, 6, 4).n("PRINT", 4)         # EOF 0
    _carga_h(p, 2, 16); _carga_h(p, 3, 32)
    p.const(4, 4 | (999 << 32)).epoll_cambia(4, 2, 3, 4)
    p.n("PRINT", 4)                             # 0
    _carga_h(p, 2, 16); _carga_h(p, 3, 32); p.const(4, 0)
    p.epoll_quita(4, 2, 3, 4).n("PRINT", 4)                  # 0
    _carga_h(p, 2, 16); _carga_h(p, 3, 32); p.const(4, 0)
    p.epoll_quita(4, 2, 3, 4).n("PRINT", 4)                  # -2
    _carga_h(p, 2, 16)
    p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
    p.const(5, 4).epoll_espera0(4, 2, 6, 5).n("PRINT", 4)   # 0
    p.const(2, 9999)
    p.mov(6, 0).const(7, 512).n("ADD", 6, 7)
    p.const(5, 4).epoll_espera0(4, 2, 6, 5).n("PRINT", 4)   # -9
    _carga_h(p, 2, 16); p.const(3, 9999); p.const(4, 1)
    p.epoll_agrega(4, 2, 3, 4).n("PRINT", 4)                 # -9
    _carga_h(p, 2, 24).red_cierra(4, 2).n("PRINT", 4)
    _carga_h(p, 3, 32).red_cierra(4, 3).n("PRINT", 4)
    _carga_h(p, 1, 0)
    p.const(4, 2).red_apaga(4, 1, 4).n("PRINT", 4)
    p.red_cierra(4, 1).n("PRINT", 4)
    _carga_h(p, 2, 16).red_cierra(4, 2).n("PRINT", 4)
    p.salir()
    return _red_error(p, "bep", 4)


def bordes_tiempo():
    # Bordes exactos timers v23: AHORA monotonico crece tras
    # DUERME, timerfd periodico acumula expiraciones, LEE sin
    # vencer -11, desarmar con 0, -errno visible en fd malo y
    # centinelas intactos tras TIEMPO. Imprime relaciones, no
    # relojes absolutos.
    p = P(); p.llave_tiempo().arena(4096)
    p.const(1, 111).const(5, 555).const(6, 666)
    p.tiempo_ahora(2); _guarda_h(p, 0, 2)       # [0]=t0
    p.const(4, 60).tiempo_duerme(4, 4).n("PRINT", 4)   # 0
    p.tiempo_ahora(2); _carga_h(p, 3, 0); p.n("SUB", 2, 3)
    p.n("PRINT", 2)                             # delta >= 60
    p.n("PRINT", 1).n("PRINT", 5).n("PRINT", 6)  # centinelas
    p.tiempo_crea(2); p.n("PRINT", 2)           # fd > 0
    _guarda_h(p, 8, 2)                          # [8]=timer
    p.const(4, 30).tiempo_arma(4, 2, 4).n("PRINT", 4)   # 0
    _carga_h(p, 2, 8).tiempo_lee(4, 2).n("PRINT", 4)    # -11
    p.const(4, 95).tiempo_duerme(4, 4)
    _carga_h(p, 2, 8).tiempo_lee(4, 2).n("PRINT", 4)    # >= 3
    _carga_h(p, 2, 8).tiempo_lee(4, 2).n("PRINT", 4)    # -11
    _carga_h(p, 2, 8)
    p.const(4, 0).tiempo_arma(4, 2, 4).n("PRINT", 4)    # desarma 0
    p.const(4, 70).tiempo_duerme(4, 4)
    _carga_h(p, 2, 8).tiempo_lee(4, 2).n("PRINT", 4)    # -11
    _carga_h(p, 2, 8).tiempo_cierra(4, 2).n("PRINT", 4)  # 0
    p.const(2, 9999).tiempo_lee(4, 2).n("PRINT", 4)     # -9
    p.const(2, 9999).const(4, 10).tiempo_arma(4, 2, 4)
    p.n("PRINT", 4)                             # -9
    p.const(4, 0).tiempo_duerme(4, 4).n("PRINT", 4)     # 0
    p.tiempo_ahora(2); _carga_h(p, 3, 0); p.n("SUB", 2, 3)
    p.n("PRINT", 2)                             # total >= 225
    p.salir()
    return p


def _texto_arena(p, off, datos):
    # Escribe datos + NUL en arena[off:] en trozos de 8 B.
    # Pisa r2, r6, r7. La ruta vive en el grafo como bytes,
    # no como texto humano que el compilador parsee.
    if isinstance(datos, str):
        datos = datos.encode()
    datos = datos + b"\0"
    for i in range(0, len(datos), 8):
        trozo = datos[i:i + 8]
        valor = int.from_bytes(trozo.ljust(8, b"\0"), "little")
        p.const(2, valor).const(6, 0).storex(2, 0, 6, 1, off + i)
    return p


def _ptr_arena(p, dst, off):
    # dst = arena + off; pisa r7.
    return p.mov(dst, 0).const(7, off).n("ADD", dst, 7)


def bordes_archivo():
    # Bordes exactos archivo v26: todas las sub-ops, parcial
    # por posicion (lee_en/escribe_en no mueven el fd),
    # agregar, truncar, sincronizar, tamano, buscar desde
    # inicio/actual/fin, EOF, -errno visible y confinamiento
    # de ruta: absoluta, ".." en cualquier componente y
    # symlink que sale del cwd dan -18 sin tocar nada.
    # Corre en un cwd de prueba: crea bordes-archivo.tmp y
    # espera el symlink bordes-fuera-link -> fuera del cwd.
    RUTA, BUF, BUF2 = 256, 4096, 8192
    p = P(); p.llave_archivo_leer().llave_archivo_escribir()
    p.arena(16384)
    _texto_arena(p, RUTA, "bordes-archivo.tmp")
    _texto_arena(p, BUF, "0123456789")
    p.const(1, 111).const(5, 555).const(6, 666)
    _ptr_arena(p, 2, RUTA); p.archivo_abre_escribir(4, 2)
    p.n("PRINT", 4)                             # fd > 0
    _guarda_h(p, 0, 4)
    p.n("PRINT", 1).n("PRINT", 5).n("PRINT", 6)  # centinelas
    _carga_h(p, 2, 0); _ptr_arena(p, 3, BUF); p.const(6, 10)
    p.archivo_escribe(4, 2, 3, 6).n("PRINT", 4)  # 10
    _carga_h(p, 2, 0); p.archivo_sincroniza(4, 2).n("PRINT", 4)
    _carga_h(p, 2, 0); p.archivo_tamano(4, 2).n("PRINT", 4)  # 10
    _carga_h(p, 2, 0); p.const(3, 0); p.const(6, 0)
    p.archivo_busca(4, 2, 3, 6).n("PRINT", 4)   # 0
    _carga_h(p, 2, 0); _ptr_arena(p, 3, BUF2); p.const(6, 4)
    p.archivo_lee(4, 2, 3, 6).n("PRINT", 4)     # 4 (fd escribir
    # tambien lee? no: O_WRONLY, esto da -9; ver abajo)
    _carga_h(p, 2, 0); _ptr_arena(p, 3, BUF2)
    p.const(6, 10); p.const(5, 8)
    p.archivo_lee_en(4, 2, 3, 6, 5).n("PRINT", 4)  # -9 O_WRONLY
    _texto_arena(p, BUF, "ABC")
    _carga_h(p, 2, 0); _ptr_arena(p, 3, BUF)
    p.const(6, 3); p.const(5, 2)
    p.archivo_escribe_en(4, 2, 3, 6, 5).n("PRINT", 4)  # 3
    _carga_h(p, 2, 0); p.const(3, 0); p.const(6, 1)
    p.archivo_busca(4, 2, 3, 6).n("PRINT", 4)   # pos actual 10
    _carga_h(p, 2, 0); p.const(6, 8)
    p.archivo_trunca(4, 2, 6).n("PRINT", 4)     # 0
    _carga_h(p, 2, 0); p.archivo_tamano(4, 2).n("PRINT", 4)  # 8
    _carga_h(p, 2, 0); p.archivo_cierra(4, 2).n("PRINT", 4)
    _carga_h(p, 2, 0); p.archivo_cierra(4, 2).n("PRINT", 4)  # -9
    _ptr_arena(p, 2, RUTA); p.archivo_abre_agregar(4, 2)
    p.n("PRINT", 4); _guarda_h(p, 0, 4)         # fd > 0
    _texto_arena(p, BUF, "XYZ")
    _carga_h(p, 2, 0); _ptr_arena(p, 3, BUF); p.const(6, 3)
    p.archivo_escribe(4, 2, 3, 6).n("PRINT", 4)  # 3 al final
    _carga_h(p, 2, 0); p.archivo_tamano(4, 2).n("PRINT", 4)  # 11
    _carga_h(p, 2, 0); p.archivo_cierra(4, 2).n("PRINT", 4)
    _ptr_arena(p, 2, RUTA); p.archivo_abre_leer(4, 2)
    p.n("PRINT", 4); _guarda_h(p, 0, 4)         # fd > 0
    _carga_h(p, 2, 0); p.archivo_tamano(4, 2).n("PRINT", 4)  # 11
    _carga_h(p, 2, 0); _ptr_arena(p, 3, BUF2); p.const(6, 11)
    p.archivo_lee(4, 2, 3, 6).n("PRINT", 4)     # 11
    # suma de los 11 bytes leidos, desenrollada
    p.const(4, 0)
    for i in range(11):
        p.const(6, 0).loadx(3, 0, 6, 1, BUF2 + i, byte=True)
        p.n("ADD", 4, 3)
    p.n("PRINT", 4)                             # 724
    _carga_h(p, 2, 0); _ptr_arena(p, 3, BUF2); p.const(6, 4)
    p.archivo_lee(4, 2, 3, 6).n("PRINT", 4)     # EOF 0
    _carga_h(p, 2, 0); p.const(3, -3); p.const(6, 2)
    p.archivo_busca(4, 2, 3, 6).n("PRINT", 4)   # 8 desde fin
    _carga_h(p, 2, 0); _ptr_arena(p, 3, BUF2); p.const(6, 3)
    p.archivo_lee(4, 2, 3, 6).n("PRINT", 4)     # 3
    p.const(4, 0)
    for i in range(3):
        p.const(6, 0).loadx(3, 0, 6, 1, BUF2 + i, byte=True)
        p.n("ADD", 4, 3)
    p.n("PRINT", 4)                             # 267 XYZ
    _carga_h(p, 2, 0); _ptr_arena(p, 3, BUF); p.const(6, 3)
    p.archivo_escribe(4, 2, 3, 6).n("PRINT", 4)  # -9 O_RDONLY
    _carga_h(p, 2, 0); _ptr_arena(p, 3, BUF2)
    p.const(6, 4); p.const(5, 1)
    p.archivo_lee_en(4, 2, 3, 6, 5).n("PRINT", 4)  # 4 en pos 1
    p.const(4, 0)
    for i in range(4):
        p.const(6, 0).loadx(3, 0, 6, 1, BUF2 + i, byte=True)
        p.n("ADD", 4, 3)
    p.n("PRINT", 4)                             # 1ABC = 49+65+66+67
    _carga_h(p, 2, 0); p.const(3, 0); p.const(6, 1)
    p.archivo_busca(4, 2, 3, 6).n("PRINT", 4)   # sigue en 11
    _carga_h(p, 2, 0); p.archivo_cierra(4, 2).n("PRINT", 4)
    # confinamiento y errores de ruta
    for ruta in ("/etc/passwd", "../fuera", "a/../../x", "",
                 "no-existe-xyz.tmp", "bordes-fuera-link",
                 "sub/../bordes-archivo.tmp"):
        _texto_arena(p, RUTA, ruta)
        _ptr_arena(p, 2, RUTA); p.archivo_abre_leer(4, 2)
        p.n("PRINT", 4)
    p.const(2, 0); p.archivo_abre_leer(4, 2).n("PRINT", 4)  # -14
    _texto_arena(p, RUTA, "../fuera")
    _ptr_arena(p, 2, RUTA); p.archivo_abre_escribir(4, 2)
    p.n("PRINT", 4)                             # -18, no crea
    _texto_arena(p, RUTA, "./bordes-archivo.tmp")
    _ptr_arena(p, 2, RUTA); p.archivo_abre_leer(4, 2)
    p.n("PRINT", 4); _guarda_h(p, 0, 4)         # fd > 0, ./ vale
    _carga_h(p, 2, 0); p.archivo_cierra(4, 2).n("PRINT", 4)
    # fd malo en todas las sub-ops de fd
    p.const(2, 9999); _ptr_arena(p, 3, BUF); p.const(6, 4)
    p.archivo_lee(4, 2, 3, 6).n("PRINT", 4)     # -9
    p.const(2, 9999); _ptr_arena(p, 3, BUF); p.const(6, 4)
    p.archivo_escribe(4, 2, 3, 6).n("PRINT", 4)
    p.const(2, 9999); p.archivo_cierra(4, 2).n("PRINT", 4)
    p.const(2, 9999); p.archivo_tamano(4, 2).n("PRINT", 4)
    p.const(2, 9999); p.const(3, 0); p.const(6, 0)
    p.archivo_busca(4, 2, 3, 6).n("PRINT", 4)
    p.const(2, 9999); p.archivo_sincroniza(4, 2).n("PRINT", 4)
    p.const(2, 9999); p.const(6, 0)
    p.archivo_trunca(4, 2, 6).n("PRINT", 4)
    p.const(2, 9999); _ptr_arena(p, 3, BUF)
    p.const(6, 4); p.const(5, 0)
    p.archivo_lee_en(4, 2, 3, 6, 5).n("PRINT", 4)
    p.const(2, 9999); _ptr_arena(p, 3, BUF)
    p.const(6, 4); p.const(5, 0)
    p.archivo_escribe_en(4, 2, 3, 6, 5).n("PRINT", 4)
    # ruta mas larga que 4096: -36 sin leer de mas
    p.const(2, 0)
    p.etiqueta("larga").cmpi(2, 5000).salto("JAE", "larga_fin")
    p.const(3, 97).storex(3, 0, 2, 1, BUF, byte=True)
    p.inc(2).jmp("larga")
    p.etiqueta("larga_fin").const(3, 0)
    p.const(6, 0).storex(3, 0, 6, 1, BUF + 5000, byte=True)
    _ptr_arena(p, 2, BUF); p.archivo_abre_leer(4, 2)
    p.n("PRINT", 4)                             # -36
    p.salir()
    return p


def archivo_copia(origen="archivo-entrada.tmp",
                  destino="archivo-salida.tmp", chunk=65536):
    # Copia un archivo por nombre a otro, confinado al cwd,
    # completando lecturas/escrituras parciales en signos.
    # Imprime el total copiado. Error: imprime -errno, sale 1.
    assert 0 < chunk <= 1048576
    RUTA_O, RUTA_D, BUF = 256, 512, 4096
    FD_O, FD_D, TOTAL, N, HECHO = 0, 8, 16, 24, 32
    p = P(); p.llave_archivo_leer().llave_archivo_escribir()
    p.arena(BUF + chunk + 4096)
    _texto_arena(p, RUTA_O, origen)
    _texto_arena(p, RUTA_D, destino)
    _ptr_arena(p, 2, RUTA_O); p.archivo_abre_leer(4, 2)
    _si_neg_error(p, "cop", 4); _guarda_h(p, FD_O, 4)
    _ptr_arena(p, 2, RUTA_D); p.archivo_abre_escribir(4, 2)
    _si_neg_error(p, "cop", 4); _guarda_h(p, FD_D, 4)
    p.const(4, 0); _guarda_h(p, TOTAL, 4)
    p.etiqueta("cop_lee")
    _carga_h(p, 2, FD_O); _ptr_arena(p, 3, BUF)
    p.const(6, chunk); p.archivo_lee(4, 2, 3, 6)
    _si_neg_error(p, "cop", 4)
    p.cmpi(4, 0).salto("JEQ", "cop_fin")
    _guarda_h(p, N, 4)
    p.const(4, 0); _guarda_h(p, HECHO, 4)
    p.etiqueta("cop_escribe")
    _carga_h(p, 4, HECHO); _carga_h(p, 5, N)
    p.n("CMP", 4, 5).salto("JAE", "cop_sumado")
    _carga_h(p, 2, FD_D); _ptr_arena(p, 3, BUF)
    _carga_h(p, 4, HECHO); p.n("ADD", 3, 4)
    _carga_h(p, 6, N); p.n("SUB", 6, 4)
    p.archivo_escribe(4, 2, 3, 6)
    _si_neg_error(p, "cop", 4)
    _carga_h(p, 5, HECHO); p.n("ADD", 5, 4); _guarda_h(p, HECHO, 5)
    p.jmp("cop_escribe")
    p.etiqueta("cop_sumado")
    _carga_h(p, 4, TOTAL); _carga_h(p, 5, N)
    p.n("ADD", 4, 5); _guarda_h(p, TOTAL, 4)
    p.jmp("cop_lee")
    p.etiqueta("cop_fin")
    _carga_h(p, 2, FD_D); p.archivo_sincroniza(4, 2)
    _si_neg_error(p, "cop", 4)
    _carga_h(p, 2, FD_O); p.archivo_cierra(4, 2)
    _carga_h(p, 2, FD_D); p.archivo_cierra(4, 2)
    _carga_h(p, 4, TOTAL); p.n("PRINT", 4)
    p.salir()
    return _red_error(p, "cop", 4)


def externa(ip="127.0.0.1", puerto=18080,
            caducidad=4102444800, id_llave=80):
    # Red externa v80 (sin TLS): conecta solo al destino
    # clavado en la llave, manda un qword, lee el eco y
    # imprime resultado, bytes ida/vuelta y el recibo
    # (destino, caducidad|id, huella, resultado, instante,
    # FNV). El destino de catalogo es 127.0.0.1:18080 de
    # simulacion local; otro destino = otra llave y otra
    # huella, recompilar. Sin lista void-externa.revoca
    # en el cwd devuelve -1003 y no conecta.
    p = P(); p.llave_externa(ip, puerto, caducidad, id_llave)
    p.arena(8192)
    p.mov(6, 0)                                # buf recibo
    p.externa_conecta(1, 6).n("PRINT", 1)      # fd o codigo
    p.cmpi(1, 0).salto("JL", "ext_recibo")
    p.const(7, 0).storex(1, 0, 7, 8, 512)      # guarda fd
    p.const(2, 0x64696f76)                     # "void" LE
    p.const(7, 0).storex(2, 0, 7, 8, 1024)
    p.mov(6, 0).const(7, 1024).n("ADD", 6, 7)
    p.const(7, 0).loadx(1, 0, 7, 8, 512)
    p.const(7, 4).externa_escribe(2, 1, 6, 7).n("PRINT", 2)
    p.mov(6, 0).const(7, 2048).n("ADD", 6, 7)
    p.const(7, 0).loadx(1, 0, 7, 8, 512)
    p.const(7, 4).externa_lee(2, 1, 6, 7).n("PRINT", 2)
    p.const(7, 0).loadx(2, 0, 7, 8, 2048).n("PRINT", 2)
    p.const(7, 0).loadx(1, 0, 7, 8, 512)
    p.externa_cierra(2, 1).n("PRINT", 2)
    p.etiqueta("ext_recibo")
    for off in (8, 16, 24, 32, 40, 56):
        p.const(7, 0).loadx(2, 0, 7, 8, off).n("PRINT", 2)
    p.salir()
    return p


def externa6(ip="::1", puerto=18081,
             caducidad=4102444800, id_llave=90):
    # Red externa IPv6 v90 (sin TLS): como externa
    # v80 pero destino IPv6 clavado en dos nodos de
    # llave y recibo VOIDEXT2 de 96 B. Catalogo
    # ::1:18081 de simulacion local; otro destino =
    # otra llave y otra huella, recompilar. Imprime
    # fd/codigo, bytes ida/vuelta, eco y recibo
    # (hi, lo, meta_a, meta_b, huella, resultado,
    # instante, FNV). Sin lista de revocacion en el
    # cwd devuelve -1003 y no conecta.
    p = P(); p.llave_externa6(ip, puerto, caducidad,
                              id_llave)
    p.arena(8192)
    p.mov(6, 0)                                # buf recibo
    p.externa6_conecta(1, 6).n("PRINT", 1)
    p.cmpi(1, 0).salto("JL", "ext6_recibo")
    p.const(7, 0).storex(1, 0, 7, 8, 512)
    p.const(2, 0x64696f76)                     # "void" LE
    p.const(7, 0).storex(2, 0, 7, 8, 1024)
    p.mov(6, 0).const(7, 1024).n("ADD", 6, 7)
    p.const(7, 0).loadx(1, 0, 7, 8, 512)
    p.const(7, 4).externa6_escribe(2, 1, 6, 7).n("PRINT", 2)
    p.mov(6, 0).const(7, 2048).n("ADD", 6, 7)
    p.const(7, 0).loadx(1, 0, 7, 8, 512)
    p.const(7, 4).externa6_lee(2, 1, 6, 7).n("PRINT", 2)
    p.const(7, 0).loadx(2, 0, 7, 8, 2048).n("PRINT", 2)
    p.const(7, 0).loadx(1, 0, 7, 8, 512)
    p.externa6_cierra(2, 1).n("PRINT", 2)
    p.etiqueta("ext6_recibo")
    for off in (8, 16, 24, 32, 40, 48, 56, 88):
        p.const(7, 0).loadx(2, 0, 7, 8, off).n("PRINT", 2)
    p.salir()
    return p


PROGRAMAS_EXTERNA = {
    "externa": externa,
    "externa6": externa6,
}


PROGRAMAS_ARCHIVO = {
    "bordes-archivo": bordes_archivo,
    "archivo-copia": archivo_copia,
}


PROGRAMAS_RED6 = {
    "red6-servidor": red6_servidor,
}

PROGRAMAS_RED = {
    "red-servidor": red_servidor,
    "red-sistema": red_sistema,
    "bordes-red": bordes_red,
}

PROGRAMAS_RED_POOL = {
    "red-pool": red_pool,
}

PROGRAMAS_RED_EVENTO = {
    "red-evento": red_evento,
    "bordes-evento": bordes_evento,
}

PROGRAMAS_RED_EPOLL = {
    "red-epoll": red_epoll,
    "bordes-epoll": bordes_epoll,
}

PROGRAMAS_RED_EPOLL_ET = {
    "red-epoll-et": red_epoll_et,
    "bordes-epoll-et": bordes_epoll_et,
}

def reloj_pared():
    # v138: imprime segundos unix de pared dos
    # veces; la segunda no baja (salvo salto del
    # reloj del sistema entre lecturas). Sin
    # llave tiempo no compila, como AHORA.
    p = P(); p.llave_tiempo()
    p.tiempo_pared(1).n("PRINT", 1)
    p.tiempo_pared(2).n("PRINT", 2)
    p.salir()
    return p


PROGRAMAS_TIEMPO = {
    "reloj-pared": reloj_pared,
    "bordes-tiempo": bordes_tiempo,
    "red-timer": lambda: red_epoll(clientes=8, timer_ms=50),
}

PROGRAMAS_POOL = {
    "canal-mpmc": canal_mpmc,
    "pool": pool,
    "lanza-tareas": lanza_tareas,
}

PROGRAMAS_LOTE = {
    "pool-lote": pool_lote,
    "pool-lote-ancho": lambda: pool_lote(ancho=True),
}


PROGRAMAS_ANCHO = {
    "bordes-ancho": bordes_ancho,
    "suma-ancha": suma_ancha,
    "matriz-ancha": matriz_ancha,
    "suma-ancha-par": suma_ancha_par,
}


PROGRAMAS_HILO = {
    "bordes-hilo": bordes_hilo,
    "canal": canal,
    "contador-par": contador_par,
    "suma-par": suma_par,
    "suma-vec-par": suma_vec_par,
}


PROGRAMAS_SIMD = {
    "bordes-vec": bordes_vec,
    "suma-vec": suma_vec,
    "matriz-vec": matriz_vec,
}


PROGRAMAS = {
    "bordes-x": bordes,
    "suma-x": lambda: suma(True),
    "suma-vieja": lambda: suma(False),
    "ordena": ordena,
    "hash": hash_tabla,
    "matriz": matriz,
}

if __name__ == "__main__":
    destino = os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "ejemplos")
    for nombre, hacer in PROGRAMAS.items():
        prog = hacer()
        open(os.path.join(destino, nombre + ".signos"), "w",
             encoding="utf-8").write(prog.signos() + "\n")
        print(nombre, len(prog.nodes) + 1, "nodos")
