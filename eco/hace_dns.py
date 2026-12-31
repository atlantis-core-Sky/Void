#!/usr/bin/env python3
# void v87 DNS con llave sobre EXTERNA, sin op
# nuevo: eco/dns-cliente resuelve un nombre
# clavado en los signos (example.com, qtype A,
# qclass IN) contra un resolver clavado en la
# llave EXTERNA=75 (127.0.0.1:18053, caducidad e
# id 87, recibo VOIDEXT1 y lista de revocacion
# como v80). DNS sobre TCP con prefijo de largo
# de 2 B (RFC 1035 4.2.2): sin UDP, porque
# EXTERNA es TCP y no se inventa op nuevo.
# El TXID sale fresco de AZAR=76 con llave azar
# 77 separada (getrandom del kernel, 2 B en
# bucle hasta llenar): sin llave azar o sin
# llave externa no compila, y SIN_AZAR o
# SIN_DISCO lo prohiben (EXTERNA lee la lista de
# revocacion). Sin disco propio: nada de
# READFILE ni llave disco.leer, sin argv.
#
# Validacion en signos antes de imprimir nada:
# TXID exacto, QR=1, rcode=0, qdcount=1, eco de
# la pregunta byte a byte contra la enviada,
# ancount>=1 y parseo de cada respuesta con
# compresion segura: un puntero solo vale si su
# destino es menor que el offset donde vive el
# puntero y dentro del mensaje recibido, asi
# cada salto baja y no hay bucles; largos de
# etiqueta, cabecera RR y rdata acotados al
# mensaje recibido. Solo cuentan A/IN/rdlen 4;
# el resto se salta validando su largo.
#
# v188: medido que una respuesta con qname
# ajeno (evil.com), TC=1, bit Z reservado u
# opcode != 0 se aceptaba igual. Ahora flags
# con opcode/TC/Z salen 3003, el nombre de
# cada RR contado (A/AAAA IN) debe calzar el
# qname clavado sin importar mayusculas
# (compresion parcial incluida; CNAME no se
# sigue: un A con nombre del destino CNAME
# sale 3002, fail-closed) y A/IN con
# rdlen != 4 es malformado 3003 como AAAA.
# TTL no se usa ni se imprime (sin cache):
# v196 solo cordura RFC 2181 en RR contado,
# TTL > 2147483647 es malformado 3003 y
# 0..2147483647 vale. NS/AR y basura tras
# la seccion de respuestas se ignoran.
#
# v196 rebinding: una respuesta contada con
# IP no global unicast veta la respuesta
# entera con 3006 (privada, loopback,
# link-local/metadata, CGNAT, documentacion,
# multicast, reservada; AAAA fuera de
# 2000::/3 o en rangos especiales dentro).
# Mixta publica+privada tambien veta: no se
# suelta la privada en silencio. Lo saltado
# por tipo/clase no se filtra porque no
# llega al consumidor. v199 plazo externa:
# connect poll 1500 ms y SO_RCV/SNDTIMEO
# 1.5 s por operacion en la plantilla
# EXTERNA; resolver lento da 0 11 (EAGAIN)
# en ~1.5 s, no cuelga. Goteo que resetea
# cada read puede pasar el total: residual.
#
# Salida PRINT: exito "1 <n> <ip_u32...>" con
# ip = octeto1<<24|octeto2<<16|octeto3<<8|octeto4
# y exit 0. Error "0 <codigo>" exit 9: 1001
# caducada / 1002 revocada / 1003 sin lista de
# EXTERNA (negados tal cual, igual que -errno de
# EXTERNA/AZAR), 3001 TXID o QR, 3002 pregunta
# (qdcount o eco distinto), 3003 parseo o
# truncado, 3004 sin registros A, 3005 rcode.
#
# Alcance honesto: TCP no UDP, sin DNSSEC ni
# DoT/DoH (la respuesta va en claro y se confia
# en el resolver clavado + TXID + eco exacto),
# un solo nombre y un solo resolver clavados en
# el grafo (otro = otra llave y recompilar),
# solo A, no AAAA ni CNAME seguido, respuesta
# hasta 16384 B. Sin emojis.
#
# v88: eco/dns-aaaa, el mismo cliente con
# qtype AAAA (28) y llave EXTERNA id 88 al
# mismo resolver clavado 127.0.0.1:18053, sin
# op nuevo y sin tocar los signos de v87
# (construye() por defecto emite byte a byte lo
# mismo). Solo cuentan AAAA/IN; un AAAA/IN con
# rdlen != 16 es respuesta malformada y sale
# 3003, no se salta en silencio. El resto de
# tipos/clases se salta validando su largo,
# como en v87. Salida exito "1 <n> <hi> <lo>
# ..." con hi = primeros 8 B big-endian y lo =
# ultimos 8 B big-endian por direccion: la
# IPv6 exacta es (hi<<64)|lo, sin perdida ni
# compresion de texto que reinterpretar. Sin
# AAAA sale 3004. Maximo 512 direcciones.
import os, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc
from hace_todo import P

PUERTO_CATALOGO = 18053
ID_LLAVE = 87
ID_LLAVE_AAAA = 88
CADUCIDAD = 4102444800          # 2100-01-01 UTC
NOMBRE = b"\x07example\x03com\x00"
# Pregunta: nombre + qtype A + qclass IN.
PREGUNTA = NOMBRE + b"\x00\x01\x00\x01"
# Pregunta AAAA: qtype 28, qclass IN.
PREGUNTA_AAAA = NOMBRE + b"\x00\x1c\x00\x01"
LARGO_MSG = 12 + len(PREGUNTA)  # cabecera + pregunta
RESP_MAX = 16384
IPS_MAX = 1024
AAAA_MAX = 512

ERR_TXID = 3001
ERR_PREGUNTA = 3002
ERR_PARSEO = 3003
ERR_SIN_A = 3004
ERR_RCODE = 3005
ERR_REBINDING = 3006

# Arena: slots u64 0..511, recibo EXTERNA en 512,
# azar en 640, prefijo de respuesta en 768,
# consulta (prefijo + mensaje) en 1024,
# respuesta en 2048..18432, ips u64 en 18432.
RECIBO_B = 512
AZAR_B = 640
LEN_B = 768
QUERY_B = 1024
RESP_B = 2048
IPS_B = RESP_B + RESP_MAX
ARENA_TAM = 32768
assert IPS_B + IPS_MAX * 8 <= ARENA_TAM

(FD, CODIGO, TXID, RESP_LEN, POS, ANCOUNT,
 QDCOUNT, FLAGS, N_A, I, BA, BB, IDX, CUR,
 NAME_END, SALTOS, RRTYPE, RRCLASS, RDLEN,
 RDATA, IPV, TMP, TMP2, ENV_HECHO, LEE_OFF,
 LEE_LEN, LEE_HECHO, AZAR_HECHO,
 EXP_IDX, NOMBRE_OK, CMP_I, CMP_IDX,
 ESP_B, TTL) = range(34)


class Q(P):
    # hace_todo.P + estado en slots de arena:
    # r0 base de la arena, r6 cero siempre.
    def ld(self, r, slot):
        return self.n("LOAD64X", r,
                      voidc.pack_x(0, 6, 1, slot * 8))

    def st(self, r, slot):
        return self.n("STORE64X", r,
                      voidc.pack_x(0, 6, 1, slot * 8))

    def pon(self, slot, v):
        return self.const(7, v).st(7, slot)

    def copia_slot(self, dst, src):
        return self.ld(1, src).st(1, dst)

    def inc_slot(self, slot):
        self.ld(1, slot).const(7, 1).n("ADD", 1, 7)
        return self.st(1, slot)

    def byte_en(self, off, idx_slot, dst_slot):
        self.ld(7, idx_slot)
        self.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, off))
        return self.st(1, dst_slot)

    def pon_byte_en(self, off, idx_slot, val_slot):
        self.ld(7, idx_slot).ld(1, val_slot)
        return self.n("STORE8X", 1,
                      voidc.pack_x(0, 7, 1, off))

    def cmp_const(self, slot, v):
        return self.ld(1, slot).const(7, v).n("CMP", 1, 7)

    def cmp_slot(self, a, b):
        return self.ld(1, a).ld(2, b).n("CMP", 1, 2)


def falla(p, codigo):
    # CODIGO siempre negativo: la salida imprime
    # el positivo. Igual pa' -errno propagado.
    p.pon(CODIGO, -codigo).jmp("dns_error")
    return p


def pon_bytes(p, off, datos):
    for i, b in enumerate(datos):
        p.const(1, b)
        p.n("STORE8X", 1, voidc.pack_x(0, 6, 1, off + i))
    return p


def u16be(p, off, pos_slot, dst_slot):
    # dst = u16be en arena[off+pos]; pos se preserva,
    # TMP/TMP2 de scratch.
    p.byte_en(off, pos_slot, dst_slot)
    p.ld(1, dst_slot).const(7, 8).n("SHL", 1, 7)
    p.st(1, dst_slot)
    p.ld(1, pos_slot).const(7, 1).n("ADD", 1, 7)
    p.st(1, TMP)
    p.byte_en(off, TMP, TMP2)
    p.ld(1, dst_slot).ld(2, TMP2).n("OR", 1, 2)
    return p.st(1, dst_slot)


def u16be_en(p, off, pos_slot, mas, dst_slot):
    p.ld(1, pos_slot).const(7, mas).n("ADD", 1, 7)
    p.st(1, TMP2)
    # u16be usa TMP/TMP2: la posicion va en IDX.
    p.copia_slot(IDX, TMP2)
    return u16be(p, off, IDX, dst_slot)


def ttl_en(p):
    # TTL = u32be en RESP_B+POS+4. POS se
    # preserva; IDX/BA de scratch.
    p.pon(TTL, 0)
    for k in range(4):
        p.ld(1, POS).const(7, 4 + k).n("ADD", 1, 7)
        p.st(1, IDX)
        p.byte_en(RESP_B, IDX, BA)
        p.ld(1, TTL).const(7, 8).n("SHL", 1, 7)
        p.ld(2, BA).n("OR", 1, 2).st(1, TTL)
    return p


def exige_ttl_sano(p):
    # RR contado: TTL con bit alto es
    # malformado (RFC 2181), 3003.
    p.cmp_const(TTL, 2147483648)
    return p.salto("JAE", "falla_parseo")


def _veta_mascara(p, slot, mascara, base):
    # Si (slot & mascara) == base, rebinding.
    p.ld(1, slot).const(7, mascara).n("AND", 1, 7)
    p.st(1, TMP)
    p.cmp_const(TMP, base)
    return p.salto("JEQ", "falla_rebinding")


# Rangos IPv4 no globales unicast (mascara,
# base) sobre el u32 big-endian en IPV.
_RANGOS_V4 = (
    (0xFF000000, 0x00000000),   # 0.0.0.0/8
    (0xFF000000, 0x0A000000),   # 10.0.0.0/8
    (0xFFC00000, 0x64400000),   # 100.64.0.0/10
    (0xFF000000, 0x7F000000),   # 127.0.0.0/8
    (0xFFFF0000, 0xA9FE0000),   # 169.254.0.0/16
    (0xFFF00000, 0xAC100000),   # 172.16.0.0/12
    (0xFFFFFF00, 0xC0000000),   # 192.0.0.0/24
    (0xFFFFFF00, 0xC0000200),   # 192.0.2.0/24
    (0xFFFFFF00, 0xC0586300),   # 192.88.99.0/24
    (0xFFFF0000, 0xC0A80000),   # 192.168.0.0/16
    (0xFFFE0000, 0xC6120000),   # 198.18.0.0/15
    (0xFFFFFF00, 0xC6336400),   # 198.51.100.0/24
    (0xFFFFFF00, 0xCB007100),   # 203.0.113.0/24
    (0xF0000000, 0xE0000000),   # 224.0.0.0/4
    (0xF0000000, 0xF0000000),   # 240.0.0.0/4
)

# Rangos IPv6 especiales dentro de 2000::/3
# (mascara, base) sobre hi (primeros 8 B).
_RANGOS_V6 = (
    (0xFFFFFFFF00000000, 0x20010DB800000000),
    (0xFFFFF00000000000, 0x3FFF000000000000),
    (0xFFFFFE0000000000, 0x2001000000000000),
    (0xFFFF000000000000, 0x2002000000000000),
    (0xFFFFFFFFFFFF0000, 0x2620004F80000000),
)


def exige_global_v4(p):
    for mascara, base in _RANGOS_V4:
        _veta_mascara(p, IPV, mascara, base)
    return p


def exige_global_v6_hi(p):
    # Allowlist 2000::/3 y luego especiales.
    p.ld(1, IPV)
    p.const(7, 0xE000000000000000).n("AND", 1, 7)
    p.st(1, TMP)
    p.cmp_const(TMP, 0x2000000000000000)
    p.salto("JNE", "falla_rebinding")
    for mascara, base in _RANGOS_V6:
        _veta_mascara(p, IPV, mascara, base)
    return p


def construye(puerto=PUERTO_CATALOGO, ip="127.0.0.1",
              caducidad=CADUCIDAD, id_llave=ID_LLAVE,
              llaves=None, aaaa=False):
    pregunta = PREGUNTA_AAAA if aaaa else PREGUNTA
    if llaves is None:
        llaves = ["LLAVE_AZAR", "LLAVE_EXTERNA"]
    p = Q()
    for d in llaves:
        if d == "LLAVE_EXTERNA":
            a, b = voidc.pack_llave_externa(
                ip, puerto, caducidad, id_llave)
            p.n("LLAVE_EXTERNA", a, b)
        else:
            p.n(d, 0, 0)
    p.const(7, ARENA_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    p.pon(FD, -1).pon(CODIGO, 0).pon(N_A, 0)

    # TXID fresco: getrandom hasta llenar 2 B.
    # Parcial suma y sigue; -errno se propaga y
    # 0 o de mas es parseo imposible (3003).
    p.pon(AZAR_HECHO, 0)
    p.etiqueta("azar_llena")
    p.cmp_const(AZAR_HECHO, 2).salto("JAE", "azar_listo")
    p.n("MOV", 1, 0).const(7, AZAR_B).n("ADD", 1, 7)
    p.ld(2, AZAR_HECHO).n("ADD", 1, 2)      # buf
    p.const(2, 2).ld(7, AZAR_HECHO).n("SUB", 2, 7)
    p.st(2, TMP)                            # falta
    p.azar(3, 1, 2)
    p.const(7, 0).n("CMP", 3, 7)
    p.salto("JL", "azar_errno")
    p.salto("JEQ", "falla_parseo")
    p.ld(1, TMP).n("CMP", 1, 3).salto("JB", "falla_parseo")
    p.ld(1, AZAR_HECHO).n("ADD", 1, 3).st(1, AZAR_HECHO)
    p.jmp("azar_llena")
    p.etiqueta("azar_errno")
    p.st(3, CODIGO).jmp("dns_error")
    p.etiqueta("azar_listo")
    p.pon(I, 0)
    p.byte_en(AZAR_B, I, TXID)
    p.ld(1, TXID).const(7, 8).n("SHL", 1, 7).st(1, TXID)
    p.pon(I, 1)
    p.byte_en(AZAR_B, I, TMP)
    p.ld(1, TXID).ld(2, TMP).n("OR", 1, 2).st(1, TXID)

    # Consulta: prefijo largo + cabecera (flags RD,
    # qdcount 1) + pregunta clavada.
    cabecera = (bytes([0, LARGO_MSG])
                + b"\x00\x00"          # TXID, se pone abajo
                + b"\x01\x00"          # RD
                + b"\x00\x01"          # qdcount
                + b"\x00\x00\x00\x00\x00\x00"
                + pregunta)
    assert len(cabecera) == 2 + LARGO_MSG
    pon_bytes(p, QUERY_B, cabecera)
    p.pon(I, 0)
    p.byte_en(AZAR_B, I, TMP)
    p.pon(I, 2)
    p.pon_byte_en(QUERY_B, I, TMP)
    p.pon(I, 1)
    p.byte_en(AZAR_B, I, TMP)
    p.pon(I, 3)
    p.pon_byte_en(QUERY_B, I, TMP)

    # Conecta solo al resolver de la llave.
    p.n("MOV", 5, 0).const(7, RECIBO_B).n("ADD", 5, 7)
    p.externa_conecta(1, 5).st(1, FD)
    p.ld(1, FD).st(1, CODIGO)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "dns_error")
    p.pon(CODIGO, 0)
    # Manda prefijo + consulta, parciales en bucle.
    p.pon(ENV_HECHO, 0)
    p.etiqueta("envia_bucle")
    p.cmp_const(ENV_HECHO, 2 + LARGO_MSG)
    p.salto("JAE", "envia_listo")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, QUERY_B).n("ADD", 5, 7)
    p.ld(7, ENV_HECHO).n("ADD", 5, 7)
    p.const(7, 2 + LARGO_MSG).ld(2, ENV_HECHO)
    p.n("SUB", 7, 2)
    p.externa_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", "io_errno")
    p.salto("JEQ", "falla_parseo")
    p.ld(2, ENV_HECHO).n("ADD", 2, 1).st(2, ENV_HECHO)
    p.jmp("envia_bucle")
    p.etiqueta("envia_listo")
    # Lee prefijo y mensaje exactos.
    p.pon(LEE_OFF, LEN_B).pon(LEE_LEN, 2)
    p.n("CALL", p.lab("lee_exact"))
    p.pon(I, 0)
    u16be(p, LEN_B, I, RESP_LEN)
    p.cmp_const(RESP_LEN, 12).salto("JB", "falla_parseo")
    p.cmp_const(RESP_LEN, RESP_MAX + 1)
    p.salto("JAE", "falla_parseo")
    p.pon(LEE_OFF, RESP_B)
    p.copia_slot(LEE_LEN, RESP_LEN)
    p.n("CALL", p.lab("lee_exact"))

    # Cabecera: TXID exacto, QR=1, rcode=0.
    p.pon(I, 0)
    u16be(p, RESP_B, I, BB)
    p.cmp_slot(BB, TXID).salto("JNE", "falla_txid")
    p.pon(I, 2)
    u16be(p, RESP_B, I, FLAGS)
    p.ld(1, FLAGS).const(7, 0x8000).n("AND", 1, 7)
    p.st(1, TMP)
    p.cmp_const(TMP, 0).salto("JEQ", "falla_txid")
    p.ld(1, FLAGS).const(7, 15).n("AND", 1, 7).st(1, TMP)
    p.cmp_const(TMP, 0).salto("JNE", "falla_rcode")
    # v188: opcode (0x7800), TC (0x0200) y Z
    # reservado (0x0040) deben ser 0. TC sobre
    # TCP es respuesta truncada, no parcial
    # usable; AD/CD (0x0030) si valen.
    p.ld(1, FLAGS).const(7, 0x7A40).n("AND", 1, 7)
    p.st(1, TMP)
    p.cmp_const(TMP, 0).salto("JNE", "falla_parseo")
    p.pon(I, 4)
    u16be(p, RESP_B, I, QDCOUNT)
    p.cmp_const(QDCOUNT, 1).salto("JNE", "falla_pregunta")
    p.pon(I, 6)
    u16be(p, RESP_B, I, ANCOUNT)
    # Eco de pregunta byte a byte, acotado.
    p.cmp_const(RESP_LEN, LARGO_MSG)
    p.salto("JB", "falla_parseo")
    p.pon(I, 0)
    p.etiqueta("eco_bucle")
    p.cmp_const(I, len(pregunta)).salto("JAE", "eco_listo")
    p.ld(1, I).const(7, 12).n("ADD", 1, 7).st(1, IDX)
    p.byte_en(RESP_B, IDX, BA)
    p.ld(1, I).const(7, 14).n("ADD", 1, 7).st(1, IDX)
    p.byte_en(QUERY_B, IDX, BB)
    p.cmp_slot(BA, BB).salto("JNE", "falla_pregunta")
    p.inc_slot(I).jmp("eco_bucle")
    p.etiqueta("eco_listo")
    p.cmp_const(ANCOUNT, 0).salto("JEQ", "falla_sin_a")
    p.pon(POS, LARGO_MSG).pon(I, 0)

    # Respuestas: nombre con compresion segura,
    # cabecera RR y rdata acotados al mensaje.
    p.etiqueta("rr_bucle")
    p.cmp_slot(I, ANCOUNT).salto("JAE", "rr_listo")
    p.copia_slot(CUR, POS)
    p.pon(NAME_END, -1).pon(SALTOS, 0)
    # v188: EXP_IDX/NOMBRE_OK contra el qname
    # clavado (en la consulta, QUERY_B+14).
    p.pon(EXP_IDX, 0).pon(NOMBRE_OK, 1)
    p.etiqueta("nombre_bucle")
    p.cmp_slot(CUR, RESP_LEN).salto("JAE", "falla_parseo")
    p.byte_en(RESP_B, CUR, BA)
    p.cmp_const(BA, 0).salto("JEQ", "nombre_raiz")
    p.ld(1, BA).const(7, 0xC0).n("AND", 1, 7).st(1, TMP)
    p.cmp_const(TMP, 0xC0).salto("JEQ", "nombre_puntero")
    p.cmp_const(TMP, 0).salto("JNE", "falla_parseo")
    # Etiqueta: CUR + 1 + largo <= RESP_LEN.
    p.ld(1, CUR).const(7, 1).n("ADD", 1, 7)
    p.ld(2, BA).n("ADD", 1, 2).st(1, TMP)
    # TMP > RESP_LEN es RESP_LEN < TMP.
    p.cmp_slot(RESP_LEN, TMP).salto("JB", "falla_parseo")
    # v188: compara largo+bytes de la etiqueta
    # contra el qname en EXP_IDX, mayusculas
    # normalizadas. Un puntero no mueve
    # EXP_IDX: el nombre sigue tras el salto,
    # asi la compresion parcial tambien calza
    # o no calza byte a byte.
    p.pon(CMP_I, 0)
    p.etiqueta("nombre_cmp_bucle")
    p.cmp_slot(BA, CMP_I).salto("JB", "nombre_cmp_fin")
    p.ld(1, EXP_IDX).ld(2, CMP_I).n("ADD", 1, 2)
    p.st(1, CMP_IDX)
    p.cmp_const(CMP_IDX, len(NOMBRE))
    p.salto("JB", "nombre_cmp_byte")
    p.pon(NOMBRE_OK, 0).jmp("nombre_cmp_sigue")
    p.etiqueta("nombre_cmp_byte")
    p.ld(1, CUR).ld(2, CMP_I).n("ADD", 1, 2).st(1, IDX)
    p.byte_en(RESP_B, IDX, BB)
    p.byte_en(QUERY_B + 14, CMP_IDX, ESP_B)
    p.cmp_const(CMP_I, 0).salto("JEQ", "nombre_cmp_igual")
    p.cmp_const(BB, 65).salto("JB", "nombre_cmp_igual")
    p.cmp_const(BB, 91).salto("JAE", "nombre_cmp_igual")
    p.ld(1, BB).const(7, 32).n("ADD", 1, 7).st(1, BB)
    p.etiqueta("nombre_cmp_igual")
    p.cmp_slot(BB, ESP_B).salto("JEQ", "nombre_cmp_sigue")
    p.pon(NOMBRE_OK, 0)
    p.etiqueta("nombre_cmp_sigue")
    p.inc_slot(CMP_I).jmp("nombre_cmp_bucle")
    p.etiqueta("nombre_cmp_fin")
    p.ld(1, EXP_IDX).ld(2, BA).n("ADD", 1, 2)
    p.const(7, 1).n("ADD", 1, 7).st(1, EXP_IDX)
    p.copia_slot(CUR, TMP).jmp("nombre_bucle")
    p.etiqueta("nombre_raiz")
    # La raiz solo calza si EXP_IDX llego al
    # cero final del qname.
    p.cmp_const(EXP_IDX, len(NOMBRE) - 1)
    p.salto("JEQ", "nombre_raiz_ok")
    p.pon(NOMBRE_OK, 0)
    p.etiqueta("nombre_raiz_ok")
    p.cmp_const(NAME_END, -1).salto("JNE", "nombre_fin")
    p.ld(1, CUR).const(7, 1).n("ADD", 1, 7).st(1, NAME_END)
    p.jmp("nombre_fin")
    p.etiqueta("nombre_puntero")
    # Segundo byte dentro del mensaje.
    p.ld(1, CUR).const(7, 2).n("ADD", 1, 7).st(1, TMP)
    p.cmp_slot(RESP_LEN, TMP).salto("JB", "falla_parseo")
    p.ld(1, CUR).const(7, 1).n("ADD", 1, 7).st(1, IDX)
    p.byte_en(RESP_B, IDX, BB)
    p.ld(1, BA).const(7, 0x3F).n("AND", 1, 7)
    p.const(7, 8).n("SHL", 1, 7)
    p.ld(2, BB).n("OR", 1, 2).st(1, TMP)   # destino
    # Destino < offset del puntero: cada salto
    # baja, sin bucles y dentro del mensaje.
    p.cmp_slot(TMP, CUR).salto("JAE", "falla_parseo")
    p.cmp_const(NAME_END, -1).salto("JNE", "puntero_sigue")
    p.ld(1, CUR).const(7, 2).n("ADD", 1, 7).st(1, NAME_END)
    p.etiqueta("puntero_sigue")
    p.inc_slot(SALTOS)
    p.cmp_const(SALTOS, 256).salto("JAE", "falla_parseo")
    p.copia_slot(CUR, TMP).jmp("nombre_bucle")
    p.etiqueta("nombre_fin")
    # Cabecera RR: tipo/clase/ttl/rdlen, 10 B.
    p.copia_slot(POS, NAME_END)
    p.ld(1, POS).const(7, 10).n("ADD", 1, 7).st(1, TMP)
    p.cmp_slot(RESP_LEN, TMP).salto("JB", "falla_parseo")
    u16be(p, RESP_B, POS, RRTYPE)
    u16be_en(p, RESP_B, POS, 2, RRCLASS)
    ttl_en(p)
    u16be_en(p, RESP_B, POS, 8, RDLEN)
    p.ld(1, POS).const(7, 10).n("ADD", 1, 7).st(1, RDATA)
    p.ld(1, RDATA).ld(2, RDLEN).n("ADD", 1, 2).st(1, TMP)
    p.cmp_slot(RESP_LEN, TMP).salto("JB", "falla_parseo")
    if aaaa:
        # Solo AAAA/IN cuenta; AAAA/IN con rdlen
        # != 16 es malformado (3003), no se salta.
        # El resto se salta validando su largo.
        p.cmp_const(RRTYPE, 28).salto("JNE", "rr_sigue")
        p.cmp_const(RRCLASS, 1).salto("JNE", "rr_sigue")
        # v188: el AAAA contado debe llevar el
        # qname clavado, no otro nombre.
        p.cmp_const(NOMBRE_OK, 0)
        p.salto("JEQ", "falla_pregunta")
        p.cmp_const(RDLEN, 16).salto("JNE", "falla_parseo")
        exige_ttl_sano(p)
        p.cmp_const(N_A, AAAA_MAX)
        p.salto("JAE", "falla_parseo")
        for mitad in range(2):
            p.pon(IPV, 0)
            for k in range(8):
                p.ld(1, RDATA)
                p.const(7, mitad * 8 + k).n("ADD", 1, 7)
                p.st(1, IDX)
                p.byte_en(RESP_B, IDX, BA)
                p.ld(1, IPV).const(7, 8).n("SHL", 1, 7)
                p.ld(2, BA).n("OR", 1, 2).st(1, IPV)
            if mitad == 0:
                # v196: hi decide global/rebinding
                # antes de guardar ninguna mitad.
                exige_global_v6_hi(p)
            # Slot N_A*2+mitad en la zona de ips.
            p.ld(7, N_A).ld(1, N_A).n("ADD", 7, 1)
            if mitad:
                p.const(1, 1).n("ADD", 7, 1)
            p.ld(1, IPV)
            p.n("STORE64X", 1,
                voidc.pack_x(0, 7, 8, IPS_B))
        p.inc_slot(N_A)
    else:
        # Solo A/IN/rdlen 4 cuenta; el resto se
        # salta. v188: A/IN con qname ajeno sale
        # 3002 y con rdlen != 4 malformado 3003
        # como AAAA, no se salta en silencio.
        p.cmp_const(RRTYPE, 1).salto("JNE", "rr_sigue")
        p.cmp_const(RRCLASS, 1).salto("JNE", "rr_sigue")
        p.cmp_const(NOMBRE_OK, 0)
        p.salto("JEQ", "falla_pregunta")
        p.cmp_const(RDLEN, 4).salto("JNE", "falla_parseo")
        exige_ttl_sano(p)
        p.cmp_const(N_A, IPS_MAX).salto("JAE", "falla_parseo")
        p.pon(IPV, 0)
        for k in range(4):
            p.ld(1, RDATA).const(7, k).n("ADD", 1, 7)
            p.st(1, IDX)
            p.byte_en(RESP_B, IDX, BA)
            p.ld(1, IPV).const(7, 8).n("SHL", 1, 7)
            p.ld(2, BA).n("OR", 1, 2).st(1, IPV)
        exige_global_v4(p)
        p.ld(7, N_A).ld(1, IPV)
        p.n("STORE64X", 1, voidc.pack_x(0, 7, 8, IPS_B))
        p.inc_slot(N_A)
    p.etiqueta("rr_sigue")
    p.ld(1, RDATA).ld(2, RDLEN).n("ADD", 1, 2).st(1, POS)
    p.inc_slot(I).jmp("rr_bucle")
    p.etiqueta("rr_listo")
    p.cmp_const(N_A, 0).salto("JEQ", "falla_sin_a")

    # Exito: cierra y 1 <n> <ip_u32...>, exit 0.
    p.ld(4, FD).externa_cierra(1, 4)
    p.const(1, 1).n("PRINT", 1)
    p.ld(1, N_A).n("PRINT", 1)
    p.pon(I, 0)
    p.etiqueta("imprime_bucle")
    p.cmp_slot(I, N_A).salto("JAE", "imprime_listo")
    if aaaa:
        # hi y lo exactos por direccion.
        for mitad in range(2):
            p.ld(7, I).ld(1, I).n("ADD", 7, 1)
            if mitad:
                p.const(1, 1).n("ADD", 7, 1)
            p.n("LOAD64X", 1,
                voidc.pack_x(0, 7, 8, IPS_B))
            p.n("PRINT", 1)
    else:
        p.ld(7, I)
        p.n("LOAD64X", 1, voidc.pack_x(0, 7, 8, IPS_B))
        p.n("PRINT", 1)
    p.inc_slot(I).jmp("imprime_bucle")
    p.etiqueta("imprime_listo")
    p.const(7, 0).n("EXIT", 7)

    # Errores: 0 <codigo>, cierra si hay fd, exit 9.
    p.etiqueta("falla_txid")
    falla(p, ERR_TXID)
    p.etiqueta("falla_pregunta")
    falla(p, ERR_PREGUNTA)
    p.etiqueta("falla_parseo")
    falla(p, ERR_PARSEO)
    p.etiqueta("falla_sin_a")
    falla(p, ERR_SIN_A)
    p.etiqueta("falla_rcode")
    falla(p, ERR_RCODE)
    p.etiqueta("falla_rebinding")
    falla(p, ERR_REBINDING)
    p.etiqueta("io_errno")
    p.st(1, CODIGO).jmp("dns_error")
    p.etiqueta("dns_error")
    p.const(1, 0).n("PRINT", 1)
    p.const(1, 0).ld(2, CODIGO).n("SUB", 1, 2)
    p.n("PRINT", 1)
    p.cmp_const(FD, 0).salto("JL", "dns_error_fin")
    p.ld(4, FD).externa_cierra(1, 4)
    p.etiqueta("dns_error_fin")
    p.const(7, 9).n("EXIT", 7)

    # lee_exact: LEE_OFF/LEE_LEN exactos o error.
    # EOF a media lectura es truncado (3003).
    p.etiqueta("lee_exact").pon(LEE_HECHO, 0)
    p.etiqueta("lee_bucle")
    p.cmp_slot(LEE_HECHO, LEE_LEN).salto("JAE", "lee_fin")
    p.ld(4, FD)
    p.n("MOV", 5, 0).ld(7, LEE_OFF).n("ADD", 5, 7)
    p.ld(7, LEE_HECHO).n("ADD", 5, 7)
    p.ld(7, LEE_LEN).ld(2, LEE_HECHO).n("SUB", 7, 2)
    p.externa_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", "io_errno")
    p.salto("JEQ", "falla_parseo")
    p.ld(2, LEE_HECHO).n("ADD", 2, 1).st(2, LEE_HECHO)
    p.jmp("lee_bucle")
    p.etiqueta("lee_fin").n("RET")
    return p


def construye_aaaa(puerto=PUERTO_CATALOGO,
                   ip="127.0.0.1",
                   caducidad=CADUCIDAD,
                   id_llave=ID_LLAVE_AAAA,
                   llaves=None):
    return construye(puerto=puerto, ip=ip,
                     caducidad=caducidad,
                     id_llave=id_llave,
                     llaves=llaves, aaaa=True)


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(ECO, "dns-cliente.signos"), "w",
              encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"dns-cliente.signos: {len(prog.nodes) + 1} nodos")
    prog6 = construye_aaaa()
    with open(os.path.join(ECO, "dns-aaaa.signos"), "w",
              encoding="utf-8") as f:
        f.write(prog6.signos() + "\n")
    print(f"dns-aaaa.signos: {len(prog6.nodes) + 1} nodos")
