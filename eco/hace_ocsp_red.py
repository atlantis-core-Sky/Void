#!/usr/bin/env python3
# void v161: OCSP por red DENTRO del
# proceso signos, sin op nuevo.
# eco/ocsp-red-signos lee la peticion
# OCSPRequest DER ya preparada por el
# operador/compuerta en el archivo fijo
# del cwd tls-ocsp-peticion.der con
# llave archivo.leer (forma minima:
# 1..65536 B y abre con 0x30 SEQUENCE;
# construirla con nonce/CertID es de
# tls/ocsp_red.py u openssl ocsp, no de
# este proceso), hace HTTP/1.1 POST
# /ocsp con Content-Type
# application/ocsp-request y
# Content-Length exacto contra el
# destino clavado en la llave EXTERNA
# id 161 (127.0.0.1:18467, puerto libre
# tras 18466 de v158; caducidad y lista
# void-externa.revoca como v80), parsea
# en signos y solo entonces escribe el
# DER byte a byte en el archivo fijo
# del cwd tls-ocsp-descargada.der con
# llave archivo.escribir. Sin llave
# EXTERNA, sin archivo.leer o sin
# archivo.escribir no compila: minimo
# privilegio, sin azar, sin tiempo,
# sin argv.
#
# Parseo HTTP estricto en signos, todo
# descalce sale [0, 2022] exit 9 (2022
# es el siguiente veto libre tras 2021
# de v158; 2019 CRL, 2020 OCSP grapado
# y 2021 descarga CRL quedan): status
# line HTTP/1.0 o HTTP/1.1 200 exacto
# (el responder real de OpenSSL habla
# 1.0; otra version, 404, redireccion
# 3xx o razon
# no imprimible vetan), cabecera total
# <= 8192 B, <= 16 cabeceras, linea
# <= 1024 B, sin LF suelto ni CR
# suelto, sin obs-fold, nombre token
# de 1..63, sin duplicadas (nombre sin
# caso), exactamente un Content-Type
# con valor exacto
# application/ocsp-response y
# exactamente un Content-Length
# decimal sin signo ni cero a la
# izquierda de 1..65536 (tope duro),
# Transfer-Encoding (chunked
# incluido), Location y
# Content-Encoding presentes vetan, y
# el total recibido tiene que ser
# cabecera + Content-Length exacto con
# EOF: truncado, enorme o basura tras
# el cuerpo vetan. El cuerpo tiene que
# abrir con 0x30 (SEQUENCE DER); eso es
# forma minima, no confianza.
#
# Evidencia vieja: al arrancar, antes
# de leer la peticion y de conectar,
# abre tls-ocsp-descargada.der con
# ABRE_ESCRIBIR (O_TRUNC confinado al
# cwd) y lo cierra: queda en 0 B. Si
# algo falla despues (peticion ausente,
# no-DER o enorme incluida), el archivo
# queda vacio, nunca una respuesta
# vieja usable ni un parcial; si la
# escritura final falla a mitad, reabre
# con O_TRUNC y lo deja vacio antes del
# veto. Exito: [1, bytes] exit 0 tras
# escribir, sincronizar y cerrar.
#
# Limites honestos: destino clavado
# loopback medido, no un responder
# OCSP publico (otro destino = otra
# llave y recompilar); la peticion se
# prepara fuera (nonce/CertID no nacen
# en signos); HTTP sin TLS a proposito
# porque la firma OCSP es la confianza,
# declarado igual que v154/v158;
# descargar no es confiar: este proceso
# no valida firma, emisor, estado ni
# vigencia dentro de signos, eso lo
# hace despues la compuerta/handshake
# (tls/ocsp.py contra hoja+emisora);
# una respuesta revoked o ajena
# descarga igual y se rechaza al
# validar. Sin redirecciones ni
# reintento; plazo externa v199 1.5 s
# por operacion (nunca cierra da EAGAIN,
# no cuelga; goteo total residual).
# Sin emojis.
import os, sys

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
import voidc
from hace_todo import P

PUERTO = 18467          # libre tras 18466 v158
ID_LLAVE = 161
CADUCIDAD = 4102444800  # 2100-01-01 UTC
PATH = "/ocsp"
ARCHIVO = "tls-ocsp-descargada.der"
ARCHIVO_PETICION = "tls-ocsp-peticion.der"
ERR = 2022              # siguiente tras 2021
HDR_MAX = 8192
CUERPO_MAX = 65536
PETICION_MAX = 65536
TOTAL_MAX = HDR_MAX + CUERPO_MAX

# Arena: slots 0..511, recibo EXTERNA en
# 512, ruta salida en 1024, ruta peticion
# en 1152, digitos en 1536, cabecera
# POST en 2048, nombres de cabecera en
# 4096 (16 x 64), peticion DER en
# 8192..8192+PETICION_MAX+1, respuesta
# en 73792..73792+TOTAL_MAX+1.
RECIBO_B = 512
RUTA_B = 1024
RUTA_PET_B = 1152
DIG_B = 1536
PET_B = 2048
NOMBRES_B = 4096
REQ_B = 8192
RESP_B = 73792
ARENA_TAM = 262144
assert REQ_B + PETICION_MAX + 1 <= RESP_B
assert RESP_B + TOTAL_MAX + 1 <= ARENA_TAM

(FD, AFD, TOTAL, POS, LINE_END, HDR_END,
 CLEN, CT_OK, CL_OK, I, J, BA, BB,
 NAME_INI, NAME_LEN, VAL_INI, VAL_FIN,
 HDR_COUNT, PREV, K, SAME, TMP, TMP2,
 HECHO, COLON, DIGITO, REQ_LEN,
 HDR_LEN) = range(28)


class Q(P):
    def ld(self, r, slot):
        return self.n("LOAD64X", r,
                      voidc.pack_x(0, 6, 1, slot * 8))

    def st(self, r, slot):
        return self.n("STORE64X", r,
                      voidc.pack_x(0, 6, 1, slot * 8))

    def pon(self, slot, v):
        return self.const(7, v).st(7, slot)

    def copia(self, dst, src):
        return self.ld(1, src).st(1, dst)

    def inc(self, slot):
        self.ld(1, slot).const(7, 1).n("ADD", 1, 7)
        return self.st(1, slot)

    def byte_en(self, off, idx_slot, dst_slot):
        self.ld(7, idx_slot)
        self.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, off))
        return self.st(1, dst_slot)

    def cmp_const(self, slot, v):
        return self.ld(1, slot).const(7, v).n("CMP", 1, 7)

    def cmp_slot(self, a, b):
        return self.ld(1, a).ld(2, b).n("CMP", 1, 2)


def pon_bytes(p, off, datos):
    for i, b in enumerate(datos):
        p.const(1, b)
        p.n("STORE8X", 1, voidc.pack_x(0, 6, 1, off + i))
    return p


def byte_const(p, off, idx, dst):
    p.pon(I, idx)
    return p.byte_en(off, I, dst)


def exige_byte(p, off, idx, valor):
    byte_const(p, off, idx, BA)
    p.cmp_const(BA, valor).salto("JNE", "falla")
    return p


def minuscula(p, slot):
    # slot = tolower(slot) solo A-Z.
    p.cmp_const(slot, 65).salto("JB", "min_fin")
    p.cmp_const(slot, 91).salto("JAE", "min_fin")
    p.ld(1, slot).const(7, 32).n("ADD", 1, 7).st(1, slot)
    # etiqueta unica por llamada via contador
    return p


_contador = [0]


def unica(prefijo):
    _contador[0] += 1
    return f"{prefijo}_{_contador[0]}"


def nombre_es(p, esperado):
    # Salta a etiqueta fin si el nombre de la
    # cabecera actual (NAME_INI/NAME_LEN en
    # RESP) no es esperado sin caso; si es,
    # cae con SAME=1. Emite comparacion
    # desenrollada por caracter.
    fin = unica("nombre_no")
    p.pon(SAME, 0)
    p.cmp_const(NAME_LEN, len(esperado))
    p.salto("JNE", fin)
    for k, ch in enumerate(esperado.encode()):
        p.ld(1, NAME_INI).const(7, k).n("ADD", 1, 7)
        p.st(1, TMP)
        p.byte_en(RESP_B, TMP, BA)
        # tolower BA
        sigue = unica("min")
        p.cmp_const(BA, 65).salto("JB", sigue)
        p.cmp_const(BA, 91).salto("JAE", sigue)
        p.ld(1, BA).const(7, 32).n("ADD", 1, 7).st(1, BA)
        p.etiqueta(sigue)
        p.cmp_const(BA, ch).salto("JNE", fin)
    p.pon(SAME, 1)
    p.etiqueta(fin)
    return p


def construye(puerto=PUERTO, ip="127.0.0.1",
              caducidad=CADUCIDAD, id_llave=ID_LLAVE,
              llaves=None):
    if llaves is None:
        llaves = ["LLAVE_EXTERNA",
                  "LLAVE_ARCHIVO_LEER",
                  "LLAVE_ARCHIVO_ESCRIBIR"]
    # Cabecera POST en dos piezas: el
    # Content-Length decimal exacto de la
    # peticion leida se escribe en signos
    # entre prefijo y sufijo.
    prefijo = (
        f"POST {PATH} HTTP/1.1\r\n"
        f"Host: {ip}:{puerto}\r\n"
        "Content-Type: "
        "application/ocsp-request\r\n"
        "Content-Length: ").encode()
    sufijo = (
        "\r\n"
        "Accept: application/ocsp-response\r\n"
        "Connection: close\r\n"
        "\r\n").encode()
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
    p.pon(FD, -1).pon(AFD, -1)
    pon_bytes(p, RUTA_B, ARCHIVO.encode() + b"\0")
    pon_bytes(p, RUTA_PET_B,
              ARCHIVO_PETICION.encode() + b"\0")
    pon_bytes(p, PET_B, prefijo)

    # 1. Trunca evidencia vieja antes de
    # leer la peticion y de conectar: ABRE_ESCRIBIR es O_TRUNC.
    p.n("MOV", 2, 0).const(7, RUTA_B).n("ADD", 2, 7)
    p.archivo_abre_escribir(1, 2).st(1, AFD)
    p.cmp_const(AFD, 0).salto("JL", "falla")
    p.ld(2, AFD).archivo_cierra(1, 2)
    p.cmp_const(AFD, 0)  # AFD sigue, se reusa
    p.pon(AFD, -1)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "falla")

    # 2. Lee la peticion DER preparada del
    # cwd: ausente, vacia, enorme
    # (>65536) o sin abrir 0x30 veta 2022
    # con la evidencia ya truncada.
    p.n("MOV", 2, 0).const(7, RUTA_PET_B)
    p.n("ADD", 2, 7)
    p.archivo_abre_leer(1, 2).st(1, AFD)
    p.cmp_const(AFD, 0).salto("JL", "falla")
    p.pon(REQ_LEN, 0)
    p.etiqueta("pet_lee")
    p.cmp_const(REQ_LEN, PETICION_MAX + 1)
    p.salto("JAE", "pet_fin")
    p.ld(2, AFD)
    p.n("MOV", 3, 0).const(7, REQ_B).n("ADD", 3, 7)
    p.ld(7, REQ_LEN).n("ADD", 3, 7)
    p.const(7, PETICION_MAX + 1).ld(5, REQ_LEN)
    p.n("SUB", 7, 5)
    p.const(5, 8193).n("CMP", 7, 5)
    p.salto("JB", "pet_lee_ok")
    p.const(7, 8192)
    p.etiqueta("pet_lee_ok")
    p.archivo_lee(1, 2, 3, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", "falla").salto("JEQ", "pet_fin")
    p.ld(2, REQ_LEN).n("ADD", 2, 1).st(2, REQ_LEN)
    p.jmp("pet_lee")
    p.etiqueta("pet_fin")
    p.ld(2, AFD).archivo_cierra(1, 2)
    p.pon(AFD, -1)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "falla")
    p.cmp_const(REQ_LEN, 0).salto("JEQ", "falla")
    p.cmp_const(REQ_LEN, PETICION_MAX + 1)
    p.salto("JAE", "falla")
    p.pon(I, 0)
    p.byte_en(REQ_B, I, BA)
    p.cmp_const(BA, 0x30).salto("JNE", "falla")

    # 3. Arma la cabecera POST en signos:
    # prefijo ya puesto, digitos decimales
    # de REQ_LEN sin cero a la izquierda y
    # sufijo byte a byte.
    p.pon(HDR_LEN, len(prefijo))
    p.copia(TMP, REQ_LEN).pon(K, 0)
    p.etiqueta("dig_rev")
    p.ld(1, TMP).const(7, 10).n("MOD", 1, 7)
    p.const(7, 48).n("ADD", 1, 7).st(1, DIGITO)
    p.ld(7, K).ld(1, DIGITO)
    p.n("STORE8X", 1, voidc.pack_x(0, 7, 1, DIG_B))
    p.inc(K)
    p.ld(1, TMP).const(7, 10).n("DIV", 1, 7)
    p.st(1, TMP)
    p.cmp_const(TMP, 0).salto("JNE", "dig_rev")
    p.etiqueta("dig_copia")
    p.cmp_const(K, 0).salto("JEQ", "dig_fin")
    p.ld(1, K).const(7, 1).n("SUB", 1, 7).st(1, K)
    p.byte_en(DIG_B, K, BA)
    p.ld(7, HDR_LEN).ld(1, BA)
    p.n("STORE8X", 1, voidc.pack_x(0, 7, 1, PET_B))
    p.inc(HDR_LEN).jmp("dig_copia")
    p.etiqueta("dig_fin")
    for b in sufijo:
        p.const(1, b).ld(7, HDR_LEN)
        p.n("STORE8X", 1,
            voidc.pack_x(0, 7, 1, PET_B))
        p.inc(HDR_LEN)

    # 4. Conecta solo al destino de la llave.
    p.n("MOV", 5, 0).const(7, RECIBO_B).n("ADD", 5, 7)
    p.externa_conecta(1, 5).st(1, FD)
    p.cmp_const(FD, 0).salto("JL", "falla")

    # 5. Manda cabecera POST exacta y luego
    # el DER de la peticion byte a byte,
    # parciales en bucle en ambas piezas.
    p.pon(HECHO, 0)
    p.etiqueta("envia")
    p.cmp_slot(HECHO, HDR_LEN)
    p.salto("JAE", "envia_fin")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, PET_B).n("ADD", 5, 7)
    p.ld(7, HECHO).n("ADD", 5, 7)
    p.ld(7, HDR_LEN).ld(2, HECHO).n("SUB", 7, 2)
    p.externa_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", "falla").salto("JEQ", "falla")
    p.ld(2, HECHO).n("ADD", 2, 1).st(2, HECHO)
    p.jmp("envia")
    p.etiqueta("envia_fin")
    p.pon(HECHO, 0)
    p.etiqueta("envia_der")
    p.cmp_slot(HECHO, REQ_LEN)
    p.salto("JAE", "envia_der_fin")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, REQ_B).n("ADD", 5, 7)
    p.ld(7, HECHO).n("ADD", 5, 7)
    p.ld(7, REQ_LEN).ld(2, HECHO).n("SUB", 7, 2)
    p.const(2, 8193).n("CMP", 7, 2)
    p.salto("JB", "envia_der_ok")
    p.const(7, 8192)
    p.etiqueta("envia_der_ok")
    p.externa_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", "falla").salto("JEQ", "falla")
    p.ld(2, HECHO).n("ADD", 2, 1).st(2, HECHO)
    p.jmp("envia_der")
    p.etiqueta("envia_der_fin")

    # 6. Lee hasta EOF con tope TOTAL_MAX+1:
    # un byte de mas ya es enorme/basura.
    p.pon(TOTAL, 0)
    p.etiqueta("lee")
    p.cmp_const(TOTAL, TOTAL_MAX + 1)
    p.salto("JAE", "falla")
    p.ld(4, FD)
    p.n("MOV", 5, 0).const(7, RESP_B).n("ADD", 5, 7)
    p.ld(7, TOTAL).n("ADD", 5, 7)
    p.const(7, TOTAL_MAX + 1).ld(2, TOTAL).n("SUB", 7, 2)
    # largo pedido en r7, tope de chunk 8192:
    p.const(2, 8193).n("CMP", 7, 2).salto("JB", "lee_ok")
    p.const(7, 8192)
    p.etiqueta("lee_ok")
    p.externa_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "falla")
    p.salto("JEQ", "lee_fin")
    p.ld(2, TOTAL).n("ADD", 2, 1).st(2, TOTAL)
    p.jmp("lee")
    p.etiqueta("lee_fin")
    p.ld(4, FD).externa_cierra(1, 4)
    p.pon(FD, -1)
    p.cmp_const(TOTAL, 20).salto("JB", "falla")

    # 7. Busca fin de cabecera CRLF CRLF
    # dentro de HDR_MAX y sin CR/LF sueltos
    # en la zona de cabecera.
    p.pon(HDR_END, -1).pon(I, 0)
    p.etiqueta("busca_hdr")
    p.ld(1, I).const(7, 4).n("ADD", 1, 7).st(1, TMP)
    p.cmp_const(TMP, HDR_MAX + 2).salto("JAE", "busca_fin")
    p.cmp_slot(TOTAL, TMP).salto("JB", "busca_fin")
    for k, v in enumerate((13, 10, 13, 10)):
        p.ld(1, I).const(7, k).n("ADD", 1, 7).st(1, TMP2)
        p.byte_en(RESP_B, TMP2, BA)
        p.cmp_const(BA, v).salto("JNE", "busca_sig")
    p.ld(1, I).const(7, 4).n("ADD", 1, 7).st(1, HDR_END)
    p.jmp("busca_fin")
    p.etiqueta("busca_sig")
    p.inc(I).jmp("busca_hdr")
    p.etiqueta("busca_fin")
    p.cmp_const(HDR_END, -1).salto("JEQ", "falla")
    # CR solo seguido de LF y LF solo tras CR.
    p.pon(I, 0)
    p.etiqueta("crlf")
    p.cmp_slot(I, HDR_END).salto("JAE", "crlf_fin")
    p.byte_en(RESP_B, I, BA)
    p.cmp_const(BA, 13).salto("JEQ", "crlf_cr")
    p.cmp_const(BA, 10).salto("JEQ", "crlf_lf")
    p.jmp("crlf_sig")
    p.etiqueta("crlf_cr")
    p.ld(1, I).const(7, 1).n("ADD", 1, 7).st(1, TMP)
    p.cmp_slot(TMP, HDR_END).salto("JAE", "falla")
    p.byte_en(RESP_B, TMP, BB)
    p.cmp_const(BB, 10).salto("JNE", "falla")
    p.jmp("crlf_sig")
    p.etiqueta("crlf_lf")
    p.cmp_const(I, 0).salto("JEQ", "falla")
    p.ld(1, I).const(7, 1).n("SUB", 1, 7).st(1, TMP)
    p.byte_en(RESP_B, TMP, BB)
    p.cmp_const(BB, 13).salto("JNE", "falla")
    p.etiqueta("crlf_sig")
    p.inc(I).jmp("crlf")
    p.etiqueta("crlf_fin")

    # 8. Status line: "HTTP/1.0 200" o
    # "HTTP/1.1 200" exacto (el responder
    # real de OpenSSL responde 1.0), luego
    # CRLF o espacio + razon imprimible
    # hasta el primer CRLF, linea <= 128.
    for k, v in enumerate(b"HTTP/1."):
        exige_byte(p, RESP_B, k, v)
    byte_const(p, RESP_B, 7, BA)
    p.cmp_const(BA, 48).salto("JEQ", "status_ver_ok")
    p.cmp_const(BA, 49).salto("JNE", "falla")
    p.etiqueta("status_ver_ok")
    for k, v in enumerate(b" 200", start=8):
        exige_byte(p, RESP_B, k, v)
    p.pon(POS, 0)
    p.etiqueta("status_fin_busca")
    p.ld(1, POS).const(7, 2).n("ADD", 1, 7).st(1, TMP)
    p.cmp_slot(HDR_END, TMP).salto("JB", "falla")
    p.byte_en(RESP_B, POS, BA)
    p.cmp_const(BA, 13).salto("JEQ", "status_fin")
    p.inc(POS).jmp("status_fin_busca")
    p.etiqueta("status_fin")
    p.copia(LINE_END, POS)
    p.cmp_const(LINE_END, 129).salto("JAE", "falla")
    p.cmp_const(LINE_END, 12).salto("JEQ", "status_ok")
    exige_byte(p, RESP_B, 12, 32)
    p.pon(I, 13)
    p.etiqueta("razon")
    p.cmp_slot(I, LINE_END).salto("JAE", "status_ok")
    p.byte_en(RESP_B, I, BA)
    p.cmp_const(BA, 32).salto("JB", "falla")
    p.cmp_const(BA, 127).salto("JAE", "falla")
    p.inc(I).jmp("razon")
    p.etiqueta("status_ok")
    p.ld(1, LINE_END).const(7, 2).n("ADD", 1, 7)
    p.st(1, POS)

    # 9. Cabeceras una a una hasta la linea
    # vacia que cierra en HDR_END.
    p.pon(CT_OK, 0).pon(CL_OK, 0).pon(CLEN, 0)
    p.pon(HDR_COUNT, 0)
    p.etiqueta("hdr_bucle")
    # Linea vacia: POS+2 == HDR_END.
    p.ld(1, POS).const(7, 2).n("ADD", 1, 7).st(1, TMP)
    p.cmp_slot(TMP, HDR_END).salto("JEQ", "hdr_fin")
    p.cmp_const(HDR_COUNT, 16).salto("JAE", "falla")
    # Busca fin de linea.
    p.copia(I, POS)
    p.etiqueta("hdr_linea")
    p.ld(1, I).const(7, 2).n("ADD", 1, 7).st(1, TMP)
    p.cmp_slot(HDR_END, TMP).salto("JB", "falla")
    p.byte_en(RESP_B, I, BA)
    p.cmp_const(BA, 13).salto("JEQ", "hdr_linea_fin")
    p.inc(I).jmp("hdr_linea")
    p.etiqueta("hdr_linea_fin")
    p.copia(LINE_END, I)
    p.ld(1, LINE_END).ld(2, POS).n("SUB", 1, 2).st(1, TMP)
    p.cmp_const(TMP, 0).salto("JEQ", "falla")
    p.cmp_const(TMP, 1025).salto("JAE", "falla")
    # Sin obs-fold.
    p.byte_en(RESP_B, POS, BA)
    p.cmp_const(BA, 32).salto("JEQ", "falla")
    p.cmp_const(BA, 9).salto("JEQ", "falla")
    # Busca colon.
    p.pon(COLON, -1).copia(I, POS)
    p.etiqueta("hdr_colon")
    p.cmp_slot(I, LINE_END).salto("JAE", "hdr_colon_fin")
    p.byte_en(RESP_B, I, BA)
    p.cmp_const(BA, 58).salto("JEQ", "hdr_colon_ok")
    p.inc(I).jmp("hdr_colon")
    p.etiqueta("hdr_colon_ok")
    p.copia(COLON, I)
    p.etiqueta("hdr_colon_fin")
    p.cmp_const(COLON, -1).salto("JEQ", "falla")
    p.copia(NAME_INI, POS)
    p.ld(1, COLON).ld(2, POS).n("SUB", 1, 2)
    p.st(1, NAME_LEN)
    p.cmp_const(NAME_LEN, 0).salto("JEQ", "falla")
    p.cmp_const(NAME_LEN, 64).salto("JAE", "falla")
    # Nombre token: alfanumerico o guion.
    p.pon(I, 0)
    p.etiqueta("hdr_nombre")
    p.cmp_slot(I, NAME_LEN).salto("JAE", "hdr_nombre_fin")
    p.ld(1, NAME_INI).ld(2, I).n("ADD", 1, 2).st(1, TMP)
    p.byte_en(RESP_B, TMP, BA)
    p.cmp_const(BA, 45).salto("JEQ", "hdr_nombre_sig")
    p.cmp_const(BA, 48).salto("JB", "falla")
    p.cmp_const(BA, 58).salto("JB", "hdr_nombre_sig")
    p.cmp_const(BA, 65).salto("JB", "falla")
    p.cmp_const(BA, 91).salto("JB", "hdr_nombre_sig")
    p.cmp_const(BA, 97).salto("JB", "falla")
    p.cmp_const(BA, 123).salto("JAE", "falla")
    p.etiqueta("hdr_nombre_sig")
    p.inc(I).jmp("hdr_nombre")
    p.etiqueta("hdr_nombre_fin")
    # Valor: recorta SP/TAB de ambos lados,
    # imprimible o TAB dentro, no vacio.
    p.ld(1, COLON).const(7, 1).n("ADD", 1, 7)
    p.st(1, VAL_INI)
    p.copia(VAL_FIN, LINE_END)
    p.etiqueta("val_izq")
    p.cmp_slot(VAL_INI, VAL_FIN).salto("JAE", "val_recorta_fin")
    p.byte_en(RESP_B, VAL_INI, BA)
    p.cmp_const(BA, 32).salto("JEQ", "val_izq_sig")
    p.cmp_const(BA, 9).salto("JNE", "val_der")
    p.etiqueta("val_izq_sig")
    p.inc(VAL_INI).jmp("val_izq")
    p.etiqueta("val_der")
    p.cmp_slot(VAL_INI, VAL_FIN).salto("JAE", "val_recorta_fin")
    p.ld(1, VAL_FIN).const(7, 1).n("SUB", 1, 7).st(1, TMP)
    p.byte_en(RESP_B, TMP, BA)
    p.cmp_const(BA, 32).salto("JEQ", "val_der_sig")
    p.cmp_const(BA, 9).salto("JNE", "val_recorta_fin")
    p.etiqueta("val_der_sig")
    p.ld(1, VAL_FIN).const(7, 1).n("SUB", 1, 7)
    p.st(1, VAL_FIN).jmp("val_der")
    p.etiqueta("val_recorta_fin")
    p.cmp_slot(VAL_INI, VAL_FIN).salto("JAE", "falla")
    p.copia(I, VAL_INI)
    p.etiqueta("val_chars")
    p.cmp_slot(I, VAL_FIN).salto("JAE", "val_chars_fin")
    p.byte_en(RESP_B, I, BA)
    p.cmp_const(BA, 9).salto("JEQ", "val_chars_sig")
    p.cmp_const(BA, 32).salto("JB", "falla")
    p.cmp_const(BA, 127).salto("JAE", "falla")
    p.etiqueta("val_chars_sig")
    p.inc(I).jmp("val_chars")
    p.etiqueta("val_chars_fin")

    # Duplicadas: compara nombre sin caso
    # contra las guardadas (16 x 64 B:
    # largo en byte 0, nombre desde 1).
    p.pon(PREV, 0)
    p.etiqueta("dup_bucle")
    p.cmp_slot(PREV, HDR_COUNT).salto("JAE", "dup_fin")
    p.ld(1, PREV).const(7, 64).n("MUL", 1, 7).st(1, TMP)
    p.byte_en(NOMBRES_B, TMP, BA)
    p.cmp_slot(BA, NAME_LEN).salto("JNE", "dup_sig")
    p.pon(K, 0).pon(SAME, 1)
    p.etiqueta("dup_chars")
    p.cmp_slot(K, NAME_LEN).salto("JAE", "dup_chars_fin")
    p.ld(1, NAME_INI).ld(2, K).n("ADD", 1, 2).st(1, TMP2)
    p.byte_en(RESP_B, TMP2, BA)
    sigue = unica("dupmin")
    p.cmp_const(BA, 65).salto("JB", sigue)
    p.cmp_const(BA, 91).salto("JAE", sigue)
    p.ld(1, BA).const(7, 32).n("ADD", 1, 7).st(1, BA)
    p.etiqueta(sigue)
    p.ld(1, PREV).const(7, 64).n("MUL", 1, 7)
    p.const(7, 1).n("ADD", 1, 7).ld(2, K).n("ADD", 1, 2)
    p.st(1, TMP2)
    p.byte_en(NOMBRES_B, TMP2, BB)
    p.cmp_slot(BA, BB).salto("JEQ", "dup_char_sig")
    p.pon(SAME, 0)
    p.etiqueta("dup_char_sig")
    p.inc(K).jmp("dup_chars")
    p.etiqueta("dup_chars_fin")
    p.cmp_const(SAME, 1).salto("JEQ", "falla")
    p.etiqueta("dup_sig")
    p.inc(PREV).jmp("dup_bucle")
    p.etiqueta("dup_fin")
    # Guarda el nombre normalizado.
    p.ld(1, HDR_COUNT).const(7, 64).n("MUL", 1, 7)
    p.st(1, TMP)
    p.ld(7, TMP).ld(1, NAME_LEN)
    p.n("STORE8X", 1, voidc.pack_x(0, 7, 1, NOMBRES_B))
    p.pon(K, 0)
    p.etiqueta("guarda_nombre")
    p.cmp_slot(K, NAME_LEN).salto("JAE", "guarda_fin")
    p.ld(1, NAME_INI).ld(2, K).n("ADD", 1, 2).st(1, TMP2)
    p.byte_en(RESP_B, TMP2, BA)
    sigue = unica("guardamin")
    p.cmp_const(BA, 65).salto("JB", sigue)
    p.cmp_const(BA, 91).salto("JAE", sigue)
    p.ld(1, BA).const(7, 32).n("ADD", 1, 7).st(1, BA)
    p.etiqueta(sigue)
    p.ld(1, HDR_COUNT).const(7, 64).n("MUL", 1, 7)
    p.const(7, 1).n("ADD", 1, 7).ld(2, K).n("ADD", 1, 2)
    p.st(1, TMP2)
    p.ld(7, TMP2).ld(1, BA)
    p.n("STORE8X", 1, voidc.pack_x(0, 7, 1, NOMBRES_B))
    p.inc(K).jmp("guarda_nombre")
    p.etiqueta("guarda_fin")
    p.inc(HDR_COUNT)

    # Cabeceras prohibidas: chunked y
    # cualquier Transfer-Encoding, Location
    # (redireccion) y Content-Encoding.
    for prohibida in ("transfer-encoding",
                      "location",
                      "content-encoding"):
        nombre_es(p, prohibida)
        p.cmp_const(SAME, 1).salto("JEQ", "falla")

    # Content-Type exacto.
    nombre_es(p, "content-type")
    p.cmp_const(SAME, 1).salto("JNE", "no_ct")
    p.cmp_const(CT_OK, 0).salto("JNE", "falla")
    esperado = b"application/ocsp-response"
    p.ld(1, VAL_FIN).ld(2, VAL_INI).n("SUB", 1, 2)
    p.st(1, TMP)
    p.cmp_const(TMP, len(esperado)).salto("JNE", "falla")
    for k, v in enumerate(esperado):
        p.ld(1, VAL_INI).const(7, k).n("ADD", 1, 7)
        p.st(1, TMP2)
        p.byte_en(RESP_B, TMP2, BA)
        p.cmp_const(BA, v).salto("JNE", "falla")
    p.pon(CT_OK, 1)
    p.etiqueta("no_ct")

    # Content-Length decimal estricto.
    nombre_es(p, "content-length")
    p.cmp_const(SAME, 1).salto("JNE", "no_cl")
    p.cmp_const(CL_OK, 0).salto("JNE", "falla")
    p.ld(1, VAL_FIN).ld(2, VAL_INI).n("SUB", 1, 2)
    p.st(1, TMP)
    p.cmp_const(TMP, 0).salto("JEQ", "falla")
    p.cmp_const(TMP, 7).salto("JAE", "falla")
    # Sin cero a la izquierda si largo > 1.
    p.cmp_const(TMP, 1).salto("JEQ", "cl_parse")
    p.byte_en(RESP_B, VAL_INI, BA)
    p.cmp_const(BA, 48).salto("JEQ", "falla")
    p.etiqueta("cl_parse")
    p.pon(CLEN, 0).copia(I, VAL_INI)
    p.etiqueta("cl_bucle")
    p.cmp_slot(I, VAL_FIN).salto("JAE", "cl_fin")
    p.byte_en(RESP_B, I, BA)
    p.cmp_const(BA, 48).salto("JB", "falla")
    p.cmp_const(BA, 58).salto("JAE", "falla")
    p.ld(1, BA).const(7, 48).n("SUB", 1, 7).st(1, DIGITO)
    p.ld(1, CLEN).const(7, 10).n("MUL", 1, 7)
    p.ld(2, DIGITO).n("ADD", 1, 2).st(1, CLEN)
    p.cmp_const(CLEN, CUERPO_MAX + 1).salto("JAE", "falla")
    p.inc(I).jmp("cl_bucle")
    p.etiqueta("cl_fin")
    p.cmp_const(CLEN, 0).salto("JEQ", "falla")
    p.pon(CL_OK, 1)
    p.etiqueta("no_cl")

    p.ld(1, LINE_END).const(7, 2).n("ADD", 1, 7)
    p.st(1, POS).jmp("hdr_bucle")
    p.etiqueta("hdr_fin")
    p.cmp_const(CT_OK, 1).salto("JNE", "falla")
    p.cmp_const(CL_OK, 1).salto("JNE", "falla")
    # Total exacto: ni truncado ni basura.
    p.ld(1, HDR_END).ld(2, CLEN).n("ADD", 1, 2).st(1, TMP)
    p.cmp_slot(TMP, TOTAL).salto("JNE", "falla")
    # Forma DER minima: SEQUENCE.
    p.byte_en(RESP_B, HDR_END, BA)
    p.cmp_const(BA, 0x30).salto("JNE", "falla")

    # 10. Solo ahora escribe el DER exacto.
    p.n("MOV", 2, 0).const(7, RUTA_B).n("ADD", 2, 7)
    p.archivo_abre_escribir(1, 2).st(1, AFD)
    p.cmp_const(AFD, 0).salto("JL", "falla")
    p.pon(HECHO, 0)
    p.etiqueta("escribe")
    p.cmp_slot(HECHO, CLEN).salto("JAE", "escribe_fin")
    p.ld(2, AFD)
    p.n("MOV", 3, 0).const(7, RESP_B).n("ADD", 3, 7)
    p.ld(7, HDR_END).n("ADD", 3, 7)
    p.ld(7, HECHO).n("ADD", 3, 7)
    # r6 es cero siempre (slots): largo en r5.
    p.ld(5, CLEN).ld(7, HECHO).n("SUB", 5, 7)
    p.archivo_escribe(1, 2, 3, 5)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", "falla_escribe")
    p.salto("JEQ", "falla_escribe")
    p.ld(2, HECHO).n("ADD", 2, 1).st(2, HECHO)
    p.jmp("escribe")
    p.etiqueta("escribe_fin")
    p.ld(2, AFD).archivo_sincroniza(1, 2)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "falla_escribe")
    p.ld(2, AFD).archivo_cierra(1, 2)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", "falla_escribe")
    p.pon(AFD, -1)
    p.const(1, 1).n("PRINT", 1)
    p.ld(1, CLEN).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)

    # Escritura fallida: reabre con O_TRUNC
    # pa' no dejar parcial usable.
    p.etiqueta("falla_escribe")
    p.cmp_const(AFD, 0).salto("JL", "falla")
    p.ld(2, AFD).archivo_cierra(1, 2)
    p.n("MOV", 2, 0).const(7, RUTA_B).n("ADD", 2, 7)
    p.archivo_abre_escribir(1, 2).st(1, AFD)
    p.cmp_const(AFD, 0).salto("JL", "falla")
    p.ld(2, AFD).archivo_cierra(1, 2)
    p.pon(AFD, -1)

    # Veto unico 2022: cierra lo abierto, el
    # archivo ya quedo en 0 B desde el paso 1
    # (o re-truncado arriba), imprime y sale 9.
    p.etiqueta("falla")
    p.cmp_const(FD, 0).salto("JL", "falla_sin_fd")
    p.ld(4, FD).externa_cierra(1, 4)
    p.etiqueta("falla_sin_fd")
    p.const(1, 0).n("PRINT", 1)
    p.const(1, ERR).n("PRINT", 1)
    p.const(7, 9).n("EXIT", 7)
    return p


if __name__ == "__main__":
    prog = construye()
    with open(os.path.join(
            ECO, "ocsp-red-signos.signos"), "w",
            encoding="utf-8") as f:
        f.write(prog.signos() + "\n")
    print(f"ocsp-red-signos.signos: "
          f"{len(prog.nodes) + 1} nodos")
