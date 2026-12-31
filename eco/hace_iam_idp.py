#!/usr/bin/env python3
# void v177 endurecimiento IdP (S-21), sin op nuevo:
# solo ENOENT es archivo ausente en _lee_archivo (permiso,
# symlink fuera del cwd y demas errores de apertura son
# falla, nunca semilla); marcador
# <estado>.inicializado escrito antes del primer estado
# y creado al arrancar con estado valido pre-parche, de
# modo que borrar el estado ya no resucita el directorio
# desde la semilla (borrar estado y marcador si, limite
# sin ancla externa); lectura/escritura de red en claro
# con poll y plazo (servidor 10 s total por operacion,
# trozo 5 s; cliente poll 5 s por trozo, sin llave
# tiempo), incluido el byte extra/EOF; reto vigente de
# otro token no se reemplaza en silencio. Sin rename en
# ARCHIVO no hay persistencia atomica: corte a mitad de
# escribir estado corrompe y el arranque falla cerrado.
# Auth cliente op1/op4: credencial RSA separada,
# publica fijada en servidor/cliente, privada solo
# en cwd cliente; trailer VOID-IDA firmado con
# audiencia del modulo IdP, contador monotono
# persistente en ambos lados y ventana 60 s.
# Sin auth valida: codigo 11, sin foto ni reto.
# void v130 IAM fuera de loopback en entorno
# de prueba, sin op nuevo: eco/iam-idp-tls-
# externo es el cliente v99 con destino
# 198.19.0.2:18460 id 130 clavado en la llave
# EXTERNA con revocacion fail-closed y pin
# SPKI/modulo fijados, config
# VOID-IAM-IDP-TLS-EXTERNO1. La IP es la
# no-loopback de esta maquina (host0), no un
# proveedor IAM real (sin credenciales Entra/
# Okta/Keycloak, no se finge): eco/proxy-
# externo.py escucha en esa IP y reenvia TCP
# crudo sin descifrar TLS a eco/idp-tls en
# 127.0.0.1:18447, que sigue loopback detras
# del proxy. Pa otra IP: cambiar
# IP_IDP_TLS_EXTERNO en hace_tls.py y
# regenerar signos/ELF/ARM (la IP va clavada
# en la llave, no en config). Viejos nodo a
# nodo intactos: externo solo emite con su
# flag. Limites: IP de prueba de esta
# maquina, servidor loopback tras proxy,
# proveedor IAM real pendiente, limites TLS
# v99, ARM simulador. En esta maquina el
# gateway intercepta connect no-loopback:
# verifica_v130 entrega con shim ptrace de
# prueba a 127.0.0.2 y prueba escucha en
# 198.19.0.2; sin intercept va directo.
# void v110 retiro automatico pin viejo, sin
# op nuevo: eco/iam-idp-tls-retira6 es el
# cliente doble pin v109 con destino
# ::1:18456 (el IdP caliente6 v109, sin
# servidor nuevo) id 110 clavado en la llave
# EXTERNA6 en dos nodos con revocacion
# fail-closed y config
# VOID-IAM-IDP-TLS-RETIRA6-1. Lee
# tls-pin-doble.txt del cwd en VOID-PIN2 de
# 1166 B (par1 viejo, par2 nuevo) o VOID-PIN1
# de 588 B ya retirado, validado antes de
# conectar (malo 2012 sin conectar). Solo si
# el handshake entero calza con el par2 nuevo
# reescribe el mismo archivo como VOID-PIN1
# con solo el par2 (trunca, escribe, fsync,
# cierra, relee byte a byte) antes de mandar
# aplicacion; si el retiro falla sale 0 2014
# exit 9 sin aplicacion. Con par1 viejo,
# tercero/cruzado 2001 o revocacion el
# archivo queda intacto, y ya en VOID-PIN1
# el cert viejo rechaza 2001 y no se
# reescribe nada. Viejos nodo a nodo
# intactos: retira solo emite con su flag.
# Limites: orden par1/par2 es contrato del
# operador, sin rename un corte a mitad de
# reescritura deja archivo rasgado que
# rechaza 2012 (fail-closed, hay que
# redistribuir el pin), solo ::1 puerto fijo
# 18456, limites TLS v99, ARM simulador.
# void v109 recarga certificado en caliente
# IPv6, sin op nuevo: eco/idp-tls-caliente6 es
# el IdP TLS en paralelo IPv6 v103/v107 (RED6
# ::1, llave red6, V6ONLY) con config
# VOID-IDP-TLS-CALIENTE6-PAR1 que relee y
# valida cert+clave TLS de las rutas de config
# en signos antes de CADA handshake, en la
# replica privada de cada obrero: rotar A->B
# es reemplazar los archivos, sin reiniciar ni
# recompilar; cert basura o clave que no calza
# a mitad de corrida vetan solo esa conexion
# fail-closed y el pool sigue, la siguiente
# buena entra. Al arrancar valida antes de
# escuchar en ::1:18456 (cert malo/ausente
# 2013, clave que no calza 2011, sin escuchar).
# eco/iam-idp-tls-caliente6 es el cliente doble
# pin v107 con destino ::1:18456 id 109 clavado
# en la llave EXTERNA6 en dos nodos con
# revocacion fail-closed y doble pin VOID-PIN2
# de tls-pin-doble.txt del cwd validado antes
# de conectar (malo 2012 sin conectar,
# tercero/cruzado 2001). Viejos nodo a nodo
# intactos: caliente+ipv6 solo emite con ambos
# flags. Limites: recarga por conexion (no
# empuje ni SIGHUP), ventana doble pin hasta
# retirar el viejo, reemplazo no atomico
# cert+clave puede vetar en el interin, solo
# ::1 (no dual-stack ni publico), limites TLS
# v99, ARM simulador.
# void v108 recarga certificado en caliente,
# sin op nuevo: eco/idp-tls-caliente es el IdP
# TLS en paralelo v102/v106 (config
# VOID-IDP-TLS-CALIENTE-PAR1) que relee y
# valida cert+clave TLS de las rutas de config
# en signos antes de CADA handshake, en la
# replica privada de cada obrero: rotar es
# reemplazar los archivos, sin reiniciar ni
# recompilar; cert/clave malos a mitad de
# corrida cierran solo esa conexion
# (fail-closed, veto) y el pool sigue, la
# siguiente conexion buena entra. Al arrancar
# sigue validando antes de escuchar (2013/
# 2011 sin escuchar). eco/iam-idp-tls-caliente
# es el cliente doble pin v106 con destino
# 127.0.0.1:18455 id 108. Viejos nodo a nodo
# intactos: caliente solo emite con el flag.
# Limites: recarga por conexion (no empuje ni
# SIGHUP), ventana doble pin hasta retirar el
# viejo, reemplazo no atomico cert+clave puede
# vetar conexiones en el interin, solo
# 127.0.0.1, limites TLS v99, ARM simulador.
# void v107 rotacion IdP TLS IPv6, sin op nuevo:
# eco/idp-tls-rota6 es el IdP TLS en paralelo
# IPv6 v103 (RED6 ::1, llave red6, V6ONLY) cuyo
# certificado y clave TLS salen de rutas de
# config (VOID-IDP-TLS-ROTA6-PAR1: clientes,
# obreros, puerto, semilla, llave IdP, estado,
# clave TLS, cert TLS) y se validan en signos
# antes de escuchar (cert malo/ausente 2013,
# clave que no calza 2011, sin escuchar);
# eco/iam-idp-tls-doble6 es el cliente v99 con
# destino ::1:18454 id 107 clavado en la llave
# EXTERNA6 en dos nodos con revocacion
# fail-closed y doble pin VOID-PIN2 de
# tls-pin-doble.txt del cwd validado antes de
# conectar (malo 2012 sin conectar,
# tercero/cruzado 2001). Asi el IdP IPv6 rota
# A->B sin corte de cliente ni recompilar,
# mismo ELF y mismo doble pin, con pool, foto
# seqlock, aprobacion de un solo uso y recibo
# firmado identicos a v102/v103/v106. Ningun
# cert/pin/modulo/clave TLS vive en estos
# grafos; la privada nunca en
# signos/grafo/catalogo. Los IdP
# v98/v99/v102/v103/v105/v106 quedan nodo a
# nodo intactos: rota+ipv6 y doble+ipv6 solo
# emiten con ambos flags. Limites: reiniciar
# pa' rotar, sin recarga en caliente, ventana
# de confianza doble hasta retirar el pin
# viejo, solo ::1 (no dual-stack ni publico),
# limites TLS v99, ARM simulador.
# void v106 rotacion doble pin IdP TLS, sin op
# nuevo: eco/idp-tls-rota es el IdP TLS en
# paralelo v102 cuyo certificado y clave TLS
# salen de rutas de config (VOID-IDP-TLS-ROTA-
# PAR1: clientes, obreros, puerto, semilla,
# llave IdP, estado, clave TLS, cert TLS) y se
# validan en signos antes de escuchar (cert
# malo/ausente 2013, clave que no calza 2011,
# sin escuchar); eco/iam-idp-tls-doble es el
# cliente v99 con destino 127.0.0.1:18453 id 106
# clavado en la llave EXTERNA y doble pin
# VOID-PIN2 de tls-pin-doble.txt del cwd
# validado antes de conectar (malo 2012 sin
# conectar, tercero/cruzado 2001). Asi el IdP
# rota A->B sin corte de cliente ni recompilar,
# mismo ELF y mismo doble pin, con pool, foto
# seqlock, aprobacion de un solo uso y recibo
# firmado identicos a v102. Ningun cert/pin/
# modulo/clave TLS vive en estos grafos; la
# privada nunca en signos/grafo/catalogo. Los
# IdP v98/v99/v102/v103 quedan nodo a nodo
# intactos: las ramas rota solo emiten con
# rota=True. Limites: reiniciar pa' rotar, sin
# recarga en caliente, ventana de confianza
# doble hasta retirar el pin viejo, solo
# 127.0.0.1, limites TLS v99, ARM simulador.
# void v103 IdP TLS IPv6 en paralelo en signos,
# sin op nuevo: eco/idp-tls-par6 es el servidor
# paralelo v102 espejo sobre RED6 de v95 (escucha
# solo ::1, llave red6 en vez de red, V6ONLY: no
# acepta IPv4) con el mismo pool de obreros 1..8,
# replica de arena, foto seqlock y confirmacion
# optimista; eco/iam-idp-tls6 es el cliente v99
# espejo sobre EXTERNA6 de v90/v91 con destino
# ::1:18449 id 103 clavado en la llave en dos
# nodos y la misma revocacion fail-closed, pin
# SPKI y modulo fijados. Config servidor
# VOID-IDP-TLS6-PAR1 y cliente
# VOID-IAM-IDP-TLS6-1; protocolo VOID-IDQ/VOID-IDP,
# reto, aprobacion de un solo uso y recibo/foto
# firmados identicos a v99/v102. El paralelo IPv4
# v102 y el secuencial v99 quedan intactos pa'
# regresion. Limites: solo ::1 (no es servidor
# publico ni dual-stack; la direccion no viaja
# en el grafo y no se puede expresar otra),
# certificado con SAN solo 127.0.0.1 (el pin SPKI
# manda, el nombre ::1 no calza en verificacion
# de nombre), replica de arena por obrero, foto
# por peticion, reintentos bajo contencion y los
# limites TLS de v99 heredados.
# void v102 IdP TLS en paralelo en signos, sin op
# nuevo: eco/idp-tls-par es el servidor v99 con
# pool de obreros (llave hilo) que aceptan en
# paralelo sobre el mismo 127.0.0.1. Cada obrero
# corre en una replica privada de la arena (r0
# desplazado por obrero): handshake TLS, lectura
# y proceso IAM/RSA van en paralelo de verdad.
# El estado canonico vive en la rebanada 0: al
# despachar una peticion el obrero toma foto del
# estado con seqlock de version, procesa sobre la
# foto y al responder confirma solo si la version
# no cambio y hubo mutacion persistida; si cambio,
# reintenta la misma peticion ya leida sobre foto
# fresca (la aprobacion de un solo uso se consume
# una sola vez: el perdedor reintenta y ve replay).
# La persistencia se firma fuera del candado y el
# archivo de estado se escribe dentro, antes de
# responder. Sin mutacion (consulta/veto) la
# respuesta vale en el instante de la foto.
# Config VOID-IDP-TLS-PAR1: clientes, obreros
# 1..8, puerto y las 4 rutas de v99. v99 secuencial
# queda intacto pa' regresion. Limites: replica
# de arena por obrero (memoria), foto de estado
# por peticion, reintentos bajo contencion de
# mutaciones, un suite/grupo/firma y demas
# limites TLS de v99 heredados.
# void v99 IdP sobre TLS 1.3 en signos, sin op
# nuevo: eco/idp-tls y eco/iam-idp-tls componen
# el IdP v98 entero (directorio, estado firmado,
# reto efimero v97, recibo/foto firmados) con el
# TLS de hace_tls (X25519 + ChaCha20-Poly1305 +
# SHA-256, firma PSS). El cliente clava destino
# 127.0.0.1:18447 id 99 en la llave EXTERNA con
# revocacion fail-closed y pin SPKI/modulo del
# certificado; el servidor escucha solo
# 127.0.0.1 con llave RED en el puerto de config
# y lee su clave TLS PEM de la ruta de config
# con archivo.leer, validada contra el modulo
# fijado. La peticion/respuesta VOID-IDQ/VOID-IDP
# v98 viaja exacta, fragmentada en registros de
# aplicacion de hasta 4000 B con sobrante entre
# cabecera y payload; sobrante tras el payload
# es formato en el servidor y respuesta mala en
# el cliente, y el cliente exige close_notify
# tras la respuesta antes de escribir nada.
# Handshake fresco por conexion (azar del
# kernel), error TLS por conexion en el servidor
# cuenta veto sin tumbarlo ni cambiar estado, y
# en el cliente sale 0 <codigo TLS> exit 9 con
# recibo intacto. v98 en claro queda intacto
# pa' regresion. Limites: un suite/grupo/firma
# como v84/v89, certificado unico sin cadena/
# SNI/ALPN/PSK/HRR/KeyUpdate (registros
# handshake tras Finished se saltan, maximo 8),
# extra en registro posterior a la peticion no
# se procesa ni se detecta antes de responder
# (la conexion se cierra tras la respuesta),
# privadas en archivo 0600 sin HSM y Montgomery
# no tiempo constante heredado.
# void v98 IdP local real en signos, sin op nuevo:
# eco/idp-local es un servidor de identidad solo
# 127.0.0.1 con llave RED que mantiene directorio
# de usuarios/sesiones en memoria y estado firmado
# persistente en el cwd; eco/iam-idp es el cliente
# que propone desde CSV estricto v93. La aprobacion
# es la efimera v97 exacta: reto VOID-AI2 con nonce
# 128 bits de AZAR y ventana monotonica 300000 ms
# emitido por el servidor, firmado por
# eco/aprueba-efimero y revocable con
# eco/revoca-efimero (VOID-AIR), sin tocar esos
# programas. Sin aprobacion valida el servidor veta
# y no cambia estado; con aprobacion vigente aplica
# de verdad sobre su directorio (accion 1 sesiones
# a 0, accion 2 privilegio a 1, accion 3 activo a 0
# y sesiones a 0), consume el reto en el servidor
# antes de responder y devuelve recibo VOID-IDR
# firmado RSA-2048/SHA-256 con la llave del IdP,
# distinta de la del aprobador: el cliente fija la
# publica del IdP en el grafo y el servidor fija la
# del aprobador. Replay, revocacion y expiracion
# rechazan en el servidor, no en archivos del
# cliente: restaurar el cwd del cliente no resucita
# nada porque el consumo vive en el servidor y en
# su estado VOID-IDE firmado (directorio, reto
# pendiente/revocado/consumido y secuencia), que se
# escribe y sincroniza antes de responder cada
# mutacion y se verifica al arrancar; estado
# presente pero torcido o de otra llave sale 9 sin
# caer a la semilla. Consulta devuelve foto
# VOID-IDS firmada del directorio pa' auditar el
# cambio. Limites honestos: maximo 10000 usuarios
# (el CSV offline v97 llega a 100000), una conexion
# a la vez, conexiones acotadas por config, TCP
# local en claro sin TLS (la firma autentica
# aprobacion y recibo, no cifra), privada del IdP
# en archivo local 0600 sin HSM y Montgomery no
# tiempo constante heredado. Sin emojis.
import os, struct, sys
from contextlib import contextmanager

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import voidc
import hace_firma as hf
import hace_tls as ht
import hace_iam_csv as hc
from hace_iam import pon_bytes, FNV_BASE, FNV_PRIMO
from hace_iam_csv import CABECERA, MAGIA_PROP

N_MAX = 10000
NOMBRE_MAX = 32
TAM_CSV_MAX = len(CABECERA) + 2 + N_MAX * 76
VENTANA = hf.VENTANA_IAM_MS

MAGIA_REQ = int.from_bytes(b"VOID-IDQ", "little")
MAGIA_RESP = int.from_bytes(b"VOID-IDP", "little")
MAGIA_CONT = int.from_bytes(b"VOID-IDC", "little")
MAGIA_RETO = int.from_bytes(hf.MAGIA_PROP2_IAM, "little")
MAGIA_REVOCA = int.from_bytes(hf.MAGIA_REVOCA_IAM,
                              "little")
MAGIA_RECIBO = int.from_bytes(b"VOID-IDR", "little")
MAGIA_FOTO = int.from_bytes(b"VOID-IDS", "little")
MAGIA_ESTADO = int.from_bytes(b"VOID-IDE", "little")
MAGIA_AUTH = int.from_bytes(b"VOID-IDA", "little")
VENTANA_AUTH = 60000
AUTH_CUERPO = 96
AUTH_TOTAL = AUTH_CUERPO + 256

# Codigos de respuesta del servidor.
COD_EJECUTADO = 0
COD_RETO = 1
COD_REPLAY = 3
COD_REVOCADA = 4
COD_EXPIRACION = 5
COD_FIRMA = 6
COD_NO_CALZA = 7
COD_REVOCA_BASURA = 8
COD_CONSULTA = 9
COD_FORMATO = 10
COD_NO_AUTENTICADO = 11

ERR_CABECERA = 4001
ERR_TAMANO = 4002
ERR_REGISTRO = 4003
ERR_RECIBO = 4004
ERR_PROPUESTA = 4005
ERR_AZAR = 4006
ERR_ESTADO = 4007
ERR_RED = 4008
ERR_RESPUESTA = 4009

LLAVES_SERVIDOR = ["LLAVE_DISCO_LEER",
                   "LLAVE_ARCHIVO_LEER",
                   "LLAVE_ARCHIVO_ESCRIBIR",
                   "LLAVE_RED", "LLAVE_AZAR",
                   "LLAVE_TIEMPO", "HUMANO_APRUEBA"]
# v102: el paralelo suma llave hilo, nada mas.
LLAVES_SERVIDOR_PAR = LLAVES_SERVIDOR + ["LLAVE_HILO"]
# v103: el paralelo IPv6 cambia red por red6.
LLAVES_SERVIDOR_PAR6 = [
    "LLAVE_RED6" if d == "LLAVE_RED" else d
    for d in LLAVES_SERVIDOR_PAR]
LLAVES_CLIENTE = ["LLAVE_DISCO_LEER",
                  "LLAVE_ARCHIVO_LEER",
                  "LLAVE_ARCHIVO_ESCRIBIR",
                  "LLAVE_RED", "HUMANO_APRUEBA",
                  "LLAVE_TIEMPO", "SIN_AZAR"]
# Cliente TLS v99: sin llave red (no escucha ni
# conecta a puerto de config), destino clavado
# en la llave EXTERNA y azar pa' el handshake.
LLAVES_CLIENTE_TLS = ["LLAVE_DISCO_LEER",
                      "LLAVE_ARCHIVO_LEER",
                      "LLAVE_ARCHIVO_ESCRIBIR",
                      "HUMANO_APRUEBA",
                      "LLAVE_TIEMPO",
                      "LLAVE_AZAR"]
TROZO_TLS = 4000

RUTA_PRIVADA_IDP = os.path.join(ECO,
                                "clave-idp-privada.txt")
RUTA_PUBLICA_IDP = os.path.join(ECO,
                                "clave-idp-publica.txt")
RUTA_PRIVADA_CLI = os.path.join(
    ECO, "clave-cliente-idp-privada.txt")
RUTA_PUBLICA_CLI = os.path.join(
    ECO, "clave-cliente-idp-publica.txt")


def genera_llave_idp(forzar=False):
    # Llave del IdP separada de la del aprobador:
    # el servidor la lee de su cwd al correr y el
    # cliente fija solo la publica en el grafo.
    while True:
        p, q = hf._primo(1024), hf._primo(1024)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != 2048:
            continue
        phi = (p - 1) * (q - 1)
        try:
            d = pow(hf.EXPONENTE, -1, phi)
        except ValueError:
            continue
        break
    if os.path.lexists(RUTA_PRIVADA_IDP) \
            or os.path.lexists(RUTA_PUBLICA_IDP):
        if not forzar:
            raise FileExistsError(
                "ya existe llave IdP: no se rota en silencio")
        for ruta in (RUTA_PRIVADA_IDP, RUTA_PUBLICA_IDP):
            if os.path.islink(ruta):
                raise ValueError(
                    "llave symlink no se pisa: " + ruta)
            if os.path.exists(ruta):
                os.remove(ruta)
    fd = os.open(RUTA_PRIVADA_IDP,
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                 0o600)
    with os.fdopen(fd, "w",
                   encoding="utf-8") as f:
        f.write("# void llave privada IdP RSA-2048 "
                "v98: no compartir\n"
                f"n={n:0512x}\ne={hf.EXPONENTE}\n"
                f"d={d:0512x}\n")
    with open(RUTA_PUBLICA_IDP, "w",
              encoding="utf-8") as f:
        f.write("# void llave publica IdP RSA-2048 "
                f"v98\nn={n:0512x}\n"
                f"e={hf.EXPONENTE}\n")
    return n, hf.EXPONENTE, d


def lee_llave_idp():
    if not os.path.exists(RUTA_PRIVADA_IDP):
        raise SystemExit(
            "falta la privada IdP: no se genera "
            "ni se rota la publica en silencio")
    datos = {}
    for linea in open(RUTA_PRIVADA_IDP,
                      encoding="utf-8"):
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.strip().split("=", 1)
            datos[k] = v
    return (int(datos["n"], 16), int(datos["e"]),
            int(datos["d"], 16))


def lee_publica_idp():
    if not os.path.exists(RUTA_PUBLICA_IDP):
        raise SystemExit(
            "falta la publica IdP: no se genera "
            "clave en silencio")
    datos = {}
    for linea in open(RUTA_PUBLICA_IDP,
                      encoding="utf-8"):
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.strip().split("=", 1)
            datos[k] = v
    return int(datos["n"], 16), int(datos["e"])


def _genera_llave(ruta_privada, ruta_publica,
                  etiqueta):
    while True:
        p, q = hf._primo(1024), hf._primo(1024)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != 2048:
            continue
        phi = (p - 1) * (q - 1)
        try:
            d = pow(hf.EXPONENTE, -1, phi)
        except ValueError:
            continue
        break
    with open(ruta_privada, "w",
              encoding="utf-8") as f:
        f.write(f"# void llave privada {etiqueta} "
                "RSA-2048: no compartir\n"
                f"n={n:0512x}\ne={hf.EXPONENTE}\n"
                f"d={d:0512x}\n")
    os.chmod(ruta_privada, 0o600)
    with open(ruta_publica, "w",
              encoding="utf-8") as f:
        f.write(f"# void llave publica {etiqueta} "
                f"RSA-2048\nn={n:0512x}\n"
                f"e={hf.EXPONENTE}\n")
    return n, hf.EXPONENTE, d


def genera_llave_cliente():
    # Credencial de cliente separada de aprobador
    # e IdP: privada solo en cwd del cliente al
    # desplegar; aqui solo pa' copias de prueba.
    return _genera_llave(RUTA_PRIVADA_CLI,
                         RUTA_PUBLICA_CLI,
                         "cliente IdP")


def lee_llave_cliente():
    if not os.path.exists(RUTA_PRIVADA_CLI):
        raise SystemExit("falta privada cliente IdP: no se genera en silencio")
    datos = {}
    for linea in open(RUTA_PRIVADA_CLI,
                      encoding="utf-8"):
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.strip().split("=", 1)
            datos[k] = v
    return (int(datos["n"], 16), int(datos["e"]),
            int(datos["d"], 16))


def lee_publica_cliente():
    if not os.path.exists(RUTA_PUBLICA_CLI):
        raise SystemExit("falta publica cliente IdP")
    datos = {}
    for linea in open(RUTA_PUBLICA_CLI,
                      encoding="utf-8"):
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.strip().split("=", 1)
            datos[k] = v
    return int(datos["n"], 16), int(datos["e"])


# Slots propios 1000.. (bytes 8000.. de la arena):
# no chocan con RSA reubicado +256 (slots <480),
# config de hace_firma (2500..2535) ni IAM (2600..).
(BASE_CSV, TAM_CSV, N, PROP, ACC1, ACC2, ACC3,
 TOKEN, I, J, K, POS_C, CAMPO, VAL, DIGITOS,
 NOM_LEN, NOM_FNV, PREV, BYTE_C, LIM_DIG, AVANCE,
 ID_ANT, F_ID, F_RIESGO, F_ACTIVO, F_PRIV, F_DIAS,
 F_SES, ACCION, MOTIVO, IDXQ, H_OWN, FNV_IN,
 FNV_OFF, FNV_LEN, FNV_I, TMPV, TMP2, OFF_C, FD_C,
 LEIDO, ESCRITO_C, CTX, CODIGO_ERROR, CODIGO_RESP,
 CLIENTES, SERVIDAS, EJEC_TOTAL, VETOS_TOTAL,
 ESCUCHA_FD, CONN_FD, PUERTO_C, MODO_C, OP_C,
 CONT_LEN, APR_LEN, REV_LEN, PAY_LEN, PEND_ESTADO,
 NONCE_LO, NONCE_HI, EMITIDA, EXPIRA, AHORA,
 SECUENCIA, FNV_RETO, PEND_TOKEN, PEND_PROP,
 PEND_ACC1, PEND_ACC2, PEND_ACC3, EXP_PROP,
 EXP_ACC1, EXP_ACC2, EXP_ACC3, EXP_TOKEN, CALZA,
 VALIDO_C, VALIDO_RSA, MSG_OFF, MSG_LEN, SIG_OFF,
 MOD_OFF, CONT_OFF, RETO_OFF, RETO_LEN, REV_OFF,
 N_C, PROP_C, ACC1_C, ACC2_C, ACC3_C, TOKEN_C,
 NONCE_R_LO, NONCE_R_HI, EMITIDA_R, EXPIRA_R,
 FNV_RETO_R, USER_IDX, PROP_IDX, EJECUTADAS,
 AZAR_HECHO, RUTA1, RUTA2, RUTA3, RUTA4, RUTA5,
 RUTA6, RUTA7, ESTADO_LEN, ACTIVOS_C, SES_TOTAL,
 DESACT_C, FNV_DIR, SRC_OFF, DEST_OFF, CMP_LEN,
 IGUALES, CUERPO_LEN, FOTO_LEN) = range(1000, 1120)
(RESP_PROP, RESP_TOKEN, RESP_NONCE_LO,
 RESP_NONCE_HI, RESP_EMITIDA, RESP_EXPIRA,
 PEND_LEN, CONT_N, CONT_PROP, CONT_ACC1,
 CONT_ACC2, CONT_ACC3, CONT_TOKEN) = range(1120, 1133)
# Slots v99 aplicacion TLS (bytes 9064..9192, sin
# chocar buffers ni slots TLS/hace_firma).
(APP_DEST, APP_LEN, APP_SRC, APP_HECHO, APP_OFF,
 APP_DISP, APP_TICKETS, APP_CHUNK, APP_KEY_LEE,
 APP_IV_LEE, APP_SEQ_LEE, APP_KEY_ENVIA,
 APP_IV_ENVIA, APP_SEQ_ENVIA, FASE_TLS,
 RESP_LISTA) = range(1133, 1149)
# Slots v102 paralelo (privados por replica salvo
# PAR_BASE, que apunta a la rebanada canonica 0).
(PAR_BASE, PAR_IDX, PAR_OBREROS, PAR_MODO,
 PAR_VERSION, PAR_SNAP, PAR_PERSISTE,
 PAR_ESTADO_LEN, PAR_SRC, PAR_DST, PAR_LEN,
 PAR_I, PAR_TMP, PAR_I_MAIN,
 PAR_ASA) = range(1149, 1164)
# Slots endurecimiento v177 (S-21): marcador de
# inicializacion y plazo de red. Libres: TLS vive
# en 2600+, RSA reubicado <480, config 2500..
(RUTA_MARCADOR, PLAZO_FIN, POLL_TMP) = range(
    1164, 1167)
# Slots auth cliente op1/op4.
(AUTH_ULTIMO, AUTH_CONTADOR, AUTH_EMITIDA,
 AUTH_EXPIRA, AUTH_TOKEN, AUTH_LEN,
 AUTH_OFF, AUTH_AUDIENCIA,
 RUTA_CONTADOR) = range(1167, 1176)
PLAZO_RED_MS = 10000   # total por lectura/escritura
PLAZO_TROZO_MS = 5000  # poll maximo por trozo
MARCADOR_TXT = b"VOID-IDP-INICIALIZADO1\n"

# Buffers comunes (bytes de arena). Slots de config
# de hace_firma viven en 20000..20936 y su copia de
# config en 32768..40960: nada propio cae ahi.
HDR_B = 12288
MOD_APR_B = 16384
MOD_IDP_B = 16640
MOD_CLI_B = 16896  # hueco 16896..17152
D_SAVE_B = 17408
NONCE_B = 18448
POLL_B = 18560         # pollfd de 8 B
MARCADOR_B = 18688     # ruta del marcador, 1024 B
MARCADOR_TXT_B = 19712  # contenido del marcador
LLAVE_TXT_B = 24576        # 8192 B, hasta 32768
CFG_B = 32768

# Servidor.
S_USERS_B = 65536
S_EXP_B = 720896
S_PEND_B = 1056768
S_REQ_B = 1392640
S_RESP_B = 2097152
S_RESP_PAY_B = S_RESP_B + 96
S_ESTADO_B = 2752512
S_CSV_B = 3801088
S_RSA_B = 5242880
S_TABLA_B = S_RSA_B + 131072
S_ARENA = 8388608
REQ_MAX = 64 + (64 + 32 * N_MAX) + \
    (96 + 32 * N_MAX + 256) + 320 + AUTH_TOTAL
RESP_PAY_MAX = 96 + 56 * N_MAX + 8 + 256
ESTADO_MAX = 128 + 64 * N_MAX + 96 + 32 * N_MAX \
    + 8 + 256
assert S_USERS_B + 64 * N_MAX <= S_EXP_B
assert S_EXP_B + 32 * N_MAX <= S_PEND_B
assert S_PEND_B + 96 + 32 * N_MAX <= S_REQ_B
assert S_REQ_B + REQ_MAX <= S_RESP_B
assert S_RESP_PAY_B + RESP_PAY_MAX <= S_ESTADO_B
assert S_ESTADO_B + ESTADO_MAX <= S_CSV_B
assert S_CSV_B + TAM_CSV_MAX <= S_RSA_B
assert S_TABLA_B + 64 * 520 <= S_ARENA

# v102: cada obrero replica la arena TLS entera
# (S_ARENA + 262144 del reubicado TLS); la
# rebanada 0 es el estado canonico y tras las
# rebanadas maximas vive la zona compartida:
# candado, ticket, version seqlock, activos,
# maximo, contadores, reintentos y asas.
PAR_STRIDE = S_ARENA + 262144
PAR_MAX_OBREROS = 8
PAR_SHARED_OFF = PAR_STRIDE * (PAR_MAX_OBREROS + 1)
PAR_ARENA = PAR_SHARED_OFF + 65536
(SH_LOCK, SH_TICKET, SH_VERSION, SH_ACTIVOS,
 SH_MAXIMO, SH_SERVIDAS, SH_EJEC, SH_VETOS,
 SH_REINTENTOS) = range(0, 72, 8)
SH_ASAS = 128
# Slots de estado que foto/confirmacion copian
# entre canonico y replica (el resto es privado
# por conexion o constante tras el arranque).
PAR_SLOTS_ESTADO = (N, PEND_ESTADO, NONCE_LO,
                    NONCE_HI, EMITIDA, EXPIRA,
                    SECUENCIA, FNV_RETO,
                    PEND_TOKEN, PEND_PROP,
                    PEND_ACC1, PEND_ACC2,
                    PEND_ACC3, PEND_LEN,
                    AUTH_ULTIMO)

# Cliente.
C_PROP_B = 65536
C_CONT_B = 393216
C_APR_B = 720896
C_REV_B = 1048576
C_REQ_B = 1114112
C_RESP_B = 1769472
C_RESP_PAY_B = C_RESP_B + 96
C_RSA_B = 2621440
C_CSV_B = 2752512
C_TABLA_B = 3801088
C_ARENA = 4194304
assert C_PROP_B + 32 * N_MAX <= C_CONT_B
assert C_CONT_B + 64 + 32 * N_MAX <= C_APR_B
assert C_APR_B + 96 + 32 * N_MAX + 256 <= C_REV_B
assert C_REV_B + 320 <= C_REQ_B
assert C_REQ_B + REQ_MAX <= C_RESP_B
assert C_RESP_PAY_B + RESP_PAY_MAX <= C_RSA_B
assert C_CSV_B + TAM_CSV_MAX <= C_TABLA_B
assert C_TABLA_B + 64 * 520 <= C_ARENA
assert MOD_CLI_B + 256 <= D_SAVE_B


class R(hf.P):
    def inc_slot(self, slot):
        return self.inc(slot)

    def cmp_const(self, slot, v):
        return self.ld(1, slot).const(7, v).n(
            "CMP", 1, 7)

    def cmp_slot(self, a, b):
        return self.ld(1, a).ld(2, b).n("CMP", 1, 2)

    def red_apaga(self, dst, fd, como):
        return self.n("RED", dst,
                      voidc.pack_red_apaga(fd, como))

    def red_espera(self, dst, ptr, nfds, timeout):
        # RED ESPERA: poll(ptr, nfds, timeout_ms).
        return self.n("RED", dst,
                      voidc.pack_red_espera(
                          ptr, nfds, timeout))

    # EXTERNA v99 pa' las subrutinas TLS cliente;
    # transporte6=True (v103) emite EXTERNA6 con
    # el mismo paquete de sub-ops, como v91.
    transporte6 = False

    def _op_externa(self):
        return ("EXTERNA6" if self.transporte6
                else "EXTERNA")

    def externa_conecta(self, dst, buf):
        return self.n(self._op_externa(), dst,
                      voidc.pack_externa_conecta(buf))

    def externa_lee(self, dst, fd, buf, largo):
        return self.n(self._op_externa(), dst,
                      voidc.pack_externa_io(
                          "LEE", fd, buf, largo))

    def externa_escribe(self, dst, fd, buf, largo):
        return self.n(self._op_externa(), dst,
                      voidc.pack_externa_io(
                          "ESCRIBE", fd, buf, largo))

    def externa_cierra(self, dst, fd):
        return self.n(self._op_externa(), dst,
                      voidc.pack_externa_cierra(fd))


_SLOTS_RSA = (
    "BASE", "TOTAL", "MLEN", "MSG", "SIGP", "NP",
    "VALIDO", "BLOQUE", "NBLOQUES", "I", "J", "BIT",
    "POS", "BYTEV", "OFF_A", "OFF_B", "CMP_RES",
    "ACARREO", "T1", "T2", "T3", "T4", "T5", "T6",
    "PASO", "ESPERA", "NINV", "CONT", "H0", "W0",
    "A_", "B_", "C_", "D_", "E_", "F_", "G_", "H_",
    "K0")
_BUFFERS_RSA = (
    "BLOQUE_B", "DIGEST_B", "ARR_N", "ARR_SIG",
    "ARR_RES", "ARR_ACC", "ARR_OPER", "ARR_MULA",
    "ARR_MULB", "ARR_T", "EM_B", "N_B", "ARR_D",
    "CAB_B", "REVOCA_B")


@contextmanager
def _reubicado(rsa_b, tabla_b=None,
               desplaza_slots=True):
    # Workspace RSA de hace_firma reubicado al
    # autorar: slots +256 y buffers +rsa_b, pa' que
    # verificar y firmar compartan subrutinas sin
    # pisar slots propios ni buffers del programa.
    # v99 desplaza_slots=False: buffers +rsa_b sin
    # mover slots, pa' compartir las subrutinas
    # Montgomery/SHA con el TLS compuesto, que
    # referencia los slots de hace_firma tal cual.
    viejos = {}
    for nombre in _SLOTS_RSA:
        viejos[nombre] = getattr(hf, nombre)
        if desplaza_slots:
            setattr(hf, nombre, viejos[nombre] + 256)
    for nombre in _BUFFERS_RSA:
        viejos[nombre] = getattr(hf, nombre)
        setattr(hf, nombre, viejos[nombre] + rsa_b)
    viejos["LLAVE_B"] = hf.LLAVE_B
    hf.LLAVE_B = LLAVE_TXT_B
    viejos["TABLA_VENT"] = hf.TABLA_VENT
    if tabla_b is not None:
        hf.TABLA_VENT = tabla_b
    try:
        yield
    finally:
        for nombre, valor in viejos.items():
            setattr(hf, nombre, valor)


def _rsa_slot(nombre):
    return getattr(hf, nombre) + 256


# --- helpers de emision ---------------------------

def pon_palabra(p, buf_off, off, valor):
    # arena[buf_off+off] = valor; off/valor pueden
    # ser constante o ("slot", n). Pisa TMPV/TMP2.
    if isinstance(off, tuple):
        p.copia_slot(TMP2, off[1])
    else:
        p.pon(TMP2, off)
    if isinstance(valor, tuple):
        p.copia_slot(TMPV, valor[1])
    else:
        p.pon(TMPV, valor)
    p.ld(7, TMP2).ld(1, TMPV)
    return p.n("STORE64X", 1,
               voidc.pack_x(0, 7, 1, buf_off))


def carga_palabra(p, buf_off, off, dst):
    if isinstance(off, tuple):
        p.copia_slot(TMP2, off[1])
    else:
        p.pon(TMP2, off)
    p.ld(7, TMP2)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, buf_off))
    return p.st(1, dst)


def fnv_palabra(p, slot):
    p.copia_slot(FNV_IN, slot)
    return p.n("CALL", p.lab("fnv_palabra"))


def fnv_const(p, v):
    p.pon(FNV_IN, v)
    return p.n("CALL", p.lab("fnv_palabra"))


def copia_palabras(p, src_off, dest_off, len_slot):
    p.pon(SRC_OFF, src_off).pon(DEST_OFF, dest_off)
    p.copia_slot(CMP_LEN, len_slot)
    return p.n("CALL", p.lab("copia_palabras"))


def compara_palabras(p, src_off, dest_off, len_slot):
    p.pon(SRC_OFF, src_off).pon(DEST_OFF, dest_off)
    p.copia_slot(CMP_LEN, len_slot)
    return p.n("CALL", p.lab("compara_palabras"))


def _lee_archivo(p, sufijo, ruta_slot, buf_off,
                 maximo, len_slot, ausente, malo, ok):
    p.ld(4, ruta_slot).archivo_abre_leer(1, 4)
    p.st(1, FD_C)
    # Solo ENOENT (-2) es "ausente": permiso, symlink
    # que sale del cwd (-18), ENOTDIR y demas errores
    # de apertura son malo, nunca semilla/ausencia
    # opcional (S-21 fail-closed).
    p.cmp_const(FD_C, -2).salto("JEQ", ausente)
    p.cmp_const(FD_C, 0).salto("JL", malo)
    p.ld(4, FD_C).archivo_tamano(1, 4).st(1, len_slot)
    p.cmp_const(len_slot, 0).salto("JL", malo)
    p.cmp_const(len_slot, maximo + 1)
    p.salto("JAE", f"lee_{sufijo}_malo_cierra")
    p.pon(LEIDO, 0).etiqueta(f"lee_{sufijo}")
    p.cmp_slot(LEIDO, len_slot)
    p.salto("JAE", f"lee_{sufijo}_leido")
    p.ld(4, FD_C)
    p.n("MOV", 5, 0).const(7, buf_off).n("ADD", 5, 7)
    p.ld(7, LEIDO).n("ADD", 5, 7)
    p.ld(7, len_slot).ld(2, LEIDO).n("SUB", 7, 2)
    p.const(2, 65537).n("CMP", 7, 2)
    p.salto("JB", f"lee_{sufijo}_chunk")
    p.const(7, 65536)
    p.etiqueta(f"lee_{sufijo}_chunk")
    p.archivo_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", f"lee_{sufijo}_malo_cierra")
    p.salto("JEQ", f"lee_{sufijo}_malo_cierra")
    p.ld(2, LEIDO).n("ADD", 2, 1).st(2, LEIDO)
    p.jmp(f"lee_{sufijo}")
    p.etiqueta(f"lee_{sufijo}_leido")
    p.ld(4, FD_C).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", malo)
    p.jmp(ok)
    p.etiqueta(f"lee_{sufijo}_malo_cierra")
    p.ld(4, FD_C).archivo_cierra(1, 4)
    p.jmp(malo)
    return p


def _escribe_archivo(p, sufijo, ruta_slot, buf_off,
                     len_slot, falla, ok):
    p.ld(4, ruta_slot).archivo_abre_escribir(1, 4)
    p.st(1, FD_C).cmp_const(FD_C, 0)
    p.salto("JL", falla)
    p.pon(ESCRITO_C, 0).etiqueta(f"esc_{sufijo}")
    p.cmp_slot(ESCRITO_C, len_slot)
    p.salto("JAE", f"esc_{sufijo}_sync")
    p.ld(4, FD_C)
    p.n("MOV", 5, 0).const(7, buf_off).n("ADD", 5, 7)
    p.ld(7, ESCRITO_C).n("ADD", 5, 7)
    p.ld(7, len_slot).ld(2, ESCRITO_C).n("SUB", 7, 2)
    p.const(2, 65537).n("CMP", 7, 2)
    p.salto("JB", f"esc_{sufijo}_chunk")
    p.const(7, 65536)
    p.etiqueta(f"esc_{sufijo}_chunk")
    p.archivo_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", f"esc_{sufijo}_falla_cierra")
    p.salto("JEQ", f"esc_{sufijo}_falla_cierra")
    p.ld(2, ESCRITO_C).n("ADD", 2, 1)
    p.st(2, ESCRITO_C).jmp(f"esc_{sufijo}")
    p.etiqueta(f"esc_{sufijo}_sync")
    p.ld(4, FD_C).archivo_sincroniza(1, 4)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", f"esc_{sufijo}_falla_cierra")
    p.ld(4, FD_C).archivo_cierra(1, 4)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", falla)
    p.jmp(ok)
    p.etiqueta(f"esc_{sufijo}_falla_cierra")
    p.ld(4, FD_C).archivo_cierra(1, 4)
    p.jmp(falla)
    return p


def _espera_red(p, sufijo, fd_slot, eventos, falla,
                con_reloj):
    # poll de un fd con plazo: sin datos/salida en
    # PLAZO_TROZO_MS, o vencido el plazo total de la
    # operacion (con_reloj, servidor), salta a falla.
    # Slowloris acotado: una conexion a medias ya no
    # bloquea al servidor secuencial sin plazo.
    if con_reloj:
        p.tiempo_ahora(1).st(1, POLL_TMP)
        p.cmp_const(POLL_TMP, 1)
        p.salto("JB", falla)
        p.ld(1, POLL_TMP).ld(2, PLAZO_FIN)
        p.n("CMP", 1, 2).salto("JAE", falla)
        p.ld(1, PLAZO_FIN).ld(2, POLL_TMP)
        p.n("SUB", 1, 2).st(1, POLL_TMP)
        p.cmp_const(POLL_TMP, PLAZO_TROZO_MS + 1)
        p.salto("JB", f"poll_{sufijo}")
        p.pon(POLL_TMP, PLAZO_TROZO_MS)
    else:
        p.pon(POLL_TMP, PLAZO_TROZO_MS)
    p.etiqueta(f"poll_{sufijo}")
    # pollfd: fd i32 + events i16 + revents i16.
    p.ld(1, fd_slot)
    p.const(7, eventos << 32).n("ADD", 1, 7)
    p.n("MOV", 5, 0).const(7, POLL_B).n("ADD", 5, 7)
    p.n("STORE64", 5, 1)
    p.n("MOV", 4, 0).const(7, POLL_B).n("ADD", 4, 7)
    p.const(5, 1).ld(7, POLL_TMP)
    p.red_espera(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JL", falla).salto("JEQ", falla)
    return p


def _plazo_inicio(p, con_reloj):
    if con_reloj:
        p.tiempo_ahora(1).st(1, PLAZO_FIN)
        p.ld(1, PLAZO_FIN)
        p.const(7, PLAZO_RED_MS).n("ADD", 1, 7)
        p.st(1, PLAZO_FIN)
    return p


def _red_lee(p, sufijo, fd_slot, buf_off, len_slot,
             falla, ok, con_reloj=False):
    _plazo_inicio(p, con_reloj)
    p.pon(LEIDO, 0).etiqueta(f"rlee_{sufijo}")
    p.cmp_slot(LEIDO, len_slot)
    p.salto("JAE", ok)
    _espera_red(p, sufijo, fd_slot, 1, falla, con_reloj)
    p.ld(4, fd_slot)
    p.n("MOV", 5, 0).const(7, buf_off).n("ADD", 5, 7)
    p.ld(7, LEIDO).n("ADD", 5, 7)
    p.ld(7, len_slot).ld(2, LEIDO).n("SUB", 7, 2)
    p.const(2, 8193).n("CMP", 7, 2)
    p.salto("JB", f"rlee_{sufijo}_chunk")
    p.const(7, 8192)
    p.etiqueta(f"rlee_{sufijo}_chunk")
    p.red_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", falla)
    p.salto("JEQ", falla)
    p.ld(2, LEIDO).n("ADD", 2, 1).st(2, LEIDO)
    p.jmp(f"rlee_{sufijo}")
    return p


def _red_escribe(p, sufijo, fd_slot, buf_off,
                 len_slot, falla, ok, con_reloj=False):
    _plazo_inicio(p, con_reloj)
    p.pon(ESCRITO_C, 0).etiqueta(f"resc_{sufijo}")
    p.cmp_slot(ESCRITO_C, len_slot)
    p.salto("JAE", ok)
    _espera_red(p, sufijo, fd_slot, 4, falla, con_reloj)
    p.ld(4, fd_slot)
    p.n("MOV", 5, 0).const(7, buf_off).n("ADD", 5, 7)
    p.ld(7, ESCRITO_C).n("ADD", 5, 7)
    p.ld(7, len_slot).ld(2, ESCRITO_C).n("SUB", 7, 2)
    p.const(2, 8193).n("CMP", 7, 2)
    p.salto("JB", f"resc_{sufijo}_chunk")
    p.const(7, 8192)
    p.etiqueta(f"resc_{sufijo}_chunk")
    p.red_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JL", falla)
    p.salto("JEQ", falla)
    p.ld(2, ESCRITO_C).n("ADD", 2, 1)
    p.st(2, ESCRITO_C).jmp(f"resc_{sufijo}")
    return p


def _ruta_marcador(p, sufijo):
    # RUTA_MARCADOR = ruta del estado (RUTA3) +
    # ".inicializado", en MARCADOR_B. Ruta de estado
    # de mas de 1000 B: falla_estado (no se expresa
    # marcador seguro para ella).
    p.pon(I, 0).etiqueta(f"ruta_marc_{sufijo}")
    p.cmp_const(I, 1000).salto("JAE", "falla_estado")
    p.ld_byte_ptr(1, RUTA3, I).st(1, BYTE_C)
    p.cmp_const(BYTE_C, 0)
    p.salto("JEQ", f"ruta_marc_{sufijo}_fin")
    p.ld(1, BYTE_C)
    p.st_byte_arena(1, MARCADOR_B, I)
    p.inc_slot(I).jmp(f"ruta_marc_{sufijo}")
    p.etiqueta(f"ruta_marc_{sufijo}_fin")
    for b in b".inicializado\0":
        p.const(1, b)
        p.st_byte_arena(1, MARCADOR_B, I)
        p.inc_slot(I)
    p.n("MOV", 1, 0).const(7, MARCADOR_B).n("ADD", 1, 7)
    p.st(1, RUTA_MARCADOR)
    return p


def _escribe_marcador(p, sufijo, ok):
    # Marcador de inicializacion: se escribe antes
    # del primer estado persistido y se crea al
    # arrancar con estado valido pre-parche. Si el
    # estado desaparece despues, el marcador impide
    # caer a semilla (resurreccion) en silencio.
    _ruta_marcador(p, sufijo)
    pon_bytes(p, MARCADOR_TXT_B, MARCADOR_TXT)
    p.pon(POLL_TMP, len(MARCADOR_TXT))
    _escribe_archivo(p, sufijo, RUTA_MARCADOR,
                     MARCADOR_TXT_B, POLL_TMP,
                     "falla_estado", ok)
    return p


def _valida_marcador(p, sufijo, ok):
    # Contenido exacto en MARCADOR_TXT_B/ESTADO_LEN.
    p.cmp_const(ESTADO_LEN, len(MARCADOR_TXT))
    p.salto("JNE", "falla_estado")
    p.pon(I, 0).etiqueta(f"val_marc_{sufijo}")
    p.cmp_const(I, len(MARCADOR_TXT))
    p.salto("JAE", ok)
    p.ld_byte_arena(1, MARCADOR_TXT_B, I)
    p.st(1, BYTE_C)
    # Comparacion contra la constante por indice:
    # se emite una rama por byte esperado.
    for i, b in enumerate(MARCADOR_TXT):
        p.cmp_const(I, i).salto("JNE",
                                f"val_marc_{sufijo}_{i}")
        p.cmp_const(BYTE_C, b)
        p.salto("JNE", "falla_estado")
        p.etiqueta(f"val_marc_{sufijo}_{i}")
    p.inc_slot(I).jmp(f"val_marc_{sufijo}")
    return p


def _pin_modulo(p, buf_off, n):
    datos = n.to_bytes(hf.BYTES_RSA, "big")
    for i in range(32):
        trozo = int.from_bytes(
            datos[i * 8:(i + 1) * 8], "little")
        p.const(1, trozo)
        p.n("STORE64X", 1, voidc.pack_x(
            0, 6, 1, buf_off + i * 8))
    return p


def _cfg_magia(p, magia):
    # Primera linea exacta de config, sin saltarla
    # a ciegas: POS queda tras el salto de linea.
    p.cmp_const(hf.CFGLEN, len(magia) + 1)
    p.salto("JB", "invalido")
    for i, b in enumerate(magia + b"\n"):
        p.pon(hf.POS, i)
        hf._cfg_byte(p)
        p.const(7, b).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    p.pon(hf.POS, len(magia) + 1)
    return p


def _cfg_fin(p):
    p.cmp_slot(hf.POS, hf.CFGLEN)
    p.salto("JNE", "invalido")
    return p


def _regla(p, prefijo, con, sin):
    # Reglas IAM v92 sobre F_*: con propuesta salta
    # a con con ACCION/MOTIVO puestos, si no a sin.
    p.cmp_const(F_ACTIVO, 0)
    p.salto("JEQ", f"{prefijo}_inactivo")
    p.cmp_const(F_DIAS, 90)
    p.salto("JB", f"{prefijo}_exceso")
    p.cmp_const(F_PRIV, 3)
    p.salto("JAE", f"{prefijo}_m1")
    p.cmp_const(F_RIESGO, 80)
    p.salto("JAE", f"{prefijo}_m2")
    p.cmp_const(F_DIAS, 180)
    p.salto("JAE", f"{prefijo}_m5")
    p.etiqueta(f"{prefijo}_exceso")
    p.cmp_const(F_PRIV, 4)
    p.salto("JB", f"{prefijo}_sin_exceso")
    p.cmp_const(F_RIESGO, 80)
    p.salto("JAE", f"{prefijo}_m3")
    p.etiqueta(f"{prefijo}_sin_exceso")
    p.cmp_const(F_SES, 5)
    p.salto("JB", sin)
    p.cmp_const(F_RIESGO, 80)
    p.salto("JAE", f"{prefijo}_m4")
    p.jmp(sin)
    p.etiqueta(f"{prefijo}_inactivo")
    p.cmp_const(F_SES, 0)
    p.salto("JNE", f"{prefijo}_m6")
    p.cmp_const(F_PRIV, 3)
    p.salto("JAE", f"{prefijo}_m7")
    p.jmp(sin)
    for motivo, accion in ((1, 3), (2, 3), (5, 3),
                           (3, 2), (4, 1), (6, 1),
                           (7, 2)):
        p.etiqueta(f"{prefijo}_m{motivo}")
        p.pon(ACCION, accion).pon(MOTIVO, motivo)
        p.jmp(con)
    return p


def _carga_byte(p):
    p.ld(5, BASE_CSV).ld(7, POS_C).n("ADD", 5, 7)
    return p.n("LOAD8", 1, 5).st(1, BYTE_C)


def _parse_csv(p, destino):
    # CSV estricto v93 en BASE_CSV/TAM_CSV, maximo
    # N_MAX filas. destino cliente: propuestas en
    # C_PROP_B y token; servidor: directorio en
    # S_USERS_B. Errores a falla_* del programa.
    p.pon(N, 0).pon(PROP, 0).pon(ACC1, 0)
    p.pon(ACC2, 0).pon(ACC3, 0).pon(ID_ANT, 0)
    p.pon(TOKEN, 0)
    p.cmp_const(TAM_CSV, len(CABECERA))
    p.salto("JB", "falla_cabecera")
    p.cmp_const(TAM_CSV, TAM_CSV_MAX + 1)
    p.salto("JAE", "falla_tamano")
    p.pon(I, 0).etiqueta("hdr_bucle")
    p.cmp_const(I, len(CABECERA))
    p.salto("JAE", "hdr_ok")
    p.ld(5, BASE_CSV).ld(7, I).n("ADD", 5, 7)
    p.n("LOAD8", 1, 5).st(1, BYTE_C)
    p.ld(7, I)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, HDR_B))
    p.st(1, TMPV)
    p.cmp_slot(BYTE_C, TMPV)
    p.salto("JNE", "falla_cabecera")
    p.inc_slot(I).jmp("hdr_bucle")
    p.etiqueta("hdr_ok").pon(POS_C, len(CABECERA))
    p.cmp_slot(POS_C, TAM_CSV)
    p.salto("JAE", "parse_listo")
    _carga_byte(p)
    p.cmp_const(BYTE_C, 10).salto("JEQ", "hdr_lf")
    p.cmp_const(BYTE_C, 13)
    p.salto("JNE", "falla_cabecera")
    p.ld(1, POS_C).const(7, 1).n("ADD", 1, 7)
    p.st(1, OFF_C).cmp_slot(OFF_C, TAM_CSV)
    p.salto("JAE", "falla_cabecera")
    p.copia_slot(POS_C, OFF_C)
    _carga_byte(p)
    p.cmp_const(BYTE_C, 10)
    p.salto("JNE", "falla_cabecera")
    p.etiqueta("hdr_lf").inc_slot(POS_C)
    p.cmp_slot(POS_C, TAM_CSV)
    p.salto("JAE", "parse_listo")
    p.etiqueta("fila_nueva")
    p.pon(CAMPO, 0).pon(VAL, 0).pon(DIGITOS, 0)
    p.pon(NOM_LEN, 0).pon(NOM_FNV, FNV_BASE)
    p.pon(PREV, 0)
    p.etiqueta("byte_bucle")
    p.cmp_slot(POS_C, TAM_CSV)
    p.salto("JB", "byte_hay")
    p.pon(AVANCE, 0).jmp("fin_fila")
    p.etiqueta("byte_hay")
    _carga_byte(p)
    p.cmp_const(BYTE_C, 44).salto("JEQ", "coma")
    p.cmp_const(BYTE_C, 10).salto("JEQ", "fin_lf")
    p.cmp_const(BYTE_C, 13).salto("JEQ", "fin_cr")
    p.cmp_const(CAMPO, 1)
    p.salto("JEQ", "nombre_byte")
    p.jmp("numero_byte")
    p.etiqueta("fin_lf").pon(AVANCE, 1)
    p.jmp("fin_fila")
    p.etiqueta("fin_cr")
    p.ld(1, POS_C).const(7, 1).n("ADD", 1, 7)
    p.st(1, OFF_C).cmp_slot(OFF_C, TAM_CSV)
    p.salto("JAE", "falla_registro")
    p.ld(5, BASE_CSV).ld(7, OFF_C).n("ADD", 5, 7)
    p.n("LOAD8", 1, 5).st(1, TMPV)
    p.cmp_const(TMPV, 10)
    p.salto("JNE", "falla_registro")
    p.pon(AVANCE, 2).jmp("fin_fila")
    p.etiqueta("nombre_byte")
    p.cmp_const(NOM_LEN, NOMBRE_MAX)
    p.salto("JAE", "falla_registro")
    p.n("CALL", p.lab("es_alnum"))
    p.cmp_const(TMPV, 1).salto("JEQ", "nombre_ok")
    p.cmp_const(NOM_LEN, 0)
    p.salto("JEQ", "falla_registro")
    p.cmp_const(BYTE_C, 46).salto("JEQ", "nombre_ok")
    p.cmp_const(BYTE_C, 95).salto("JEQ", "nombre_ok")
    p.cmp_const(BYTE_C, 45)
    p.salto("JNE", "falla_registro")
    p.etiqueta("nombre_ok")
    p.cmp_const(BYTE_C, 46)
    p.salto("JNE", "nombre_fnv")
    p.cmp_const(PREV, 46)
    p.salto("JEQ", "falla_registro")
    p.etiqueta("nombre_fnv")
    p.ld(1, NOM_FNV).ld(2, BYTE_C).n("XOR", 1, 2)
    p.const(7, FNV_PRIMO).n("MUL", 1, 7)
    p.st(1, NOM_FNV).inc_slot(NOM_LEN)
    p.copia_slot(PREV, BYTE_C)
    p.inc_slot(POS_C).jmp("byte_bucle")
    p.etiqueta("numero_byte")
    p.cmp_const(BYTE_C, 48)
    p.salto("JB", "falla_registro")
    p.cmp_const(BYTE_C, 58)
    p.salto("JAE", "falla_registro")
    for campo, limite in ((0, 20), (2, 3), (3, 1),
                          (4, 1), (5, 5), (6, 5)):
        p.cmp_const(CAMPO, campo)
        p.salto("JEQ", f"lim_{limite}_{campo}")
    p.jmp("falla_registro")
    for campo, limite in ((0, 20), (2, 3), (3, 1),
                          (4, 1), (5, 5), (6, 5)):
        p.etiqueta(f"lim_{limite}_{campo}")
        p.pon(LIM_DIG, limite).jmp("numero_lim")
    p.etiqueta("numero_lim")
    p.cmp_slot(DIGITOS, LIM_DIG)
    p.salto("JAE", "falla_registro")
    p.cmp_const(DIGITOS, 0).salto("JEQ", "numero_ok")
    p.cmp_const(VAL, 0).salto("JEQ", "falla_registro")
    p.etiqueta("numero_ok")
    p.cmp_const(VAL, 1844674407370955162)
    p.salto("JAE", "falla_registro")
    p.cmp_const(VAL, 1844674407370955161)
    p.salto("JNE", "numero_suma")
    p.cmp_const(BYTE_C, 54)
    p.salto("JAE", "falla_registro")
    p.etiqueta("numero_suma")
    p.ld(1, VAL).const(7, 10).n("MUL", 1, 7)
    p.ld(2, BYTE_C).const(7, 48).n("SUB", 2, 7)
    p.n("ADD", 1, 2).st(1, VAL)
    p.inc_slot(DIGITOS).inc_slot(POS_C)
    p.jmp("byte_bucle")
    p.etiqueta("coma")
    p.cmp_const(CAMPO, 6)
    p.salto("JAE", "falla_registro")
    p.cmp_const(CAMPO, 1).salto("JEQ", "coma_nombre")
    p.cmp_const(DIGITOS, 0)
    p.salto("JEQ", "falla_registro")
    p.cmp_const(CAMPO, 0).salto("JEQ", "coma_id")
    p.cmp_const(CAMPO, 2).salto("JEQ", "coma_riesgo")
    p.cmp_const(CAMPO, 3).salto("JEQ", "coma_activo")
    p.cmp_const(CAMPO, 4).salto("JEQ", "coma_priv")
    p.cmp_const(VAL, 36501)
    p.salto("JAE", "falla_registro")
    p.copia_slot(F_DIAS, VAL).jmp("coma_sig")
    p.etiqueta("coma_id")
    p.cmp_const(VAL, 0).salto("JEQ", "falla_registro")
    p.cmp_slot(ID_ANT, VAL)
    p.salto("JAE", "falla_registro")
    p.copia_slot(F_ID, VAL).copia_slot(ID_ANT, VAL)
    p.jmp("coma_sig")
    p.etiqueta("coma_nombre")
    p.cmp_const(NOM_LEN, 0)
    p.salto("JEQ", "falla_registro")
    p.copia_slot(BYTE_C, PREV)
    p.n("CALL", p.lab("es_alnum"))
    p.cmp_const(TMPV, 1)
    p.salto("JNE", "falla_registro")
    p.jmp("coma_sig")
    p.etiqueta("coma_riesgo")
    p.cmp_const(VAL, 101)
    p.salto("JAE", "falla_registro")
    p.copia_slot(F_RIESGO, VAL).jmp("coma_sig")
    p.etiqueta("coma_activo")
    p.cmp_const(VAL, 2).salto("JAE", "falla_registro")
    p.copia_slot(F_ACTIVO, VAL).jmp("coma_sig")
    p.etiqueta("coma_priv")
    p.cmp_const(VAL, 5).salto("JAE", "falla_registro")
    p.copia_slot(F_PRIV, VAL)
    p.etiqueta("coma_sig")
    p.inc_slot(CAMPO).pon(VAL, 0).pon(DIGITOS, 0)
    p.inc_slot(POS_C).jmp("byte_bucle")
    p.etiqueta("fin_fila")
    p.cmp_const(CAMPO, 6)
    p.salto("JNE", "falla_registro")
    p.cmp_const(DIGITOS, 0)
    p.salto("JEQ", "falla_registro")
    p.cmp_const(VAL, 10001)
    p.salto("JAE", "falla_registro")
    p.copia_slot(F_SES, VAL)
    p.cmp_const(N, N_MAX).salto("JAE", "falla_tamano")
    p.inc_slot(N)
    if destino == "servidor":
        # Directorio: registro 64 B por usuario.
        p.ld(1, N).const(7, 1).n("SUB", 1, 7)
        p.const(7, 64).n("MUL", 1, 7).st(1, IDXQ)
        for desp, slot in ((0, F_ID), (8, NOM_FNV),
                           (16, F_RIESGO),
                           (24, F_ACTIVO),
                           (32, F_PRIV), (40, F_DIAS),
                           (48, F_SES)):
            p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
            p.st(1, OFF_C)
            pon_palabra(p, S_USERS_B, ("slot", OFF_C),
                        ("slot", slot))
        p.ld(1, IDXQ).const(7, 56).n("ADD", 1, 7)
        p.st(1, OFF_C)
        pon_palabra(p, S_USERS_B, ("slot", OFF_C), 0)
        p.jmp("fila_lista")
    else:
        _regla(p, "csv", "propone", "fila_lista")
        p.etiqueta("propone")
        p.ld(1, PROP).const(7, 32).n("MUL", 1, 7)
        p.st(1, IDXQ)
        for desp, slot in ((0, F_ID), (8, ACCION),
                           (16, MOTIVO),
                           (24, NOM_FNV)):
            p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
            p.st(1, OFF_C)
            pon_palabra(p, C_PROP_B, ("slot", OFF_C),
                        ("slot", slot))
        p.inc_slot(PROP)
        p.cmp_const(ACCION, 1).salto("JEQ", "acc1")
        p.cmp_const(ACCION, 2).salto("JEQ", "acc2")
        p.inc_slot(ACC3).jmp("fila_lista")
        p.etiqueta("acc1").inc_slot(ACC1)
        p.jmp("fila_lista")
        p.etiqueta("acc2").inc_slot(ACC2)
    p.etiqueta("fila_lista")
    p.ld(1, POS_C).ld(2, AVANCE).n("ADD", 1, 2)
    p.st(1, POS_C).cmp_slot(POS_C, TAM_CSV)
    p.salto("JAE", "parse_listo")
    p.jmp("fila_nueva")
    p.etiqueta("parse_listo")
    if destino == "cliente":
        p.pon(H_OWN, FNV_BASE)
        fnv_const(p, MAGIA_PROP)
        fnv_const(p, 1)
        for slot in (N, PROP, ACC1, ACC2, ACC3):
            fnv_palabra(p, slot)
        p.pon(I, 0).etiqueta("tok_bucle")
        p.cmp_slot(I, PROP).salto("JAE", "tok_listo")
        p.ld(1, I).const(7, 32).n("MUL", 1, 7)
        p.st(1, IDXQ)
        for desp in (0, 8, 16, 24):
            p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
            p.st(1, OFF_C)
            carga_palabra(p, C_PROP_B, ("slot", OFF_C),
                          TMPV)
            fnv_palabra(p, TMPV)
        p.inc_slot(I).jmp("tok_bucle")
        p.etiqueta("tok_listo").copia_slot(TOKEN, H_OWN)
    return p


def _valida_registros(p, prefijo, buf_off,
                      cabecera, malo):
    # Registros [id,accion,motivo,fnv] en
    # buf_off+cabecera, PROP_C registros: ids
    # crecientes, accion 1..3, motivo 1..7 y conteos
    # que calzan ACC1_C..ACC3_C. Salta a malo.
    p.pon(ID_ANT, 0).pon(I, 0)
    p.pon(ACC1, 0).pon(ACC2, 0).pon(ACC3, 0)
    p.etiqueta(f"{prefijo}_reg")
    p.cmp_slot(I, PROP_C)
    p.salto("JAE", f"{prefijo}_conteos")
    p.ld(1, I).const(7, 32).n("MUL", 1, 7)
    p.const(7, cabecera).n("ADD", 1, 7).st(1, IDXQ)
    carga_palabra(p, buf_off, ("slot", IDXQ), F_ID)
    p.cmp_slot(ID_ANT, F_ID).salto("JAE", malo)
    p.copia_slot(ID_ANT, F_ID)
    p.ld(1, IDXQ).const(7, 8).n("ADD", 1, 7)
    p.st(1, OFF_C)
    carga_palabra(p, buf_off, ("slot", OFF_C), ACCION)
    p.cmp_const(ACCION, 1).salto("JB", malo)
    p.cmp_const(ACCION, 4).salto("JAE", malo)
    p.ld(1, IDXQ).const(7, 16).n("ADD", 1, 7)
    p.st(1, OFF_C)
    carga_palabra(p, buf_off, ("slot", OFF_C), MOTIVO)
    p.cmp_const(MOTIVO, 1).salto("JB", malo)
    p.cmp_const(MOTIVO, 8).salto("JAE", malo)
    p.cmp_const(ACCION, 1)
    p.salto("JEQ", f"{prefijo}_c1")
    p.cmp_const(ACCION, 2)
    p.salto("JEQ", f"{prefijo}_c2")
    p.inc_slot(ACC3).jmp(f"{prefijo}_sig")
    p.etiqueta(f"{prefijo}_c1").inc_slot(ACC1)
    p.jmp(f"{prefijo}_sig")
    p.etiqueta(f"{prefijo}_c2").inc_slot(ACC2)
    p.etiqueta(f"{prefijo}_sig").inc_slot(I)
    p.jmp(f"{prefijo}_reg")
    p.etiqueta(f"{prefijo}_conteos")
    for cnt, acc in ((ACC1, ACC1_C), (ACC2, ACC2_C),
                     (ACC3, ACC3_C)):
        p.cmp_slot(cnt, acc).salto("JNE", malo)
    return p


def _token_de(p, buf_off, cabecera):
    # H_OWN = token FNV v93 de N_C/PROP_C/conteos y
    # registros en buf_off+cabecera.
    p.pon(H_OWN, FNV_BASE)
    fnv_const(p, MAGIA_PROP)
    fnv_const(p, 1)
    for slot in (N_C, PROP_C, ACC1_C, ACC2_C, ACC3_C):
        fnv_palabra(p, slot)
    p.pon(I, 0).etiqueta("token_bucle_" + str(buf_off))
    p.cmp_slot(I, PROP_C)
    p.salto("JAE", "token_listo_" + str(buf_off))
    p.ld(1, I).const(7, 32).n("MUL", 1, 7)
    p.const(7, cabecera).n("ADD", 1, 7).st(1, IDXQ)
    for desp in (0, 8, 16, 24):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_C)
        carga_palabra(p, buf_off, ("slot", OFF_C), TMPV)
        fnv_palabra(p, TMPV)
    p.inc_slot(I).jmp("token_bucle_" + str(buf_off))
    p.etiqueta("token_listo_" + str(buf_off))
    return p


def _sub_valida_contenido(p, buf_off):
    # Subrutina: contenido VOID-IDC en buf_off de
    # CONT_LEN bytes. VALIDO_C y N_C/PROP_C/conteos/
    # TOKEN_C si calza forma, registros y token.
    p.etiqueta("valida_contenido").pon(VALIDO_C, 0)
    p.cmp_const(CONT_LEN, 64)
    p.salto("JB", "vc_malo")
    carga_palabra(p, buf_off, 0, TMPV)
    p.cmp_const(TMPV, MAGIA_CONT)
    p.salto("JNE", "vc_malo")
    carga_palabra(p, buf_off, 8, TMPV)
    p.cmp_const(TMPV, 1).salto("JNE", "vc_malo")
    for desp, slot in ((16, N_C), (24, PROP_C),
                       (32, ACC1_C), (40, ACC2_C),
                       (48, ACC3_C), (56, TOKEN_C)):
        carga_palabra(p, buf_off, desp, slot)
    p.cmp_const(N_C, N_MAX + 1).salto("JAE", "vc_malo")
    p.cmp_const(PROP_C, N_MAX + 1)
    p.salto("JAE", "vc_malo")
    p.ld(1, N_C).ld(2, PROP_C).n("CMP", 1, 2)
    p.salto("JB", "vc_malo")
    p.ld(1, PROP_C).const(7, 32).n("MUL", 1, 7)
    p.const(7, 64).n("ADD", 1, 7).st(1, TMPV)
    p.cmp_slot(TMPV, CONT_LEN).salto("JNE", "vc_malo")
    for slot in (ACC1_C, ACC2_C, ACC3_C):
        p.ld(1, PROP_C).ld(2, slot).n("CMP", 1, 2)
        p.salto("JB", "vc_malo")
    p.ld(1, ACC1_C).ld(2, ACC2_C).n("ADD", 1, 2)
    p.ld(2, ACC3_C).n("ADD", 1, 2)
    p.ld(2, PROP_C).n("CMP", 1, 2)
    p.salto("JNE", "vc_malo")
    _valida_registros(p, "vc", buf_off, 64, "vc_malo")
    _token_de(p, buf_off, 64)
    p.cmp_slot(H_OWN, TOKEN_C).salto("JNE", "vc_malo")
    p.pon(VALIDO_C, 1)
    p.etiqueta("vc_malo").n("RET")
    return p


def _sub_valida_reto(p, buf_off):
    # Subrutina: reto VOID-AI2 v97 en buf_off de
    # RETO_LEN bytes. VALIDO_C, N_C/PROP_C/conteos/
    # TOKEN_C, nonce/ventana en *_R y FNV_RETO_R.
    p.etiqueta("valida_reto").pon(VALIDO_C, 0)
    p.cmp_const(RETO_LEN, 96).salto("JB", "vr_malo")
    carga_palabra(p, buf_off, 0, TMPV)
    p.cmp_const(TMPV, MAGIA_RETO)
    p.salto("JNE", "vr_malo")
    carga_palabra(p, buf_off, 8, TMPV)
    p.cmp_const(TMPV, 2).salto("JNE", "vr_malo")
    for desp, slot in ((16, N_C), (24, PROP_C),
                       (32, ACC1_C), (40, ACC2_C),
                       (48, ACC3_C), (56, TOKEN_C),
                       (64, NONCE_R_LO),
                       (72, NONCE_R_HI),
                       (80, EMITIDA_R),
                       (88, EXPIRA_R)):
        carga_palabra(p, buf_off, desp, slot)
    p.cmp_const(N_C, N_MAX + 1).salto("JAE", "vr_malo")
    p.cmp_const(PROP_C, N_MAX + 1)
    p.salto("JAE", "vr_malo")
    p.ld(1, N_C).ld(2, PROP_C).n("CMP", 1, 2)
    p.salto("JB", "vr_malo")
    p.ld(1, PROP_C).const(7, 32).n("MUL", 1, 7)
    p.const(7, 96).n("ADD", 1, 7).st(1, TMPV)
    p.cmp_slot(TMPV, RETO_LEN).salto("JNE", "vr_malo")
    for slot in (ACC1_C, ACC2_C, ACC3_C):
        p.ld(1, PROP_C).ld(2, slot).n("CMP", 1, 2)
        p.salto("JB", "vr_malo")
    p.ld(1, ACC1_C).ld(2, ACC2_C).n("ADD", 1, 2)
    p.ld(2, ACC3_C).n("ADD", 1, 2)
    p.ld(2, PROP_C).n("CMP", 1, 2)
    p.salto("JNE", "vr_malo")
    p.ld(1, NONCE_R_LO).ld(2, NONCE_R_HI)
    p.n("OR", 1, 2).n("JZ", 1, p.lab("vr_malo"))
    p.cmp_const(EMITIDA_R, 1).salto("JB", "vr_malo")
    p.ld(1, EXPIRA_R).ld(2, EMITIDA_R).n("SUB", 1, 2)
    p.const(7, VENTANA).n("CMP", 1, 7)
    p.salto("JNE", "vr_malo")
    _valida_registros(p, "vr", buf_off, 96, "vr_malo")
    _token_de(p, buf_off, 96)
    p.cmp_slot(H_OWN, TOKEN_C).salto("JNE", "vr_malo")
    p.pon(FNV_OFF, buf_off)
    p.copia_slot(FNV_LEN, RETO_LEN)
    p.n("CALL", p.lab("fnv_bytes"))
    p.copia_slot(FNV_RETO_R, H_OWN)
    p.pon(VALIDO_C, 1)
    p.etiqueta("vr_malo").n("RET")
    return p


def _sub_comunes(p):
    # es_alnum: TMPV=1 si BYTE_C es [A-Za-z0-9].
    p.etiqueta("es_alnum").pon(TMPV, 0)
    p.cmp_const(BYTE_C, 48).salto("JB", "alnum_fin")
    p.cmp_const(BYTE_C, 58).salto("JB", "alnum_si")
    p.cmp_const(BYTE_C, 65).salto("JB", "alnum_fin")
    p.cmp_const(BYTE_C, 91).salto("JB", "alnum_si")
    p.cmp_const(BYTE_C, 97).salto("JB", "alnum_fin")
    p.cmp_const(BYTE_C, 123).salto("JAE", "alnum_fin")
    p.etiqueta("alnum_si").pon(TMPV, 1)
    p.etiqueta("alnum_fin").n("RET")
    # fnv_palabra: H_OWN sobre 8 B LE de FNV_IN.
    p.etiqueta("fnv_palabra")
    for k in range(8):
        p.ld(1, FNV_IN)
        if k:
            p.const(7, 8 * k).n("SHR", 1, 7)
        p.const(7, 255).n("AND", 1, 7)
        p.ld(2, H_OWN).n("XOR", 2, 1)
        p.const(7, FNV_PRIMO).n("MUL", 2, 7)
        p.st(2, H_OWN)
    p.n("RET")
    # fnv_bytes: H_OWN sobre arena[FNV_OFF..+FNV_LEN).
    p.etiqueta("fnv_bytes").pon(H_OWN, FNV_BASE)
    p.pon(FNV_I, 0).etiqueta("fnv_bytes_bucle")
    p.cmp_slot(FNV_I, FNV_LEN)
    p.salto("JAE", "fnv_bytes_fin")
    p.ld(7, FNV_OFF).ld(1, FNV_I).n("ADD", 7, 1)
    p.n("LOAD8X", 1, voidc.pack_x(0, 7, 1, 0))
    p.ld(2, H_OWN).n("XOR", 2, 1)
    p.const(7, FNV_PRIMO).n("MUL", 2, 7)
    p.st(2, H_OWN).inc_slot(FNV_I)
    p.jmp("fnv_bytes_bucle")
    p.etiqueta("fnv_bytes_fin").n("RET")
    # copia_palabras: SRC_OFF -> DEST_OFF, CMP_LEN B
    # multiplo de 8, indice K.
    p.etiqueta("copia_palabras").pon(K, 0)
    p.etiqueta("copia_pal_bucle")
    p.cmp_slot(K, CMP_LEN).salto("JAE", "copia_pal_fin")
    p.ld(7, SRC_OFF).ld(1, K).n("ADD", 7, 1)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, 0))
    p.ld(7, DEST_OFF).ld(2, K).n("ADD", 7, 2)
    p.n("STORE64X", 1, voidc.pack_x(0, 7, 1, 0))
    p.ld(1, K).const(7, 8).n("ADD", 1, 7).st(1, K)
    p.jmp("copia_pal_bucle")
    p.etiqueta("copia_pal_fin").n("RET")
    # compara_palabras: IGUALES=1 si calzan.
    p.etiqueta("compara_palabras").pon(IGUALES, 1)
    p.pon(K, 0).etiqueta("comp_pal_bucle")
    p.cmp_slot(K, CMP_LEN).salto("JAE", "comp_pal_fin")
    p.ld(7, SRC_OFF).ld(1, K).n("ADD", 7, 1)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, 0))
    p.st(1, TMPV)
    p.ld(7, DEST_OFF).ld(1, K).n("ADD", 7, 1)
    p.n("LOAD64X", 1, voidc.pack_x(0, 7, 1, 0))
    p.ld(2, TMPV).n("CMP", 1, 2)
    p.salto("JNE", "comp_pal_distinto")
    p.ld(1, K).const(7, 8).n("ADD", 1, 7).st(1, K)
    p.jmp("comp_pal_bucle")
    p.etiqueta("comp_pal_distinto").pon(IGUALES, 0)
    p.etiqueta("comp_pal_fin").n("RET")
    return p


def _sub_verifica_rsa(p, rsa_b,
                      desplaza_slots=True):
    # Subrutina: VALIDO_RSA=1 si firma en SIG_OFF
    # (256 B) calza SHA-256 de MSG_OFF/MSG_LEN con
    # el modulo publico fijado en MOD_OFF. Todo en
    # signos, workspace reubicado.
    with _reubicado(rsa_b,
                    desplaza_slots=desplaza_slots):
        p.etiqueta("verifica_rsa").pon(VALIDO_RSA, 0)
        p.n("MOV", 1, 0).ld(2, MSG_OFF).n("ADD", 1, 2)
        p.st(1, hf.MSG)
        p.copia_slot(hf.MLEN, MSG_LEN)
        for i, b in enumerate(hf.PREFIJO_SHA256):
            p.pon(hf.I, i).const(1, b)
            p.st_byte_arena(1, hf.DIGEST_B + 64, hf.I)
        hf._sha256(p, "_idp")
        p.n("MOV", 1, 0).ld(2, MOD_OFF).n("ADD", 1, 2)
        p.st(1, hf.NP)
        p.n("MOV", 1, 0).ld(2, SIG_OFF).n("ADD", 1, 2)
        p.st(1, hf.SIGP)
        hf._parsea_be(p, hf.NP, hf.ARR_N, "n_idp")
        hf._parsea_be(p, hf.SIGP, hf.ARR_SIG, "sig_idp")
        for arr in (hf.ARR_N, hf.ARR_SIG):
            p.pon(hf.I, hf.MIEMBROS)
            p.const(1, 0).st_arr(1, arr, hf.I)
        p.pon(hf.ESPERA, 0)
        p.ld_arr(1, hf.ARR_N, hf.ESPERA)
        p.const(7, 1).n("AND", 1, 7)
        p.n("JZ", 1, p.lab("verifica_rsa_malo"))
        p.pon(hf.I, hf.MIEMBROS - 1)
        p.ld_arr(1, hf.ARR_N, hf.I)
        p.const(7, 31).n("SHR", 1, 7)
        p.n("JZ", 1, p.lab("verifica_rsa_malo"))
        hf._cmp_llamada(p, hf.ARR_SIG, hf.ARR_N)
        p.ld(1, hf.CMP_RES).const(7, -1).n("CMP", 1, 7)
        p.salto("JNE", "verifica_rsa_malo")
        hf._modoexp_e_y_compara(
            p, "_idp", "verifica_rsa_ok",
            "verifica_rsa_malo")
        p.etiqueta("verifica_rsa_ok")
        p.pon(VALIDO_RSA, 1).n("RET")
        p.etiqueta("verifica_rsa_malo")
        p.pon(VALIDO_RSA, 0).n("RET")
    return p


def _sub_firma_rsa(p, rsa_b, tabla_b,
                   desplaza_slots=True,
                   mod_b=None, d_b=None):
    # Subrutina: firma SHA-256 de MSG_OFF/MSG_LEN
    # con la privada ya validada (d en d_b, n
    # fijado en mod_b; defecto IdP); 256 B en EM_B.
    # Ventana Montgomery v41 como firma-compuesto.
    # Falla salta a invalido con CTX=0 (fatal).
    with _reubicado(rsa_b, tabla_b,
                    desplaza_slots=desplaza_slots):
        p.etiqueta("firma_rsa")
        p.n("MOV", 1, 0).ld(2, MSG_OFF).n("ADD", 1, 2)
        p.st(1, hf.MSG)
        p.copia_slot(hf.MLEN, MSG_LEN)
        for i, b in enumerate(hf.PREFIJO_SHA256):
            p.pon(hf.I, i).const(1, b)
            p.st_byte_arena(1, hf.DIGEST_B + 64, hf.I)
        hf._sha256(p, "_firma_idp")
        # Bloque PKCS en EM_B.
        p.pon(hf.I, 0).etiqueta("firma_idp_em")
        p.ld(1, hf.I).const(7, hf.BYTES_RSA)
        p.n("CMP", 1, 7)
        p.salto("JAE", "firma_idp_em_fin")
        p.ld(1, hf.I).const(7, 0).n("CMP", 1, 7)
        p.salto("JEQ", "firma_idp_em_cero")
        p.ld(1, hf.I).const(7, 1).n("CMP", 1, 7)
        p.salto("JEQ", "firma_idp_em_uno")
        p.ld(1, hf.I).const(7, 204).n("CMP", 1, 7)
        p.salto("JB", "firma_idp_em_ff")
        p.salto("JEQ", "firma_idp_em_cero")
        p.ld(1, hf.I).const(7, 224).n("CMP", 1, 7)
        p.salto("JB", "firma_idp_em_prefijo")
        p.ld(1, hf.I).const(7, 224).n("SUB", 1, 7)
        p.st(1, hf.J)
        p.ld_byte_arena(1, hf.DIGEST_B, hf.J)
        p.st(1, hf.ESPERA)
        p.jmp("firma_idp_em_guarda")
        p.etiqueta("firma_idp_em_cero")
        p.pon(hf.ESPERA, 0)
        p.jmp("firma_idp_em_guarda")
        p.etiqueta("firma_idp_em_uno")
        p.pon(hf.ESPERA, 1)
        p.jmp("firma_idp_em_guarda")
        p.etiqueta("firma_idp_em_ff")
        p.pon(hf.ESPERA, 255)
        p.jmp("firma_idp_em_guarda")
        p.etiqueta("firma_idp_em_prefijo")
        p.ld(1, hf.I).const(7, 205).n("SUB", 1, 7)
        p.st(1, hf.J)
        p.ld_byte_arena(1, hf.DIGEST_B + 64, hf.J)
        p.st(1, hf.ESPERA)
        p.etiqueta("firma_idp_em_guarda")
        p.ld(1, hf.ESPERA)
        p.st_byte_arena(1, hf.EM_B, hf.I)
        p.inc(hf.I).jmp("firma_idp_em")
        p.etiqueta("firma_idp_em_fin")
        p.n("MOV", 1, 0).const(7, hf.EM_B)
        p.n("ADD", 1, 7).st(1, hf.SIGP)
        hf._parsea_be(p, hf.SIGP, hf.ARR_SIG, "em_idp")
        p.pon(hf.I, hf.MIEMBROS).const(1, 0)
        p.st_arr(1, hf.ARR_SIG, hf.I)
        p.n("MOV", 1, 0).const(7, MOD_IDP_B if mod_b is None else mod_b)
        p.n("ADD", 1, 7).st(1, hf.NP)
        hf._parsea_be(p, hf.NP, hf.ARR_N, "n_firma")
        p.pon(hf.I, hf.MIEMBROS).const(1, 0)
        p.st_arr(1, hf.ARR_N, hf.I)
        hf._copia_llamada(p, D_SAVE_B if d_b is None else d_b, hf.ARR_D)
        hf._cmp_llamada(p, hf.ARR_SIG, hf.ARR_N)
        p.ld(1, hf.CMP_RES).const(7, -1).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
        # EM^d mod n, ventana fija de 6 bits v41.
        hf._llama(p, "mont_prepara")
        p.pon(hf.I, 0).etiqueta("firma_idp_uno_cero")
        p.ld(1, hf.I).const(7, hf.MIEMBROS_ARR)
        p.n("CMP", 1, 7)
        p.salto("JAE", "firma_idp_uno")
        p.const(1, 0).st_arr(1, hf.ARR_MULA, hf.I)
        p.inc(hf.I).jmp("firma_idp_uno_cero")
        p.etiqueta("firma_idp_uno")
        p.pon(hf.ESPERA, 0).const(1, 1)
        p.st_arr(1, hf.ARR_MULA, hf.ESPERA)
        hf._copia_llamada(p, hf.ARR_OPER, hf.ARR_MULB)
        hf._llama(p, "mulmont")
        hf._copia_llamada(p, hf.ARR_ACC, hf.ARR_RES)
        hf._mulmont_copia(p, hf.ARR_SIG, hf.ARR_OPER,
                          hf.ARR_SIG)
        hf._copia_llamada(p, hf.ARR_RES, hf.TABLA_VENT)
        hf._copia_llamada(
            p, hf.ARR_SIG,
            hf.TABLA_VENT + hf.PASO_VENT)
        for k in range(2, 64):
            hf._mulmont_copia(
                p,
                hf.TABLA_VENT + (k - 1) * hf.PASO_VENT,
                hf.ARR_SIG,
                hf.TABLA_VENT + k * hf.PASO_VENT)
        p.pon(hf.T3, hf.MIEMBROS - 1)
        p.ld_arr(1, hf.ARR_D, hf.T3)
        p.const(7, 30).n("SHR", 1, 7).st(1, hf.VENT_NIB)
        p.ld(1, hf.VENT_NIB).const(7, hf.PASO_VENT)
        p.n("MUL", 1, 7).const(7, hf.TABLA_VENT)
        p.n("ADD", 1, 7).st(1, hf.OFF_A)
        p.pon(hf.OFF_B, hf.ARR_RES)
        hf._llama(p, "copia_arr")
        p.pon(hf.VENT_I, 341)
        p.etiqueta("firma_idp_ventana")
        p.dec(hf.VENT_I)
        for _ in range(6):
            hf._cuadmont_copia(p, hf.ARR_RES, hf.ARR_RES)
        p.ld(1, hf.VENT_I).const(7, 6).n("MUL", 1, 7)
        p.st(1, hf.T5)
        p.ld(1, hf.T5).const(7, 5).n("SHR", 1, 7)
        p.st(1, hf.T3)
        p.ld(1, hf.T5).const(7, 31).n("AND", 1, 7)
        p.st(1, hf.T4)
        p.ld_arr(1, hf.ARR_D, hf.T3).ld(2, hf.T4)
        p.n("SHR", 1, 2).st(1, hf.VENT_NIB)
        p.ld(1, hf.T4).const(7, 27).n("CMP", 1, 7)
        p.salto("JB", "firma_idp_ventana_lista")
        p.inc(hf.T3).ld_arr(1, hf.ARR_D, hf.T3)
        p.const(7, 32).ld(2, hf.T4).n("SUB", 7, 2)
        p.st(7, hf.T4)
        p.ld(2, hf.T4).n("SHL", 1, 2)
        p.ld(2, hf.VENT_NIB).n("OR", 1, 2)
        p.st(1, hf.VENT_NIB)
        p.etiqueta("firma_idp_ventana_lista")
        p.ld(1, hf.VENT_NIB).const(7, 63).n("AND", 1, 7)
        p.st(1, hf.VENT_NIB)
        p.n("JZ", 1, p.lab("firma_idp_ventana_sig"))
        hf._copia_llamada(p, hf.ARR_RES, hf.ARR_MULA)
        p.ld(1, hf.VENT_NIB).const(7, hf.PASO_VENT)
        p.n("MUL", 1, 7).const(7, hf.TABLA_VENT)
        p.n("ADD", 1, 7).st(1, hf.OFF_A)
        p.pon(hf.OFF_B, hf.ARR_MULB)
        hf._llama(p, "copia_arr")
        hf._llama(p, "mulmont")
        hf._copia_llamada(p, hf.ARR_ACC, hf.ARR_RES)
        p.etiqueta("firma_idp_ventana_sig")
        p.ld(1, hf.VENT_I).const(7, 0).n("CMP", 1, 7)
        p.salto("JNE", "firma_idp_ventana")
        p.pon(hf.I, 0).etiqueta("firma_idp_sale_cero")
        p.ld(1, hf.I).const(7, hf.MIEMBROS_ARR)
        p.n("CMP", 1, 7)
        p.salto("JAE", "firma_idp_sale_uno")
        p.const(1, 0).st_arr(1, hf.ARR_OPER, hf.I)
        p.inc(hf.I).jmp("firma_idp_sale_cero")
        p.etiqueta("firma_idp_sale_uno")
        p.pon(hf.ESPERA, 0).const(1, 1)
        p.st_arr(1, hf.ARR_OPER, hf.ESPERA)
        hf._mulmont_copia(p, hf.ARR_RES, hf.ARR_OPER,
                          hf.ARR_RES)
        hf._arr_a_be(p, hf.ARR_RES, hf.EM_B, "firma_idp")
        p.n("RET")
    return p


def _subrutinas_rsa(p, rsa_b,
                    desplaza_slots=True):
    with _reubicado(rsa_b,
                    desplaza_slots=desplaza_slots):
        hf._subrutinas(p)
    return p


def _firma_en(p, msg_off, msg_len_slot, dest_off,
              rsa_b=None):
    # Firma buffer y copia la firma a dest_off
    # (constante o ("slot", n) con offset arena).
    p.pon(CTX, 0).pon(CODIGO_ERROR, ERR_ESTADO)
    if isinstance(msg_off, tuple):
        p.copia_slot(MSG_OFF, msg_off[1])
    else:
        p.pon(MSG_OFF, msg_off)
    p.copia_slot(MSG_LEN, msg_len_slot)
    p.n("CALL", p.lab("firma_rsa"))
    if isinstance(dest_off, tuple):
        p.copia_slot(DEST_OFF, dest_off[1])
    else:
        p.pon(DEST_OFF, dest_off)
    p.pon(SRC_OFF, hf.EM_B + (S_RSA_B if rsa_b is None else rsa_b))
    p.pon(CMP_LEN, 256)
    return p.n("CALL", p.lab("copia_palabras"))


def _verifica_en(p, msg_off, msg_len_slot, sig_off,
                 mod_off):
    # Offsets constantes o ("slot", n).
    for slot, off in ((MSG_OFF, msg_off),
                      (SIG_OFF, sig_off),
                      (MOD_OFF, mod_off)):
        if isinstance(off, tuple):
            p.copia_slot(slot, off[1])
        else:
            p.pon(slot, off)
    p.copia_slot(MSG_LEN, msg_len_slot)
    return p.n("CALL", p.lab("verifica_rsa"))


def _carga_usuario(p, idx_slot):
    p.ld(1, idx_slot).const(7, 64).n("MUL", 1, 7)
    p.st(1, IDXQ)
    for desp, slot in ((0, F_ID), (8, NOM_FNV),
                       (16, F_RIESGO), (24, F_ACTIVO),
                       (32, F_PRIV), (40, F_DIAS),
                       (48, F_SES)):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_C)
        carga_palabra(p, S_USERS_B, ("slot", OFF_C),
                      slot)
    return p


def _guarda_campo_usuario(p, idx_slot, desp, slot):
    p.ld(1, idx_slot).const(7, 64).n("MUL", 1, 7)
    p.const(7, desp).n("ADD", 1, 7).st(1, OFF_C)
    return pon_palabra(p, S_USERS_B, ("slot", OFF_C),
                       ("slot", slot))


def _pon_resp(p, origen):
    # Campos de cabecera de respuesta desde
    # contenido, reto validado o pendiente.
    if origen == "contenido":
        p.copia_slot(RESP_PROP, PROP_C)
        p.copia_slot(RESP_TOKEN, TOKEN_C)
        p.pon(RESP_NONCE_LO, 0).pon(RESP_NONCE_HI, 0)
        p.pon(RESP_EMITIDA, 0).pon(RESP_EXPIRA, 0)
    elif origen == "reto":
        p.copia_slot(RESP_PROP, PROP_C)
        p.copia_slot(RESP_TOKEN, TOKEN_C)
        p.copia_slot(RESP_NONCE_LO, NONCE_R_LO)
        p.copia_slot(RESP_NONCE_HI, NONCE_R_HI)
        p.copia_slot(RESP_EMITIDA, EMITIDA_R)
        p.copia_slot(RESP_EXPIRA, EXPIRA_R)
    else:
        p.copia_slot(RESP_PROP, PEND_PROP)
        p.copia_slot(RESP_TOKEN, PEND_TOKEN)
        p.copia_slot(RESP_NONCE_LO, NONCE_LO)
        p.copia_slot(RESP_NONCE_HI, NONCE_HI)
        p.copia_slot(RESP_EMITIDA, EMITIDA)
        p.copia_slot(RESP_EXPIRA, EXPIRA)
    return p


def _carga_ptr(p, ptr_slot, desp, dst):
    # ptr_slot trae offset de arena, no puntero.
    p.ld(1, ptr_slot).n("ADD", 1, 0)
    p.const(7, desp).n("ADD", 1, 7)
    return p.n("LOAD64", 1, 1).st(1, dst)


def _valida_revoca(p, rev_ptr_slot, sufijo, basura,
                   ok):
    # Registro VOID-AIR en rev_ptr_slot exacto del
    # reto validado (*_R) y firma del aprobador.
    for desp, valor in ((0, MAGIA_REVOCA), (8, 2)):
        _carga_ptr(p, rev_ptr_slot, desp, TMPV)
        p.cmp_const(TMPV, valor).salto("JNE", basura)
    for desp, slot in ((16, NONCE_R_LO),
                       (24, NONCE_R_HI),
                       (32, EMITIDA_R), (40, EXPIRA_R),
                       (48, TOKEN_C), (56, FNV_RETO_R)):
        _carga_ptr(p, rev_ptr_slot, desp, TMPV)
        p.cmp_slot(TMPV, slot).salto("JNE", basura)
    p.pon(FOTO_LEN, 64)
    p.ld(1, rev_ptr_slot).const(7, 64).n("ADD", 1, 7)
    p.st(1, SRC_OFF)
    _verifica_en(p, ("slot", rev_ptr_slot), FOTO_LEN,
                 ("slot", SRC_OFF), MOD_APR_B)
    p.cmp_const(VALIDO_RSA, 1).salto("JNE", basura)
    p.jmp(ok)
    return p


def _reto_es_pendiente(p, sufijo, si, no):
    # Reto validado en S_RESP_PAY_B == pendiente.
    p.cmp_const(PEND_ESTADO, 0).salto("JEQ", no)
    p.cmp_slot(RETO_LEN, PEND_LEN).salto("JNE", no)
    compara_palabras(p, S_RESP_PAY_B, S_PEND_B,
                     RETO_LEN)
    p.cmp_const(IGUALES, 1).salto("JEQ", si)
    p.jmp(no)
    return p

# --- aplicacion TLS v99: flujo exacto por registros ---
def _app_lee(p, dest_off, len_slot):
    p.pon(APP_DEST, dest_off)
    p.copia_slot(APP_LEN, len_slot)
    return p.n("CALL", p.lab("app_lee"))


def _app_envia(p, src_off, len_slot):
    p.pon(APP_SRC, src_off)
    p.copia_slot(APP_LEN, len_slot)
    return p.n("CALL", p.lab("app_envia"))


def _app_claves(p, servidor):
    # Llaves/secuencias de aplicacion por conexion:
    # servidor lee con c_ap y manda con s_ap, el
    # cliente al reves. APP_DISP/OFF es el sobrante
    # del ultimo registro entre cabecera y payload.
    lee = "C" if servidor else "S"
    envia = "S" if servidor else "C"
    p.pon(APP_KEY_LEE, getattr(ht, f"{lee}_APP_KEY_B"))
    p.pon(APP_IV_LEE, getattr(ht, f"{lee}_APP_IV_B"))
    p.pon(APP_KEY_ENVIA,
          getattr(ht, f"{envia}_APP_KEY_B"))
    p.pon(APP_IV_ENVIA,
          getattr(ht, f"{envia}_APP_IV_B"))
    p.pon(APP_SEQ_LEE, 0).pon(APP_SEQ_ENVIA, 0)
    p.pon(APP_DISP, 0).pon(APP_OFF, 0)
    p.pon(APP_TICKETS, 0)
    return p


def _sub_app_tls(p):
    # app_lee: APP_LEN exactos a APP_DEST desde
    # registros de aplicacion, con sobrante en
    # PLAIN_B entre llamadas. Registros handshake
    # tras Finished (NewSessionTicket/KeyUpdate)
    # y de aplicacion vacios se saltan, maximo 8
    # seguidos; close_notify antes de completar
    # es EOF (ERR_EOF) y otro tipo
    # interno es protocolo. app_envia: APP_LEN
    # desde APP_SRC en trozos de TROZO_TLS.
    p.etiqueta("app_lee").pon(APP_HECHO, 0)
    p.etiqueta("app_lee_bucle")
    p.cmp_slot(APP_HECHO, APP_LEN)
    p.salto("JAE", "app_lee_fin")
    p.cmp_const(APP_DISP, 0)
    p.salto("JEQ", "app_lee_record")
    p.ld(1, APP_LEN).ld(2, APP_HECHO).n("SUB", 1, 2)
    p.st(1, APP_CHUNK)
    p.cmp_slot(APP_CHUNK, APP_DISP)
    p.salto("JB", "app_lee_copia")
    p.copia_slot(APP_CHUNK, APP_DISP)
    p.etiqueta("app_lee_copia")
    p.ld(1, APP_DEST).ld(2, APP_HECHO).n("ADD", 1, 2)
    p.st(1, ht.CP_DST)
    p.ld(1, APP_OFF).const(7, ht.PLAIN_B).n("ADD", 1, 7)
    p.st(1, ht.CP_SRC)
    p.copia_slot(ht.CP_LEN, APP_CHUNK)
    p.n("CALL", p.lab("copia_bytes"))
    p.ld(1, APP_HECHO).ld(2, APP_CHUNK).n("ADD", 1, 2)
    p.st(1, APP_HECHO)
    p.ld(1, APP_OFF).ld(2, APP_CHUNK).n("ADD", 1, 2)
    p.st(1, APP_OFF)
    p.ld(1, APP_DISP).ld(2, APP_CHUNK).n("SUB", 1, 2)
    p.st(1, APP_DISP)
    p.jmp("app_lee_bucle")
    p.etiqueta("app_lee_record")
    p.copia_slot(ht.REC_KEY, APP_KEY_LEE)
    p.copia_slot(ht.REC_IV, APP_IV_LEE)
    p.copia_slot(ht.REC_SEQ, APP_SEQ_LEE)
    p.n("CALL", p.lab("lee_record_cifrado"))
    p.copia_slot(APP_SEQ_LEE, ht.REC_SEQ)
    p.cmp_const(ht.INNER_TIPO, 22)
    p.salto("JEQ", "app_lee_salta")
    p.cmp_const(ht.INNER_TIPO, 23)
    p.salto("JNE", "app_lee_no_app")
    p.cmp_const(ht.PLAIN_LEN, 0)
    p.salto("JEQ", "app_lee_salta")
    p.pon(APP_OFF, 0)
    p.copia_slot(APP_DISP, ht.PLAIN_LEN)
    p.pon(APP_TICKETS, 0)
    p.jmp("app_lee_bucle")
    p.etiqueta("app_lee_salta")
    p.inc_slot(APP_TICKETS)
    p.cmp_const(APP_TICKETS, 9)
    p.salto("JAE", "falla_proto")
    p.jmp("app_lee_bucle")
    p.etiqueta("app_lee_no_app")
    p.cmp_const(ht.INNER_TIPO, 21)
    p.salto("JNE", "falla_proto")
    p.pon(ht.CODIGO, ht.ERR_EOF)
    p.jmp("tls_error")
    p.etiqueta("app_lee_fin").n("RET")
    # app_envia
    p.etiqueta("app_envia").pon(APP_HECHO, 0)
    p.etiqueta("app_envia_bucle")
    p.cmp_slot(APP_HECHO, APP_LEN)
    p.salto("JAE", "app_envia_fin")
    p.ld(1, APP_LEN).ld(2, APP_HECHO).n("SUB", 1, 2)
    p.st(1, APP_CHUNK)
    p.cmp_const(APP_CHUNK, TROZO_TLS + 1)
    p.salto("JB", "app_envia_copia")
    p.pon(APP_CHUNK, TROZO_TLS)
    p.etiqueta("app_envia_copia")
    p.ld(1, APP_SRC).ld(2, APP_HECHO).n("ADD", 1, 2)
    p.st(1, ht.CP_SRC)
    p.pon(ht.CP_DST, ht.PLAIN_B)
    p.copia_slot(ht.CP_LEN, APP_CHUNK)
    p.n("CALL", p.lab("copia_bytes"))
    p.pon(TMPV, 23)
    ht.pon_byte_en(p, ht.PLAIN_B, APP_CHUNK, TMPV)
    p.pon(ht.SAL_OFF, ht.PLAIN_B)
    p.ld(1, APP_CHUNK).const(7, 1).n("ADD", 1, 7)
    p.st(1, ht.SAL_LEN)
    p.copia_slot(ht.REC_KEY, APP_KEY_ENVIA)
    p.copia_slot(ht.REC_IV, APP_IV_ENVIA)
    p.copia_slot(ht.REC_SEQ, APP_SEQ_ENVIA)
    p.n("CALL", p.lab("envia_record_cifrado"))
    p.copia_slot(APP_SEQ_ENVIA, ht.REC_SEQ)
    p.ld(1, APP_HECHO).ld(2, APP_CHUNK).n("ADD", 1, 2)
    p.st(1, APP_HECHO)
    p.jmp("app_envia_bucle")
    p.etiqueta("app_envia_fin").n("RET")
    # app_cierre_envia: close_notify cifrado.
    p.etiqueta("app_cierre_envia")
    ht.pon_bytes(p, ht.PLAIN_B, b"\x01\x00\x15")
    p.pon(ht.SAL_OFF, ht.PLAIN_B).pon(ht.SAL_LEN, 3)
    p.copia_slot(ht.REC_KEY, APP_KEY_ENVIA)
    p.copia_slot(ht.REC_IV, APP_IV_ENVIA)
    p.copia_slot(ht.REC_SEQ, APP_SEQ_ENVIA)
    p.n("CALL", p.lab("envia_record_cifrado"))
    p.copia_slot(APP_SEQ_ENVIA, ht.REC_SEQ)
    p.n("RET")
    return p


def _app_cierre_lee(p):
    # Cliente: tras la respuesta exacta exige
    # close_notify (01 00) como siguiente registro
    # de aplicacion; handshake se salta maximo 8,
    # otro dato es respuesta mala (extra).
    p.etiqueta("cli_cierre_lee")
    p.copia_slot(ht.REC_KEY, APP_KEY_LEE)
    p.copia_slot(ht.REC_IV, APP_IV_LEE)
    p.copia_slot(ht.REC_SEQ, APP_SEQ_LEE)
    p.n("CALL", p.lab("lee_record_cifrado"))
    p.copia_slot(APP_SEQ_LEE, ht.REC_SEQ)
    p.cmp_const(ht.INNER_TIPO, 22)
    p.salto("JEQ", "cli_cierre_salta")
    p.cmp_const(ht.INNER_TIPO, 21)
    p.salto("JNE", "falla_respuesta")
    p.cmp_const(ht.PLAIN_LEN, 2)
    p.salto("JNE", "falla_respuesta")
    p.pon(APP_CHUNK, 0)
    ht.byte_en(p, ht.PLAIN_B, APP_CHUNK, TMPV)
    p.cmp_const(TMPV, 1).salto("JNE", "falla_respuesta")
    p.pon(APP_CHUNK, 1)
    ht.byte_en(p, ht.PLAIN_B, APP_CHUNK, TMPV)
    p.cmp_const(TMPV, 0).salto("JNE", "falla_respuesta")
    p.jmp("cli_cierre_ok")
    p.etiqueta("cli_cierre_salta")
    p.inc_slot(APP_TICKETS)
    p.cmp_const(APP_TICKETS, 9)
    p.salto("JAE", "falla_respuesta")
    p.jmp("cli_cierre_lee")
    p.etiqueta("cli_cierre_ok")
    return p


# --- v102 paralelo: zona compartida y foto ---
def _par_addr(p, reg, desp):
    # reg = &compartido[desp] (tras las rebanadas).
    return (p.ld(reg, PAR_BASE)
            .const(7, PAR_SHARED_OFF + desp)
            .n("ADD", reg, 7))


def _par_lock(p, sufijo):
    # Candado futex: CAS 0->1, dormir si ocupado.
    p.etiqueta(f"par_lock_{sufijo}")
    _par_addr(p, 4, SH_LOCK)
    p.const(1, 0).const(3, 1).atom_cas(1, 4, 3)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", f"par_lock_ok_{sufijo}")
    p.const(2, 1)
    p.n("HILO", 4, voidc.pack_hilo_reg(
        "FUTEX_ESPERA", 2))
    p.jmp(f"par_lock_{sufijo}")
    p.etiqueta(f"par_lock_ok_{sufijo}")
    return p.n("HILO", 0, voidc.HILO_SUB["BARRERA"])


def _par_unlock(p):
    _par_addr(p, 4, SH_LOCK)
    p.n("STORE64", 4, 6)
    p.n("HILO", 0, voidc.HILO_SUB["BARRERA"])
    p.const(2, 2147483647)
    return p.n("HILO", 4, voidc.pack_hilo_reg(
        "FUTEX_DESPIERTA", 2))


def _par_atom(p, desp, valor):
    # fetch-add compartido; el viejo queda en r3.
    _par_addr(p, 4, desp)
    return p.const(7, valor).atom_suma(3, 4, 7)


def _par_copia(p, sufijo, hacia):
    # Copia PAR_LEN bytes (multiplo de 8) entre la
    # rebanada canonica y la propia: desde = PAR_SRC
    # direccion absoluta a r0+PAR_DST; hacia = al
    # reves. Pisa r1,r2,r3,r5,r7 y PAR_I.
    p.pon(PAR_I, 0)
    p.etiqueta(f"par_copia_{sufijo}")
    p.cmp_slot(PAR_I, PAR_LEN)
    p.salto("JAE", f"par_copia_fin_{sufijo}")
    if hacia:
        p.n("MOV", 5, 0).ld(7, PAR_SRC)
        p.n("ADD", 5, 7).ld(7, PAR_I).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5)
        p.ld(5, PAR_DST).ld(7, PAR_I).n("ADD", 5, 7)
        p.n("STORE64", 5, 1)
    else:
        p.ld(5, PAR_SRC).ld(7, PAR_I).n("ADD", 5, 7)
        p.n("LOAD64", 1, 5)
        p.n("MOV", 5, 0).ld(7, PAR_DST)
        p.n("ADD", 5, 7).ld(7, PAR_I).n("ADD", 5, 7)
        p.n("STORE64", 5, 1)
    p.ld(1, PAR_I).const(7, 8).n("ADD", 1, 7)
    p.st(1, PAR_I).jmp(f"par_copia_{sufijo}")
    return p.etiqueta(f"par_copia_fin_{sufijo}")


def _par_foto(p):
    # Subrutina foto: seqlock sobre la version
    # compartida (impar = confirmacion en curso).
    # Copia slots/usuarios/reto canonicos a la
    # replica y deja PAR_VERSION/PAR_SNAP puestos.
    p.etiqueta("par_foto")
    p.etiqueta("par_foto_ini")
    _par_addr(p, 4, SH_VERSION)
    p.n("LOAD64", 1, 4).st(1, PAR_VERSION)
    p.const(7, 1).n("AND", 1, 7)
    p.n("JNZ", 1, p.lab("par_foto_ini"))
    p.n("HILO", 0, voidc.HILO_SUB["BARRERA"])
    for slot in PAR_SLOTS_ESTADO:
        p.ld(5, PAR_BASE).const(7, slot * 8)
        p.n("ADD", 5, 7).n("LOAD64", 1, 5)
        p.st(1, slot)
    p.ld(1, PAR_BASE).const(7, S_USERS_B)
    p.n("ADD", 1, 7).st(1, PAR_SRC)
    p.pon(PAR_DST, S_USERS_B)
    p.ld(1, N).const(7, 64).n("MUL", 1, 7)
    p.st(1, PAR_LEN)
    _par_copia(p, "foto_users", hacia=False)
    p.ld(1, PAR_BASE).const(7, S_PEND_B)
    p.n("ADD", 1, 7).st(1, PAR_SRC)
    p.pon(PAR_DST, S_PEND_B)
    p.copia_slot(PAR_LEN, PEND_LEN)
    _par_copia(p, "foto_pend", hacia=False)
    p.n("HILO", 0, voidc.HILO_SUB["BARRERA"])
    _par_addr(p, 4, SH_VERSION)
    p.n("LOAD64", 1, 4)
    p.ld(2, PAR_VERSION).n("CMP", 1, 2)
    p.salto("JNE", "par_foto_ini")
    p.pon(PAR_SNAP, 1).pon(PAR_PERSISTE, 0)
    return p.n("RET")


def construye_servidor(llaves=None, tls=False,
                       par=False, ipv6=False,
                       rota=False, caliente=False):
    if caliente:
        # v108: rota en caliente, IPv4; v109
        # suma ipv6 (RED6 ::1 de v103/v107).
        rota = True
    if rota:
        # v106: paralelo con cert/clave TLS de
        # config, sin cert fijado en el grafo;
        # v107 suma ipv6 (RED6 ::1 de v103).
        par = True
    if ipv6:
        # v103: solo el paralelo sobre RED6 ::1.
        par = True
    if par:
        tls = True
    if tls:
        with ht._reubicado_tls(S_ARENA, S_RSA_B):
            return _construye_servidor(
                llaves, tls=True, par=par,
                ipv6=ipv6, rota=rota,
                caliente=caliente)
    return _construye_servidor(llaves, tls=False)


def _construye_servidor(llaves=None, tls=False,
                        par=False, ipv6=False,
                        rota=False, caliente=False):
    decl = list(llaves or (
        LLAVES_SERVIDOR_PAR6 if ipv6 else
        LLAVES_SERVIDOR_PAR if par else
        LLAVES_SERVIDOR))
    p = R(declaraciones=decl)
    # Transporte servidor: RED 127.0.0.1 o RED6
    # ::1 (v103); mismas sub-ops, otra llave.
    escucha = "red6_escucha" if ipv6 else "red_escucha"
    puerto_m = "red6_puerto" if ipv6 else "red_puerto"
    acepta = "red6_acepta" if ipv6 else "red_acepta"
    cierra = "red6_cierra" if ipv6 else "red_cierra"
    p.const(7, PAR_ARENA if par else
            S_ARENA + (262144 if tls else 0))
    p.n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, HDR_B, CABECERA)
    n_apr, e_apr = hf.lee_publica()
    n_idp, e_idp = lee_publica_idp()
    n_cli, e_cli = lee_publica_cliente()
    assert e_apr == e_idp == e_cli == hf.EXPONENTE
    assert len({n_apr, n_idp, n_cli}) == 3
    _pin_modulo(p, MOD_APR_B, n_apr)
    _pin_modulo(p, MOD_IDP_B, n_idp)
    _pin_modulo(p, MOD_CLI_B, n_cli)
    p.pon(CTX, 0).pon(CODIGO_ERROR, ERR_CABECERA)
    p.pon(PEND_ESTADO, 0).pon(SECUENCIA, 0)
    p.pon(SERVIDAS, 0).pon(EJEC_TOTAL, 0)
    p.pon(VETOS_TOTAL, 0).pon(N, 0)
    p.pon(PEND_LEN, 0).pon(NONCE_LO, 0)
    p.pon(AUTH_ULTIMO, 0).pon(AUTH_LEN, 0)
    p.pon(NONCE_HI, 0).pon(EMITIDA, 0).pon(EXPIRA, 0)
    p.pon(PEND_TOKEN, 0).pon(PEND_PROP, 0)
    p.pon(FNV_RETO, 0)
    if par:
        # Canonico: PAR_BASE = r0, modo 0 (persiste
        # escribe de verdad en el arranque).
        p.n("MOV", 1, 0).st(1, PAR_BASE)
        p.pon(PAR_MODO, 0).pon(PAR_SNAP, 0)
        p.pon(PAR_PERSISTE, 0).pon(PAR_OBREROS, 0)
    cert_tls = modulo_tls = None
    if tls and not rota:
        cert_tls, _, _, modulo_tls = ht.lee_cert()
    if tls:
        p.pon(FASE_TLS, 0).pon(RESP_LISTA, 0)
        p.pon(ht.FD, -1).pon(ht.CODIGO, 0)
    # Config argv[1] con disco.leer.
    p.n("READFILE", 1, 2).st(1, hf.CFG)
    p.st(2, hf.CFGLEN)
    hf._cfg_copia(p)
    _cfg_magia(p, b"VOID-IDP-TLS-CALIENTE6-PAR1"
               if caliente and ipv6 else
               b"VOID-IDP-TLS-CALIENTE-PAR1"
               if caliente else
               b"VOID-IDP-TLS-ROTA6-PAR1"
               if rota and ipv6
               else b"VOID-IDP-TLS-ROTA-PAR1" if rota
               else b"VOID-IDP-TLS6-PAR1" if ipv6 else
               b"VOID-IDP-TLS-PAR1" if par else
               b"VOID-IDP-TLS1" if tls
               else b"VOID-IDP1")
    hf._cfg_decimal(p, CLIENTES, 100000)
    if par:
        # Obreros 1..8 (el decimal rechaza 0 y >8).
        hf._cfg_decimal(p, PAR_OBREROS,
                        PAR_MAX_OBREROS)
    if tls:
        hf._cfg_decimal(p, PUERTO_C, 65535)
    hf._cfg_ruta(p, RUTA1)
    hf._cfg_ruta(p, RUTA2)
    hf._cfg_ruta(p, RUTA3)
    if tls:
        hf._cfg_ruta(p, RUTA4)
    if rota:
        # v106 ruta extra: certificado TLS PEM.
        hf._cfg_ruta(p, RUTA5)
    _cfg_fin(p)
    # Llave privada del IdP: tiene que ser la de la
    # publica fijada, si no el servidor no arranca.
    p.pon(CODIGO_ERROR, ERR_ESTADO)
    _lee_archivo(p, "llave", RUTA2, LLAVE_TXT_B, 8192,
                 ESTADO_LEN, "falla_estado",
                 "falla_estado", "llave_leida")
    p.etiqueta("llave_leida")
    p.copia_slot(hf.LLAVE_LEN, ESTADO_LEN)
    with _reubicado(S_RSA_B, S_TABLA_B,
                    desplaza_slots=not tls):
        hf._parsea_hex(p, ord("n"), hf.ARR_N, "n_srv")
        hf._parsea_hex(p, ord("d"), hf.ARR_D, "d_srv")
        p.pon(hf.ESPERA, 0)
        p.ld_arr(1, hf.ARR_N, hf.ESPERA)
        p.const(7, 1).n("AND", 1, 7)
        p.n("JZ", 1, p.lab("invalido"))
        p.pon(hf.ESPERA, 0)
        p.ld_arr(1, hf.ARR_D, hf.ESPERA)
        p.const(7, 1).n("AND", 1, 7)
        p.n("JZ", 1, p.lab("invalido"))
        hf._cmp_llamada(p, hf.ARR_D, hf.ARR_N)
        p.ld(1, hf.CMP_RES).const(7, -1).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
        hf._copia_llamada(p, hf.ARR_D, D_SAVE_B)
    slot_i = hf.I if tls else _rsa_slot("I")
    for i in range(64):
        miembro = (n_idp >> (32 * i)) & 0xFFFFFFFF
        p.pon(slot_i, i)
        p.ld_arr(1, hf.ARR_N + S_RSA_B, slot_i)
        p.const(7, miembro).n("CMP", 1, 7)
        p.salto("JNE", "invalido")
    # Estado persistente si existe. Ausente solo es
    # semilla si tampoco hay marcador de
    # inicializacion: estado borrado tras inicializar
    # es falla, nunca resurreccion desde el CSV.
    _lee_archivo(p, "estado", RUTA3, S_ESTADO_B,
                 ESTADO_MAX, ESTADO_LEN, "estado_ausente",
                 "falla_estado", "estado_valida")
    p.etiqueta("estado_ausente")
    _ruta_marcador(p, "ausente")
    _lee_archivo(p, "marcador_aus", RUTA_MARCADOR,
                 MARCADOR_TXT_B, 64, ESTADO_LEN,
                 "semilla", "falla_estado",
                 "falla_estado")
    p.etiqueta("semilla")
    p.pon(CODIGO_ERROR, ERR_CABECERA)
    _lee_archivo(p, "semilla", RUTA1, S_CSV_B,
                 TAM_CSV_MAX, TAM_CSV, "falla_cabecera",
                 "falla_tamano", "semilla_leida")
    p.etiqueta("semilla_leida")
    p.n("MOV", 1, 0).const(7, S_CSV_B).n("ADD", 1, 7)
    p.st(1, BASE_CSV)
    _parse_csv(p, "servidor")
    p.pon(SECUENCIA, 0).pon(PEND_ESTADO, 0)
    _escribe_marcador(p, "marcador_semilla",
                      "semilla_persiste")
    p.etiqueta("semilla_persiste")
    p.n("CALL", p.lab("persiste_estado"))
    p.jmp("escucha")
    # Estado presente: forma, FNV y firma del IdP
    # exactos o no arranca (nunca cae a semilla).
    p.etiqueta("estado_valida")
    p.pon(CODIGO_ERROR, ERR_ESTADO)
    p.cmp_const(ESTADO_LEN, 128 + 264)
    p.salto("JB", "falla_estado")
    carga_palabra(p, S_ESTADO_B, 0, TMPV)
    p.cmp_const(TMPV, MAGIA_ESTADO)
    p.salto("JNE", "falla_estado")
    carga_palabra(p, S_ESTADO_B, 8, TMPV)
    p.cmp_const(TMPV, 1).salto("JNE", "falla_estado")
    for desp, slot in ((16, N), (24, PEND_ESTADO),
                       (32, NONCE_LO), (40, NONCE_HI),
                       (48, EMITIDA), (56, EXPIRA),
                       (64, PEND_TOKEN),
                       (72, PEND_PROP),
                       (80, PEND_ACC1),
                       (88, PEND_ACC2),
                       (96, PEND_ACC3),
                       (104, SECUENCIA),
                       (112, FNV_RETO)):
        carga_palabra(p, S_ESTADO_B, desp, slot)
    carga_palabra(p, S_ESTADO_B, 120, AUTH_ULTIMO)
    p.cmp_const(N, N_MAX + 1)
    p.salto("JAE", "falla_estado")
    p.cmp_const(PEND_ESTADO, 4)
    p.salto("JAE", "falla_estado")
    p.ld(1, N).ld(2, PEND_PROP).n("CMP", 1, 2)
    p.salto("JB", "falla_estado")
    p.ld(1, PEND_ACC1).ld(2, PEND_ACC2).n("ADD", 1, 2)
    p.ld(2, PEND_ACC3).n("ADD", 1, 2)
    p.ld(2, PEND_PROP).n("CMP", 1, 2)
    p.salto("JNE", "falla_estado")
    p.ld(1, N).const(7, 64).n("MUL", 1, 7)
    p.const(7, 128 + 264).n("ADD", 1, 7).st(1, TMPV)
    p.cmp_const(PEND_ESTADO, 1)
    p.salto("JEQ", "estado_con_reto")
    p.cmp_const(PEND_ESTADO, 2)
    p.salto("JNE", "estado_largo")
    p.etiqueta("estado_con_reto")
    p.ld(1, PEND_PROP).const(7, 32).n("MUL", 1, 7)
    p.const(7, 96).n("ADD", 1, 7)
    p.ld(2, TMPV).n("ADD", 1, 2).st(1, TMPV)
    p.etiqueta("estado_largo")
    p.cmp_slot(TMPV, ESTADO_LEN)
    p.salto("JNE", "falla_estado")
    p.cmp_const(PEND_ESTADO, 0)
    p.salto("JNE", "estado_usuarios")
    for slot in (NONCE_LO, NONCE_HI, EMITIDA, EXPIRA,
                 PEND_TOKEN, PEND_PROP, SECUENCIA,
                 FNV_RETO):
        p.cmp_const(slot, 0)
        p.salto("JNE", "falla_estado")
    p.etiqueta("estado_usuarios")
    p.pon(ID_ANT, 0).pon(I, 0)
    p.etiqueta("estado_usuario")
    p.cmp_slot(I, N).salto("JAE", "estado_fnv")
    p.ld(1, I).const(7, 64).n("MUL", 1, 7)
    p.const(7, 128).n("ADD", 1, 7).st(1, IDXQ)
    for desp, slot, maximo in (
            (0, F_ID, None), (16, F_RIESGO, 101),
            (24, F_ACTIVO, 2), (32, F_PRIV, 5),
            (40, F_DIAS, 36501), (48, F_SES, 10001),
            (56, TMPV, 1)):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_C)
        carga_palabra(p, S_ESTADO_B, ("slot", OFF_C),
                      slot)
        if maximo is not None:
            p.cmp_const(slot, maximo)
            p.salto("JAE", "falla_estado")
    p.cmp_slot(ID_ANT, F_ID)
    p.salto("JAE", "falla_estado")
    p.copia_slot(ID_ANT, F_ID).inc_slot(I)
    p.jmp("estado_usuario")
    p.etiqueta("estado_fnv")
    p.ld(1, ESTADO_LEN).const(7, 264).n("SUB", 1, 7)
    p.st(1, CUERPO_LEN)
    p.pon(FNV_OFF, S_ESTADO_B)
    p.copia_slot(FNV_LEN, CUERPO_LEN)
    p.n("CALL", p.lab("fnv_bytes"))
    p.ld(1, CUERPO_LEN).st(1, OFF_C)
    carga_palabra(p, S_ESTADO_B, ("slot", OFF_C), TMPV)
    p.cmp_slot(TMPV, H_OWN)
    p.salto("JNE", "falla_estado")
    p.ld(1, ESTADO_LEN).const(7, 256).n("SUB", 1, 7)
    p.st(1, FOTO_LEN)
    p.const(1, S_ESTADO_B).ld(2, FOTO_LEN).n("ADD", 1, 2)
    p.st(1, SRC_OFF)
    _verifica_en(p, S_ESTADO_B, FOTO_LEN,
                 ("slot", SRC_OFF), MOD_IDP_B)
    p.cmp_const(VALIDO_RSA, 1)
    p.salto("JNE", "falla_estado")
    p.ld(1, N).const(7, 64).n("MUL", 1, 7).st(1, TMPV)
    copia_palabras(p, S_ESTADO_B + 128, S_USERS_B,
                   TMPV)
    p.cmp_const(PEND_ESTADO, 1)
    p.salto("JEQ", "estado_reto")
    p.cmp_const(PEND_ESTADO, 2)
    p.salto("JEQ", "estado_reto")
    p.cmp_const(PEND_ESTADO, 3)
    p.salto("JNE", "escucha")
    p.ld(1, NONCE_LO).ld(2, NONCE_HI).n("OR", 1, 2)
    p.n("JZ", 1, p.lab("falla_estado"))
    p.ld(1, EXPIRA).ld(2, EMITIDA).n("SUB", 1, 2)
    p.const(7, VENTANA).n("CMP", 1, 7)
    p.salto("JNE", "falla_estado")
    p.cmp_const(FNV_RETO, 0)
    p.salto("JEQ", "falla_estado")
    p.jmp("escucha")
    p.etiqueta("estado_reto")
    p.ld(1, PEND_PROP).const(7, 32).n("MUL", 1, 7)
    p.const(7, 96).n("ADD", 1, 7).st(1, PEND_LEN)
    p.ld(1, N).const(7, 64).n("MUL", 1, 7)
    p.const(7, S_ESTADO_B + 128).n("ADD", 1, 7)
    p.st(1, SRC_OFF)
    p.pon(DEST_OFF, S_RESP_PAY_B)
    p.copia_slot(CMP_LEN, PEND_LEN)
    p.n("CALL", p.lab("copia_palabras"))
    p.copia_slot(RETO_LEN, PEND_LEN)
    p.n("CALL", p.lab("valida_reto"))
    p.cmp_const(VALIDO_C, 1)
    p.salto("JNE", "falla_estado")
    for a, b in ((N_C, N), (PROP_C, PEND_PROP),
                 (ACC1_C, PEND_ACC1),
                 (ACC2_C, PEND_ACC2),
                 (ACC3_C, PEND_ACC3),
                 (TOKEN_C, PEND_TOKEN),
                 (NONCE_R_LO, NONCE_LO),
                 (NONCE_R_HI, NONCE_HI),
                 (EMITIDA_R, EMITIDA),
                 (EXPIRA_R, EXPIRA),
                 (FNV_RETO_R, FNV_RETO)):
        p.cmp_slot(a, b).salto("JNE", "falla_estado")
    copia_palabras(p, S_RESP_PAY_B, S_PEND_B, PEND_LEN)
    p.etiqueta("escucha")
    _ruta_marcador(p, "escucha")
    _lee_archivo(p, "marcador_esc", RUTA_MARCADOR,
                 MARCADOR_TXT_B, 64, ESTADO_LEN,
                 "marcador_crea", "falla_estado",
                 "marcador_valida")
    p.etiqueta("marcador_valida")
    _valida_marcador(p, "escucha", "escucha_real")
    p.etiqueta("marcador_crea")
    _escribe_marcador(p, "marcador_crea", "escucha_real")
    p.etiqueta("escucha_real")
    if tls:
        # Certificado fijado en el grafo y clave
        # TLS PEM de la ruta de config, validada
        # contra el modulo fijado antes de
        # escuchar; n/d se guardan pa' restaurar
        # por conexion (ARR_N/ARR_D se comparten
        # con la firma del IdP).
        with _reubicado(S_RSA_B, S_TABLA_B,
                        desplaza_slots=False):
            ht._srv_constantes(p, cert_tls,
                               modulo_tls,
                               rota=rota)
            if rota:
                # Cert de config primero: su modulo
                # queda en N_B y la clave calza o
                # 2011, todo antes de escuchar.
                ht._srv_lee_cert_rota(
                    p, ruta_slot=RUTA5)
            ht._srv_lee_clave(p, ruta_slot=RUTA4)
            hf._copia_llamada(p, ht.ARR_N,
                              ht.TLS_N_SAVE_B)
            hf._copia_llamada(p, ht.ARR_D,
                              ht.TLS_D_SAVE_B)
    p.pon(CTX, 0).pon(CODIGO_ERROR, ERR_RED)
    if tls:
        p.ld(4, PUERTO_C)
    else:
        p.const(4, 0)
    getattr(p, escucha)(1, 4).st(1, ESCUCHA_FD)
    p.cmp_const(ESCUCHA_FD, 0)
    p.salto("JL", "falla_red")
    p.ld(4, ESCUCHA_FD)
    getattr(p, puerto_m)(1, 4)
    p.n("PRINT", 1)
    if par:
        # Replica la arena canonica entera por
        # obrero y lanza el pool una sola vez. El
        # hijo hereda r5=rebanada y desplaza r0 a
        # su replica: slots y buffers quedan
        # privados sin tocar el resto del codigo.
        p.pon(PAR_I_MAIN, 1)
        p.etiqueta("par_replica")
        p.ld(1, PAR_I_MAIN).ld(2, PAR_OBREROS)
        p.const(7, 1).n("ADD", 2, 7).n("CMP", 1, 2)
        p.salto("JAE", "par_lanza_ini")
        p.pon(PAR_I, 0)
        p.etiqueta("par_replica_copia")
        p.cmp_const(PAR_I, PAR_STRIDE)
        p.salto("JAE", "par_replica_fin")
        p.ld(5, PAR_BASE).ld(7, PAR_I)
        p.n("ADD", 5, 7).n("LOAD64", 1, 5)
        p.ld(5, PAR_I_MAIN).const(7, PAR_STRIDE)
        p.n("MUL", 5, 7).ld(7, PAR_BASE)
        p.n("ADD", 5, 7).ld(7, PAR_I)
        p.n("ADD", 5, 7).n("STORE64", 5, 1)
        p.ld(1, PAR_I).const(7, 8).n("ADD", 1, 7)
        p.st(1, PAR_I).jmp("par_replica_copia")
        p.etiqueta("par_replica_fin")
        p.inc_slot(PAR_I_MAIN).jmp("par_replica")
        p.etiqueta("par_lanza_ini").pon(PAR_I_MAIN, 1)
        p.etiqueta("par_lanza")
        p.ld(1, PAR_I_MAIN).ld(2, PAR_OBREROS)
        p.const(7, 1).n("ADD", 2, 7).n("CMP", 1, 2)
        p.salto("JAE", "par_espera_ini")
        p.ld(5, PAR_I_MAIN)
        p.etiqueta("par_lanza_intenta")
        p.lanza(1, "par_obrero")
        p.n("JNZ", 1, p.lab("par_lanzado"))
        p.const(3, 100000)
        p.etiqueta("par_lanza_pausa")
        p.const(7, 1).n("SUB", 3, 7)
        p.n("JNZ", 3, p.lab("par_lanza_pausa"))
        p.jmp("par_lanza_intenta")
        p.etiqueta("par_lanzado")
        _par_addr(p, 4, SH_ASAS)
        p.ld(7, PAR_I_MAIN).const(2, 1)
        p.n("SUB", 7, 2).const(2, 3)
        p.n("SHL", 7, 2).n("ADD", 4, 7)
        p.n("STORE64", 4, 1)
        p.inc_slot(PAR_I_MAIN).jmp("par_lanza")
        p.etiqueta("par_espera_ini").pon(PAR_I_MAIN, 1)
        p.etiqueta("par_espera")
        p.ld(1, PAR_I_MAIN).ld(2, PAR_OBREROS)
        p.const(7, 1).n("ADD", 2, 7).n("CMP", 1, 2)
        p.salto("JAE", "par_fin")
        _par_addr(p, 4, SH_ASAS)
        p.ld(7, PAR_I_MAIN).const(2, 1)
        p.n("SUB", 7, 2).const(2, 3)
        p.n("SHL", 7, 2).n("ADD", 4, 7)
        p.n("LOAD64", 1, 4).espera(1, 1)
        p.inc_slot(PAR_I_MAIN).jmp("par_espera")
        p.etiqueta("par_fin")
        p.ld(4, ESCUCHA_FD)
        getattr(p, cierra)(1, 4)
        for desp in (SH_SERVIDAS, SH_EJEC, SH_VETOS):
            _par_addr(p, 4, desp)
            p.n("LOAD64", 1, 4).n("PRINT", 1)
        for slot in (SECUENCIA, N):
            p.ld(1, slot).n("PRINT", 1)
        for desp in (SH_MAXIMO, SH_REINTENTOS):
            _par_addr(p, 4, desp)
            p.n("LOAD64", 1, 4).n("PRINT", 1)
        p.ld(1, PAR_OBREROS).n("PRINT", 1)
        p.const(7, 0).n("EXIT", 7)
        # Entrada de obrero: r5=rebanada, r0=canonico.
        p.etiqueta("par_obrero")
        p.n("MOV", 1, 0).n("MOV", 2, 5)
        p.const(7, PAR_STRIDE).n("MUL", 2, 7)
        p.n("ADD", 0, 2).st(1, PAR_BASE)
        p.st(5, PAR_IDX)
        # Asa de hilo fuera de la pila: un error TLS
        # salta a tls_error abandonando marcos CALL y
        # SALIDA lee el asa en [rsp]; sin guardarla,
        # salir tras un error TLS revienta.
        p.n("POP", 3).st(3, PAR_ASA)
        p.pon(PAR_MODO, 1).pon(PAR_SNAP, 0)
        p.pon(PAR_PERSISTE, 0).pon(CTX, 0)
        p.jmp("conn_bucle")
    # Bucle de conexiones acotado por config.
    p.etiqueta("conn_bucle")
    if caliente:
        # v108: colchon de pila por conexion. La
        # recarga usa ARCHIVO TAMANO (buffer
        # fstat en rsp) en el obrero; con
        # voidc-auto rsp deriva hacia arriba por
        # conexion (medido EFAULT en la segunda
        # conexion del obrero, la semilla no) y
        # sin colchon el buffer cae fuera de la
        # pila del hilo.
        p.const(3, 0)
        for _ in range(128):
            p.n("PUSH", 3)
    if par:
        # Reclama cliente con ticket atomico antes
        # de aceptar: exactamente CLIENTES utiles.
        _par_atom(p, SH_TICKET, 1)
        p.ld(1, CLIENTES).n("CMP", 3, 1)
        p.salto("JAE", "par_obrero_fin")
        p.ld(4, ESCUCHA_FD)
        getattr(p, acepta)(1, 4)
        p.st(1, CONN_FD).cmp_const(CONN_FD, 0)
        p.salto("JL", "par_acepta_mal")
        _par_atom(p, SH_ACTIVOS, 1)
        p.const(7, 1).n("ADD", 3, 7)
        _par_addr(p, 1, SH_MAXIMO)
        p.etiqueta("par_max").n("LOAD64", 4, 1)
        p.n("CMP", 4, 3).salto("JAE", "par_activo")
        p.n("MOV", 7, 4).atom_cas(4, 1, 3)
        p.n("CMP", 4, 7).salto("JNE", "par_max")
        p.etiqueta("par_activo")
        p.pon(PAR_SNAP, 0).pon(PAR_PERSISTE, 0)
    else:
        p.cmp_slot(SERVIDAS, CLIENTES)
        p.salto("JAE", "fin")
        p.ld(4, ESCUCHA_FD)
        getattr(p, acepta)(1, 4)
        p.st(1, CONN_FD).cmp_const(CONN_FD, 0)
        p.salto("JL", "falla_red")
    if tls:
        p.copia_slot(ht.FD, CONN_FD)
        p.pon(ht.CODIGO, 0).pon(ht.CCS_VISTOS, 0)
        p.pon(ht.TR_LEN, 0).pon(ht.HS_LEN, 0)
        p.pon(ht.HS_POS, 0).pon(ht.VER_ESPERADA, 0)
        p.pon(ht.SEQ_S_HS, 0).pon(ht.SEQ_C_HS, 0)
        p.pon(FASE_TLS, 1).pon(RESP_LISTA, 0)
        _app_claves(p, servidor=True)
    p.pon(CTX, 1).pon(CODIGO_RESP, COD_FORMATO)
    p.pon(PAY_LEN, 0).pon(EJECUTADAS, 0)
    p.pon(PROP_C, 0).pon(TOKEN_C, 0)
    p.pon(RESP_PROP, 0).pon(RESP_TOKEN, 0)
    p.pon(RESP_NONCE_LO, 0).pon(RESP_NONCE_HI, 0)
    p.pon(RESP_EMITIDA, 0).pon(RESP_EXPIRA, 0)
    p.pon(FOTO_LEN, 64)
    if tls:
        with _reubicado(S_RSA_B, S_TABLA_B,
                        desplaza_slots=False):
            if caliente:
                # v108: relee cert+clave de config
                # y valida que calcen antes del
                # handshake, inline con etiquetas
                # propias; malo = veto de esta
                # conexion, el pool sigue.
                # El handshake pisa EXPAND_MSG_B
                # (extensiones/PSS); sin reponerlo
                # la segunda recarga rechaza el
                # exponente del cert/clave.
                ht.pon_bytes(p, ht.ALG_B, bytes.fromhex(
                    "06092a864886f70d0101010500"))
                ht.pon_bytes(p, ht.EXPAND_MSG_B,
                             b"\x01\x00\x01")
                ht._srv_lee_cert_rota(
                    p, ruta_slot=RUTA5)
                ht._srv_lee_clave(
                    p, ruta_slot=RUTA4,
                    sufijo="_cal")
                hf._copia_llamada(p, ht.ARR_N,
                                  ht.TLS_N_SAVE_B)
                hf._copia_llamada(p, ht.ARR_D,
                                  ht.TLS_D_SAVE_B)
            ht._srv_azar(p)
            ht._srv_handshake(
                p, cert_tls,
                restaura=(ht.TLS_N_SAVE_B,
                          ht.TLS_D_SAVE_B),
                cert_len_slot=(ht.CERT_LEN_SRV
                               if rota else None))
        _app_lee(p, S_REQ_B, FOTO_LEN)
    else:
        _red_lee(p, "cab", CONN_FD, S_REQ_B, FOTO_LEN,
                 "conn_sin_respuesta", "conn_cabecera",
                 con_reloj=True)
    p.etiqueta("conn_cabecera")
    carga_palabra(p, S_REQ_B, 0, TMPV)
    p.cmp_const(TMPV, MAGIA_REQ)
    p.salto("JNE", "resp_formato")
    carga_palabra(p, S_REQ_B, 8, TMPV)
    p.cmp_const(TMPV, 1).salto("JNE", "resp_formato")
    for desp, slot in ((16, OP_C), (24, CONT_LEN),
                       (32, APR_LEN), (40, REV_LEN)):
        carga_palabra(p, S_REQ_B, desp, slot)
    carga_palabra(p, S_REQ_B, 48, AUTH_LEN)
    carga_palabra(p, S_REQ_B, 56, TMPV)
    p.cmp_const(TMPV, 0).salto("JNE", "resp_formato")
    p.cmp_const(OP_C, 1).salto("JB", "resp_formato")
    p.cmp_const(OP_C, 5).salto("JAE", "resp_formato")
    for slot, maximo in (
            (CONT_LEN, 64 + 32 * N_MAX + 32),
            (APR_LEN, 96 + 32 * N_MAX + 257),
            (REV_LEN, 321), (AUTH_LEN, AUTH_TOTAL + 1)):
        p.cmp_const(slot, maximo)
        p.salto("JAE", "resp_formato")
    p.ld(1, CONT_LEN).ld(2, APR_LEN).n("ADD", 1, 2)
    p.ld(2, REV_LEN).n("ADD", 1, 2)
    p.ld(2, AUTH_LEN).n("ADD", 1, 2).st(1, ESTADO_LEN)
    p.cmp_const(ESTADO_LEN, REQ_MAX - 63)
    p.salto("JAE", "resp_formato")
    p.cmp_const(OP_C, 4).salto("JEQ", "conn_op4")
    p.cmp_const(OP_C, 1).salto("JEQ", "conn_op1")
    p.cmp_const(OP_C, 3).salto("JEQ", "conn_op3")
    p.cmp_const(CONT_LEN, 64)
    p.salto("JB", "resp_formato")
    p.cmp_const(APR_LEN, 352)
    p.salto("JB", "resp_formato")
    p.cmp_const(REV_LEN, 0).salto("JEQ", "conn_payload")
    p.cmp_const(REV_LEN, 320)
    p.salto("JNE", "resp_formato")
    p.jmp("conn_payload")
    p.etiqueta("conn_op4")
    p.cmp_const(CONT_LEN, 0).salto("JNE", "resp_formato")
    p.cmp_const(APR_LEN, 0).salto("JNE", "resp_formato")
    p.cmp_const(REV_LEN, 0).salto("JNE", "resp_formato")
    p.jmp("conn_payload")
    p.etiqueta("conn_op1")
    p.cmp_const(CONT_LEN, 64)
    p.salto("JB", "resp_formato")
    p.cmp_const(APR_LEN, 0).salto("JNE", "resp_formato")
    p.cmp_const(REV_LEN, 0).salto("JNE", "resp_formato")
    p.jmp("conn_payload")
    p.etiqueta("conn_op3")
    p.cmp_const(CONT_LEN, 96)
    p.salto("JB", "resp_formato")
    p.cmp_const(APR_LEN, 0).salto("JNE", "resp_formato")
    p.cmp_const(REV_LEN, 320)
    p.salto("JNE", "resp_formato")
    p.etiqueta("conn_payload")
    if tls:
        _app_lee(p, S_REQ_B + 64, ESTADO_LEN)
    else:
        _red_lee(p, "payload", CONN_FD, S_REQ_B + 64,
                 ESTADO_LEN, "conn_sin_respuesta",
                 "conn_extra", con_reloj=True)
    p.etiqueta("conn_extra")
    if tls:
        # Sobrante en el registro tras el payload
        # exacto: formato, como el byte extra v98.
        p.cmp_const(APP_DISP, 0)
        p.salto("JNE", "resp_formato")
        if par:
            # Foto del estado canonico: el proceso
            # IAM/RSA corre sobre la replica.
            p.n("CALL", p.lab("par_foto"))
    else:
        # Byte extra/EOF tambien con plazo: peticion
        # completa sin cerrar escritura no bloquea.
        _plazo_inicio(p, True)
        _espera_red(p, "extra", CONN_FD, 1,
                    "conn_sin_respuesta", True)
        p.ld(4, CONN_FD)
        p.n("MOV", 5, 0).const(7, NONCE_B).n("ADD", 5, 7)
        p.const(7, 1).red_lee(1, 4, 5, 7)
        p.const(7, 0).n("CMP", 1, 7)
        p.salto("JNE", "resp_formato")
    p.cmp_const(OP_C, 1).salto("JEQ", "auth_verifica")
    p.cmp_const(OP_C, 4).salto("JEQ", "auth_verifica")
    p.cmp_const(AUTH_LEN, 0).salto("JNE", "resp_formato")
    p.cmp_const(OP_C, 2).salto("JEQ", "op_ejecuta")
    p.cmp_const(OP_C, 3).salto("JEQ", "op_revoca")
    p.jmp("resp_formato")
    # Auth cliente: forma, ventana, contador,
    # audiencia y firma antes de despachar; el
    # contador se consume persistiendo estado
    # antes de ejecutar/responder, tambien si la
    # op luego veta. Sin filtrar campos: PAY 0.
    p.etiqueta("auth_verifica")
    p.cmp_const(AUTH_LEN, AUTH_TOTAL)
    p.salto("JNE", "resp_formato")
    p.ld(1, CONT_LEN).const(7, S_REQ_B + 64)
    p.n("ADD", 1, 7).st(1, AUTH_OFF)
    for desp, valor in ((0, MAGIA_AUTH), (8, 1),
                        (24, 1), (80, 0), (88, 0)):
        p.ld(1, AUTH_OFF).const(7, desp)
        p.n("ADD", 1, 7).st(1, OFF_C)
        carga_palabra(p, 0, ("slot", OFF_C), TMPV)
        p.cmp_const(TMPV, valor)
        p.salto("JNE", "resp_no_autenticado")
    for desp, slot in ((16, OP_C), (72, CONT_LEN)):
        p.ld(1, AUTH_OFF).const(7, desp)
        p.n("ADD", 1, 7).st(1, OFF_C)
        carga_palabra(p, 0, ("slot", OFF_C), TMPV)
        p.cmp_slot(TMPV, slot)
        p.salto("JNE", "resp_no_autenticado")
    for desp, slot in ((32, AUTH_CONTADOR),
                       (40, AUTH_EMITIDA),
                       (48, AUTH_EXPIRA),
                       (56, AUTH_AUDIENCIA),
                       (64, AUTH_TOKEN)):
        p.ld(1, AUTH_OFF).const(7, desp)
        p.n("ADD", 1, 7).st(1, OFF_C)
        carga_palabra(p, 0, ("slot", OFF_C), slot)
    p.cmp_const(OP_C, 4).salto("JEQ", "auth_token4")
    carga_palabra(p, S_REQ_B + 64, 56, TMPV)
    p.cmp_slot(TMPV, AUTH_TOKEN)
    p.salto("JNE", "resp_no_autenticado")
    p.jmp("auth_ventana")
    p.etiqueta("auth_token4")
    p.cmp_const(AUTH_TOKEN, 0)
    p.salto("JNE", "resp_no_autenticado")
    p.etiqueta("auth_ventana")
    p.ld(1, AUTH_EXPIRA).ld(2, AUTH_EMITIDA)
    p.n("SUB", 1, 2).const(7, VENTANA_AUTH)
    p.n("CMP", 1, 7).salto("JNE", "resp_no_autenticado")
    p.tiempo_ahora(1).st(1, AHORA)
    p.cmp_const(AHORA, 1).salto("JB", "resp_no_autenticado")
    p.ld(1, AHORA).ld(2, AUTH_EMITIDA).n("CMP", 1, 2)
    p.salto("JB", "resp_no_autenticado")
    p.ld(1, AUTH_EXPIRA).ld(2, AHORA).n("CMP", 1, 2)
    p.salto("JB", "resp_no_autenticado")
    p.cmp_slot(AUTH_ULTIMO, AUTH_CONTADOR)
    p.salto("JAE", "resp_no_autenticado")
    p.pon(FNV_OFF, MOD_IDP_B).pon(FNV_LEN, 256)
    p.n("CALL", p.lab("fnv_bytes"))
    p.cmp_slot(H_OWN, AUTH_AUDIENCIA)
    p.salto("JNE", "resp_no_autenticado")
    p.pon(FOTO_LEN, AUTH_CUERPO)
    p.ld(1, AUTH_OFF).const(7, AUTH_CUERPO)
    p.n("ADD", 1, 7).st(1, SRC_OFF)
    _verifica_en(p, ("slot", AUTH_OFF), FOTO_LEN,
                 ("slot", SRC_OFF), MOD_CLI_B)
    p.cmp_const(VALIDO_RSA, 1)
    p.salto("JNE", "resp_no_autenticado")
    p.copia_slot(AUTH_ULTIMO, AUTH_CONTADOR)
    p.n("CALL", p.lab("persiste_estado"))
    p.cmp_const(OP_C, 1).salto("JEQ", "op_propone")
    p.jmp("op_consulta")
    p.etiqueta("resp_no_autenticado")
    p.pon(CODIGO_RESP, COD_NO_AUTENTICADO)
    p.pon(PAY_LEN, 0).pon(RESP_PROP, 0)
    p.pon(RESP_TOKEN, 0).pon(RESP_NONCE_LO, 0)
    p.pon(RESP_NONCE_HI, 0).pon(RESP_EMITIDA, 0)
    p.pon(RESP_EXPIRA, 0).jmp("responde")
    p.etiqueta("resp_formato")
    p.pon(CODIGO_RESP, COD_FORMATO).pon(PAY_LEN, 0)
    p.jmp("responde")
    p.etiqueta("conn_sin_respuesta")
    p.pon(CODIGO_RESP, COD_FORMATO)
    p.jmp("conn_fin")
    # --- op propone: reto fresco o el vigente ---
    p.etiqueta("op_propone")
    p.n("CALL", p.lab("valida_contenido"))
    p.cmp_const(VALIDO_C, 1)
    p.salto("JNE", "resp_formato")
    p.n("CALL", p.lab("esperado"))
    p.cmp_const(CALZA, 1).salto("JEQ", "propone_ok")
    p.pon(CODIGO_RESP, COD_NO_CALZA).pon(PAY_LEN, 0)
    _pon_resp(p, "contenido")
    p.jmp("responde")
    p.etiqueta("propone_ok")
    p.tiempo_ahora(1).st(1, AHORA)
    p.cmp_const(AHORA, 1).salto("JB", "falla_azar")
    p.cmp_const(PEND_ESTADO, 1)
    p.salto("JNE", "propone_fresco")
    p.ld(1, AHORA).ld(2, EMITIDA).n("CMP", 1, 2)
    p.salto("JB", "propone_fresco")
    p.ld(1, EXPIRA).ld(2, AHORA).n("CMP", 1, 2)
    p.salto("JB", "propone_fresco")
    # Reto vigente: mismo token devuelve el mismo
    # reto; otro token no lo reemplaza en silencio
    # (interferencia/rotacion sin aprobacion).
    p.cmp_slot(PEND_TOKEN, TOKEN_C)
    p.salto("JNE", "propone_vigente_ajeno")
    p.jmp("propone_reto")
    p.etiqueta("propone_vigente_ajeno")
    p.pon(CODIGO_RESP, COD_NO_CALZA).pon(PAY_LEN, 0)
    _pon_resp(p, "contenido")
    p.jmp("responde")
    p.etiqueta("propone_fresco")
    p.n("CALL", p.lab("emite_reto"))
    p.etiqueta("propone_reto")
    copia_palabras(p, S_PEND_B, S_RESP_PAY_B, PEND_LEN)
    p.copia_slot(PAY_LEN, PEND_LEN)
    p.pon(CODIGO_RESP, COD_RETO)
    _pon_resp(p, "pendiente")
    p.jmp("responde")
    # --- op consulta: foto firmada ---
    p.etiqueta("op_consulta")
    p.pon(ACTIVOS_C, 0).pon(SES_TOTAL, 0)
    p.pon(DESACT_C, 0).pon(I, 0)
    p.etiqueta("foto_bucle")
    p.cmp_slot(I, N).salto("JAE", "foto_cabecera")
    _carga_usuario(p, I)
    p.cmp_const(F_ACTIVO, 1)
    p.salto("JNE", "foto_desact")
    p.inc_slot(ACTIVOS_C).jmp("foto_ses")
    p.etiqueta("foto_desact").inc_slot(DESACT_C)
    p.etiqueta("foto_ses")
    p.ld(1, SES_TOTAL).ld(2, F_SES).n("ADD", 1, 2)
    p.st(1, SES_TOTAL)
    p.ld(1, I).const(7, 40).n("MUL", 1, 7)
    p.const(7, 64).n("ADD", 1, 7).st(1, IDXQ)
    for desp, slot in ((0, F_ID), (8, NOM_FNV),
                       (16, F_ACTIVO), (24, F_PRIV),
                       (32, F_SES)):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_C)
        pon_palabra(p, S_RESP_PAY_B, ("slot", OFF_C),
                    ("slot", slot))
    p.inc_slot(I).jmp("foto_bucle")
    p.etiqueta("foto_cabecera")
    p.ld(1, N).const(7, 40).n("MUL", 1, 7)
    p.st(1, TMPV)
    p.pon(FNV_OFF, S_RESP_PAY_B + 64)
    p.copia_slot(FNV_LEN, TMPV)
    p.n("CALL", p.lab("fnv_bytes"))
    p.copia_slot(FNV_DIR, H_OWN)
    for desp, valor in ((0, MAGIA_FOTO), (8, 1)):
        pon_palabra(p, S_RESP_PAY_B, desp, valor)
    for desp, slot in ((16, N), (24, SECUENCIA),
                       (32, ACTIVOS_C),
                       (40, SES_TOTAL),
                       (48, DESACT_C), (56, FNV_DIR)):
        pon_palabra(p, S_RESP_PAY_B, desp,
                    ("slot", slot))
    p.ld(1, N).const(7, 40).n("MUL", 1, 7)
    p.const(7, 64).n("ADD", 1, 7).st(1, CUERPO_LEN)
    p.pon(FNV_OFF, S_RESP_PAY_B)
    p.copia_slot(FNV_LEN, CUERPO_LEN)
    p.n("CALL", p.lab("fnv_bytes"))
    pon_palabra(p, S_RESP_PAY_B, ("slot", CUERPO_LEN),
                ("slot", H_OWN))
    p.ld(1, CUERPO_LEN).const(7, 8).n("ADD", 1, 7)
    p.st(1, FOTO_LEN)
    p.const(1, S_RESP_PAY_B).ld(2, FOTO_LEN).n("ADD", 1, 2)
    p.st(1, SRC_OFF)
    _firma_en(p, S_RESP_PAY_B, FOTO_LEN,
              ("slot", SRC_OFF))
    p.ld(1, FOTO_LEN).const(7, 256).n("ADD", 1, 7)
    p.st(1, PAY_LEN)
    p.pon(CODIGO_RESP, COD_CONSULTA)
    p.pon(RESP_PROP, 0)
    p.copia_slot(RESP_TOKEN, FNV_DIR)
    p.copia_slot(RESP_NONCE_LO, SECUENCIA)
    p.pon(RESP_NONCE_HI, 0).pon(RESP_EMITIDA, 0)
    p.pon(RESP_EXPIRA, 0)
    p.jmp("responde")

    # --- op revoca: VOID-AIR firmado ---
    p.etiqueta("op_revoca")
    copia_palabras(p, S_REQ_B + 64, S_RESP_PAY_B,
                   CONT_LEN)
    p.copia_slot(RETO_LEN, CONT_LEN)
    p.n("CALL", p.lab("valida_reto"))
    p.cmp_const(VALIDO_C, 1)
    p.salto("JNE", "revoca_basura")
    p.ld(1, CONT_LEN).const(7, S_REQ_B + 64)
    p.n("ADD", 1, 7).st(1, DEST_OFF)
    _valida_revoca(p, DEST_OFF, "rev", "revoca_basura",
                   "revoca_valida")
    p.etiqueta("revoca_basura")
    p.pon(CODIGO_RESP, COD_REVOCA_BASURA)
    p.pon(PAY_LEN, 0)
    _pon_resp(p, "reto")
    p.jmp("responde")
    p.etiqueta("revoca_valida")
    _reto_es_pendiente(p, "rev", "revoca_es_pend",
                       "revoca_no_pend")
    p.etiqueta("revoca_no_pend")
    p.pon(CODIGO_RESP, COD_REPLAY).pon(PAY_LEN, 0)
    _pon_resp(p, "reto")
    p.jmp("responde")
    p.etiqueta("revoca_es_pend")
    p.cmp_const(PEND_ESTADO, 2)
    p.salto("JEQ", "revoca_ya")
    p.cmp_const(PEND_ESTADO, 1)
    p.salto("JNE", "revoca_no_pend")
    p.pon(PEND_ESTADO, 2).inc_slot(SECUENCIA)
    p.n("CALL", p.lab("persiste_estado"))
    p.etiqueta("revoca_ya")
    p.pon(CODIGO_RESP, COD_REVOCADA).pon(PAY_LEN, 0)
    _pon_resp(p, "reto")
    p.jmp("responde")
    # --- op ejecuta: aprobacion efimera ---
    p.etiqueta("op_ejecuta")
    p.n("CALL", p.lab("valida_contenido"))
    p.cmp_const(VALIDO_C, 1)
    p.salto("JNE", "resp_formato")
    for a, b in ((CONT_N, N_C), (CONT_PROP, PROP_C),
                 (CONT_ACC1, ACC1_C),
                 (CONT_ACC2, ACC2_C),
                 (CONT_ACC3, ACC3_C),
                 (CONT_TOKEN, TOKEN_C)):
        p.copia_slot(a, b)
    p.ld(1, APR_LEN).const(7, 256).n("SUB", 1, 7)
    p.st(1, RETO_LEN)
    p.ld(1, CONT_LEN).const(7, S_REQ_B + 64)
    p.n("ADD", 1, 7).st(1, SRC_OFF)
    p.pon(DEST_OFF, S_RESP_PAY_B)
    p.copia_slot(CMP_LEN, RETO_LEN)
    p.n("CALL", p.lab("copia_palabras"))
    p.n("CALL", p.lab("valida_reto"))
    p.cmp_const(VALIDO_C, 1)
    p.salto("JNE", "ejecuta_firma_mala")
    for a, b in ((N_C, CONT_N), (PROP_C, CONT_PROP),
                 (ACC1_C, CONT_ACC1),
                 (ACC2_C, CONT_ACC2),
                 (ACC3_C, CONT_ACC3),
                 (TOKEN_C, CONT_TOKEN)):
        p.cmp_slot(a, b)
        p.salto("JNE", "ejecuta_no_calza")
    p.ld(1, PROP_C).const(7, 32).n("MUL", 1, 7)
    p.st(1, TMPV)
    compara_palabras(p, S_REQ_B + 128,
                     S_RESP_PAY_B + 96, TMPV)
    p.cmp_const(IGUALES, 1)
    p.salto("JNE", "ejecuta_no_calza")
    p.tiempo_ahora(1).st(1, AHORA)
    p.cmp_const(AHORA, 1).salto("JB", "falla_azar")
    p.ld(1, AHORA).ld(2, EMITIDA_R).n("CMP", 1, 2)
    p.salto("JB", "ejecuta_expirada")
    p.ld(1, EXPIRA_R).ld(2, AHORA).n("CMP", 1, 2)
    p.salto("JB", "ejecuta_expirada")
    p.jmp("ejecuta_vigente")
    p.etiqueta("ejecuta_firma_mala")
    p.pon(CODIGO_RESP, COD_FIRMA).pon(PAY_LEN, 0)
    _pon_resp(p, "contenido")
    p.jmp("responde")
    p.etiqueta("ejecuta_no_calza")
    p.pon(CODIGO_RESP, COD_NO_CALZA).pon(PAY_LEN, 0)
    _pon_resp(p, "reto")
    p.jmp("responde")
    p.etiqueta("ejecuta_expirada")
    p.pon(CODIGO_RESP, COD_EXPIRACION)
    _pon_resp(p, "reto")
    _reto_es_pendiente(p, "exp", "expirada_es_pend",
                       "expirada_no_pend")
    p.etiqueta("expirada_no_pend")
    p.pon(PAY_LEN, 0).jmp("responde")
    p.etiqueta("expirada_es_pend")
    p.cmp_const(PEND_ESTADO, 1)
    p.salto("JNE", "expirada_no_pend")
    p.ld(1, EXPIRA).ld(2, AHORA).n("CMP", 1, 2)
    p.salto("JAE", "expirada_no_pend")
    # Pendiente vencido: se consume como ultima y
    # rota a reto fresco si el contenido aun calza.
    p.pon(PEND_ESTADO, 3).inc_slot(SECUENCIA)
    p.n("CALL", p.lab("persiste_estado"))
    p.n("CALL", p.lab("esperado"))
    p.cmp_const(CALZA, 1)
    p.salto("JNE", "expirada_no_pend")
    p.n("CALL", p.lab("emite_reto"))
    copia_palabras(p, S_PEND_B, S_RESP_PAY_B, PEND_LEN)
    p.copia_slot(PAY_LEN, PEND_LEN)
    p.jmp("responde")
    p.etiqueta("ejecuta_vigente")
    p.cmp_const(REV_LEN, 0)
    p.salto("JEQ", "ejecuta_sin_revoca")
    p.ld(1, CONT_LEN).ld(2, APR_LEN).n("ADD", 1, 2)
    p.const(7, S_REQ_B + 64).n("ADD", 1, 7)
    p.st(1, DEST_OFF)
    _valida_revoca(p, DEST_OFF, "ejrev",
                   "ejecuta_revoca_basura",
                   "ejecuta_revoca_valida")
    p.etiqueta("ejecuta_revoca_basura")
    p.pon(CODIGO_RESP, COD_REVOCA_BASURA)
    p.pon(PAY_LEN, 0)
    _pon_resp(p, "reto")
    p.jmp("responde")
    p.etiqueta("ejecuta_revoca_valida")
    _reto_es_pendiente(p, "ejrev", "ejrev_es_pend",
                       "ejrev_no_pend")
    p.etiqueta("ejrev_no_pend")
    p.pon(CODIGO_RESP, COD_REVOCADA).pon(PAY_LEN, 0)
    _pon_resp(p, "reto")
    p.jmp("responde")
    p.etiqueta("ejrev_es_pend")
    p.cmp_const(PEND_ESTADO, 1)
    p.salto("JNE", "ejecuta_revocada_pend")
    p.pon(PEND_ESTADO, 2).inc_slot(SECUENCIA)
    p.n("CALL", p.lab("persiste_estado"))
    p.pon(CODIGO_RESP, COD_REVOCADA).pon(PAY_LEN, 0)
    _pon_resp(p, "reto")
    p.jmp("responde")
    p.etiqueta("ejecuta_sin_revoca")
    _reto_es_pendiente(p, "ej", "ejecuta_es_pend",
                       "ejecuta_no_pend")
    p.etiqueta("ejecuta_no_pend")
    p.pon(CODIGO_RESP, COD_REPLAY)
    _pon_resp(p, "reto")
    p.cmp_const(PEND_ESTADO, 3)
    p.salto("JNE", "replay_sin_reto")
    p.cmp_slot(NONCE_R_LO, NONCE_LO)
    p.salto("JNE", "replay_sin_reto")
    p.cmp_slot(NONCE_R_HI, NONCE_HI)
    p.salto("JNE", "replay_sin_reto")
    p.cmp_slot(TOKEN_C, PEND_TOKEN)
    p.salto("JNE", "replay_sin_reto")
    p.n("CALL", p.lab("esperado"))
    p.cmp_const(CALZA, 1)
    p.salto("JNE", "replay_sin_reto")
    p.n("CALL", p.lab("emite_reto"))
    copia_palabras(p, S_PEND_B, S_RESP_PAY_B, PEND_LEN)
    p.copia_slot(PAY_LEN, PEND_LEN)
    _pon_resp(p, "pendiente")
    p.jmp("responde")
    p.etiqueta("replay_sin_reto")
    p.pon(PAY_LEN, 0).jmp("responde")
    p.etiqueta("ejecuta_es_pend")
    p.cmp_const(PEND_ESTADO, 2)
    p.salto("JEQ", "ejecuta_revocada_pend")
    p.cmp_const(PEND_ESTADO, 1)
    p.salto("JNE", "ejecuta_no_pend")
    # Firma del aprobador sobre el reto exacto.
    p.ld(1, CONT_LEN).const(7, S_REQ_B + 64)
    p.n("ADD", 1, 7).ld(2, RETO_LEN).n("ADD", 1, 2)
    p.st(1, SRC_OFF)
    _verifica_en(p, S_RESP_PAY_B, RETO_LEN,
                 ("slot", SRC_OFF), MOD_APR_B)
    p.cmp_const(VALIDO_RSA, 1)
    p.salto("JNE", "ejecuta_firma_mala")
    p.n("CALL", p.lab("esperado"))
    p.cmp_const(CALZA, 1)
    p.salto("JNE", "ejecuta_no_calza")
    p.jmp("aplica")
    p.etiqueta("ejecuta_revocada_pend")
    p.pon(CODIGO_RESP, COD_REVOCADA)
    _pon_resp(p, "reto")
    p.pon(PEND_ESTADO, 3).inc_slot(SECUENCIA)
    p.n("CALL", p.lab("persiste_estado"))
    p.n("CALL", p.lab("esperado"))
    p.cmp_const(CALZA, 1)
    p.salto("JNE", "revocada_sin_reto")
    p.n("CALL", p.lab("emite_reto"))
    copia_palabras(p, S_PEND_B, S_RESP_PAY_B, PEND_LEN)
    p.copia_slot(PAY_LEN, PEND_LEN)
    _pon_resp(p, "pendiente")
    p.jmp("responde")
    p.etiqueta("revocada_sin_reto")
    p.pon(PAY_LEN, 0).jmp("responde")
    # Aplica de verdad sobre el directorio y arma
    # registros del recibo con estado posterior.
    p.etiqueta("aplica")
    p.pon(PROP_IDX, 0).pon(USER_IDX, 0)
    p.etiqueta("aplica_bucle")
    p.cmp_slot(PROP_IDX, PROP_C)
    p.salto("JAE", "aplica_listo")
    p.ld(1, PROP_IDX).const(7, 32).n("MUL", 1, 7)
    p.const(7, 128).n("ADD", 1, 7).st(1, IDXQ)
    for desp, slot in ((0, F_ID), (8, ACCION),
                       (16, MOTIVO), (24, NOM_FNV)):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_C)
        carga_palabra(p, S_REQ_B, ("slot", OFF_C), slot)
    p.etiqueta("aplica_busca")
    p.cmp_slot(USER_IDX, N)
    p.salto("JAE", "falla_estado")
    _carga_usuario(p, USER_IDX)
    # _carga_usuario piso F_ID/NOM_FNV: se recargan
    # de la propuesta tras ubicar al usuario.
    p.ld(1, PROP_IDX).const(7, 32).n("MUL", 1, 7)
    p.const(7, 128).n("ADD", 1, 7).st(1, IDXQ)
    carga_palabra(p, S_REQ_B, ("slot", IDXQ), TMPV)
    p.ld(1, F_ID).ld(2, TMPV).n("CMP", 1, 2)
    p.salto("JB", "aplica_siguiente")
    p.salto("JNE", "falla_estado")
    p.jmp("aplica_usuario")
    p.etiqueta("aplica_siguiente")
    p.inc_slot(USER_IDX).jmp("aplica_busca")
    p.etiqueta("aplica_usuario")
    for desp, slot in ((8, ACCION), (16, MOTIVO),
                       (24, NOM_FNV)):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_C)
        carga_palabra(p, S_REQ_B, ("slot", OFF_C), slot)
    # esperado ya garantizo id/nombre/accion exactos
    # contra el directorio antes de aplicar.
    p.cmp_const(ACCION, 1).salto("JEQ", "aplica_a1")
    p.cmp_const(ACCION, 2).salto("JEQ", "aplica_a2")
    p.pon(F_ACTIVO, 0).pon(F_SES, 0)
    p.jmp("aplica_guarda")
    p.etiqueta("aplica_a1").pon(F_SES, 0)
    p.jmp("aplica_guarda")
    p.etiqueta("aplica_a2").pon(F_PRIV, 1)
    p.etiqueta("aplica_guarda")
    _guarda_campo_usuario(p, USER_IDX, 24, F_ACTIVO)
    _guarda_campo_usuario(p, USER_IDX, 32, F_PRIV)
    _guarda_campo_usuario(p, USER_IDX, 48, F_SES)
    p.ld(1, PROP_IDX).const(7, 56).n("MUL", 1, 7)
    p.const(7, 96).n("ADD", 1, 7).st(1, IDXQ)
    # Registro recibo: id desde la propuesta.
    p.ld(1, PROP_IDX).const(7, 32).n("MUL", 1, 7)
    p.const(7, 128).n("ADD", 1, 7).st(1, OFF_C)
    carga_palabra(p, S_REQ_B, ("slot", OFF_C), F_ID)
    for desp, slot in ((0, F_ID), (8, ACCION),
                       (16, MOTIVO), (24, NOM_FNV),
                       (32, F_ACTIVO), (40, F_PRIV),
                       (48, F_SES)):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_C)
        pon_palabra(p, S_RESP_PAY_B, ("slot", OFF_C),
                    ("slot", slot))
    p.inc_slot(PROP_IDX).jmp("aplica_bucle")
    p.etiqueta("aplica_listo")
    # Consume antes de responder: estado firmado
    # persistido con el directorio ya cambiado.
    p.pon(PEND_ESTADO, 3).inc_slot(SECUENCIA)
    p.n("CALL", p.lab("persiste_estado"))
    for desp, valor in ((0, MAGIA_RECIBO), (8, 1)):
        pon_palabra(p, S_RESP_PAY_B, desp, valor)
    for desp, slot in ((16, N_C), (24, PROP_C),
                       (32, ACC1_C), (40, ACC2_C),
                       (48, ACC3_C), (56, TOKEN_C),
                       (64, NONCE_R_LO),
                       (72, NONCE_R_HI),
                       (80, EMITIDA_R),
                       (88, EXPIRA_R)):
        pon_palabra(p, S_RESP_PAY_B, desp,
                    ("slot", slot))
    p.ld(1, PROP_C).const(7, 56).n("MUL", 1, 7)
    p.const(7, 96).n("ADD", 1, 7).st(1, CUERPO_LEN)
    p.pon(FNV_OFF, S_RESP_PAY_B)
    p.copia_slot(FNV_LEN, CUERPO_LEN)
    p.n("CALL", p.lab("fnv_bytes"))
    pon_palabra(p, S_RESP_PAY_B, ("slot", CUERPO_LEN),
                ("slot", H_OWN))
    p.ld(1, CUERPO_LEN).const(7, 8).n("ADD", 1, 7)
    p.st(1, FOTO_LEN)
    p.const(1, S_RESP_PAY_B).ld(2, FOTO_LEN).n("ADD", 1, 2)
    p.st(1, SRC_OFF)
    _firma_en(p, S_RESP_PAY_B, FOTO_LEN,
              ("slot", SRC_OFF))
    p.ld(1, FOTO_LEN).const(7, 256).n("ADD", 1, 7)
    p.st(1, PAY_LEN)
    p.copia_slot(EJECUTADAS, PROP_C)
    p.pon(CODIGO_RESP, COD_EJECUTADO)
    _pon_resp(p, "reto")
    p.jmp("responde")
    # --- respuesta y cierre de conexion ---
    p.etiqueta("responde")
    if par:
        # Confirmacion optimista: sin foto o sin
        # mutacion persistida, la respuesta vale en
        # el instante de la foto. Con mutacion, solo
        # confirma si la version no cambio; si
        # cambio, reintenta la peticion ya leida
        # sobre foto fresca (replay se ve ahi).
        p.cmp_const(PAR_SNAP, 1)
        p.salto("JNE", "responde_real")
        p.cmp_const(PAR_PERSISTE, 1)
        p.salto("JNE", "responde_real")
        _par_lock(p, "commit")
        _par_addr(p, 4, SH_VERSION)
        p.n("LOAD64", 1, 4)
        p.ld(2, PAR_VERSION).n("CMP", 1, 2)
        p.salto("JEQ", "par_confirma")
        _par_unlock(p)
        _par_atom(p, SH_REINTENTOS, 1)
        p.pon(CODIGO_RESP, COD_FORMATO)
        p.pon(PAY_LEN, 0).pon(EJECUTADAS, 0)
        p.pon(PROP_C, 0).pon(TOKEN_C, 0)
        p.pon(RESP_PROP, 0).pon(RESP_TOKEN, 0)
        p.pon(RESP_NONCE_LO, 0)
        p.pon(RESP_NONCE_HI, 0)
        p.pon(RESP_EMITIDA, 0).pon(RESP_EXPIRA, 0)
        p.n("CALL", p.lab("par_foto"))
        p.cmp_const(OP_C, 1).salto("JEQ", "auth_verifica")
        p.cmp_const(OP_C, 4).salto("JEQ", "auth_verifica")
        p.cmp_const(OP_C, 2).salto("JEQ", "op_ejecuta")
        p.cmp_const(OP_C, 3).salto("JEQ", "op_revoca")
        p.jmp("resp_formato")
        p.etiqueta("par_confirma")
        # Version impar mientras se escribe el
        # canonico; archivo firmado antes, dentro
        # del candado, antes de responder.
        _par_addr(p, 4, SH_VERSION)
        p.ld(1, PAR_VERSION).const(7, 1)
        p.n("ADD", 1, 7).n("STORE64", 4, 1)
        p.n("HILO", 0, voidc.HILO_SUB["BARRERA"])
        for slot in PAR_SLOTS_ESTADO:
            p.ld(1, slot)
            p.ld(5, PAR_BASE).const(7, slot * 8)
            p.n("ADD", 5, 7).n("STORE64", 5, 1)
        p.pon(PAR_SRC, S_USERS_B)
        p.ld(1, PAR_BASE).const(7, S_USERS_B)
        p.n("ADD", 1, 7).st(1, PAR_DST)
        p.ld(1, N).const(7, 64).n("MUL", 1, 7)
        p.st(1, PAR_LEN)
        _par_copia(p, "commit_users", hacia=True)
        p.pon(PAR_SRC, S_PEND_B)
        p.ld(1, PAR_BASE).const(7, S_PEND_B)
        p.n("ADD", 1, 7).st(1, PAR_DST)
        p.copia_slot(PAR_LEN, PEND_LEN)
        _par_copia(p, "commit_pend", hacia=True)
        _escribe_archivo(p, "par_estado", RUTA3,
                         S_ESTADO_B, PAR_ESTADO_LEN,
                         "falla_estado",
                         "par_persistido")
        p.etiqueta("par_persistido")
        p.n("HILO", 0, voidc.HILO_SUB["BARRERA"])
        _par_addr(p, 4, SH_VERSION)
        p.ld(1, PAR_VERSION).const(7, 2)
        p.n("ADD", 1, 7).n("STORE64", 4, 1)
        p.pon(PAR_PERSISTE, 0)
        _par_unlock(p)
        p.etiqueta("responde_real")
    for desp, valor in ((0, MAGIA_RESP), (8, 1)):
        pon_palabra(p, S_RESP_B, desp, valor)
    for desp, slot in ((16, CODIGO_RESP),
                       (24, PAY_LEN),
                       (32, EJECUTADAS), (40, N),
                       (48, RESP_PROP),
                       (56, RESP_TOKEN),
                       (64, RESP_NONCE_LO),
                       (72, RESP_NONCE_HI),
                       (80, RESP_EMITIDA),
                       (88, RESP_EXPIRA)):
        pon_palabra(p, S_RESP_B, desp, ("slot", slot))
    p.ld(1, PAY_LEN).const(7, 96).n("ADD", 1, 7)
    p.st(1, FOTO_LEN)
    if tls:
        p.pon(RESP_LISTA, 1)
        _app_envia(p, S_RESP_B, FOTO_LEN)
        p.n("CALL", p.lab("app_cierre_envia"))
    else:
        _red_escribe(p, "resp", CONN_FD, S_RESP_B,
                     FOTO_LEN, "conn_fin", "conn_fin",
                     con_reloj=True)
    p.etiqueta("conn_fin")
    p.ld(4, CONN_FD)
    getattr(p, cierra)(1, 4)
    if par:
        _par_atom(p, SH_ACTIVOS, -1)
        _par_atom(p, SH_SERVIDAS, 1)
        p.cmp_const(CODIGO_RESP, COD_EJECUTADO)
        p.salto("JEQ", "par_conn_ejecutado")
        p.cmp_const(CODIGO_RESP, COD_CONSULTA)
        p.salto("JEQ", "conn_bucle")
        _par_atom(p, SH_VETOS, 1)
        p.jmp("conn_bucle")
        p.etiqueta("par_conn_ejecutado")
        _par_addr(p, 4, SH_EJEC)
        p.ld(7, EJECUTADAS).atom_suma(3, 4, 7)
        p.jmp("conn_bucle")
        # Aceptar fallo: ticket consumido, cuenta
        # servida/veto y sigue con el siguiente.
        p.etiqueta("par_acepta_mal")
        _par_atom(p, SH_SERVIDAS, 1)
        _par_atom(p, SH_VETOS, 1)
        p.jmp("conn_bucle")
        p.etiqueta("par_obrero_fin")
        p.ld(3, PAR_ASA).n("PUSH", 3)
        p.const(3, 0).salida(3)
    p.inc_slot(SERVIDAS)
    p.cmp_const(CODIGO_RESP, COD_EJECUTADO)
    p.salto("JEQ", "conn_ejecutado")
    p.cmp_const(CODIGO_RESP, COD_CONSULTA)
    p.salto("JEQ", "conn_bucle")
    p.inc_slot(VETOS_TOTAL).jmp("conn_bucle")
    p.etiqueta("conn_ejecutado")
    p.ld(1, EJEC_TOTAL).ld(2, EJECUTADAS)
    p.n("ADD", 1, 2).st(1, EJEC_TOTAL)
    p.jmp("conn_bucle")
    p.etiqueta("fin")
    p.ld(4, ESCUCHA_FD)
    getattr(p, cierra)(1, 4)
    for slot in (SERVIDAS, EJEC_TOTAL, VETOS_TOTAL,
                 SECUENCIA, N):
        p.ld(1, slot).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    # Errores fatales: 0 <codigo> exit 9.
    for etiqueta, codigo in (
            ("falla_cabecera", ERR_CABECERA),
            ("falla_tamano", ERR_TAMANO),
            ("falla_registro", ERR_REGISTRO),
            ("falla_recibo", ERR_RECIBO),
            ("falla_propuesta", ERR_PROPUESTA),
            ("falla_azar", ERR_AZAR),
            ("falla_estado", ERR_ESTADO),
            ("falla_red", ERR_RED),
            ("falla_respuesta", ERR_RESPUESTA)):
        p.etiqueta(etiqueta).pon(CODIGO_ERROR, codigo)
        p.jmp("fatal")
    p.etiqueta("invalido")
    p.cmp_const(CTX, 1).salto("JEQ", "resp_formato")
    if tls:
        p.jmp("fatal")
        # Error TLS por conexion: sin respuesta,
        # cuenta veto y el servidor sigue; clave
        # TLS mala al arrancar es fatal 2011. Si la
        # respuesta ya se decidio y falla el envio,
        # el conteo conserva el codigo decidido.
        p.etiqueta("falla_proto")
        p.pon(ht.CODIGO, ht.ERR_PROTO)
        p.jmp("tls_error")
        if rota:
            p.etiqueta("falla_cert")
            if caliente:
                p.cmp_const(FASE_TLS, 0)
                p.salto("JEQ", "falla_cert_fatal")
                p.pon(ht.CODIGO, ht.ERR_CERT)
                p.jmp("tls_error")
                p.etiqueta("falla_cert_fatal")
            p.const(1, 0).n("PRINT", 1)
            p.const(1, -ht.ERR_CERT).n("PRINT", 1)
            p.const(7, 9).n("EXIT", 7)
            p.etiqueta("falla_der_rota")
            p.ld(1, ht.CERT_FASE).const(7, 1)
            p.n("CMP", 1, 7)
            p.salto("JEQ", "falla_cert")
            p.jmp("falla_clave")
        p.etiqueta("falla_clave")
        p.cmp_const(FASE_TLS, 0)
        p.salto("JEQ", "tls_clave_fatal")
        p.pon(ht.CODIGO, ht.ERR_CLAVE)
        p.jmp("tls_error")
        p.etiqueta("tls_clave_fatal")
        p.const(1, 0).n("PRINT", 1)
        p.const(1, -ht.ERR_CLAVE).n("PRINT", 1)
        p.const(7, 9).n("EXIT", 7)
        p.etiqueta("tls_error")
        p.cmp_const(FASE_TLS, 0)
        p.salto("JNE", "tls_error_conn")
        p.const(1, 0).n("PRINT", 1)
        p.const(1, 0).ld(2, ht.CODIGO).n("SUB", 1, 2)
        p.n("PRINT", 1)
        p.const(7, 9).n("EXIT", 7)
        p.etiqueta("tls_error_conn")
        p.cmp_const(RESP_LISTA, 1)
        p.salto("JEQ", "conn_fin")
        p.pon(CODIGO_RESP, COD_FORMATO)
        p.jmp("conn_fin")
    p.etiqueta("fatal")
    if par:
        # Azar/reloj fallando en un obrero no tumba
        # el pool: veto sin respuesta y sigue. El
        # resto (estado al confirmar) sigue fatal.
        p.cmp_const(PAR_MODO, 1)
        p.salto("JNE", "fatal_real")
        p.cmp_const(CODIGO_ERROR, ERR_AZAR)
        p.salto("JNE", "fatal_real")
        p.pon(CODIGO_RESP, COD_FORMATO)
        p.jmp("conn_fin")
        p.etiqueta("fatal_real")
    p.const(1, 0).n("PRINT", 1)
    p.ld(1, CODIGO_ERROR).n("PRINT", 1)
    p.const(7, 9).n("EXIT", 7)
    # --- subrutinas del servidor ---
    p.etiqueta("esperado")
    # Propuesta esperada desde el directorio vivo y
    # CALZA contra el contenido validado del cliente.
    p.pon(EXP_PROP, 0).pon(EXP_ACC1, 0)
    p.pon(EXP_ACC2, 0).pon(EXP_ACC3, 0)
    p.pon(USER_IDX, 0).etiqueta("exp_bucle")
    p.cmp_slot(USER_IDX, N).salto("JAE", "exp_token")
    _carga_usuario(p, USER_IDX)
    _regla(p, "exp", "exp_propone", "exp_siguiente")
    p.etiqueta("exp_propone")
    p.ld(1, EXP_PROP).const(7, 32).n("MUL", 1, 7)
    p.st(1, IDXQ)
    for desp, slot in ((0, F_ID), (8, ACCION),
                       (16, MOTIVO), (24, NOM_FNV)):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_C)
        pon_palabra(p, S_EXP_B, ("slot", OFF_C),
                    ("slot", slot))
    p.inc_slot(EXP_PROP)
    p.cmp_const(ACCION, 1).salto("JEQ", "exp_c1")
    p.cmp_const(ACCION, 2).salto("JEQ", "exp_c2")
    p.inc_slot(EXP_ACC3).jmp("exp_siguiente")
    p.etiqueta("exp_c1").inc_slot(EXP_ACC1)
    p.jmp("exp_siguiente")
    p.etiqueta("exp_c2").inc_slot(EXP_ACC2)
    p.etiqueta("exp_siguiente").inc_slot(USER_IDX)
    p.jmp("exp_bucle")
    p.etiqueta("exp_token")
    p.pon(H_OWN, FNV_BASE)
    fnv_const(p, MAGIA_PROP)
    fnv_const(p, 1)
    for slot in (N, EXP_PROP, EXP_ACC1, EXP_ACC2,
                 EXP_ACC3):
        fnv_palabra(p, slot)
    p.pon(I, 0).etiqueta("exp_tok_bucle")
    p.cmp_slot(I, EXP_PROP)
    p.salto("JAE", "exp_tok_listo")
    p.ld(1, I).const(7, 32).n("MUL", 1, 7).st(1, IDXQ)
    for desp in (0, 8, 16, 24):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_C)
        carga_palabra(p, S_EXP_B, ("slot", OFF_C), TMPV)
        fnv_palabra(p, TMPV)
    p.inc_slot(I).jmp("exp_tok_bucle")
    p.etiqueta("exp_tok_listo")
    p.copia_slot(EXP_TOKEN, H_OWN)
    p.pon(CALZA, 0)
    p.cmp_slot(N_C, N).salto("JNE", "exp_fin")
    p.cmp_slot(PROP_C, EXP_PROP)
    p.salto("JNE", "exp_fin")
    for a, b in ((ACC1_C, EXP_ACC1),
                 (ACC2_C, EXP_ACC2),
                 (ACC3_C, EXP_ACC3),
                 (TOKEN_C, EXP_TOKEN)):
        p.cmp_slot(a, b).salto("JNE", "exp_fin")
    p.ld(1, PROP_C).const(7, 32).n("MUL", 1, 7)
    p.st(1, TMPV)
    compara_palabras(p, S_REQ_B + 128, S_EXP_B, TMPV)
    p.cmp_const(IGUALES, 1).salto("JNE", "exp_fin")
    p.pon(CALZA, 1)
    p.etiqueta("exp_fin").n("RET")
    p.etiqueta("emite_reto")
    # Reto fresco VOID-AI2 desde lo esperado, con
    # nonce de AZAR y ventana desde AHORA; persiste
    # antes de que el cliente lo vea.
    p.pon(AZAR_HECHO, 0).etiqueta("reto_azar")
    p.cmp_const(AZAR_HECHO, 16)
    p.salto("JAE", "reto_azar_listo")
    p.n("MOV", 1, 0).const(7, NONCE_B).n("ADD", 1, 7)
    p.ld(2, AZAR_HECHO).n("ADD", 1, 2)
    p.const(2, 16).ld(7, AZAR_HECHO).n("SUB", 2, 7)
    p.azar(3, 1, 2)
    p.const(7, 0).n("CMP", 3, 7)
    p.salto("JL", "falla_azar")
    p.salto("JEQ", "falla_azar")
    p.ld(2, AZAR_HECHO).n("ADD", 2, 3)
    p.st(2, AZAR_HECHO).jmp("reto_azar")
    p.etiqueta("reto_azar_listo")
    carga_palabra(p, NONCE_B, 0, NONCE_LO)
    carga_palabra(p, NONCE_B, 8, NONCE_HI)
    p.ld(1, NONCE_LO).ld(2, NONCE_HI).n("OR", 1, 2)
    p.n("JZ", 1, p.lab("falla_azar"))
    p.copia_slot(EMITIDA, AHORA)
    p.ld(1, AHORA).const(7, VENTANA).n("ADD", 1, 7)
    p.st(1, EXPIRA)
    p.copia_slot(PEND_TOKEN, TOKEN_C)
    p.copia_slot(PEND_PROP, PROP_C)
    p.copia_slot(PEND_ACC1, ACC1_C)
    p.copia_slot(PEND_ACC2, ACC2_C)
    p.copia_slot(PEND_ACC3, ACC3_C)
    for desp, valor in ((0, MAGIA_RETO), (8, 2)):
        pon_palabra(p, S_PEND_B, desp, valor)
    for desp, slot in ((16, N), (24, PEND_PROP),
                       (32, PEND_ACC1),
                       (40, PEND_ACC2),
                       (48, PEND_ACC3),
                       (56, PEND_TOKEN),
                       (64, NONCE_LO), (72, NONCE_HI),
                       (80, EMITIDA), (88, EXPIRA)):
        pon_palabra(p, S_PEND_B, desp, ("slot", slot))
    p.ld(1, PEND_PROP).const(7, 32).n("MUL", 1, 7)
    p.st(1, TMPV)
    copia_palabras(p, S_EXP_B, S_PEND_B + 96, TMPV)
    p.ld(1, TMPV).const(7, 96).n("ADD", 1, 7)
    p.st(1, PEND_LEN)
    p.pon(FNV_OFF, S_PEND_B)
    p.copia_slot(FNV_LEN, PEND_LEN)
    p.n("CALL", p.lab("fnv_bytes"))
    p.copia_slot(FNV_RETO, H_OWN)
    p.pon(PEND_ESTADO, 1).inc_slot(SECUENCIA)
    p.n("CALL", p.lab("persiste_estado"))
    p.n("RET")
    p.etiqueta("persiste_estado")
    # Estado VOID-IDE firmado y sincronizado. Si
    # escribir falla, fatal: no se responde una
    # mutacion que no quedo persistida.
    p.pon(CTX, 0).pon(CODIGO_ERROR, ERR_ESTADO)
    for desp, valor in ((0, MAGIA_ESTADO), (8, 1)):
        pon_palabra(p, S_ESTADO_B, desp, valor)
    for desp, slot in ((16, N), (24, PEND_ESTADO),
                       (32, NONCE_LO), (40, NONCE_HI),
                       (48, EMITIDA), (56, EXPIRA),
                       (64, PEND_TOKEN),
                       (72, PEND_PROP),
                       (80, PEND_ACC1),
                       (88, PEND_ACC2),
                       (96, PEND_ACC3),
                       (104, SECUENCIA),
                       (112, FNV_RETO)):
        pon_palabra(p, S_ESTADO_B, desp, ("slot", slot))
    pon_palabra(p, S_ESTADO_B, 120,
                ("slot", AUTH_ULTIMO))
    p.ld(1, N).const(7, 64).n("MUL", 1, 7).st(1, TMPV)
    copia_palabras(p, S_USERS_B, S_ESTADO_B + 128,
                   TMPV)
    p.ld(1, TMPV).const(7, 128).n("ADD", 1, 7)
    p.st(1, CUERPO_LEN)
    p.cmp_const(PEND_ESTADO, 1)
    p.salto("JEQ", "persiste_reto")
    p.cmp_const(PEND_ESTADO, 2)
    p.salto("JNE", "persiste_fnv")
    p.etiqueta("persiste_reto")
    p.const(1, S_ESTADO_B).ld(2, CUERPO_LEN)
    p.n("ADD", 1, 2).st(1, DEST_OFF)
    p.pon(SRC_OFF, S_PEND_B)
    p.copia_slot(CMP_LEN, PEND_LEN)
    p.n("CALL", p.lab("copia_palabras"))
    p.ld(1, CUERPO_LEN).ld(2, PEND_LEN).n("ADD", 1, 2)
    p.st(1, CUERPO_LEN)
    p.etiqueta("persiste_fnv")
    p.pon(FNV_OFF, S_ESTADO_B)
    p.copia_slot(FNV_LEN, CUERPO_LEN)
    p.n("CALL", p.lab("fnv_bytes"))
    pon_palabra(p, S_ESTADO_B, ("slot", CUERPO_LEN),
                ("slot", H_OWN))
    p.ld(1, CUERPO_LEN).const(7, 8).n("ADD", 1, 7)
    p.st(1, FOTO_LEN)
    p.const(1, S_ESTADO_B).ld(2, FOTO_LEN).n("ADD", 1, 2)
    p.st(1, SRC_OFF)
    _firma_en(p, S_ESTADO_B, FOTO_LEN,
              ("slot", SRC_OFF))
    p.ld(1, FOTO_LEN).const(7, 256).n("ADD", 1, 7)
    p.st(1, ESTADO_LEN)
    if par:
        # Obrero: estado ya firmado en la replica;
        # el archivo se escribe al confirmar, bajo
        # candado y antes de responder. El arranque
        # canonico (PAR_MODO 0) escribe de verdad.
        p.cmp_const(PAR_MODO, 1)
        p.salto("JNE", "persiste_escribe")
        p.copia_slot(PAR_ESTADO_LEN, ESTADO_LEN)
        p.pon(PAR_PERSISTE, 1).n("RET")
        p.etiqueta("persiste_escribe")
    _escribe_archivo(p, "estado", RUTA3, S_ESTADO_B,
                     ESTADO_LEN, "falla_estado",
                     "persiste_ok")
    p.etiqueta("persiste_ok").n("RET")
    if par:
        _par_foto(p)
    _sub_valida_contenido(p, S_REQ_B + 64)
    _sub_valida_reto(p, S_RESP_PAY_B)
    _sub_comunes(p)
    _sub_verifica_rsa(p, S_RSA_B,
                      desplaza_slots=not tls)
    _sub_firma_rsa(p, S_RSA_B, S_TABLA_B,
                   desplaza_slots=not tls)
    if tls:
        with _reubicado(S_RSA_B, S_TABLA_B,
                        desplaza_slots=False):
            ht._subrutinas_tls(p, servidor=True,
                               servidor6=ipv6,
                               rota=rota)
        _sub_app_tls(p)
    _subrutinas_rsa(p, S_RSA_B,
                    desplaza_slots=not tls)
    return p


def construye_cliente(llaves=None, tls=False,
                      pin=None, modulo_tls=None,
                      puerto_tls=None,
                      id_llave_tls=None, ipv6=False,
                      doble=False, caliente=False,
                      retira=False, externo=False,
                      ip_tls=None):
    if externo:
        # v130: cliente v99 contra IP no-loopback
        # de prueba, id propio 130; sin doble pin
        # ni ipv6, pin fijado como v99.
        assert not (ipv6 or doble or caliente
                    or retira)
        tls = True
        if puerto_tls is None:
            puerto_tls = ht.PUERTO_IDP_TLS_EXTERNO
        if id_llave_tls is None:
            id_llave_tls = ht.ID_LLAVE_IDP_TLS_EXTERNO
        if ip_tls is None:
            ip_tls = ht.IP_IDP_TLS_EXTERNO
    if retira:
        # v110: retira6 contra el IdP caliente6
        # v109 (::1:18456), id propio 110 pa'
        # revocacion; doble pin en dos estados.
        assert ipv6 and not caliente
        doble = True
        if puerto_tls is None:
            puerto_tls = ht.PUERTO_IDP_TLS_CALIENTE6
        if id_llave_tls is None:
            id_llave_tls = ht.ID_LLAVE_IDP_TLS_RETIRA6
    if caliente:
        # v108: doble pin contra el IdP caliente;
        # v109 suma ipv6 (EXTERNA6 ::1, id 109).
        doble = True
        if puerto_tls is None:
            puerto_tls = (
                ht.PUERTO_IDP_TLS_CALIENTE6 if ipv6
                else ht.PUERTO_IDP_TLS_CALIENTE)
        if id_llave_tls is None:
            id_llave_tls = (
                ht.ID_LLAVE_IDP_TLS_CALIENTE6 if ipv6
                else ht.ID_LLAVE_IDP_TLS_CALIENTE)
    if doble:
        # v106: doble pin del cwd, sin pin fijado;
        # v107 suma ipv6 (EXTERNA6 ::1 de v103).
        tls = True
        assert pin is None and modulo_tls is None
    if ipv6:
        tls = True
    if tls:
        with ht._reubicado_tls(C_ARENA, C_RSA_B):
            return _construye_cliente(
                llaves, tls=True, pin=pin,
                modulo_tls=modulo_tls,
                puerto_tls=puerto_tls,
                id_llave_tls=id_llave_tls,
                ipv6=ipv6, doble=doble,
                retira=retira, externo=externo,
                ip_tls=ip_tls)
    return _construye_cliente(llaves, tls=False)


def _construye_cliente(llaves=None, tls=False,
                       pin=None, modulo_tls=None,
                       puerto_tls=None,
                       id_llave_tls=None, ipv6=False,
                       doble=False, retira=False,
                       externo=False, ip_tls=None):
    # Cliente: config VOID-IAM-IDP1 / puerto / modo
    # (1 flujo, 2 consulta) / ruta-csv /
    # ruta-propuesta / ruta-aprueba / ruta-revoca /
    # ruta-recibo / ruta-estado. En flujo propone
    # desde el CSV; sin aprobacion escribe el reto
    # del servidor y veta exit 7; con aprobacion
    # efimera la manda al IdP y solo escribe el
    # recibo si la firma del IdP y el contenido
    # calzan; con revocacion presente y sin
    # aprobacion manda la revocacion. Consulta
    # escribe la foto firmada tras verificarla.
    decl = list(llaves or (LLAVES_CLIENTE_TLS
                           if tls else LLAVES_CLIENTE))
    p = R(declaraciones=[
        d for d in decl
        if d not in ("LLAVE_EXTERNA",
                     "LLAVE_EXTERNA6",
                     "LLAVE_EXTERNA6B")])
    p.transporte6 = ipv6
    if tls and ipv6 and (llaves is None
                         or "LLAVE_EXTERNA6" in llaves):
        # v103 destino clavado en la llave en dos
        # nodos: solo ::1:18449 id 103, con la
        # misma revocacion fail-closed de
        # EXTERNA6; v107 con doble pin es
        # ::1:18454 id 107. Puerto/id distintos
        # solo pa' pruebas de rechazo.
        (hi_ext, lo_ext), (ma_ext, mb_ext) = \
            voidc.pack_llave_externa6(
                "::1",
                (ht.PUERTO_IDP_TLS_ROTA6 if doble
                 else ht.PUERTO_IDP_TLS6)
                if puerto_tls is None
                else puerto_tls, ht.CADUCIDAD,
                (ht.ID_LLAVE_IDP_TLS_ROTA6 if doble
                 else ht.ID_LLAVE_IDP_TLS6)
                if id_llave_tls is None
                else id_llave_tls)
        p.n("LLAVE_EXTERNA6", hi_ext, lo_ext)
        if llaves is None or "LLAVE_EXTERNA6B" in llaves:
            p.n("LLAVE_EXTERNA6B", ma_ext, mb_ext)
    elif tls and (llaves is None
                or "LLAVE_EXTERNA" in llaves):
        # Destino clavado en la llave: solo
        # 127.0.0.1:18447 id 99, con revocacion
        # fail-closed de EXTERNA. Puerto/id
        # distintos solo pa' pruebas de rechazo.
        # v130: con externo el destino es la IP
        # no-loopback de prueba id 130; sin el
        # flag, 127.0.0.1 de v99/v106 intacto.
        a_ext, b_ext = voidc.pack_llave_externa(
            ip_tls if externo else "127.0.0.1",
            (ht.PUERTO_IDP_TLS_EXTERNO if externo
             else ht.PUERTO_IDP_TLS_ROTA if doble
             else ht.PUERTO_IDP_TLS)
            if puerto_tls is None
            else puerto_tls, ht.CADUCIDAD,
            (ht.ID_LLAVE_IDP_TLS_EXTERNO if externo
             else ht.ID_LLAVE_IDP_TLS_ROTA if doble
             else ht.ID_LLAVE_IDP_TLS)
            if id_llave_tls is None else id_llave_tls)
        p.n("LLAVE_EXTERNA", a_ext, b_ext)
    p.const(7, C_ARENA + (262144 if tls else 0))
    p.n("ALLOC", 0, 7)
    p.const(6, 0)
    pon_bytes(p, HDR_B, CABECERA)
    n_idp, e_idp = lee_publica_idp()
    n_cli, e_cli = lee_publica_cliente()
    assert e_idp == e_cli == hf.EXPONENTE
    assert n_idp != n_cli
    _pin_modulo(p, MOD_IDP_B, n_idp)
    _pin_modulo(p, MOD_CLI_B, n_cli)
    p.pon(CTX, 0).pon(CODIGO_ERROR, ERR_CABECERA)
    p.pon(APR_LEN, 0).pon(REV_LEN, 0)
    p.pon(EJECUTADAS, 0).pon(PAY_LEN, 0)
    if tls:
        # Pin SPKI y modulo del certificado
        # fijados en el grafo como v84; con doble
        # (v106) no se emite ninguno y los llena
        # tls-pin-doble.txt antes de conectar.
        if doble:
            pin_def = modulo_def = None
        else:
            _, _, pin_def, modulo_def = ht.lee_cert()
        with _reubicado(C_RSA_B,
                        desplaza_slots=False):
            ht._cli_constantes(
                p, pin_def if pin is None else pin,
                modulo_def if modulo_tls is None
                else modulo_tls)
        p.pon(ht.FD, -1).pon(ht.CODIGO, 0)
        p.pon(ht.CCS_VISTOS, 0).pon(ht.TR_LEN, 0)
        p.pon(ht.HS_LEN, 0).pon(ht.HS_POS, 0)
        _app_claves(p, servidor=False)
    p.n("READFILE", 1, 2).st(1, hf.CFG)
    p.st(2, hf.CFGLEN)
    hf._cfg_copia(p)
    _cfg_magia(p, b"VOID-IAM-IDP-TLS-EXTERNO2"
               if externo else
               b"VOID-IAM-IDP-TLS-RETIRA6-2"
               if retira
               else b"VOID-IAM-IDP-TLS-DOBLE6-2"
               if doble and ipv6
               else b"VOID-IAM-IDP-TLS-DOBLE2" if doble
               else b"VOID-IAM-IDP-TLS6-2" if ipv6 else
               b"VOID-IAM-IDP-TLS2" if tls
               else b"VOID-IAM-IDP2")
    if not tls:
        hf._cfg_decimal(p, PUERTO_C, 65535)
    hf._cfg_decimal(p, MODO_C, 2)
    for slot in (RUTA1, RUTA2, RUTA3, RUTA4, RUTA5,
                 RUTA6, RUTA7):
        hf._cfg_ruta(p, slot)
    _cfg_fin(p)
    p.cmp_const(MODO_C, 2).salto("JEQ", "cli_consulta")
    p.cmp_const(MODO_C, 1)
    p.salto("JNE", "falla_propuesta")
    # CSV confinado al cwd con archivo.leer.
    _lee_archivo(p, "csv", RUTA1, C_CSV_B,
                 TAM_CSV_MAX, TAM_CSV, "falla_cabecera",
                 "falla_tamano", "cli_csv_leido")
    p.etiqueta("cli_csv_leido")
    p.n("MOV", 1, 0).const(7, C_CSV_B).n("ADD", 1, 7)
    p.st(1, BASE_CSV)
    _parse_csv(p, "cliente")
    # Contenido VOID-IDC canonico.
    for desp, valor in ((0, MAGIA_CONT), (8, 1)):
        pon_palabra(p, C_CONT_B, desp, valor)
    for desp, slot in ((16, N), (24, PROP),
                       (32, ACC1), (40, ACC2),
                       (48, ACC3), (56, TOKEN)):
        pon_palabra(p, C_CONT_B, desp, ("slot", slot))
    p.ld(1, PROP).const(7, 32).n("MUL", 1, 7)
    p.st(1, TMPV)
    copia_palabras(p, C_PROP_B, C_CONT_B + 64, TMPV)
    p.ld(1, TMPV).const(7, 64).n("ADD", 1, 7)
    p.st(1, CONT_LEN)
    # Aprobacion/revocacion presentes en el cwd.
    p.pon(CODIGO_ERROR, ERR_PROPUESTA)
    _lee_archivo(p, "aprueba", RUTA3, C_APR_B,
                 96 + 32 * N_MAX + 256, APR_LEN,
                 "cli_sin_aprueba", "falla_propuesta",
                 "cli_aprueba_leida")
    p.etiqueta("cli_sin_aprueba").pon(APR_LEN, 0)
    p.jmp("cli_revoca")
    p.etiqueta("cli_aprueba_leida")
    p.cmp_const(APR_LEN, 0)
    p.salto("JEQ", "falla_propuesta")
    p.etiqueta("cli_revoca")
    _lee_archivo(p, "revoca", RUTA4, C_REV_B, 320,
                 REV_LEN, "cli_sin_revoca",
                 "falla_propuesta", "cli_revoca_leida")
    p.etiqueta("cli_sin_revoca").pon(REV_LEN, 0)
    p.jmp("cli_op")
    p.etiqueta("cli_revoca_leida")
    p.cmp_const(REV_LEN, 0)
    p.salto("JEQ", "falla_propuesta")
    p.etiqueta("cli_op")
    p.cmp_const(APR_LEN, 0).salto("JNE", "cli_ejecuta")
    p.cmp_const(REV_LEN, 0).salto("JNE", "cli_revoca_op")
    p.pon(OP_C, 1).jmp("cli_peticion")
    p.etiqueta("cli_ejecuta").pon(OP_C, 2)
    p.jmp("cli_peticion")
    p.etiqueta("cli_revoca_op")
    # Revocar: la propuesta del reto vive en
    # ruta-propuesta y viaja como contenido.
    _lee_archivo(p, "propuesta", RUTA2, C_CONT_B,
                 96 + 32 * N_MAX, CONT_LEN,
                 "falla_propuesta", "falla_propuesta",
                 "cli_reto_leido")
    p.etiqueta("cli_reto_leido").pon(OP_C, 3)
    p.jmp("cli_peticion")
    p.etiqueta("cli_consulta")
    p.pon(OP_C, 4).pon(CONT_LEN, 0)
    p.pon(APR_LEN, 0).pon(REV_LEN, 0)
    p.pon(N, 0).pon(PROP, 0).pon(ACC1, 0)
    p.pon(ACC2, 0).pon(ACC3, 0).pon(TOKEN, 0)
    p.etiqueta("cli_peticion")
    p.pon(AUTH_LEN, 0)
    p.cmp_const(OP_C, 1).salto("JEQ", "cli_auth")
    p.cmp_const(OP_C, 4).salto("JEQ", "cli_auth")
    p.jmp("cli_peticion_arma")
    # Auth solo op1/op4: privada de cliente de
    # RUTA7 validada contra el pin propio,
    # contador <privada>.contador incrementado
    # y sincronizado antes de conectar.
    p.etiqueta("cli_auth")
    p.pon(CODIGO_ERROR, ERR_PROPUESTA)
    _lee_archivo(p, "clave_cli", RUTA7, LLAVE_TXT_B,
                 8192, ESTADO_LEN, "falla_propuesta",
                 "falla_propuesta", "cli_clave_leida")
    p.etiqueta("cli_clave_leida")
    p.copia_slot(hf.LLAVE_LEN, ESTADO_LEN)
    with _reubicado(C_RSA_B, C_TABLA_B,
                    desplaza_slots=not tls):
        hf._parsea_hex(p, ord("n"), hf.ARR_N, "n_cli")
        hf._parsea_hex(p, ord("d"), hf.ARR_D, "d_cli")
        p.pon(hf.ESPERA, 0)
        p.ld_arr(1, hf.ARR_N, hf.ESPERA)
        p.const(7, 1).n("AND", 1, 7)
        p.n("JZ", 1, p.lab("falla_propuesta"))
        p.pon(hf.ESPERA, 0)
        p.ld_arr(1, hf.ARR_D, hf.ESPERA)
        p.const(7, 1).n("AND", 1, 7)
        p.n("JZ", 1, p.lab("falla_propuesta"))
        hf._cmp_llamada(p, hf.ARR_D, hf.ARR_N)
        p.ld(1, hf.CMP_RES).const(7, -1)
        p.n("CMP", 1, 7)
        p.salto("JNE", "falla_propuesta")
        hf._copia_llamada(p, hf.ARR_D, D_SAVE_B)
    slot_i = hf.I if tls else _rsa_slot("I")
    for i in range(64):
        miembro = (n_cli >> (32 * i)) & 0xFFFFFFFF
        p.pon(slot_i, i)
        p.ld_arr(1, hf.ARR_N + C_RSA_B, slot_i)
        p.const(7, miembro).n("CMP", 1, 7)
        p.salto("JNE", "falla_propuesta")
    # Ruta contador = RUTA7 + ".contador".
    p.pon(I, 0).etiqueta("cli_ruta_cont")
    p.cmp_const(I, 1000).salto("JAE", "falla_propuesta")
    p.ld_byte_ptr(1, RUTA7, I).st(1, BYTE_C)
    p.cmp_const(BYTE_C, 0)
    p.salto("JEQ", "cli_ruta_cont_fin")
    p.ld(1, BYTE_C)
    p.st_byte_arena(1, MARCADOR_B, I)
    p.inc_slot(I).jmp("cli_ruta_cont")
    p.etiqueta("cli_ruta_cont_fin")
    for b in b".contador\0":
        p.const(1, b)
        p.st_byte_arena(1, MARCADOR_B, I)
        p.inc_slot(I)
    p.n("MOV", 1, 0).const(7, MARCADOR_B).n("ADD", 1, 7)
    p.st(1, RUTA_CONTADOR)
    _lee_archivo(p, "contador", RUTA_CONTADOR,
                 MARCADOR_TXT_B, 16, ESTADO_LEN,
                 "cli_cont_ausente", "falla_propuesta",
                 "cli_cont_leido")
    p.etiqueta("cli_cont_ausente").pon(AUTH_CONTADOR, 0)
    p.jmp("cli_cont_incrementa")
    p.etiqueta("cli_cont_leido")
    p.cmp_const(ESTADO_LEN, 16)
    p.salto("JNE", "falla_propuesta")
    carga_palabra(p, MARCADOR_TXT_B, 0, AUTH_CONTADOR)
    carga_palabra(p, MARCADOR_TXT_B, 8, TMPV)
    p.ld(1, AUTH_CONTADOR).const(7, -1)
    p.n("XOR", 1, 7).ld(2, TMPV).n("CMP", 1, 2)
    p.salto("JNE", "falla_propuesta")
    p.etiqueta("cli_cont_incrementa")
    p.cmp_const(AUTH_CONTADOR, -1)
    p.salto("JEQ", "falla_propuesta")
    p.inc_slot(AUTH_CONTADOR)
    pon_palabra(p, MARCADOR_TXT_B, 0,
                ("slot", AUTH_CONTADOR))
    p.ld(1, AUTH_CONTADOR).const(7, -1).n("XOR", 1, 7)
    p.st(1, TMPV)
    pon_palabra(p, MARCADOR_TXT_B, 8, ("slot", TMPV))
    p.pon(ESTADO_LEN, 16)
    _escribe_archivo(p, "contador", RUTA_CONTADOR,
                     MARCADOR_TXT_B, ESTADO_LEN,
                     "falla_propuesta", "cli_auth_cuerpo")
    p.etiqueta("cli_auth_cuerpo")
    p.tiempo_ahora(1).st(1, AUTH_EMITIDA)
    p.cmp_const(AUTH_EMITIDA, 1)
    p.salto("JB", "falla_propuesta")
    p.ld(1, AUTH_EMITIDA).const(7, VENTANA_AUTH)
    p.n("ADD", 1, 7).st(1, AUTH_EXPIRA)
    p.pon(FNV_OFF, MOD_IDP_B).pon(FNV_LEN, 256)
    p.n("CALL", p.lab("fnv_bytes"))
    p.copia_slot(AUTH_AUDIENCIA, H_OWN)
    p.cmp_const(OP_C, 4).salto("JEQ", "cli_auth_tok4")
    p.copia_slot(AUTH_TOKEN, TOKEN)
    p.jmp("cli_auth_arma")
    p.etiqueta("cli_auth_tok4").pon(AUTH_TOKEN, 0)
    p.etiqueta("cli_auth_arma")
    p.ld(1, CONT_LEN).const(7, C_REQ_B + 64)
    p.n("ADD", 1, 7).st(1, AUTH_OFF)
    for desp, valor in ((0, MAGIA_AUTH), (8, 1),
                        (24, 1), (80, 0), (88, 0)):
        p.ld(1, AUTH_OFF).const(7, desp)
        p.n("ADD", 1, 7).st(1, OFF_C)
        pon_palabra(p, 0, ("slot", OFF_C), valor)
    for desp, slot in ((16, OP_C),
                       (32, AUTH_CONTADOR),
                       (40, AUTH_EMITIDA),
                       (48, AUTH_EXPIRA),
                       (56, AUTH_AUDIENCIA),
                       (64, AUTH_TOKEN),
                       (72, CONT_LEN)):
        p.ld(1, AUTH_OFF).const(7, desp)
        p.n("ADD", 1, 7).st(1, OFF_C)
        pon_palabra(p, 0, ("slot", OFF_C),
                    ("slot", slot))
    p.pon(FOTO_LEN, AUTH_CUERPO)
    p.ld(1, AUTH_OFF).const(7, AUTH_CUERPO)
    p.n("ADD", 1, 7).st(1, SRC_OFF)
    _firma_en(p, ("slot", AUTH_OFF), FOTO_LEN,
              ("slot", SRC_OFF), rsa_b=C_RSA_B)
    p.pon(AUTH_LEN, AUTH_TOTAL)
    p.etiqueta("cli_peticion_arma")
    for desp, valor in ((0, MAGIA_REQ), (8, 1)):
        pon_palabra(p, C_REQ_B, desp, valor)
    for desp, slot in ((16, OP_C), (24, CONT_LEN),
                       (32, APR_LEN), (40, REV_LEN)):
        pon_palabra(p, C_REQ_B, desp, ("slot", slot))
    pon_palabra(p, C_REQ_B, 48, ("slot", AUTH_LEN))
    pon_palabra(p, C_REQ_B, 56, 0)
    copia_palabras(p, C_CONT_B, C_REQ_B + 64, CONT_LEN)
    p.ld(1, CONT_LEN).const(7, C_REQ_B + 64)
    p.n("ADD", 1, 7).st(1, DEST_OFF)
    p.pon(SRC_OFF, C_APR_B)
    p.copia_slot(CMP_LEN, APR_LEN)
    p.n("CALL", p.lab("copia_palabras"))
    p.ld(1, CONT_LEN).ld(2, APR_LEN).n("ADD", 1, 2)
    p.const(7, C_REQ_B + 64).n("ADD", 1, 7)
    p.st(1, DEST_OFF)
    p.pon(SRC_OFF, C_REV_B)
    p.copia_slot(CMP_LEN, REV_LEN)
    p.n("CALL", p.lab("copia_palabras"))
    p.ld(1, CONT_LEN).ld(2, APR_LEN).n("ADD", 1, 2)
    p.ld(2, REV_LEN).n("ADD", 1, 2)
    p.ld(2, AUTH_LEN).n("ADD", 1, 2)
    p.const(7, 64).n("ADD", 1, 7).st(1, FOTO_LEN)
    p.pon(CODIGO_ERROR, ERR_RED)
    if tls:
        with _reubicado(C_RSA_B,
                        desplaza_slots=False):
            if retira:
                # Antes de conectar: pin en dos
                # estados malo sale 2012 sin
                # consumir conexion ni tocarlo.
                ht._cli_lee_pin_retira(p)
            elif doble:
                # Antes de conectar: doble pin malo
                # sale 2012 sin consumir conexion.
                ht._cli_lee_pin_doble(p)
            ht._cli_azar(p)
            ht._cli_ch(p)
        p.n("MOV", 5, 0).const(7, ht.RECIBO_B)
        p.n("ADD", 5, 7)
        p.externa_conecta(1, 5)
        p.st(1, ht.FD).copia_slot(CONN_FD, ht.FD)
        p.copia_slot(ht.CODIGO, ht.FD)
        p.cmp_const(ht.FD, 0)
        p.salto("JL", "tls_error")
        with _reubicado(C_RSA_B,
                        desplaza_slots=False):
            ht._cli_handshake(p, sin_app=True,
                              doble=doble and not retira,
                              retira=retira)
            if retira:
                # Handshake entero probado: si
                # calzo el par2 nuevo, retira el
                # viejo del archivo antes de la
                # aplicacion o sale 2014.
                ht._cli_retira_pin(p)
        _app_envia(p, C_REQ_B, FOTO_LEN)
        p.pon(FOTO_LEN, 96)
        _app_lee(p, C_RESP_B, FOTO_LEN)
    else:
        p.ld(4, PUERTO_C).red_conecta(1, 4)
        p.st(1, CONN_FD).cmp_const(CONN_FD, 0)
        p.salto("JL", "falla_red")
        _red_escribe(p, "req", CONN_FD, C_REQ_B,
                     FOTO_LEN, "falla_red",
                     "cli_enviada")
        p.etiqueta("cli_enviada")
        p.ld(4, CONN_FD).const(5, 1)
        p.red_apaga(1, 4, 5)
        p.const(7, 0).n("CMP", 1, 7)
        p.salto("JL", "falla_red")
        p.pon(FOTO_LEN, 96)
        _red_lee(p, "respcab", CONN_FD, C_RESP_B,
                 FOTO_LEN, "falla_respuesta",
                 "cli_resp_cab")
    p.etiqueta("cli_resp_cab")
    carga_palabra(p, C_RESP_B, 0, TMPV)
    p.cmp_const(TMPV, MAGIA_RESP)
    p.salto("JNE", "falla_respuesta")
    carga_palabra(p, C_RESP_B, 8, TMPV)
    p.cmp_const(TMPV, 1)
    p.salto("JNE", "falla_respuesta")
    for desp, slot in ((16, CODIGO_RESP),
                       (24, PAY_LEN),
                       (32, EJECUTADAS), (40, N_C),
                       (48, RESP_PROP),
                       (56, RESP_TOKEN),
                       (64, RESP_NONCE_LO),
                       (72, RESP_NONCE_HI),
                       (80, RESP_EMITIDA),
                       (88, RESP_EXPIRA)):
        carga_palabra(p, C_RESP_B, desp, slot)
    p.cmp_const(PAY_LEN, RESP_PAY_MAX + 1)
    p.salto("JAE", "falla_respuesta")
    if tls:
        _app_lee(p, C_RESP_PAY_B, PAY_LEN)
    else:
        _red_lee(p, "resppay", CONN_FD, C_RESP_PAY_B,
                 PAY_LEN, "falla_respuesta",
                 "cli_resp_extra")
    p.etiqueta("cli_resp_extra")
    if tls:
        # Sobrante tras el payload o dato en vez
        # de close_notify: respuesta mala, sin
        # escribir recibo/foto. Cierre ordenado:
        # close_notify propio y cierre EXTERNA.
        p.cmp_const(APP_DISP, 0)
        p.salto("JNE", "falla_respuesta")
        _app_cierre_lee(p)
        p.n("CALL", p.lab("app_cierre_envia"))
        p.ld(4, ht.FD).externa_cierra(1, 4)
        p.pon(ht.FD, -1)
    else:
        _espera_red(p, "cliextra", CONN_FD, 1,
                    "falla_respuesta", False)
        p.ld(4, CONN_FD)
        p.n("MOV", 5, 0).const(7, NONCE_B).n("ADD", 5, 7)
        p.const(7, 1).red_lee(1, 4, 5, 7)
        p.const(7, 0).n("CMP", 1, 7)
        p.salto("JNE", "falla_respuesta")
        p.ld(4, CONN_FD).red_cierra(1, 4)
    p.cmp_const(CODIGO_RESP, COD_NO_AUTENTICADO)
    p.salto("JEQ", "cli_imprime7")
    p.cmp_const(OP_C, 4).salto("JEQ", "cli_foto")
    p.cmp_const(CODIGO_RESP, COD_EJECUTADO)
    p.salto("JEQ", "cli_recibo")
    p.cmp_const(CODIGO_RESP, COD_RETO)
    p.salto("JEQ", "cli_reto")
    for codigo in (COD_REPLAY, COD_REVOCADA,
                   COD_EXPIRACION, COD_FIRMA,
                   COD_NO_CALZA, COD_REVOCA_BASURA,
                   COD_FORMATO):
        p.cmp_const(CODIGO_RESP, codigo)
        p.salto("JEQ", "cli_veto")
    p.jmp("falla_respuesta")
    # Veto: reto fresco en el payload se guarda pa'
    # firmar; recibo no se toca.
    p.etiqueta("cli_veto")
    p.cmp_const(PAY_LEN, 0).salto("JEQ", "cli_imprime7")
    p.jmp("cli_reto")
    p.etiqueta("cli_reto")
    p.copia_slot(RETO_LEN, PAY_LEN)
    p.n("CALL", p.lab("valida_reto"))
    p.cmp_const(VALIDO_C, 1)
    p.salto("JNE", "falla_respuesta")
    for a, b in ((N_C, N), (PROP_C, PROP),
                 (ACC1_C, ACC1), (ACC2_C, ACC2),
                 (ACC3_C, ACC3), (TOKEN_C, TOKEN)):
        p.cmp_slot(a, b)
        p.salto("JNE", "falla_respuesta")
    p.ld(1, PROP).const(7, 32).n("MUL", 1, 7)
    p.st(1, TMPV)
    compara_palabras(p, C_PROP_B, C_RESP_PAY_B + 96,
                     TMPV)
    p.cmp_const(IGUALES, 1)
    p.salto("JNE", "falla_respuesta")
    p.cmp_slot(RESP_PROP, PROP_C)
    p.salto("JNE", "falla_respuesta")
    p.cmp_slot(RESP_TOKEN, TOKEN_C)
    p.salto("JNE", "falla_respuesta")
    p.cmp_slot(RESP_NONCE_LO, NONCE_R_LO)
    p.salto("JNE", "falla_respuesta")
    p.cmp_slot(RESP_NONCE_HI, NONCE_R_HI)
    p.salto("JNE", "falla_respuesta")
    _escribe_archivo(p, "propuesta", RUTA2,
                     C_RESP_PAY_B, PAY_LEN,
                     "falla_recibo", "cli_imprime7")
    p.etiqueta("cli_imprime7")
    p.pon(MODO_C, 7).pon(EJECUTADAS, 0)
    p.jmp("cli_imprime")
    # Recibo VOID-IDR firmado por el IdP: forma,
    # contenido contra el CSV, post-estado por
    # accion, FNV y firma antes de escribirlo.
    p.etiqueta("cli_recibo")
    p.cmp_const(OP_C, 2)
    p.salto("JNE", "falla_respuesta")
    p.ld(1, PROP).const(7, 56).n("MUL", 1, 7)
    p.const(7, 96 + 8 + 256).n("ADD", 1, 7)
    p.st(1, TMPV).cmp_slot(TMPV, PAY_LEN)
    p.salto("JNE", "falla_respuesta")
    carga_palabra(p, C_RESP_PAY_B, 0, TMPV)
    p.cmp_const(TMPV, MAGIA_RECIBO)
    p.salto("JNE", "falla_respuesta")
    carga_palabra(p, C_RESP_PAY_B, 8, TMPV)
    p.cmp_const(TMPV, 1)
    p.salto("JNE", "falla_respuesta")
    for desp, slot in ((16, N_C), (24, PROP_C),
                       (32, ACC1_C), (40, ACC2_C),
                       (48, ACC3_C), (56, TOKEN_C),
                       (64, NONCE_R_LO),
                       (72, NONCE_R_HI),
                       (80, EMITIDA_R),
                       (88, EXPIRA_R)):
        carga_palabra(p, C_RESP_PAY_B, desp, slot)
    for a, b in ((N_C, N), (PROP_C, PROP),
                 (ACC1_C, ACC1), (ACC2_C, ACC2),
                 (ACC3_C, ACC3), (TOKEN_C, TOKEN),
                 (RESP_PROP, PROP_C),
                 (RESP_TOKEN, TOKEN_C),
                 (RESP_NONCE_LO, NONCE_R_LO),
                 (RESP_NONCE_HI, NONCE_R_HI),
                 (RESP_EMITIDA, EMITIDA_R),
                 (RESP_EXPIRA, EXPIRA_R),
                 (EJECUTADAS, PROP_C)):
        p.cmp_slot(a, b)
        p.salto("JNE", "falla_respuesta")
    p.ld(1, NONCE_R_LO).ld(2, NONCE_R_HI)
    p.n("OR", 1, 2)
    p.n("JZ", 1, p.lab("falla_respuesta"))
    p.ld(1, EXPIRA_R).ld(2, EMITIDA_R).n("SUB", 1, 2)
    p.const(7, VENTANA).n("CMP", 1, 7)
    p.salto("JNE", "falla_respuesta")
    p.pon(I, 0).etiqueta("recibo_reg")
    p.cmp_slot(I, PROP).salto("JAE", "recibo_fnv")
    p.ld(1, I).const(7, 56).n("MUL", 1, 7)
    p.const(7, 96).n("ADD", 1, 7).st(1, IDXQ)
    p.ld(1, I).const(7, 32).n("MUL", 1, 7).st(1, OFF_C)
    for desp in (0, 8, 16, 24):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, TMP2)
        carga_palabra(p, C_RESP_PAY_B, ("slot", TMP2),
                      TMPV)
        p.ld(1, OFF_C).const(7, desp).n("ADD", 1, 7)
        p.st(1, TMP2)
        carga_palabra(p, C_PROP_B, ("slot", TMP2),
                      F_ID)
        p.cmp_slot(TMPV, F_ID)
        p.salto("JNE", "falla_respuesta")
    p.ld(1, IDXQ).const(7, 8).n("ADD", 1, 7)
    p.st(1, TMP2)
    carga_palabra(p, C_RESP_PAY_B, ("slot", TMP2),
                  ACCION)
    for desp, slot in ((32, F_ACTIVO), (40, F_PRIV),
                       (48, F_SES)):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, TMP2)
        carga_palabra(p, C_RESP_PAY_B, ("slot", TMP2),
                      slot)
    p.cmp_const(F_ACTIVO, 2)
    p.salto("JAE", "falla_respuesta")
    p.cmp_const(F_PRIV, 5)
    p.salto("JAE", "falla_respuesta")
    p.cmp_const(F_SES, 10001)
    p.salto("JAE", "falla_respuesta")
    p.cmp_const(ACCION, 1).salto("JEQ", "recibo_a1")
    p.cmp_const(ACCION, 2).salto("JEQ", "recibo_a2")
    p.cmp_const(F_ACTIVO, 0)
    p.salto("JNE", "falla_respuesta")
    p.cmp_const(F_SES, 0)
    p.salto("JNE", "falla_respuesta")
    p.jmp("recibo_sig")
    p.etiqueta("recibo_a1")
    p.cmp_const(F_SES, 0)
    p.salto("JNE", "falla_respuesta")
    p.jmp("recibo_sig")
    p.etiqueta("recibo_a2")
    p.cmp_const(F_PRIV, 1)
    p.salto("JNE", "falla_respuesta")
    p.etiqueta("recibo_sig").inc_slot(I)
    p.jmp("recibo_reg")
    p.etiqueta("recibo_fnv")
    p.ld(1, PAY_LEN).const(7, 264).n("SUB", 1, 7)
    p.st(1, CUERPO_LEN)
    p.pon(FNV_OFF, C_RESP_PAY_B)
    p.copia_slot(FNV_LEN, CUERPO_LEN)
    p.n("CALL", p.lab("fnv_bytes"))
    carga_palabra(p, C_RESP_PAY_B,
                  ("slot", CUERPO_LEN), TMPV)
    p.cmp_slot(TMPV, H_OWN)
    p.salto("JNE", "falla_respuesta")
    p.ld(1, PAY_LEN).const(7, 256).n("SUB", 1, 7)
    p.st(1, FOTO_LEN)
    p.const(1, C_RESP_PAY_B).ld(2, FOTO_LEN)
    p.n("ADD", 1, 2).st(1, SRC_OFF)
    _verifica_en(p, C_RESP_PAY_B, FOTO_LEN,
                 ("slot", SRC_OFF), MOD_IDP_B)
    p.cmp_const(VALIDO_RSA, 1)
    p.salto("JNE", "falla_respuesta")
    _escribe_archivo(p, "recibo", RUTA5, C_RESP_PAY_B,
                     PAY_LEN, "falla_recibo",
                     "cli_recibo_ok")
    p.etiqueta("cli_recibo_ok").pon(MODO_C, 1)
    p.jmp("cli_imprime")
    # Foto VOID-IDS firmada: forma, conteos
    # recalculados, FNV y firma antes de escribir.
    p.etiqueta("cli_foto")
    p.cmp_const(CODIGO_RESP, COD_CONSULTA)
    p.salto("JNE", "falla_respuesta")
    p.cmp_const(PAY_LEN, 64 + 8 + 256)
    p.salto("JB", "falla_respuesta")
    carga_palabra(p, C_RESP_PAY_B, 0, TMPV)
    p.cmp_const(TMPV, MAGIA_FOTO)
    p.salto("JNE", "falla_respuesta")
    carga_palabra(p, C_RESP_PAY_B, 8, TMPV)
    p.cmp_const(TMPV, 1)
    p.salto("JNE", "falla_respuesta")
    for desp, slot in ((16, N), (24, SECUENCIA),
                       (32, ACTIVOS_C),
                       (40, SES_TOTAL),
                       (48, DESACT_C), (56, FNV_DIR)):
        carga_palabra(p, C_RESP_PAY_B, desp, slot)
    p.cmp_const(N, N_MAX + 1)
    p.salto("JAE", "falla_respuesta")
    p.cmp_slot(N_C, N).salto("JNE", "falla_respuesta")
    p.cmp_const(RESP_PROP, 0)
    p.salto("JNE", "falla_respuesta")
    p.cmp_slot(RESP_TOKEN, FNV_DIR)
    p.salto("JNE", "falla_respuesta")
    p.cmp_slot(RESP_NONCE_LO, SECUENCIA)
    p.salto("JNE", "falla_respuesta")
    p.ld(1, N).const(7, 40).n("MUL", 1, 7)
    p.const(7, 64 + 8 + 256).n("ADD", 1, 7)
    p.st(1, TMPV).cmp_slot(TMPV, PAY_LEN)
    p.salto("JNE", "falla_respuesta")
    p.pon(ID_ANT, 0).pon(I, 0)
    p.pon(ACC1, 0).pon(ACC2, 0).pon(ACC3, 0)
    p.etiqueta("foto_reg")
    p.cmp_slot(I, N).salto("JAE", "foto_conteos")
    p.ld(1, I).const(7, 40).n("MUL", 1, 7)
    p.const(7, 64).n("ADD", 1, 7).st(1, IDXQ)
    for desp, slot in ((0, F_ID), (16, F_ACTIVO),
                       (24, F_PRIV), (32, F_SES)):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_C)
        carga_palabra(p, C_RESP_PAY_B,
                      ("slot", OFF_C), slot)
    p.cmp_slot(ID_ANT, F_ID)
    p.salto("JAE", "falla_respuesta")
    p.copia_slot(ID_ANT, F_ID)
    p.cmp_const(F_ACTIVO, 2)
    p.salto("JAE", "falla_respuesta")
    p.cmp_const(F_PRIV, 5)
    p.salto("JAE", "falla_respuesta")
    p.cmp_const(F_SES, 10001)
    p.salto("JAE", "falla_respuesta")
    p.cmp_const(F_ACTIVO, 1).salto("JNE", "foto_des")
    p.inc_slot(ACC1).jmp("foto_ses")
    p.etiqueta("foto_des").inc_slot(ACC3)
    p.etiqueta("foto_ses")
    p.ld(1, ACC2).ld(2, F_SES).n("ADD", 1, 2)
    p.st(1, ACC2).inc_slot(I).jmp("foto_reg")
    p.etiqueta("foto_conteos")
    for a, b in ((ACC1, ACTIVOS_C), (ACC2, SES_TOTAL),
                 (ACC3, DESACT_C)):
        p.cmp_slot(a, b)
        p.salto("JNE", "falla_respuesta")
    p.ld(1, N).const(7, 40).n("MUL", 1, 7).st(1, TMPV)
    p.pon(FNV_OFF, C_RESP_PAY_B + 64)
    p.copia_slot(FNV_LEN, TMPV)
    p.n("CALL", p.lab("fnv_bytes"))
    p.cmp_slot(H_OWN, FNV_DIR)
    p.salto("JNE", "falla_respuesta")
    p.ld(1, PAY_LEN).const(7, 264).n("SUB", 1, 7)
    p.st(1, CUERPO_LEN)
    p.pon(FNV_OFF, C_RESP_PAY_B)
    p.copia_slot(FNV_LEN, CUERPO_LEN)
    p.n("CALL", p.lab("fnv_bytes"))
    carga_palabra(p, C_RESP_PAY_B,
                  ("slot", CUERPO_LEN), TMPV)
    p.cmp_slot(TMPV, H_OWN)
    p.salto("JNE", "falla_respuesta")
    p.ld(1, PAY_LEN).const(7, 256).n("SUB", 1, 7)
    p.st(1, FOTO_LEN)
    p.const(1, C_RESP_PAY_B).ld(2, FOTO_LEN)
    p.n("ADD", 1, 2).st(1, SRC_OFF)
    _verifica_en(p, C_RESP_PAY_B, FOTO_LEN,
                 ("slot", SRC_OFF), MOD_IDP_B)
    p.cmp_const(VALIDO_RSA, 1)
    p.salto("JNE", "falla_respuesta")
    _escribe_archivo(p, "estado", RUTA6, C_RESP_PAY_B,
                     PAY_LEN, "falla_recibo",
                     "cli_foto_ok")
    p.etiqueta("cli_foto_ok")
    p.pon(MODO_C, 9).pon(PROP, 0)
    p.pon(ACC1, 0).pon(ACC2, 0).pon(ACC3, 0)
    p.copia_slot(TOKEN, FNV_DIR)
    p.pon(EJECUTADAS, 0)
    p.copia_slot(RESP_NONCE_LO, SECUENCIA)
    p.pon(RESP_NONCE_HI, 0).pon(RESP_EMITIDA, 0)
    p.pon(RESP_EXPIRA, 0)
    p.etiqueta("cli_imprime")
    # modo, codigo, n, propuestas, conteos,
    # cuadruplas, token, ejecutadas, nonce,
    # ventana y largo del payload.
    for slot in (MODO_C, CODIGO_RESP, N, PROP, ACC1,
                 ACC2, ACC3):
        p.ld(1, slot).n("PRINT", 1)
    p.pon(I, 0).etiqueta("cli_imp_bucle")
    p.cmp_slot(I, PROP).salto("JAE", "cli_imp_fin")
    p.ld(1, I).const(7, 32).n("MUL", 1, 7).st(1, IDXQ)
    for desp in (0, 8, 16, 24):
        p.ld(1, IDXQ).const(7, desp).n("ADD", 1, 7)
        p.st(1, OFF_C)
        carga_palabra(p, C_PROP_B, ("slot", OFF_C),
                      TMPV)
        p.ld(1, TMPV).n("PRINT", 1)
    p.inc_slot(I).jmp("cli_imp_bucle")
    p.etiqueta("cli_imp_fin")
    for slot in (TOKEN, EJECUTADAS, RESP_NONCE_LO,
                 RESP_NONCE_HI, RESP_EMITIDA,
                 RESP_EXPIRA, PAY_LEN):
        p.ld(1, slot).n("PRINT", 1)
    p.cmp_const(MODO_C, 7).salto("JEQ", "cli_sale7")
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("cli_sale7")
    p.const(7, 7).n("EXIT", 7)
    for etiqueta, codigo in (
            ("falla_cabecera", ERR_CABECERA),
            ("falla_tamano", ERR_TAMANO),
            ("falla_registro", ERR_REGISTRO),
            ("falla_recibo", ERR_RECIBO),
            ("falla_propuesta", ERR_PROPUESTA),
            ("falla_azar", ERR_AZAR),
            ("falla_estado", ERR_ESTADO),
            ("falla_red", ERR_RED),
            ("falla_respuesta", ERR_RESPUESTA)):
        p.etiqueta(etiqueta).pon(CODIGO_ERROR, codigo)
        p.jmp("fatal")
    p.etiqueta("invalido")
    if tls:
        p.jmp("fatal")
        # Error TLS/EXTERNA: 0 <codigo> exit 9,
        # sin escribir recibo/foto/propuesta.
        p.etiqueta("falla_proto")
        p.pon(ht.CODIGO, ht.ERR_PROTO)
        p.jmp("tls_error")
        p.etiqueta("tls_error")
        p.const(1, 0).n("PRINT", 1)
        p.const(1, 0).ld(2, ht.CODIGO).n("SUB", 1, 2)
        p.n("PRINT", 1)
        p.cmp_const(ht.FD, 0)
        p.salto("JL", "tls_error_fin")
        p.ld(4, ht.FD).externa_cierra(1, 4)
        p.etiqueta("tls_error_fin")
        p.const(7, 9).n("EXIT", 7)
    p.etiqueta("fatal")
    p.const(1, 0).n("PRINT", 1)
    p.ld(1, CODIGO_ERROR).n("PRINT", 1)
    p.const(7, 9).n("EXIT", 7)
    _sub_valida_reto(p, C_RESP_PAY_B)
    _sub_comunes(p)
    _sub_verifica_rsa(p, C_RSA_B,
                      desplaza_slots=not tls)
    _sub_firma_rsa(p, C_RSA_B, C_TABLA_B,
                   desplaza_slots=not tls,
                   mod_b=MOD_CLI_B, d_b=D_SAVE_B)
    if tls:
        with _reubicado(C_RSA_B,
                        desplaza_slots=False):
            ht._subrutinas_tls(p, servidor=False,
                               sal_off=True)
        _sub_app_tls(p)
    _subrutinas_rsa(p, C_RSA_B,
                    desplaza_slots=not tls)
    return p


# --- oraculo Python (verificacion, no camino normal) ---

def _firma_bloque(cuerpo, n, d):
    em = int.from_bytes(hf.bloque_pkcs(cuerpo), "big")
    return pow(em, d, n).to_bytes(256, "big")


def _verifica_bloque(cuerpo, firma, n):
    if len(firma) != 256:
        return False
    sig = int.from_bytes(firma, "big")
    if sig >= n:
        return False
    em = pow(sig, hf.EXPONENTE, n).to_bytes(256, "big")
    return em == hf.bloque_pkcs(cuerpo)


def _palabras(datos):
    return struct.unpack("<%dQ" % (len(datos) // 8),
                         datos)


def contenido_de(regs):
    a = hc.analiza(regs)
    cab = struct.pack("<8Q", MAGIA_CONT, 1, a["n"],
                      len(a["propuestas"]), *a["acc"],
                      a["token"])
    cuerpo = b"".join(struct.pack("<4Q", *x)
                      for x in a["propuestas"])
    return cab + cuerpo


def valida_contenido(datos):
    if len(datos) < 64 or len(datos) % 8:
        return None
    w = _palabras(datos[:64])
    if w[0] != MAGIA_CONT or w[1] != 1:
        return None
    n, prop = w[2], w[3]
    if n > N_MAX or prop > n:
        return None
    if len(datos) != 64 + 32 * prop:
        return None
    regs = [_palabras(datos[64 + 32 * i:
                             96 + 32 * i])
            for i in range(prop)]
    acc = [0, 0, 0]
    ant = 0
    for id_, accion, motivo, _fnv in regs:
        if id_ <= ant or accion not in (1, 2, 3):
            return None
        if motivo < 1 or motivo > 7:
            return None
        ant = id_
        acc[accion - 1] += 1
    if tuple(acc) != w[4:7]:
        return None
    palabras = [hc.MAGIA_PROP, 1, n, prop] + acc
    for x in regs:
        palabras += list(x)
    if hc.fnv1a64(struct.pack("<%dQ" % len(palabras),
                              *palabras)) != w[7]:
        return None
    return {"n": n, "propuestas": regs, "acc": acc,
            "token": w[7]}


def aplica(regs, propuestas):
    # Directorio tras aplicar: accion1 sesiones=0,
    # accion2 privilegio=1, accion3 activo=0 y
    # sesiones=0. Devuelve (regs_nuevos, post) con
    # post [(id,accion,motivo,fnv,activo,priv,ses)].
    por_id = {x[0]: x for x in propuestas}
    nuevos = []
    post = []
    for (id_, nombre, riesgo, activo, priv, dias,
         ses) in regs:
        if id_ in por_id:
            _i, accion, motivo, fnv = por_id[id_]
            assert fnv == hc.fnv1a64(nombre.encode())
            if accion == 1:
                ses = 0
            elif accion == 2:
                priv = 1
            else:
                activo = 0
                ses = 0
            post.append((id_, accion, motivo, fnv,
                         activo, priv, ses))
        nuevos.append((id_, nombre, riesgo, activo,
                       priv, dias, ses))
    assert len(post) == len(propuestas)
    return nuevos, post


def foto_de(regs, secuencia):
    filas = [(x[0], hc.fnv1a64(x[1].encode()), x[3], x[4],
              x[6]) for x in regs]
    cuerpo_regs = b"".join(struct.pack("<5Q", *x)
                           for x in filas)
    fnv_dir = hf._fnv_bytes(cuerpo_regs)
    activos = sum(1 for x in regs if x[3])
    cab = struct.pack(
        "<8Q", MAGIA_FOTO, 1, len(regs), secuencia,
        activos, sum(x[6] for x in regs),
        len(regs) - activos, fnv_dir)
    cuerpo = cab + cuerpo_regs
    cuerpo += struct.pack("<Q", hf._fnv_bytes(cuerpo))
    n, _e, d = lee_llave_idp()
    return cuerpo + _firma_bloque(cuerpo, n, d)


def valida_foto(datos, n_idp=None):
    if n_idp is None:
        n_idp, _e = lee_publica_idp()
    if len(datos) < 64 + 264 or (len(datos) - 64) % 8:
        return None
    w = _palabras(datos[:64])
    if w[0] != MAGIA_FOTO or w[1] != 1 or w[2] > N_MAX:
        return None
    if len(datos) != 64 + 40 * w[2] + 264:
        return None
    cuerpo = datos[:-256]
    if struct.unpack_from("<Q", cuerpo,
                          len(cuerpo) - 8)[0] != \
            hf._fnv_bytes(cuerpo[:-8]):
        return None
    if not _verifica_bloque(cuerpo, datos[-256:], n_idp):
        return None
    filas = [_palabras(datos[64 + 40 * i:
                             104 + 40 * i])
             for i in range(w[2])]
    if hf._fnv_bytes(datos[64:64 + 40 * w[2]]) != w[7]:
        return None
    activos = sum(1 for x in filas if x[2])
    if (activos, sum(x[4] for x in filas),
        len(filas) - activos) != w[4:7]:
        return None
    return {"n": w[2], "secuencia": w[3],
            "activos": w[4], "sesiones": w[5],
            "desactivados": w[6], "fnv_dir": w[7],
            "filas": filas}


def recibo_de(regs_antes, reto):
    # Recibo exacto que el servidor debe devolver
    # al ejecutar el reto sobre regs_antes.
    a = hc.analiza(regs_antes)
    _nuevos, post = aplica(regs_antes,
                           a["propuestas"])
    w = _palabras(reto[:96])
    cab = struct.pack(
        "<12Q", MAGIA_RECIBO, 1, a["n"],
        len(a["propuestas"]), *a["acc"], a["token"],
        w[8], w[9], w[10], w[11])
    cuerpo = cab + b"".join(struct.pack("<7Q", *x)
                            for x in post)
    cuerpo += struct.pack("<Q", hf._fnv_bytes(cuerpo))
    n, _e, d = lee_llave_idp()
    return cuerpo + _firma_bloque(cuerpo, n, d)


def valida_recibo(datos, n_idp=None):
    if n_idp is None:
        n_idp, _e = lee_publica_idp()
    if len(datos) < 96 + 264:
        return None
    w = _palabras(datos[:96])
    if w[0] != MAGIA_RECIBO or w[1] != 1:
        return None
    if w[2] > N_MAX or w[3] > w[2]:
        return None
    if len(datos) != 96 + 56 * w[3] + 264:
        return None
    cuerpo = datos[:-256]
    if struct.unpack_from("<Q", cuerpo,
                          len(cuerpo) - 8)[0] != \
            hf._fnv_bytes(cuerpo[:-8]):
        return None
    if not _verifica_bloque(cuerpo, datos[-256:], n_idp):
        return None
    post = [_palabras(datos[96 + 56 * i:
                            152 + 56 * i])
            for i in range(w[3])]
    return {"n": w[2], "propuestas": w[3],
            "acc": list(w[4:7]), "token": w[7],
            "nonce_lo": w[8], "nonce_hi": w[9],
            "emitida": w[10], "expira": w[11],
            "post": post}


def valida_estado(datos, n_idp=None):
    if n_idp is None:
        n_idp, _e = lee_publica_idp()
    if len(datos) < 128 + 264:
        return None
    w = _palabras(datos[:128])
    if w[0] != MAGIA_ESTADO or w[1] != 1:
        return None
    n, estado = w[2], w[3]
    if n > N_MAX or estado > 3:
        return None
    pend = 96 + 32 * w[9] if estado in (1, 2) else 0
    if len(datos) != 128 + 64 * n + pend + 264:
        return None
    cuerpo = datos[:-256]
    if struct.unpack_from("<Q", cuerpo,
                          len(cuerpo) - 8)[0] != \
            hf._fnv_bytes(cuerpo[:-8]):
        return None
    if not _verifica_bloque(cuerpo, datos[-256:], n_idp):
        return None
    usuarios = [_palabras(datos[128 + 64 * i:
                                192 + 64 * i])
                for i in range(n)]
    reto = datos[128 + 64 * n:
                 128 + 64 * n + pend] if pend else b""
    return {"n": n, "pendiente_estado": estado,
            "nonce_lo": w[4], "nonce_hi": w[5],
            "emitida": w[6], "expira": w[7],
            "token": w[8], "propuestas": w[9],
            "acc": list(w[10:13]), "secuencia": w[13],
            "fnv_reto": w[14], "auth_ultimo": w[15],
            "usuarios": usuarios,
            "reto": reto}


def audiencia_idp(n_idp=None):
    if n_idp is None:
        n_idp, _e = lee_publica_idp()
    return hf._fnv_bytes(n_idp.to_bytes(256, "big"))


def cuerpo_auth(op, contador, emitida, token=0,
                cont_len=0, n_idp=None):
    return struct.pack(
        "<12Q", MAGIA_AUTH, 1, op, 1, contador,
        emitida, emitida + VENTANA_AUTH,
        audiencia_idp(n_idp), token, cont_len, 0, 0)


def firma_auth(op, contador, emitida, n_cli, d_cli,
               token=0, cont_len=0, n_idp=None):
    cuerpo = cuerpo_auth(op, contador, emitida,
                         token, cont_len, n_idp)
    return cuerpo + _firma_bloque(cuerpo, n_cli, d_cli)


def valida_auth(datos, op, cont_len, token,
                auth_ultimo, ahora, n_cli=None,
                n_idp=None):
    if n_cli is None:
        n_cli, _e = lee_publica_cliente()
    if len(datos) != AUTH_TOTAL:
        return None
    w = _palabras(datos[:AUTH_CUERPO])
    if w[0] != MAGIA_AUTH or w[1] != 1 or w[2] != op:
        return None
    if w[3] != 1 or w[4] <= auth_ultimo:
        return None
    if w[6] - w[5] != VENTANA_AUTH:
        return None
    if not (w[5] <= ahora <= w[6]):
        return None
    if w[7] != audiencia_idp(n_idp):
        return None
    if w[8] != token or w[9] != cont_len:
        return None
    if w[10] != 0 or w[11] != 0:
        return None
    if not _verifica_bloque(datos[:AUTH_CUERPO],
                            datos[AUTH_CUERPO:], n_cli):
        return None
    return {"contador": w[4], "emitida": w[5],
            "expira": w[6]}


def peticion(op, contenido=b"", aprobacion=b"",
             revocacion=b"", auth=b""):
    cab = struct.pack("<8Q", MAGIA_REQ, 1, op,
                      len(contenido), len(aprobacion),
                      len(revocacion), len(auth), 0)
    return (cab + contenido + aprobacion
            + revocacion + auth)


def respuesta(datos):
    assert len(datos) >= 96
    w = _palabras(datos[:96])
    assert w[0] == MAGIA_RESP and w[1] == 1
    assert len(datos) == 96 + w[3]
    return {"codigo": w[2], "payload": datos[96:],
            "ejecutadas": w[4], "n": w[5],
            "propuestas": w[6], "token": w[7],
            "nonce_lo": w[8], "nonce_hi": w[9],
            "emitida": w[10], "expira": w[11]}


def salida_cliente(modo, codigo, regs, ejecutadas,
                   nonce_lo, nonce_hi, emitida,
                   expira, payload_len):
    a = hc.analiza(regs)
    lineas = [modo, codigo, a["n"],
              len(a["propuestas"]), *a["acc"]]
    for x in a["propuestas"]:
        lineas.extend(x)
    lineas.extend([a["token"], ejecutadas, nonce_lo,
                   nonce_hi, emitida, expira,
                   payload_len])
    return lineas


if __name__ == "__main__":
    for nombre, fn in (("idp-local", construye_servidor),
                       ("iam-idp", construye_cliente)):
        prog = fn()
        ruta = os.path.join(ECO, nombre + ".signos")
        with open(ruta, "w") as f:
            f.write(prog.signos() + "\n")
        print(nombre, len(prog.nodes) + 1,
              os.path.getsize(ruta))
