#!/usr/bin/env python3
# Ecosistema void v29 registro remoto local firmado
# + v30 servidor de registro paralelo con pool en signos.
#
# Servidor en signos: lee config (argv[1], llave disco.leer)
#   VOID-REGISTRO1 / clientes / ruta-paquete
# abre el paquete firmado por nombre confinado al cwd con
# llave archivo.leer, lo carga entero en arena, escucha en
# puerto efimero solo 127.0.0.1 con llave red, imprime el
# puerto y sirve el paquete exacto a N clientes en
# secuencia. Imprime clientes servidos y bytes totales.
# v30: registro-servidor-par lee clientes/obreros/ruta,
# lanza W obreros una sola vez con llave hilo y todos
# aceptan sobre el mismo puerto reclamando clientes con
# ticket atomico; un cliente lento no bloquea a los demas.
# Imprime servidos, bytes, cortados, maximo simultaneo y
# obreros lanzados.
# Cliente en signos: hace_firma.construye(remoto=True)
# descarga, fija el modulo RSA esperado en el grafo,
# verifica SHA-256 + Montgomery en void y solo tras valido
# escribe paquete y manifiesto. Sin llaves no compila.
# Solo autoria: compilar corre signos -> grafo ->
# voidc-auto -> ELF. Sin emojis en codigo.
import os, sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_firma
from hace_firma import (P, CFG, CFGLEN, PUERTO, SAL_PQ, FD_REM,
                        RECIBIDO, ESPERADO, ESCRITO, BASE, TOTAL,
                        MLEN, POS, T1, BUF_REM_B, ARENA_REM_TAM,
                        MAX_MANIFIESTO, BYTES_RSA,
                        _cfg_copia, _cfg_salta_linea, _cfg_decimal,
                        _cfg_ruta)

# Slots propios del servidor en la zona extra de arena.
CLIENTES = 2511
SERVIDOS = 2512
BYTES_SERVIDOS = 2513
ESCUCHA_FD = 2514
OBREROS = 2515
TICKET = 2516
ACTIVOS = 2517
MAXIMO = 2518
CORTADOS = 2519
I_MAIN = 2520
ASAS_B = 2600 * 8       # asas de obreros, maximo 64


def _error_si_neg(p, etiqueta_ok):
    p.const(7, 0).n("CMP", 1, 7).salto("JGE", etiqueta_ok)
    return p.n("MOV", 4, 1).jmp("remoto_error")


def _inicio_servidor(p, paralelo):
    p.const(7, ARENA_REM_TAM).n("ALLOC", 0, 7)
    p.const(6, 0)
    p.pon(MLEN, 0)
    p.n("READFILE", 1, 2).st(1, CFG).st(2, CFGLEN)
    _cfg_copia(p)
    p.pon(POS, 0)
    _cfg_salta_linea(p)
    _cfg_decimal(p, CLIENTES, 100000)
    if paralelo:
        _cfg_decimal(p, OBREROS, 64)
    _cfg_ruta(p, SAL_PQ)
    # Carga el paquete firmado por nombre, confinado al cwd.
    p.ld(4, SAL_PQ).archivo_abre_leer(1, 4)
    _error_si_neg(p, "srv_abierto")
    p.etiqueta("srv_abierto").st(1, FD_REM)
    p.ld(4, FD_REM).archivo_tamano(1, 4)
    _error_si_neg(p, "srv_tamano")
    p.etiqueta("srv_tamano").st(1, TOTAL)
    p.ld(1, TOTAL).const(7, 16 + 1 + 2 * BYTES_RSA)
    p.n("CMP", 1, 7).salto("JB", "invalido")
    p.ld(1, TOTAL)
    p.const(7, 16 + MAX_MANIFIESTO + 2 * BYTES_RSA + 1)
    p.n("CMP", 1, 7).salto("JAE", "invalido")
    p.n("MOV", 1, 0).const(7, BUF_REM_B).n("ADD", 1, 7)
    p.st(1, BASE)
    p.pon(RECIBIDO, 0)
    p.etiqueta("srv_carga")
    p.ld(1, RECIBIDO).ld(2, TOTAL).n("CMP", 1, 2)
    p.salto("JAE", "srv_cargado")
    p.ld(1, TOTAL).ld(2, RECIBIDO).n("SUB", 1, 2).st(1, T1)
    p.ld(1, T1).const(7, 65537).n("CMP", 1, 7)
    p.salto("JB", "srv_carga_chunk")
    p.pon(T1, 65536).etiqueta("srv_carga_chunk")
    p.ld(4, FD_REM)
    p.ld(5, BASE).ld(2, RECIBIDO).n("ADD", 5, 2)
    p.ld(7, T1).archivo_lee(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JEQ", "invalido")
    _error_si_neg(p, "srv_carga_suma")
    p.etiqueta("srv_carga_suma")
    p.ld(2, RECIBIDO).n("ADD", 2, 1).st(2, RECIBIDO)
    p.jmp("srv_carga")
    p.etiqueta("srv_cargado")
    p.ld(4, FD_REM).archivo_cierra(1, 4)
    _error_si_neg(p, "srv_escucha_ini")
    # Escucha efimero solo localhost e imprime el puerto.
    p.etiqueta("srv_escucha_ini")
    p.const(4, 0).red_escucha(1, 4)
    _error_si_neg(p, "srv_escuchando")
    p.etiqueta("srv_escuchando").st(1, ESCUCHA_FD)
    p.ld(4, ESCUCHA_FD).red_puerto(1, 4).n("PRINT", 1)
    return p


def servidor(llaves=None):
    decl = llaves or ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
                      "LLAVE_RED"]
    p = P(declaraciones=decl)
    _inicio_servidor(p, False)
    p.pon(SERVIDOS, 0).pon(BYTES_SERVIDOS, 0)
    p.etiqueta("srv_cliente")
    p.ld(1, SERVIDOS).ld(2, CLIENTES).n("CMP", 1, 2)
    p.salto("JAE", "srv_fin")
    p.ld(4, ESCUCHA_FD).red_acepta(1, 4)
    _error_si_neg(p, "srv_aceptado")
    p.etiqueta("srv_aceptado").st(1, FD_REM)
    p.pon(ESCRITO, 0)
    p.etiqueta("srv_manda")
    p.ld(1, ESCRITO).ld(2, TOTAL).n("CMP", 1, 2)
    p.salto("JAE", "srv_mandado")
    p.ld(1, TOTAL).ld(2, ESCRITO).n("SUB", 1, 2).st(1, T1)
    p.ld(1, T1).const(7, 65537).n("CMP", 1, 7)
    p.salto("JB", "srv_manda_chunk")
    p.pon(T1, 65536).etiqueta("srv_manda_chunk")
    p.ld(4, FD_REM)
    p.ld(5, BASE).ld(2, ESCRITO).n("ADD", 5, 2)
    p.ld(7, T1).red_escribe(1, 4, 5, 7)
    p.const(7, 0).n("CMP", 1, 7).salto("JEQ", "invalido")
    _error_si_neg(p, "srv_manda_suma")
    p.etiqueta("srv_manda_suma")
    p.ld(2, ESCRITO).n("ADD", 2, 1).st(2, ESCRITO)
    p.jmp("srv_manda")
    p.etiqueta("srv_mandado")
    p.ld(4, FD_REM).red_cierra(1, 4)
    _error_si_neg(p, "srv_servido")
    p.etiqueta("srv_servido")
    p.inc(SERVIDOS)
    p.ld(1, BYTES_SERVIDOS).ld(2, TOTAL).n("ADD", 1, 2)
    p.st(1, BYTES_SERVIDOS)
    p.jmp("srv_cliente")
    p.etiqueta("srv_fin")
    p.ld(4, ESCUCHA_FD).red_cierra(1, 4)
    _error_si_neg(p, "srv_imprime")
    p.etiqueta("srv_imprime")
    p.ld(1, SERVIDOS).n("PRINT", 1)
    p.ld(1, BYTES_SERVIDOS).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    # Config o paquete imposible: salida 9 sin servir nada.
    p.etiqueta("invalido")
    p.const(1, 0).n("PRINT", 1)
    p.const(7, 9).n("EXIT", 7)
    p.etiqueta("remoto_error").n("PRINT", 4)
    p.const(7, 9).n("EXIT", 7)
    return p


def _addr_slot(p, reg, slot):
    # reg = arena + slot*8. Pisa r7; r6 sigue cero.
    return p.n("MOV", reg, 0).const(7, slot * 8).n("ADD", reg, 7)


def servidor_par(llaves=None):
    # Pool de registro en signos: el paquete firmado vive
    # una sola vez en arena compartida de solo lectura y W
    # obreros aceptan en paralelo sobre el mismo listen.
    # Cada cliente se reclama con fetch-add antes de
    # aceptar: exactamente CLIENTES reclamos utiles, ni uno
    # mas. Sin llave hilo/red/archivo no compila.
    decl = llaves or ["LLAVE_DISCO_LEER", "LLAVE_ARCHIVO_LEER",
                      "LLAVE_RED", "LLAVE_HILO"]
    p = P(declaraciones=decl)
    _inicio_servidor(p, True)
    for slot in (SERVIDOS, BYTES_SERVIDOS, CORTADOS, TICKET,
                 ACTIVOS, MAXIMO, I_MAIN):
        p.pon(slot, 0)
    # Lanza W obreros una sola vez; asa=0 reintenta con giro.
    p.etiqueta("par_lanza")
    p.ld(1, I_MAIN).ld(2, OBREROS).n("CMP", 1, 2)
    p.salto("JAE", "par_espera_ini")
    p.etiqueta("par_lanza_intenta").lanza(1, "par_obrero")
    p.n("JNZ", 1, p.lab("par_lanzado"))
    p.const(5, 100000).etiqueta("par_lanza_pausa")
    p.const(7, 1).n("SUB", 5, 7)
    p.n("JNZ", 5, p.lab("par_lanza_pausa"))
    p.jmp("par_lanza_intenta")
    p.etiqueta("par_lanzado").st_arr(1, ASAS_B, I_MAIN)
    p.inc(I_MAIN).jmp("par_lanza")
    # Une obreros: SALIDA trae servidos | cortados<<32.
    p.etiqueta("par_espera_ini").pon(I_MAIN, 0)
    p.etiqueta("par_espera")
    p.ld(1, I_MAIN).ld(2, OBREROS).n("CMP", 1, 2)
    p.salto("JAE", "par_fin")
    p.ld_arr(1, ASAS_B, I_MAIN).espera(1, 1)
    p.n("MOV", 2, 1).const(7, 0xFFFFFFFF).n("AND", 2, 7)
    p.ld(3, SERVIDOS).n("ADD", 3, 2).st(3, SERVIDOS)
    p.n("MOV", 2, 1).const(7, 32).n("SHR", 2, 7)
    p.ld(3, CORTADOS).n("ADD", 3, 2).st(3, CORTADOS)
    p.inc(I_MAIN).jmp("par_espera")
    p.etiqueta("par_fin")
    p.ld(4, ESCUCHA_FD).red_cierra(1, 4)
    _error_si_neg(p, "par_imprime")
    p.etiqueta("par_imprime")
    for slot in (SERVIDOS, BYTES_SERVIDOS, CORTADOS, MAXIMO,
                 OBREROS):
        p.ld(1, slot).n("PRINT", 1)
    p.const(7, 0).n("EXIT", 7)
    p.etiqueta("invalido")
    p.const(1, 0).n("PRINT", 1)
    p.const(7, 9).n("EXIT", 7)
    p.etiqueta("remoto_error").n("PRINT", 4)
    p.const(7, 9).n("EXIT", 7)
    _obrero_par(p)
    return p


def _obrero_par(p):
    # Obrero sin slots propios: r0 arena, r6 cero, r2 conn,
    # r3 escrito/ticket, r5 base del paquete. Pila local:
    # [cortados, servidos] con servidos arriba. Solo slots
    # compartidos de solo lectura o atomicos.
    p.etiqueta("par_obrero")
    p.const(3, 0).n("PUSH", 3).const(3, 0).n("PUSH", 3)
    p.etiqueta("par_reclama")
    _addr_slot(p, 4, TICKET)
    p.const(7, 1).atom_suma(3, 4, 7)       # ticket viejo
    p.ld(1, CLIENTES).n("CMP", 3, 1)
    p.salto("JAE", "par_obrero_fin")
    p.ld(4, ESCUCHA_FD).red_acepta(2, 4)   # conn en r2
    p.const(7, 0).n("CMP", 2, 7)
    p.salto("JL", "par_corte_sin_conn")
    _addr_slot(p, 4, ACTIVOS)
    p.const(7, 1).atom_suma(3, 4, 7)
    p.const(7, 1).n("ADD", 3, 7)          # activos ahora
    _addr_slot(p, 1, MAXIMO)
    p.etiqueta("par_max").n("LOAD64", 4, 1)
    p.n("CMP", 4, 3).salto("JAE", "par_manda_ini")
    p.n("MOV", 7, 4).atom_cas(4, 1, 3)
    p.n("CMP", 4, 7).salto("JNE", "par_max")
    p.etiqueta("par_manda_ini").const(3, 0).ld(5, BASE)
    p.etiqueta("par_manda")
    p.ld(1, TOTAL).n("CMP", 3, 1)
    p.salto("JAE", "par_servido")
    p.n("SUB", 1, 3)                       # quedan
    p.const(7, 65537).n("CMP", 1, 7)
    p.salto("JB", "par_chunk")
    p.const(1, 65536)
    p.etiqueta("par_chunk")
    p.n("MOV", 4, 5).n("ADD", 4, 3)        # buf = base+escrito
    p.n("MOV", 7, 1).red_escribe(1, 2, 4, 7)
    p.const(7, 0).n("CMP", 1, 7)
    p.salto("JEQ", "par_corte_conn")
    p.salto("JL", "par_corte_conn")
    p.n("ADD", 3, 1).jmp("par_manda")
    # Servido: bytes atomicos, cierra, activos--, servidos++.
    p.etiqueta("par_servido")
    _addr_slot(p, 4, BYTES_SERVIDOS).atom_suma(1, 4, 3)
    p.red_cierra(1, 2)
    _addr_slot(p, 4, ACTIVOS)
    p.const(7, -1).atom_suma(1, 4, 7)
    p.n("POP", 3).const(7, 1).n("ADD", 3, 7).n("PUSH", 3)
    p.jmp("par_reclama")
    # Corte con conn: cuenta bytes parciales y cortado++.
    p.etiqueta("par_corte_conn")
    _addr_slot(p, 4, BYTES_SERVIDOS).atom_suma(1, 4, 3)
    p.red_cierra(1, 2)
    _addr_slot(p, 4, ACTIVOS)
    p.const(7, -1).atom_suma(1, 4, 7)
    p.jmp("par_cortado")
    p.etiqueta("par_corte_sin_conn")
    p.etiqueta("par_cortado")
    p.n("POP", 3).n("POP", 4)
    p.const(7, 1).n("ADD", 4, 7)
    p.n("PUSH", 4).n("PUSH", 3)
    p.jmp("par_reclama")
    p.etiqueta("par_obrero_fin")
    p.n("POP", 3).n("POP", 4)
    p.const(7, 32).n("SHL", 4, 7).n("OR", 3, 4)
    return p.salida(3)


def cliente(llaves=None):
    return hace_firma.construye(remoto=True,
                                llaves_remoto=llaves)


if __name__ == "__main__":
    for nombre, prog in (("registro-servidor", servidor()),
                         ("registro-servidor-par", servidor_par()),
                         ("registro-cliente", cliente())):
        with open(os.path.join(ECO, nombre + ".signos"), "w",
                  encoding="utf-8") as f:
            f.write(prog.signos() + "\n")
        print(f"{nombre}.signos: {len(prog.nodes) + 1} nodos, "
              f"{len(prog.signos().encode())} B")
