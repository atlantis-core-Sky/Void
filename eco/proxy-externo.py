#!/usr/bin/env python3
# void v130 proxy TCP passthrough del entorno
# de prueba: escucha en la IP no-loopback
# 198.19.0.2:18460 y reenvia bytes crudos a
# eco/idp-tls en 127.0.0.1:18447 sin descifrar
# TLS (no tiene claves TLS ni del IdP, no ve
# el protocolo VOID-IDQ/VOID-IDP). El servidor
# sigue loopback detras del proxy; esto no es
# un proveedor IAM real (Entra/Okta/Keycloak
# siguen pendientes, sin credenciales no se
# fingen). Sirve pa probar que el cliente
# eco/iam-idp-tls-externo conecta de verdad a
# una IP no-loopback con destino clavado en
# la llave EXTERNA id 130, pin SPKI/modulo y
# revocacion fail-closed, con el TLS 1.3 de
# extremo a extremo entre cliente y servidor.
# En esta maquina el gateway intercepta
# connect TCP no-loopback incluso a la
# propia IP, asi que verifica_v130/valida
# entregan el flujo a 127.0.0.2 con shim
# ptrace de prueba y prueban la escucha en
# 198.19.0.2 aparte; sin intercept, este
# proxy en la IP externa recibe directo.
# Uso: proxy-externo.py [conexiones]
# [ip_escucha] [puerto_escucha] [ip_destino]
# [puerto_destino]; por defecto 7 conexiones
# 198.19.0.2:18460 -> 127.0.0.1:18447. Imprime
# "escucha IP:PUERTO -> IP:PUERTO" al escuchar
# y al salir una linea por conexion con el par
# remoto y bytes en cada sentido, mas resumen
# JSON final. Solo biblioteca estandar.
# Sin emojis.
import json, socket, sys, threading

CONEXIONES = int(sys.argv[1]) if len(sys.argv) > 1 \
    else 7
IP_ESCUCHA = sys.argv[2] if len(sys.argv) > 2 \
    else "198.19.0.2"
PUERTO_ESCUCHA = int(sys.argv[3]) \
    if len(sys.argv) > 3 else 18460
IP_DESTINO = sys.argv[4] if len(sys.argv) > 4 \
    else "127.0.0.1"
PUERTO_DESTINO = int(sys.argv[5]) \
    if len(sys.argv) > 5 else 18447


def bombea(origen, destino, cuenta, clave):
    try:
        while True:
            datos = origen.recv(65536)
            if not datos:
                break
            cuenta[clave] += len(datos)
            destino.sendall(datos)
    except OSError:
        pass
    finally:
        try:
            destino.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def atiende(cliente, par, registro):
    cuenta = {"cliente_a_servidor": 0,
              "servidor_a_cliente": 0}
    try:
        servidor = socket.create_connection(
            (IP_DESTINO, PUERTO_DESTINO), timeout=30)
    except OSError as e:
        registro.append({
            "remoto": f"{par[0]}:{par[1]}",
            "error_destino": str(e), **cuenta})
        cliente.close()
        return
    hilos = [
        threading.Thread(
            target=bombea,
            args=(cliente, servidor, cuenta,
                  "cliente_a_servidor"),
            daemon=True),
        threading.Thread(
            target=bombea,
            args=(servidor, cliente, cuenta,
                  "servidor_a_cliente"),
            daemon=True),
    ]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join(timeout=120)
    for s in (cliente, servidor):
        try:
            s.close()
        except OSError:
            pass
    registro.append({
        "remoto": f"{par[0]}:{par[1]}",
        "local": f"{IP_ESCUCHA}:{PUERTO_ESCUCHA}",
        "destino": f"{IP_DESTINO}:{PUERTO_DESTINO}",
        **cuenta})


def main():
    escucha = socket.socket()
    escucha.setsockopt(socket.SOL_SOCKET,
                       socket.SO_REUSEADDR, 1)
    escucha.bind((IP_ESCUCHA, PUERTO_ESCUCHA))
    escucha.listen(16)
    print(f"escucha {IP_ESCUCHA}:{PUERTO_ESCUCHA} "
          f"-> {IP_DESTINO}:{PUERTO_DESTINO}",
          flush=True)
    registro = []
    hilos = []
    for _ in range(CONEXIONES):
        cliente, par = escucha.accept()
        h = threading.Thread(
            target=atiende,
            args=(cliente, par, registro),
            daemon=True)
        h.start()
        hilos.append(h)
    for h in hilos:
        h.join(timeout=180)
    escucha.close()
    print(json.dumps({
        "escucha": f"{IP_ESCUCHA}:{PUERTO_ESCUCHA}",
        "destino": f"{IP_DESTINO}:{PUERTO_DESTINO}",
        "conexiones": registro,
    }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
