#!/usr/bin/env python3
# void v119: tareas Python equivalentes del
# benchmark. Mismos algoritmos y salidas que los
# programas void y que bench/tareas.c (WASM):
# fib recursivo ingenuo, criba de primos con
# bytearray, IAM LCG de 64 bits con xor-shift y
# JSON con la biblioteca estandar (parser general
# en C, no el subconjunto de void/WASM: esa
# asimetria se declara en el recibo).
# Sin emojis.
import json, math

MASCARA64 = (1 << 64) - 1
N_JSON = 50000


def fib(n=25):
    if n < 2:
        return n
    return fib(n - 1) + fib(n - 2)


def primos(n=10_000_000):
    criba = bytearray(b"\x01") * n
    criba[0:2] = b"\x00\x00"
    for i in range(2, math.isqrt(n) + 1):
        if criba[i]:
            paso = ((n - 1 - i * i) // i) + 1
            criba[i * i:n:i] = b"\x00" * paso
    return sum(criba)


def iam(n=10_000_000):
    # Mismo estado que ejemplos/iam-general.signos:
    # x = x*A + C (mod 2^64); x ^= x >> 33;
    # cuenta si x % 101 >= 81, suma el indice.
    x = 88172645463325252
    cuenta = 0
    suma = 0
    for i in range(n):
        x = (x * 6364136223846793005
             + 1442695040888963407) & MASCARA64
        x ^= x >> 33
        if x % 101 >= 81:
            cuenta += 1
            suma += i
    return cuenta, suma


def registros(n=N_JSON):
    return [{"id": i, "riesgo": (i * 37 + 11) % 101,
             "activo": i % 3 != 0}
            for i in range(n)]


def documento_json(n=N_JSON):
    return json.dumps(registros(n),
                      separators=(",", ":"))


def agrega_json(texto):
    datos = json.loads(texto)
    cuenta = len(datos)
    filtrada = sum(r.get("id", 0) for r in datos
                   if r.get("activo")
                   and r.get("riesgo", 0) > 80)
    suma_riesgo = sum(r.get("riesgo", 0)
                      for r in datos)
    return cuenta, filtrada, suma_riesgo


def serializa_json(datos):
    return json.dumps(datos, separators=(",", ":"))
