#!/usr/bin/env python3
# void v195 sin caracteristicas nuevas:
# conformidad/autoria/memoria/red,
# familia sockaddr socket() BPF, servicio
# ARM64 bundle cruzado, hardlink -18,
# familia clave allowlist auditor v192.
# Autoria 50 tareas/83 errores. Signos
# 27195348 B total: 27142962 B en 168
# programas + 52386 B en 30 fragmentos.
# Matriz 76 filas PASS 10 PARTIAL 56
# FAIL 8 UNVERIFIED 1 NOT APPLICABLE 1.
# C64 solo medido en v195_medida.
# C08..C13 no_cumple, listo_para_1_0
# falso. Spec 0.148-rc1 con errata
# hashes src/voidc.py e ia/void_ia.py,
# candidata 0.195-rc1. Limites: ARM sin
# hardware, hardlink legitimo -18,
# puntero sockaddr no inspeccionado, memoria
# cruda contenida por sandbox, benchmark
# LLM UNVERIFIED.
# Sin emojis.
import json
import os
import subprocess
import sys
import tempfile
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
PUBLICO = sys.argv[1:] == ["--publico"]
assert not sys.argv[1:] or PUBLICO, sys.argv


def corre(cmd, timeout=1800):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if cmd and cmd[0] == sys.executable:
        cmd = [cmd[0], "-B"] + cmd[1:]
    return subprocess.run(
        cmd, cwd=RAIZ, capture_output=True,
        text=True, timeout=timeout, env=env)


# Matriz definitiva y vetos.
r = corre([sys.executable,
           "auditoria/matriz_definitiva.py"],
          timeout=120)
assert r.returncode == 0, r.stdout + r.stderr
matriz = json.loads(r.stdout)
assert matriz["ok"] and matriz["version"] == 195
assert matriz["filas"] == 76
assert matriz["conteo"] == {
    "FAIL": 8, "NOT APPLICABLE": 1,
    "UNVERIFIED": 1, "PASS": 10, "PARTIAL": 56}
assert matriz["listo_para_1_0"] is False
print("matriz definitiva v195: 76 filas "
      "PASS 10 PARTIAL 56 FAIL 8 "
      "UNVERIFIED 1 NOT APPLICABLE 1")

# Benchmark LLM: protocolo/scorer si existen;
# sin corridas externas no se afirma resultado.
ruta_bench = os.path.join(
    RAIZ, "bench", "llm", "scorer.py")
if os.path.isfile(ruta_bench):
    r = corre([sys.executable, ruta_bench,
               "--help"], timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    print("benchmark LLM: protocolo/scorer "
          "presente, X07 UNVERIFIED sin "
          "corridas de modelos externos")
else:
    print("benchmark LLM: ausente, X07 "
          "UNVERIFIED declarado")

# Catalogo contra signos en disco.
sys.path.insert(0, os.path.join(RAIZ, "eco"))
import hace_eco  # noqa: E402
catalogo = hace_eco.cuenta_catalogo() \
    if hasattr(hace_eco, "cuenta_catalogo") \
    else None
if catalogo is not None:
    print("catalogo:", catalogo)
else:
    texto = open(os.path.join(
        RAIZ, "eco", "catalogo.eco"),
        encoding="utf-8").read()
    assert "168" in texto or texto.count("\n") > 100
    print("catalogo eco presente; cuenta "
          "exacta la cruza audita/valida")

# Valida completa o publica segun modo.
cmd = [sys.executable, "confianza/valida.py"]
if PUBLICO:
    cmd.append("--publico")
r = corre(cmd, timeout=3600)
assert r.returncode == 0, (r.stdout[-3000:]
                           + r.stderr[-3000:])
valida = json.loads(r.stdout)
assert valida["ok"] and valida["version"] == 195
assert valida["matriz_definitiva"]["cumple_c50"]
assert valida["integracion_hast_bloqueos"]["cumple_c51"]
assert valida["integracion_v183"]["cumple_c52"]
assert valida["residuales_v184"]["cumple_c53"]
assert valida["v187_medida"]["cumple_c56"]
assert valida["v188_medida"]["cumple_c57"]
assert valida["v189_medida"]["cumple_c58"]
assert valida["v190_medida"]["cumple_c59"]
assert valida["v191_medida"]["cumple_c60"]
assert valida["v194_medida"]["cumple_c63"]
assert valida["v195_medida"]["cumple_c64"]
assert valida["v186_medida"]["clave_grafo"]
print("valida v195 ok, matriz_definitiva "
      "cumple C50 solo medido")

# Audita sin re-correr valida: criterios C50 y
# bloqueos honestos.
r = corre([sys.executable, "auditoria/audita.py",
           "--sin-valida"],
          timeout=600)
assert r.returncode == 0, r.stdout + r.stderr
audita = json.loads(r.stdout)
assert audita["ok_prep"]
assert audita["version"] == 195
assert audita["listo_para_1_0"] is False
estados = {c["id"]: c["estado"]
           for c in audita["criterios_1_0"]}
assert estados["C50"] == "no_verificado_aqui"
assert estados["C51"] == "no_verificado_aqui"
assert estados["C53"] == "no_verificado_aqui"
assert estados["C54"] == "no_verificado_aqui"
assert estados["C55"] == "no_verificado_aqui"
assert estados["C56"] == "no_verificado_aqui"
assert estados["C57"] == "no_verificado_aqui"
assert estados["C58"] == "no_verificado_aqui"
assert estados["C59"] == "no_verificado_aqui"
assert estados["C60"] == "no_verificado_aqui"
assert estados["C62"] == "no_verificado_aqui"
assert estados["C64"] == "no_verificado_aqui"
assert all(estados[c] == "no_cumple"
           for c in ("C08", "C09", "C10",
                     "C11", "C12", "C13"))
print("audita v195 ok_prep, C08..C13 "
      "no_cumple, listo_para_1_0 falso")
# Regresion GPT v186: verificar no debe
# crear __pycache__/*.pyc en el arbol
# extraido (valida lo rechaza fail-closed).
sucios = []
for carpeta, dirs, archivos in os.walk(RAIZ):
    if "__pycache__" in dirs:
        sucios.append(os.path.relpath(
            os.path.join(carpeta, "__pycache__"),
            RAIZ))
    sucios += [os.path.relpath(
        os.path.join(carpeta, a), RAIZ)
        for a in archivos
        if a.endswith((".pyc", ".pyo"))]
assert not sucios, f"bytecode creado: {sucios}"
r = corre([sys.executable,
           "auditoria/corpus_adversarial.py"],
          timeout=600)
assert r.returncode == 0, r.stdout + r.stderr
print("corpus adversarial permanente ok: "
      + r.stdout.strip())
print("sin __pycache__ tras verificar")
print("VERIFICACION v195 OK")
