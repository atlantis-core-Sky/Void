#!/usr/bin/env python3
# void v119: benchmark reproducible void contra
# Python y WASM (clang wasm32 + Node).
#
# Tareas equivalentes, misma salida exacta:
#   fib(25) recursivo ingenuo
#   primos: criba hasta 10 millones
#   iam: LCG 64 bits + xor-shift, 10 millones
#   json: arreglo de 50000 objetos
#         {id, riesgo, activo}, parsear y agregar
#         cuenta / suma id activo&riesgo>80 /
#         suma riesgo. Python usa json de la
#         biblioteca estandar (parser general);
#         void y WASM usan el mismo escaner de
#         subconjunto (bench/json.signos y
#         bench/tareas.c). Serializar JSON se mide
#         solo en Python, como referencia: void y
#         WASM no serializan en este benchmark.
#
# Metodologia y asimetrias declaradas:
#   void: proceso entero por corrida (exec +
#     trabajo + imprimir), mediana. Incluye el
#     costo de lanzar el proceso; se mide aparte
#     la linea base de lanzar /bin/true.
#   Python: funcion en proceso caliente, sin
#     arranque del interprete.
#   WASM: export en proceso Node caliente, sin
#     arranque de Node ni compilacion del modulo;
#     instantiate se reporta aparte.
# Es decir: la comparacion carga contra void el
# exec y regala el arranque a Python/WASM. Aun
# asi es la foto honesta de "correr la tarea".
# Uso: python3 bench/corre_bench.py [--rapido]
#      [--sin-escribir]
# Escribe bench/RESULTADOS.json y .md salvo
# --sin-escribir; siempre imprime el JSON.
# Sin emojis.
import argparse, json, os, platform, shutil
import statistics, subprocess, sys, tempfile, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
BENCH = os.path.join(RAIZ, "bench")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, BENCH)
import tareas


def mediana(xs):
    return statistics.median(xs)


def mide_proceso(comando, reps):
    tiempos = []
    salida = None
    for _ in range(reps):
        t0 = time.perf_counter()
        r = subprocess.run(comando, capture_output=True,
                           text=True, timeout=600)
        tiempos.append((time.perf_counter() - t0)
                       * 1000)
        assert r.returncode == 0, (comando, r.stdout,
                                   r.stderr)
        salida = [int(x) for x in r.stdout.split()]
    return {"salida": salida,
            "mediana_ms": mediana(tiempos),
            "min_ms": min(tiempos), "reps": reps}


def mide_funcion(fn, reps):
    tiempos = []
    salida = None
    for _ in range(reps):
        t0 = time.perf_counter()
        salida = fn()
        tiempos.append((time.perf_counter() - t0)
                       * 1000)
    if isinstance(salida, int):
        salida = [salida]
    elif isinstance(salida, tuple):
        salida = list(salida)
    return {"salida": salida,
            "mediana_ms": mediana(tiempos),
            "min_ms": min(tiempos), "reps": reps}


def version(comando):
    r = subprocess.run(comando, capture_output=True,
                       text=True, timeout=60)
    texto = (r.stdout or r.stderr).strip().splitlines()
    return texto[0] if texto else "?"


def cpu():
    try:
        for linea in open("/proc/cpuinfo"):
            if linea.startswith("model name"):
                return linea.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "?"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rapido", action="store_true")
    ap.add_argument("--sin-escribir",
                    action="store_true")
    args = ap.parse_args()
    if args.rapido:
        reps = {"fib": (11, 11, 51), "primos": (5, 3, 5),
                "iam": (5, 1, 5), "json": (5, 5, 25)}
    else:
        reps = {"fib": (21, 21, 101),
                "primos": (11, 5, 11),
                "iam": (11, 3, 11),
                "json": (11, 11, 51)}
    clang = shutil.which("clang")
    node = shutil.which("node")
    assert clang, "falta clang pa' WASM"
    assert node, "falta node pa' WASM"

    documento = tareas.documento_json()
    datos = tareas.registros()
    with tempfile.TemporaryDirectory() as tmp:
        ruta_json = os.path.join(tmp, "doc.json")
        with open(ruta_json, "w") as f:
            f.write(documento)
        # WASM: compilar tareas.c con clang -O2.
        ruta_wasm = os.path.join(tmp, "tareas.wasm")
        t0 = time.perf_counter()
        subprocess.run(
            [clang, "--target=wasm32", "-O2",
             "-nostdlib", "-Wl,--no-entry",
             "-Wl,--export=fib", "-Wl,--export=primos",
             "-Wl,--export=iam",
             "-Wl,--export=json_scan",
             "-Wl,--export=buf_ptr",
             "-Wl,--export=out_ptr",
             "-Wl,--export-memory",
             os.path.join(BENCH, "tareas.c"),
             "-o", ruta_wasm],
            check=True, capture_output=True, text=True,
            timeout=300)
        compila_wasm_ms = (time.perf_counter() - t0) * 1000
        bytes_wasm = os.path.getsize(ruta_wasm)
        r = subprocess.run(
            [node, os.path.join(BENCH, "corre_wasm.js"),
             ruta_wasm, ruta_json,
             str(reps["fib"][2]), str(reps["primos"][2]),
             str(reps["iam"][2]), str(reps["json"][2])],
            capture_output=True, text=True, timeout=600)
        assert r.returncode == 0, (r.stdout, r.stderr)
        wasm = json.loads(r.stdout)

        void = {
            "fib": mide_proceso(
                [os.path.join(EJ, "fib")],
                reps["fib"][0]),
            "primos": mide_proceso(
                [os.path.join(EJ, "primos")],
                reps["primos"][0]),
            "iam": mide_proceso(
                [os.path.join(EJ, "iam-general")],
                reps["iam"][0]),
            "json": mide_proceso(
                [os.path.join(BENCH, "json"), ruta_json],
                reps["json"][0]),
        }
    base = mide_proceso(["/bin/true"], 21)
    python = {
        "fib": mide_funcion(tareas.fib, reps["fib"][1]),
        "primos": mide_funcion(tareas.primos,
                               reps["primos"][1]),
        "iam": mide_funcion(tareas.iam, reps["iam"][1]),
        "json": mide_funcion(
            lambda: tareas.agrega_json(documento),
            reps["json"][1]),
    }
    serializa = mide_funcion(
        lambda: len(tareas.serializa_json(datos)),
        reps["json"][1])

    tareas_out = {}
    for nombre in ("fib", "primos", "iam", "json"):
        salidas = {tuple(void[nombre]["salida"]),
                   tuple(python[nombre]["salida"]),
                   tuple(wasm[nombre]["salida"])}
        assert len(salidas) == 1, (nombre, salidas)
        tareas_out[nombre] = {
            "salida": void[nombre]["salida"],
            "void_proceso_ms":
                void[nombre]["mediana_ms"],
            "void_min_ms": void[nombre]["min_ms"],
            "python_en_proceso_ms":
                python[nombre]["mediana_ms"],
            "python_min_ms": python[nombre]["min_ms"],
            "wasm_en_proceso_ms":
                wasm[nombre]["mediana_ms"],
            "wasm_min_ms": wasm[nombre]["min_ms"],
            "reps_void_python_wasm": list(reps[nombre]),
            "python_sobre_void":
                python[nombre]["mediana_ms"]
                / void[nombre]["mediana_ms"],
            "wasm_sobre_void":
                wasm[nombre]["mediana_ms"]
                / void[nombre]["mediana_ms"],
        }
    resultado = {
        "version": "v119",
        "fecha": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "maquina": {
            "cpu": cpu(),
            "sistema": platform.platform(),
            "python": sys.version.split()[0],
            "node": version([node, "--version"]),
            "clang": version([clang, "--version"]),
        },
        "metodologia": (
            "void proceso entero (exec+trabajo+"
            "imprimir); Python y WASM en proceso "
            "caliente sin arranque; mediana de reps; "
            "salidas exactas iguales en las tres"),
        "linea_base_exec_true_ms": base["mediana_ms"],
        "wasm": {
            "bytes_modulo": bytes_wasm,
            "compila_clang_o2_ms": compila_wasm_ms,
            "instantiate_ms": wasm["instantiate_ms"],
        },
        "json_documento": {
            "registros": tareas.N_JSON,
            "bytes_json": len(documento.encode()),
            "bytes_binario_empaquetado_16b":
                tareas.N_JSON * 16,
            "serializa_python_ms":
                serializa["mediana_ms"],
            "serializa_python_bytes":
                serializa["salida"][0],
        },
        "tareas": tareas_out,
        "limites": [
            "Python json es parser general en C; "
            "void/WASM escanean el subconjunto "
            "id/riesgo/activo",
            "void carga exec por corrida; Python y "
            "WASM no cargan arranque",
            "serializar JSON solo se mide en Python",
            "una maquina, sin fijar CPU ni aislar "
            "ruido; medianas, no promesas",
            "WASM es C compilado con clang -O2, no "
            "void compilado a WASM (no existe ese "
            "backend)",
        ],
    }
    if not args.sin_escribir:
        with open(os.path.join(BENCH, "RESULTADOS.json"),
                  "w") as f:
            json.dump(resultado, f, indent=2,
                      ensure_ascii=False)
            f.write("\n")
        with open(os.path.join(BENCH, "RESULTADOS.md"),
                  "w") as f:
            f.write(a_markdown(resultado))
    print(json.dumps(resultado, indent=2,
                     ensure_ascii=False))
    return 0


def a_markdown(r):
    lineas = [
        "# void v119 — resultados del benchmark",
        "",
        f"Fecha: {r['fecha']}. CPU: "
        f"{r['maquina']['cpu']}. Python "
        f"{r['maquina']['python']}, Node "
        f"{r['maquina']['node']}, "
        f"{r['maquina']['clang']}.",
        "",
        "Metodologia: " + r["metodologia"] + ".",
        f"Linea base lanzar /bin/true: "
        f"{r['linea_base_exec_true_ms']:.3f} ms "
        "mediana (ese costo va dentro de void).",
        "",
        "| tarea | salida | void proceso ms | "
        "Python en proceso ms | WASM en proceso ms "
        "| Python/void | WASM/void |",
        "|---|---|---|---|---|---|---|",
    ]
    for nombre, t in r["tareas"].items():
        salida = " ".join(str(x) for x in t["salida"])
        lineas.append(
            f"| {nombre} | {salida} | "
            f"{t['void_proceso_ms']:.3f} | "
            f"{t['python_en_proceso_ms']:.3f} | "
            f"{t['wasm_en_proceso_ms']:.3f} | "
            f"{t['python_sobre_void']:.2f}x | "
            f"{t['wasm_sobre_void']:.2f}x |")
    j = r["json_documento"]
    lineas += [
        "",
        f"JSON: {j['registros']} registros, "
        f"{j['bytes_json']} B de texto contra "
        f"{j['bytes_binario_empaquetado_16b']} B "
        "empaquetados a 16 B/registro "
        f"({j['bytes_json'] / j['bytes_binario_empaquetado_16b']:.2f}x). "
        f"Serializar en Python: "
        f"{j['serializa_python_ms']:.3f} ms mediana "
        f"({j['serializa_python_bytes']} B); void y "
        "WASM no serializan en este benchmark.",
        f"WASM: modulo {r['wasm']['bytes_modulo']} B, "
        f"clang -O2 compila en "
        f"{r['wasm']['compila_clang_o2_ms']:.1f} ms, "
        f"instantiate {r['wasm']['instantiate_ms']:.3f} "
        "ms; ninguno de los dos va en la tabla.",
        "",
        "Limites:",
        "",
    ]
    lineas += [f"- {x}." for x in r["limites"]]
    lineas.append("")
    return "\n".join(lineas)


if __name__ == "__main__":
    sys.exit(main())
