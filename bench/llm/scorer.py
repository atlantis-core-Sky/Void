#!/usr/bin/env python3
# Scorer del benchmark LLM void vs Python/Rust/Go.
# Solo biblioteca estandar. Sin emojis.
#
# Valida entregas en:
#   entregas/<modelo>/<lenguaje>/<tarea>/intento-<n>/solucion.<ext>
#   entregas/<modelo>/<lenguaje>/<tarea>/solucion.<ext>  (intento 1)
# con manifiesto.json opcional junto a la solucion.
#
# Compila y corre cuando aplica, con timeout, y registra bytes,
# caracteres, tokens aproximados declarados como ceil(bytes/4),
# tokens declarados en el manifiesto, errores y salida.
#
# ADVERTENCIA: esto NO es una caja de arena. Compila y ejecuta
# codigo de las entregas con los permisos de quien lo corre.
# Entregas de modelos no confiables se puntuan solo en una
# maquina desechable o VM sin secretos ni red.
import argparse
import hashlib
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

AQUI = Path(__file__).resolve().parent
LENGUAJES = {
    "void": "solucion.signos",
    "python": "solucion.py",
    "rust": "solucion.rs",
    "go": "solucion.go",
}
TRUNCA = 2000


def sha256_bytes(datos):
    return hashlib.sha256(datos).hexdigest()


def sha256_archivo(ruta):
    try:
        return sha256_bytes(Path(ruta).read_bytes())
    except OSError:
        return None


def trunca(texto, limite=TRUNCA):
    if texto is None:
        return ""
    if len(texto) <= limite:
        return texto
    return texto[:limite] + "\n[truncado]"


def normaliza_salida(texto):
    lineas = [linea.rstrip() for linea in texto.splitlines()]
    while lineas and lineas[-1] == "":
        lineas.pop()
    return lineas


def limites_corrida(timeout_s):
    # Limites de recursos para la corrida, no una frontera de
    # seguridad: sin red ni aislamiento de sistema de archivos.
    def aplica():
        try:
            import resource

            cpu = int(math.ceil(timeout_s)) + 1
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
            resource.setrlimit(
                resource.RLIMIT_FSIZE, (4 * 1024 * 1024,) * 2)
            resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except Exception:
            pass

    return aplica if os.name == "posix" else None


def corre(comando, cwd, timeout_s, env, con_limites=False):
    inicio = time.monotonic()
    try:
        proc = subprocess.run(
            comando,
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_s,
            preexec_fn=limites_corrida(timeout_s) if con_limites else None,
        )
        return {
            "codigo_salida": proc.returncode,
            "stdout": trunca(proc.stdout.decode("utf-8", "replace")),
            "stderr": trunca(proc.stderr.decode("utf-8", "replace")),
            "timeout": False,
            "duracion_ms": round((time.monotonic() - inicio) * 1000, 1),
        }
    except subprocess.TimeoutExpired as e:
        salida = e.stdout or b""
        error = e.stderr or b""
        if isinstance(salida, str):
            salida = salida.encode("utf-8", "replace")
        if isinstance(error, str):
            error = error.encode("utf-8", "replace")
        return {
            "codigo_salida": None,
            "stdout": trunca(salida.decode("utf-8", "replace")),
            "stderr": trunca(error.decode("utf-8", "replace")),
            "timeout": True,
            "duracion_ms": round((time.monotonic() - inicio) * 1000, 1),
        }
    except OSError as e:
        return {
            "codigo_salida": None,
            "stdout": "",
            "stderr": trunca(str(e)),
            "timeout": False,
            "duracion_ms": round((time.monotonic() - inicio) * 1000, 1),
            "error_lanzamiento": str(e),
        }


def version_herramienta(comando):
    ruta = shutil.which(comando[0])
    if not ruta:
        return None
    r = corre(comando, AQUI, 10, dict(os.environ))
    texto = (r["stdout"] or r["stderr"]).strip().splitlines()
    return texto[0] if texto else "presente sin version legible"


def carga_tareas(ruta):
    datos = json.loads(Path(ruta).read_text(encoding="utf-8"))
    tareas = {}
    for t in datos["tareas"]:
        if t["id"] in tareas:
            raise ValueError("tarea duplicada: " + t["id"])
        if not isinstance(t["salida_esperada"], list) or not all(
                isinstance(x, str) for x in t["salida_esperada"]):
            raise ValueError("salida_esperada invalida en " + t["id"])
        tareas[t["id"]] = t
    return datos, tareas


def lee_manifiesto(carpeta, modelo, lenguaje, tarea, intento):
    ruta = carpeta / "manifiesto.json"
    if not ruta.is_file():
        return None, ["sin_manifiesto"]
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return None, ["manifiesto_invalido: " + str(e)]
    if not isinstance(datos, dict):
        return None, ["manifiesto_invalido: no es un objeto"]
    avisos = []
    for clave, esperado in (("modelo", modelo), ("lenguaje", lenguaje),
                            ("tarea", tarea), ("intento", intento)):
        if clave in datos and datos[clave] != esperado:
            avisos.append(
                "manifiesto_%s_no_coincide: %r != %r"
                % (clave, datos[clave], esperado))
    for clave in ("tokens_entrada", "tokens_salida"):
        if clave in datos and not isinstance(datos[clave], (int, float)):
            avisos.append("manifiesto_%s_no_numerico" % clave)
    return datos, avisos


def puntua_intento(modelo, lenguaje, tarea, intento, carpeta,
                   presupuesto, args, voidc):
    nombre = LENGUAJES[lenguaje]
    ruta_sol = carpeta / nombre
    registro = {
        "modelo": modelo,
        "lenguaje": lenguaje,
        "tarea": tarea["id"],
        "intento": intento,
        "estado": None,
        "comparable": True,
        "fuera_de_presupuesto": False,
        "avisos": [],
    }
    manifiesto, avisos = lee_manifiesto(
        carpeta, modelo, lenguaje, tarea["id"], intento)
    registro["avisos"].extend(avisos)
    registro["manifiesto"] = manifiesto
    if manifiesto is None:
        # Funcional si, comparable en tokens no: sin manifiesto no
        # hay tokens reales ni hashes de prompt que auditar.
        registro["comparable"] = False

    if not ruta_sol.is_file():
        registro["estado"] = "sin_entrega"
        registro["error"] = "no existe " + nombre
        return registro

    datos = ruta_sol.read_bytes()
    texto = datos.decode("utf-8", "replace")
    registro["bytes"] = len(datos)
    registro["caracteres"] = len(texto)
    registro["caracteres_no_espacio"] = sum(
        1 for c in texto if not c.isspace())
    registro["lineas"] = len(texto.splitlines())
    # Estimador burdo y declarado: no es el tokenizador de ningun
    # modelo y no compara bien signos contra texto ASCII. El
    # numero que manda es tokens_salida del manifiesto, si existe.
    registro["tokens_aprox_bytes_entre_4"] = math.ceil(len(datos) / 4)
    registro["sha256_solucion"] = sha256_bytes(datos)

    if manifiesto:
        te = manifiesto.get("tokens_entrada")
        ts = manifiesto.get("tokens_salida")
        if isinstance(te, (int, float)) and te > presupuesto[
                "tokens_entrada_max"]:
            registro["fuera_de_presupuesto"] = True
            registro["avisos"].append("tokens_entrada_sobre_el_maximo")
        if isinstance(ts, (int, float)) and ts > presupuesto[
                "tokens_salida_max_por_intento"]:
            registro["fuera_de_presupuesto"] = True
            registro["avisos"].append("tokens_salida_sobre_el_maximo")
    if intento > presupuesto["intentos_max"]:
        registro["fuera_de_presupuesto"] = True
        registro["avisos"].append("intento_sobre_el_maximo")
    if registro["fuera_de_presupuesto"]:
        registro["comparable"] = False

    timeout_comp = args.timeout_compilacion or presupuesto[
        "timeout_compilacion_s"]
    timeout_run = args.timeout_ejecucion or tarea.get(
        "timeout_ejecucion_s", presupuesto["timeout_ejecucion_s"])

    with tempfile.TemporaryDirectory(prefix="bench-llm-") as tmp:
        trabajo = Path(tmp)
        destino = trabajo / nombre
        destino.write_bytes(datos)
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(trabajo),
            "TMPDIR": str(trabajo),
            "PYTHONDONTWRITEBYTECODE": "1",
            "GO111MODULE": "off",
            "GOPATH": str(trabajo / "gopath"),
            "GOCACHE": str(trabajo / "gocache"),
        }
        prog = trabajo / "prog"
        if lenguaje == "python":
            if not shutil.which("python3"):
                registro["estado"] = "herramienta_ausente"
                registro["error"] = "python3 no esta en PATH"
                return registro
            comp = corre(
                ["python3", "-m", "py_compile", nombre],
                trabajo, timeout_comp, env)
            comando_run = ["python3", nombre]
        elif lenguaje == "rust":
            if not shutil.which("rustc"):
                registro["estado"] = "herramienta_ausente"
                registro["error"] = "rustc no esta en PATH"
                return registro
            comp = corre(
                ["rustc", "-O", "--edition=2021", nombre, "-o", "prog"],
                trabajo, timeout_comp, env)
            comando_run = [str(prog)]
        elif lenguaje == "go":
            if not shutil.which("go"):
                registro["estado"] = "herramienta_ausente"
                registro["error"] = "go no esta en PATH"
                return registro
            comp = corre(
                ["go", "build", "-o", "prog", nombre],
                trabajo, timeout_comp, env)
            comando_run = [str(prog)]
        else:  # void
            if not voidc or not Path(voidc).is_file():
                registro["estado"] = "herramienta_ausente"
                registro["error"] = "voidc no encontrado: %s" % voidc
                return registro
            comp = corre(
                ["python3", str(voidc), nombre, "-o", "prog"],
                trabajo, timeout_comp, env)
            comando_run = [str(prog)]

        registro["compilacion"] = comp
        if comp["timeout"]:
            registro["estado"] = "timeout_compilacion"
            return registro
        if comp["codigo_salida"] != 0:
            registro["estado"] = "error_compilacion"
            return registro

        corrida = corre(comando_run, trabajo, timeout_run, env,
                        con_limites=True)
        registro["ejecucion"] = corrida
        if corrida["timeout"]:
            registro["estado"] = "timeout_ejecucion"
            return registro
        if corrida["codigo_salida"] != 0:
            registro["estado"] = "error_ejecucion"
            return registro
        obtenida = normaliza_salida(corrida["stdout"])
        registro["salida_obtenida"] = obtenida
        registro["salida_esperada"] = tarea["salida_esperada"]
        if obtenida == tarea["salida_esperada"]:
            registro["estado"] = "ok"
        else:
            registro["estado"] = "salida_incorrecta"
        return registro


def descubre(entregas):
    # Devuelve (celdas, errores). Celda: dict con modelo, lenguaje,
    # tarea_id e intentos [(n, carpeta)].
    celdas = []
    errores = []
    for dir_modelo in sorted(p for p in entregas.iterdir() if p.is_dir()):
        for dir_leng in sorted(
                p for p in dir_modelo.iterdir() if p.is_dir()):
            if dir_leng.name not in LENGUAJES:
                errores.append({
                    "modelo": dir_modelo.name,
                    "lenguaje": dir_leng.name,
                    "estado": "lenguaje_desconocido",
                })
                continue
            for dir_tarea in sorted(
                    p for p in dir_leng.iterdir() if p.is_dir()):
                intentos = []
                for sub in sorted(
                        p for p in dir_tarea.iterdir() if p.is_dir()):
                    if sub.name.startswith("intento-"):
                        try:
                            n = int(sub.name.split("-", 1)[1])
                        except ValueError:
                            errores.append({
                                "modelo": dir_modelo.name,
                                "lenguaje": dir_leng.name,
                                "tarea": dir_tarea.name,
                                "estado": "intento_mal_nombrado",
                                "error": sub.name,
                            })
                            continue
                        intentos.append((n, sub))
                if (dir_tarea / LENGUAJES[dir_leng.name]).is_file():
                    intentos.append((1, dir_tarea))
                if not intentos:
                    intentos = [(1, dir_tarea)]
                vistos = set()
                unicos = []
                for n, carpeta in sorted(intentos):
                    if n in vistos:
                        errores.append({
                            "modelo": dir_modelo.name,
                            "lenguaje": dir_leng.name,
                            "tarea": dir_tarea.name,
                            "intento": n,
                            "estado": "intento_duplicado",
                        })
                        continue
                    vistos.add(n)
                    unicos.append((n, carpeta))
                celdas.append({
                    "modelo": dir_modelo.name,
                    "lenguaje": dir_leng.name,
                    "tarea": dir_tarea.name,
                    "intentos": unicos,
                })
    return celdas, errores


def resume(registros, tareas):
    grupos = {}
    for r in registros:
        grupos.setdefault((r["modelo"], r["lenguaje"]), []).append(r)
    resumen = []
    for (modelo, lenguaje), regs in sorted(grupos.items()):
        por_tarea = {}
        for r in regs:
            por_tarea.setdefault(r["tarea"], []).append(r)
        solo_ausente = 0
        pass1 = 0
        pass_alguno = 0
        puntos = 0
        tokens_ok = []
        bytes_ok = []
        for tarea_id in tareas:
            intentos = sorted(
                por_tarea.get(tarea_id, []), key=lambda r: r["intento"])
            if intentos and all(
                    r["estado"] == "herramienta_ausente"
                    for r in intentos):
                # Herramienta ausente invalida la celda; no es un
                # fallo del modelo y sale del denominador.
                solo_ausente += 1
                continue
            primer_ok = None
            for r in intentos:
                if r["estado"] == "ok" and r["comparable"]:
                    primer_ok = r
                    break
            if primer_ok is None:
                continue
            pass_alguno += 1
            if primer_ok["intento"] == 1:
                pass1 += 1
                puntos += 100
            elif primer_ok["intento"] == 2:
                puntos += 70
            elif primer_ok["intento"] == 3:
                puntos += 50
            man = primer_ok.get("manifiesto") or {}
            if isinstance(man.get("tokens_salida"), (int, float)):
                tokens_ok.append(man["tokens_salida"])
            if "bytes" in primer_ok:
                bytes_ok.append(primer_ok["bytes"])
        denominador = len(tareas) - solo_ausente
        resumen.append({
            "modelo": modelo,
            "lenguaje": lenguaje,
            "tareas_catalogo": len(tareas),
            "tareas_solo_herramienta_ausente": solo_ausente,
            "denominador": denominador,
            "pass_en_1": pass1,
            "pass_en_algun_intento": pass_alguno,
            "tasa_pass_1": (pass1 / denominador) if denominador else None,
            "tasa_pass_alguno": (
                pass_alguno / denominador) if denominador else None,
            "puntos_rubrica_sobre_100_por_tarea": puntos,
            "puntos_media": (puntos / denominador) if denominador else None,
            "tokens_salida_mediana_primer_ok_declarados": (
                statistics.median(tokens_ok) if tokens_ok else None),
            "bytes_mediana_primer_ok": (
                statistics.median(bytes_ok) if bytes_ok else None),
            "intentos_puntuados": len(regs),
            "estados": {
                estado: sum(1 for r in regs if r["estado"] == estado)
                for estado in sorted({r["estado"] for r in regs})
            },
        })
    return resumen


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Scorer del benchmark LLM void vs Python/Rust/Go")
    ap.add_argument("--entregas", default=str(AQUI / "entregas"),
                    help="directorio entregas/<modelo>/<lenguaje>/<tarea>")
    ap.add_argument("--tareas", default=str(AQUI / "tareas.json"))
    ap.add_argument("--salida", default=None,
                    help="ruta JSON de resultados (defecto: solo stdout)")
    ap.add_argument("--voidc", default=os.environ.get("VOIDC"),
                    help="ruta a src/voidc.py (defecto: ../../src/voidc.py)")
    ap.add_argument("--timeout-compilacion", type=float, default=None)
    ap.add_argument("--timeout-ejecucion", type=float, default=None)
    ap.add_argument("--modelo", default=None)
    ap.add_argument("--lenguaje", default=None, choices=sorted(LENGUAJES))
    ap.add_argument("--tarea", default=None)
    ap.add_argument("--listar-tareas", action="store_true")
    ap.add_argument("--estricto", action="store_true",
                    help="exit 1 si algun intento no queda ok comparable")
    args = ap.parse_args(argv)

    try:
        catalogo, tareas = carga_tareas(args.tareas)
    except (OSError, ValueError, KeyError) as e:
        print("error cargando tareas: %s" % e, file=sys.stderr)
        return 2
    if args.listar_tareas:
        for t in catalogo["tareas"]:
            print("%s nivel=%s %s" % (t["id"], t.get("nivel"), t["titulo"]))
        return 0

    entregas = Path(args.entregas)
    if not entregas.is_dir():
        print("error: no existe el directorio de entregas: %s" % entregas,
              file=sys.stderr)
        print("crea entregas/<modelo>/<lenguaje>/<tarea>/intento-1/ "
              "con la solucion y manifiesto.json", file=sys.stderr)
        return 2
    celdas, errores = descubre(entregas)
    if args.modelo:
        celdas = [c for c in celdas if c["modelo"] == args.modelo]
    if args.lenguaje:
        celdas = [c for c in celdas if c["lenguaje"] == args.lenguaje]
    if args.tarea:
        celdas = [c for c in celdas if c["tarea"] == args.tarea]
    if not celdas:
        print("error: no hay entregas que puntuar en %s" % entregas,
              file=sys.stderr)
        return 2

    voidc = args.voidc or str(AQUI.parents[1] / "src" / "voidc.py")
    presupuesto = dict(catalogo.get("presupuesto", {}))
    presupuesto.setdefault("tokens_entrada_max", 6000)
    presupuesto.setdefault("tokens_salida_max_por_intento", 4000)
    presupuesto.setdefault("intentos_max", 3)
    presupuesto.setdefault("timeout_compilacion_s", 30)
    presupuesto.setdefault("timeout_ejecucion_s", 5)

    registros = []
    for celda in celdas:
        tarea = tareas.get(celda["tarea"])
        if tarea is None:
            errores.append({
                "modelo": celda["modelo"],
                "lenguaje": celda["lenguaje"],
                "tarea": celda["tarea"],
                "estado": "tarea_desconocida",
            })
            continue
        for n, carpeta in celda["intentos"]:
            registros.append(puntua_intento(
                celda["modelo"], celda["lenguaje"], tarea, n, carpeta,
                presupuesto, args, voidc))

    resultado = {
        "benchmark": "void-vs-python-rust-go-llm",
        "estado_catalogo": catalogo.get("estado", "UNVERIFIED"),
        "nota": ("Resultados solo de las entregas locales puntuadas "
                 "en esta corrida del scorer. No implica corridas "
                 "de modelos externos registradas en el repo."),
        "tokens_aprox": "ceil(bytes/4), estimador burdo declarado",
        "presupuesto": presupuesto,
        "herramientas": {
            "python3": version_herramienta(["python3", "--version"]),
            "rustc": version_herramienta(["rustc", "--version"]),
            "go": version_herramienta(["go", "version"]),
            "voidc_sha256": sha256_archivo(voidc),
        },
        "tareas_sha256": sha256_archivo(args.tareas),
        "scorer_sha256": sha256_archivo(Path(__file__).resolve()),
        "resumen": resume(registros, tareas),
        "registros": registros,
        "errores_estructura": errores,
    }
    texto = json.dumps(resultado, ensure_ascii=False, indent=2)
    if args.salida:
        Path(args.salida).write_text(texto + "\n", encoding="utf-8")
    for fila in resultado["resumen"]:
        print("%s %s pass@1=%s/%s pass@alguno=%s/%s puntos_media=%s "
              "estados=%s" % (
                  fila["modelo"], fila["lenguaje"], fila["pass_en_1"],
                  fila["denominador"], fila["pass_en_algun_intento"],
                  fila["denominador"],
                  ("%.1f" % fila["puntos_media"])
                  if fila["puntos_media"] is not None else "n/a",
                  fila["estados"]))
    if errores:
        print("errores de estructura: %d" % len(errores))
    if args.salida:
        print("resultados en %s" % args.salida)
    if args.estricto and any(
            not (r["estado"] == "ok" and r["comparable"])
            for r in registros):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
