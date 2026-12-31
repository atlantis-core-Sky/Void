#!/usr/bin/env python3
# void v145: corredor ARM nativo pa' Termux.
# Solo declara nativo en aarch64/arm64 real
# sin ejecutor; con --ejecutor (simulador) el
# recibo lo declara y nativo=false. Sin
# emojis, solo biblioteca estandar.
import hashlib, json, os, platform, shutil
import statistics, subprocess, sys, tempfile
import time

ESPERADO_DEMO = {
    "IAM_N": "197834",
    "IAM_SUM": "1187447781505",
    "IAM_XOR": "908803",
    "SORTBAD": "0",
    "HASH_OK": "197834",
    "PRIME_N": "78498",
}


def sha256_de(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(65536), b""):
            h.update(bloque)
    return h.hexdigest()


def main():
    raiz = os.path.dirname(os.path.abspath(__file__))
    ejecutor = None
    salida = None
    repeticiones = 5
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--raiz" and i + 1 < len(args):
            raiz = os.path.abspath(args[i + 1]); i += 2
        elif args[i] == "--ejecutor" and i + 1 < len(args):
            ejecutor = os.path.abspath(args[i + 1]); i += 2
        elif args[i] == "--salida" and i + 1 < len(args):
            salida = os.path.abspath(args[i + 1]); i += 2
        elif args[i] == "--repeticiones" and i + 1 < len(args):
            repeticiones = int(args[i + 1]); i += 2
        else:
            print(json.dumps({"ok": False,
                              "error": "uso: corre-arm.py "
                              "[--raiz DIR] [--ejecutor SIM] "
                              "[--salida JSON] "
                              "[--repeticiones N]"}))
            return 2
    if not 1 <= repeticiones <= 50:
        print(json.dumps({"ok": False,
                          "error": "repeticiones 1..50"}))
        return 2
    maquina = platform.machine()
    nativo = maquina in ("aarch64", "arm64") \
        and ejecutor is None
    if not nativo and ejecutor is None:
        # Fail-closed: en x86 sin simulador declarado
        # no se finge corrida ARM nativa.
        print(json.dumps(
            {"ok": False, "nativo": False,
             "maquina": maquina,
             "error": "no es aarch64/arm64; sin "
                      "--ejecutor no hay corrida ARM"},
            ensure_ascii=False))
        return 9
    if salida is None:
        salida = os.path.join(raiz, "recibo-arm.json")

    manifiesto = json.load(open(
        os.path.join(raiz, "MANIFIESTO-ARM.json"),
        encoding="utf-8"))
    if manifiesto.get("version") != 145:
        print(json.dumps({"ok": False,
                          "error": "manifiesto no es v145"}))
        return 9
    hashes = {}
    for e in manifiesto["archivos"]:
        ruta = os.path.join(raiz, e["ruta"])
        if not os.path.isfile(ruta) \
                or os.path.getsize(ruta) != e["bytes"] \
                or sha256_de(ruta) != e["sha256"]:
            print(json.dumps(
                {"ok": False, "nativo": nativo,
                 "error": "hash no calza: " + e["ruta"]},
                ensure_ascii=False))
            return 9
        hashes[e["ruta"]] = e["sha256"]

    def corre(ruta, *extra, cwd=None):
        cmd = ([ejecutor] if ejecutor else []) \
            + [ruta] + list(extra)
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True,
                           text=True, timeout=120, cwd=cwd)
        ms = (time.perf_counter() - t0) * 1000
        return r, ms

    bin_dir = os.path.join(raiz, "bin")
    fib = os.path.join(bin_dir, "void-fib-arm64")
    demo = os.path.join(bin_dir, "void-demo-arm64")
    voidc = os.path.join(bin_dir, "voidc-arm")
    for ruta in (fib, demo, voidc):
        os.chmod(ruta, 0o755)

    tiempos_fib, tiempos_demo = [], []
    salida_fib = salida_demo = None
    for _ in range(repeticiones):
        r, ms = corre(fib)
        if r.returncode != 0 \
                or r.stdout.strip() != "75025":
            print(json.dumps(
                {"ok": False, "nativo": nativo,
                 "error": "fib no dio 75025",
                 "stdout": r.stdout[:200]}))
            return 9
        tiempos_fib.append(ms)
        salida_fib = r.stdout.strip()
    for _ in range(repeticiones):
        r, ms = corre(demo)
        campos = dict(
            linea.split("=", 1) for linea in
            r.stdout.strip().splitlines() if "=" in linea)
        if r.returncode != 0 or any(
                campos.get(k) != v
                for k, v in ESPERADO_DEMO.items()):
            print(json.dumps(
                {"ok": False, "nativo": nativo,
                 "error": "demo no calza",
                 "campos": campos}))
            return 9
        tiempos_demo.append(ms)
        salida_demo = campos

    # El compilador en signos compila fib.void en
    # el sitio (copia temporal) y el ELF corre.
    with tempfile.TemporaryDirectory() as td:
        programa = os.path.join(td, "programa")
        shutil.copyfile(os.path.join(raiz, "fib.void"),
                        programa)
        r, ms_compila = corre(voidc, programa, cwd=td)
        if r.returncode != 0:
            print(json.dumps(
                {"ok": False, "nativo": nativo,
                 "error": "voidc-arm no compilo fib",
                 "stdout": r.stdout[:200],
                 "stderr": r.stderr[:200]}))
            return 9
        os.chmod(programa, 0o755)
        r, _ = corre(programa, cwd=td)
        if r.returncode != 0 \
                or r.stdout.strip() != "75025":
            print(json.dumps(
                {"ok": False, "nativo": nativo,
                 "error": "programa compilado no dio "
                          "75025",
                 "stdout": r.stdout[:200]}))
            return 9
        bytes_programa = os.path.getsize(programa)
        sha_programa = sha256_de(programa)

    recibo = {
        "version": 145,
        "ok": True,
        "nativo": nativo,
        "ejecutor": ejecutor,
        "maquina": maquina,
        "sistema": platform.system(),
        "python": platform.python_version(),
        "hashes": hashes,
        "fib": salida_fib,
        "demo": {k: salida_demo[k]
                 for k in ESPERADO_DEMO},
        "compilado_en_sitio": {
            "bytes": bytes_programa,
            "sha256": sha_programa,
            "salida": "75025",
        },
        "tiempos_ms_mediana": {
            "fib": round(statistics.median(tiempos_fib), 3),
            "demo": round(statistics.median(tiempos_demo), 3),
            "compila_fib": round(ms_compila, 3),
            "repeticiones": repeticiones,
        },
        "nota": ("nativo=true solo en aarch64/arm64 "
                 "real sin ejecutor; con simulador "
                 "nativo=false y no cierra C07"),
    }
    with open(salida, "w", encoding="utf-8") as f:
        json.dump(recibo, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(json.dumps(recibo, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
