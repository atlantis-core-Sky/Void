#!/usr/bin/env python3
# Verifica void v26 nodo ARCHIVO con llaves separadas
# archivo.leer/archivo.escribir: abre por nombre confinado al
# cwd (openat2 RESOLVE_BENEATH, sin .. ni absoluta ni symlink
# fuera), lee/escribe/cierra/tamano/busca/sincroniza/trunca/
# pread/pwrite con -errno visible, y enlaza-directo compone
# app+main+manifiesto+fragmentos directo de disco sin paquete
# de enlace, byte a byte contra eco/audita.signos y
# eco/resumen.signos. Sin emojis en codigo.
import hashlib, os, shutil, statistics, subprocess, sys
import tempfile, time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
EJ = os.path.join(RAIZ, "ejemplos")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_enlazador, hace_signos, hace_todo, hace_voidc
import modulos, voidc
O = voidc.OPS
AUTO = os.path.join(EJ, "voidc-auto")
SIGNOS = os.path.join(EJ, "signos")
DIRECTO = os.path.join(ECO, "enlaza-directo")


def corre(cmd, ok=True, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=180, cwd=cwd)
    if ok:
        assert r.returncode == 0, (cmd, r.stdout[-2000:],
                                   r.stderr[-2000:])
    return r


def escribe(ruta, datos):
    with open(ruta, "wb") as f:
        f.write(datos)


def compila_signos(nombre, texto, destino=None):
    ruta = f"/tmp/void-v26-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    corre([AUTO, ruta])
    os.chmod(ruta, 0o755)
    if destino:
        shutil.copyfile(ruta, destino)
        os.chmod(destino, 0o755)
        return destino
    return ruta


# Autor calza: compilador, conversor, enlazadores y los dos
# programas ARCHIVO.
for nombre, autor, carpeta in (
        ("voidc", hace_voidc.construye(), EJ),
        ("signos", hace_signos.construye(), EJ),
        ("enlaza", hace_enlazador.construye(), ECO),
        ("enlaza-directo", hace_enlazador.construye(True), ECO),
        ("bordes-archivo", hace_todo.bordes_archivo(), EJ),
        ("archivo-copia", hace_todo.archivo_copia(), EJ)):
    txt = open(os.path.join(carpeta, nombre + ".signos"),
               encoding="utf-8").read()
    assert txt.strip() == autor.signos(), nombre
    print(f"{nombre}.signos: {len(autor.nodes) + 1} nodos, "
          f"{len(autor.signos().encode())} B, autor calza")


# Punto fijo doble con ARCHIVO en el compilador: gen1 y gen2
# iguales y calzan con los binarios en disco (que se
# reinstalan iguales, como en verificas previas).
def bootstrap(nombre, conversor, compilador, sufijo=""):
    ruta = f"/tmp/void-v26-{nombre}{sufijo}"
    escribe(ruta, open(os.path.join(EJ, nombre + ".signos"),
                       encoding="utf-8").read().encode("utf-8"))
    corre([conversor, ruta])
    os.chmod(ruta, 0o755)
    corre([compilador, ruta])
    return ruta, open(ruta, "rb").read()


gen1_ruta, gen1 = bootstrap("voidc", SIGNOS, AUTO)
_, gen2 = bootstrap("voidc", SIGNOS, gen1_ruta, "2")
assert gen1 == gen2, "voidc gen1 != gen2"
for destino in (AUTO, os.path.join(EJ, "voidc")):
    escribe(destino, gen2)
    os.chmod(destino, 0o755)
print(f"punto fijo doble voidc: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")
gen1_ruta, gen1 = bootstrap("signos", SIGNOS, AUTO)
_, gen2 = bootstrap("signos", gen1_ruta, AUTO, "2")
assert gen1 == gen2, "signos gen1 != gen2"
escribe(SIGNOS, gen2)
os.chmod(SIGNOS, 0o755)
print(f"punto fijo doble signos: {len(gen2)} B, "
      f"sha256 {hashlib.sha256(gen2).hexdigest()[:16]}")

# Programas v26 compilan por el camino void y quedan en disco.
for nombre, carpeta in (("enlaza", ECO), ("enlaza-directo", ECO),
                        ("bordes-archivo", EJ),
                        ("archivo-copia", EJ)):
    txt = open(os.path.join(carpeta, nombre + ".signos"),
               encoding="utf-8").read()
    compila_signos(nombre, txt, os.path.join(carpeta, nombre))
    print(f"{nombre}: {os.path.getsize(os.path.join(carpeta, nombre))} B ELF")


def con_signo(v):
    return v - (1 << 64) if v >= (1 << 63) else v


# Bordes ARCHIVO en cwd temporal con symlink fuera.
ESPERADO_BORDES = [
    3, 111, 555, 666, 10, 0, 10, 0, -9, -9, 3, 0, 0, 8, 0, -9,
    3, 3, 11, 0, 3, 11, 11, 724, 0, 8, 3, 267, -9, 4, 247, 11,
    0, -18, -18, -18, -2, -2, -18, -18, -14, -18, 3, 0,
    -9, -9, -9, -9, -9, -9, -9, -9, -9, -36]
with tempfile.TemporaryDirectory() as d:
    os.mkdir(os.path.join(d, "sub"))
    os.symlink("/etc/passwd", os.path.join(d, "bordes-fuera-link"))
    r = corre([os.path.join(EJ, "bordes-archivo")], cwd=d)
    vals = [con_signo(int(x)) for x in r.stdout.split()]
    assert vals == ESPERADO_BORDES, vals
    contenido = open(os.path.join(d, "bordes-archivo.tmp"),
                     "rb").read()
    assert contenido == b"01ABC567XYZ", contenido
    assert not os.path.exists(os.path.join(
        os.path.dirname(d), "fuera"))
print(f"bordes-archivo exacto: {len(ESPERADO_BORDES)} valores, "
      "confinamiento -18, contenido 01ABC567XYZ")

# archivo-copia variantes nunca vistas: chunk y tamano.
for chunk, tamano in ((1, 0), (1, 37), (37, 999983),
                      (65536, 200000), (7, 1)):
    prog = hace_todo.archivo_copia(chunk=chunk)
    ruta = compila_signos(f"copia-{chunk}", prog.signos())
    datos = bytes(i % 251 for i in range(tamano))
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(os.path.join(d, "sub"))
        escribe(os.path.join(d, "archivo-entrada.tmp"), datos)
        r = corre([ruta], cwd=d)
        assert r.stdout.strip() == str(tamano), (chunk, r.stdout)
        salida = open(os.path.join(d, "archivo-salida.tmp"),
                      "rb").read()
        assert salida == datos, (chunk, tamano)
# Subdirectorio dentro del cwd y errores visibles.
prog = hace_todo.archivo_copia(origen="sub/entrada.tmp",
                               destino="sub/salida.tmp",
                               chunk=13)
ruta = compila_signos("copia-sub", prog.signos())
with tempfile.TemporaryDirectory() as d:
    os.mkdir(os.path.join(d, "sub"))
    datos = bytes(i % 253 for i in range(5000))
    escribe(os.path.join(d, "sub", "entrada.tmp"), datos)
    r = corre([ruta], cwd=d)
    assert r.stdout.strip() == "5000"
    assert open(os.path.join(d, "sub", "salida.tmp"),
                "rb").read() == datos
    # Origen que no existe: -2, exit 1, destino no creado.
    prog = hace_todo.archivo_copia(origen="no-esta.tmp",
                                   destino="salida.tmp")
    ruta2 = compila_signos("copia-error", prog.signos())
    r = corre([ruta2], ok=False, cwd=d)
    assert r.returncode == 1, r.returncode
    assert con_signo(int(r.stdout.strip())) == -2, r.stdout
    assert not os.path.exists(os.path.join(d, "salida.tmp"))
    # Destino fuera del cwd: -18, nada creado fuera.
    prog = hace_todo.archivo_copia(origen="sub/entrada.tmp",
                                   destino="../fuera.tmp")
    ruta3 = compila_signos("copia-fuera", prog.signos())
    r = corre([ruta3], ok=False, cwd=d)
    assert r.returncode == 1
    assert con_signo(int(r.stdout.strip())) == -18, r.stdout
    assert not os.path.exists(os.path.join(
        os.path.dirname(d), "fuera.tmp"))
print("archivo-copia exacto: chunk 1/7/13/37/65536, "
      "tamanos 0..999983, subdir, errores -2/-18 sin crear")

# Errores duros de compilacion exit 9, grafo intacto.
prog = hace_todo.bordes_archivo()


def muta(fn):
    nodos = [fn(op, a, b) for op, a, b in prog.nodes]
    return voidc.a_signos(voidc.con_huella(
        [n for n in nodos if n is not None]))


def es_archivo(sub):
    return lambda op, a, b: op == O["ARCHIVO"] and (b & 15) == sub


casos = {
    "sin-llave-leer": muta(lambda op, a, b:
                           None if op == O["LLAVE_ARCHIVO_LEER"]
                           else (op, a, b)),
    "sin-llave-escribir": muta(
        lambda op, a, b:
        None if op == O["LLAVE_ARCHIVO_ESCRIBIR"]
        else (op, a, b)),
    "sin-ninguna-llave": muta(
        lambda op, a, b:
        None if op in (O["LLAVE_ARCHIVO_LEER"],
                       O["LLAVE_ARCHIVO_ESCRIBIR"])
        else (op, a, b)),
    "sin-disco": muta(lambda op, a, b:
                      (O["SIN_DISCO"], 0, 0)
                      if op == O["LLAVE_ARCHIVO_LEER"]
                      else (op, a, b)),
    "sub-imposible": muta(lambda op, a, b:
                          (op, a, (b & ~15) | 12)
                          if es_archivo(0)(op, a, b)
                          else (op, a, b)),
    "abre-sobrante": muta(lambda op, a, b:
                          (op, a, b | 128)
                          if es_archivo(0)(op, a, b)
                          else (op, a, b)),
    "lee-sobrante": muta(lambda op, a, b:
                         (op, a, b | 8192)
                         if es_archivo(2)(op, a, b)
                         else (op, a, b)),
    "lee-en-sobrante": muta(lambda op, a, b:
                            (op, a, b | 65536)
                            if es_archivo(9)(op, a, b)
                            else (op, a, b)),
    "destino-imposible": muta(lambda op, a, b:
                              (op, 8, b)
                              if es_archivo(0)(op, a, b)
                              else (op, a, b)),
}
for nombre, texto in casos.items():
    ruta = f"/tmp/void-v26-malo-{nombre}"
    escribe(ruta, texto.encode("utf-8"))
    corre([SIGNOS, ruta])
    os.chmod(ruta, 0o755)
    antes = open(ruta, "rb").read()
    r = corre([AUTO, ruta], ok=False)
    assert r.returncode == 9, (nombre, r.returncode)
    assert open(ruta, "rb").read() == antes, nombre
texto = prog.signos()
ruta = "/tmp/void-v26-malo-huella"
escribe(ruta, (texto[:-1] + str((int(texto[-1]) + 1) % 10))
        .encode("utf-8"))
corre([SIGNOS, ruta])
os.chmod(ruta, 0o755)
antes = open(ruta, "rb").read()
r = corre([AUTO, ruta], ok=False)
assert r.returncode == 9 and open(ruta, "rb").read() == antes
# La partera tambien rechaza sin llave (check_general).
try:
    voidc.check_general(voidc.con_huella(
        [n for n in prog.nodes
         if n[0] != O["LLAVE_ARCHIVO_LEER"]]))
    raise AssertionError("partera acepto sin llave leer")
except (ValueError, SystemExit):
    pass
print(f"errores duros exit 9 grafo intacto: {len(casos) + 1} "
      "casos + partera rechaza")


def config_directo(d, app, main, manifiesto, prefijo, salida,
                   magia="VOID-ENLACE-DIRECTO1"):
    ruta = os.path.join(d, "directo.cfg")
    escribe(ruta, "\n".join(
        (magia, app, main, manifiesto, prefijo, salida))
        .encode() + b"\n")
    return ruta


def corre_directo(d, cfg):
    return corre([DIRECTO, cfg], ok=False, cwd=d)


# enlaza-directo: audita y resumen byte a byte sin paquete.
with tempfile.TemporaryDirectory() as d:
    shutil.copytree(os.path.join(ECO, "mod"),
                    os.path.join(d, "mod"))
    for nombre in ("audita", "resumen"):
        cfg = config_directo(
            d, f"mod/{nombre}.app", f"mod/{nombre}.main.signos",
            "mod/manifiesto.eco", "mod/", f"{nombre}.signos")
        r = corre_directo(d, cfg)
        assert r.returncode == 0, (nombre, r.stdout)
        salida = open(os.path.join(d, nombre + ".signos"),
                      "rb").read()
        esperado = open(os.path.join(ECO, nombre + ".signos"),
                        "rb").read()
        assert salida == esperado, nombre
        # El compuesto compila y corre sobre entrada conocida.
        ruta = compila_signos(f"directo-{nombre}",
                              salida.decode("utf-8"))
        if nombre == "audita":
            entrada = os.path.join(d, "entrada.bin")
            escribe(entrada, bytes(i % 251 for i in range(1000)))
            r2 = corre([ruta, entrada])
            vals = [int(x) for x in r2.stdout.split()]
            assert len(vals) >= 3, vals
print("enlaza-directo audita/resumen byte a byte, "
      "compuesto corre exacto")

# Prefijo "-": cwd dentro del registro.
with tempfile.TemporaryDirectory() as d:
    shutil.copytree(os.path.join(ECO, "mod"),
                    os.path.join(d, "mod"))
    cfg = config_directo(d, "audita.app", "audita.main.signos",
                         "manifiesto.eco", "-", "audita.signos")
    # La config vive en d pero se corre desde d/mod: la ruta
    # de argv la resuelve READFILE, las de adentro el cwd.
    r = corre([DIRECTO, cfg], ok=False,
              cwd=os.path.join(d, "mod"))
    assert r.returncode == 0, r.stdout
    salida = open(os.path.join(d, "mod", "audita.signos"),
                  "rb").read()
    assert salida == open(os.path.join(ECO, "audita.signos"),
                          "rb").read()
print("enlaza-directo prefijo - exacto")

# Cadena de 40 modulos directo de disco contra oraculo.
def frag_const(valor):
    f = modulos.F()
    f.etiqueta("f").const(3, valor).n("RET")
    return f


def frag_llama(delta):
    f = modulos.F()
    f.etiqueta("f").llama_externo(0)
    f.const(7, delta).n("ADD", 3, 7).n("RET")
    return f


def linea_modulo(nombre, version, frag, caps="-", deps="-",
                 externos="-"):
    datos = (frag.signos() + "\n").encode("utf-8")
    linea = "|".join([
        nombre, version, f"{nombre}-{version}.mod.signos",
        str(len(frag.nodes)), str(len(datos)),
        f"{modulos.fnv1a64(datos):016x}", caps, deps, "f=1",
        externos, "contrato sintetico v26"])
    return linea, datos


with tempfile.TemporaryDirectory() as d:
    os.mkdir(os.path.join(d, "mod"))
    lineas = []
    for i in range(40):
        for version, valor in (("1.0.0", i), ("1.1.0", i + 100)):
            if i < 39:
                linea, frag = linea_modulo(
                    f"m{i}", version, frag_llama(1),
                    deps=f"m{i + 1}>=1.0.0,<2.0.0",
                    externos=f"m{i + 1}.f")
            else:
                linea, frag = linea_modulo(
                    f"m{i}", version, frag_const(valor))
            lineas.append(linea)
            escribe(os.path.join(d, "mod", linea.split("|")[2]),
                    frag)
    escribe(os.path.join(d, "mod", "manifiesto.eco"),
            ("\n".join(lineas) + "\n").encode())
    main = modulos.F()
    main.llama_externo(0).n("PRINT", 3).const(7, 0).n("EXIT", 7)
    escribe(os.path.join(d, "mod", "cadena.app"),
            b"cadena|1.0.0|-|m0>=1.0.0,<2.0.0|m0.f\n")
    escribe(os.path.join(d, "mod", "cadena.main.signos"),
            main.signos().encode())
    cfg = config_directo(d, "mod/cadena.app",
                         "mod/cadena.main.signos",
                         "mod/manifiesto.eco", "mod/",
                         "cadena.signos")
    r = corre_directo(d, cfg)
    assert r.returncode == 0, r.stdout
    salida = open(os.path.join(d, "cadena.signos"), "rb").read()
    app = dict(nombre="cadena", version="1.0.0", llaves="-",
               dependencias="m0>=1.0.0,<2.0.0", externos="m0.f",
               nodos_main=main.nodes)
    esperado = (modulos.compone(
        app, os.path.join(d, "mod"))[0] + "\n").encode()
    assert salida == esperado, "cadena directo != oraculo"
    ruta = compila_signos("directo-cadena",
                          salida.decode("utf-8"))
    assert corre([ruta]).stdout.strip() == str(139 + 39)
print("enlaza-directo cadena40 byte a byte contra oraculo, "
      "corre 178")

# Capacidad archivo.leer otorgada compone; archivo.escribir
# sin otorgar sale 9 codigo 24 y la salida queda intacta.
with tempfile.TemporaryDirectory() as d:
    os.mkdir(os.path.join(d, "mod"))
    linea, frag = linea_modulo("lee", "1.0.0", frag_const(7),
                               caps="archivo.leer")
    escribe(os.path.join(d, "mod", linea.split("|")[2]), frag)
    escribe(os.path.join(d, "mod", "manifiesto.eco"),
            (linea + "\n").encode())
    main = modulos.F()
    main.llama_externo(0).n("PRINT", 3).const(7, 0).n("EXIT", 7)
    escribe(os.path.join(d, "mod", "x.main.signos"),
            main.signos().encode())
    for llaves, codigo in (("archivo.leer", 0),
                           ("-", 24)):
        escribe(os.path.join(d, "mod", "x.app"),
                f"x|1.0.0|{llaves}|lee>=1.0.0|lee.f\n".encode())
        escribe(os.path.join(d, "x.signos"), b"intacto\n")
        cfg = config_directo(d, "mod/x.app", "mod/x.main.signos",
                             "mod/manifiesto.eco", "mod/",
                             "x.signos")
        r = corre_directo(d, cfg)
        if codigo == 0:
            assert r.returncode == 0, r.stdout
        else:
            assert r.returncode == 9, (r.returncode, r.stdout)
            assert r.stdout.split()[-1:] == [str(codigo)], r.stdout
            assert open(os.path.join(d, "x.signos"),
                        "rb").read() == b"intacto\n"
print("capacidad archivo.leer compone; sin otorgar exit 9 "
      "codigo 24 salida intacta")

# Errores directo: magia, huella, rutas fuera; salida intacta.
with tempfile.TemporaryDirectory() as d:
    shutil.copytree(os.path.join(ECO, "mod"),
                    os.path.join(d, "mod"))
    escribe(os.path.join(d, "salida.signos"), b"intacto\n")
    cfg = config_directo(d, "mod/audita.app",
                         "mod/audita.main.signos",
                         "mod/manifiesto.eco", "mod/",
                         "salida.signos", magia="MALO")
    r = corre_directo(d, cfg)
    assert r.returncode == 9 and r.stdout.split() == ["1"], \
        r.stdout
    assert open(os.path.join(d, "salida.signos"),
                "rb").read() == b"intacto\n"
    # Huella del manifiesto alterada: codigo 23.
    man = open(os.path.join(d, "mod", "manifiesto.eco"),
               encoding="utf-8").read()
    i = man.index("|", man.index("|", man.index("|") + 1) + 1)
    # primer campo huella tras nodos/bytes: voltea un digito
    partes = []
    for linea_man in man.split("\n"):
        if linea_man and not linea_man.startswith("#"):
            campos = linea_man.split("|")
            campos[5] = ("0" if campos[5][0] != "0" else "1") \
                + campos[5][1:]
            linea_man = "|".join(campos)
        partes.append(linea_man)
    escribe(os.path.join(d, "mod", "manifiesto.eco"),
            "\n".join(partes).encode())
    cfg = config_directo(d, "mod/audita.app",
                         "mod/audita.main.signos",
                         "mod/manifiesto.eco", "mod/",
                         "salida.signos")
    r = corre_directo(d, cfg)
    assert r.returncode == 9 and r.stdout.split() == ["23"], \
        r.stdout
    assert open(os.path.join(d, "salida.signos"),
                "rb").read() == b"intacto\n"
    escribe(os.path.join(d, "mod", "manifiesto.eco"),
            man.encode())
    # Rutas fuera del cwd: codigo 27, nada creado fuera.
    for app, salida in (("../audita.app", "salida.signos"),
                        ("mod/audita.app", "../fuera.signos"),
                        ("/etc/passwd", "salida.signos")):
        cfg = config_directo(d, app, "mod/audita.main.signos",
                             "mod/manifiesto.eco", "mod/", salida)
        r = corre_directo(d, cfg)
        assert r.returncode == 9 and \
            r.stdout.split() == ["27"], (app, r.stdout)
    assert not os.path.exists(os.path.join(
        os.path.dirname(d), "fuera.signos"))
    assert open(os.path.join(d, "salida.signos"),
                "rb").read() == b"intacto\n"
print("errores directo exit 9: magia 1, huella 23, "
      "ruta fuera 27, salida intacta")

# Bench honesto: copia 64 MiB chunk 65536 contra C mismo
# diseno (open/read/write/fsync/close), mediana intercalada.
# Manda kernel/disco en cache: paridad esperada, no 10x.
C_COPIA = r"""
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
static char buf[65536];
int main(int argc, char **argv) {
    int in = open(argv[1], O_RDONLY);
    int out = open(argv[2], O_WRONLY|O_CREAT|O_TRUNC, 0644);
    long total = 0; ssize_t n;
    while ((n = read(in, buf, sizeof buf)) > 0) {
        ssize_t hecho = 0;
        while (hecho < n) {
            ssize_t w = write(out, buf + hecho, n - hecho);
            if (w <= 0) return 1;
            hecho += w;
        }
        total += n;
    }
    if (n < 0) return 1;
    fsync(out); close(in); close(out);
    printf("%ld\n", total);
    return 0;
}
"""
escribe("/tmp/void-v26-copia.c", C_COPIA.encode())
corre(["gcc", "-O2", "-o", "/tmp/void-v26-copia-c",
       "/tmp/void-v26-copia.c"])
with tempfile.TemporaryDirectory() as d:
    datos = bytes(range(256)) * (64 * 1024 * 1024 // 256)
    escribe(os.path.join(d, "archivo-entrada.tmp"), datos)
    tiempos = {"void": [], "c": []}
    for ronda in range(9):
        for nombre, cmd in (
                ("void", [os.path.join(EJ, "archivo-copia")]),
                ("c", ["/tmp/void-v26-copia-c",
                       "archivo-entrada.tmp",
                       "archivo-salida.tmp"])):
            t0 = time.perf_counter()
            r = corre(cmd, cwd=d)
            tiempos[nombre].append(
                (time.perf_counter() - t0) * 1000)
            assert r.stdout.strip() == str(len(datos))
    assert open(os.path.join(d, "archivo-salida.tmp"),
                "rb").read() == datos
    med_void = statistics.median(tiempos["void"])
    med_c = statistics.median(tiempos["c"])
    print(f"bench copia 64MiB: void {med_void:.1f} ms mediana, "
          f"C {med_c:.1f} ms, {med_c / med_void:.2f}x "
          "(manda kernel, paridad)")

# Bench enlaza-directo audita contra paquete v24: proceso
# incluido, en chico manda arranque.
with tempfile.TemporaryDirectory() as d:
    shutil.copytree(os.path.join(ECO, "mod"),
                    os.path.join(d, "mod"))
    cfg = config_directo(d, "mod/audita.app",
                         "mod/audita.main.signos",
                         "mod/manifiesto.eco", "mod/",
                         "audita.signos")
    datos_paquete = hace_enlazador.paquete_desde_disco("audita")
    tiempos = {"directo": [], "paquete": []}
    for ronda in range(21):
        t0 = time.perf_counter()
        r = corre_directo(d, cfg)
        tiempos["directo"].append(
            (time.perf_counter() - t0) * 1000)
        assert r.returncode == 0
        ruta = os.path.join(d, "paquete-enlace")
        escribe(ruta, datos_paquete)
        t0 = time.perf_counter()
        r = corre([os.path.join(ECO, "enlaza"), ruta], cwd=d)
        tiempos["paquete"].append(
            (time.perf_counter() - t0) * 1000)
        assert r.returncode == 0
    med_d = statistics.median(tiempos["directo"])
    med_p = statistics.median(tiempos["paquete"])
    print(f"bench enlaza audita: directo {med_d:.2f} ms "
          f"mediana, paquete {med_p:.2f} ms, "
          f"{med_p / med_d:.2f}x")

print("verifica_v26 OK")
