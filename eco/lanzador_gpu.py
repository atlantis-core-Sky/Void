#!/usr/bin/env python3
# void lanzador GPU con recibo firmado verificado:
# consumidor real de kernel.lanza / kernel2.lanza /
# kernel3.lanza (VOID-GLF 424 B, VOID-G2F y VOID-G3F
# 456 B). Hasta aqui nadie en el paquete verificaba el
# recibo: la compuerta efimera lo firmaba y el trabajo
# corria igual sin recibo, con recibo forjado o en
# replay si el consumidor solo miraba magia/largo.
#
# Es Python host-side a proposito, como SCIM: lanzar
# GPU es trabajo del driver anfitrion, no del grafo, y
# el registro anti-replay debe vivir fuera del cwd del
# trabajo (en signos ARCHIVO esta confinado al cwd, asi
# que un registro signos no ve la copia del recibo en
# otro cwd). El espejo signos queda disenado en el
# informe de la cola: misma verificacion RSA que ya
# emiten las compuertas, registro en el cwd del
# lanzador y la misma maquina de vetos.
#
# Maquina exacta, fail-closed, en este orden:
# 1. Clave publica del aprobador desde
#    eco/clave-publica.txt junto a este archivo (no del
#    cwd): e=65537, n impar de 2048 bits, sin factores
#    impares <= 999 y no primo (Miller-Rabin); si el
#    operador pasa --huella-clave, el SHA-256 de n en
#    256 B big-endian debe calzar exacto.
# 2. Recibo de largo exacto por version y
#    recibo_firmado_valido() del generador: magia,
#    propuesta canonica, firma RSA-2048/SHA-256 contra
#    la publica, cabecera calza con propuesta y ventana
#    [emitida, expira] vigente en reloj monotonico.
# 3. Spec exacta: la huella FNV de los bytes de la spec
#    pedida y sus campos (op, dimensiones, bloque,
#    grid recomputado, a) deben calzar con cabecera y
#    propuesta. Recibo de otro trabajo veta.
# 4. Nonce no reutilizado: registro compartido en
#    --estado-dir (fuera del cwd), candado flock,
#    registro corrupto o symlink veta sin correr. La
#    intencion durable se graba y sincroniza ANTES de
#    correr: si la corrida falla, el recibo ya se quemo
#    y se pide aprobacion nueva. Replay en el mismo cwd,
#    copiado a otro cwd o concurrente corre una vez.
# Solo entonces corre el trabajo. Sin GPU real en esta
# maquina la corrida es simulada y declarada: imprime
# la linea de corrida y, con --salida, escribe el
# resultado simulado; el punto de enganche del driver
# real va tras consumir, nunca antes.
#
# Salida: "1 <version> <huella> <nonce_lo> <nonce_hi>"
# exit 0 si corrio. Veto "0 <codigo>" exit 7: 5101
# recibo ausente o de largo/magia malos, 5102 firma o
# ventana, 5103 spec no calza, 5104 replay, 5105 clave
# o registro no confiables. Sin emojis.
import argparse, fcntl, hashlib, os, struct, sys, time

RAIZ = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))
ECO = os.path.join(RAIZ, "eco")
sys.path.insert(0, os.path.join(RAIZ, "src"))
sys.path.insert(0, ECO)
import hace_gpu as hg
import hace_gpu_lanza as gl
import hace_gpu2 as g2
import hace_gpu3 as g3
import hace_gpu_efimero as ge
import hace_gpu2_efimero as g2e
import hace_gpu3_efimero as g3e

MODULOS = {1: ge, 2: g2e, 3: g3e}
MAGIA_CONSUMIDO = int.from_bytes(b"VOID-GLC", "little")
REGISTRO_LEN = 64
ERR_RECIBO = 5101
ERR_FIRMA = 5102
ERR_SPEC = 5103
ERR_REPLAY = 5104
ERR_REGISTRO = 5105


def ahora_ms():
    return time.clock_gettime_ns(
        time.CLOCK_MONOTONIC) // 1000000


def _es_primo(n):
    # Miller-Rabin determinista pa' 2048 bits con las
    # primeras bases; un modulo primo permite forjar
    # con d' = e^-1 mod (n-1), se rechaza como clave.
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def lee_clave_publica(ruta, huella_esperada=None):
    # Publica fijada junto al lanzador, nunca del cwd
    # del trabajo. Devuelve n o None si no es confiable.
    try:
        datos = {}
        with open(ruta, encoding="utf-8") as f:
            for linea in f:
                if "=" in linea and not linea.startswith("#"):
                    k, v = linea.strip().split("=", 1)
                    datos[k] = v
        n = int(datos["n"], 16)
        e = int(datos["e"])
    except (OSError, KeyError, ValueError):
        return None
    if e != 65537 or n.bit_length() != 2048 or not n & 1:
        return None
    if any(n % p == 0 for p in range(3, 1000, 2)):
        return None
    if _es_primo(n):
        return None
    if huella_esperada is not None:
        huella = hashlib.sha256(
            n.to_bytes(256, "big")).hexdigest()
        if huella != huella_esperada.lower():
            return None
    return n


def _campos_spec(version, spec):
    # (huella, campos cabecera[2:]) de la spec pedida,
    # o None si la spec no es canonica de esa version.
    if version == 1:
        if len(spec) != 56:
            return None
        magia, ver, op, n, bloque, a, reservado = \
            struct.unpack("<7Q", spec)
        if magia != hg.MAGIA or ver != 1 or reservado:
            return None
        huella = gl.huella_spec(spec)
        return huella, (op, n, bloque, gl.grid_de(n, bloque),
                        a, huella)
    if len(spec) != 72:
        return None
    magia, ver, op, d0, bloque, a, d1, d2, reservado = \
        struct.unpack("<9Q", spec)
    if magia != hg.MAGIA or ver != version or reservado:
        return None
    huella = hg.fnv1a64(spec)
    if version == 2:
        grid = g2e.grid_de(op, d0, bloque, d1)
    else:
        grid = g3e.grid_de(d0, d1)
    return huella, (op, d0, bloque, grid, a, d1, d2, huella)


def _nonce_ventana(version, recibo):
    mod = MODULOS[version]
    prop = recibo[mod.RECIBO_CABECERA_LEN:
                  mod.RECIBO_CABECERA_LEN + mod.PROPUESTA_LEN]
    palabras = struct.unpack(
        "<%dQ" % (len(prop) // 8), prop)
    if version == 1:
        return palabras[8], palabras[9], palabras[11]
    return palabras[10], palabras[11], palabras[13]


def _registro_ok(datos):
    if len(datos) % REGISTRO_LEN:
        return False
    for off in range(0, len(datos), REGISTRO_LEN):
        palabras = struct.unpack_from("<8Q", datos, off)
        if palabras[0] != MAGIA_CONSUMIDO:
            return False
        if palabras[7] != hg.fnv1a64(datos[off:off + 56]):
            return False
    return True


def _consume_nonce(estado_dir, version, nonce_lo,
                   nonce_hi, huella, expira):
    # True si el nonce era fresco y quedo grabado y
    # sincronizado; False si replay; None si el
    # registro no es confiable. Todo bajo flock: N
    # lanzadores concurrentes con el mismo recibo
    # corren exactamente uno.
    try:
        os.makedirs(estado_dir, mode=0o700, exist_ok=True)
        ruta_cand = os.path.join(estado_dir, "candado.bin")
        ruta_reg = os.path.join(estado_dir, "consumidos.bin")
        fd_cand = os.open(
            ruta_cand, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
            0o600)
    except OSError:
        return None
    try:
        fcntl.flock(fd_cand, fcntl.LOCK_EX)
        try:
            fd = os.open(
                ruta_reg,
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError:
            return None
        try:
            datos = b""
            while True:
                trozo = os.read(fd, 65536)
                if not trozo:
                    break
                datos += trozo
            if not _registro_ok(datos):
                return None
            for off in range(0, len(datos), REGISTRO_LEN):
                p = struct.unpack_from("<8Q", datos, off)
                if p[1] == version and p[2] == nonce_lo \
                        and p[3] == nonce_hi:
                    return False
            cuerpo = struct.pack(
                "<7Q", MAGIA_CONSUMIDO, version, nonce_lo,
                nonce_hi, huella, expira, 0)
            registro = cuerpo + struct.pack(
                "<Q", hg.fnv1a64(cuerpo))
            os.lseek(fd, 0, os.SEEK_END)
            escrito = 0
            while escrito < len(registro):
                escrito += os.write(fd, registro[escrito:])
            os.fsync(fd)
            return True
        except OSError:
            return None
        finally:
            os.close(fd)
    finally:
        os.close(fd_cand)


def verifica_y_consume(version, spec, recibo, n_pub,
                       estado_dir, ahora=None):
    # (True, 0, info) solo si el recibo autoriza esta
    # spec exacta, esta vigente, firma contra la
    # publica fijada y el nonce no se habia consumido;
    # el nonce queda quemado antes de correr.
    mod = MODULOS[version]
    if len(recibo) != mod.RECIBO_FIRMADO_LEN:
        return False, ERR_RECIBO, None
    cab = struct.unpack_from(
        "<%dQ" % (mod.RECIBO_CABECERA_LEN // 8), recibo, 0)
    if cab[0] != mod.MAGIA_RECIBO_FIRMADO or cab[1] != version:
        return False, ERR_RECIBO, None
    if not mod.recibo_firmado_valido(
            recibo, n_pub, ahora_ms() if ahora is None else ahora):
        return False, ERR_FIRMA, None
    campos = _campos_spec(version, spec)
    if campos is None or cab[2:] != campos[1]:
        return False, ERR_SPEC, None
    huella = campos[0]
    nonce_lo, nonce_hi, expira = _nonce_ventana(version, recibo)
    consumido = _consume_nonce(
        estado_dir, version, nonce_lo, nonce_hi, huella, expira)
    if consumido is None:
        return False, ERR_REGISTRO, None
    if not consumido:
        return False, ERR_REPLAY, None
    return True, 0, (huella, nonce_lo, nonce_hi)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Lanzador GPU con recibo firmado verificado")
    ap.add_argument("--version", type=int, choices=(1, 2, 3),
                    required=True)
    ap.add_argument("--spec", required=True)
    ap.add_argument("--recibo", required=True)
    ap.add_argument("--estado-dir", required=True,
                    help="registro anti-replay fuera del cwd")
    ap.add_argument("--clave-publica",
                    default=os.path.join(ECO, "clave-publica.txt"))
    ap.add_argument("--huella-clave", default=None,
                    help="SHA-256 esperado de n (256 B BE)")
    ap.add_argument("--salida", default=None,
                    help="escribe el resultado simulado aqui")
    args = ap.parse_args(argv)
    n_pub = lee_clave_publica(args.clave_publica,
                              args.huella_clave)
    if n_pub is None:
        print("0", ERR_REGISTRO)
        return 7
    try:
        spec = open(args.spec, "rb").read()
        recibo = open(args.recibo, "rb").read()
    except OSError:
        print("0", ERR_RECIBO)
        return 7
    ok, codigo, info = verifica_y_consume(
        args.version, spec, recibo, n_pub, args.estado_dir)
    if not ok:
        print("0", codigo)
        return 7
    huella, nonce_lo, nonce_hi = info
    # Corrida simulada declarada: sin GPU ni driver en
    # esta maquina. El driver real se engancha aqui,
    # despues de consumir el nonce, nunca antes.
    linea = "1 %d %d %d %d" % (
        args.version, huella, nonce_lo, nonce_hi)
    if args.salida:
        with open(args.salida, "w", encoding="utf-8") as f:
            f.write(linea + "\n")
            f.flush()
            os.fsync(f.fileno())
    print(linea)
    return 0


if __name__ == "__main__":
    sys.exit(main())
