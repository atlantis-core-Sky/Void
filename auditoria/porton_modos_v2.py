#!/usr/bin/env python3
"""Prototipo v2 en copia: residuales de modos/plazo y falsos positivos.

Promueve los residuales MP-036..038 cuando hay corroboracion, sin
convertir todo lo desconocido en veto (eso seria FP en zips legitimos):

- Modo desconocido (create_system!=3 o permisos 0) + corroboracion de
  ejecutable (magic ELF/MZ/Mach-O, shebang o extension ejecutable) =
  veto: el bit que se perderia es bloqueante, no parcial. Sin
  corroboracion sigue parcial declarado, nunca cumple.
- Nombres: colision casefold/NFC, conflicto archivo/directorio, tipo
  inconsistente con la barra final, componentes vacios/./, nombre
  reservado DOS, punto/espacio final, ':' (ADS/drive) y controles =
  veto antes de escribir (todo o nada, como v1).
- Escribible por otros, o por grupo siendo ejecutable regular = veto.
- Destino debe ser copia limpia: inexistente o directorio vacio, no
  symlink. Extraer sobre un arbol previo mezcla estados y puede seguir
  symlinks preexistentes.
- Extraccion en streaming con limites (entradas, total, por entrada,
  ratio de compresion sobre un minimo): zip-bomb veta sin cargar la
  entrada entera en memoria (v1 usaba write_bytes(z.read())).
- Directorios implicitos: modo 0o755 explicito independiente de umask
  y declarados en el recibo (v1 los dejaba al umask en silencio).
- Plazo: medida/override finitos y positivos; override con techo
  (max(4x derivado, derivado) y 28800 s) para que un override absurdo
  no convierta el presupuesto en DoS; contexto declarado (otra
  maquina, medida vieja, factor CPU) escala el plazo en vez de
  esperar al timeout honesto.
- Timeout: stdin cerrado, salida con tope (cola 64 KiB + total),
  SIGTERM->SIGKILL al grupo y PR_SET_CHILD_SUBREAPER para adoptar y
  matar nietos que hicieron setsid (escapan a killpg en v1).
- Comandos: valida/audita deben existir, ser regulares, no symlink y
  resolver dentro del arbol; si no, veto (no se corre lo de fuera).
"""
import ctypes, json, math, os, pathlib, selectors, signal, stat
import subprocess, sys, time, unicodedata, zipfile

PLAZO_MINIMO = 1800
FACTOR = 1.5
REDONDEO = 300
OVERRIDE_TECHO_ABS = 28800
RESERVADOS = {"CON", "PRN", "AUX", "NUL"} | {f"COM{i}" for i in range(1, 10)} \
    | {f"LPT{i}" for i in range(1, 10)}
EXT_EJECUTABLE = {".exe", ".dll", ".so", ".dylib", ".sh", ".bat", ".cmd",
                  ".com", ".msi"}
MAGICS = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
          b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
LIMITES = {"max_entradas": 20000, "max_total": 1 << 30,
           "max_entrada": 512 << 20, "ratio_max": 200, "ratio_min": 10 << 20}


class VetoExtraccion(Exception):
    pass


def _finito_positivo(x, nombre):
    if isinstance(x, bool) or not isinstance(x, (int, float)) \
            or not math.isfinite(x) or x <= 0:
        raise ValueError(f"{nombre} no finito positivo: {x!r}")
    return float(x)


def plazo_v2(valida_medida_s, override=None, contexto=None):
    medida = _finito_positivo(valida_medida_s, "valida_medida_s")
    if medida > 86400:
        raise ValueError("valida_medida_s > 86400: medida no creible")
    ctx = contexto or {}
    factor = 1.0
    if ctx.get("otra_maquina"):
        factor *= 1.5
    edad = ctx.get("edad_dias", 0)
    if isinstance(edad, bool) or not isinstance(edad, (int, float)) \
            or not math.isfinite(edad) or edad < 0:
        raise ValueError(f"edad_dias invalida: {edad!r}")
    if edad > 30:
        factor *= 1.25
    cpu = ctx.get("cpu_factor", 1.0)
    cpu = _finito_positivo(cpu, "cpu_factor")
    if not 0.5 <= cpu <= 4.0:
        raise ValueError(f"cpu_factor fuera de [0.5,4]: {cpu}")
    factor *= cpu
    derivado = max(PLAZO_MINIMO,
                   math.ceil(FACTOR * medida * factor / REDONDEO) * REDONDEO)
    if override is not None:
        override = _finito_positivo(override, "override")
        if override < derivado:
            raise ValueError(f"override {override} < plazo derivado {derivado}: veto")
        if override > min(OVERRIDE_TECHO_ABS, 4 * derivado):
            raise ValueError(f"override {override} sobre el techo: veto")
        return int(override)
    return derivado


def presupuesto_v2(runner_s, valida_s, audita_propia_s, sin_valida_s,
                   override=None, contexto=None):
    for nombre, v in (("runner_s", runner_s), ("audita_propia_s", audita_propia_s),
                      ("sin_valida_s", sin_valida_s)):
        if isinstance(v, bool) or not isinstance(v, (int, float)) \
                or not math.isfinite(v) or v < 0:
            raise ValueError(f"{nombre} invalido: {v!r}")
    plazo = plazo_v2(valida_s, override, contexto)
    gracia = 10  # SIGTERM->SIGKILL + adopcion, solo en peor caso
    esperado = runner_s + valida_s + (valida_s + audita_propia_s) + sin_valida_s
    peor = runner_s + valida_s + (plazo + gracia + audita_propia_s) + sin_valida_s
    return {"plazo_interno_s": plazo, "esperado_s": round(esperado, 1),
            "esperado_min": round(esperado / 60, 1),
            "peor_caso_s": round(peor, 1), "peor_caso_min": round(peor / 60, 1),
            "serie": True, "paralelo": False}


def comandos_v2(arbol):
    arbol = pathlib.Path(arbol)
    if not arbol.is_dir():
        raise VetoExtraccion(f"arbol_no_existe:{arbol}")
    raiz = arbol.resolve()
    rutas = {}
    for clave, rel in (("valida", "confianza/valida.py"),
                       ("audita", "auditoria/audita.py")):
        p = arbol / rel
        if p.is_symlink() or not p.is_file():
            raise VetoExtraccion(f"comando_no_regular:{rel}")
        if raiz not in p.resolve().parents:
            raise VetoExtraccion(f"comando_fuera_del_arbol:{rel}")
        rutas[clave] = str(p.resolve())
    return {
        "valida": ["python3", "-I", "-B", rutas["valida"], "--publico"],
        "audita": ["python3", "-I", "-B", rutas["audita"], "--publico"],
        "audita_sin_valida": ["python3", "-I", "-B", rutas["audita"],
                              "--publico", "--sin-valida"],
    }


def _validar_nombre(nombre):
    if not nombre or "\x00" in nombre or "\\" in nombre or ":" in nombre:
        raise VetoExtraccion(f"nombre_invalido:{nombre!r}")
    if any(ord(c) < 0x20 for c in nombre):
        raise VetoExtraccion(f"nombre_con_control:{nombre!r}")
    if nombre.startswith("/"):
        raise VetoExtraccion(f"ruta_que_escapa:{nombre}")
    partes = nombre.split("/")
    if nombre.endswith("/"):
        partes = partes[:-1]
    for parte in partes:
        if parte in ("", ".", ".."):
            raise VetoExtraccion(f"componente_invalido:{nombre}")
        if parte.endswith((".", " ")):
            raise VetoExtraccion(f"componente_punto_espacio_final:{nombre}")
        if parte.split(".")[0].upper() in RESERVADOS:
            raise VetoExtraccion(f"nombre_reservado_dos:{nombre}")
        if len(parte.encode()) > 255:
            raise VetoExtraccion(f"componente_largo:{nombre}")
    return partes


def _corroborado_ejecutable(z, info):
    if pathlib.PurePosixPath(info.filename).suffix.lower() in EXT_EJECUTABLE:
        return True
    if info.is_dir() or info.file_size == 0:
        return False
    with z.open(info) as f:
        cabeza = f.read(128)
    return cabeza.startswith(b"#!") or cabeza.startswith(MAGICS)


def extraer_v2(zip_path, destino, limites=None):
    lim = {**LIMITES, **(limites or {})}
    destino = pathlib.Path(destino)
    if destino.is_symlink() or (destino.exists()
                                 and (not destino.is_dir() or any(destino.iterdir()))):
        raise VetoExtraccion("destino_no_es_copia_limpia")
    with zipfile.ZipFile(zip_path) as z:
        infos = z.infolist()
        if len(infos) > lim["max_entradas"]:
            raise VetoExtraccion("demasiadas_entradas")
        nombres = [i.filename for i in infos]
        if len(set(nombres)) != len(nombres):
            raise VetoExtraccion("entradas_duplicadas")
        claves, archivos, plan, desconocidos = {}, set(), [], []
        total = 0
        for i in infos:
            partes = _validar_nombre(i.filename)
            clave = unicodedata.normalize(
                "NFC", i.filename.rstrip("/")).casefold()
            if clave in claves:
                raise VetoExtraccion(f"colision_nombre:{i.filename}")
            claves[clave] = i.filename
            modo = (i.external_attr >> 16) & 0xFFFF
            tipo = stat.S_IFMT(modo) if modo else 0
            if tipo and tipo not in (stat.S_IFREG, stat.S_IFDIR):
                raise VetoExtraccion(f"tipo_no_regular:{i.filename}:{oct(modo)}")
            if tipo == stat.S_IFDIR and not i.is_dir():
                raise VetoExtraccion(f"dir_sin_barra:{i.filename}")
            if tipo == stat.S_IFREG and i.is_dir():
                raise VetoExtraccion(f"archivo_con_barra:{i.filename}")
            if modo & 0o7000:
                raise VetoExtraccion(f"bits_especiales:{i.filename}:{oct(modo)}")
            if modo & 0o002:
                raise VetoExtraccion(f"escribible_por_otros:{i.filename}")
            if tipo == stat.S_IFREG and modo & 0o020 and modo & 0o111:
                raise VetoExtraccion(f"ejecutable_escribible_grupo:{i.filename}")
            if not i.is_dir():
                archivos.add("/".join(partes))
                total += i.file_size
                if i.file_size > lim["max_entrada"]:
                    raise VetoExtraccion(f"entrada_enorme:{i.filename}")
                if i.file_size >= lim["ratio_min"] and i.compress_size > 0 \
                        and i.file_size / i.compress_size > lim["ratio_max"]:
                    raise VetoExtraccion(f"ratio_compresion:{i.filename}")
            if i.create_system != 3 or not (modo & 0o777):
                if _corroborado_ejecutable(z, i):
                    raise VetoExtraccion(
                        f"ejecutable_sin_modo_conocido:{i.filename}")
                desconocidos.append(i.filename)
                modo_final = 0o755 if i.is_dir() else 0o644
            else:
                modo_final = modo & 0o777
            plan.append((i, modo_final))
        if total > lim["max_total"]:
            raise VetoExtraccion("total_descomprimido_enorme")
        for i, _ in plan:
            partes = i.filename.rstrip("/").split("/")
            for k in range(1, len(partes)):
                if "/".join(partes[:k]) in archivos:
                    raise VetoExtraccion(f"conflicto_archivo_dir:{i.filename}")
        # Todo validado: recien ahora se escribe.
        raiz = destino.resolve()
        raiz.mkdir(parents=True, exist_ok=True)
        dirs, implicitos, ejecutables, escritos = [], set(), 0, 0
        for i, modo_final in plan:
            obj = raiz / i.filename
            padre = obj.parent
            while padre != raiz and not padre.exists():
                implicitos.add(padre)
                padre = padre.parent
            if i.is_dir():
                obj.mkdir(parents=True, exist_ok=True)
                os.chmod(obj, 0o700)
                dirs.append((obj, modo_final))
            else:
                obj.parent.mkdir(parents=True, exist_ok=True)
                with z.open(i) as src, open(obj, "wb") as dst:
                    while True:
                        bloque = src.read(1 << 16)
                        if not bloque:
                            break
                        escritos += len(bloque)
                        if escritos > lim["max_total"]:
                            raise VetoExtraccion("total_real_enorme")
                        dst.write(bloque)
                os.chmod(obj, modo_final)
                if modo_final & 0o111:
                    ejecutables += 1
        for d in implicitos:
            if d.exists():
                os.chmod(d, 0o755)
        for obj, modo_final in sorted(dirs, key=lambda d: -len(d[0].parts)):
            os.chmod(obj, modo_final)
    return {"entradas": len(plan), "ejecutables": ejecutables,
            "modos_desconocidos": desconocidos,
            "dirs_implicitos": sorted(str(d.relative_to(raiz))
                                      for d in implicitos),
            "veredicto_modos": "parcial_modos_desconocidos" if desconocidos
                              else "cumple"}


def _subreaper():
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        return libc.prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER
    except Exception:
        return False



def _hijos():
    hijos = []
    try:
        entradas = list(pathlib.Path("/proc").iterdir())
    except OSError:
        return None  # sin /proc: no verificable
    for entrada in entradas:
        if not entrada.name.isdigit():
            continue
        try:
            campos = (entrada / "stat").read_text().rsplit(") ", 1)[1].split()
            estado, ppid = campos[0], int(campos[1])
        except Exception:
            continue
        if ppid == os.getpid() and int(entrada.name) != os.getpid():
            hijos.append((int(entrada.name), estado))
    return hijos


def _limpiar_adoptados(main_pid, plazo_limpieza=2.0):
    """Bucle cada 10 ms: SIGKILL a adoptados vivos y reap zombis.

    Solo corre dentro del supervisor, cuyo unico hijo es el
    comando: matar a sus hijos directos no dana trabajo ajeno
    del llamante (DEUDA-08 y DEUDA-09).
    """
    muertos = 0
    if _hijos() is None:
        return -1, 1, 1
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < plazo_limpieza:
        hijos = _hijos()
        if hijos is None:
            return -1, 1, 1
        for pid, estado in hijos:
            if estado != "Z" and pid != main_pid:
                try:
                    os.kill(pid, signal.SIGKILL)
                    muertos += 1
                except ProcessLookupError:
                    pass
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if pid <= 0:
                break
        hijos = _hijos()
        if hijos is None:
            return -1, 1, 1
        if not [(pid, e) for pid, e in hijos if pid != main_pid]:
            break
        time.sleep(0.01)
    hijos = _hijos()
    if hijos is None:
        return -1, 1, 1
    zombis = sum(1 for pid, e in hijos if e == "Z" and pid != main_pid)
    vivos = sum(1 for pid, e in hijos if e != "Z" and pid != main_pid)
    return muertos, zombis, vivos


def _supervisor(plazo_s, cmd, tope_salida=65536):
    """Supervisor dedicado por comando. Imprime resultado JSON."""
    t0 = time.perf_counter()
    if not os.path.isdir("/proc"):
        print(json.dumps({"exit": None,
                          "veredicto": "no_verificado_sin_proc",
                          "plazo_s": plazo_s,
                          "adoptados_muertos": -1,
                          "zombis_restantes": 1,
                          "segundos": 0.0,
                          "salida": "", "salida_total": 0}))
        return
    if not _subreaper():
        # DEUDA-07: sin subreaper no hay garantia de adoptar
        # al nieto setsid: fail-closed, no correr el comando.
        print(json.dumps({"exit": None,
                          "veredicto": "no_verificado_sin_subreaper",
                          "plazo_s": plazo_s, "adoptados_muertos": 0,
                          "zombis_restantes": 0,
                          "segundos": round(time.perf_counter() - t0, 2),
                          "salida": "", "salida_total": 0}))
        return
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL,
                             start_new_session=True)
    except (FileNotFoundError, PermissionError) as e:
        print(json.dumps({"exit": None,
                          "veredicto": "no_verificado_error",
                          "adoptados_muertos": 0, "zombis_restantes": 0,
                          "segundos": round(time.perf_counter() - t0, 2),
                          "salida": str(e), "salida_total": 0}))
        return
    sel = selectors.DefaultSelector()
    sel.register(p.stdout, selectors.EVENT_READ)
    os.set_blocking(p.stdout.fileno(), False)
    cola, total_salida, vencio = b"", 0, False
    while True:
        restante = plazo_s - (time.perf_counter() - t0)
        if restante <= 0:
            vencio = True
            break
        for llave, _ in sel.select(min(restante, 0.2)):
            bloque = os.read(llave.fileobj.fileno(), 65536)
            if bloque:
                total_salida += len(bloque)
                cola = (cola + bloque)[-tope_salida:]
            else:
                sel.unregister(llave.fileobj)
        if p.poll() is not None:
            # Un nieto puede retener el pipe: no esperar al
            # pipe, limpiar adoptados y drenar despues.
            break
    if vencio:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            p.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
    else:
        p.wait()
    # DEUDA-10: limpieza tambien en salida normal.
    adoptados, zombis, vivos = _limpiar_adoptados(p.pid)
    try:
        while True:
            bloque = os.read(p.stdout.fileno(), 65536)
            if not bloque:
                break
            total_salida += len(bloque)
            cola = (cola + bloque)[-tope_salida:]
    except (BlockingIOError, OSError):
        pass
    if vencio:
        veredicto = "no_verificado_plazo"
    elif vivos or zombis:
        veredicto = "no_verificado_limpieza_incompleta"
    else:
        veredicto = "ok"
    print(json.dumps({"exit": None if vencio else p.returncode,
                      "veredicto": veredicto, "plazo_s": plazo_s,
                      "adoptados_muertos": adoptados,
                      "zombis_restantes": zombis,
                      "vivos_restantes": vivos,
                      "segundos": round(time.perf_counter() - t0, 2),
                      "salida": cola.decode(errors="replace"),
                      "salida_total": total_salida}))


def correr_con_plazo_v2(cmd, plazo_s, tope_salida=65536):
    """Supervisor dedicado + watchdog en el llamante.

    Veredictos: ok, no_verificado_plazo, no_verificado_error,
    no_verificado_sin_subreaper, no_verificado_supervisor y
    no_verificado_limpieza_incompleta. Nunca exito implicito.
    """
    t0 = time.perf_counter()
    if not os.path.isdir("/proc"):
        return {"exit": None,
                "veredicto": "no_verificado_sin_proc",
                "plazo_s": plazo_s,
                "adoptados_muertos": -1,
                "zombis_restantes": 1,
                "segundos": 0.0,
                "salida": "", "salida_total": 0}
    try:
        salida = subprocess.run(
            [sys.executable, os.path.abspath(__file__),
             "--supervisor", str(plazo_s), str(tope_salida), "--"] + list(cmd),
            capture_output=True, text=True, timeout=plazo_s + 5)
        return json.loads(salida.stdout.strip().splitlines()[-1])
    except Exception as e:
        return {"exit": None, "veredicto": "no_verificado_supervisor",
                "plazo_s": plazo_s, "adoptados_muertos": 0,
                "zombis_restantes": None,
                "segundos": round(time.perf_counter() - t0, 2),
                "salida": str(e), "salida_total": 0}


if __name__ == "__main__" and len(sys.argv) > 4 and sys.argv[1] == "--supervisor":
    _supervisor(float(sys.argv[2]), sys.argv[5:], int(sys.argv[3]))
