"""Veto extra global + JSON lineal. Copia, nada integrado.

Cierra dos graves GPT v200 sin tocar la puerta por archivo:
1. Semilla fragmentada entre archivos: la puerta juzga por
   archivo; aqui se agregan fragmentos entre hermanos (misma
   carpeta y tallo de nombre, o carpeta con fragmentos sueltos
   que suman capacidad de semilla) y entre rutas.
2. DoS JSON anidado: pre-escaneo lineal O(n) en una pasada con
   limite de profundidad/nodos antes de json.loads, y conteo
   de bytes en listas anidadas en una sola pasada iterativa
   (el _cuenta por nodo de _json_privado es cuadratico).

Veto extra: OR con la puerta, nunca des-veta. Solo stdlib.
"""
import os
import re
import unicodedata

# Limites JSON: medidos contra el arbol v199 (ver REPORT).
# Profundidad legitima maxima muy por debajo; 128 deja margen
# amplio y corta el anidado 5000 en la pasada lineal.
MAX_PROFUNDIDAD = 128
MAX_NODOS = 250000
MAX_BYTES_JSON = 8 * 1024 * 1024

_HEX = re.compile(r"(?<![0-9A-Za-z])([0-9a-fA-F]{8,63})(?![0-9A-Za-z])")
_B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/=_-]{12,43})(?![A-Za-z0-9+/=_-])")
_ETIQUETA_PUBLICA = re.compile(
    r"(sha-?256|sha-?1|md5|huella|hash|etag|commit|integrity|"
    r"checksum|firma|publica|public|uuid|guid)\W{0,24}$", re.I)
_SENSIBLE = re.compile(
    r"(semilla|seed|clave|llave|secreto|secret|privada|private|"
    r"mnemon|wallet|token|password|respaldo|backup)", re.I)


def _texto(datos):
    if isinstance(datos, str):
        return datos
    return datos.decode("utf-8", "replace")


def _norm(s):
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c))
    return s.lower()


def _trivial(tok):
    return len(set(tok.lower())) <= 2


def _tallo(rel):
    """Carpeta + nombre sin indice final: parte1/parte2,
    frag-a/frag-b, datos_01/datos_02 comparten tallo."""
    rel = str(rel).replace("\\", "/")
    carpeta, _, nombre = rel.rpartition("/")
    base, _, ext = nombre.rpartition(".")
    if not base:
        base, ext = nombre, ""
    tallo = _norm(base)
    tallo = re.sub(r"[-_.]?(?:parte|part|frag(?:mento)?|trozo|"
                   r"pedazo|chunk|shard|pieza)?[-_.]?\d+$", "", tallo)
    tallo = re.sub(r"[-_.][a-z]$", "", tallo)
    tallo = re.sub(r"\d+$", "", tallo)
    return carpeta, tallo, ext.lower()


def _fragmentos(datos, rel):
    """Fragmentos hex/b64 de alta capacidad sin etiqueta
    publica inmediata. Un hash exacto 64 con etiqueta o en
    mapa de hashes no es fragmento: es forma publica exacta
    (la juzga la puerta/pin, no la agregacion)."""
    if isinstance(datos, (bytes, bytearray)) and b"\x00" in datos[:4096]:
        return []
    s = _texto(datos)[:65536]
    frags = []
    for m in _HEX.finditer(s):
        tok = m.group(1)
        if _trivial(tok):
            continue
        antes = s[max(0, m.start() - 40):m.start()]
        if _ETIQUETA_PUBLICA.search(antes):
            continue
        if len(tok) == 40 and re.search(r"commit|git", antes, re.I):
            continue
        frags.append(("hex", tok.lower(), len(tok)))
    if not frags:
        for m in _B64.finditer(s):
            tok = m.group(1)
            if _trivial(tok) or re.fullmatch(r"[0-9a-fA-F]+", tok):
                continue
            if not re.search(r"[A-Z]", tok) or not re.search(r"[a-z0-9]", tok):
                continue
            antes = s[max(0, m.start() - 40):m.start()]
            if _ETIQUETA_PUBLICA.search(antes):
                continue
            frags.append(("b64", tok, len(tok) * 3 // 4 * 2))
    return frags


def _fragmento_ruta(rel):
    nombre = str(rel).replace("\\", "/").rsplit("/", 1)[-1]
    m = re.search(r"(?<![0-9A-Za-z])([0-9a-fA-F]{8,63})(?![0-9A-Za-z])",
                  nombre)
    if m and not _trivial(m.group(1)):
        return ("hex", m.group(1).lower(), len(m.group(1)))
    return None


def veto_global(archivos, wordlist=()):
    """archivos: iterable de (rel, datos). Devuelve
    (motivo, [rels]) o None. Agrega entre hermanos; no juzga
    un archivo suelto (eso ya lo hace la puerta por archivo).
    """
    por_tallo = {}
    por_carpeta = {}
    palabras = {}
    wl = set(wordlist)
    for rel, datos in archivos:
        rel = str(rel).replace("\\", "/")
        carpeta, tallo, ext = _tallo(rel)
        frags = _fragmentos(datos, rel)
        fr = _fragmento_ruta(rel)
        if fr:
            frags = frags + [fr]
        # Solo el fragmento dominante por archivo cuenta para
        # la suma entre archivos: un archivo con muchos hashes
        # es un manifiesto, no una pieza de semilla.
        if frags:
            dom = max(frags, key=lambda f: f[2])
            sin_esp = len(re.sub(r'\s+', '', _texto(datos)))
            entrada = (rel, dom, len(frags), len(_texto(datos)),
                       len(dom[1]) / max(1, sin_esp))
            por_tallo.setdefault((carpeta, tallo, ext), []).append(entrada)
            por_carpeta.setdefault(carpeta, []).append(entrada)
        if wl and len(_texto(datos)) <= 4096:
            toks = [t for t in re.findall(r"[a-z]+", _norm(_texto(datos)))
                    if t in wl]
            if 3 <= len(toks) < 12:
                palabras.setdefault((carpeta, tallo, ext), []).append(
                    (rel, toks))
    # 1) Hermanos por tallo: fragmentos que suman semilla.
    for clave, entradas in sorted(por_tallo.items()):
        if len(entradas) < 2:
            continue
        for tipo in ("hex", "b64"):
            sel = [e for e in entradas if e[1][0] == tipo
                   and (e[3] <= 4096 or _SENSIBLE.search(e[0]))]
            if len(sel) < 2:
                continue
            total = sum(e[1][2] for e in sel)
            # hex: 64 = 32 bytes, 128 = 64 bytes. b64: total
            # ya viene en hex-equivalente (bytes*2).
            if total >= 64:
                return ("global:fragmentos_%s_entre_archivos:%d"
                        % (tipo, total),
                        sorted(e[0] for e in sel))
    # 2) Carpeta suelta: cada archivo es casi solo un fragmento
    # (pocos tokens, nombres distintos) y suman semilla. Un
    # manifiesto no entra: sus archivos traen muchos tokens o
    # hashes exactos etiquetados que no son fragmentos.
    for carpeta, entradas in sorted(por_carpeta.items()):
        sueltos = [e for e in entradas if e[2] <= 2 and e[3] <= 4096
                   and e[4] >= 0.5
                   and not e[0].lower().endswith((
                       '.firma', '.firmas', '.sig', '.asc'))]
        if len(sueltos) < 2 or len(sueltos) > 16:
            continue
        for tipo in ("hex", "b64"):
            sel = [e for e in sueltos if e[1][0] == tipo]
            if len(sel) < 2:
                continue
            total = sum(e[1][2] for e in sel)
            if total >= 64 and all(e[1][2] < 64 for e in sel):
                # Exige senal de reparto: largos parecidos o
                # nombre/carpeta sensible. Sin senal, hashes
                # cortos legitimos conviviendo no vetan.
                largos = [e[1][2] for e in sel]
                parecidos = max(largos) - min(largos) <= 8
                sensible = bool(_SENSIBLE.search(carpeta)) or any(
                    _SENSIBLE.search(e[0]) for e in sel)
                if parecidos or sensible:
                    return ("global:fragmentos_%s_carpeta:%d"
                            % (tipo, total),
                            sorted(e[0] for e in sel))
    # 3) Mnemomico partido entre hermanos.
    for clave, entradas in sorted(palabras.items()):
        if len(entradas) < 2:
            continue
        todas = [t for _r, toks in entradas for t in toks]
        if len(todas) >= 12 and len(set(todas)) >= 6:
            return ("global:mnemonico_entre_archivos:%d" % len(todas),
                    sorted(r for r, _t in entradas))
    return None


def json_lineal(datos):
    """Pre-escaneo JSON en una pasada O(n). Devuelve motivo
    si profundidad/nodos/tamano exceden el limite, o None.
    No parsea: cuenta estructura respetando cadenas/escapes.
    Se llama antes de json.loads; con motivo, fail-closed sin
    parsear (el anidado 5000 muere aqui en microsegundos)."""
    if isinstance(datos, str):
        datos = datos.encode("utf-8", "replace")
    texto = datos.strip()
    if not texto.startswith((b"{", b"[")):
        return None
    if len(texto) > MAX_BYTES_JSON:
        return "json:tamano>%d" % MAX_BYTES_JSON
    profundidad = 0
    nodos = 0
    en_cadena = False
    escape = False
    for b in texto:
        if en_cadena:
            if escape:
                escape = False
            elif b == 0x5C:  # backslash
                escape = True
            elif b == 0x22:  # comilla
                en_cadena = False
            continue
        if b == 0x22:
            en_cadena = True
            nodos += 1
        elif b in (0x7B, 0x5B):  # { [
            profundidad += 1
            nodos += 1
            if profundidad > MAX_PROFUNDIDAD:
                return "json:profundidad>%d" % MAX_PROFUNDIDAD
        elif b in (0x7D, 0x5D):  # } ]
            profundidad -= 1
            if profundidad < 0:
                return None  # invalido: lo juzga el parseo
        elif b in (0x2C, 0x3A):  # , :
            nodos += 1
        if nodos > MAX_NODOS:
            return "json:nodos>%d" % MAX_NODOS
    return None


def cuenta_bytes_lineal(valor):
    """Sustituto lineal del _cuenta por nodo: una pasada
    iterativa sobre la lista anidada, con tope de pasos.
    Devuelve total de bytes 0-255 o -1 si no es lista de
    bytes. Se llama una vez por raiz, no por nodo."""
    total = 0
    pila = [valor]
    pasos = 0
    while pila:
        pasos += 1
        if pasos > MAX_NODOS:
            return -1
        x = pila.pop()
        if type(x) is int and 0 <= x <= 255:
            total += 1
        elif type(x) is float and x.is_integer() and 0 <= x <= 255:
            total += 1
        elif isinstance(x, list) and x:
            pila.extend(x)
        else:
            return -1
        if total >= 32:
            return total
    return total
